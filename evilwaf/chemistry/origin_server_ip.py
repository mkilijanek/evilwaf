from __future__ import annotations

import asyncio
import base64
import http.client
import importlib.resources
import ipaddress
import json
import os
import re
import socket
import ssl
import struct
import threading
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, Iterable, Mapping, Optional, Tuple
from urllib.parse import urlparse as _urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen

import dns.query
import dns.resolver
import dns.zone

from evilwaf.core.waf_detector import WAFDetector as WAFSignatureDetector

SHODAN_API_KEY         = os.getenv("SHODAN_API_KEY")
SECURITYTRAILS_API_KEY = os.getenv("SECURITYTRAILS_API_KEY")
VIRUSTOTAL_API_KEY     = os.getenv("VIRUSTOTAL_API_KEY")
CENSYS_API_ID          = os.getenv("CENSYS_API_ID")
CENSYS_API_SECRET      = os.getenv("CENSYS_API_SECRET")

_DATA_DIR = importlib.resources.files("evilwaf.chemistry") / "data"


class BoundedExecutor(ThreadPoolExecutor):
    """A thread pool whose ``with`` block cannot outlive a cancelled scan.

    ``ThreadPoolExecutor.__exit__`` waits for every queued job, so cancelling
    an ``asyncio.wait_for`` around a scanner blocked the event loop until the
    slowest worker finished and let queued work keep starting after the
    deadline. Here, leaving the block (normally or by cancellation) stops new
    work: queued jobs are cancelled, jobs that already dequeued see the stop
    flag and do nothing, and the loop is never blocked. A job that is already
    running cannot be interrupted, but every call in this module has its own
    socket/HTTP timeout, which is the bound on how long it lingers.
    """

    _lock = threading.Lock()
    _abandoned = 0

    def __init__(self, max_workers: Optional[int] = None) -> None:
        super().__init__(max_workers=max_workers, thread_name_prefix="evilwaf-scan")
        self._stop = threading.Event()
        self._active = 0
        self._owed = 0

    def submit(self, fn, /, *args, **kwargs):  # type: ignore[no-untyped-def,override]
        def guarded():  # type: ignore[no-untyped-def]
            with BoundedExecutor._lock:
                if self._stop.is_set():
                    return None
                self._active += 1
            try:
                return fn(*args, **kwargs)
            finally:
                with BoundedExecutor._lock:
                    self._active -= 1
                    if self._owed:
                        self._owed -= 1
                        BoundedExecutor._abandoned -= 1

        return super().submit(guarded)

    def abort(self) -> None:
        with BoundedExecutor._lock:
            if not self._stop.is_set():
                self._stop.set()
                # Whatever is mid-call now outlives the scan; count it until it ends.
                self._owed = self._active
                BoundedExecutor._abandoned += self._active
        self.shutdown(wait=False, cancel_futures=True)

    def __exit__(self, *exc: Any) -> None:
        self.abort()

    @classmethod
    def abandoned_workers(cls) -> int:
        """Jobs still running after their scan was abandoned (timed out)."""
        with cls._lock:
            return cls._abandoned


def _load_json(filename: str) -> dict | list:
    with (_DATA_DIR / filename).open("r", encoding="utf-8") as f:
        return json.load(f)


def _load_lines(filename: str) -> list[str]:
    with (_DATA_DIR / filename).open("r", encoding="utf-8") as f:
        return [ln.strip() for ln in f if ln.strip() and not ln.startswith("#")]


_WAF_IP_RANGES_RAW: dict        = _load_json("waf_ip_ranges.json")
_CLOUD_ASN_PATTERNS: dict       = _load_json("cloud_patterns.json")
_SUBDOMAIN_WORDLIST: list[str]  = _load_lines("wordlist.txt")
_CODE_LEAK_PATTERNS: list[str]  = _load_lines("code_leak_patterns.txt")
_DNS_HISTORY_SOURCES: list[str] = _load_lines("dns_history.txt")
_PASSIVE_SUBDOMAIN_SOURCES: list[str] = _load_lines("sources.txt")
_CODE_SEARCH_SOURCES: list[str] = _load_lines("code_search.txt")
_CT_LOG_SOURCES: list[str]      = _load_lines("ct_log_sources.txt")
_HTTP_PROBE_PATHS: list[str]    = _load_lines("http_probe_paths.txt")
_HTTP_LEAK_HEADERS: list[str]   = _load_lines("http_leak_headers.txt")


def _hardened_tls_client_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_default_certs()
    # minimum_version is the supported way to set a floor. The OP_NO_TLSv1*
    # options this replaces are deprecated, and were belt-and-braces for an
    # ssl module without TLSVersion - which has existed since 3.7, well below
    # this project's floor. When those options stop taking effect, code
    # relying on them loses its floor silently; an explicit minimum cannot.
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


class VerificationGrade(Enum):
    """How strong the evidence is that an IP is really the origin.

    "This IP served the target's content" does not prove "this IP is the
    origin": it could be another CDN node, a shared host or a caching layer.
    Collapsing that into a single bool forced callers to either over-trust a
    content match or discard the signal entirely.
    """

    UNVERIFIED = "unverified"
    CONTENT_MATCH = "content_match"
    CERT_MATCH = "cert_match"
    CONFIRMED = "confirmed"

    @property
    def rank(self) -> int:
        return _VERIFICATION_RANK[self]

    @property
    def is_verified(self) -> bool:
        """True for any grade carrying positive evidence."""
        return self is not VerificationGrade.UNVERIFIED

    @classmethod
    def from_checks(cls, cert_ok: bool, http_ok: bool) -> "VerificationGrade":
        if cert_ok and http_ok:
            return cls.CONFIRMED
        if cert_ok:
            # A certificate covering the domain is the stronger single signal:
            # it is bound to the name, where content can be served by any
            # cache or shared host fronting it.
            return cls.CERT_MATCH
        if http_ok:
            return cls.CONTENT_MATCH
        return cls.UNVERIFIED

    @property
    def summary(self) -> str:
        return _VERIFICATION_SUMMARY[self]


_VERIFICATION_RANK: dict[VerificationGrade, int] = {
    VerificationGrade.UNVERIFIED: 0,
    VerificationGrade.CONTENT_MATCH: 1,
    VerificationGrade.CERT_MATCH: 2,
    VerificationGrade.CONFIRMED: 3,
}

_VERIFICATION_SUMMARY: dict[VerificationGrade, str] = {
    VerificationGrade.UNVERIFIED: "no direct evidence this IP serves the target",
    VerificationGrade.CONTENT_MATCH: (
        "served the target's content, which a CDN node, shared host or cache "
        "can also do"
    ),
    VerificationGrade.CERT_MATCH: (
        "presented a certificate covering the target domain"
    ),
    VerificationGrade.CONFIRMED: (
        "presented a certificate covering the target domain and served its "
        "content"
    ),
}


class ConfidenceLevel(Enum):
    LOW      = 0.40
    MEDIUM   = 0.60
    HIGH     = 0.80
    CRITICAL = 0.95


class WAFVendor(Enum):
    CLOUDFLARE = "cloudflare"
    CLOUDFLARE_IPV6 = "cloudflare_ipv6"
    AKAMAI = "akamai"
    AKAMAI_IPV6 = "akamai_ipv6"
    FASTLY = "fastly"
    FASTLY_IPV6 = "fastly_ipv6"
    SUCURI = "sucuri"
    INCAPSULA = "incapsula"
    IMPERVA = "imperva"
    AWS_WAF = "aws_waf"
    AWS_CLOUDFRONT = "cloudfront"
    AZURE_CDN = "azure_cdn"
    GOOGLE_CLOUD_CDN = "google_cloud_cdn"
    ALIBABA = "alibaba"
    ORACLE_CLOUD = "oracle_cloud"
    HETZNER = "hetzner"
    OVH_CDN = "ovh_cdn"
    STACKPATH = "stackpath"
    BUNNYCDN = "bunnycdn"
    KEYCDN = "keycdn"
    DDOS_GUARD = "ddos_guard"
    WORDFENCE = "wordfence"
    SITEGROUND = "siteground"
    CLOUDWAYS = "cloudways"
    F5_BIGIP = "f5_bigip"
    FORTIWEB = "fortiweb"
    FORTINET = "fortinet"
    BARRACUDA = "barracuda"
    CITRIX = "citrix"
    PALO_ALTO = "palo_alto"
    RADWARE = "radware"
    SONICWALL = "sonicwall"
    WATCHGUARD = "watchguard"
    COMODO = "comodo" 
    MODSECURITY = "modsecurity"
    OPENAPPSEC = "openappsec"
    NGINX = "nginx"
    APACHE = "apache"
    OPENRESTY = "openresty"
    LITESPEED = "litespeed"
    OPENLITESPEED = "openlitespeed"
    VARNISH = "varnish"
    KUBERNETES = "kubernetes"
    SHIELD = "shield"
    LIQUID = "liquid"
    UNKNOWN = "unknown"


WAF_IP_RANGES: dict[WAFVendor, list[str]] = {
    WAFVendor(vendor): ranges
    for vendor, ranges in _WAF_IP_RANGES_RAW.items()
}

_VENDOR_NAME_MAP: dict[str, WAFVendor] = {v.value: v for v in WAFVendor}


@dataclass
class OriginResult:
    ip: str
    source: str
    confidence: float
    details: dict            = field(default_factory=dict)
    timestamp: float         = field(default_factory=time.monotonic)
    waf_vendor: WAFVendor    = WAFVendor.UNKNOWN
    verification: VerificationGrade = VerificationGrade.UNVERIFIED
    cert_verified: bool      = False
    http_verified: bool      = False
    cross_source_count: int  = 1
    asn: Optional[str]       = None
    org: Optional[str]       = None
    country: Optional[str]   = None
    ports: list[int]         = field(default_factory=list)
    hostnames: list[str]     = field(default_factory=list)

    @property
    def verified(self) -> bool:
        """True only when the IP presented a certificate covering the target.

        HTTP reachability alone (`CONTENT_MATCH`) is not verification: a CDN
        node, shared host or cache answers for the name too. Derived, so it
        cannot drift from the grade. See `has_evidence` for the weaker test.
        """
        return self.verification.rank >= VerificationGrade.CERT_MATCH.rank

    @property
    def has_evidence(self) -> bool:
        """Any positive evidence, including HTTP reachability alone."""
        return self.verification.is_verified

    def record_verification(self, cert_ok: bool, http_ok: bool) -> VerificationGrade:
        """Store the outcome of a verification attempt.

        These three attributes were previously assigned as a triple at four
        separate call sites, which is how they could fall out of step.
        """
        self.cert_verified = cert_ok
        self.http_verified = http_ok
        self.verification = VerificationGrade.from_checks(cert_ok, http_ok)
        return self.verification

    def __hash__(self) -> int:
        return hash(self.ip)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, OriginResult) and self.ip == other.ip


@dataclass
class ReconReport:
    target: str
    origin_candidates: list[OriginResult] = field(default_factory=list)
    best_candidate: Optional[OriginResult] = None
    waf_vendor: WAFVendor                  = WAFVendor.UNKNOWN
    waf_names: list[str]                   = field(default_factory=list)
    total_sources_checked: int             = 0
    duration: float                        = 0.0
    source_stats: dict                     = field(default_factory=lambda: defaultdict(int))
    verified_ips: list[str]                = field(default_factory=list)

    def add(self, result: OriginResult) -> None:
        existing = {r.ip: r for r in self.origin_candidates}
        if result.ip not in existing:
            result.details = {**result.details, "sources": [result.source]}
            self.origin_candidates.append(result)
        else:
            ex = existing[result.ip]
            known = ex.details.get("sources") or [ex.source]
            # Count distinct scanners, not rows: one scanner can emit many.
            if result.source.split(":")[0] not in {s.split(":")[0] for s in known}:
                ex.cross_source_count += 1
            if result.confidence > ex.confidence:
                ex.confidence = result.confidence
            ex.details.update(result.details)
            # Merge the underlying checks and re-derive the grade, so the
            # grade can never disagree with the flags it is computed from.
            if result.cert_verified or result.http_verified:
                ex.record_verification(
                    ex.cert_verified or result.cert_verified,
                    ex.http_verified or result.http_verified,
                )
            if result.asn and not ex.asn:
                ex.asn = result.asn
            if result.org and not ex.org:
                ex.org = result.org
            sources = list(known)
            if result.source not in sources:
                sources.append(result.source)
            ex.details["sources"] = sources
        self.source_stats[result.source.split(":")[0]] += 1
        self._update_best()

    def _update_best(self) -> None:
        if self.origin_candidates:
            # Rank on evidence strength first. The previous pool filter treated
            # every verified candidate alike, so a bare content match could
            # outrank a certificate match on confidence alone.
            self.best_candidate = max(
                self.origin_candidates,
                key=lambda r: (
                    r.verification.rank,
                    r.confidence,
                    r.cross_source_count,
                ),
            )

    def get_cross_source_ips(self, min_sources: int = 2) -> list[OriginResult]:
        return [r for r in self.origin_candidates if r.cross_source_count >= min_sources]

    @property
    def sorted_candidates(self) -> list[OriginResult]:
        return sorted(
            self.origin_candidates,
            key=lambda r: (
                r.verification.rank,
                r.confidence,
                r.cross_source_count,
            ),
            reverse=True,
        )

    @property
    def high_confidence_candidates(self) -> list[OriginResult]:
        return [r for r in self.origin_candidates if r.confidence >= ConfidenceLevel.HIGH.value]


def _networks(ranges: Iterable[str]) -> list:
    """Parse CIDR strings, skipping unparseable ones.

    strict=False tolerates host bits (the built-in table had 2600:1480::/24).
    One bad entry used to raise inside the lookup and be swallowed as "not a
    WAF address", which silently disabled every range after it.
    """
    nets = []
    for r in ranges:
        try:
            nets.append(ipaddress.ip_network(r, strict=False))
        except ValueError:
            continue
    return nets


def _is_waf_ip(ip: str, extra_ranges: Optional[list[str]] = None) -> tuple[bool, WAFVendor]:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False, WAFVendor.UNKNOWN
    for vendor, ranges in WAF_IP_RANGES.items():
        if any(addr in net for net in _networks(ranges)):
            return True, vendor
    if extra_ranges and any(addr in net for net in _networks(extra_ranges)):
        return True, WAFVendor.UNKNOWN
    return False, WAFVendor.UNKNOWN


_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def _embedded_ipv4(addr: ipaddress._BaseAddress) -> list[ipaddress.IPv4Address]:
    """IPv4 addresses a globally-routable IPv6 address carries (mapped, NAT64).

    6to4 and Teredo space is already non-global, so it needs no unwrapping."""
    if not isinstance(addr, ipaddress.IPv6Address):
        return []
    found: list[ipaddress.IPv4Address] = []
    if addr.ipv4_mapped is not None:
        found.append(addr.ipv4_mapped)
    if addr in _NAT64:
        found.append(ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF))
    return found


def _is_private_ip(ip: str) -> bool:
    """True for anything that is not a globally routable address.

    ``is_private`` alone misses shared address space (100.64.0.0/10, which
    includes Alibaba's metadata address 100.100.100.200) and IPv6 forms that
    wrap an internal IPv4 address (``::ffff:10.0.0.1``, NAT64, 6to4, Teredo).
    Candidates come from third-party sources and from the target's own
    responses, and are then connected to, so unparseable input counts as
    private too.
    """
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    if addr.is_multicast or not addr.is_global:
        return True
    return any(v4.is_multicast or not v4.is_global for v4 in _embedded_ipv4(addr))


def _extract_ips(text: str) -> list[str]:
    pat = r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
    return [ip for ip in set(re.findall(pat, text)) if not _is_private_ip(ip)]


_FETCH_MAX_BYTES = 5 * 1024 * 1024
_CREDENTIAL_HEADERS = ("authorization", "x-api-key", "key", "apikey", "cookie")


class _SameHostRedirects(HTTPRedirectHandler):
    """Follow redirects, but never carry credentials to a different host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None and _urlparse(newurl).hostname != _urlparse(req.full_url).hostname:
            for name in list(new.headers):
                if name.lower() in _CREDENTIAL_HEADERS:
                    del new.headers[name]
        return new


def _open_url(req: Request, timeout: float) -> Any:
    return build_opener(_SameHostRedirects).open(req, timeout=timeout)


def _fetch_url(
    url: str,
    timeout: int = 10,
    headers: Optional[dict] = None,
    auth: Optional[Tuple[str, str]] = None,
) -> Optional[str]:
    hdrs = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        "Accept": "application/json, text/html, */*",
        "Accept-Language": "en-US,en;q=0.9",
    }
    if headers:
        hdrs.update(headers)
    if auth:
        token = base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode()
        hdrs["Authorization"] = f"Basic {token}"
    try:
        req = Request(url, headers=hdrs)
        with _open_url(req, timeout) as resp:
            # Bounded: these are third-party responses and are held in memory.
            return resp.read(_FETCH_MAX_BYTES).decode(errors="ignore")
    except Exception:
        return None


def _resolve_hostname(hostname: str) -> Optional[str]:
    try:
        return socket.gethostbyname(hostname)
    except socket.gaierror:
        return None


def _san_entries(cert: Optional[Mapping[str, Any]]) -> list[Tuple[str, str]]:
    """Return a certificate's subjectAltName entries as (type, value) pairs.

    ``ssl.getpeercert()`` types its values loosely, so the raw mapping can
    hand back a bare string for this key; unpacking that would iterate
    characters instead of pairs. Narrow it here and skip anything that is not
    a two-element pair of strings. ``None`` (no peer certificate) yields [].
    """
    if not cert:
        return []
    raw = cert.get("subjectAltName") or ()
    if isinstance(raw, str):
        return []
    entries: list[Tuple[str, str]] = []
    for entry in raw:
        if (
            isinstance(entry, (tuple, list))
            and len(entry) == 2
            and isinstance(entry[0], str)
            and isinstance(entry[1], str)
        ):
            entries.append((entry[0], entry[1]))
    return entries


def _normalize_dns_name(value: str) -> str:
    """Lower-case a DNS name and drop surrounding space and the root dot."""
    return value.strip().rstrip(".").lower()


def _is_subdomain_of(hostname: str, domain: str) -> bool:
    """True when hostname is domain itself or a label-wise subdomain of it.

    Plain containment ("domain in hostname") and bare endswith both accept
    attacker-registrable lookalikes: "example.com.evil.net", "notexample.com"
    and "example.community" all contain or end with "example.com" while
    belonging to someone else.
    """
    host = _normalize_dns_name(hostname).removeprefix("*.")
    dom = _normalize_dns_name(domain)
    if not host or not dom:
        return False
    return host == dom or host.endswith("." + dom)


def _subdomain_prefix(hostname: str, domain: str) -> str:
    """Return the labels of hostname below domain, or "" if there are none.

    "" is returned both for the apex and for anything outside the domain, so
    callers can treat a falsy result as "nothing to enumerate". Slicing by
    length rather than str.replace matters: replace is unanchored and global,
    so it mangled names that merely contained the domain.
    """
    host = _normalize_dns_name(hostname).removeprefix("*.")
    dom = _normalize_dns_name(domain)
    if not _is_subdomain_of(host, dom) or host == dom:
        return ""
    return host[: -(len(dom) + 1)]


def _entry_hostnames(entry: Any) -> list[str]:
    """Extract candidate hostnames from one enumeration feed entry.

    The feeds disagree on shape. Most return objects, but jldc.me and
    sonar.omnisint.io return bare JSON strings, and crt.sh packs several
    names into a single newline-separated "name_value". Previously a bare
    string reached entry.get() and raised AttributeError, which the caller
    caught by abandoning the whole response for its regex fallback.
    """
    if isinstance(entry, str):
        raw: Any = entry
    elif isinstance(entry, Mapping):
        raw = (
            entry.get("name_value")
            or entry.get("subdomain")
            or entry.get("hostname")
            or entry.get("domain")
            or ""
        )
    else:
        return []
    if not isinstance(raw, str):
        return []
    return [line for line in (part.strip() for part in raw.splitlines()) if line]


def _san_covers_domain(san_value: str, domain: str) -> bool:
    """Report whether a DNS SAN entry covers ``domain``.

    Matching is per-label, as RFC 6125 section 6.4.3 requires:

    * an exact name matches only itself;
    * a leftmost ``*.`` wildcard matches exactly one additional label, so
      ``*.example.com`` covers ``a.example.com`` but neither the apex
      ``example.com`` nor the deeper ``deep.a.example.com``;
    * a wildcard anywhere other than the leftmost label, or a partial
      wildcard such as ``*example.com``, matches nothing.

    Comparison is case-insensitive and ignores a trailing root dot.

    The naive form this replaces was ``domain.endswith(san.lstrip("*."))``,
    which has no notion of label boundaries: a certificate for
    ``example.com`` matched the unrelated domain ``notexample.com``.
    """
    san = _normalize_dns_name(san_value)
    dom = _normalize_dns_name(domain)
    if not san or not dom:
        return False

    if "*" not in san:
        return san == dom

    # Only a leftmost "*." wildcard is valid; "*" must be the whole label.
    if not san.startswith("*.") or "*" in san[2:]:
        return False

    base = san[2:]
    if not base or "." not in base:
        # Refuse "*." and single-label bases such as "*.com": far too broad.
        return False

    suffix = "." + base
    if not dom.endswith(suffix):
        return False

    # Exactly one label may stand in for the wildcard.
    left = dom[: -len(suffix)]
    return bool(left) and "." not in left


class IPEnricher:
    _IPINFO     = "https://ipinfo.io/{ip}/json"
    _INTERNETDB = "https://internetdb.shodan.io/{ip}"

    def enrich(self, result: OriginResult) -> OriginResult:
        data = _fetch_url(self._IPINFO.format(ip=result.ip), timeout=5)
        if data:
            try:
                p = json.loads(data)
                result.org     = p.get("org")
                result.country = p.get("country")
                result.asn     = (p.get("org") or "").split(" ")[0] or None
                h = p.get("hostname")
                if h and h not in result.hostnames:
                    result.hostnames.append(h)
            except Exception:
                pass

        sdata = _fetch_url(self._INTERNETDB.format(ip=result.ip), timeout=5)
        if sdata:
            try:
                p = json.loads(sdata)
                result.ports = p.get("ports", [])
                for h in p.get("hostnames", []):
                    if h not in result.hostnames:
                        result.hostnames.append(h)
            except Exception:
                pass
        return result


class OriginVerifier:
    def __init__(self, domain: str):
        self.domain = domain

    def verify_cert(self, ip: str) -> bool:
        if _is_private_ip(ip):
            return False
        try:
            ctx = _hardened_tls_client_context()
            with ctx.wrap_socket(
                socket.create_connection((ip, 443), timeout=5),
                server_hostname=self.domain,
            ) as sock:
                cert = sock.getpeercert()
                for san_type, san_value in _san_entries(cert):
                    if san_type == "DNS" and _san_covers_domain(
                        san_value, self.domain
                    ):
                        return True
        except Exception:
            pass
        return False

    def verify_http(self, ip: str) -> bool:
        if _is_private_ip(ip):
            return False
        for port, use_ssl in [(443, True), (80, False)]:
            try:
                if use_ssl:
                    ctx = _hardened_tls_client_context()
                    raw = socket.create_connection((ip, port), timeout=5)
                    conn = ctx.wrap_socket(raw, server_hostname=self.domain)
                else:
                    conn = socket.create_connection((ip, port), timeout=5)

                req = (
                    f"GET / HTTP/1.1\r\n"
                    f"Host: {self.domain}\r\n"
                    f"User-Agent: Mozilla/5.0\r\n"
                    f"Connection: close\r\n\r\n"
                )
                conn.sendall(req.encode())
                resp = b""
                while True:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    resp += chunk
                    if len(resp) > 32768:
                        break
                conn.close()
                if resp:
                    status_line = resp.split(b"\r\n")[0].decode(errors="ignore")
                    if re.match(r"HTTP/\d\.\d \d{3}", status_line):
                        code = int(status_line.split()[1])
                        # Only 2xx/3xx show the host serving the name; 4xx
                        # is typically a default vhost or a block page.
                        if 200 <= code < 400:
                            return True
            except Exception:
                continue
        return False

    def verify(self, ip: str) -> Tuple[bool, bool, bool]:
        cert_ok = self.verify_cert(ip)
        http_ok = self.verify_http(ip)
        return (cert_ok or http_ok), cert_ok, http_ok


class _WAFVendorResolver:
    def __init__(self, domain: str):
        self.domain = domain
        self._sig   = WAFSignatureDetector()

    def detect(self) -> tuple[WAFVendor, list[str]]:
        try:
            ip = socket.gethostbyname(self.domain)
            is_waf, vendor = _is_waf_ip(ip)
            if is_waf and vendor != WAFVendor.UNKNOWN:
                return vendor, [vendor.value]
        except socket.gaierror:
            pass

        names: list[str] = []
        data = _fetch_url(f"https://{self.domain}", timeout=8)
        if data:
            try:
                names = self._sig.detect_from_response(data, {})
            except Exception:
                pass

        vendor = WAFVendor.UNKNOWN
        for name in names:
            key = name.lower().replace(" ", "_")
            if key in _VENDOR_NAME_MAP:
                vendor = _VENDOR_NAME_MAP[key]
                break
            for v in WAFVendor:
                if v.value in key:
                    vendor = v
                    break

        return vendor, names


class DNSHistoryScanner:
    _ST_API  = "https://api.securitytrails.com/v1/history/{domain}/dns/a"
    _VT_API  = "https://www.virustotal.com/api/v3/domains/{domain}/resolutions"

    def __init__(self, domain: str):
        self.domain = domain

    async def scan(self) -> list[OriginResult]:
        loop    = asyncio.get_event_loop()
        results: list[OriginResult] = []
        sources = list(_DNS_HISTORY_SOURCES)

        with BoundedExecutor(max_workers=max(1, len(sources) + 2)) as ex:
            futs = [loop.run_in_executor(ex, _fetch_url, u.format(domain=self.domain))
                    for u in sources]

            if SECURITYTRAILS_API_KEY:
                st_fut = loop.run_in_executor(
                    ex,
                    _fetch_url,
                    self._ST_API.format(domain=self.domain),
                    10,
                    {"APIKEY": SECURITYTRAILS_API_KEY},
                    None,
                )
                futs.append(st_fut)
                sources.append("securitytrails_api")

            if VIRUSTOTAL_API_KEY:
                vt_fut = loop.run_in_executor(
                    ex,
                    _fetch_url,
                    self._VT_API.format(domain=self.domain),
                    10,
                    {"x-apikey": VIRUSTOTAL_API_KEY},
                    None,
                )
                futs.append(vt_fut)
                sources.append("virustotal_api")

            responses = await asyncio.gather(*futs, return_exceptions=True)

        for i, resp in enumerate(responses):
            if not isinstance(resp, str):
                continue
            src_label = (
                sources[i].split("/")[2]
                if i < len(_DNS_HISTORY_SOURCES)
                else sources[i]
            )
            ips = self._parse(resp, sources[i] if i < len(sources) else "")
            for ip in ips:
                is_waf, _ = _is_waf_ip(ip)
                if not is_waf:
                    results.append(OriginResult(
                        ip=ip,
                        source=f"dns_history:{src_label}",
                        confidence=ConfidenceLevel.MEDIUM.value,
                        details={"method": "dns_history", "source": src_label},
                    ))
        return results

    def _parse(self, text: str, source: str) -> list[str]:
        ips: list[str] = []
        if "securitytrails" in source or "virustotal" in source:
            try:
                data = json.loads(text)
                records = (
                    data.get("records", []) or
                    data.get("data", []) or
                    []
                )
                for rec in records:
                    # VirusTotal v3 nests the address under attributes.
                    attrs = rec.get("attributes") or {}
                    for val in rec.get("values", [rec]):
                        ip = (
                            val.get("ip")
                            or val.get("address")
                            or attrs.get("ip_address")
                            or ""
                        )
                        if ip and not _is_private_ip(ip):
                            ips.append(ip)
            except Exception:
                ips.extend(_extract_ips(text))
        else:
            ips.extend(_extract_ips(text))
        return list(set(ips))


class SSLCertificateScanner:
    def __init__(self, domain: str):
        self.domain = domain

    def _parse_ct(self, response: str) -> list[str]:
        subs: list[str] = []
        try:
            data = json.loads(response)
            if isinstance(data, list):
                for entry in data:
                    names = entry.get("name_value") or entry.get("dns_names", [])
                    if isinstance(names, str):
                        names = names.splitlines()
                    for n in names:
                        if _is_subdomain_of(n, self.domain):
                            subs.append(_normalize_dns_name(n).removeprefix("*."))
        except Exception:
            subs.extend(re.findall(rf"([a-zA-Z0-9_\-\.]+\.{re.escape(self.domain)})", response))
        return list(set(subs))

    def _probe_cert_san(self, ip: str) -> bool:
        try:
            ctx = _hardened_tls_client_context()
            with ctx.wrap_socket(
                socket.create_connection((ip, 443), timeout=3),
                server_hostname=self.domain,
            ) as s:
                cert = s.getpeercert()
                # Only DNS entries can cover a domain name. This previously
                # compared every entry type, so an "IP Address" SAN was
                # matched against self.domain as though it were a hostname.
                for san_type, san_val in _san_entries(cert):
                    if san_type == "DNS" and _san_covers_domain(
                        san_val, self.domain
                    ):
                        return True
        except Exception:
            pass
        return False

    async def scan(self) -> list[OriginResult]:
        loop    = asyncio.get_event_loop()
        results: list[OriginResult] = []

        with BoundedExecutor(max_workers=max(1, len(_CT_LOG_SOURCES))) as ex:
            responses = await asyncio.gather(
                *[loop.run_in_executor(ex, _fetch_url, u.format(domain=self.domain))
                  for u in _CT_LOG_SOURCES],
                return_exceptions=True,
            )

        subs: list[str] = []
        for resp in responses:
            if isinstance(resp, str):
                subs.extend(self._parse_ct(resp))
        subs = list(set(subs))

        with BoundedExecutor(max_workers=30) as ex:
            resolved = await asyncio.gather(
                *[loop.run_in_executor(ex, _resolve_hostname, s) for s in subs],
                return_exceptions=True,
            )

        candidate_ips: list[str] = []
        for ip in resolved:
            if isinstance(ip, str) and ip:
                is_waf, _ = _is_waf_ip(ip)
                if not is_waf and not _is_private_ip(ip):
                    candidate_ips.append(ip)

        with BoundedExecutor(max_workers=20) as ex:
            cert_checks = await asyncio.gather(
                *[loop.run_in_executor(ex, self._probe_cert_san, ip)
                  for ip in candidate_ips],
                return_exceptions=True,
            )

        for i, ip in enumerate(candidate_ips):
            cert_ok = isinstance(cert_checks[i], bool) and cert_checks[i]
            conf    = ConfidenceLevel.HIGH.value if cert_ok else ConfidenceLevel.HIGH.value - 0.05
            results.append(OriginResult(
                ip=ip,
                source="ssl_certificate:ct_logs",
                confidence=conf,
                cert_verified=cert_ok,
                details={"method": "ct_log_resolution", "cert_san_verified": cert_ok},
            ))
        return results


class SubdomainEnumerator:
    def __init__(self, domain: str):
        self.domain = domain

    def _resolve(self, subdomain: str) -> Optional[OriginResult]:
        # endswith() here accepted "notexample.com" as already-qualified and
        # resolved it untouched, sending a probe outside the target domain.
        fqdn = subdomain if _is_subdomain_of(subdomain, self.domain) else f"{subdomain}.{self.domain}"
        try:
            ip = socket.gethostbyname(fqdn)
            is_waf, _ = _is_waf_ip(ip)
            if not is_waf and not _is_private_ip(ip):
                return OriginResult(
                    ip=ip,
                    source=f"subdomain_enum:{fqdn}",
                    confidence=ConfidenceLevel.MEDIUM.value + 0.1,
                    details={"subdomain": fqdn, "method": "bruteforce"},
                )
        except socket.gaierror:
            pass
        return None

    def _parse_passive(self, response: str) -> list[str]:
        subs: list[str] = []
        try:
            data = json.loads(response)
            entries: list[Any] = []
            if isinstance(data, list):
                entries = list(data)
            elif isinstance(data, dict):
                for key in ("subdomains", "passive_dns", "data"):
                    value = data.get(key)
                    if isinstance(value, list):
                        entries.extend(value)
            for entry in entries:
                for name in _entry_hostnames(entry):
                    prefix = _subdomain_prefix(name, self.domain)
                    if prefix:
                        subs.append(prefix)
        except Exception:
            subs.extend(re.findall(rf"([a-zA-Z0-9_\-]+)\.{re.escape(self.domain)}", response))
        return subs

    async def _passive_enum(self) -> list[str]:
        loop = asyncio.get_event_loop()
        subs: list[str] = []
        with BoundedExecutor(max_workers=max(1, len(_PASSIVE_SUBDOMAIN_SOURCES))) as ex:
            responses = await asyncio.gather(
                *[loop.run_in_executor(ex, _fetch_url, u.format(domain=self.domain))
                  for u in _PASSIVE_SUBDOMAIN_SOURCES],
                return_exceptions=True,
            )
        for resp in responses:
            if isinstance(resp, str):
                subs.extend(self._parse_passive(resp))
        return list(set(subs))

    def _wildcard_ip(self) -> Optional[str]:
        """Answer for a name that cannot exist, or None if there is no wildcard."""
        try:
            return socket.gethostbyname(f"nonexistent-{int(time.time())}.{self.domain}")
        except socket.gaierror:
            return None

    async def scan(self) -> list[OriginResult]:
        passive  = await self._passive_enum()
        all_subs = list(set(_SUBDOMAIN_WORDLIST + passive))
        loop     = asyncio.get_event_loop()
        wildcard = await loop.run_in_executor(None, self._wildcard_ip)
        with BoundedExecutor(max_workers=100) as ex:
            resolved = await asyncio.gather(
                *[loop.run_in_executor(ex, self._resolve, s) for s in all_subs],
                return_exceptions=True,
            )
        # With a wildcard record every wordlist entry resolves to the same
        # address; that says nothing about an origin.
        return [
            r for r in resolved
            if isinstance(r, OriginResult) and r.ip != wildcard
        ]


class DNSMisconfigurationScanner:
    RECORD_TYPES = ["A", "AAAA", "MX", "TXT", "NS", "SOA", "CAA", "SRV"]

    def __init__(self, domain: str):
        self.domain   = domain
        self.resolver = dns.resolver.Resolver()
        self.resolver.timeout  = 5
        self.resolver.lifetime = 10

    def _query_record(self, record_type: str) -> list[str]:
        ips: list[str] = []
        targets = [self.domain]
        if record_type == "DMARC":
            targets = [f"_dmarc.{self.domain}"]
        elif record_type == "SRV":
            targets = [f"_http._tcp.{self.domain}", f"_https._tcp.{self.domain}",
                       f"_ftp._tcp.{self.domain}"]
        for target in targets:
            try:
                rt = "TXT" if record_type in ("SPF", "DMARC") else record_type
                for rdata in self.resolver.resolve(target, rt):
                    text = rdata.to_text()
                    ips.extend(_extract_ips(text))
                    if record_type in ("MX", "NS", "SRV"):
                        for part in text.split():
                            try:
                                resolved_ip = socket.gethostbyname(part.rstrip("."))
                                if not _is_private_ip(resolved_ip):
                                    ips.append(resolved_ip)
                            except socket.gaierror:
                                pass
            except Exception:
                pass
        return list(set(ips))

    def _check_zone_transfer(self) -> list[str]:
        ips: list[str] = []
        try:
            for ns in self.resolver.resolve(self.domain, "NS"):
                try:
                    # dns.query.xfr takes an address; a hostname raised
                    # ValueError, swallowed below, so this source never fired.
                    ns_ip = socket.gethostbyname(str(ns.target).rstrip("."))
                    if _is_private_ip(ns_ip):
                        continue
                    zone = dns.zone.from_xfr(
                        dns.query.xfr(ns_ip, self.domain, timeout=5)
                    )
                    for _, node in zone.nodes.items():
                        for rdataset in node.rdatasets:
                            for rdata in rdataset:
                                ips.extend(_extract_ips(rdata.to_text()))
                except Exception:
                    pass
        except Exception:
            pass
        return ips

    def _check_wildcard_dns(self) -> list[str]:
        try:
            ip = socket.gethostbyname(f"nonexistent-{int(time.time())}.{self.domain}")
            return [ip] if not _is_private_ip(ip) else []
        except socket.gaierror:
            return []

    async def scan(self) -> list[OriginResult]:
        loop      = asyncio.get_event_loop()
        results: list[OriginResult] = []
        all_types = self.RECORD_TYPES + ["DMARC", "SPF"]

        with BoundedExecutor(max_workers=len(all_types) + 2) as ex:
            all_results = await asyncio.gather(
                *[loop.run_in_executor(ex, self._query_record, rt) for rt in all_types],
                loop.run_in_executor(ex, self._check_zone_transfer),
                loop.run_in_executor(ex, self._check_wildcard_dns),
                return_exceptions=True,
            )

        for i, ip_list in enumerate(all_results):
            if not isinstance(ip_list, list):
                continue
            if i < len(all_types):
                source     = f"dns_record:{all_types[i]}"
                confidence = ConfidenceLevel.MEDIUM.value
            elif i == len(all_types):
                source     = "dns_misconfiguration:zone_transfer"
                confidence = ConfidenceLevel.CRITICAL.value - 0.05
            else:
                source     = "dns_misconfiguration:wildcard"
                confidence = ConfidenceLevel.MEDIUM.value - 0.1

            for ip in ip_list:
                is_waf, _ = _is_waf_ip(ip)
                if not is_waf and not _is_private_ip(ip):
                    results.append(OriginResult(
                        ip=ip, source=source, confidence=confidence,
                        details={"method": source},
                    ))
        return results


class CloudProviderLeakScanner:
    def __init__(self, domain: str):
        self.domain   = domain
        self.resolver = dns.resolver.Resolver()

    def _follow_cname_chain(self, hostname: str, depth: int = 0) -> list[OriginResult]:
        if depth > 10:
            return []
        results: list[OriginResult] = []
        try:
            for rdata in self.resolver.resolve(hostname, "CNAME"):
                cname = str(rdata.target).rstrip(".")
                for provider, patterns in _CLOUD_ASN_PATTERNS.items():
                    for pat in patterns:
                        if pat in cname:
                            try:
                                ip = socket.gethostbyname(cname)
                                is_waf, _ = _is_waf_ip(ip)
                                if not is_waf and not _is_private_ip(ip):
                                    results.append(OriginResult(
                                        ip=ip,
                                        source=f"cloud_leak:cname:{provider}",
                                        confidence=ConfidenceLevel.HIGH.value,
                                        details={"cname": cname, "provider": provider,
                                                 "method": "cname_chain", "depth": depth},
                                    ))
                            except socket.gaierror:
                                pass
                results.extend(self._follow_cname_chain(cname, depth + 1))
        except Exception:
            pass
        return results

    def _check_txt_spf_includes(self) -> list[OriginResult]:
        results: list[OriginResult] = []
        try:
            for rdata in self.resolver.resolve(self.domain, "TXT"):
                txt = rdata.to_text()
                if "spf" in txt.lower() or "include" in txt.lower():
                    for inc in re.findall(r"include:([^\s]+)", txt):
                        try:
                            ip = socket.gethostbyname(inc)
                            is_waf, _ = _is_waf_ip(ip)
                            if not is_waf and not _is_private_ip(ip):
                                results.append(OriginResult(
                                    ip=ip,
                                    source="cloud_leak:spf_include",
                                    confidence=ConfidenceLevel.MEDIUM.value + 0.05,
                                    details={"include": inc, "method": "spf_include_resolution"},
                                ))
                        except socket.gaierror:
                            pass
        except Exception:
            pass
        return results

    async def scan(self) -> list[OriginResult]:
        loop    = asyncio.get_event_loop()
        results: list[OriginResult] = []
        with BoundedExecutor(max_workers=2) as ex:
            all_results = await asyncio.gather(
                loop.run_in_executor(ex, self._follow_cname_chain, self.domain),
                loop.run_in_executor(ex, self._check_txt_spf_includes),
                return_exceptions=True,
            )
        for r in all_results:
            if isinstance(r, list):
                results.extend(r)
        return results


class GitHubLeakScanner:
    def __init__(self, domain: str):
        self.domain = domain

    def _extract_from_code(self, text: str) -> list[str]:
        ips: list[str] = []
        for pat in _CODE_LEAK_PATTERNS:
            ips.extend(re.findall(pat, text, re.IGNORECASE | re.MULTILINE))
        ips.extend(_extract_ips(text))
        return list(set(ips))

    async def scan(self) -> list[OriginResult]:
        loop    = asyncio.get_event_loop()
        results: list[OriginResult] = []
        with BoundedExecutor(max_workers=max(1, len(_CODE_SEARCH_SOURCES))) as ex:
            responses = await asyncio.gather(
                *[loop.run_in_executor(ex, _fetch_url, u.format(domain=self.domain))
                  for u in _CODE_SEARCH_SOURCES],
                return_exceptions=True,
            )
        for i, resp in enumerate(responses):
            if not isinstance(resp, str):
                continue
            for ip in self._extract_from_code(resp):
                try:
                    ipaddress.ip_address(ip)  # ValueError: not an address
                    is_waf, _ = _is_waf_ip(ip)
                    if not _is_private_ip(ip) and not is_waf:
                        results.append(OriginResult(
                            ip=ip,
                            source="github_leak:code_search",
                            confidence=ConfidenceLevel.HIGH.value - 0.08,
                            details={"method": "code_search",
                                     "source_url": _CODE_SEARCH_SOURCES[i]},
                        ))
                except ValueError:
                    pass
        return results


class HTTPHeaderLeakScanner:
    def __init__(self, domain: str):
        self.domain = domain

    def _probe_path(self, path: str) -> list[str]:
        ips: list[str] = []
        try:
            conn = http.client.HTTPSConnection(self.domain, timeout=5)
            conn.request("GET", path, headers={"Host": self.domain, "User-Agent": "Mozilla/5.0"})
            resp = conn.getresponse()
            for hdr in _HTTP_LEAK_HEADERS:
                val = resp.getheader(hdr, "")
                if val:
                    ips.extend(_extract_ips(val))
                    for h in re.findall(r"([a-zA-Z0-9\-\.]+\.[a-zA-Z]{2,})", val):
                        try:
                            resolved = socket.gethostbyname(h)
                            if not _is_private_ip(resolved):
                                ips.append(resolved)
                        except socket.gaierror:
                            pass
        except Exception:
            pass
        return list(set(ips))

    async def scan(self) -> list[OriginResult]:
        loop    = asyncio.get_event_loop()
        results: list[OriginResult] = []
        with BoundedExecutor(max_workers=max(1, len(_HTTP_PROBE_PATHS))) as ex:
            all_results = await asyncio.gather(
                *[loop.run_in_executor(ex, self._probe_path, p) for p in _HTTP_PROBE_PATHS],
                return_exceptions=True,
            )
        for i, ip_list in enumerate(all_results):
            if not isinstance(ip_list, list):
                continue
            for ip in ip_list:
                is_waf, _ = _is_waf_ip(ip)
                if not is_waf and not _is_private_ip(ip):
                    results.append(OriginResult(
                        ip=ip,
                        source=f"http_header_leak:{_HTTP_PROBE_PATHS[i]}",
                        confidence=ConfidenceLevel.HIGH.value,
                        details={"method": "header_leak", "path": _HTTP_PROBE_PATHS[i]},
                    ))
        return results


class FaviconHashScanner:
    _SHODAN_FREE  = "https://www.shodan.io/search?query=http.favicon.hash:{hash}"
    _SHODAN_API   = "https://api.shodan.io/shodan/host/search?key={key}&query=http.favicon.hash:{hash}"
    _FAVICON_PATHS = ["/favicon.ico", "/favicon.png", "/apple-touch-icon.png"]

    def __init__(self, domain: str):
        self.domain = domain

    def _fetch_favicon(self, path: str) -> Optional[bytes]:
        try:
            req = Request(
                f"https://{self.domain}{path}",
                headers={"User-Agent": "Mozilla/5.0"},
            )
            with urlopen(req, timeout=5) as resp:
                return resp.read()
        except Exception:
            return None

    @staticmethod
    def _mmh3_hash(data: bytes) -> int:
        h, length = 0, len(data)
        nblocks = length // 4
        for block in range(nblocks):
            k = struct.unpack_from("<I", data, block * 4)[0]
            k = ((k * 0xCC9E2D51) & 0xFFFFFFFF)
            k = (((k << 15) | (k >> 17)) & 0xFFFFFFFF)
            k = ((k * 0x1B873593) & 0xFFFFFFFF)
            h ^= k
            h = (((h << 13) | (h >> 19)) & 0xFFFFFFFF)
            h = ((h * 5 + 0xE6546B64) & 0xFFFFFFFF)
        tail_idx = nblocks * 4
        k, tail = 0, length & 3
        if tail >= 3:
            k ^= data[tail_idx + 2] << 16
        if tail >= 2:
            k ^= data[tail_idx + 1] << 8
        if tail >= 1:
            k ^= data[tail_idx]
            k = ((k * 0xCC9E2D51) & 0xFFFFFFFF)
            k = (((k << 15) | (k >> 17)) & 0xFFFFFFFF)
            k = ((k * 0x1B873593) & 0xFFFFFFFF)
            h ^= k
        h ^= length
        h ^= h >> 16
        h = ((h * 0x85EBCA6B) & 0xFFFFFFFF)
        h ^= h >> 13
        h = ((h * 0xC2B2AE35) & 0xFFFFFFFF)
        h ^= h >> 16
        return h if h <= 0x7FFFFFFF else h - 0x100000000

    def _search_shodan(self, fhash: int) -> list[str]:
        if SHODAN_API_KEY:
            url  = self._SHODAN_API.format(key=SHODAN_API_KEY, hash=fhash)
            resp = _fetch_url(url, timeout=10)
            if resp:
                try:
                    data = json.loads(resp)
                    return [m.get("ip_str", "") for m in data.get("matches", []) if m.get("ip_str")]
                except Exception:
                    pass
        resp = _fetch_url(self._SHODAN_FREE.format(hash=fhash), timeout=10)
        return _extract_ips(resp) if resp else []

    async def scan(self) -> list[OriginResult]:
        loop    = asyncio.get_event_loop()
        results: list[OriginResult] = []
        with BoundedExecutor(max_workers=len(self._FAVICON_PATHS)) as ex:
            favicons = await asyncio.gather(
                *[loop.run_in_executor(ex, self._fetch_favicon, p)
                  for p in self._FAVICON_PATHS],
                return_exceptions=True,
            )
        for i, fdata in enumerate(favicons):
            if not isinstance(fdata, bytes) or not fdata:
                continue
            b64   = base64.encodebytes(fdata).decode()
            fhash = self._mmh3_hash(b64.encode())
            ips   = await loop.run_in_executor(None, self._search_shodan, fhash)
            for ip in ips:
                is_waf, _ = _is_waf_ip(ip)
                if not is_waf and not _is_private_ip(ip):
                    conf = (ConfidenceLevel.HIGH.value + 0.1
                            if SHODAN_API_KEY
                            else ConfidenceLevel.HIGH.value + 0.05)
                    results.append(OriginResult(
                        ip=ip,
                        source="favicon_hash:shodan_api" if SHODAN_API_KEY else "favicon_hash:shodan",
                        confidence=conf,
                        details={"method": "favicon_hash", "hash": fhash,
                                 "favicon_path": self._FAVICON_PATHS[i],
                                 "api_used": bool(SHODAN_API_KEY)},
                    ))
        return results


class CensysScanner:
    _API_URL = "https://search.censys.io/api/v2/hosts/search"

    def __init__(self, domain: str):
        self.domain = domain

    async def scan(self) -> list[OriginResult]:
        if not (CENSYS_API_ID and CENSYS_API_SECRET):
            return []
        loop    = asyncio.get_event_loop()
        results: list[OriginResult] = []

        def _query() -> Optional[str]:
            return _fetch_url(
                f"{self._API_URL}?q={self.domain}&per_page=100",
                timeout=15,
                auth=(CENSYS_API_ID, CENSYS_API_SECRET),
            )

        resp = await loop.run_in_executor(None, _query)
        if not resp:
            return results
        try:
            data = json.loads(resp)
            for hit in data.get("result", {}).get("hits", []):
                ip = hit.get("ip", "")
                if not ip:
                    continue
                is_waf, _ = _is_waf_ip(ip)
                if not is_waf and not _is_private_ip(ip):
                    names = hit.get("dns", {}).get("reverse_dns", {}).get("names", [])
                    results.append(OriginResult(
                        ip=ip,
                        source="censys:api",
                        confidence=ConfidenceLevel.HIGH.value + 0.05,
                        details={"method": "censys_api", "hostnames": names},
                        hostnames=names,
                    ))
        except Exception:
            pass
        return results


class ASNRangeScanner:
    _BGPVIEW = "https://api.bgpview.io/asn/{asn}/prefixes"

    def __init__(self, domain: str):
        self.domain = domain

    def _get_asn(self) -> Optional[str]:
        try:
            ip   = socket.gethostbyname(self.domain)
            data = _fetch_url(f"https://ipinfo.io/{ip}/json", timeout=5)
            if data:
                return json.loads(data).get("org", "").split(" ")[0] or None
        except Exception:
            pass
        return None

    def _get_asn_prefixes(self, asn: str) -> list[str]:
        data = _fetch_url(self._BGPVIEW.format(asn=asn.lstrip("ASas")), timeout=8)
        if data:
            try:
                return [e.get("prefix", "")
                        for e in json.loads(data).get("data", {}).get("ipv4_prefixes", [])]
            except Exception:
                pass
        return []

    def _scan_prefix(self, prefix: str) -> list[str]:
        ips: list[str] = []
        try:
            net = ipaddress.ip_network(prefix, strict=False)
            if net.num_addresses > 65536 or _is_private_ip(str(net.network_address)):
                return ips
            for addr in net.hosts():
                try:
                    socket.create_connection((str(addr), 443), timeout=1).close()
                    ips.append(str(addr))
                except Exception:
                    pass
        except Exception:
            pass
        return ips

    async def scan(self) -> list[OriginResult]:
        loop     = asyncio.get_event_loop()
        results: list[OriginResult] = []
        asn      = await loop.run_in_executor(None, self._get_asn)
        if not asn:
            return results
        prefixes = await loop.run_in_executor(None, self._get_asn_prefixes, asn)
        small    = [p for p in prefixes if "/" in p and int(p.split("/")[1]) >= 24]
        with BoundedExecutor(max_workers=10) as ex:
            all_ips = await asyncio.gather(
                *[loop.run_in_executor(ex, self._scan_prefix, p) for p in small[:20]],
                return_exceptions=True,
            )
        for ip_list in all_ips:
            if not isinstance(ip_list, list):
                continue
            for ip in ip_list:
                is_waf, _ = _is_waf_ip(ip)
                if not is_waf and not _is_private_ip(ip):
                    results.append(OriginResult(
                        ip=ip,
                        source=f"asn_range:{asn}",
                        confidence=ConfidenceLevel.MEDIUM.value,
                        details={"method": "asn_prefix_scan", "asn": asn},
                    ))
        return results


class CrossSourceCorrelator:
    def __init__(self, verifier: OriginVerifier, min_sources: int = 2):
        self._verifier    = verifier
        self._min_sources = min_sources
        self._seen: Dict[str, set] = defaultdict(set)
        self._verified: set = set()
        self._lock = asyncio.Lock()

    async def feed(self, results: list[OriginResult], report: ReconReport) -> list[OriginResult]:
        newly_verified: list[OriginResult] = []
        async with self._lock:
            for r in results:
                # Distinct source families, not result rows: one scanner
                # emitting ten rows is still one source.
                self._seen[r.ip].add(r.source.split(":")[0])
                report.add(r)

            for ip, families in self._seen.items():
                if len(families) >= self._min_sources and ip not in self._verified:
                    candidate = next(
                        (c for c in report.origin_candidates if c.ip == ip and not c.has_evidence),
                        None,
                    )
                    if candidate:
                        self._verified.add(ip)
                        newly_verified.append(candidate)

        if newly_verified:
            loop = asyncio.get_event_loop()
            with BoundedExecutor(max_workers=min(10, len(newly_verified))) as ex:
                verify_results = await asyncio.gather(
                    *[loop.run_in_executor(ex, self._verifier.verify, c.ip)
                      for c in newly_verified],
                    return_exceptions=True,
                )
            async with self._lock:
                for i, vr in enumerate(verify_results):
                    if not isinstance(vr, tuple):
                        continue
                    ok, cert_ok, http_ok = vr
                    c = newly_verified[i]
                    c.record_verification(cert_ok, http_ok)
                    if cert_ok:
                        # Only a certificate match is evidence; HTTP
                        # reachability alone earns no confidence.
                        bonus = 0.15
                        cross_bonus     = min(len(self._seen[c.ip]) * 0.05, 0.20)
                        c.confidence    = min(c.confidence + bonus + cross_bonus, 1.0)
                    report._update_best()

        return newly_verified


class OriginServerIPHunter:
    def __init__(
        self,
        domain: str,
        verify: bool = True,
        enrich: bool = True,
        extra_waf_ranges: Optional[list[str]] = None,
        manual_ip: Optional[str] = None,
        scanner_concurrency: int = 4,
        scanner_timeout: float = 90.0,
        progress_callback: Optional[Callable[[dict], None]] = None,
    ):
        self.domain            = domain.lower().strip()
        self._verify           = verify
        self._enrich           = enrich
        self._extra_waf_ranges = extra_waf_ranges or []
        self._manual_ip        = manual_ip
        self._scanner_concurrency = max(1, scanner_concurrency)
        self._scanner_timeout = max(5.0, scanner_timeout)
        # Called as each scanner settles. A hunt runs ten scanners with a 90s
        # default timeout each, so a caller with no progress signal cannot
        # tell a slow run from a hung one.
        self._progress_callback = progress_callback
        self._scanners_done     = 0
        self._report           = ReconReport(target=self.domain)
        self._verifier         = OriginVerifier(self.domain)
        self._enricher         = IPEnricher()
        self._waf_resolver     = _WAFVendorResolver(self.domain)
        self._correlator       = CrossSourceCorrelator(self._verifier, min_sources=2)
        self._scanners = [
            DNSHistoryScanner(self.domain),
            SSLCertificateScanner(self.domain),
            SubdomainEnumerator(self.domain),
            DNSMisconfigurationScanner(self.domain),
            CloudProviderLeakScanner(self.domain),
            GitHubLeakScanner(self.domain),
            HTTPHeaderLeakScanner(self.domain),
            FaviconHashScanner(self.domain),
            ASNRangeScanner(self.domain),
            CensysScanner(self.domain),
        ]

    @property
    def scanners_total(self) -> int:
        return len(self._scanners)

    @property
    def scanners_done(self) -> int:
        return self._scanners_done

    @property
    def live_report(self) -> "ReconReport":
        """The report as it stands, readable while scanners are still running.

        Candidates are correlated into it as each scanner settles, so a
        partial read is meaningful rather than empty.
        """
        return self._report

    def _note_progress(self, payload: dict) -> None:
        if self._progress_callback is None:
            return
        try:
            self._progress_callback(payload)
        except Exception:
            # A broken or disconnected progress consumer must not abort a
            # hunt that is otherwise working.
            pass

    async def hunt(self) -> ReconReport:
        start = time.monotonic()
        loop  = asyncio.get_event_loop()

        if self._manual_ip:
            result = OriginResult(
                ip=self._manual_ip,
                source="manual:--server-ip",
                confidence=ConfidenceLevel.CRITICAL.value,
                details={"method": "manual"},
            )
            if self._verify:
                ok, cert_ok, http_ok = await loop.run_in_executor(
                    None, self._verifier.verify, self._manual_ip
                )
                result.record_verification(cert_ok, http_ok)
                if cert_ok:
                    result.confidence = min(result.confidence + 0.05, 1.0)
            if self._enrich:
                await loop.run_in_executor(None, self._enricher.enrich, result)
            self._report.add(result)
            self._report.verified_ips          = [self._manual_ip] if result.verified else []
            self._report.total_sources_checked = 0
            self._report.duration              = time.monotonic() - start
            return self._report

        vendor, names = await loop.run_in_executor(None, self._waf_resolver.detect)
        self._report.waf_vendor = vendor
        self._report.waf_names  = names

        sem = asyncio.Semaphore(self._scanner_concurrency)

        total = len(self._scanners)

        async def run_scanner(scanner):
            name = type(scanner).__name__
            outcome, found = "ok", 0
            try:
                async with sem:
                    results = await asyncio.wait_for(
                        scanner.scan(),
                        timeout=self._scanner_timeout,
                    )
                results = [
                    r for r in (results or [])
                    if not _is_waf_ip(r.ip, self._extra_waf_ranges)[0]
                ]
                found = len(results)
                await self._correlator.feed(results, self._report)
            except asyncio.TimeoutError:
                outcome = "timeout"
            except Exception:
                outcome = "error"
            abandoned = BoundedExecutor.abandoned_workers()
            # Progress is reported for every outcome, not just success: a
            # scanner that timed out is exactly what a caller wants to see.
            self._scanners_done += 1
            self._note_progress(
                {
                    "scanner": name,
                    "outcome": outcome,
                    "results": found,
                    "abandoned_workers": abandoned,
                    "completed": self._scanners_done,
                    "total": total,
                }
            )

        await asyncio.gather(*[run_scanner(s) for s in self._scanners])

        candidates = self._report.origin_candidates

        if self._verify and candidates:
            unverified = [c for c in candidates if not c.has_evidence]
            if unverified:
                with BoundedExecutor(max_workers=20) as ex:
                    verify_results = await asyncio.gather(
                        *[loop.run_in_executor(ex, self._verifier.verify, c.ip)
                          for c in unverified],
                        return_exceptions=True,
                    )
                for i, vr in enumerate(verify_results):
                    if not isinstance(vr, tuple):
                        continue
                    ok, cert_ok, http_ok = vr
                    unverified[i].record_verification(cert_ok, http_ok)
                    if ok:
                        # Only a certificate match is evidence; HTTP
                        # reachability alone earns no confidence.
                        bonus = 0.15 if cert_ok else 0.0
                        unverified[i].confidence = min(
                            unverified[i].confidence + bonus, 1.0
                        )

        if self._enrich and candidates:
            with BoundedExecutor(max_workers=10) as ex:
                await asyncio.gather(
                    *[loop.run_in_executor(ex, self._enricher.enrich, c)
                      for c in candidates],
                    return_exceptions=True,
                )

        self._report.verified_ips          = [r.ip for r in candidates if r.verified]
        self._report.total_sources_checked = len(self._scanners)
        self._report.duration              = time.monotonic() - start
        self._report._update_best()
        return self._report

    @property
    def report(self) -> ReconReport:
        return self._report
