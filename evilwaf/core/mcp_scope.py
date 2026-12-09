"""Authorization scope enforcement for the EvilWAF MCP server.

EvilWAF drives active traffic at a target. When it is exposed over MCP the
caller is a model, so "only test what you are authorized to test" cannot rely
on operator discipline at the command line. Every MCP tool that touches the
network resolves its target through :class:`TargetScope` first, and the scope
is empty unless the operator supplies one explicitly.
"""

from __future__ import annotations

import ipaddress
import os
from typing import Dict, Iterable, List, Optional, Tuple, Union
from urllib.parse import urlparse

SCOPE_ENV_VAR = "EVILWAF_MCP_ALLOWED_TARGETS"
SCOPE_FILE_ENV_VAR = "EVILWAF_MCP_SCOPE_FILE"


class ScopeError(Exception):
    """Raised when a requested target is outside the authorized scope."""


def _normalize_host(value: str) -> str:
    return value.strip().strip(".").lower()


def extract_host(target: str) -> str:
    """Return the bare hostname/IP for a URL, ``host:port`` pair or hostname.

    Raises:
        ScopeError: if no host can be determined.
    """
    raw = (target or "").strip()
    if not raw:
        raise ScopeError("empty target")
    # urlparse and urllib3 disagree on "\\" and control characters in the
    # authority, so a target can be authorised as one host and fetched as
    # another ("http://169.254.169.254\\@ok.com/").
    if "\\" in raw or any(ord(c) < 0x21 or ord(c) == 0x7F for c in raw):
        raise ScopeError(f"target {target!r} contains a backslash or control character")

    # A bare IPv6 literal is not valid URL authority syntax: urlparse reads
    # "fd00::1" as host "fd00" port ":1", which would silently compare a
    # truncated address against the scope. Recognise it before parsing.
    if "//" not in raw and "[" not in raw:
        try:
            return _normalize_host(str(ipaddress.ip_address(raw)))
        except ValueError:
            pass

    candidate = raw if "//" in raw else f"//{raw}"
    try:
        parsed = urlparse(candidate)
        host = parsed.hostname or ""
    except ValueError as exc:
        # e.g. a netloc that is not NFKC-stable.
        raise ScopeError(f"target {target!r} is not a valid URL: {exc}") from exc
    if not host:
        raise ScopeError(f"could not determine host from target {target!r}")
    return _normalize_host(host)


class TargetScope:
    """An explicit allowlist of hosts, domain suffixes and CIDR ranges.

    Entry forms:
        ``example.com``      exact host match
        ``*.example.com``    any subdomain of ``example.com`` (not the apex)
        ``.example.com``     ``example.com`` and any subdomain of it
        ``10.0.0.0/8``       any IP inside the network
        ``127.0.0.1``        exact IP match
    """

    def __init__(self, entries: Optional[Iterable[str]] = None):
        self._hosts: set[str] = set()
        self._suffixes: set[str] = set()
        self._networks: List[Union[ipaddress.IPv4Network, ipaddress.IPv6Network]] = []
        self._raw: List[str] = []
        for entry in entries or ():
            self._add(entry)

    def _add(self, entry: str) -> None:
        item = (entry or "").strip()
        if not item or item.startswith("#"):
            return
        self._raw.append(item)

        if "/" in item:
            try:
                self._networks.append(ipaddress.ip_network(item, strict=False))
                return
            except ValueError as exc:
                raise ScopeError(
                    f"invalid CIDR in scope entry {item!r}: {exc}"
                ) from exc

        if item.startswith("*."):
            self._suffixes.add(_normalize_host(item[2:]))
            return
        if item.startswith("."):
            suffix = _normalize_host(item[1:])
            self._suffixes.add(suffix)
            self._hosts.add(suffix)
            return

        host = _normalize_host(item)
        try:
            self._networks.append(ipaddress.ip_network(host, strict=False))
        except ValueError:
            self._hosts.add(host)

    @property
    def entries(self) -> List[str]:
        return list(self._raw)

    def is_empty(self) -> bool:
        return not (self._hosts or self._suffixes or self._networks)

    def permits(self, target: str) -> Tuple[bool, str]:
        """Return ``(allowed, reason)`` for a target URL, host or ``host:port``."""
        if self.is_empty():
            return False, (
                "no authorization scope configured; set "
                f"{SCOPE_ENV_VAR} or {SCOPE_FILE_ENV_VAR} to the hosts you are "
                "explicitly authorized to test"
            )

        host = extract_host(target)

        if host in self._hosts:
            return True, f"host {host} is in scope"

        for suffix in self._suffixes:
            if host.endswith(f".{suffix}"):
                return True, f"host {host} matches scope suffix *.{suffix}"

        if self._networks:
            try:
                addr = ipaddress.ip_address(host)
            except ValueError:
                addr = None
            if addr is not None:
                for net in self._networks:
                    if addr.version == net.version and addr in net:
                        return True, f"address {host} is inside scope range {net}"

        return False, (
            f"host {host} is not in the authorized scope "
            f"({', '.join(sorted(self._raw))})"
        )

    def require(self, target: str) -> str:
        """Return the in-scope host, or raise :class:`ScopeError`."""
        allowed, reason = self.permits(target)
        if not allowed:
            raise ScopeError(reason)
        return extract_host(target)


def _split_entries(blob: str) -> List[str]:
    out: List[str] = []
    for chunk in blob.replace("\n", ",").split(","):
        item = chunk.strip()
        if item and not item.startswith("#"):
            out.append(item)
    return out


def load_scope_from_env(env: Optional[Dict[str, str]] = None) -> TargetScope:
    """Build a :class:`TargetScope` from the environment.

    ``EVILWAF_MCP_ALLOWED_TARGETS`` holds a comma-separated list.
    ``EVILWAF_MCP_SCOPE_FILE`` points at a newline-separated file.
    Both may be set; entries are merged.
    """
    source = os.environ if env is None else env
    entries: List[str] = []

    inline = source.get(SCOPE_ENV_VAR, "")
    if inline:
        entries.extend(_split_entries(inline))

    path = source.get(SCOPE_FILE_ENV_VAR, "")
    if path:
        try:
            with open(path, "r", encoding="utf-8") as fh:
                entries.extend(_split_entries(fh.read()))
        except OSError as exc:
            raise ScopeError(f"cannot read scope file {path!r}: {exc}") from exc

    return TargetScope(entries)
