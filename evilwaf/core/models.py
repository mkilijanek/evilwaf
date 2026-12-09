from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

REQUEST_ID_HEADER = "x-evilwaf-request-id"
"""Internal correlation header: kept on the captured record, never forwarded."""


@dataclass
class InterceptedRequest:
    method: str = "GET"
    url: str = ""
    path: str = ""
    host: str = ""
    port: int = 80
    headers: Dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    cookies: Dict[str, str] = field(default_factory=dict)
    query_params: Dict[str, object] = field(default_factory=dict)
    timestamp: float = 0.0
    source_pid: Optional[int] = None
    source_tool: Optional[str] = None
    is_tunnel: bool = False
    is_https: bool = False
    sni_hostname: Optional[str] = None
    tls_version: Optional[str] = None
    http_version: str = "1.1"
    raw_headers: List[Tuple[str, str]] = field(default_factory=list)
    body_truncated: bool = False


@dataclass
class InterceptedResponse:
    status_code: int = 0
    status_text: str = ""
    headers: Dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    cookies: Dict[str, str] = field(default_factory=dict)
    response_time: float = 0.0
    timestamp: float = 0.0
    is_https: bool = False
    tls_version: Optional[str] = None
    http_version: str = "1.1"
    raw_headers: List[Tuple[str, str]] = field(default_factory=list)
    transport_error: Optional[str] = None
    body_truncated: bool = False


def header_pairs(
    raw_headers: List[Tuple[str, str]], headers: Dict[str, str]
) -> List[Tuple[str, str]]:
    """Wire-order header pairs that keep repeated fields (e.g. Set-Cookie).

    ``headers`` is the lowercase dict view that callbacks may edit. A raw field
    is kept only while its dict value still matches what was received; an edited
    or removed name drops its raw copies, and names only present in the dict are
    appended.
    """
    current = {k.lower(): v for k, v in headers.items()}
    last: Dict[str, str] = {}
    for k, v in raw_headers:
        last[k.lower()] = v
    pairs: List[Tuple[str, str]] = []
    kept = set()
    for k, v in raw_headers:
        lk = k.lower()
        if lk in current and current[lk] == last[lk]:
            pairs.append((k, v))
            kept.add(lk)
    for k, v in headers.items():
        if k.lower() not in kept:
            pairs.append((k, v))
    return [(_wire_text(k), _wire_text(v)) for k, v in pairs]


def _wire_text(text: str) -> str:
    """Neutralise bytes that would end or split a header line on the wire.

    A bare LF/CR/NUL inside a value (reachable from HTTP/2, where such bytes
    are not framing) would otherwise let one field smuggle another.
    """
    if "\r" in text or "\n" in text or "\x00" in text:
        return text.replace("\r", " ").replace("\n", " ").replace("\x00", " ")
    return text


# Status codes that are evidence of an active block. 5xx is deliberately not
# here: it can be the origin failing, a CDN failing, or a block page, and the
# status alone cannot tell them apart.
WAF_BLOCK_STATUSES = frozenset({403, 406, 407, 409, 418, 429})
UNCERTAIN_STATUSES = frozenset({500, 502, 503, 504, 520, 521, 522, 523, 524, 525, 526})

OUTCOME_PASSED = "passed"
OUTCOME_BLOCKED = "blocked"
OUTCOME_UNCERTAIN = "uncertain"
OUTCOME_HTTP_ERROR = "http_error"
OUTCOME_TRANSPORT_ERROR = "transport_error"


def classify_outcome(response: "InterceptedResponse") -> str:
    """What a response is evidence of. Exactly one of:

    ``transport_error``  no HTTP response from the origin (connect/TLS/read
                         failure, or a status the proxy made up). Says nothing
                         about the WAF.
    ``passed``           2xx/3xx.
    ``blocked``          a status that signals an active block (403, 406, 407,
                         409, 418, 429).
    ``uncertain``        gateway or server errors (500, 502-504, 520-526): a
                         block, an origin failure and a CDN failure all look
                         alike, so none is claimed.
    ``http_error``       any other status (other 4xx, 1xx).
    """
    status = response.status_code
    if response.transport_error or status == 0:
        return OUTCOME_TRANSPORT_ERROR
    if 200 <= status < 400:
        return OUTCOME_PASSED
    if status in WAF_BLOCK_STATUSES:
        return OUTCOME_BLOCKED
    if status in UNCERTAIN_STATUSES:
        return OUTCOME_UNCERTAIN
    return OUTCOME_HTTP_ERROR


class AmbiguousFraming(ValueError):
    """The response's length headers cannot be reconciled into one framing."""


_HOP_BY_HOP = frozenset(
    {"transfer-encoding", "connection", "keep-alive", "content-length"}
)


def response_framing(
    status: int,
    method: str,
    body: bytes,
    pairs: List[Tuple[str, str]],
) -> Tuple[List[Tuple[str, str]], Optional[str], bool]:
    """Decide the one correct length framing for an outgoing HTTP/1.1 response.

    Returns ``(headers_without_framing, content_length_or_None, send_body)``.
    Upstream Content-Length / Transfer-Encoding / Connection are always
    dropped from ``headers_without_framing`` so the caller adds exactly one
    length itself.

    * 1xx and 204: no body and no length.
    * 304 and responses to HEAD: no body; a single valid upstream length is
      preserved because it describes the entity that was not sent.
    * everything else: ``len(body)``, including ``0``.

    Raises :class:`AmbiguousFraming` for conflicting or non-numeric
    Content-Length values, or Content-Length together with Transfer-Encoding.
    """
    lengths = {v.strip() for k, v in pairs if k.lower() == "content-length"}
    has_te = any(k.lower() == "transfer-encoding" for k, _ in pairs)
    if (
        (lengths and has_te)
        or len(lengths) > 1
        or any(not (v.isascii() and v.isdigit()) for v in lengths)
    ):
        raise AmbiguousFraming("conflicting or invalid length headers")
    kept = [(k, v) for k, v in pairs if k.lower() not in _HOP_BY_HOP]
    if 100 <= status < 200 or status == 204:
        return kept, None, False
    if status == 304 or method.upper() == "HEAD":
        return kept, (next(iter(lengths)) if lengths else None), False
    return kept, str(len(body)), True


# Operation states. A technique the engine merely selected is REQUESTED; it is
# VERIFIED only when this request produced evidence that it took effect.
OP_REQUESTED = "requested"
OP_ATTEMPTED = "attempted"
OP_FAILED = "failed"
OP_VERIFIED = "verified"


def operation_states(
    protocol: str,
    magic_state: Optional[Dict[str, Any]] = None,
    observed: bool = True,
) -> Dict[str, str]:
    """What was requested and what is actually evidenced for one request.

    ``protocol`` is the wire protocol used and counts as verified only when a
    response was ``observed``. TCP/TLS fingerprint profiles are chosen by
    ``Magic.apply`` but are not applied to the upstream socket, so they are
    only ever REQUESTED. A Tor rotation is verified by ``rotate_and_verify``
    (it proves the exit identity changed, not that this request used it).
    """
    ops: Dict[str, str] = {protocol: OP_VERIFIED if observed else OP_FAILED}
    state = magic_state if isinstance(magic_state, dict) else {}

    def section(name: str) -> Dict[str, Any]:
        value = state.get(name)
        return value if isinstance(value, dict) else {}

    if section("tcp").get("profile"):
        ops["tcp_fp"] = OP_REQUESTED
    if section("tls").get("identifier"):
        ops["tls_fp"] = OP_REQUESTED
    tor = section("tor")
    if "active" in tor:
        ops["tor_rotation"] = OP_VERIFIED if tor["active"] else OP_FAILED
    return ops


def verified_operations(ops: Dict[str, str]) -> str:
    return ",".join(n for n, s in ops.items() if s == OP_VERIFIED)


@dataclass
class ProxyRecord:
    request: InterceptedRequest = field(default_factory=InterceptedRequest)
    response: InterceptedResponse = field(default_factory=InterceptedResponse)
    technique_applied: str = ""
    passed: bool = False
    blocked: bool = False
    total_time: float = 0.0
    intercepted_https: bool = False
    decryption_successful: bool = False
    outcome: str = ""
    # name -> OP_* state. ``technique_applied`` lists only the verified ones.
    operations: Dict[str, str] = field(default_factory=dict)


@dataclass
class AdvisorDecision:
    action: str = "forward"
    technique: str = ""
    delay: float = 0.0
    rotate_ip: bool = False
    reason: str = ""
    forward_response: bool = True
    next_protocol: Optional[str] = None
