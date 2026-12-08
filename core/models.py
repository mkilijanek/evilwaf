from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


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
    return pairs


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


@dataclass
class AdvisorDecision:
    action: str = "forward"
    technique: str = ""
    delay: float = 0.0
    rotate_ip: bool = False
    reason: str = ""
    forward_response: bool = True
    next_protocol: Optional[str] = None
