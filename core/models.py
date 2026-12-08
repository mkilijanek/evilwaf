from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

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


@dataclass
class AdvisorDecision:
    action: str = "forward"
    technique: str = ""
    delay: float = 0.0
    rotate_ip: bool = False
    reason: str = ""
    forward_response: bool = True
    next_protocol: Optional[str] = None
