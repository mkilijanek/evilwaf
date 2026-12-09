"""Central, fail-closed destination policy for outbound traffic.

``evilwaf.core.mcp_scope.TargetScope`` answers "is this *name* authorized?". That is
not enough on its own: a name can resolve to an internal address (DNS
rebinding, SSRF), a redirect can send the client somewhere else, and the
proxy engine connects on its own without going through the MCP tools.

:class:`DestinationPolicy` is the one place those checks live. It is used by
the MCP tools (including every redirect hop) and by the interceptor's upstream
connections, so both enforce the same rules:

* the destination host must be in scope;
* the port must be valid (and inside ``allowed_ports`` when one is set);
* every address the name resolves to must be globally routable, unless that
  exact address is itself in scope. Resolution failure denies;
* connections are made to the vetted address, not re-resolved afterwards.

When traffic goes through an upstream proxy or Tor the proxy resolves the
name, so only the name and port can be checked there.
"""

from __future__ import annotations

import ipaddress
import socket
import time
from typing import Any, Callable, Iterable, List, Optional, Set
from urllib.parse import urljoin, urlparse

from evilwaf.core.mcp_scope import ScopeError, TargetScope, extract_host

REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
DEFAULT_MAX_REDIRECTS = 5

Resolver = Callable[..., Any]


class DestinationDenied(Exception):
    """Raised when a destination is outside the authorized policy."""


def _is_global(addr: Any) -> bool:
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        addr = mapped
    return bool(addr.is_global) and not addr.is_multicast


class DestinationPolicy:
    def __init__(
        self,
        scope: TargetScope,
        resolver: Optional[Resolver] = None,
        allowed_ports: Optional[Iterable[int]] = None,
    ):
        self._scope = scope
        self._resolver = resolver or socket.getaddrinfo
        self._allowed_ports: Optional[Set[int]] = (
            set(allowed_ports) if allowed_ports is not None else None
        )

    @property
    def scope(self) -> TargetScope:
        return self._scope

    def _resolve(self, host: str, port: int) -> List[str]:
        try:
            infos = self._resolver(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise DestinationDenied(f"cannot resolve {host!r}: {exc}") from exc
        addrs: List[str] = []
        for info in infos:
            ip = str(info[4][0]).split("%", 1)[0]
            if ip not in addrs:
                addrs.append(ip)
        if not addrs:
            raise DestinationDenied(f"{host!r} resolved to no addresses")
        return addrs

    def check(self, host: str, port: int, *, resolve: bool = True) -> List[str]:
        """Authorize ``host:port``; return the vetted addresses to connect to.

        With ``resolve=False`` (an upstream proxy resolves the name) only the
        name and port are checked and the list is empty.
        """
        if not isinstance(port, int) or not 1 <= port <= 65535:
            raise DestinationDenied(f"invalid port {port!r}")
        if self._allowed_ports is not None and port not in self._allowed_ports:
            raise DestinationDenied(f"port {port} is not an allowed port")
        try:
            name = self._scope.require(host)
        except ScopeError as exc:
            raise DestinationDenied(str(exc)) from exc
        if not resolve:
            return []

        try:
            ipaddress.ip_address(name)
            candidates = [name]
        except ValueError:
            candidates = self._resolve(name, port)

        for ip in candidates:
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError as exc:
                raise DestinationDenied(f"bad address {ip!r} for {host!r}") from exc
            if _is_global(addr):
                continue
            allowed, _ = self._scope.permits(ip)
            if not allowed:
                raise DestinationDenied(
                    f"{host!r} resolves to non-public address {ip}, which is not "
                    "itself in the authorized scope"
                )
        return candidates

    def check_url(self, url: str, *, resolve: bool = True) -> List[str]:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            raise DestinationDenied(f"scheme {parsed.scheme!r} is not allowed")
        try:
            host = extract_host(url)
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except (ScopeError, ValueError) as exc:
            raise DestinationDenied(f"bad destination {url!r}: {exc}") from exc
        from urllib3.util import parse_url

        fetched = (parse_url(url).host or "").strip("[]").strip(".").lower()
        if fetched != host:
            raise DestinationDenied(
                f"{url!r} is authorised as {host!r} but would be fetched as {fetched!r}"
            )
        return self.check(host, port, resolve=resolve)

    def create_connection(
        self, host: str, port: int, timeout: float, *, proxied: bool = False
    ) -> socket.socket:
        """Direct, policy-checked TCP connection pinned to the vetted address."""
        addrs = self.check(host, port, resolve=not proxied)
        if not addrs:
            raise ValueError(
                "no vetted address to connect to (proxied lookups have none)"
            )
        # Every vetted address in resolver order, inside one overall deadline: a
        # host whose first record (often an unreachable AAAA) is dead must not
        # fail when a later one works, nor multiply the caller's timeout.
        deadline = time.monotonic() + timeout
        last: Optional[OSError] = None
        for addr in addrs:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                sock = socket.create_connection((addr, port), timeout=remaining)
            except OSError as exc:
                last = exc
                continue
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            return sock
        raise (
            last
            if last is not None
            else TimeoutError(
                f"connecting to {host}:{port} timed out after {timeout:g}s"
            )
        )

    def follow_redirects(
        self,
        get: Callable[..., Any],
        url: str,
        *,
        timeout: float = 10,
        max_redirects: int = DEFAULT_MAX_REDIRECTS,
    ) -> Any:
        """GET ``url``, authorizing it and every redirect hop *before* connecting.

        ``get`` is called with ``allow_redirects=False`` so no hop is followed
        by the HTTP library itself.
        """
        current = url
        for _ in range(max_redirects + 1):
            self.check_url(current)
            response = get(current, timeout=timeout, allow_redirects=False)
            location = (getattr(response, "headers", None) or {}).get("Location")
            if response.status_code in REDIRECT_STATUSES and location:
                # A streamed redirect body is never read; release the socket.
                close = getattr(response, "close", None)
                if callable(close):
                    close()
                current = urljoin(current, location)
                continue
            return response
        raise DestinationDenied(f"more than {max_redirects} redirects")
