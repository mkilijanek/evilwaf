import os
import socket
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

import socks


DEFAULT_PROBE_TARGET = "check.torproject.org:443"
PROBE_ENV = "EVILWAF_PROXY_PROBE"


def parse_probe_target(value: str) -> Tuple[str, int]:
    host, sep, port = value.strip().rpartition(":")
    if not sep or not host or not port.isdigit() or not 0 < int(port) < 65536:
        raise ValueError(f"invalid proxy probe target {value!r}; expected host:port or 'off'")
    return host, int(port)


@dataclass
class ProxyRotator:
    """Rotates connections over upstream proxies.

    Every proxy is checked once at start-up by connecting through it to a probe
    target (``check.torproject.org:443`` by default; override with
    ``probe_target`` or ``EVILWAF_PROXY_PROBE=host:port``). Dead proxies are
    dropped. If *none* answers, construction fails rather than keeping the
    unverified list, because that list would then fail every connection (or,
    for a blocked probe host, hide that the proxies are unusable). Set
    ``probe_target="off"`` / ``EVILWAF_PROXY_PROBE=off`` to skip the probe and
    trust the list as given.
    """

    proxy_urls: List[str] = field(default_factory=list)
    probe_target: Optional[str] = None

    _proxies: List[Dict] = field(default_factory=list, init=False, repr=False)
    _current_index: int = field(default=0, init=False, repr=False)
    _lock: object = field(default=None, init=False, repr=False)
    _rotation_counter: int = field(default=0, init=False, repr=False)
    _probe_dest: Tuple[str, int] = field(default=("check.torproject.org", 443), init=False, repr=False)

    SCHEME_MAP = {
        "socks5": socks.SOCKS5,
        "socks5h": socks.SOCKS5,
        "socks4": socks.SOCKS4,
        "socks4a": socks.SOCKS4,
        "http": socks.HTTP,
        "https": socks.HTTP,
    }

    @classmethod
    def validate(cls, urls: List[str]) -> List[Dict]:
        """Parse every URL or raise; never silently drop one.

        A dropped proxy that leaves the list empty makes ``create_connection``
        connect directly, exposing the real address the user meant to hide.
        """
        parsed = [(u, cls._parse_proxy_url(u)) for u in urls]
        bad = [u for u, p in parsed if p is None]
        if bad:
            raise ValueError(
                "invalid upstream proxy URL(s): "
                + ", ".join(repr(u) for u in bad)
                + " (supported schemes: "
                + ", ".join(sorted(cls.SCHEME_MAP))
                + ")"
            )
        return [p for _, p in parsed if p is not None]

    def __post_init__(self):
        self._lock = threading.Lock()
        self._proxies = self.validate(self.proxy_urls)
        target = self.probe_target or os.environ.get(PROBE_ENV) or DEFAULT_PROBE_TARGET
        if not self._proxies or target.strip().lower() == "off":
            return
        self._probe_dest = parse_probe_target(target)
        alive = self._probe_proxies()
        if not alive:
            raise ValueError(
                f"none of the {len(self._proxies)} upstream proxies answered a "
                f"connection to {target}; refusing to continue with unverified "
                f"proxies. Check the proxy list, point {PROBE_ENV} at a host "
                f"your proxies can reach (host:port), or set it to 'off'."
            )
        self._proxies = alive

    @classmethod
    def _parse_proxy_url(cls, url: str) -> Optional[Dict]:
        try:
            p = urlparse(url)
            scheme = (p.scheme or "socks5").lower()
            proxy_type = cls.SCHEME_MAP.get(scheme)
            if proxy_type is None or not p.hostname:
                return None
            port = p.port or (1080 if scheme.startswith("socks") else 8080)
            return {
                "type": proxy_type,
                "addr": p.hostname,
                "port": port,
                "username": p.username,
                "password": p.password,
                "url": url,
                "scheme": scheme,
            }
        except Exception:
            return None

    def _probe_one(self, proxy: Dict) -> bool:
        try:
            s = socks.create_connection(
                dest_pair=self._probe_dest,
                timeout=10,
                proxy_type=proxy["type"],
                proxy_addr=proxy["addr"],
                proxy_port=proxy["port"],
                proxy_username=proxy.get("username"),
                proxy_password=proxy.get("password"),
            )
            s.close()
            return True
        except Exception:
            return False

    def _probe_proxies(self) -> List[Dict]:
        # Probed concurrently: serial 10 s timeouts made a long proxy file
        # with a few dead entries take minutes to start.
        if not self._proxies:
            return []
        with ThreadPoolExecutor(max_workers=min(16, len(self._proxies))) as ex:
            verdicts = list(ex.map(self._probe_one, self._proxies))
        return [p for p, ok in zip(self._proxies, verdicts) if ok]

    def _next_proxy(self) -> Optional[Dict]:
        with self._lock:
            if not self._proxies:
                return None
            proxy = self._proxies[self._current_index % len(self._proxies)]
            self._current_index += 1
            self._rotation_counter += 1
            return proxy

    def create_connection(self, dest_host: str, dest_port: int, timeout: int = 15) -> socket.socket:
        proxy = self._next_proxy()
        if proxy is None:
            sock = socket.create_connection((dest_host, dest_port), timeout=timeout)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            return sock
        sock = socks.create_connection(
            dest_pair=(dest_host, dest_port),
            timeout=timeout,
            proxy_type=proxy["type"],
            proxy_addr=proxy["addr"],
            proxy_port=proxy["port"],
            proxy_username=proxy.get("username"),
            proxy_password=proxy.get("password"),
            socket_options=[(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)],
        )
        return sock

    def get_proxy_dict(self) -> Dict[str, str]:
        proxy = self._next_proxy()
        if proxy is None:
            return {}
        url = proxy["url"]
        return {"http": url, "https": url}

    def per_request_proxy(self) -> Dict:
        proxy = self._next_proxy()
        if proxy is None:
            return {"proxies": {}, "rotation_count": self._rotation_counter}
        url = proxy["url"]
        return {
            "proxies": {"http": url, "https": url},
            "rotation_count": self._rotation_counter,
        }

    def get_stats(self) -> Dict:
        return {
            "available_proxies": len(self._proxies),
            "rotation_count": self._rotation_counter,
            "current_index": self._current_index,
        }
