"""Streamable HTTP transport for the EvilWAF MCP server.

``EvilWAFMCPServer.handle_message`` is transport-free, so this module only
has to carry framing, authentication and the security checks the MCP spec
requires of an HTTP transport. Stdlib only, to keep ``requirements.lock``
minimal.

An HTTP-reachable EvilWAF is an HTTP-reachable scanner, so the listener is
closed by default in three independent ways: it binds loopback unless a
non-loopback bind is explicitly requested, it refuses every request without a
bearer token, and it refuses browser-originated requests whose ``Origin`` it
does not recognise. The ``evilwaf.core.mcp_scope`` allowlist still applies per call
and is not reachable from the wire.
"""

from __future__ import annotations

import json
import os
import queue
import secrets
import ssl
import stat
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from evilwaf.core.mcp_server import EvilWAFMCPServer, PARSE_ERROR, _error_response

MCP_PATH = "/mcp"
MAX_BODY_BYTES = 4 * 1024 * 1024
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
# A stream is dropped rather than growing without bound if a client stops
# reading; progress notifications are not worth unbounded memory.
NOTIFICATION_QUEUE_LIMIT = 1000
# Transport budgets. A thread-per-connection server needs a hard cap or a few
# idle sockets exhaust it; every read and write needs a deadline or a client
# that trickles bytes holds a worker forever.
MAX_CONNECTIONS = 32
MAX_SSE_STREAMS = 8
REQUEST_TIMEOUT = 30.0
SSE_MAX_SECONDS = 3600.0
# Single-owner semantics. The wrapped EvilWAFMCPServer keeps one set of proxy
# sessions and hunts, so exactly one client may own it at a time. The owner is
# identified by an unguessable id issued at ``initialize``; an owner that goes
# silent (no requests, no open stream) is evicted after this idle period so a
# crashed client cannot lock the server forever.
SESSION_HEADER = "Mcp-Session-Id"
SESSION_IDLE_SECONDS = 1800.0


def is_loopback(host: str) -> bool:
    return host.strip("[]").lower() in LOOPBACK_HOSTS


def generate_token() -> str:
    return secrets.token_urlsafe(32)


class NotificationHub:
    """Fan server-initiated notifications out to the open SSE streams."""

    def __init__(self, limit: int = NOTIFICATION_QUEUE_LIMIT) -> None:
        self._limit = limit
        self._streams: List["queue.Queue[Optional[Dict[str, Any]]]"] = []
        self._lock = threading.Lock()

    def subscribe(
        self, max_streams: Optional[int] = None
    ) -> "Optional[queue.Queue[Optional[Dict[str, Any]]]]":
        """Open a stream, or return ``None`` when ``max_streams`` are already open."""
        stream: "queue.Queue[Optional[Dict[str, Any]]]" = queue.Queue(self._limit)
        with self._lock:
            if max_streams is not None and len(self._streams) >= max_streams:
                return None
            self._streams.append(stream)
        return stream

    def unsubscribe(self, stream: "queue.Queue[Optional[Dict[str, Any]]]") -> None:
        with self._lock:
            if stream in self._streams:
                self._streams.remove(stream)

    @property
    def stream_count(self) -> int:
        with self._lock:
            return len(self._streams)

    def publish(self, payload: Dict[str, Any]) -> None:
        with self._lock:
            streams = list(self._streams)
        for stream in streams:
            try:
                stream.put_nowait(payload)
            except queue.Full:
                # A client that stopped reading loses notifications rather
                # than stalling the hunt thread that produced them.
                pass

    def close(self) -> None:
        with self._lock:
            streams, self._streams = list(self._streams), []
        for stream in streams:
            try:
                stream.put_nowait(None)
            except queue.Full:
                pass


class _DeadlineReader:
    """A request-scoped overall deadline for reads from a connection.

    The socket timeout bounds one blocking read, so a client sending a header
    byte every few seconds would hold a connection slot forever. Each read here
    is capped by the time left in the deadline armed for the current request.
    """

    def __init__(self, raw: Any, sock: Any, limit: float) -> None:
        self._raw = raw
        self._sock = sock
        self._limit = limit
        self._deadline = time.monotonic() + limit

    def arm(self) -> None:
        self._deadline = time.monotonic() + self._limit

    def _tick(self) -> None:
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("request deadline exceeded")
        self._sock.settimeout(remaining)

    def readline(self, *args: Any) -> bytes:
        self._tick()
        return self._raw.readline(*args)  # type: ignore[no-any-return]

    def read1(self, *args: Any) -> bytes:
        self._tick()
        return self._raw.read1(*args)  # type: ignore[no-any-return]

    def __getattr__(self, name: str) -> Any:
        return getattr(self._raw, name)


class _Handler(BaseHTTPRequestHandler):
    """One MCP endpoint: POST to call, GET to stream, DELETE to end."""

    protocol_version = "HTTP/1.1"
    server_version = "evilwaf-mcp"
    sys_version = ""

    # Set on the server instance by serve_http.
    mcp: EvilWAFMCPServer
    token: str
    hub: NotificationHub
    allowed_origins: Tuple[str, ...]

    def setup(self) -> None:
        # StreamRequestHandler applies ``timeout`` to the socket, which bounds
        # every blocking read and write (including the TLS handshake).
        self.timeout = self.server.request_timeout  # type: ignore[attr-defined,misc]
        super().setup()
        self.rfile = _DeadlineReader(  # type: ignore[assignment]
            self.rfile, self.connection, self.timeout
        )

    def handle_one_request(self) -> None:
        self.rfile.arm()  # type: ignore[attr-defined]
        super().handle_one_request()

    # -------------------------------------------------------------- helpers
    def _reject(self, code: int, message: str) -> None:
        # A rejected request may leave an unread body on the socket; reusing
        # the connection would parse it as the next request.
        self.close_connection = True
        body = json.dumps({"error": message}).encode()
        self.send_response(code)
        self.send_header("Connection", "close")
        if code == 401:
            self.send_header("WWW-Authenticate", 'Bearer realm="evilwaf-mcp"')
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self) -> bool:
        """Constant-time bearer check, then Origin.

        Both are required for every method. An unauthenticated listener would
        hand a scanner to anything that can reach the port.
        """
        header = self.headers.get("Authorization", "")
        scheme, _, presented = header.partition(" ")
        if scheme.lower() != "bearer" or not presented:
            self._reject(401, "missing bearer token")
            return False
        # compare_digest raises TypeError on non-ASCII str; compare bytes.
        if not secrets.compare_digest(
            presented.encode("utf-8", "surrogateescape"),
            self.server.token.encode("utf-8"),  # type: ignore[attr-defined]
        ):
            self._reject(401, "invalid bearer token")
            return False

        origin = self.headers.get("Origin")
        if origin is not None and not self._origin_allowed(origin):
            # A browser on another site can reach a loopback port; without
            # this check it could drive the scanner via DNS rebinding.
            self._reject(403, f"origin {origin!r} is not allowed")
            return False
        return True

    def _origin_allowed(self, origin: str) -> bool:
        allowed: Tuple[str, ...] = self.server.allowed_origins  # type: ignore[attr-defined]
        if origin in allowed:
            return True
        if "*" in allowed:
            return True
        host = urlsplit(origin).hostname or ""
        return bool(host) and is_loopback(host) and not allowed

    def _owner_check(self) -> bool:
        """Require the caller to present the owning session id."""
        presented = self.headers.get(SESSION_HEADER)
        if not presented:
            self._reject(400, f"{SESSION_HEADER} header is required")
            return False
        if not self.server.owns(presented):  # type: ignore[attr-defined]
            self._reject(404, "unknown or expired session")
            return False
        return True

    def _wrong_path(self) -> bool:
        if urlsplit(self.path).path.rstrip("/") in ("", MCP_PATH):
            return False
        self._reject(404, f"unknown path; POST to {MCP_PATH}")
        return True

    # ----------------------------------------------------------------- POST
    def do_POST(self) -> None:
        if self._wrong_path() or not self._authorized():
            return

        accept = self.headers.get("Accept", "application/json")
        if "application/json" not in accept and "*/*" not in accept:
            self._reject(406, "Accept must include application/json")
            return

        if self.headers.get("Transfer-Encoding") is not None:
            self._reject(501, "Transfer-Encoding is not supported; send Content-Length")
            return
        lengths = self.headers.get_all("Content-Length") or []
        if not lengths:
            self._reject(411, "Content-Length is required")
            return
        if len(lengths) != 1 or not (lengths[0].isascii() and lengths[0].isdigit()):
            self._reject(400, "invalid Content-Length")
            return
        length = int(lengths[0])
        if length > MAX_BODY_BYTES:
            self._reject(413, f"body exceeds {MAX_BODY_BYTES} bytes")
            return

        try:
            raw = self._read_body(length)
        except TimeoutError:
            self._reject(408, "request body not received in time")
            return
        except ValueError:
            self._reject(400, "request body shorter than Content-Length")
            return
        try:
            message = json.loads(raw or b"null")
        except (ValueError, RecursionError) as exc:
            self._respond_json(
                _error_response(None, PARSE_ERROR, f"invalid JSON: {exc}")
            )
            return
        if not isinstance(message, dict):
            self._respond_json(
                _error_response(None, PARSE_ERROR, "expected a JSON-RPC object")
            )
            return

        new_session: Optional[str] = None
        if message.get("method") == "initialize":
            presented = self.headers.get(SESSION_HEADER)
            if presented and self.server.owns(presented):  # type: ignore[attr-defined]
                new_session = presented
            else:
                new_session = self.server.claim()  # type: ignore[attr-defined]
                if new_session is None:
                    self._reject(409, "another client owns this server")
                    return
        elif not self._owner_check():
            return

        response = self.server.mcp.handle_message(message)  # type: ignore[attr-defined]
        if response is None:
            # A notification: acknowledged with no body, per JSON-RPC.
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        extra = {SESSION_HEADER: new_session} if new_session else None
        self._respond_json(response, extra)

    def _read_body(self, length: int) -> bytes:
        """Read exactly ``length`` bytes inside the request's overall deadline
        (enforced by the connection reader, so a trickle cannot extend it)."""
        chunks: List[bytes] = []
        remaining = length
        while remaining:
            chunk = self.rfile.read1(min(remaining, 65536))
            if not chunk:
                raise ValueError("connection closed mid-body")
            chunks.append(chunk)
            remaining -= len(chunk)
        return b"".join(chunks)

    def _respond_json(
        self, payload: Dict[str, Any], headers: Optional[Dict[str, str]] = None
    ) -> None:
        body = json.dumps(payload, default=str).encode()
        self.send_response(200)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    # ------------------------------------------------------------------ GET
    def do_GET(self) -> None:
        if self._wrong_path() or not self._authorized():
            return
        if "text/event-stream" not in self.headers.get("Accept", ""):
            self._reject(406, "GET requires Accept: text/event-stream")
            return
        if not self._owner_check():
            return

        stream = self.server.hub.subscribe(  # type: ignore[attr-defined]
            self.server.max_streams  # type: ignore[attr-defined]
        )
        if stream is None:
            self._reject(503, "too many open notification streams")
            return
        end = time.monotonic() + self.server.sse_max_seconds  # type: ignore[attr-defined]
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            while time.monotonic() < end:
                try:
                    payload = stream.get(timeout=1.0)
                except queue.Empty:
                    # A comment frame keeps intermediaries from timing the
                    # idle stream out.
                    self.wfile.write(b": keep-alive\n\n")
                    self.wfile.flush()
                    continue
                if payload is None:
                    return
                frame = f"data: {json.dumps(payload, default=str)}\n\n"
                self.wfile.write(frame.encode())
                self.wfile.flush()
            # Lifetime reached: end the stream so the client reconnects.
            self.close_connection = True
        except (BrokenPipeError, ConnectionResetError, OSError):
            return
        finally:
            self.server.hub.unsubscribe(stream)  # type: ignore[attr-defined]

    # --------------------------------------------------------------- DELETE
    def do_DELETE(self) -> None:
        if self._wrong_path() or not self._authorized():
            return
        if not self._owner_check():
            return
        closed = self.server.end_session()  # type: ignore[attr-defined]
        self._respond_json({"closed": closed})

    def log_message(self, fmt: str, *args: Any) -> None:
        # The request line is attacker-controlled and this runs pre-auth:
        # escape control characters so it cannot forge log lines or drive
        # the terminal.
        line = (fmt % args).encode("unicode_escape").decode("ascii")
        sys.stderr.write("evilwaf-mcp: %s\n" % line)


class MCPHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        address: Tuple[str, int],
        mcp: EvilWAFMCPServer,
        token: str,
        hub: NotificationHub,
        allowed_origins: Tuple[str, ...] = (),
        max_connections: int = MAX_CONNECTIONS,
        max_streams: int = MAX_SSE_STREAMS,
        request_timeout: float = REQUEST_TIMEOUT,
        sse_max_seconds: float = SSE_MAX_SECONDS,
        session_idle_seconds: float = SESSION_IDLE_SECONDS,
    ) -> None:
        super().__init__(address, _Handler)
        self.max_streams = max_streams
        self.request_timeout = request_timeout
        self.sse_max_seconds = sse_max_seconds
        self._slots = threading.BoundedSemaphore(max_connections)
        self.mcp = mcp
        self.token = token
        self.hub = hub
        self.allowed_origins = allowed_origins
        self.session_idle_seconds = session_idle_seconds
        self._owner: Optional[str] = None
        self._owner_seen = 0.0
        self._owner_lock = threading.Lock()

    # ------------------------------------------------------------ ownership
    def _owner_expired(self) -> bool:
        # An open notification stream is activity: the client is listening.
        if self.hub.stream_count:
            return False
        return time.monotonic() - self._owner_seen > self.session_idle_seconds

    def claim(self) -> Optional[str]:
        """Become the owner, or ``None`` if a live owner already holds it."""
        with self._owner_lock:
            if self._owner is not None and not self._owner_expired():
                return None
            evicted = self._owner is not None
            self._owner = secrets.token_urlsafe(24)
            self._owner_seen = time.monotonic()
            new = self._owner
        if evicted:
            # The previous owner's proxies and hunts must not outlive it.
            self.mcp.close()
        return new

    def owns(self, session_id: str) -> bool:
        with self._owner_lock:
            if self._owner is None or not secrets.compare_digest(
                session_id.encode("utf-8", "surrogateescape"),
                self._owner.encode("utf-8"),
            ):
                return False
            if self._owner_expired():
                return False
            self._owner_seen = time.monotonic()
            return True

    def end_session(self) -> Any:
        with self._owner_lock:
            self._owner = None
        self.hub.close()
        return self.mcp.close()

    def process_request(self, request: Any, client_address: Any) -> None:
        # One worker thread per connection, so the connection budget is the
        # worker budget. Over budget: answer 503 inline and free the socket.
        if not self._slots.acquire(blocking=False):
            try:
                request.settimeout(1.0)
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 1\r\n"
                    b"Connection: close\r\nContent-Length: 0\r\n\r\n"
                )
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


def load_or_create_token_file(path: str) -> Tuple[str, bool]:
    """Read the bearer token from ``path`` or create it (0600) with a new one.

    A token file is the protected channel for a generated credential: it is
    never echoed to logs. An existing file must be a regular, non-symlink file
    that group/other cannot read. Returns ``(token, created)``.
    """
    flags = os.O_NOFOLLOW if hasattr(os, "O_NOFOLLOW") else 0
    try:
        fd = os.open(path, os.O_RDONLY | flags)
    except FileNotFoundError:
        token = generate_token()
        wfd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | flags, 0o600)
        with os.fdopen(wfd, "w", encoding="utf-8") as fh:
            fh.write(token + "\n")
        return token, True
    except OSError as exc:
        raise ValueError(f"cannot open token file {path!r}: {exc.strerror}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"token file {path!r} is not a regular file")
        if st.st_mode & 0o077:
            raise ValueError(
                f"token file {path!r} is readable by group/other; "
                "run chmod 600 on it"
            )
    except ValueError:
        os.close(fd)
        raise
    with os.fdopen(fd, "r", encoding="utf-8") as fh:
        token = fh.read().strip()
    if not token:
        raise ValueError(f"token file {path!r} is empty")
    return token, False


def _server_tls_context(cert: str, key: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(cert, key)
    return ctx


def build_http_server(
    host: str,
    port: int,
    scope: Any,
    token: Optional[str] = None,
    allowed_origins: Tuple[str, ...] = (),
    allow_remote: bool = False,
    tls_cert: Optional[str] = None,
    tls_key: Optional[str] = None,
    trusted_tls_termination: bool = False,
    max_connections: int = MAX_CONNECTIONS,
    max_streams: int = MAX_SSE_STREAMS,
    request_timeout: float = REQUEST_TIMEOUT,
    sse_max_seconds: float = SSE_MAX_SECONDS,
) -> Tuple[MCPHTTPServer, str]:
    """Create the listener. Raises ValueError for a refused bind."""
    if bool(tls_cert) != bool(tls_key):
        raise ValueError("--tls-cert and --tls-key must be given together")
    if not is_loopback(host):
        if not allow_remote:
            raise ValueError(
                f"refusing to bind {host!r}: an HTTP-reachable EvilWAF is an "
                "HTTP-reachable scanner. Pass --allow-remote to override, and "
                "only behind your own authentication."
            )
        if not tls_cert and not trusted_tls_termination:
            raise ValueError(
                f"refusing to bind {host!r} without transport encryption: the "
                "bearer token would cross the network in clear text. Give "
                "--tls-cert/--tls-key, or --trusted-tls-termination if a "
                "trusted local proxy terminates TLS in front of this port."
            )
    hub = NotificationHub()
    mcp = EvilWAFMCPServer(scope, notification_sink=hub.publish)
    resolved = token or generate_token()
    server = MCPHTTPServer(
        (host, port),
        mcp,
        resolved,
        hub,
        allowed_origins,
        max_connections=max_connections,
        max_streams=max_streams,
        request_timeout=request_timeout,
        sse_max_seconds=sse_max_seconds,
    )
    if tls_cert and tls_key:
        # Handshake lazily so a stalled client cannot block the accept loop.
        server.socket = _server_tls_context(tls_cert, tls_key).wrap_socket(
            server.socket, server_side=True, do_handshake_on_connect=False
        )
    return server, resolved


def serve_http(
    host: str = "127.0.0.1",
    port: int = 8765,
    scope: Any = None,
    token: Optional[str] = None,
    allowed_origins: Tuple[str, ...] = (),
    allow_remote: bool = False,
    stderr: Any = None,
    token_file: Optional[str] = None,
    tls_cert: Optional[str] = None,
    tls_key: Optional[str] = None,
    trusted_tls_termination: bool = False,
) -> int:
    """Run the HTTP transport until interrupted."""
    err = stderr if stderr is not None else sys.stderr
    token_note = ""
    try:
        if token is None and token_file:
            token, created = load_or_create_token_file(token_file)
            token_note = (
                f"evilwaf-mcp: bearer token {'written to' if created else 'read from'} "
                f"{token_file}\n"
            )
        generated = token is None
        # A generated credential is shown only to an interactive operator;
        # never into logs that a service manager or container captures.
        if generated and not getattr(err, "isatty", lambda: False)():
            raise ValueError(
                "no bearer token configured and stderr is not a terminal; "
                "set EVILWAF_MCP_TOKEN or pass --token-file so the credential "
                "is not written to logs"
            )
        server, resolved = build_http_server(
            host,
            port,
            scope,
            token,
            allowed_origins,
            allow_remote,
            tls_cert,
            tls_key,
            trusted_tls_termination,
        )
    except ValueError as exc:
        err.write(f"evilwaf-mcp: {exc}\n")
        return 2

    bound_host = str(server.server_address[0])
    bound_port = server.server_address[1]
    scheme = "https" if tls_cert else "http"
    # Diagnostics go to stderr, never stdout: stdout is a protocol stream for
    # the stdio transport and must stay machine-readable. A configured token is
    # never printed.
    err.write(
        f"evilwaf-mcp: listening on {scheme}://{bound_host}:{bound_port}{MCP_PATH}\n"
        + token_note
    )
    if generated:
        err.write(f"evilwaf-mcp: bearer token: {resolved}\n")
    if not is_loopback(bound_host):
        err.write(
            "evilwaf-mcp: WARNING: bound a non-loopback address; anything that "
            "can reach this port and holds the token can drive the scanner.\n"
        )
    err.flush()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.hub.close()
        server.mcp.close()
        server.server_close()
    return 0
