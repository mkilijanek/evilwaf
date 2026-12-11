from __future__ import annotations

import contextlib
import datetime
import ipaddress
import os
import queue as _queue
import re
import secrets
import select
import socket
import ssl
import tempfile
import threading
import time
from collections import deque as _deque
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

try:
    import h2.config
    import h2.connection
    import h2.events
    import h2.exceptions
    H2_AVAILABLE = True
    _STREAM_DONE_EVENTS: tuple = tuple(
        ev
        for ev in (
            getattr(getattr(h2, "events", None), "StreamEnded", None),
            getattr(getattr(h2, "events", None), "StreamReset", None),
        )
        if ev is not None
    )
except ImportError:  # pragma: no cover - optional dependency
    H2_AVAILABLE = False  # pragma: no cover
    _STREAM_DONE_EVENTS = ()  # pragma: no cover

# Hard upper bound on one proxied HTTP/2 connection; idleness ends it sooner.
H2_MAX_CONNECTION_SECONDS = 6 * 3600.0

try:
    import aioquic  # noqa: F401  # pragma: no cover
    AIOQUIC_AVAILABLE = True
except Exception:  # pragma: no cover - optional dependency
    AIOQUIC_AVAILABLE = False  # pragma: no cover

from evilwaf.chemistry.tcp_options import TCPOptionsManipulator
from evilwaf.chemistry.tls_rotator import TLSFingerprinter
from evilwaf.chemistry.tor_rotator import TorRotator
from evilwaf.chemistry.proxy_rotator import ProxyRotator
from evilwaf.core.h2_streams import MAX_RETAINED_RECORDS, StreamTable
from evilwaf.core.authority import AuthorityError, format_authority, parse_authority
from evilwaf.core.destination_policy import DestinationPolicy
from evilwaf.core.models import (
    AdvisorDecision,
    AmbiguousFraming,
    InterceptedRequest,
    InterceptedResponse,
    ProxyRecord,
    WAF_BLOCK_STATUSES,
    classify_outcome,
    operation_states,
    verified_operations,
    REQUEST_ID_HEADER,
    header_pairs,
    response_framing,
)
from evilwaf.core.pipeline import Forwarder, Magic, ResponseAdvisor
from evilwaf.core.record_store import RecordStore

__all__ = [
    "AdvisorDecision",
    "InterceptedRequest",
    "InterceptedResponse",
    "ProxyRecord",
    "CertificateAuthority",
    "H2Connection",
    "H1Parser",
    "TLSContextFactory",
    "MITMHandshaker",
    "H2SessionHandler",
    "ResponseAdvisor",
    "Magic",
    "Forwarder",
    "ThreadedHTTPServer",
    "Interceptor",
    "create_interceptor",
]

# Backward-compatible export used by legacy tests.
deque = _deque


class CertificateAuthority:
    STORE_CAP = 150
    CA_EXPIRY = datetime.timedelta(days=10 * 365)
    CERT_EXPIRY = datetime.timedelta(days=365)

    def __init__(self, ca_dir: Optional[str] = None):
        self.ca_dir = ca_dir or tempfile.mkdtemp(prefix="evilwaf_ca_")
        self.ca_cert_path = os.path.join(self.ca_dir, "evilwaf-ca.pem")
        self.ca_key_path = os.path.join(self.ca_dir, "evilwaf-ca-key.pem")
        self.cert_cache: Dict[str, Tuple[str, str]] = {}
        self.expire_queue: List[str] = []
        self.cache_lock = threading.Lock()
        if not os.path.exists(self.ca_cert_path):
            self._create_ca()

    @staticmethod
    def _write_secret_file(path: str, data: bytes) -> None:
        """Write `data` to `path` with mode 0600, atomically, without umask.

        The file is created exclusively with its final restrictive mode, so no
        reader can ever see it with weaker permissions, and renamed into place
        so a concurrent writer cannot expose a partial file. The process-wide
        umask is left alone, so concurrent operations cannot disturb it.
        """
        tmp = f"{path}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(tmp, flags, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise

    def _create_ca(self):
        ca_key = rsa.generate_private_key(65537, 4096, default_backend())
        subject = issuer = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "EvilWAF MITM Proxy"),
            x509.NameAttribute(NameOID.COMMON_NAME, "evilwaf-ca"),
        ])
        now = datetime.datetime.now(datetime.UTC).replace(tzinfo=None)
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=2))
            .not_valid_after(now + self.CA_EXPIRY)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=False, content_commitment=False,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=True, crl_sign=True,
                encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256(), default_backend())
        )
        self._write_secret_file(self.ca_key_path, ca_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption()
        ))
        self._write_secret_file(
            self.ca_cert_path, ca_cert.public_bytes(serialization.Encoding.PEM)
        )

    def export_ca_certificates(self, export_dir: Optional[str] = None) -> Dict[str, str]:
        """Export the public CA certificate only. Never touches the private key."""
        export_dir = export_dir or self.ca_dir
        export_path = os.path.join(export_dir, "evilwaf-ca-cert.pem")
        cer_path = os.path.join(export_dir, "evilwaf-ca.cer")
        with open(self.ca_cert_path, "rb") as f:
            ca_cert_pem = f.read()
        for p in [export_path, cer_path]:
            with open(p, "wb") as f:
                f.write(ca_cert_pem)
        return {"pem": export_path, "cer": cer_path}

    def export_ca_private_bundle(
        self, password: str | bytes, export_dir: Optional[str] = None
    ) -> str:
        """Export the CA certificate and private key as a password-encrypted PKCS#12.

        An administrative operation, deliberately not wired to any MCP tool or
        resource. The password is mandatory; the file is created mode 0600.
        """
        secret = password.encode("utf-8") if isinstance(password, str) else password
        if not secret:
            raise ValueError("a non-empty password is required to export the CA private key")
        export_dir = export_dir or self.ca_dir
        p12_path = os.path.join(export_dir, "evilwaf-ca.p12")
        with open(self.ca_cert_path, "rb") as f:
            ca_cert = x509.load_pem_x509_certificate(f.read(), default_backend())
        with open(self.ca_key_path, "rb") as f:
            ca_key = serialization.load_pem_private_key(f.read(), None, default_backend())
        p12_data = pkcs12.serialize_key_and_certificates(
            name=b"EvilWAF CA", key=ca_key, cert=ca_cert, cas=None,
            encryption_algorithm=serialization.BestAvailableEncryption(secret),
        )
        self._write_secret_file(p12_path, p12_data)
        return p12_path

    @staticmethod
    def _asterisk_forms(hostname: str) -> List[str]:
        if not hostname:
            return ["*"]
        parts = hostname.split(".")
        forms = [hostname]
        for i in range(1, len(parts)):
            forms.append("*." + ".".join(parts[i:]))
        forms.append("*")
        return forms

    def _create_san_extension(self, hostname: str) -> x509.SubjectAlternativeName:
        sans = []
        try:
            sans.append(x509.IPAddress(ipaddress.ip_address(hostname)))
        except ValueError:
            try:
                idn = hostname.encode("idna").decode("ascii")
            except Exception:
                idn = hostname
            sans.append(x509.DNSName(idn))
            if hostname.count(".") > 1:
                wc = "*." + ".".join(hostname.split(".")[1:])
                try:
                    sans.append(x509.DNSName(wc.encode("idna").decode("ascii")))
                except Exception:
                    pass
        return x509.SubjectAlternativeName(sans)

    def get_certificate_for_host(self, hostname: str) -> Tuple[str, str]:
        # A cached "*" or "*.x" certificate would be returned for every later
        # host by _asterisk_forms, so a wildcard name must never be minted.
        if "*" in hostname:
            raise ValueError(f"refusing to mint a certificate for {hostname!r}")
        with self.cache_lock:
            for form in self._asterisk_forms(hostname):
                if form in self.cert_cache:
                    return self.cert_cache[form]
            cert_path, key_path = self._generate_host_certificate(hostname)
            self.cert_cache[hostname] = (cert_path, key_path)
            self.expire_queue.append(hostname)
            if len(self.expire_queue) > self.STORE_CAP:
                expired = self.expire_queue.pop(0)
                if expired in self.cert_cache:
                    old_cert, _ = self.cert_cache.pop(expired)
                    try:
                        import shutil
                        shutil.rmtree(os.path.dirname(old_cert), ignore_errors=True)
                    except Exception:
                        pass
            return cert_path, key_path

    def _generate_host_certificate(self, hostname: str) -> Tuple[str, str]:
        with open(self.ca_cert_path, "rb") as f:
            ca_cert = x509.load_pem_x509_certificate(f.read(), default_backend())
        with open(self.ca_key_path, "rb") as f:
            ca_key = serialization.load_pem_private_key(f.read(), None, default_backend())
        host_key = rsa.generate_private_key(65537, 2048, default_backend())
        subject_attrs = []
        is_valid_cn = bool(hostname) and len(hostname) < 64
        if is_valid_cn:
            try:
                subject_attrs.append(x509.NameAttribute(
                    NameOID.COMMON_NAME, hostname.encode("idna").decode("ascii")
                ))
            except Exception:
                pass
        subject_attrs.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, "EvilWAF Proxy"))
        now = datetime.datetime.now(datetime.UTC).replace(tzinfo=None)
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name(subject_attrs))
            .issuer_name(ca_cert.subject)
            .public_key(host_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=2))
            .not_valid_after(now + self.CERT_EXPIRY)
            .add_extension(self._create_san_extension(hostname), critical=not is_valid_cn)
            .add_extension(x509.ExtendedKeyUsage([
                x509.oid.ExtendedKeyUsageOID.SERVER_AUTH,
                x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH,
            ]), critical=False)
            .add_extension(x509.KeyUsage(
                digital_signature=True, content_commitment=True, key_encipherment=True,
                data_encipherment=False, key_agreement=False, key_cert_sign=False,
                crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_cert.public_key()),
                critical=False,
            )
            .sign(ca_key, hashes.SHA256(), default_backend())
        )
        tmp = tempfile.mkdtemp(prefix="evilwaf_cert_")
        cert_path = os.path.join(tmp, "cert.pem")
        key_path = os.path.join(tmp, "key.pem")
        self._write_secret_file(key_path, host_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ))
        self._write_secret_file(cert_path, cert.public_bytes(serialization.Encoding.PEM))
        return cert_path, key_path

    def cleanup(self):
        import shutil
        for cert_path, _ in list(self.cert_cache.values()):
            try:
                shutil.rmtree(os.path.dirname(cert_path), ignore_errors=True)
            except Exception:
                pass
        try:
            shutil.rmtree(self.ca_dir, ignore_errors=True)
        except Exception:
            pass


# How long a sender waits for the peer to open its flow-control window before
# the stream is failed. A peer that never reads must cost an error, not a worker.
H2_FLOW_CONTROL_TIMEOUT = 30.0


class H2FlowControlError(Exception):
    """A stream could not be forwarded: window never opened, or the peer closed."""


class UpstreamGoAway(Exception):
    """The origin sent GOAWAY while a stream was still in flight."""


class H2Connection:
    """One side of an HTTP/2 connection, safe for a reader and several senders.

    Locking: ``_cond`` guards protocol state and is held only for in-memory
    work. ``_send_lock`` serialises socket writes. Neither is ever held while
    waiting on the other side, and the reader never blocks behind a sender: if
    a sender is mid-write, the reader leaves its queued bytes for that sender.
    Holding one lock across ``sendall`` instead deadlocks two peers that both
    send bulk data and stop reading while they do.
    """

    def __init__(self, sock, is_server: bool, hostname: str = ""):
        self.sock = sock
        self.is_server = is_server
        self.hostname = hostname
        cfg = h2.config.H2Configuration(
            client_side=not is_server,
            header_encoding="utf-8",
        )
        self.conn = h2.connection.H2Connection(config=cfg)
        self._cond = threading.Condition(threading.RLock())
        self._lock = self._cond
        self._send_lock = threading.Lock()
        self._dirty = False
        self.closed = False
        self.error = ""
        # True when the last recv_events returned because nothing arrived in
        # time, as opposed to bytes that did not yet complete a frame.
        self.timed_out = False
        self._ended: set = set()

    def initiate(self):
        with self._cond:
            self.conn.initiate_connection()
        self._flush()

    def _flush(self, wait: bool = True):
        """Write everything the protocol has queued.

        ``wait=False`` (used by the reader) never blocks on another writer; the
        active writer sees ``_dirty`` and picks the bytes up.
        """
        self._dirty = True
        while self._dirty:
            if not self._send_lock.acquire(blocking=wait):
                return
            try:
                self._dirty = False
                while True:
                    with self._cond:
                        data = self.conn.data_to_send(65535)
                    if not data:
                        break
                    self.sock.sendall(data)
            finally:
                self._send_lock.release()

    def _mark_closed(self, reason: str) -> None:
        with self._cond:
            self.closed = True
            self.error = self.error or reason
            self._cond.notify_all()

    def recv_events(self, timeout: float = 10.0) -> List:
        """Events from the next read.

        An empty list does NOT mean the connection ended: a read can end
        mid-frame (common for large bodies), which yields no events yet.
        Check ``closed`` and ``timed_out`` to tell the cases apart.
        """
        self.timed_out = False
        try:
            self.sock.settimeout(timeout)
            data = self.sock.recv(65535)
        except socket.timeout:
            self.timed_out = True
            return []
        except (ssl.SSLError, OSError) as exc:
            self._mark_closed(type(exc).__name__)
            return []
        if not data:
            self._mark_closed("PeerClosed")
            return []
        try:
            with self._cond:
                events = self.conn.receive_data(data)
                for ev in events:
                    if isinstance(ev, _STREAM_DONE_EVENTS):
                        self._forget_if_closed(ev.stream_id)
                # Window updates and resets change what a waiting sender may do.
                self._cond.notify_all()
            self._flush(wait=False)
            return events
        except (ssl.SSLError, OSError) as exc:
            self._mark_closed(type(exc).__name__)
            return []
        except (h2.exceptions.ProtocolError, UnicodeError) as exc:
            # UnicodeError: header bytes that are not UTF-8 make h2 raise while
            # decoding. Either way a malformed frame must end the connection
            # visibly: letting it
            # escape kills the reader thread without a sentinel and the pumps
            # then wait on their queues until the join timeout.
            self._mark_closed(type(exc).__name__)
            # The GOAWAY is best effort: the relay may already have shut the
            # socket, and a BrokenPipeError here would kill the reader thread
            # before it queues its end-of-stream sentinel.
            with contextlib.suppress(OSError):
                self._flush(wait=False)
            return []

    def send_headers(self, stream_id: int, headers: list, end_stream: bool = False):
        with self._cond:
            self.conn.send_headers(stream_id, headers, end_stream=end_stream)
            if end_stream:
                self._ended.add(stream_id)
                self._forget_if_closed(stream_id)
        self._flush()

    def send_data(
        self,
        stream_id: int,
        data: bytes,
        end_stream: bool = True,
        timeout: Optional[float] = None,
    ):
        """Send ``data`` within the peer's negotiated flow-control windows.

        Each frame is limited by the stream and connection windows and by the
        peer's max frame size, never a fixed guess. When a window is empty this
        waits for the reader thread to process a WINDOW_UPDATE, and raises
        ``H2FlowControlError`` if that does not happen in time or the
        connection ends, instead of dropping the rest of the body.
        """
        deadline = time.monotonic() + (
            H2_FLOW_CONTROL_TIMEOUT if timeout is None else timeout
        )
        view = memoryview(data)
        offset = 0
        ended = False
        while not ended:
            sent = False
            with self._cond:
                if self.closed:
                    raise H2FlowControlError(self.error or "connection closed")
                remaining = len(data) - offset
                window = self.conn.local_flow_control_window(stream_id)
                size = min(remaining, window, self.conn.max_outbound_frame_size)
                if size > 0 or remaining == 0:
                    last = end_stream and offset + size >= len(data)
                    self.conn.send_data(
                        stream_id,
                        bytes(view[offset : offset + size]),
                        end_stream=last,
                    )
                    offset += size
                    ended = offset >= len(data)
                    sent = True
                else:
                    left = deadline - time.monotonic()
                    if left <= 0:
                        raise H2FlowControlError(
                            f"flow-control window stayed closed for stream {stream_id}"
                        )
                    self._cond.wait(min(left, 0.5))
            if sent:
                self._flush()

    def send_trailers(self, stream_id: int, headers: list):
        """Send a trailing HEADERS block, which also ends the stream."""
        with self._cond:
            self._ended.add(stream_id)
            self.conn.send_headers(stream_id, headers, end_stream=True)
            self._forget_if_closed(stream_id)
        self._flush()

    def _forget_if_closed(self, stream_id: int) -> None:
        """Drop ``stream_id`` from ``_ended`` once h2 reports it closed.

        Ids are never reused on a connection, so a closed stream's entry is
        pure growth. Call with ``_cond`` held.
        """
        stream = self.conn.streams.get(stream_id)
        if stream is None or stream.closed:
            self._ended.discard(stream_id)

    def end_stream(self, stream_id: int):
        # h2 reports END_STREAM-on-HEADERS both as stream_ended on the header
        # event and as a separate StreamEnded; ending twice is a ProtocolError.
        with self._cond:
            if stream_id in self._ended:
                return
            self._ended.add(stream_id)
            try:
                self.conn.end_stream(stream_id)
            except getattr(h2.exceptions, "StreamClosedError", ()):
                # Both sides are already done with it; there is nothing left
                # to end, and nothing to remember.
                self._ended.discard(stream_id)
                return
            self._forget_if_closed(stream_id)
        self._flush()

    def acknowledge(self, stream_id: int, length: int):
        """Return received bytes to the peer's window and send the update."""
        with self._cond:
            self.conn.acknowledge_received_data(length, stream_id)
        self._flush(wait=False)

    def reset_stream(self, stream_id: int, error_code: int = 0):
        try:
            with self._cond:
                self.conn.reset_stream(stream_id, error_code=error_code)
                self._ended.discard(stream_id)
            self._flush()
        except Exception:
            pass

    def close(self):
        try:
            with self._cond:
                self.conn.close_connection()
            self._flush()
        except Exception:
            pass


MAX_HEADER_BYTES = 64 * 1024
MAX_MESSAGE_BODY = 32 * 1024 * 1024


class TruncatedMessage(ValueError):
    """The peer stopped sending before the framed body was complete."""


class MessageTooLarge(ValueError):
    """An HTTP/1 message exceeded its header or body byte budget."""


class H1Parser:
    REQ_RE = re.compile(
        rb"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|TRACE|CONNECT)\s+(\S+)\s+HTTP/(\d\.\d)\r?\n",
        re.IGNORECASE,
    )
    RESP_RE = re.compile(
        rb"^HTTP/(\d\.\d)\s+(\d{3})\s*(.*?)\r?\n",
        re.IGNORECASE,
    )

    @classmethod
    def read_message(
        cls, sock, timeout: float = 30.0, *, response_to: Optional[str] = None
    ) -> Tuple[bytes, bytes]:
        """Read one HTTP/1 message: ``(raw_headers, body)``.

        Pass ``response_to`` (the request method) when reading a response so a
        body with no length and no chunking is read until the peer closes.
        Raises :class:`TruncatedMessage` when a declared or chunked body is cut
        short, instead of returning a partial body as if it were complete.
        """
        sock.settimeout(timeout)
        raw = b""
        try:
            while b"\r\n\r\n" not in raw:
                try:
                    chunk = sock.recv(4096)
                except ssl.SSLWantReadError:
                    time.sleep(0.01)
                    continue
                if not chunk:
                    break
                if not raw and chunk[0] in (0x16, 0x14, 0x15, 0x17):
                    return b"", b""
                if not raw and chunk[:3] == b"PRI":
                    return b"", b""
                raw += chunk
                end = raw.find(b"\r\n\r\n")
                if (end + 4 if end >= 0 else len(raw)) > MAX_HEADER_BYTES:
                    raise MessageTooLarge(f"headers exceed {MAX_HEADER_BYTES} bytes")
        except (socket.timeout, ssl.SSLError, OSError):
            return b"", b""

        if not raw or b"\r\n\r\n" not in raw:
            return raw, b""

        header_end = raw.index(b"\r\n\r\n") + 4
        headers_raw = raw[:header_end]
        body = raw[header_end:]

        # Only CRLF may appear in a header block: a bare LF/CR/NUL is how one
        # field is smuggled inside another, so the message is refused.
        if re.search(rb"\r(?!\n)|(?<!\r)\n|\x00", headers_raw):
            return b"", b""
        pairs = cls.extract_header_pairs(headers_raw)
        if cls.ambiguous_framing(pairs):
            return b"", b""
        if response_to is not None and cls._response_is_bodiless(headers_raw, response_to):
            # HEAD, 1xx, 204 and 304 never carry a body whatever their
            # Content-Length says; reading one would hang or report a
            # truncation that did not happen.
            return headers_raw, b""
        hdrs = cls.extract_headers(headers_raw)
        cl_str = hdrs.get("content-length", "")
        te = hdrs.get("transfer-encoding", "").lower()

        cl = cl_str.strip()
        if cl:
            # ambiguous_framing has already refused anything but ASCII digits.
            if len(cl) > 18:
                raise MessageTooLarge(f"body exceeds {MAX_MESSAGE_BODY} bytes")
            total = int(cl)
            if total > MAX_MESSAGE_BODY:
                raise MessageTooLarge(f"body exceeds {MAX_MESSAGE_BODY} bytes")
            # Bytes past the declared length are the next pipelined message,
            # not part of this body.
            body = body[:total]
            remaining = total - len(body)
            while remaining > 0:
                try:
                    chunk = sock.recv(min(remaining, 8192))
                except (socket.timeout, ssl.SSLError, OSError) as exc:
                    raise TruncatedMessage(
                        f"body cut short: {total - remaining} of {total} bytes"
                    ) from exc
                if not chunk:
                    raise TruncatedMessage(
                        f"body cut short: {total - remaining} of {total} bytes"
                    )
                body += chunk
                remaining -= len(chunk)

        elif "chunked" in te:
            body = cls._read_chunked(sock, body)

        elif response_to is not None and cls._body_runs_to_close(headers_raw, response_to):
            body = cls._read_until_close(sock, body)

        elif response_to is None:
            # A request with no framing has no body; whatever follows the
            # headers is a pipelined request, which we do not serve.
            body = b""

        return headers_raw, body

    @classmethod
    def _response_is_bodiless(cls, headers_raw: bytes, request_method: str) -> bool:
        if request_method.upper() == "HEAD":
            return True
        pr = cls.parse_response_line(headers_raw)
        if not pr:
            return False
        status = pr[1]
        return 100 <= status < 200 or status in (204, 304)

    @classmethod
    def _body_runs_to_close(cls, headers_raw: bytes, request_method: str) -> bool:
        if cls.parse_response_line(headers_raw) is None:
            return False
        return not cls._response_is_bodiless(headers_raw, request_method)

    @classmethod
    def _read_until_close(cls, sock, already_read: bytes) -> bytes:
        parts = [already_read]
        size = len(already_read)
        while True:
            try:
                chunk = sock.recv(65536)
            except (socket.timeout, ssl.SSLError, OSError) as exc:
                raise TruncatedMessage("close-delimited body cut short") from exc
            if not chunk:
                return b"".join(parts)
            parts.append(chunk)
            size += len(chunk)
            if size > MAX_MESSAGE_BODY:
                raise MessageTooLarge(f"body exceeds {MAX_MESSAGE_BODY} bytes")

    @classmethod
    def _read_chunked(cls, sock, already_read: bytes) -> bytes:
        buf = already_read
        body = b""
        sock.settimeout(15.0)

        def more(n: int) -> bytes:
            try:
                data = sock.recv(n)
            except (socket.timeout, OSError) as exc:
                raise TruncatedMessage("chunked body cut short") from exc
            if not data:
                raise TruncatedMessage("chunked body cut short")
            return data

        while True:
            while b"\r\n" not in buf:
                buf += more(512)

            nl = buf.index(b"\r\n")
            size_line = buf[:nl].split(b";")[0].strip()
            buf = buf[nl + 2:]

            if not re.fullmatch(rb"[0-9A-Fa-f]{1,16}", size_line):
                raise TruncatedMessage(f"invalid chunk size {size_line[:20]!r}")
            sz = int(size_line, 16)

            if sz == 0:
                return body

            if len(body) + sz > MAX_MESSAGE_BODY:
                raise MessageTooLarge(f"body exceeds {MAX_MESSAGE_BODY} bytes")

            while len(buf) < sz + 2:
                buf += more(min(sz - len(buf) + 2, 8192))

            body += buf[:sz]
            buf = buf[sz + 2:]

    @classmethod
    def read_chunked_file(cls, rfile) -> bytes:
        """Decode a chunked body from a buffered file, trailers included.

        Reads through the final blank line so the next request on a keep-alive
        connection starts on a message boundary.
        """

        def line() -> bytes:
            data = rfile.readline(MAX_HEADER_BYTES + 1)
            if not data.endswith(b"\n"):
                raise TruncatedMessage("chunked body cut short")
            return data.rstrip(b"\r\n")

        body = bytearray()
        while True:
            size_line = line().split(b";")[0].strip()
            if not re.fullmatch(rb"[0-9A-Fa-f]{1,16}", size_line):
                raise TruncatedMessage(f"invalid chunk size {size_line[:20]!r}")
            sz = int(size_line, 16)
            if sz == 0:
                while line():
                    pass
                return bytes(body)
            if len(body) + sz > MAX_MESSAGE_BODY:
                raise MessageTooLarge(f"body exceeds {MAX_MESSAGE_BODY} bytes")
            data = rfile.read(sz)
            if len(data) != sz or line() != b"":
                raise TruncatedMessage("chunked body cut short")
            body += data

    @classmethod
    def extract_header_pairs(cls, raw: bytes) -> List[Tuple[str, str]]:
        """Header fields in wire order, repeated fields kept (name case preserved)."""
        pairs: List[Tuple[str, str]] = []
        end = raw.find(b"\r\n\r\n")
        section = raw[:end] if end != -1 else raw
        for line in section.split(b"\r\n")[1:]:
            if b":" in line:
                k, _, v = line.partition(b":")
                pairs.append((
                    k.decode("utf-8", errors="ignore").strip(),
                    v.decode("utf-8", errors="ignore").strip(),
                ))
        return pairs

    @classmethod
    def extract_headers(cls, raw: bytes) -> Dict[str, str]:
        """Lowercase dict view (last value wins); see extract_header_pairs."""
        return {k.lower(): v for k, v in cls.extract_header_pairs(raw)}

    @staticmethod
    def ambiguous_framing(pairs: List[Tuple[str, str]]) -> bool:
        """True for messages whose body length cannot be determined safely
        (request-smuggling shapes): conflicting or non-numeric Content-Length,
        or Content-Length together with Transfer-Encoding."""
        lengths = {v.strip() for k, v in pairs if k.lower() == "content-length"}
        has_te = any(k.lower() == "transfer-encoding" for k, _ in pairs)
        if lengths and has_te:
            return True
        if len(lengths) > 1:
            return True
        # str.isdigit() accepts characters int() rejects ("\u00b2"), so insist
        # on plain ASCII digits.
        return any(not (v.isascii() and v.isdigit()) for v in lengths)

    @classmethod
    def parse_request_line(cls, raw: bytes) -> Optional[Tuple[str, str, str]]:
        m = cls.REQ_RE.search(raw)
        if not m:
            return None
        return (
            m.group(1).decode("utf-8", errors="ignore"),
            m.group(2).decode("utf-8", errors="ignore"),
            m.group(3).decode("utf-8", errors="ignore"),
        )

    @classmethod
    def parse_response_line(cls, raw: bytes) -> Optional[Tuple[str, int, str]]:
        m = cls.RESP_RE.search(raw)
        if not m:
            return None
        return (
            m.group(1).decode("utf-8", errors="ignore"),
            int(m.group(2)),
            m.group(3).decode("utf-8", errors="ignore").strip(),
        )

    @classmethod
    def build_request(cls, req: InterceptedRequest) -> bytes:
        path = req.path or "/"
        # `expect` is dropped because the body has already been read in full:
        # forwarding it makes the origin answer 100 Continue first, and that
        # interim response would be taken for the final one.
        drop = {"proxy-connection", "proxy-authorization", "transfer-encoding",
                "host", "connection", "expect", REQUEST_ID_HEADER}
        if req.body:
            drop.add("content-length")
        pairs = [(k, v) for k, v in header_pairs(req.raw_headers, req.headers)
                 if k.lower() not in drop]
        pairs.append(
            ("host", format_authority(req.host, None if req.port in (80, 443) else req.port))
        )
        pairs.append(("connection", "close"))
        if req.body:
            pairs.append(("content-length", str(len(req.body))))
        lines = [f"{req.method} {path} HTTP/1.1".encode()]
        for k, v in pairs:
            lines.append(f"{k}: {v}".encode())
        lines += [b"", b""]
        return b"\r\n".join(lines) + req.body

    @classmethod
    def build_response(cls, resp: InterceptedResponse, request_method: str = "GET") -> bytes:
        """Serialize a response with exactly one correct length framing.

        Raises :class:`AmbiguousFraming` for conflicting length headers.
        """
        headers, length, send_body = response_framing(
            resp.status_code,
            request_method,
            resp.body,
            header_pairs(resp.raw_headers, resp.headers),
        )
        status_text = resp.status_text or "OK"
        lines = [f"HTTP/1.1 {resp.status_code} {status_text}".encode()]
        for k, v in headers:
            lines.append(f"{k}: {v}".encode())
        lines.append(b"connection: close")
        if length is not None:
            lines.append(f"content-length: {length}".encode())
        lines += [b"", b""]
        return b"\r\n".join(lines) + (resp.body if send_body else b"")


class TLSContextFactory:
    CIPHERS = (
        "ECDHE-ECDSA-AES128-GCM-SHA256:"
        "ECDHE-RSA-AES128-GCM-SHA256:"
        "ECDHE-ECDSA-AES256-GCM-SHA384:"
        "ECDHE-RSA-AES256-GCM-SHA384:"
        "ECDHE-ECDSA-CHACHA20-POLY1305:"
        "ECDHE-RSA-CHACHA20-POLY1305:"
        "DHE-RSA-AES128-GCM-SHA256:"
        "DHE-RSA-AES256-GCM-SHA384"
    )

    @classmethod
    def client_context(cls, alpn: Optional[List[str]] = None) -> ssl.SSLContext:
        ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        try:
            ctx.set_ciphers(cls.CIPHERS)
        except ssl.SSLError:
            ctx.set_ciphers("DEFAULT:@SECLEVEL=1")
        protos = alpn if alpn else ["h2", "http/1.1"]
        ctx.set_alpn_protocols(protos)
        return ctx

    @classmethod
    def server_context(
        cls,
        cert_path: str,
        key_path: str,
        alpn: Optional[List[str]] = None,
    ) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        try:
            ctx.set_ciphers(cls.CIPHERS)
        except ssl.SSLError:
            ctx.set_ciphers("DEFAULT:@SECLEVEL=1")
        protos = alpn if alpn else ["h2", "http/1.1"]
        ctx.set_alpn_protocols(protos)
        return ctx


class MITMHandshaker:
    """we use override_ip to force tool to pass body direct to server ip not through web """
    def __init__(self, ca: CertificateAuthority, override_ip: Optional[str] = None,
                 proxy_rotator: Optional[ProxyRotator] = None,
                 destination_policy: Optional[DestinationPolicy] = None):
        self.ca          = ca
        self.override_ip = override_ip
        self._proxy_rotator = proxy_rotator
        self._policy = destination_policy

    def _open_raw_upstream(self, hostname: str, port: int) -> socket.socket:
        connect_host = self.override_ip if self.override_ip else hostname
        if self._policy is not None:
            self._policy.check(hostname, port, resolve=False)
            self._policy.check(connect_host, port, resolve=not self._proxy_rotator)
        if self._proxy_rotator:
            return self._proxy_rotator.create_connection(connect_host, port, timeout=15)
        if self._policy is not None:
            return self._policy.create_connection(connect_host, port, 15)
        sock = socket.create_connection((connect_host, port), timeout=15)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return sock

    def connect_upstream(self, hostname: str, port: int) -> Optional[ssl.SSLSocket]:
        """A fresh HTTP/1.1 TLS connection to the origin, or None on failure.

        Used to retry on a new socket: every upstream request goes out with
        ``Connection: close``, so the first socket is finished by then.
        """
        raw = None
        try:
            raw = self._open_raw_upstream(hostname, port)
            ctx = TLSContextFactory.client_context(alpn=["http/1.1"])
            return ctx.wrap_socket(raw, server_hostname=hostname)
        except Exception:
            if raw is not None:
                with contextlib.suppress(Exception):
                    raw.close()
            return None

    def perform(self, client_sock: socket.socket, hostname: str, port: int) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "success": False,
            "client_tls": None,
            "server_tls": None,
            "alpn": "http/1.1",
            "error": None,
        }
        server_raw = None
        client_tls = None

        try:
            cert_path, key_path = self.ca.get_certificate_for_host(hostname)
            server_ctx = TLSContextFactory.server_context(cert_path, key_path)
            client_tls = server_ctx.wrap_socket(client_sock, server_side=True)

            client_alpn   = client_tls.selected_alpn_protocol() or "http/1.1"
            upstream_alpn = ["h2", "http/1.1"] if client_alpn == "h2" and H2_AVAILABLE else ["http/1.1"]

            server_raw = self._open_raw_upstream(hostname, port)
            client_ctx = TLSContextFactory.client_context(alpn=upstream_alpn)
            server_tls = client_ctx.wrap_socket(server_raw, server_hostname=hostname)

            negotiated = server_tls.selected_alpn_protocol() or "http/1.1"

            result.update({
                "success":    True,
                "client_tls": client_tls,
                "server_tls": server_tls,
                "alpn":       negotiated,
            })

        except ssl.SSLError as e:
            result["error"] = f"SSL: {e}"
            for s in [client_tls, server_raw]:
                if s:
                    try:
                        s.close()
                    except Exception:
                        pass
        except Exception as e:
            result["error"] = str(e)
            for s in [client_tls, server_raw]:
                if s:
                    try:
                        s.close()
                    except Exception:
                        pass

        return result


class H2SessionHandler:
    def __init__(
        self,
        client_tls,
        server_tls,
        host: str,
        port: int,
        server_alpn: str,
        callbacks: Dict,
        magic: "Magic",
        advisor: "ResponseAdvisor",
        is_waf_block: Callable,
        record_sink: Callable[[ProxyRecord], None],
        reconnect: Optional[Callable[[], Optional[Any]]] = None,
    ):
        self.client_tls = client_tls
        self.server_tls = server_tls
        self._reconnect = reconnect
        self.host = host
        self.port = port
        self.server_alpn = server_alpn
        self.callbacks = callbacks
        self.magic = magic
        self.advisor = advisor
        # Records must go through the sink: it is RecordStore.append, which
        # also does metrics accounting and spool eviction. Appending straight
        # to the buffer skips both, silently.
        self.record_sink = record_sink
        self.is_waf_block = is_waf_block

    def _make_client_h2(self) -> Optional[H2Connection]:
        if not H2_AVAILABLE:
            return None
        try:
            c = H2Connection(self.client_tls, is_server=True, hostname=self.host)
            c.initiate()
            return c
        except Exception:
            return None

    def _make_server_h2(self) -> Optional[H2Connection]:
        if not H2_AVAILABLE:
            return None
        try:
            c = H2Connection(self.server_tls, is_server=False, hostname=self.host)
            c.initiate()
            return c
        except Exception:
            return None

    def _make_server_h1(self) -> bool:
        return True

    def handle(self) -> List[ProxyRecord]:
        if self.server_alpn == "h2" and H2_AVAILABLE:
            return self._handle_h2_to_h2()
        elif self.server_alpn == "h2" and not H2_AVAILABLE:
            return self._relay_raw()
        else:
            return self._handle_h1_to_h1()

    def _handle_h2_to_h2(self) -> List[ProxyRecord]:
        records: "_deque[ProxyRecord]" = _deque(maxlen=MAX_RETAINED_RECORDS)
        client_h2 = self._make_client_h2()
        server_h2 = self._make_server_h2()
        if not client_h2 or not server_h2:
            return self._relay_raw()

        pending = StreamTable()
        response_store = StreamTable()
        reset_events = getattr(h2.events, "StreamReset", ())

        def emit(req_info, resp_info, transport_error=""):
            status = int(resp_info["headers"].get(":status", 0))
            req = InterceptedRequest(
                timestamp=time.time(),
                method=req_info["headers"].get(":method", "GET"),
                path=req_info["headers"].get(":path", "/"),
                host=self.host,
                port=self.port,
                url=f"https://{self.host}:{self.port}{req_info['headers'].get(':path','/')}",
                headers={k: v for k, v in req_info["headers"].items() if not k.startswith(":")},
                body=req_info["body"],
                is_https=True,
                http_version="2",
            )
            resp = InterceptedResponse(
                timestamp=time.time(),
                status_code=status,
                headers={k: v for k, v in resp_info["headers"].items() if not k.startswith(":")},
                body=resp_info["body"],
                is_https=True,
                http_version="2",
            )
            resp.transport_error = transport_error
            ops = operation_states("h2", observed=not transport_error)
            record = ProxyRecord(
                request=req,
                response=resp,
                operations=ops,
                technique_applied=verified_operations(ops),
                passed=200 <= status < 400,
                blocked=self.is_waf_block(status),
                outcome=classify_outcome(resp),
                intercepted_https=True,
                decryption_successful=True,
            )
            records.append(record)
            self.record_sink(record)
            if self.callbacks.get("record"):
                self.callbacks["record"](record)

        def _reset_code(ev) -> int:
            return int(getattr(ev, "error_code", 0) or 0)

        def fail_stream(sid, exc):
            """A forwarding error ends that stream visibly, never silently."""
            req_info = pending.pop(sid)
            resp_info = response_store.pop(sid)
            for conn in (client_h2, server_h2):
                conn.reset_stream(sid, error_code=2)  # INTERNAL_ERROR
            if req_info is not None:
                emit(
                    req_info,
                    resp_info or {"headers": {":status": "502"}, "body": b""},
                    type(exc).__name__,
                )

        def start_reader(conn):
            """Read a connection on its own thread, apart from forwarding.

            A pump that blocks forwarding (waiting on the other side's flow
            control window) must not stop reading its own socket: the
            WINDOW_UPDATE that would unblock the other pump arrives on it.
            With reads and forwards on one thread, two blocked pumps wait on
            each other forever. Unacknowledged DATA is bounded by the windows,
            so the queue is bounded by the protocol rather than a guess.
            """
            q: "_queue.Queue" = _queue.Queue()

            def read():
                try:
                    while True:
                        evs = conn.recv_events(timeout=30)
                        if evs:
                            q.put(evs)
                            continue
                        # No events: the end only if the peer closed or went
                        # silent. A read that stopped mid-frame must not end
                        # the stream. Objects without these flags (test
                        # doubles) keep the old meaning: empty is the end.
                        if getattr(conn, "closed", True) or getattr(
                            conn, "timed_out", True
                        ):
                            return
                finally:
                    # Whatever ended the reader, the pump must wake up.
                    q.put(None)

            threading.Thread(target=read, daemon=True).start()
            return q

        client_q = start_reader(client_h2)
        server_q = start_reader(server_h2)

        def stop_all():
            # A closed side cannot deliver or accept anything, so the other
            # pump would only wait out its read timeout. Closing both wakes it.
            for conn in (client_h2, server_h2):
                conn.close()
                with contextlib.suppress(OSError):
                    conn.sock.shutdown(socket.SHUT_RDWR)

        def pump_client():
            while True:
                events = client_q.get()
                if not events:
                    if getattr(client_h2, "closed", False):
                        stop_all()
                    break
                for ev in events:
                    if isinstance(ev, h2.events.RequestReceived):
                        pending.open(ev.stream_id, dict(ev.headers))
                        server_stream_id = ev.stream_id
                        try:
                            server_h2.send_headers(
                                server_stream_id,
                                [(k, v) for k, v in ev.headers],
                                end_stream=ev.stream_ended is not None,
                            )
                        except Exception as exc:
                            fail_stream(ev.stream_id, exc)

                    elif isinstance(ev, h2.events.DataReceived):
                        sid = ev.stream_id
                        pending.append_body(sid, ev.data)
                        try:
                            client_h2.acknowledge(sid, ev.flow_controlled_length)
                            server_h2.send_data(sid, ev.data, end_stream=False)
                        except Exception as exc:
                            fail_stream(sid, exc)

                    elif isinstance(ev, h2.events.TrailersReceived):
                        # Request trailers (e.g. gRPC) must reach the origin; the
                        # StreamEnded that follows finds the stream already ended.
                        try:
                            server_h2.send_trailers(
                                ev.stream_id, [(k, v) for k, v in ev.headers]
                            )
                        except Exception as exc:
                            fail_stream(ev.stream_id, exc)

                    elif isinstance(ev, h2.events.StreamEnded):
                        sid = ev.stream_id
                        pending.mark_done(sid)
                        try:
                            server_h2.end_stream(sid)
                        except Exception as exc:
                            fail_stream(sid, exc)

                    elif isinstance(ev, reset_events):
                        # The client gave up on the stream: tell the origin, or
                        # it keeps the stream (and its concurrency slot) open.
                        pending.pop(ev.stream_id)
                        response_store.pop(ev.stream_id)
                        server_h2.reset_stream(ev.stream_id, _reset_code(ev))

                    elif isinstance(ev, h2.events.WindowUpdated):
                        pass

                    elif isinstance(ev, h2.events.ConnectionTerminated):
                        return

        def pump_server():
            while True:
                events = server_q.get()
                if not events:
                    if getattr(server_h2, "closed", False):
                        stop_all()
                    break
                for ev in events:
                    if isinstance(ev, h2.events.ResponseReceived):
                        sid = ev.stream_id
                        response_store.open(sid, dict(ev.headers))
                        try:
                            client_h2.send_headers(
                                sid,
                                [(k, v) for k, v in ev.headers],
                                end_stream=ev.stream_ended is not None,
                            )
                        except Exception as exc:
                            fail_stream(sid, exc)

                    elif isinstance(ev, h2.events.DataReceived):
                        sid = ev.stream_id
                        response_store.append_body(sid, ev.data)
                        try:
                            server_h2.acknowledge(sid, ev.flow_controlled_length)
                            client_h2.send_data(sid, ev.data, end_stream=False)
                        except Exception as exc:
                            fail_stream(sid, exc)

                    elif isinstance(ev, h2.events.TrailersReceived):
                        # Response trailers (grpc-status!) must reach the client.
                        try:
                            client_h2.send_trailers(
                                ev.stream_id, [(k, v) for k, v in ev.headers]
                            )
                        except Exception as exc:
                            fail_stream(ev.stream_id, exc)

                    elif isinstance(ev, h2.events.StreamEnded):
                        sid = ev.stream_id
                        req_info = pending.pop(sid)
                        resp_info = response_store.pop(sid)
                        if req_info is not None and resp_info is not None:
                            emit(req_info, resp_info)
                        try:
                            client_h2.end_stream(sid)
                        except Exception as exc:
                            fail_stream(sid, exc)

                    elif isinstance(ev, reset_events):
                        # The origin reset the stream: relay it, or the client
                        # waits on a stream that will never complete.
                        # Reset streams are released without a record, as
                        # before; only the relaying is new.
                        sid = ev.stream_id
                        pending.pop(sid)
                        response_store.pop(sid)
                        client_h2.reset_stream(sid, _reset_code(ev))

                    elif isinstance(ev, h2.events.ConnectionTerminated):
                        # h2 treats every frame after a GOAWAY as a protocol
                        # error, so streams still in flight cannot be drained.
                        # Fail them now, visibly: a stream above last_stream_id
                        # was never processed (REFUSED_STREAM lets the client
                        # retry it). Then close, instead of leaving the client
                        # waiting until its own timeout.
                        last = int(getattr(ev, "last_stream_id", 0) or 0)
                        for sid in pending.ids():
                            if sid > last:
                                client_h2.reset_stream(sid, 7)
                            fail_stream(sid, UpstreamGoAway())
                        stop_all()
                        return

        t_client = threading.Thread(target=pump_client, daemon=True)
        t_server = threading.Thread(target=pump_server, daemon=True)
        t_client.start()
        t_server.start()
        # A connection ends when a side closes or goes idle (the readers'
        # timeout), not after a fixed time: SSE, gRPC streams and big downloads
        # keep it busy for as long as they run. The cap is only a backstop
        # against a pump stuck in a socket call.
        deadline = time.monotonic() + H2_MAX_CONNECTION_SECONDS
        for worker in (t_client, t_server):
            worker.join(timeout=max(0.0, deadline - time.monotonic()))

        try:
            client_h2.close()
        except Exception:
            pass
        try:
            server_h2.close()
        except Exception:
            pass
        return list(records)

    def _handle_h1_to_h1(self) -> List[ProxyRecord]:
        records = []
        while True:
            try:
                req_headers_raw, req_body = H1Parser.read_message(self.client_tls, timeout=30)
            except (MessageTooLarge, TruncatedMessage):
                break
            if not req_headers_raw:
                break
            if req_headers_raw[:3] == b"PRI":
                records.extend(self._relay_raw())
                break

            parsed = H1Parser.parse_request_line(req_headers_raw)
            if not parsed:
                break
            method, path, version = parsed
            hdrs = H1Parser.extract_headers(req_headers_raw)
            raw_hdrs = H1Parser.extract_header_pairs(req_headers_raw)

            req = InterceptedRequest(
                timestamp=time.time(),
                method=method,
                path=path,
                host=self.host,
                port=self.port,
                url=f"https://{format_authority(self.host, self.port)}{path}",
                headers=hdrs,
                raw_headers=raw_hdrs,
                body=req_body,
                is_https=True,
                http_version="1.1",
            )

            if self.callbacks.get("request"):
                self.callbacks["request"](req)

            magic_state = self.magic.apply()

            raw_to_send = H1Parser.build_request(req)
            try:
                self.server_tls.sendall(raw_to_send)
            except Exception:
                break

            try:
                resp_headers_raw, resp_body = H1Parser.read_message(
                    self.server_tls, timeout=30, response_to=req.method
                )
            except (MessageTooLarge, TruncatedMessage):
                break
            if not resp_headers_raw:
                break

            pr = H1Parser.parse_response_line(resp_headers_raw)
            resp = InterceptedResponse(timestamp=time.time(), is_https=True, http_version="1.1")
            if pr:
                resp.status_code = pr[1]
                resp.status_text = pr[2]
            resp.headers = H1Parser.extract_headers(resp_headers_raw)
            resp.raw_headers = H1Parser.extract_header_pairs(resp_headers_raw)
            resp.body = resp_body

            if self.callbacks.get("response"):
                self.callbacks["response"](resp)

            decision = self.advisor.advise(resp, req, ProxyRecord())
            if decision.action in ("retry", "rotate_and_retry"):
                if decision.rotate_ip:
                    self.magic._bind_to_tor()
                if decision.delay > 0:
                    time.sleep(decision.delay)
                try:
                    fresh = self._reconnect() if self._reconnect else None
                    if fresh is None:
                        # No way to open a new upstream socket: the old one
                        # was sent Connection: close, so resending on it
                        # cannot work. Keep the first response.
                        raise OSError("no upstream to retry on")
                    with contextlib.suppress(Exception):
                        self.server_tls.close()
                    self.server_tls = fresh
                    self.server_tls.sendall(raw_to_send)
                    rh2, rb2 = H1Parser.read_message(
                        self.server_tls, timeout=30, response_to=req.method
                    )
                    if rh2:
                        pr2 = H1Parser.parse_response_line(rh2)
                        if pr2:
                            resp.status_code = pr2[1]
                            resp.status_text = pr2[2]
                        resp.headers = H1Parser.extract_headers(rh2)
                        resp.raw_headers = H1Parser.extract_header_pairs(rh2)
                        resp.body = rb2
                except Exception:
                    pass

            try:
                out = H1Parser.build_response(resp, req.method)
            except AmbiguousFraming:
                break
            try:
                self.client_tls.sendall(out)
            except Exception:
                break

            ops = operation_states(
                "http/1.1", magic_state, observed=resp.status_code != 0
            )
            record = ProxyRecord(
                request=req,
                response=resp,
                operations=ops,
                technique_applied=verified_operations(ops),
                passed=200 <= resp.status_code < 400,
                blocked=self.is_waf_block(resp.status_code),
                outcome=classify_outcome(resp),
                intercepted_https=True,
                decryption_successful=True,
            )
            records.append(record)
            self.record_sink(record)
            if self.callbacks.get("record"):
                self.callbacks["record"](record)

            if hdrs.get("connection", "").lower() == "close":
                break

        return records

    def _relay_raw(self) -> List[ProxyRecord]:
        try:
            self.client_tls.setblocking(False)
            self.server_tls.setblocking(False)
            socks = [self.client_tls, self.server_tls]
            while True:
                try:
                    readable, _, exc = select.select(socks, [], socks, 2.0)
                    if exc:
                        break
                    if self.client_tls in readable:
                        try:
                            d = self.client_tls.read(8192)
                            if not d:
                                break
                            self.server_tls.sendall(d)
                        except ssl.SSLWantReadError:
                            pass
                        except Exception:
                            break
                    if self.server_tls in readable:
                        try:
                            d = self.server_tls.read(8192)
                            if not d:
                                break
                            self.client_tls.sendall(d)
                        except ssl.SSLWantReadError:
                            pass
                        except Exception:
                            break
                except Exception:
                    break
        except Exception:
            pass
        return []


class ThreadedHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class Interceptor:
    _policy: Optional[DestinationPolicy] = None

    def __init__(
        self,
        listen_host: str = "127.0.0.1",
        listen_port: int = 8080,
        intercept_https: bool = True,
        tor_control_port: int = 9051,
        tor_password: str = "",
        tor_rotate_every: int = 5,
        override_ip: Optional[str] = None,
        target_host: Optional[str] = None,
        upstream_proxies: Optional[List[str]] = None,
        record_limit: int = 20000,
        record_spool_path: Optional[str] = None,
        record_spool_max_bytes: int = 50 * 1024 * 1024,
        destination_policy: Optional[DestinationPolicy] = None,
    ):
        self._policy = destination_policy
        self._host = listen_host
        self._port = listen_port
        self._override_ip = override_ip
        self._running = False
        self._server: Optional[ThreadedHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._record_store = RecordStore(
            record_limit=record_limit,
            spool_path=record_spool_path,
            spool_max_bytes=record_spool_max_bytes,
        )

        self._proxy_rotator = ProxyRotator(proxy_urls=upstream_proxies) if upstream_proxies else None

        self.ca = CertificateAuthority()
        self._handshaker = MITMHandshaker(
            self.ca,
            override_ip=self._override_ip,
            proxy_rotator=self._proxy_rotator,
            destination_policy=destination_policy,
        )
        self._forwarder = Forwarder()

        self._tor = TorRotator(
            control_port=tor_control_port,
            control_password=tor_password,
            min_rotate_interval=10,
        )
        self._tcp_manip = TCPOptionsManipulator()
        self._tls_fp = TLSFingerprinter()
        self._magic = Magic(
            tcp=self._tcp_manip,
            tls=self._tls_fp,
            tor=self._tor,
            rotate_every=tor_rotate_every,
        )
        self._advisor = ResponseAdvisor(self._magic)

        self.intercept_https = intercept_https
        self.https_intercepted = 0
        self.https_tunneled = 0
        self.https_errors = 0

        self._callbacks: Dict[str, Optional[Callable]] = {
            "request": None,
            "response": None,
            "record": None,
        }

    def set_on_request(self, cb: Callable): self._callbacks["request"] = cb
    def set_on_response(self, cb: Callable): self._callbacks["response"] = cb
    def set_on_record(self, cb: Callable): self._callbacks["record"] = cb

    def _is_waf_block(self, code: int) -> bool:
        return code in WAF_BLOCK_STATUSES

    def _create_upstream_connection(self, host: str, port: int, timeout: int = 15) -> socket.socket:
        if self._policy is not None:
            if self._proxy_rotator:
                self._policy.check(host, port, resolve=False)
            else:
                return self._policy.create_connection(host, port, timeout)
        if self._proxy_rotator:
            return self._proxy_rotator.create_connection(host, port, timeout)
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return sock

    def _process_http_request(self, req: InterceptedRequest) -> InterceptedResponse:
        resp = InterceptedResponse(timestamp=time.time())
        start = time.time()
        sock = None
        try:
            parsed = urlparse(req.url)
            host = parsed.hostname or req.host
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            path = parsed.path or "/"
            if parsed.query:
                path += f"?{parsed.query}"
            req.path = path
            req.host = host
            req.port = port

            connect_host = self._override_ip or host
            sock = self._create_upstream_connection(connect_host, port, timeout=30)

            if parsed.scheme == "https":
                ctx = TLSContextFactory.client_context(alpn=["http/1.1"])
                sock = ctx.wrap_socket(sock, server_hostname=host)

            sock.sendall(H1Parser.build_request(req))
            resp_headers_raw, resp_body = H1Parser.read_message(
                sock, timeout=30, response_to=req.method
            )

            if resp_headers_raw:
                pr = H1Parser.parse_response_line(resp_headers_raw)
                if pr:
                    resp.status_code = pr[1]
                    resp.status_text = pr[2]
                resp.headers = H1Parser.extract_headers(resp_headers_raw)
                resp.raw_headers = H1Parser.extract_header_pairs(resp_headers_raw)
                resp.body = resp_body
                resp.is_https = parsed.scheme == "https"
            resp.response_time = time.time() - start

        except Exception as e:
            resp.status_code = 502
            resp.status_text = "Bad Gateway"
            resp.transport_error = type(e).__name__
            resp.body = f"Proxy Error: {e}".encode()
            resp.response_time = time.time() - start
        finally:
            if sock:
                try:
                    sock.close()
                except Exception:
                    pass
        return resp

    def _handle_tunnel(self, client_sock: socket.socket, server_sock: socket.socket):
        client_sock.setblocking(False)
        server_sock.setblocking(False)
        socks = [client_sock, server_sock]
        try:
            while True:
                readable, _, exc = select.select(socks, [], socks, 1.0)
                if exc:
                    break
                for s in readable:
                    other = server_sock if s is client_sock else client_sock
                    try:
                        data = s.recv(8192)
                        if not data:
                            return
                        other.sendall(data)
                    except Exception:
                        return
        except Exception:
            pass

    def get_records(self) -> List[ProxyRecord]:
        return self._record_store.get_records()

    def get_records_since(self, after: int) -> "tuple[List[ProxyRecord], int]":
        return self._record_store.records_since(after)

    def clear_records(self):
        self._record_store.clear()

    def export_ca_certificates(self, export_dir: Optional[str] = None) -> Dict[str, str]:
        return self.ca.export_ca_certificates(export_dir)

    def export_ca_private_bundle(
        self, password: str | bytes, export_dir: Optional[str] = None
    ) -> str:
        return self.ca.export_ca_private_bundle(password, export_dir)

    def _spill_record(self, record: ProxyRecord):
        self._record_store.spill_record(record)

    def _rotate_spool_if_needed_unlocked(self):
        self._record_store._rotate_spool_if_needed_unlocked()

    def get_spooled_records(self, limit: int = 200) -> List[Dict[str, Any]]:
        return self._record_store.get_spooled_records(limit=limit)

    def get_metrics(self) -> Dict[str, Any]:
        return self._record_store.get_metrics()

    def _append_record(self, record: ProxyRecord):
        self._record_store.append(record)

    def start(self):
        self._running = True
        interceptor_ref = self

        class ProxyHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = 60

            def log_message(self, fmt, *args):
                pass
           
            def handle_one_request(self):
                try:
                    super().handle_one_request()
                except (OSError, ConnectionResetError, BrokenPipeError):
                    pass

            def handle(self):
                try:
                    super().handle()
                except (OSError, ConnectionResetError, BrokenPipeError):
                    pass
           
           
           
            def _parse_request(self) -> InterceptedRequest:
                req = InterceptedRequest(timestamp=time.time())
                req.method = self.command
                req.path = self.path
                req.headers = {k.lower(): v for k, v in self.headers.items()}
                req.raw_headers = list(self.headers.items())
                req.host = self.headers.get("Host", "")
                try:
                    parsed = urlparse(self.path)
                except ValueError as exc:
                    raise AuthorityError(f"bad request target: {exc}") from exc
                absolute = bool(parsed.scheme and parsed.netloc)
                if absolute:
                    req.url = self.path
                    try:
                        req.host = parsed.hostname or ""
                        req.port = parsed.port or (443 if parsed.scheme == "https" else 80)
                    except ValueError as exc:
                        raise AuthorityError(f"bad URL authority: {exc}") from exc
                    parse_authority(format_authority(req.host, req.port))
                else:
                    req.host, req.port = parse_authority(req.host, 80)
                if not absolute:
                    req.url = f"http://{format_authority(req.host, req.port)}{self.path}"
                cookie_hdr = self.headers.get("Cookie", "")
                if cookie_hdr:
                    for part in cookie_hdr.split(";"):
                        if "=" in part:
                            ck, _, cv = part.strip().partition("=")
                            req.cookies[ck.strip()] = cv.strip()
                if parsed.query:
                    req.query_params = parse_qs(parsed.query)
                req.body = self._read_body()
                return req

            def _read_body(self) -> bytes:
                pairs = list(self.headers.items())
                if H1Parser.ambiguous_framing(pairs):
                    raise TruncatedMessage("ambiguous request framing")
                if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
                    return H1Parser.read_chunked_file(self.rfile)
                cl = int(self.headers.get("Content-Length", 0) or 0)
                if cl > MAX_MESSAGE_BODY:
                    raise MessageTooLarge(f"body exceeds {MAX_MESSAGE_BODY} bytes")
                body = self.rfile.read(cl) if cl > 0 else b""
                if len(body) != cl:
                    raise TruncatedMessage(f"body cut short: {len(body)} of {cl} bytes")
                return body

            def _dispatch(self):
                try:
                    req = self._parse_request()
                    if interceptor_ref._callbacks["request"]:
                        interceptor_ref._callbacks["request"](req)
                    magic_state = interceptor_ref._magic.apply()
                    resp = interceptor_ref._process_http_request(req)
                    ops = operation_states(
                        "http/1.1", magic_state, observed=not resp.transport_error
                    )
                    record = ProxyRecord(
                        request=req,
                        response=resp,
                        operations=ops,
                        technique_applied=verified_operations(ops),
                        passed=200 <= resp.status_code < 400,
                        blocked=interceptor_ref._is_waf_block(resp.status_code),
                        outcome=classify_outcome(resp),
                    )
                    interceptor_ref._append_record(record)
                    if interceptor_ref._callbacks["record"]:
                        interceptor_ref._callbacks["record"](record)
                    interceptor_ref._forwarder.forward(resp, self)
                except AuthorityError as e:
                    try:
                        self.send_error(400, f"bad request authority: {e}")
                    except Exception:
                        pass
                except MessageTooLarge as e:
                    self.close_connection = True
                    try:
                        self.send_error(413, str(e))
                    except Exception:
                        pass
                except TruncatedMessage as e:
                    self.close_connection = True
                    try:
                        self.send_error(400, f"bad request body: {e}")
                    except Exception:
                        pass
                except Exception as e:
                    try:
                        self.send_error(502, str(e))
                    except Exception:
                        pass

            def do_GET(self): self._dispatch()
            def do_POST(self): self._dispatch()
            def do_PUT(self): self._dispatch()
            def do_DELETE(self): self._dispatch()
            def do_PATCH(self): self._dispatch()
            def do_HEAD(self): self._dispatch()
            def do_OPTIONS(self): self._dispatch()

            def do_CONNECT(self):
                try:
                    remote_host, remote_port = parse_authority(self.path, 443)
                except AuthorityError as exc:
                    self.send_error(400, f"bad CONNECT authority: {exc}")
                    return
                if interceptor_ref.intercept_https:
                    self.send_response(200, "Connection Established")
                    self.send_header("Proxy-Agent", "EvilWAF")
                    self.end_headers()
                    try:
                        self.wfile.flush()
                    except Exception:
                        pass

                    result = interceptor_ref._handshaker.perform(
                        self.request, remote_host, remote_port
                    )

                    if result["success"]:
                        interceptor_ref.https_intercepted += 1
                        handler = H2SessionHandler(
                            client_tls=result["client_tls"],
                            server_tls=result["server_tls"],
                            host=remote_host,
                            port=remote_port,
                            server_alpn=result["alpn"],
                            callbacks=interceptor_ref._callbacks,
                            magic=interceptor_ref._magic,
                            advisor=interceptor_ref._advisor,
                            is_waf_block=interceptor_ref._is_waf_block,
                            record_sink=interceptor_ref._append_record,
                            reconnect=lambda h=remote_host, p=remote_port: (
                                interceptor_ref._handshaker.connect_upstream(h, p)
                            ),
                        )
                        handler.handle()
                        try:
                            result["client_tls"].close()
                        except Exception:
                            pass
                        try:
                            result["server_tls"].close()
                        except Exception:
                            pass
                        return
                    else:
                        # perform() has already read the client's handshake
                        # and closed both sockets, so there is nothing left
                        # to tunnel: opening an upstream connection here only
                        # leaked it and over-counted https_tunneled.
                        interceptor_ref.https_errors += 1
                        return

                try:
                    remote_sock = interceptor_ref._create_upstream_connection(remote_host, remote_port, timeout=15)
                    self.send_response(200, "Connection Established")
                    self.send_header("Proxy-Agent", "EvilWAF")
                    self.end_headers()
                    try:
                        self.wfile.flush()
                    except Exception:
                        pass
                    interceptor_ref.https_tunneled += 1
                    interceptor_ref._handle_tunnel(self.request, remote_sock)
                    try:
                        remote_sock.close()
                    except Exception:
                        pass
                except Exception as e:
                    try:
                        self.send_error(502, str(e))
                    except Exception:
                        pass

        try:
            self._server = ThreadedHTTPServer((self._host, self._port), ProxyHandler)
            # Resolve the address the OS actually bound. With listen_port=0 the
            # requested port is ephemeral, so the readiness probe below and
            # get_listen_address() must both use the real one.
            bound = getattr(self._server, "server_address", None)
            if isinstance(bound, tuple) and len(bound) >= 2:
                self._host, self._port = bound[0], bound[1]
            self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
            self._thread.start()
            time.sleep(0.3)
            test = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            test.settimeout(2)
            try:
                if test.connect_ex((self._host, self._port)) != 0:
                    raise RuntimeError(f"Failed to bind on {self._host}:{self._port}")
            finally:
                test.close()
        except Exception as e:
            self._running = False
            raise RuntimeError(f"Failed to start proxy: {e}")

    def stop(self):
        self._running = False
        if self._server:
            self._server.shutdown()
            self._server.server_close()
        self._record_store.close()
        self.ca.cleanup()

    def is_running(self) -> bool:
        return self._running

    def get_listen_address(self) -> str:
        return format_authority(self._host, self._port)


def create_interceptor(
    listen_host: str = "127.0.0.1",
    listen_port: int = 8080,
    intercept_https: bool = True,
    tor_control_port: int = 9051,
    tor_password: str = "",
    tor_rotate_every: int = 5,
    override_ip: Optional[str] = None,
    target_host: Optional[str] = None,
    upstream_proxies: Optional[List[str]] = None,
    record_limit: int = 20000,
    record_spool_path: Optional[str] = None,
    record_spool_max_bytes: int = 50 * 1024 * 1024,
    destination_policy: Optional[DestinationPolicy] = None,
) -> Interceptor:
    return Interceptor(
        listen_host=listen_host,
        listen_port=listen_port,
        intercept_https=intercept_https,
        tor_control_port=tor_control_port,
        tor_password=tor_password,
        tor_rotate_every=tor_rotate_every,
        override_ip=override_ip,
        target_host=target_host,
        upstream_proxies=upstream_proxies,
        record_limit=record_limit,
        record_spool_path=record_spool_path,
        record_spool_max_bytes=record_spool_max_bytes,
        destination_policy=destination_policy,
    )
    
