"""Transport budgets for the MCP HTTP listener (SEC-004)."""

from __future__ import annotations

import json
import socket
import threading
import time
import unittest
from unittest import mock

from _deps import install_dependency_stubs

install_dependency_stubs()

import evilwaf.core.mcp_http as mh  # noqa: E402
from evilwaf.core.mcp_scope import TargetScope  # noqa: E402


class Base(unittest.TestCase):
    def start(self, **kw):
        self.server, self.token = mh.build_http_server(
            "127.0.0.1", 0, TargetScope([]), **kw
        )
        self.port = self.server.server_address[1]
        self.sid = self.server.claim()
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.socks = []
        self.addCleanup(self.stop)

    def stop(self):
        for s in self.socks:
            try:
                s.close()
            except OSError:
                pass
        self.server.shutdown()
        self.server.server_close()

    def conn(self):
        s = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        self.socks.append(s)
        return s

    def head(self, extra="", method="POST", accept="application/json"):
        return (
            f"{method} /mcp HTTP/1.1\r\nHost: x\r\n"
            f"Authorization: Bearer {self.token}\r\nAccept: {accept}\r\n"
            f"Mcp-Session-Id: {self.sid}\r\n{extra}"
        ).encode()

    def status(self, sock):
        data = b""
        while b"\r\n" not in data:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
        return int(data.split(b" ")[1]) if data else None


class FramingTest(Base):
    def test_valid_post_still_works(self):
        self.start()
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode()
        s = self.conn()
        s.sendall(self.head(f"Content-Length: {len(body)}\r\n\r\n") + body)
        self.assertEqual(self.status(s), 200)

    def _expect(self, extra, code):
        self.start()
        s = self.conn()
        s.sendall(self.head(extra + "\r\n"))
        self.assertEqual(self.status(s), code)

    def test_missing_content_length(self):
        self._expect("", 411)

    def test_malformed_content_lengths(self):
        for bad in ("-1", "+5", "1_0", "abc", "", " ", "0x10", "٣"):
            with self.subTest(bad=bad):
                self._expect(f"Content-Length: {bad}\r\n", 400)

    def test_duplicate_content_length(self):
        self._expect("Content-Length: 2\r\nContent-Length: 2\r\n", 400)

    def test_transfer_encoding_refused(self):
        self._expect("Transfer-Encoding: chunked\r\nContent-Length: 2\r\n", 501)

    def test_oversized_body_refused_before_reading(self):
        self._expect(f"Content-Length: {mh.MAX_BODY_BYTES + 1}\r\n", 413)

    def test_truncated_body_rejected(self):
        self.start()
        s = self.conn()
        s.sendall(self.head("Content-Length: 50\r\n\r\n") + b"{}")
        s.shutdown(socket.SHUT_WR)
        self.assertEqual(self.status(s), 400)

    def test_rejection_closes_connection(self):
        self.start()
        s = self.conn()
        s.sendall(self.head("Content-Length: abc\r\n\r\n"))
        self.assertEqual(self.status(s), 400)
        s.settimeout(3)
        # The server closes after a rejection, so a further read hits EOF.
        deadline = time.monotonic() + 3
        data = b"x"
        while data and time.monotonic() < deadline:
            data = s.recv(65536)
        self.assertEqual(data, b"")


class DeadlineTest(Base):
    def test_trickled_body_hits_overall_deadline(self):
        self.start(request_timeout=0.6)
        s = self.conn()
        s.sendall(self.head("Content-Length: 100\r\n\r\n"))
        t0 = time.monotonic()
        code = None
        for _ in range(20):
            try:
                s.sendall(b"x")
            except OSError:
                break
            time.sleep(0.2)
            s.settimeout(0.05)
            try:
                code = self.status(s)
                break
            except (socket.timeout, OSError):
                continue
        self.assertEqual(code, 408)
        self.assertLess(time.monotonic() - t0, 4)

    def test_idle_connection_is_dropped(self):
        self.start(request_timeout=0.4)
        s = self.conn()
        s.settimeout(3)
        self.assertEqual(s.recv(10), b"")

    def test_slow_headers_are_dropped(self):
        self.start(request_timeout=0.4)
        s = self.conn()
        s.sendall(b"POST /mcp HTTP/1.1\r\nHost: x\r\n")
        s.settimeout(3)
        self.assertEqual(s.recv(10), b"")


class OverallHeaderDeadlineTest(Base):
    def test_trickled_headers_hit_the_overall_deadline(self):
        # Each byte arrives well inside the per-read timeout, so only an
        # overall deadline can stop this from holding the slot indefinitely.
        self.start(request_timeout=0.6)
        s = self.conn()
        t0 = time.monotonic()
        closed = False
        for byte in b"POST /mcp HTTP/1.1\r\nHost: x\r\nX-Pad: " + b"a" * 200:
            try:
                s.sendall(bytes([byte]))
            except OSError:
                closed = True
                break
            time.sleep(0.1)
            s.settimeout(0.01)
            try:
                if s.recv(10) == b"":
                    closed = True
                    break
            except socket.timeout:
                continue
            except OSError:
                closed = True
                break
        self.assertTrue(closed, "server kept a connection that trickled its headers")
        self.assertLess(time.monotonic() - t0, 4)

    @staticmethod
    def _read_response(sock):
        """Read one full HTTP response (status code, body) off a kept-alive socket."""
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = sock.recv(4096)
            if not chunk:
                return None
            data += chunk
        head, _, rest = data.partition(b"\r\n\r\n")
        length = 0
        for line in head.split(b"\r\n")[1:]:
            name, _, value = line.partition(b":")
            if name.strip().lower() == b"content-length":
                length = int(value)
        while len(rest) < length:
            chunk = sock.recv(4096)
            if not chunk:
                break
            rest += chunk
        return int(head.split(b" ")[1])

    def test_deadline_is_per_request_on_a_kept_alive_connection(self):
        self.start(request_timeout=1.5)
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode()
        s = self.conn()
        for _ in range(3):
            time.sleep(0.8)
            s.sendall(self.head(f"Content-Length: {len(body)}\r\n\r\n") + body)
            self.assertEqual(self._read_response(s), 200)


class NonAsciiHeaderTest(Base):
    def raw(self, authorization=None, session=None):
        lines = [b"POST /mcp HTTP/1.1", b"Host: x", b"Accept: application/json"]
        lines.append(b"Authorization: Bearer " + (authorization or self.token.encode()))
        lines.append(b"Mcp-Session-Id: " + (session or self.sid.encode()))
        lines.append(b"Content-Length: 2")
        return b"\r\n".join(lines) + b"\r\n\r\n{}"

    def test_non_ascii_bearer_is_401_not_a_dropped_connection(self):
        self.start()
        s = self.conn()
        s.sendall(self.raw(authorization=b"caf\xc3\xa9\xff"))
        self.assertEqual(self.status(s), 401)

    def test_non_ascii_session_id_is_rejected_cleanly(self):
        self.start()
        s = self.conn()
        s.sendall(self.raw(session=b"s\xc3\xa9\xff"))
        self.assertIn(self.status(s), (400, 404, 409))


class ConnectionBudgetTest(Base):
    def test_over_budget_gets_503_and_recovers(self):
        self.start(max_connections=2, request_timeout=5)
        a, b = self.conn(), self.conn()
        a.sendall(b"POST /mcp HTTP/1.1\r\n")
        b.sendall(b"POST /mcp HTTP/1.1\r\n")
        time.sleep(0.3)
        c = self.conn()
        self.assertEqual(self.status(c), 503)
        a.close()
        b.close()
        time.sleep(0.5)
        d = self.conn()
        body = b'{"jsonrpc":"2.0","id":1,"method":"ping"}'
        d.sendall(self.head(f"Content-Length: {len(body)}\r\n\r\n") + body)
        self.assertEqual(self.status(d), 200)

    def test_slots_released_when_thread_start_fails(self):
        self.start(max_connections=1)
        with mock.patch.object(
            mh.ThreadingHTTPServer, "process_request", side_effect=RuntimeError("no threads")
        ):
            with self.assertRaises(RuntimeError):
                self.server.process_request(mock.Mock(), ("127.0.0.1", 1))
        self.assertTrue(self.server._slots.acquire(blocking=False))
        self.server._slots.release()

    def test_refusal_tolerates_a_dead_socket(self):
        self.start(max_connections=1)
        self.server._slots.acquire()
        dead = mock.Mock()
        dead.sendall.side_effect = OSError("gone")
        self.server.process_request(dead, ("127.0.0.1", 1))
        dead.close.assert_called()


class StreamBudgetTest(Base):
    def open_stream(self):
        s = self.conn()
        s.sendall(self.head("\r\n", method="GET", accept="text/event-stream"))
        return s

    def test_stream_cap_and_release(self):
        self.start(max_streams=1)
        first = self.open_stream()
        self.assertEqual(self.status(first), 200)
        second = self.open_stream()
        self.assertEqual(self.status(second), 503)
        first.close()
        deadline = time.monotonic() + 5
        while self.server.hub.stream_count and time.monotonic() < deadline:
            time.sleep(0.1)
        third = self.open_stream()
        self.assertEqual(self.status(third), 200)

    def test_stream_lifetime_is_bounded(self):
        self.start(sse_max_seconds=0.5)
        s = self.open_stream()
        self.assertEqual(self.status(s), 200)
        s.settimeout(6)
        data = b"x"
        while data:
            data = s.recv(65536)
        self.assertEqual(self.server.hub.stream_count, 0)

    def test_hub_subscribe_reports_full(self):
        hub = mh.NotificationHub()
        self.assertIsNotNone(hub.subscribe(1))
        self.assertIsNone(hub.subscribe(1))
        self.assertIsNotNone(hub.subscribe())


if __name__ == "__main__":
    unittest.main()
