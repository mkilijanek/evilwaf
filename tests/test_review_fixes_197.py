import io
import os
import socket
import sys
import threading
import unittest

sys.path.insert(0, os.path.dirname(__file__))
from _deps import install_dependency_stubs  # noqa: E402

install_dependency_stubs()

from evilwaf.core.interceptor import H1Parser  # noqa: E402
from evilwaf.core.models import InterceptedRequest, header_pairs  # noqa: E402
from evilwaf.core.pipeline import Forwarder  # noqa: E402


_OPEN = []


def tearDownModule():
    for sock in _OPEN:
        sock.close()


def serve_once(payload: bytes, close: bool = True):
    """A loopback peer that sends `payload` and optionally closes."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)

    def run():
        conn, _ = listener.accept()
        conn.sendall(payload)
        if close:
            conn.close()
        listener.close()

    threading.Thread(target=run, daemon=True).start()
    client = socket.create_connection(listener.getsockname())
    _OPEN.append(client)
    return client


class BodilessResponseTest(unittest.TestCase):
    def test_head_with_content_length_has_no_body(self):
        sock = serve_once(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n")
        headers, body = H1Parser.read_message(sock, 3, response_to="HEAD")
        self.assertIn(b"200 OK", headers)
        self.assertEqual(body, b"")

    def test_304_with_content_length_has_no_body(self):
        sock = serve_once(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 12\r\n\r\n")
        _, body = H1Parser.read_message(sock, 3, response_to="GET")
        self.assertEqual(body, b"")

    def test_normal_get_still_reads_its_body(self):
        sock = serve_once(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
        _, body = H1Parser.read_message(sock, 3, response_to="GET")
        self.assertEqual(body, b"hello")


class RequestFramingTest(unittest.TestCase):
    def test_pipelined_request_is_not_the_body(self):
        raw = b"GET /1 HTTP/1.1\r\nHost: a\r\n\r\nGET /2 HTTP/1.1\r\nHost: a\r\n\r\n"
        _, body = H1Parser.read_message(serve_once(raw), 3)
        self.assertEqual(body, b"")

    def test_bytes_after_declared_length_are_dropped(self):
        raw = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nabcGET /2 HTTP/1.1\r\n\r\n"
        _, body = H1Parser.read_message(serve_once(raw), 3)
        self.assertEqual(body, b"abc")

    def test_huge_content_length_is_too_large_not_valueerror(self):
        raw = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: " + b"9" * 5000 + b"\r\n\r\n"
        # Other tests reload the module, so take the class the parser raises.
        too_large = H1Parser.read_message.__func__.__globals__["MessageTooLarge"]
        with self.assertRaises(too_large):
            H1Parser.read_message(serve_once(raw), 3)

    def test_non_numeric_content_length_is_refused(self):
        raw = b"POST / HTTP/1.1\r\nHost: a\r\nContent-Length: \xd9\xa3\r\n\r\nabc"
        self.assertEqual(H1Parser.read_message(serve_once(raw), 3), (b"", b""))

    def test_bare_lf_in_a_header_is_refused(self):
        raw = b"GET / HTTP/1.1\r\nHost: a\r\nX-A: v\nTransfer-Encoding: chunked\r\n\r\n"
        self.assertEqual(H1Parser.read_message(serve_once(raw), 3), (b"", b""))

    def test_nul_in_a_header_is_refused(self):
        raw = b"GET / HTTP/1.1\r\nHost: a\r\nX-A: v\x00w\r\n\r\n"
        self.assertEqual(H1Parser.read_message(serve_once(raw), 3), (b"", b""))


class HeaderTextTest(unittest.TestCase):
    def test_wire_pairs_cannot_carry_line_breaks(self):
        pairs = header_pairs([], {"x-a": "v\r\nSet-Cookie: x=1", "y": "a\x00b"})
        for k, v in pairs:
            for bad in ("\r", "\n", "\x00"):
                self.assertNotIn(bad, k + v)

    def test_build_request_drops_expect(self):
        req = InterceptedRequest(
            method="POST", host="a", port=80, path="/",
            headers={"expect": "100-continue", "x-a": "1"}, body=b"hi",
            raw_headers=[("Expect", "100-continue"), ("X-A", "1")],
        )
        wire = H1Parser.build_request(req).lower()
        self.assertNotIn(b"expect", wire)
        self.assertIn(b"x-a: 1", wire)


class ForwarderHeadersTest(unittest.TestCase):
    def test_server_and_date_are_not_duplicated(self):
        from http.server import BaseHTTPRequestHandler
        from evilwaf.core.models import InterceptedResponse

        class Handler(BaseHTTPRequestHandler):
            def __init__(self):
                self.wfile = io.BytesIO()
                self.command = "GET"
                self.request_version = "HTTP/1.1"
                self.requestline = "GET / HTTP/1.1"
                self._headers_buffer = []

        h = Handler()
        resp = InterceptedResponse(
            status_code=200, status_text="OK", body=b"ok",
            headers={"server": "nginx", "date": "Mon"},
            raw_headers=[("Server", "nginx"), ("Date", "Mon")],
        )
        self.assertTrue(Forwarder().forward(resp, h))
        wire = h.wfile.getvalue().lower()
        self.assertEqual(wire.count(b"server:"), 1)
        self.assertEqual(wire.count(b"date:"), 1)
        self.assertNotIn(b"basehttp", wire)


if __name__ == "__main__":
    unittest.main()
