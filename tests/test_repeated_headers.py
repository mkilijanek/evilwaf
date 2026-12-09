import io
import socket
import unittest

from _deps import install_dependency_stubs

install_dependency_stubs()

import evilwaf.core.interceptor as i
from evilwaf.core.models import header_pairs
from evilwaf.core.pipeline import Forwarder

RAW = (
    b"HTTP/1.1 200 OK\r\n"
    b"Set-Cookie: a=1; Path=/\r\n"
    b"Content-Type: text/plain\r\n"
    b"Set-Cookie: b=2; HttpOnly\r\n"
    b"Content-Length: 3\r\n\r\n"
)


def response_from(raw=RAW, body=b"abc"):
    resp = i.InterceptedResponse(status_code=200, status_text="OK", body=body)
    resp.headers = i.H1Parser.extract_headers(raw)
    resp.raw_headers = i.H1Parser.extract_header_pairs(raw)
    return resp


class RepeatedHeadersTest(unittest.TestCase):
    def test_pairs_keep_repeated_fields_in_wire_order(self):
        pairs = i.H1Parser.extract_header_pairs(RAW)
        self.assertEqual(
            [k for k, _ in pairs],
            ["Set-Cookie", "Content-Type", "Set-Cookie", "Content-Length"],
        )
        self.assertEqual(i.H1Parser.extract_headers(RAW)["set-cookie"], "b=2; HttpOnly")

    def test_build_response_forwards_every_set_cookie_once_length(self):
        out = i.H1Parser.build_response(response_from())
        self.assertIn(b"Set-Cookie: a=1; Path=/\r\n", out)
        self.assertIn(b"Set-Cookie: b=2; HttpOnly\r\n", out)
        self.assertEqual(out.lower().count(b"content-length:"), 1)

    def test_build_response_keeps_entity_length_only_for_head(self):
        raw = b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n"
        out = i.H1Parser.build_response(response_from(raw, body=b""), "HEAD")
        self.assertIn(b"content-length: 9", out)

    def test_build_response_never_forwards_a_stale_length_for_an_empty_get(self):
        raw = b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n"
        out = i.H1Parser.build_response(response_from(raw, body=b""))
        self.assertIn(b"content-length: 0", out)
        self.assertNotIn(b"Content-Length: 9", out)

    def test_dict_edits_override_raw_pairs(self):
        resp = response_from()
        resp.headers["content-type"] = "text/html"
        del resp.headers["set-cookie"]
        resp.headers["x-new"] = "1"
        out = i.H1Parser.build_response(resp)
        self.assertNotIn(b"Set-Cookie", out)
        self.assertIn(b"content-type: text/html", out)
        self.assertNotIn(b"text/plain", out)
        self.assertIn(b"x-new: 1", out)

    def test_header_pairs_without_raw_uses_dict(self):
        self.assertEqual(header_pairs([], {"X": "1"}), [("X", "1")])

    def test_build_request_keeps_repeated_headers_and_fixes_host(self):
        raw = (
            b"GET /p HTTP/1.1\r\nHost: old\r\nX-Tag: 1\r\nX-Tag: 2\r\n"
            b"Transfer-Encoding: chunked\r\nProxy-Authorization: x\r\n\r\n"
        )
        req = i.InterceptedRequest(method="GET", path="/p", host="example.com", port=80)
        req.headers = i.H1Parser.extract_headers(raw)
        req.raw_headers = i.H1Parser.extract_header_pairs(raw)
        out = i.H1Parser.build_request(req)
        self.assertIn(b"X-Tag: 1\r\nX-Tag: 2\r\n", out)
        self.assertEqual(out.lower().count(b"host:"), 1)
        self.assertIn(b"host: example.com", out)
        self.assertNotIn(b"hunked", out)
        self.assertNotIn(b"Proxy-Authorization", out)

    def test_build_request_body_replaces_content_length(self):
        req = i.InterceptedRequest(
            method="POST", path="/", host="h", port=80,
            headers={"content-length": "999"}, body=b"abcd",
        )
        out = i.H1Parser.build_request(req)
        self.assertEqual(out.lower().count(b"content-length:"), 1)
        self.assertIn(b"content-length: 4", out)

    def test_forwarder_sends_each_set_cookie(self):
        class Handler:
            command = "GET"

            def __init__(self):
                self.sent = []
                self.wfile = io.BytesIO()

            def send_response_only(self, code, text):
                pass

            def send_header(self, k, v):
                self.sent.append((k, v))

            def end_headers(self):
                pass

        h = Handler()
        self.assertTrue(Forwarder().forward(response_from(), h))
        self.assertEqual([v for k, v in h.sent if k == "Set-Cookie"],
                         ["a=1; Path=/", "b=2; HttpOnly"])
        self.assertEqual(sum(1 for k, _ in h.sent if k.lower() == "content-length"), 1)


class FramingTest(unittest.TestCase):
    def read(self, head):
        a, b = socket.socketpair()
        try:
            b.sendall(head + b"abc")
            return i.H1Parser.read_message(a, timeout=1)
        finally:
            a.close()
            b.close()

    def test_conflicting_content_length_rejected(self):
        h, body = self.read(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\n")
        self.assertEqual((h, body), (b"", b""))

    def test_content_length_with_transfer_encoding_rejected(self):
        h, body = self.read(
            b"POST / HTTP/1.1\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n"
        )
        self.assertEqual((h, body), (b"", b""))

    def test_non_numeric_content_length_rejected(self):
        h, _ = self.read(b"HTTP/1.1 200 OK\r\nContent-Length: 3, 4\r\n\r\n")
        self.assertEqual(h, b"")

    def test_identical_duplicate_content_length_accepted(self):
        h, body = self.read(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\n")
        self.assertTrue(h)
        self.assertEqual(body, b"abc")


if __name__ == "__main__":
    unittest.main()
