import io
import unittest
from http.server import BaseHTTPRequestHandler
from unittest import mock

import evilwaf.core.interceptor as i
from evilwaf.core.models import AmbiguousFraming, InterceptedResponse, response_framing
from evilwaf.core.pipeline import Forwarder


def resp(status=200, body=b"", raw=None, headers=None):
    raw = raw if raw is not None else []
    if headers is None:
        headers = {k.lower(): v for k, v in raw}
    return InterceptedResponse(
        status_code=status, status_text="X", body=body, raw_headers=raw, headers=headers
    )


def split(wire):
    head, _, body = wire.partition(b"\r\n\r\n")
    lines = head.decode().split("\r\n")
    return lines[0], [l.lower() for l in lines[1:]], body


class FramingFunctionTest(unittest.TestCase):
    def test_body_gets_exact_length_and_hop_headers_dropped(self):
        pairs = [("Content-Length", "999"), ("Transfer-Encoding", "x"), ("X-A", "1"),
                 ("Connection", "keep-alive"), ("Keep-Alive", "5")]
        # CL + TE is ambiguous even though we would overwrite both
        with self.assertRaises(AmbiguousFraming):
            response_framing(200, "GET", b"abc", pairs)
        kept, length, send = response_framing(
            200, "GET", b"abc", [("Content-Length", "999"), ("X-A", "1"), ("Connection", "close")]
        )
        self.assertEqual((kept, length, send), ([("X-A", "1")], "3", True))

    def test_empty_body_still_gets_explicit_zero(self):
        self.assertEqual(response_framing(200, "GET", b"", [("Content-Length", "7")])[1:], ("0", True))

    def test_204_and_1xx_have_no_length_and_no_body(self):
        for status in (100, 101, 199, 204):
            self.assertEqual(
                response_framing(status, "GET", b"junk", [("Content-Length", "4")]),
                ([], None, False),
            )

    def test_304_and_head_preserve_a_single_valid_length_without_body(self):
        self.assertEqual(
            response_framing(304, "GET", b"", [("Content-Length", "10")]), ([], "10", False)
        )
        self.assertEqual(
            response_framing(200, "head", b"", [("Content-Length", "10")]), ([], "10", False)
        )
        self.assertEqual(response_framing(200, "HEAD", b"", []), ([], None, False))

    def test_ambiguous_framings_rejected(self):
        for pairs in (
            [("Content-Length", "1"), ("Content-Length", "2")],
            [("Content-Length", "abc")],
            [("Content-Length", "-1")],
            [("Content-Length", "1_0")],
            [("Content-Length", "")],
            [("content-length", "3"), ("transfer-encoding", "chunked")],
        ):
            with self.subTest(pairs=pairs):
                with self.assertRaises(AmbiguousFraming):
                    response_framing(200, "GET", b"abc", pairs)

    def test_identical_duplicate_lengths_are_one_length(self):
        self.assertEqual(
            response_framing(200, "GET", b"ab", [("Content-Length", "2"), ("content-length", "2")])[1],
            "2",
        )


class RawBuilderTest(unittest.TestCase):
    def test_single_length_with_body_even_when_upstream_had_one(self):
        wire = i.H1Parser.build_response(
            resp(body=b"hello", raw=[("Content-Length", "5"), ("X-A", "1")])
        )
        _, headers, body = split(wire)
        self.assertEqual([h for h in headers if h.startswith("content-length")], ["content-length: 5"])
        self.assertEqual(body, b"hello")

    def test_empty_body_no_longer_forwards_a_stale_upstream_length(self):
        wire = i.H1Parser.build_response(resp(raw=[("Content-Length", "50")]))
        _, headers, body = split(wire)
        self.assertEqual([h for h in headers if h.startswith("content-length")], ["content-length: 0"])
        self.assertEqual(body, b"")

    def test_204_has_no_length_and_no_body(self):
        wire = i.H1Parser.build_response(resp(204, b"x", raw=[("Content-Length", "1")]))
        status, headers, body = split(wire)
        self.assertTrue(status.startswith("HTTP/1.1 204"))
        self.assertFalse(any(h.startswith("content-length") for h in headers))
        self.assertEqual(body, b"")

    def test_head_keeps_entity_length_and_sends_no_body(self):
        wire = i.H1Parser.build_response(resp(raw=[("Content-Length", "42")]), "HEAD")
        _, headers, body = split(wire)
        self.assertIn("content-length: 42", headers)
        self.assertEqual(body, b"")

    def test_ambiguous_response_rejected(self):
        with self.assertRaises(AmbiguousFraming):
            i.H1Parser.build_response(
                resp(body=b"x", raw=[("Content-Length", "1"), ("Transfer-Encoding", "chunked")])
            )

    def test_dict_only_headers_are_framed_too(self):
        wire = i.H1Parser.build_response(resp(body=b"ab", headers={"content-length": "9", "x-a": "1"}))
        _, headers, _ = split(wire)
        self.assertEqual([h for h in headers if h.startswith("content-length")], ["content-length: 2"])
        self.assertIn("x-a: 1", headers)


class HandlerTest(unittest.TestCase):
    def test_h1_handler_drops_connection_on_ambiguous_upstream_response(self):
        handler = i.H2SessionHandler(
            client_tls=mock.Mock(), server_tls=mock.Mock(), host="x", port=443,
            server_alpn="http/1.1", callbacks={}, magic=mock.Mock(),
            advisor=mock.Mock(), is_waf_block=lambda _: False, record_sink=mock.Mock(),
        )
        handler.advisor.advise.return_value = mock.Mock(action="pass", delay=0, rotate_ip=False)
        request = (b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", b"")
        response = (
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"x",
        )
        with mock.patch.object(i.H1Parser, "read_message", side_effect=[request, response]):
            self.assertEqual(handler._handle_h1_to_h1(), [])
        handler.client_tls.sendall.assert_not_called()


class FakeHandler:
    def __init__(self, command="GET"):
        self.command = command
        self.sent = []
        self.wfile = io.BytesIO()
        self.status = None

    def send_response_only(self, code, text=None):
        self.status = code

    def send_header(self, k, v):
        self.sent.append((k.lower(), v))

    def end_headers(self):
        pass


class ForwarderTest(unittest.TestCase):
    def lengths(self, h):
        return [v for k, v in h.sent if k == "content-length"]

    def test_one_length_with_body(self):
        h = FakeHandler()
        self.assertTrue(Forwarder().forward(resp(body=b"abc", raw=[("Content-Length", "99")]), h))
        self.assertEqual(self.lengths(h), ["3"])
        self.assertEqual(h.wfile.getvalue(), b"abc")

    def test_empty_body_gets_zero_not_stale_length(self):
        h = FakeHandler()
        Forwarder().forward(resp(raw=[("Content-Length", "99")]), h)
        self.assertEqual(self.lengths(h), ["0"])

    def test_head_keeps_entity_length_and_writes_no_body(self):
        h = FakeHandler("HEAD")
        Forwarder().forward(resp(body=b"", raw=[("Content-Length", "99")]), h)
        self.assertEqual(self.lengths(h), ["99"])
        self.assertEqual(h.wfile.getvalue(), b"")

    def test_204_and_304_send_no_body(self):
        for status, expect in ((204, []), (304, ["7"])):
            h = FakeHandler()
            Forwarder().forward(resp(status, b"zzz", raw=[("Content-Length", "7")]), h)
            self.assertEqual(self.lengths(h), expect)
            self.assertEqual(h.wfile.getvalue(), b"")

    def test_ambiguous_response_is_refused_before_writing(self):
        h = FakeHandler()
        ok = Forwarder().forward(
            resp(body=b"a", raw=[("Content-Length", "1"), ("Transfer-Encoding", "chunked")]), h
        )
        self.assertFalse(ok)
        self.assertIsNone(h.status)
        self.assertEqual(h.sent, [])

    def test_status_zero_becomes_502_with_length(self):
        h = FakeHandler()
        Forwarder().forward(resp(0), h)
        self.assertEqual(h.status, 502)
        self.assertEqual(self.lengths(h), ["0"])


class RealHandlerWireTest(unittest.TestCase):
    """The Forwarder against http.server's real header writer."""

    def test_wire_has_a_single_content_length(self):
        class H(BaseHTTPRequestHandler):
            def __init__(self):
                self.wfile = io.BytesIO()
                self.command = "GET"
                self.request_version = "HTTP/1.1"
                self.requestline = "GET / HTTP/1.1"
                self.close_connection = True
                self._headers_buffer = []

            def log_request(self, *a, **k):
                pass

        h = H()
        Forwarder().forward(resp(body=b"xy", raw=[("Content-Length", "100"), ("X", "1")]), h)
        wire = h.wfile.getvalue().lower()
        self.assertEqual(wire.count(b"content-length"), 1)
        self.assertTrue(wire.endswith(b"xy"))


if __name__ == "__main__":
    unittest.main()
