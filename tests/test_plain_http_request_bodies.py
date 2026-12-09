import os
import socket
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
from _deps import install_dependency_stubs  # noqa: E402

install_dependency_stubs()

import evilwaf.core.interceptor as i  # noqa: E402


class _Tor:
    def __init__(self, *a, **k):
        pass

    def should_rotate(self, request_count, rotate_every=1):
        return False

    def is_tor_alive(self):
        return False


class _Target(BaseHTTPRequestHandler):
    seen = []

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        _Target.seen.append((self.headers.get("Transfer-Encoding"), self.rfile.read(n)))
        out = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *a):
        return


class PlainHttpRequestBodyTest(unittest.TestCase):
    def setUp(self):
        _Target.seen = []
        self.target = ThreadingHTTPServer(("127.0.0.1", 0), _Target)
        threading.Thread(target=self.target.serve_forever, daemon=True).start()
        with mock.patch.object(i, "TorRotator", _Tor):
            self.proxy = i.Interceptor(
                listen_host="127.0.0.1", listen_port=0, intercept_https=False
            )
            self.proxy.start()
        self.addCleanup(self._stop)

    def _stop(self):
        self.proxy.stop()
        self.target.shutdown()
        self.target.server_close()

    def send(self, head_extra: bytes, body: bytes, *, read=True) -> bytes:
        s = socket.create_connection(("127.0.0.1", self.proxy._port), timeout=3)
        try:
            s.sendall(
                b"POST http://127.0.0.1:%d/ HTTP/1.1\r\nHost: x\r\n"
                % self.target.server_port
                + head_extra
                + b"\r\n"
                + body
            )
            s.shutdown(socket.SHUT_WR)
            out = b""
            while read:
                d = s.recv(4096)
                if not d:
                    break
                out += d
            return out
        finally:
            s.close()

    def test_chunked_request_body_is_decoded_and_forwarded(self):
        out = self.send(
            b"Transfer-Encoding: chunked\r\n",
            b"5\r\nhello\r\n6;x=1\r\n world\r\n0\r\nTrailer: v\r\n\r\n",
        )
        self.assertIn(b"200", out)
        self.assertEqual(_Target.seen, [(None, b"hello world")])

    def test_content_length_body_still_forwarded(self):
        out = self.send(b"Content-Length: 5\r\n", b"hello")
        self.assertIn(b"200", out)
        self.assertEqual(_Target.seen, [(None, b"hello")])

    def test_short_content_length_body_is_refused_not_forwarded(self):
        out = self.send(b"Content-Length: 1000\r\n", b"0123456789")
        self.assertIn(b"400", out)
        self.assertEqual(_Target.seen, [])

    def test_cut_short_chunked_body_is_refused(self):
        out = self.send(b"Transfer-Encoding: chunked\r\n", b"5\r\nhel")
        self.assertIn(b"400", out)
        self.assertEqual(_Target.seen, [])

    def test_bad_chunk_size_is_refused(self):
        for size in (b"zz", b"0x5", b"-1"):
            with self.subTest(size=size):
                out = self.send(
                    b"Transfer-Encoding: chunked\r\n", size + b"\r\nhello\r\n0\r\n\r\n"
                )
                self.assertIn(b"400", out)
        self.assertEqual(_Target.seen, [])

    def test_ambiguous_framing_is_refused(self):
        for head in (
            b"Content-Length: 5\r\nTransfer-Encoding: chunked\r\n",
            b"Content-Length: 5\r\nContent-Length: 6\r\n",
            b"Content-Length: \xc2\xb2\r\n",
            b"Content-Length: abc\r\n",
        ):
            with self.subTest(head=head):
                out = self.send(head, b"hello")
                self.assertIn(b"400", out)
        self.assertEqual(_Target.seen, [])

    def test_oversize_declared_body_is_413(self):
        out = self.send(b"Content-Length: %d\r\n" % (i.MAX_MESSAGE_BODY + 1), b"")
        self.assertIn(b"413", out)
        self.assertEqual(_Target.seen, [])

    def test_oversize_chunked_body_is_413(self):
        size = format(i.MAX_MESSAGE_BODY + 1, "x").encode()
        out = self.send(b"Transfer-Encoding: chunked\r\n", size + b"\r\n")
        self.assertIn(b"413", out)


class ReadChunkedFileTest(unittest.TestCase):
    def test_trailers_are_consumed(self):
        import io

        f = io.BytesIO(b"3\r\nabc\r\n0\r\nX: 1\r\nY: 2\r\n\r\nNEXT")
        self.assertEqual(i.H1Parser.read_chunked_file(f), b"abc")
        self.assertEqual(f.read(), b"NEXT")

    def test_missing_crlf_after_chunk_data_raises(self):
        import io

        with self.assertRaises(i.TruncatedMessage):
            i.H1Parser.read_chunked_file(io.BytesIO(b"3\r\nabcXX0\r\n\r\n"))

    def test_overlong_line_raises(self):
        import io

        with self.assertRaises(i.TruncatedMessage):
            i.H1Parser.read_chunked_file(io.BytesIO(b"5" * (i.MAX_HEADER_BYTES + 5)))


if __name__ == "__main__":
    unittest.main()
