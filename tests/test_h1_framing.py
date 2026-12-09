import os
import socket
import sys
import threading
import unittest

sys.path.insert(0, os.path.dirname(__file__))
from _deps import install_dependency_stubs  # noqa: E402

install_dependency_stubs()

import evilwaf.core.interceptor as i  # noqa: E402

H = i.H1Parser


def read(payload, *, close=True, response_to=None, pause=None):
    """Feed ``payload`` to read_message over a socketpair."""
    a, b = socket.socketpair()
    try:
        def feed():
            try:
                a.sendall(payload)
                if close:
                    a.shutdown(socket.SHUT_WR)
            except OSError:
                pass

        t = threading.Thread(target=feed, daemon=True)
        t.start()
        return H.read_message(b, timeout=pause or 5, response_to=response_to)
    finally:
        a.close()
        b.close()


class ContentLengthTest(unittest.TestCase):
    def test_complete_body_is_returned(self):
        _, body = read(b"POST / HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello")
        self.assertEqual(body, b"hello")

    def test_short_body_raises_instead_of_forwarding_a_partial_one(self):
        with self.assertRaises(i.TruncatedMessage):
            read(b"POST / HTTP/1.1\r\nContent-Length: 1000\r\n\r\n0123456789")

    def test_stall_mid_body_raises(self):
        with self.assertRaises(i.TruncatedMessage):
            read(
                b"POST / HTTP/1.1\r\nContent-Length: 1000\r\n\r\n0123456789",
                close=False,
                pause=0.3,
            )

    def test_invalid_length_is_ambiguous_framing_not_a_crash(self):
        for bad in ("\u00b2", "\u0663", "1_0", "+5", "0x5", "-1"):
            with self.subTest(bad=bad):
                self.assertEqual(
                    read(
                        ("POST / HTTP/1.1\r\nContent-Length: " + bad + "\r\n\r\n").encode()
                    ),
                    (b"", b""),
                )


class ChunkedTest(unittest.TestCase):
    def test_complete_chunked_body(self):
        _, body = read(
            b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"
            b"5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n"
        )
        self.assertEqual(body, b"hello world")

    def test_cut_short_chunked_body_raises(self):
        for tail in (b"5\r\nhel", b"5\r\nhello\r\n", b"5\r\nhello\r\n3"):
            with self.subTest(tail=tail), self.assertRaises(i.TruncatedMessage):
                read(b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n" + tail)

    def test_invalid_chunk_size_raises(self):
        for size in (b"zz", b"0x5", b"-1", b"1_0", b"", b"\xd9\xa5"):
            with self.subTest(size=size), self.assertRaises(i.TruncatedMessage):
                read(
                    b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"
                    + size
                    + b"\r\nhello\r\n0\r\n\r\n"
                )

    def test_oversize_chunked_body_is_too_large(self):
        too_big = format(i.MAX_MESSAGE_BODY + 1, "x").encode()
        with self.assertRaises(i.MessageTooLarge):
            read(
                b"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n"
                + too_big
                + b"\r\n"
            )


class CloseDelimitedTest(unittest.TestCase):
    def test_body_without_length_is_read_until_close(self):
        payload = b"x" * 5000
        _, body = read(
            b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + payload,
            response_to="GET",
        )
        self.assertEqual(body, payload)

    def test_head_204_304_and_1xx_have_no_body(self):
        for method, status in (("HEAD", 200), ("GET", 204), ("GET", 304), ("GET", 101)):
            with self.subTest(method=method, status=status):
                _, body = read(
                    f"HTTP/1.1 {status} X\r\n\r\n".encode(),
                    close=False,
                    response_to=method,
                    pause=1,
                )
                self.assertEqual(body, b"")

    def test_stall_before_close_raises(self):
        with self.assertRaises(i.TruncatedMessage):
            read(
                b"HTTP/1.1 200 OK\r\n\r\npartial",
                close=False,
                response_to="GET",
                pause=0.3,
            )

    def test_oversize_close_delimited_body_is_too_large(self):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)

        def feed():
            try:
                a.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
                block = b"x" * 65536
                for _ in range(i.MAX_MESSAGE_BODY // len(block) + 2):
                    a.sendall(block)
            except OSError:
                pass

        threading.Thread(target=feed, daemon=True).start()
        with self.assertRaises(i.MessageTooLarge):
            H.read_message(b, timeout=10, response_to="GET")

    def test_requests_are_not_read_to_close(self):
        _, body = read(
            b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", close=False, pause=1
        )
        self.assertEqual(body, b"")

    def test_response_without_a_parsable_status_line_has_no_body(self):
        _, body = read(b"garbage\r\n\r\n", close=False, response_to="GET", pause=1)
        self.assertEqual(body, b"")


if __name__ == "__main__":
    unittest.main()
