"""FUNC-001: HTTP/2 forwarding honours negotiated flow control and fails loudly.

These use the real ``h2`` library over local socket pairs: no mocks of the
protocol, so a fixed-size-chunk regression shows up as lost or stalled bodies.
"""

import hashlib
import os
import socket
import sys
import threading
import time
import unittest
from collections import defaultdict
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
from _deps import install_dependency_stubs  # noqa: E402

install_dependency_stubs()

import evilwaf.core.interceptor as i  # noqa: E402

try:
    import h2.events as h2e

    HAVE_H2 = True
except Exception:  # pragma: no cover
    HAVE_H2 = False

REQ = [
    (":method", "POST"),
    (":path", "/up"),
    (":scheme", "https"),
    (":authority", "example.com"),
]


def blob(n, seed=0):
    out = bytearray()
    block = hashlib.sha256(bytes([seed])).digest()
    while len(out) < n:
        block = hashlib.sha256(block).digest()
        out += block
    return bytes(out[:n])


class Peer:
    """An h2 endpoint on one end of a socket, with its own reader thread."""

    def __init__(self, sock, is_server, respond=None, ack=True):
        self.c = i.H2Connection(sock, is_server=is_server, hostname="x")
        self.c.initiate()
        self.respond = respond
        self.ack = ack
        self.bodies = defaultdict(bytearray)
        self.headers = {}
        self.ended = set()
        self.reset = set()
        self.trailers = {}
        self.stop = False
        self.t = threading.Thread(target=self._loop, daemon=True)
        self.t.start()

    def _loop(self):
        while not self.stop and not self.c.closed:
            for ev in self.c.recv_events(timeout=5):
                if isinstance(ev, (h2e.RequestReceived, h2e.ResponseReceived)):
                    self.headers[ev.stream_id] = dict(ev.headers)
                elif isinstance(ev, h2e.DataReceived):
                    self.bodies[ev.stream_id] += ev.data
                    if self.ack:
                        self.c.acknowledge(ev.stream_id, ev.flow_controlled_length)
                elif isinstance(ev, h2e.StreamEnded):
                    self.ended.add(ev.stream_id)
                    if self.respond:
                        threading.Thread(
                            target=self.respond, args=(self, ev.stream_id), daemon=True
                        ).start()
                elif isinstance(ev, h2e.TrailersReceived):
                    self.trailers[ev.stream_id] = dict(ev.headers)
                elif isinstance(ev, h2e.StreamReset):
                    self.reset.add(ev.stream_id)

    def wait(self, pred, timeout=20):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if pred():
                return True
            time.sleep(0.01)
        return False

    def close(self):
        self.stop = True
        try:
            self.c.sock.shutdown(socket.SHUT_RDWR)  # wake a blocked recv
        except OSError:
            pass
        self.t.join(2)


def echo_digest(size):
    def respond(peer, sid):
        data = bytes(peer.bodies[sid])
        body = blob(size, seed=7) if size else hashlib.sha256(data).hexdigest().encode()
        peer.c.send_headers(sid, [(":status", "200"), ("x-sum", hashlib.sha256(data).hexdigest())])
        peer.c.send_data(sid, body, end_stream=True)

    return respond


@unittest.skipUnless(HAVE_H2, "h2 not installed")
class SendDataWindowTest(unittest.TestCase):
    def pair(self, ack=True):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        server = Peer(a, True, ack=ack)
        client = i.H2Connection(b, is_server=False, hostname="x")
        client.initiate()
        stop = threading.Event()

        def reader():
            while not stop.is_set() and not client.closed:
                client.recv_events(timeout=5)

        threading.Thread(target=reader, daemon=True).start()
        self.addCleanup(stop.set)
        self.addCleanup(server.close)
        return client, server

    def test_a_body_larger_than_the_window_arrives_intact(self):
        client, server = self.pair()
        body = blob(1024 * 1024)  # 16x the default 65535-byte window
        client.send_headers(1, REQ)
        client.send_data(1, body, end_stream=True)
        self.assertTrue(server.wait(lambda: 1 in server.ended))
        self.assertEqual(bytes(server.bodies[1]), body)

    def test_concurrent_streams_all_complete_without_corruption(self):
        client, server = self.pair()
        bodies = {sid: blob(300_000, seed=sid) for sid in (1, 3, 5, 7)}
        errors = []

        def push(sid):
            try:
                client.send_headers(sid, REQ)
                client.send_data(sid, bodies[sid], end_stream=True)
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        threads = [threading.Thread(target=push, args=(s,)) for s in bodies]
        for t in threads:
            t.start()
        for t in threads:
            t.join(30)
        self.assertEqual(errors, [])
        self.assertTrue(server.wait(lambda: server.ended >= set(bodies)))
        for sid, body in bodies.items():
            self.assertEqual(bytes(server.bodies[sid]), body)

    def test_frames_never_exceed_the_peer_frame_size(self):
        client, _ = self.pair()
        sizes = []
        real = client.conn.send_data

        def spy(sid, data, end_stream=False):
            sizes.append(len(data))
            return real(sid, data, end_stream=end_stream)

        client.conn.send_data = spy
        client.send_headers(1, REQ)
        client.send_data(1, blob(200_000), end_stream=True)
        self.assertLessEqual(max(sizes), client.conn.max_outbound_frame_size)

    def test_a_peer_that_never_opens_its_window_is_an_explicit_error(self):
        client, _ = self.pair(ack=False)  # never returns window credit
        client.send_headers(1, REQ)
        started = time.monotonic()
        with self.assertRaises(i.H2FlowControlError) as ctx:
            client.send_data(1, blob(500_000), end_stream=True, timeout=0.5)
        self.assertLess(time.monotonic() - started, 5.0)
        self.assertIn("window", str(ctx.exception))

    def test_a_closed_connection_is_an_explicit_error(self):
        client, server = self.pair(ack=False)
        client.send_headers(1, REQ)
        errors = []

        def push():
            try:
                client.send_data(1, blob(500_000), end_stream=True, timeout=10)
            except i.H2FlowControlError as exc:
                errors.append(str(exc))

        t = threading.Thread(target=push)
        t.start()
        time.sleep(0.3)
        server.c.sock.close()  # peer disappears mid-body
        t.join(10)
        self.assertEqual(len(errors), 1)
        self.assertTrue(client.closed)

    def test_an_empty_body_still_ends_the_stream(self):
        client, server = self.pair()
        client.send_headers(1, REQ)
        client.send_data(1, b"", end_stream=True)
        self.assertTrue(server.wait(lambda: 1 in server.ended))
        self.assertEqual(bytes(server.bodies[1]), b"")

    def test_acknowledge_returns_credit_so_the_sender_continues(self):
        client, server = self.pair()
        client.send_headers(1, REQ)
        client.send_data(1, blob(70_000), end_stream=True)  # > one window
        self.assertTrue(server.wait(lambda: 1 in server.ended))
        self.assertEqual(len(server.bodies[1]), 70_000)

    def test_recv_distinguishes_timeout_from_close(self):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        conn = i.H2Connection(b, is_server=False, hostname="x")
        self.assertEqual(conn.recv_events(timeout=0.05), [])
        self.assertFalse(conn.closed)
        a.close()
        self.assertEqual(conn.recv_events(timeout=1), [])
        self.assertTrue(conn.closed)
        self.assertEqual(conn.error, "PeerClosed")
        b.close()
        self.assertEqual(conn.recv_events(timeout=0.05), [])
        self.assertTrue(conn.closed)

    def test_a_protocol_level_ssl_error_closes_the_connection(self):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        conn = i.H2Connection(b, is_server=False, hostname="x")
        a.sendall(b"junk")
        with mock.patch.object(
            conn.conn, "receive_data", side_effect=i.ssl.SSLError("bad record")
        ):
            self.assertEqual(conn.recv_events(timeout=2), [])
        self.assertTrue(conn.closed)
        self.assertEqual(conn.error, "SSLError")

    def test_undecodable_header_bytes_close_the_connection(self):
        # h2 is configured to decode headers as UTF-8; a byte that is not
        # raises UnicodeDecodeError, which used to kill the reader thread
        # without marking the connection closed.
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        conn = i.H2Connection(b, is_server=False, hostname="x")
        a.sendall(b"junk")
        with mock.patch.object(
            conn.conn,
            "receive_data",
            side_effect=UnicodeDecodeError("utf-8", b"\xe9", 0, 1, "invalid"),
        ):
            self.assertEqual(conn.recv_events(timeout=2), [])
        self.assertTrue(conn.closed)
        self.assertEqual(conn.error, "UnicodeDecodeError")

    def test_a_reader_does_not_wait_behind_a_writer(self):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        conn = i.H2Connection(b, is_server=False, hostname="x")
        conn._send_lock.acquire()  # a writer is mid-sendall
        self.addCleanup(lambda: conn._send_lock.locked() and conn._send_lock.release())
        started = time.monotonic()
        conn._flush(wait=False)  # must return at once, leaving work to the writer
        self.assertLess(time.monotonic() - started, 0.5)
        self.assertTrue(conn._dirty)

    def test_a_partial_frame_is_not_a_closed_connection(self):
        # A read that stops mid-frame yields no events. That is routine for
        # large bodies and must not be mistaken for the connection ending.
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        conn = i.H2Connection(b, is_server=True, hostname="x")
        a.sendall(b"PRI * HTTP")  # first bytes of the 24-byte client preface
        self.assertEqual(conn.recv_events(timeout=2), [])
        self.assertFalse(conn.closed)
        self.assertFalse(conn.timed_out)
        self.assertEqual(conn.recv_events(timeout=0.05), [])
        self.assertTrue(conn.timed_out)

    def test_flush_drains_everything_queued(self):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        conn = i.H2Connection(b, is_server=False, hostname="x")
        conn.initiate()
        conn.conn.send_headers(1, REQ, end_stream=True)
        conn.conn.send_headers(3, REQ, end_stream=True)
        conn._flush()
        self.assertEqual(conn.conn.data_to_send(65535), b"")


@unittest.skipUnless(HAVE_H2, "h2 not installed")
class RelayTest(unittest.TestCase):
    """The real _handle_h2_to_h2 relay between two local h2 endpoints."""

    def run_relay(self, respond, scenario):
        c_app, c_proxy = socket.socketpair()
        s_proxy, s_app = socket.socketpair()
        socks = (c_app, c_proxy, s_proxy, s_app)
        for s in socks:
            self.addCleanup(s.close)
        server = Peer(s_app, True, respond=respond)
        client = Peer(c_app, False)
        self.addCleanup(server.close)
        self.addCleanup(client.close)

        sunk = []
        handler = i.H2SessionHandler(
            client_tls=c_proxy,
            server_tls=s_proxy,
            host="example.com",
            port=443,
            server_alpn="h2",
            callbacks={"record": None, "request": None, "response": None},
            magic=mock.Mock(),
            advisor=mock.Mock(),
            is_waf_block=lambda _: False,
            record_sink=sunk.append,
        )
        result = {}
        t = threading.Thread(
            target=lambda: result.setdefault("records", handler._handle_h2_to_h2()),
            daemon=True,
        )
        t.start()
        try:
            scenario(client, server)
        finally:
            # shutdown() wakes a recv() blocked in another thread; close() alone
            # would leave the proxy side waiting for an EOF that never comes.
            client.close()
            server.close()
            t.join(30)
        self.assertFalse(t.is_alive(), "relay did not stop after both ends closed")
        return client, server, sunk

    def test_response_trailers_reach_the_client(self):
        def respond(peer, sid):
            peer.c.send_headers(sid, [(":status", "200")])
            peer.c.send_data(sid, b"payload", end_stream=False)
            peer.c.send_trailers(sid, [("grpc-status", "0")])

        def scenario(client, server):
            client.c.send_headers(1, REQ, end_stream=True)
            self.assertTrue(client.wait(lambda: 1 in client.trailers, 10))
            self.assertTrue(client.wait(lambda: 1 in client.ended, 10))
            self.assertEqual(client.trailers[1]["grpc-status"], "0")
            self.assertEqual(bytes(client.bodies[1]), b"payload")

        self.run_relay(respond, scenario)

    def test_request_trailers_reach_the_origin(self):
        def scenario(client, server):
            client.c.send_headers(1, REQ, end_stream=False)
            client.c.send_data(1, b"body", end_stream=False)
            client.c.send_trailers(1, [("x-checksum", "abc")])
            self.assertTrue(server.wait(lambda: 1 in server.trailers, 10))
            self.assertEqual(server.trailers[1]["x-checksum"], "abc")
            self.assertEqual(bytes(server.bodies[1]), b"body")

        self.run_relay(None, scenario)

    def test_upstream_goaway_fails_in_flight_streams_promptly(self):
        def respond(peer, sid):
            with peer.c._cond:
                peer.c.conn.close_connection(last_stream_id=0)
            peer.c._flush()

        def scenario(client, server):
            started = time.monotonic()
            client.c.send_headers(1, REQ, end_stream=True)
            self.assertTrue(client.wait(lambda: 1 in client.reset, 10))
            self.assertLess(time.monotonic() - started, 5)

        _, _, sunk = self.run_relay(respond, scenario)
        self.assertEqual(len(sunk), 1)
        self.assertEqual(sunk[0].response.transport_error, "UpstreamGoAway")

    def test_origin_reset_reaches_the_client(self):
        def respond(peer, sid):
            peer.c.reset_stream(sid, 7)  # REFUSED_STREAM

        def scenario(client, server):
            client.c.send_headers(1, REQ, end_stream=True)
            self.assertTrue(client.wait(lambda: 1 in client.reset, 10))

        _, _, sunk = self.run_relay(respond, scenario)
        self.assertEqual(sunk, [])

    def test_client_reset_reaches_the_origin(self):
        def scenario(client, server):
            client.c.send_headers(1, REQ, end_stream=False)
            self.assertTrue(server.wait(lambda: 1 in server.headers, 10))
            client.c.reset_stream(1, 8)  # CANCEL
            self.assertTrue(server.wait(lambda: 1 in server.reset, 10))

        self.run_relay(None, scenario)

    def test_large_request_and_response_bodies_relay_intact(self):
        up = blob(900_000, seed=1)
        down_digest = {}

        def scenario(client, server):
            client.c.send_headers(1, REQ)
            client.c.send_data(1, up, end_stream=True)
            self.assertTrue(client.wait(lambda: 1 in client.ended, 40))
            down_digest["body"] = bytes(client.bodies[1])

        client, server, sunk = self.run_relay(echo_digest(800_000), scenario)
        self.assertEqual(bytes(server.bodies[1]), up)
        self.assertEqual(down_digest["body"], blob(800_000, seed=7))
        self.assertEqual(len(sunk), 1)
        self.assertEqual(sunk[0].response.transport_error, "")
        self.assertEqual(len(sunk[0].request.body), 900_000)
        self.assertEqual(len(sunk[0].response.body), 800_000)

    def test_concurrent_streams_relay_without_cross_talk(self):
        sids = (1, 3, 5, 7)
        ups = {s: blob(250_000, seed=s) for s in sids}

        def scenario(client, server):
            ts = []
            for s in sids:
                def push(s=s):
                    client.c.send_headers(s, REQ)
                    client.c.send_data(s, ups[s], end_stream=True)
                ts.append(threading.Thread(target=push))
            for t in ts:
                t.start()
            for t in ts:
                t.join(60)
            self.assertTrue(client.wait(lambda: client.ended >= set(sids), 60))

        client, server, sunk = self.run_relay(echo_digest(120_000), scenario)
        for s in sids:
            self.assertEqual(bytes(server.bodies[s]), ups[s])
            self.assertEqual(bytes(client.bodies[s]), blob(120_000, seed=7))
            self.assertEqual(
                client.headers[s]["x-sum"], hashlib.sha256(ups[s]).hexdigest()
            )
        self.assertEqual(len(sunk), len(sids))
        self.assertTrue(all(r.response.transport_error == "" for r in sunk))

    def test_bodiless_request_and_response_relay_without_reset(self):
        get = [
            (":method", "GET"),
            (":path", "/x"),
            (":scheme", "https"),
            (":authority", "example.com"),
        ]

        def respond(peer, sid):
            peer.c.send_headers(sid, [(":status", "204")], end_stream=True)

        def scenario(client, server):
            client.c.send_headers(1, get, end_stream=True)
            self.assertTrue(client.wait(lambda: 1 in client.ended, 20))
            client.c.send_headers(3, get, end_stream=True)
            self.assertTrue(client.wait(lambda: 3 in client.ended, 20))

        client, server, sunk = self.run_relay(respond, scenario)
        self.assertEqual(client.reset, set())
        self.assertEqual(server.reset, set())
        self.assertEqual(client.headers[1][":status"], "204")
        self.assertEqual(len(sunk), 2)
        self.assertTrue(all(r.response.transport_error == "" for r in sunk))
        self.assertTrue(all(r.response.status_code == 204 for r in sunk))

    def test_malformed_frame_ends_the_relay_promptly(self):
        # A frame the h2 state machine rejects (DATA on stream 0) must close
        # the connection and stop the other pump, not leave it waiting out its
        # read timeout (30 s) and the 120 s join.
        started = time.monotonic()

        def scenario(client, server):
            client.c.sock.sendall(b"\x00\x00\x03\x00\x00\x00\x00\x00\x00abc")
            # run_relay only closes the peers after this returns, so the relay
            # has to stop on its own account.
            time.sleep(2)

        self.run_relay(echo_digest(10), scenario)
        self.assertLess(time.monotonic() - started, 10)

    def test_a_reader_that_dies_unexpectedly_still_releases_the_pumps(self):
        original = i.H2Connection.recv_events

        def flaky(self, timeout=10.0):
            if "(read)" in threading.current_thread().name:
                raise RuntimeError("reader exploded")
            return original(self, timeout)

        started = time.monotonic()
        with mock.patch.object(i.H2Connection, "recv_events", flaky):
            self.run_relay(echo_digest(10), lambda client, server: time.sleep(1))
        self.assertLess(time.monotonic() - started, 15)

    def test_goaway_flush_failure_after_a_protocol_error_is_not_fatal(self):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        conn = i.H2Connection(b, is_server=True, hostname="x")
        a.sendall(b"\x00\x00\x03\x00\x00\x00\x00\x00\x00abc")
        with mock.patch.object(conn, "_flush", side_effect=BrokenPipeError):
            self.assertEqual(conn.recv_events(timeout=2), [])
        self.assertTrue(conn.closed)
        self.assertEqual(conn.error, "ProtocolError")

    def test_frames_split_across_reads_do_not_end_the_relay(self):
        # Dribble the client's bytes in tiny pieces so most reads end
        # mid-frame and yield no events. The relay must keep reading.
        up = blob(60_000, seed=3)

        class Dribble:
            def __init__(self, sock):
                self._s = sock

            def sendall(self, data):
                for k in range(0, len(data), 37):
                    self._s.sendall(data[k : k + 37])
                    time.sleep(0.0005)

            def __getattr__(self, name):
                return getattr(self._s, name)

        def scenario(client, server):
            client.c.sock = Dribble(client.c.sock)
            client.c.send_headers(1, REQ)
            client.c.send_data(1, up, end_stream=True)
            self.assertTrue(client.wait(lambda: 1 in client.ended, 40))

        client, server, sunk = self.run_relay(echo_digest(10_000), scenario)
        self.assertEqual(bytes(server.bodies[1]), up)
        self.assertEqual(len(bytes(client.bodies[1])), 10_000)
        self.assertEqual(sunk[0].response.transport_error, "")

    def test_a_stalled_upstream_fails_the_stream_with_a_recorded_error(self):
        # The upstream never reads, so its window never reopens.
        c_app, c_proxy = socket.socketpair()
        s_proxy, s_app = socket.socketpair()
        for s in (c_app, c_proxy, s_proxy, s_app):
            self.addCleanup(s.close)
        stalled = Peer(s_app, True, ack=False)
        client = Peer(c_app, False)
        self.addCleanup(stalled.close)
        self.addCleanup(client.close)
        sunk = []
        handler = i.H2SessionHandler(
            client_tls=c_proxy,
            server_tls=s_proxy,
            host="example.com",
            port=443,
            server_alpn="h2",
            callbacks={"record": None, "request": None, "response": None},
            magic=mock.Mock(),
            advisor=mock.Mock(),
            is_waf_block=lambda _: False,
            record_sink=sunk.append,
        )
        with mock.patch.object(i, "H2_FLOW_CONTROL_TIMEOUT", 0.5):
            t = threading.Thread(target=handler._handle_h2_to_h2, daemon=True)
            t.start()
            client.c.send_headers(1, REQ)
            try:
                client.c.send_data(1, blob(400_000), end_stream=True, timeout=5)
            except i.H2FlowControlError:
                pass
            self.assertTrue(client.wait(lambda: 1 in client.reset or sunk, 20))
            client.close()
            stalled.close()
            t.join(30)
        failed = [r for r in sunk if r.response.transport_error]
        self.assertEqual(len(failed), 1)
        self.assertEqual(failed[0].response.transport_error, "H2FlowControlError")
        self.assertEqual(failed[0].response.status_code, 502)
        self.assertEqual(failed[0].outcome, "transport_error")


if __name__ == "__main__":
    unittest.main()
