"""Regression tests for #205: stream-state growth and retry sockets."""

import os
import socket
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
from _deps import install_dependency_stubs  # noqa: E402

install_dependency_stubs()

import evilwaf.core.interceptor as i  # noqa: E402


def _drain(conn, rounds=6):
    seen = []
    for _ in range(rounds):
        events = conn.recv_events(timeout=0.2)
        seen.extend(events)
        if conn.timed_out and not events:
            break
    return seen


@unittest.skipUnless(i.H2_AVAILABLE, "h2 not installed")
class EndedSetIsBoundedTest(unittest.TestCase):
    def test_finished_streams_leave_the_ended_set(self):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        client = i.H2Connection(a, is_server=False, hostname="x")
        server = i.H2Connection(b, is_server=True, hostname="x")
        client.initiate()
        server.initiate()
        _drain(server)
        _drain(client)
        headers = [(":method", "GET"), (":path", "/"), (":scheme", "https"), (":authority", "x")]
        for sid in (1, 3, 5, 7):
            client.send_headers(sid, headers, end_stream=True)
            _drain(server)
            server.send_headers(
                sid, [(":status", "200")], end_stream=True
            )
            _drain(client)
        # Every stream was ended by both sides, so nothing may be remembered.
        self.assertEqual(client._ended, set())
        self.assertEqual(server._ended, set())

    def test_ending_a_closed_stream_is_a_no_op(self):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        client = i.H2Connection(a, is_server=False, hostname="x")
        server = i.H2Connection(b, is_server=True, hostname="x")
        client.initiate()
        server.initiate()
        _drain(server)
        _drain(client)
        headers = [(":method", "GET"), (":path", "/"), (":scheme", "https"), (":authority", "x")]
        client.send_headers(1, headers, end_stream=True)
        _drain(server)
        server.send_headers(1, [(":status", "200")], end_stream=True)
        _drain(client)
        client.end_stream(1)  # must not raise


class ConnectUpstreamTest(unittest.TestCase):
    def _handshaker(self):
        return i.MITMHandshaker(ca=mock.Mock())

    def test_connect_upstream_returns_a_tls_socket(self):
        hs = self._handshaker()
        raw, tls = mock.Mock(), mock.Mock()
        ctx = mock.Mock(wrap_socket=mock.Mock(return_value=tls))
        with mock.patch.object(hs, "_open_raw_upstream", return_value=raw), \
                mock.patch.object(i.TLSContextFactory, "client_context", return_value=ctx):
            self.assertIs(hs.connect_upstream("example.com", 443), tls)
        ctx.wrap_socket.assert_called_once_with(raw, server_hostname="example.com")

    def test_connect_upstream_closes_the_raw_socket_when_tls_fails(self):
        hs = self._handshaker()
        raw = mock.Mock()
        ctx = mock.Mock(wrap_socket=mock.Mock(side_effect=OSError("tls")))
        with mock.patch.object(hs, "_open_raw_upstream", return_value=raw), \
                mock.patch.object(i.TLSContextFactory, "client_context", return_value=ctx):
            self.assertIsNone(hs.connect_upstream("example.com", 443))
        raw.close.assert_called_once()

    def test_connect_upstream_returns_none_when_connecting_fails(self):
        hs = self._handshaker()
        with mock.patch.object(hs, "_open_raw_upstream", side_effect=OSError("down")):
            self.assertIsNone(hs.connect_upstream("example.com", 443))

    def test_open_raw_upstream_paths(self):
        policy = mock.Mock()
        policy.create_connection.return_value = "via-policy"
        hs = i.MITMHandshaker(ca=mock.Mock(), override_ip="9.9.9.9", destination_policy=policy)
        self.assertEqual(hs._open_raw_upstream("h", 443), "via-policy")
        policy.create_connection.assert_called_once_with("9.9.9.9", 443, 15)
        rotator = mock.Mock()
        rotator.create_connection.return_value = "via-proxy"
        hs2 = i.MITMHandshaker(ca=mock.Mock(), proxy_rotator=rotator)
        self.assertEqual(hs2._open_raw_upstream("h", 443), "via-proxy")
        sock = mock.Mock()
        hs3 = i.MITMHandshaker(ca=mock.Mock())
        with mock.patch.object(i.socket, "create_connection", return_value=sock) as cc:
            self.assertIs(hs3._open_raw_upstream("h", 443), sock)
        cc.assert_called_once_with(("h", 443), timeout=15)
        sock.setsockopt.assert_called_once()


class RelayLifetimeTest(unittest.TestCase):
    """#204: a busy HTTP/2 connection is not cut after a fixed 120-240 s."""

    def _run(self):
        joins = []

        class _Spy:
            def __init__(self, target=None, daemon=None):
                self._target = target

            def start(self):
                return None

            def join(self, timeout=None):
                joins.append(timeout)

        handler = i.H2SessionHandler(
            client_tls=mock.Mock(), server_tls=mock.Mock(), host="h", port=443,
            server_alpn="h2", callbacks={"record": None}, magic=mock.Mock(),
            advisor=mock.Mock(), is_waf_block=lambda c: False, record_sink=mock.Mock(),
        )
        endpoint = mock.Mock(closed=False)
        with mock.patch.object(i, "H2_AVAILABLE", True), \
                mock.patch.object(i.threading, "Thread", _Spy), \
                mock.patch.object(handler, "_make_client_h2", return_value=endpoint), \
                mock.patch.object(handler, "_make_server_h2", return_value=endpoint):
            handler._handle_h2_to_h2()
        return joins

    def test_pumps_get_the_backstop_not_120_seconds(self):
        joins = self._run()
        self.assertEqual(len(joins), 2)
        for timeout in joins:
            self.assertGreater(timeout, 3600)
            self.assertLessEqual(timeout, i.H2_MAX_CONNECTION_SECONDS)

    def test_backstop_is_shared_not_added_per_pump(self):
        with mock.patch.object(i, "H2_MAX_CONNECTION_SECONDS", 0.0):
            joins = self._run()
        self.assertEqual(joins, [0.0, 0.0])


if __name__ == "__main__":
    unittest.main()
