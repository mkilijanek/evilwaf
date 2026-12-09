import types
import unittest
from unittest import mock

from _deps import install_dependency_stubs

install_dependency_stubs()

import evilwaf.core.h2_streams as hs
import evilwaf.core.interceptor as i


class StreamTableTest(unittest.TestCase):
    def test_open_append_done_pop(self):
        t = hs.StreamTable()
        t.open(1, {":path": "/"})
        t.append_body(1, b"ab")
        t.append_body(1, b"cd")
        t.mark_done(1)
        self.assertIn(1, t)
        entry = t.pop(1)
        self.assertEqual(entry["body"], b"abcd")
        self.assertTrue(entry["done"])
        self.assertFalse(entry["truncated"])
        self.assertNotIn(1, t)
        self.assertIsNone(t.pop(1))
        self.assertEqual(len(t), 0)

    def test_unknown_stream_is_ignored(self):
        t = hs.StreamTable()
        t.append_body(9, b"x")
        t.mark_done(9)
        self.assertEqual(len(t), 0)

    def test_oldest_stream_is_evicted_at_the_cap(self):
        t = hs.StreamTable(max_streams=3)
        for sid in range(1, 8, 2):
            t.open(sid, {})
        self.assertEqual(len(t), 3)
        self.assertNotIn(1, t)
        self.assertIn(7, t)

    def test_body_capture_is_bounded_but_marked(self):
        t = hs.StreamTable(max_body=5)
        t.open(1, {})
        t.append_body(1, b"abcd")
        t.append_body(1, b"efgh")
        t.append_body(1, b"ijkl")
        entry = t.pop(1)
        self.assertEqual(entry["body"], b"abcde")
        self.assertTrue(entry["truncated"])


def fake_h2():
    def event(name, fields):
        def init(self, *args):
            for k, v in zip(fields, args):
                setattr(self, k, v)
            if "data" in fields:
                self.flow_controlled_length = len(self.data)
            if "stream_ended" not in fields and name in (
                "RequestReceived", "ResponseReceived"
            ):
                self.stream_ended = None

        return type(name, (), {"__init__": init})

    classes = {
        "RequestReceived": event("RequestReceived", ["stream_id", "headers"]),
        "ResponseReceived": event("ResponseReceived", ["stream_id", "headers"]),
        "DataReceived": event("DataReceived", ["stream_id", "data"]),
        "StreamEnded": event("StreamEnded", ["stream_id"]),
        "TrailersReceived": event("TrailersReceived", ["stream_id", "headers"]),
        "StreamReset": event("StreamReset", ["stream_id"]),
        "WindowUpdated": event("WindowUpdated", []),
        "ConnectionTerminated": event("ConnectionTerminated", []),
    }
    return types.SimpleNamespace(events=types.SimpleNamespace(**classes)), classes


class _Conn:
    def acknowledge_received_data(self, n, sid):
        return None

    def end_stream(self, sid):
        return None


class _Endpoint:
    def __init__(self, batches):
        self._batches = list(batches)
        self.conn = _Conn()
        self.sock = mock.Mock()

    def recv_events(self, timeout=30):
        return self._batches.pop(0) if self._batches else []

    def send_headers(self, *a, **k):
        return None

    def send_data(self, *a, **k):
        return None

    def _flush(self):
        return None

    def acknowledge(self, sid, n):
        return None

    def end_stream(self, sid):
        return None

    def reset_stream(self, sid, error_code=0):
        return None

    def close(self):
        return None


class _Inline:
    def __init__(self, target=None, daemon=None):
        self._target = target

    def start(self):
        self._target()

    def join(self, timeout=None):
        return None


class RelayStreamStateTest(unittest.TestCase):
    def run_relay(self, client_batches, server_batches, fake):
        handler = i.H2SessionHandler(
            client_tls=mock.Mock(), server_tls=mock.Mock(), host="h", port=443,
            server_alpn="h2", callbacks={"record": None}, magic=mock.Mock(),
            advisor=mock.Mock(), is_waf_block=lambda c: False,
            record_sink=mock.Mock(),
        )
        tables = []
        real = hs.StreamTable

        def spy(*a, **k):
            table = real(*a, **k)
            tables.append(table)
            return table

        with mock.patch("evilwaf.core.interceptor.h2", fake, create=True), \
                mock.patch.object(i, "H2_AVAILABLE", True), \
                mock.patch.object(i.threading, "Thread", _Inline), \
                mock.patch.object(i, "StreamTable", spy), \
                mock.patch.object(handler, "_make_client_h2",
                                  return_value=_Endpoint(client_batches)), \
                mock.patch.object(handler, "_make_server_h2",
                                  return_value=_Endpoint(server_batches)):
            out = handler._handle_h2_to_h2()
        return out, tables, handler.record_sink

    def test_completed_streams_are_released_and_records_are_bounded(self):
        fake, c = fake_h2()
        n = 50
        req = [(":method", "GET"), (":path", "/")]
        client, server = [], []
        for sid in range(1, 2 * n, 2):
            client.append([c["RequestReceived"](sid, req), c["StreamEnded"](sid)])
            server.append([c["ResponseReceived"](sid, [(":status", "200")]),
                           c["StreamEnded"](sid)])
        client.append([c["ConnectionTerminated"]()])
        server.append([c["ConnectionTerminated"]()])
        with mock.patch.object(i, "MAX_RETAINED_RECORDS", 5):
            out, tables, sink = self.run_relay(client, server, fake)
        self.assertEqual(sink.call_count, n)
        self.assertEqual(len(out), 5)
        self.assertEqual([len(t) for t in tables], [0, 0])

    def test_reset_streams_are_released_without_a_record(self):
        fake, c = fake_h2()
        req = [(":method", "GET"), (":path", "/")]
        client = [
            [c["RequestReceived"](1, req), c["DataReceived"](1, b"x"),
             c["StreamReset"](1)],
            [c["RequestReceived"](3, req), c["WindowUpdated"]()],
            [c["ConnectionTerminated"]()],
        ]
        server = [
            [c["ResponseReceived"](3, [(":status", "200")]), c["StreamReset"](3)],
            [c["ConnectionTerminated"]()],
        ]
        out, tables, sink = self.run_relay(client, server, fake)
        self.assertEqual(out, [])
        sink.assert_not_called()
        self.assertEqual([len(t) for t in tables], [0, 0])

    def test_unmatched_response_end_does_not_record_or_leak(self):
        fake, c = fake_h2()
        client = [[c["ConnectionTerminated"]()]]
        server = [[c["ResponseReceived"](5, [(":status", "200")]),
                   c["StreamEnded"](5)], [c["ConnectionTerminated"]()]]
        out, tables, sink = self.run_relay(client, server, fake)
        self.assertEqual(out, [])
        self.assertEqual([len(t) for t in tables], [0, 0])


if __name__ == "__main__":
    unittest.main()
