import threading
import unittest

import evilwaf.core.interceptor as i
from evilwaf.core.h2_streams import StreamTable
from evilwaf.core.models import InterceptedRequest, InterceptedResponse, ProxyRecord
from evilwaf.core.record_store import RecordStore


class Sock:
    def __init__(self, *parts):
        self.parts = list(parts)

    def settimeout(self, _):
        pass

    def recv(self, n):
        return self.parts.pop(0) if self.parts else b""


def rec(req_body=b"", resp_body=b"", url="http://h/", path="/"):
    return ProxyRecord(
        request=InterceptedRequest(url=url, path=path, body=req_body),
        response=InterceptedResponse(status_code=200, body=resp_body),
        passed=True,
    )


class WireBudgetTest(unittest.TestCase):
    def test_header_block_over_budget_is_rejected(self):
        big = b"GET / HTTP/1.1\r\nX: " + b"a" * (i.MAX_HEADER_BYTES + 10) + b"\r\n\r\n"
        with self.assertRaisesRegex(i.MessageTooLarge, "headers"):
            i.H1Parser.read_message(Sock(big))

    def test_endless_headers_without_terminator_rejected(self):
        with self.assertRaises(i.MessageTooLarge):
            i.H1Parser.read_message(Sock(b"GET / HTTP/1.1\r\nX: " + b"a" * 70000))

    def test_headers_just_under_budget_accepted(self):
        head = b"GET / HTTP/1.1\r\nX: " + b"a" * 1000 + b"\r\n\r\n"
        h, body = i.H1Parser.read_message(Sock(head))
        self.assertEqual((h, body), (head, b""))

    def test_declared_content_length_over_budget_rejected_before_reading(self):
        head = f"HTTP/1.1 200 OK\r\nContent-Length: {i.MAX_MESSAGE_BODY + 1}\r\n\r\n".encode()
        sock = Sock(head)
        with self.assertRaisesRegex(i.MessageTooLarge, "body"):
            i.H1Parser.read_message(sock)
        self.assertEqual(sock.parts, [])

    def test_chunked_total_over_budget_rejected(self):
        step = i.MAX_MESSAGE_BODY // 2 + 1
        size = f"{step:x}\r\n".encode()
        chunk = b"x" * step + b"\r\n"
        sock = Sock(size, chunk, size, chunk)
        with self.assertRaises(i.MessageTooLarge):
            i.H1Parser._read_chunked(sock, b"")

    def test_h1_handler_closes_on_oversized_request(self):
        handler = i.H2SessionHandler.__new__(i.H2SessionHandler)
        handler.client_tls = Sock(b"GET / HTTP/1.1\r\n" + b"a" * 70000)
        self.assertEqual(handler._handle_h1_to_h1(), [])


    def test_h1_handler_closes_on_oversized_response(self):
        from unittest import mock

        handler = i.H2SessionHandler(
            client_tls=mock.Mock(), server_tls=mock.Mock(), host="x", port=443,
            server_alpn="http/1.1", callbacks={}, magic=mock.Mock(),
            advisor=mock.Mock(), is_waf_block=lambda _: False, record_sink=mock.Mock(),
        )
        request = (b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", b"")
        with mock.patch.object(
            i.H1Parser, "read_message", side_effect=[request, i.MessageTooLarge("big")]
        ):
            self.assertEqual(handler._handle_h1_to_h1(), [])
        handler.record_sink.assert_not_called()


class RecordBudgetTest(unittest.TestCase):
    def test_body_truncation_is_flagged_distinctly(self):
        store = RecordStore(capture_body_limit=10)
        store.append(rec(b"x" * 50, b"y" * 5))
        out = store.get_records()[0]
        self.assertEqual(len(out.request.body), 10)
        self.assertTrue(out.request.body_truncated)
        self.assertFalse(out.response.body_truncated)
        data = RecordStore.serialize_record(out)
        self.assertTrue(data["request_body_truncated"])
        self.assertFalse(data["response_body_truncated"])
        self.assertEqual(store.get_metrics()["truncated_records"], 1)

    def test_response_truncation_flagged(self):
        store = RecordStore(capture_body_limit=4)
        store.append(rec(b"", b"abcdefgh"))
        out = store.get_records()[0]
        self.assertTrue(out.response.body_truncated)
        self.assertEqual(out.response.body, b"abcd")

    def test_untruncated_record_is_stored_as_is(self):
        store = RecordStore()
        r = rec(b"ok", b"fine")
        store.append(r)
        out = store.get_records()[0]
        self.assertEqual((out.request.body, out.response.body), (b"ok", b"fine"))
        self.assertFalse(out.request.body_truncated or out.response.body_truncated)
        self.assertEqual(store.get_metrics()["truncated_records"], 0)

    def test_global_byte_budget_evicts_oldest_and_counts(self):
        store = RecordStore(capture_total_bytes=1024)
        for n in range(10):
            store.append(rec(b"x" * 300, url=f"http://h/{n}"))
        m = store.get_metrics()
        self.assertLessEqual(m["in_memory_bytes"], 1024)
        self.assertGreater(m["budget_evicted_records"], 0)
        self.assertEqual(m["in_memory_byte_budget"], 1024)
        urls = [r.request.url for r in store.get_records()]
        self.assertEqual(urls[-1], "http://h/9")
        self.assertNotIn("http://h/0", urls)

    def test_budget_eviction_spills_to_disk_not_lost(self):
        import json
        import os
        import tempfile

        with tempfile.TemporaryDirectory() as d:
            spool = os.path.join(d, "s.jsonl")
            store = RecordStore(spool_path=spool, capture_total_bytes=1024)
            for n in range(6):
                store.append(rec(b"x" * 400, path=f"/p{n}"))
            store.flush_spool()  # spill is asynchronous
            lines = [json.loads(l) for l in open(spool)]
            self.assertTrue(lines)
            self.assertEqual(lines[0]["path"], "/p0")

    def test_count_cap_eviction_keeps_byte_accounting_exact(self):
        store = RecordStore(record_limit=1000)
        for _ in range(1005):
            store.append(rec(b"abc"))
        expected = sum(len(r.request.body) + len(r.request.url) + len(r.request.path)
                       for r in store.get_records())
        self.assertEqual(store.get_metrics()["in_memory_bytes"], expected)

    def test_clear_resets_bytes(self):
        store = RecordStore()
        store.append(rec(b"abc"))
        store.clear()
        self.assertEqual(store.get_metrics()["in_memory_bytes"], 0)

    def test_concurrent_capture_stays_within_budget(self):
        store = RecordStore(capture_total_bytes=20_000, capture_body_limit=500)

        def work():
            for _ in range(200):
                store.append(rec(b"z" * 900, b"w" * 900))

        threads = [threading.Thread(target=work) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        m = store.get_metrics()
        self.assertLessEqual(m["in_memory_bytes"], 20_000)
        self.assertEqual(m["total_records"], 1600)
        self.assertEqual(m["truncated_records"], 1600)
        expected = sum(len(r.request.body) + len(r.response.body) + len(r.request.url)
                       + len(r.request.path) for r in store.get_records())
        self.assertEqual(m["in_memory_bytes"], expected)


class StreamBudgetTest(unittest.TestCase):
    def test_total_body_budget_across_streams(self):
        table = StreamTable(max_body=100, max_total_body=150)
        for sid in (1, 3, 5):
            table.open(sid, {})
            table.append_body(sid, b"a" * 100)
        done = [table.pop(s) for s in (1, 3, 5)]
        self.assertEqual([len(d["body"]) for d in done], [100, 50, 0])
        self.assertEqual([d["truncated"] for d in done], [False, True, True])

    def test_popping_frees_budget(self):
        table = StreamTable(max_body=100, max_total_body=100)
        table.open(1, {})
        table.append_body(1, b"a" * 100)
        table.pop(1)
        table.open(3, {})
        table.append_body(3, b"b" * 100)
        self.assertEqual(len(table.pop(3)["body"]), 100)

    def test_eviction_frees_budget(self):
        table = StreamTable(max_streams=1, max_body=100, max_total_body=100)
        table.open(1, {})
        table.append_body(1, b"a" * 100)
        table.open(3, {})
        table.append_body(3, b"b" * 100)
        self.assertEqual(len(table.pop(3)["body"]), 100)
        self.assertIsNone(table.pop(1))


if __name__ == "__main__":
    unittest.main()
