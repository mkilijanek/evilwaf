import unittest
from unittest import mock

import evilwaf.core.interceptor as i
from evilwaf.core.models import (
    InterceptedRequest,
    InterceptedResponse,
    ProxyRecord,
    classify_outcome,
)
from evilwaf.core.record_store import RecordStore


def resp(status, transport_error=None):
    return InterceptedResponse(status_code=status, transport_error=transport_error)


class ClassifyTest(unittest.TestCase):
    def test_table(self):
        cases = {
            "passed": (200, 204, 301, 304, 399),
            "blocked": (403, 406, 407, 409, 418, 429),
            "uncertain": (500, 502, 503, 504, 520, 526),
            "http_error": (100, 101, 400, 401, 404, 410, 451, 501, 505, 599),
            "transport_error": (0,),
        }
        for outcome, statuses in cases.items():
            for status in statuses:
                with self.subTest(status=status):
                    self.assertEqual(classify_outcome(resp(status)), outcome)

    def test_transport_error_wins_over_any_status(self):
        self.assertEqual(classify_outcome(resp(502, "ConnectionRefusedError")), "transport_error")
        self.assertEqual(classify_outcome(resp(403, "TimeoutError")), "transport_error")

    def test_gateway_errors_are_not_waf_blocks(self):
        inter = i.Interceptor.__new__(i.Interceptor)
        for code in (500, 502, 503, 504, 520, 522, 526):
            self.assertFalse(inter._is_waf_block(code), code)
        for code in (403, 406, 407, 409, 418, 429):
            self.assertTrue(inter._is_waf_block(code), code)


class ProxyFailureTest(unittest.TestCase):
    def test_connect_failure_is_a_transport_error_not_a_block(self):
        inter = i.Interceptor.__new__(i.Interceptor)
        inter._override_ip = None
        inter._create_upstream_connection = mock.Mock(side_effect=ConnectionRefusedError("no"))
        out = inter._process_http_request(
            InterceptedRequest(url="http://example.com/", host="example.com")
        )
        self.assertEqual(out.status_code, 502)
        self.assertEqual(out.transport_error, "ConnectionRefusedError")
        self.assertEqual(classify_outcome(out), "transport_error")
        self.assertFalse(inter._is_waf_block(out.status_code))

    def test_real_upstream_502_is_uncertain_not_transport(self):
        self.assertEqual(classify_outcome(resp(502)), "uncertain")


class StoreTest(unittest.TestCase):
    def rec(self, status, transport_error=None):
        r = resp(status, transport_error)
        return ProxyRecord(
            request=InterceptedRequest(host="h"),
            response=r,
            passed=200 <= status < 400,
            blocked=status in (403, 429),
            outcome=classify_outcome(r),
        )

    def test_serialized_and_counted_separately(self):
        store = RecordStore()
        store.append(self.rec(200))
        store.append(self.rec(403))
        store.append(self.rec(503))
        store.append(self.rec(502, "OSError"))
        m = store.get_metrics()
        self.assertEqual(
            (m["total_records"], m["passed_records"], m["blocked_records"]), (4, 1, 1)
        )
        self.assertEqual((m["uncertain_records"], m["transport_error_records"]), (1, 1))
        data = [RecordStore.serialize_record(r) for r in store.get_records()]
        self.assertEqual([d["outcome"] for d in data],
                         ["passed", "blocked", "uncertain", "transport_error"])
        self.assertEqual(data[3]["transport_error"], "OSError")
        self.assertIsNone(data[0]["transport_error"])
        self.assertFalse(data[2]["blocked"])


class HandlerRecordsTest(unittest.TestCase):
    def test_h1_handler_records_outcome(self):
        sink = mock.Mock()
        handler = i.H2SessionHandler(
            client_tls=mock.Mock(), server_tls=mock.Mock(), host="x", port=443,
            server_alpn="http/1.1", callbacks={}, magic=mock.Mock(),
            advisor=mock.Mock(), is_waf_block=lambda c: c == 403, record_sink=sink,
        )
        handler.advisor.advise.return_value = mock.Mock(action="forward", delay=0, rotate_ip=False)
        request = (b"GET / HTTP/1.1\r\nHost: x\r\n\r\n", b"")
        response = (b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n", b"")
        with mock.patch.object(
            i.H1Parser, "read_message", side_effect=[request, response, (b"", b"")]
        ):
            handler._handle_h1_to_h1()
        record = sink.call_args.args[0]
        self.assertEqual(record.outcome, "uncertain")
        self.assertFalse(record.blocked)


if __name__ == "__main__":
    unittest.main()
