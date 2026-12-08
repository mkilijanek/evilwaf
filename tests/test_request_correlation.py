import threading
import time
import unittest
import urllib.request
from unittest import mock

import evilwaf.core.interceptor as i
from evilwaf.core.models import (
    REQUEST_ID_HEADER,
    InterceptedRequest,
    InterceptedResponse,
    ProxyRecord,
)
from evilwaf.core.record_store import RecordStore

from _deps import install_dependency_stubs

install_dependency_stubs()

from test_mcp_server import call_tool, make_server  # noqa: E402

IN_SCOPE = "target.test"


def record(request_id, status=200):
    return ProxyRecord(
        request=InterceptedRequest(
            method="GET", host=IN_SCOPE, path="/", headers={REQUEST_ID_HEADER: request_id}
        ),
        response=InterceptedResponse(status_code=status),
        passed=True,
    )


class HeaderTest(unittest.TestCase):
    def test_header_is_never_forwarded_upstream(self):
        req = InterceptedRequest(
            method="GET", host="h", port=80, path="/", headers={REQUEST_ID_HEADER: "abc", "x-a": "1"},
            raw_headers=[("X-EvilWAF-Request-Id", "abc"), ("x-a", "1")],
        )
        wire = i.H1Parser.build_request(req).lower()
        self.assertNotIn(b"x-evilwaf-request-id", wire)
        self.assertIn(b"x-a: 1", wire)

    def test_serialized_record_exposes_the_id(self):
        self.assertEqual(RecordStore.serialize_record(record("abc"))["request_id"], "abc")
        plain = ProxyRecord()
        self.assertIsNone(RecordStore.serialize_record(plain)["request_id"])


class SendThroughProxyTest(unittest.TestCase):
    def run_send(self, headers):
        server, created = make_server()
        call_tool(server, "proxy_start", {"target": IN_SCOPE, "listen_port": 0})
        session = next(iter(server._sessions.values()))
        seen = {}

        class Resp:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return b"ok"

        class Opener:
            def open(self, request, timeout=None):
                seen["headers"] = {k.lower(): v for k, v in request.header_items()}
                return Resp()

        with mock.patch.object(urllib.request, "build_opener", return_value=Opener()):
            outcome = server._send_through_proxy(
                session, f"http://{IN_SCOPE}/", "GET", headers, None, 5.0
            )
        return outcome, seen["headers"]

    def test_unique_id_is_sent_and_returned(self):
        a, ha = self.run_send({})
        b, hb = self.run_send({})
        self.assertNotEqual(a["request_id"], b["request_id"])
        self.assertEqual(ha["x-evilwaf-request-id"], a["request_id"])
        self.assertEqual(hb["x-evilwaf-request-id"], b["request_id"])

    def test_caller_cannot_spoof_the_id(self):
        outcome, sent = self.run_send({"X-EvilWAF-Request-Id": "forged", "X-Ok": "1"})
        self.assertEqual(sent["x-evilwaf-request-id"], outcome["request_id"])
        self.assertNotEqual(sent["x-evilwaf-request-id"], "forged")
        self.assertEqual(sent["x-ok"], "1")


class LookupTest(unittest.TestCase):
    def session(self):
        server, created = make_server()
        call_tool(server, "proxy_start", {"target": IN_SCOPE, "listen_port": 0})
        return server, next(iter(server._sessions.values())), created[0]

    def test_returns_own_record_not_the_latest(self):
        server, session, interceptor = self.session()
        interceptor._records.extend([record("mine", 403), record("other", 200)])
        got = server._record_after_send(session, "mine", 2.0)
        self.assertEqual(got["status_code"], 403)
        self.assertEqual(got["request_id"], "mine")

    def test_unknown_id_times_out_to_none(self):
        server, session, _ = self.session()
        server.RECORD_SETTLE_SECONDS = 0.1
        self.assertIsNone(server._record_after_send(session, "missing", 0.1))

    def test_concurrent_calls_each_get_their_own_record(self):
        server, session, interceptor = self.session()
        results = {}

        def worker(name, delay, status):
            time.sleep(delay)
            interceptor._records.append(record(name, status))
            results[name] = server._record_after_send(session, name, 5.0)

        threads = [
            threading.Thread(target=worker, args=(f"r{n}", 0.01 * (5 - n), 200 + n))
            for n in range(5)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        for n in range(5):
            self.assertEqual(results[f"r{n}"]["request_id"], f"r{n}")
            self.assertEqual(results[f"r{n}"]["status_code"], 200 + n)

    def test_saturated_buffer_still_finds_the_new_record(self):
        # Before: "a new record arrived" was inferred from len(), which stops
        # growing once the deque is full, so every send reported no record.
        store = RecordStore(record_limit=1000)
        for n in range(1000):
            store.append(record(f"old{n}"))
        self.assertEqual(len(store.get_records()), 1000)
        server, session, interceptor = self.session()
        interceptor.get_records = store.get_records
        store.append(record("fresh", 418))
        self.assertEqual(len(store.get_records()), 1000)
        got = server._record_after_send(session, "fresh", 2.0)
        self.assertEqual(got["status_code"], 418)


if __name__ == "__main__":
    unittest.main()
