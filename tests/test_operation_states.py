"""FUNC-006: a record must never claim an operation it cannot evidence."""

import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
from _deps import install_dependency_stubs  # noqa: E402

install_dependency_stubs()

from evilwaf.core.models import (  # noqa: E402
    InterceptedRequest,
    InterceptedResponse,
    OP_FAILED,
    OP_REQUESTED,
    OP_VERIFIED,
    ProxyRecord,
    operation_states,
    verified_operations,
)
from evilwaf.core.record_store import RecordStore  # noqa: E402

MAGIC = {
    "tcp": {"profile": "chrome"},
    "tls": {"session": object(), "identifier": "chrome_120"},
    "tor": {},
}


class OperationStatesTest(unittest.TestCase):
    def test_fingerprints_are_only_requested_never_verified(self):
        ops = operation_states("http/1.1", MAGIC)
        self.assertEqual(ops["tcp_fp"], OP_REQUESTED)
        self.assertEqual(ops["tls_fp"], OP_REQUESTED)
        self.assertEqual(verified_operations(ops), "http/1.1")

    def test_protocol_is_verified_only_with_an_observed_response(self):
        self.assertEqual(operation_states("h2")["h2"], OP_VERIFIED)
        self.assertEqual(operation_states("h2", observed=False)["h2"], OP_FAILED)
        self.assertEqual(
            verified_operations(operation_states("h2", observed=False)), ""
        )

    def test_tor_rotation_success_and_failure(self):
        ok = operation_states("http/1.1", {**MAGIC, "tor": {"active": True}})
        bad = operation_states("http/1.1", {**MAGIC, "tor": {"active": False}})
        self.assertEqual(ok["tor_rotation"], OP_VERIFIED)
        self.assertIn("tor_rotation", verified_operations(ok))
        self.assertEqual(bad["tor_rotation"], OP_FAILED)
        self.assertNotIn("tor_rotation", verified_operations(bad))

    def test_no_tor_section_means_no_claim(self):
        self.assertNotIn("tor_rotation", operation_states("http/1.1", MAGIC))

    def test_non_dict_magic_state_is_tolerated(self):
        self.assertEqual(
            operation_states("http/1.1", mock.Mock()), {"http/1.1": OP_VERIFIED}
        )
        self.assertEqual(
            operation_states("http/1.1", {"tcp": "bad", "tls": None, "tor": 3}),
            {"http/1.1": OP_VERIFIED},
        )

    def test_records_serialize_the_states(self):
        ops = operation_states("http/1.1", MAGIC)
        rec = ProxyRecord(
            request=InterceptedRequest(),
            response=InterceptedResponse(status_code=200),
            operations=ops,
            technique_applied=verified_operations(ops),
        )
        out = RecordStore.serialize_record(rec)
        self.assertEqual(out["technique"], "http/1.1")
        self.assertEqual(out["operations"]["tls_fp"], OP_REQUESTED)
        out["operations"]["tls_fp"] = "x"
        self.assertEqual(rec.operations["tls_fp"], OP_REQUESTED)


class InterceptorTelemetryTest(unittest.TestCase):
    def _dispatch(self, magic_state, resp):
        import test_interceptor_targeted as tit
        import evilwaf.core.interceptor as i

        inter = i.Interceptor.__new__(i.Interceptor)
        inter._host = "127.0.0.1"
        inter._port = 19992
        inter._running = False
        inter._thread = None
        inter.intercept_https = False
        inter._callbacks = {"request": None, "response": None, "record": None}
        inter._create_upstream_connection = mock.Mock()
        inter._handle_tunnel = mock.Mock()
        inter._handshaker = mock.Mock()
        inter._advisor = mock.Mock()
        inter.ca = mock.Mock()
        inter._magic = mock.Mock(apply=mock.Mock(return_value=magic_state))
        inter._process_http_request = mock.Mock(return_value=resp)
        inter._is_waf_block = lambda _: False
        inter._forwarder = mock.Mock(forward=mock.Mock(return_value=True))
        stored = []
        inter._append_record = stored.append
        hcls = tit.InterceptorTargetedTest()._capture_handler_class(inter)
        h = hcls.__new__(hcls)
        h.command, h.path, h.headers = "GET", "/", {"Host": "example.com"}
        import io

        h.rfile = io.BytesIO(b"")
        h.send_error = mock.Mock()
        h._dispatch()
        return stored[0]

    def test_proxy_dispatch_no_longer_claims_fingerprints(self):
        resp = InterceptedResponse(status_code=200, status_text="OK")
        rec = self._dispatch(MAGIC, resp)
        self.assertEqual(rec.technique_applied, "http/1.1")
        self.assertEqual(rec.operations["tcp_fp"], OP_REQUESTED)
        self.assertEqual(rec.operations["tls_fp"], OP_REQUESTED)

    def test_proxy_dispatch_transport_failure_verifies_nothing(self):
        resp = InterceptedResponse(status_code=502)
        resp.transport_error = "ConnectionRefusedError"
        rec = self._dispatch(MAGIC, resp)
        self.assertEqual(rec.technique_applied, "")
        self.assertEqual(rec.operations["http/1.1"], OP_FAILED)


if __name__ == "__main__":
    unittest.main()
