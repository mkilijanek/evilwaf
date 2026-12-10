import http.server
import os
import sys
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
from _deps import install_dependency_stubs  # noqa: E402

install_dependency_stubs()

from evilwaf.core.destination_policy import (  # noqa: E402
    DestinationDenied,
    DestinationPolicy,
    pinned_session,
)
from evilwaf.core.mcp_scope import TargetScope  # noqa: E402


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *a):
        pass


class PinnedSessionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def _policy(self, answers):
        calls = []

        def resolver(host, port, **kw):
            calls.append(host)
            ip = answers[min(len(calls), len(answers)) - 1]
            return [(2, 1, 6, "", (ip, port))]

        # 127.0.0.1 is in scope so the test can reach its own server.
        scope = TargetScope(["pin.test", "127.0.0.1"])
        return DestinationPolicy(scope, resolver=resolver), calls

    def test_connects_to_the_vetted_address_without_a_second_lookup(self):
        policy, calls = self._policy(["127.0.0.1"])
        # "pin.test" does not exist in real DNS: only pinning can make this work.
        r = pinned_session(policy).get(f"http://pin.test:{self.port}/", timeout=5)
        self.assertEqual((r.status_code, r.content), (200, b"ok"))
        self.assertTrue(calls)

    def test_request_without_a_timeout_still_gets_a_bounded_connect(self):
        policy, _ = self._policy(["127.0.0.1"])
        r = pinned_session(policy).get(f"http://pin.test:{self.port}/")
        self.assertEqual(r.status_code, 200)

    def test_https_connections_are_pinned_too(self):
        policy, calls = self._policy(["127.0.0.1"])
        adapter = pinned_session(policy).get_adapter("https://pin.test/")
        cls = adapter.poolmanager.pool_classes_by_scheme["https"].ConnectionCls
        conn = cls(host="pin.test", port=self.port, timeout=5)
        sock = conn._new_conn()
        try:
            self.assertEqual(sock.getpeername()[0], "127.0.0.1")
        finally:
            sock.close()
        self.assertTrue(calls)

    def test_a_rebound_answer_is_refused_at_connect_time(self):
        # First lookup (check_url) is clean, the second (connect) flips to an
        # internal address that is not in scope.
        policy, _ = self._policy(["127.0.0.1", "10.0.0.7"])
        policy.check_url(f"http://pin.test:{self.port}/")
        with self.assertRaises(DestinationDenied):
            pinned_session(policy).get(f"http://pin.test:{self.port}/", timeout=5)

    def test_environment_proxy_is_ignored(self):
        policy, _ = self._policy(["127.0.0.1"])
        with mock.patch.dict(os.environ, {"HTTP_PROXY": "http://127.0.0.1:1"}):
            session = pinned_session(policy)
            self.assertFalse(session.trust_env)
            r = session.get(f"http://pin.test:{self.port}/", timeout=5)
        self.assertEqual(r.status_code, 200)


if __name__ == "__main__":
    unittest.main()
