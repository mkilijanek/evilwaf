import unittest
from unittest import mock

from _deps import install_dependency_stubs

install_dependency_stubs()

import evilwaf.core.interceptor as i  # noqa: E402


def advise(method, status, headers=None, **kwargs):
    advisor = i.ResponseAdvisor(
        magic=mock.Mock(), max_retries=3, retry_delay=0.0, **kwargs
    )
    req = i.InterceptedRequest(
        method=method, path="/", host="example.com", port=443,
        headers=headers or {},
    )
    resp = i.InterceptedResponse(status_code=status)
    return advisor.advise(resp, req, i.ProxyRecord())


class RetryPolicyTest(unittest.TestCase):
    def test_idempotent_methods_are_retried(self):
        for method in ("GET", "HEAD", "OPTIONS", "TRACE", "PUT", "DELETE", "get"):
            with self.subTest(method=method):
                self.assertEqual(advise(method, 403).action, "retry")
                self.assertEqual(advise(method, 429).action, "rotate_and_retry")

    def test_non_idempotent_methods_are_not_retried_by_default(self):
        for method in ("POST", "PATCH", "CONNECT", "BREW"):
            for status in (403, 406, 418, 429, 503, 509):
                with self.subTest(method=method, status=status):
                    decision = advise(method, status)
                    self.assertEqual(decision.action, "forward")
                    self.assertFalse(decision.rotate_ip)
                    self.assertIn("non-idempotent", decision.reason)

    def test_idempotency_key_makes_a_post_retryable(self):
        decision = advise("POST", 403, headers={"Idempotency-Key": "abc"})
        self.assertEqual(decision.action, "retry")

    def test_operator_can_opt_in(self):
        decision = advise("POST", 429, retry_non_idempotent=True)
        self.assertEqual(decision.action, "rotate_and_retry")

    def test_pass_statuses_still_forward_for_post(self):
        self.assertEqual(advise("POST", 200).action, "forward")


class RetryNotDuplicatedOnTheWireTest(unittest.TestCase):
    def _run(self, method, retry_non_idempotent=False):
        advisor = i.ResponseAdvisor(
            magic=mock.Mock(), retry_delay=0.0,
            retry_non_idempotent=retry_non_idempotent,
        )
        second = mock.Mock()
        handler = i.H2SessionHandler(
            client_tls=mock.Mock(),
            server_tls=mock.Mock(),
            reconnect=lambda: second,
            host="x",
            port=443,
            server_alpn="http/1.1",
            callbacks={"request": None, "response": None, "record": None},
            magic=mock.Mock(
                apply=mock.Mock(return_value={"tcp": {}, "tor": {}}),
                _bind_to_tor=mock.Mock(),
            ),
            advisor=advisor,
            is_waf_block=lambda _: False,
            record_sink=mock.Mock(),
        )
        request = (
            f"{method} /pay HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n"
            "Connection: close\r\n\r\n"
        ).encode()
        blocked = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"
        ok = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
        with mock.patch.object(
            i.H1Parser, "read_message",
            side_effect=[(request, b""), (blocked, b""), (ok, b"")],
        ):
            first = handler.server_tls
            handler._handle_h1_to_h1()
        return first.sendall.call_count + second.sendall.call_count, handler.client_tls.sendall

    def test_post_is_sent_once_and_the_block_is_returned(self):
        sends, client = self._run("POST")
        self.assertEqual(sends, 1)
        self.assertIn(b"403", client.call_args[0][0])

    def test_get_is_still_retried(self):
        sends, client = self._run("GET")
        self.assertEqual(sends, 2)
        self.assertIn(b"200", client.call_args[0][0])

    def test_post_retried_only_with_explicit_opt_in(self):
        sends, _ = self._run("POST", retry_non_idempotent=True)
        self.assertEqual(sends, 2)


if __name__ == "__main__":
    unittest.main()
