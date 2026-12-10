import os
import sys
import unittest
import urllib.request
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
from _deps import install_dependency_stubs  # noqa: E402

install_dependency_stubs()

import evilwaf.chemistry.origin_server_ip as o  # noqa: E402
from evilwaf.chemistry.tls_rotator import TLSFingerprinter  # noqa: E402
from test_mcp_server import call_tool, make_server  # noqa: E402


class GetSessionTest(unittest.TestCase):
    def test_unknown_identifier_raises_instead_of_substituting(self):
        f = TLSFingerprinter.__new__(TLSFingerprinter)
        f.identifiers = ["chrome_120"]
        f._last_identifier = None
        with self.assertRaises(ValueError) as ctx:
            f.get_session("bad_id")
        self.assertIn("chrome_120", str(ctx.exception))

    def test_rotation_tool_reports_an_unknown_profile(self):
        server, _ = make_server()
        is_error, payload = call_tool(
            server, "rotation_rotate", {"layer": "tls", "profile": "nope"}
        )
        self.assertTrue(is_error)
        self.assertIn("unknown TLS identifier", payload["error"])


class FetchUrlTest(unittest.TestCase):
    def test_body_is_capped(self):
        seen = {}

        class Resp:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, n=-1):
                seen["n"] = n
                return b"x" * 10

        with mock.patch.object(o, "_open_url", return_value=Resp()):
            self.assertEqual(o._fetch_url("http://x"), "x" * 10)
        self.assertEqual(seen["n"], o._FETCH_MAX_BYTES)

    def test_open_url_uses_the_credential_safe_opener(self):
        opener = mock.Mock()
        with mock.patch.object(o, "build_opener", return_value=opener) as build:
            o._open_url("req", 3)
        build.assert_called_once_with(o._SameHostRedirects)
        opener.open.assert_called_once_with("req", timeout=3)

    def _redirect(self, old, new, headers):
        req = urllib.request.Request(old, headers=headers)
        handler = o._SameHostRedirects()
        return handler.redirect_request(req, None, 302, "Found", {}, new)

    def test_credentials_are_dropped_on_a_cross_host_redirect(self):
        hdrs = {"Authorization": "Basic abc", "X-API-Key": "k", "User-Agent": "u"}
        out = self._redirect("https://a.test/x", "https://evil.test/y", hdrs)
        names = {k.lower() for k in out.headers}
        self.assertNotIn("authorization", names)
        self.assertNotIn("x-api-key", names)
        self.assertIn("user-agent", names)

    def test_credentials_survive_a_same_host_redirect(self):
        out = self._redirect(
            "https://a.test/x", "https://a.test/y", {"Authorization": "Basic abc"}
        )
        self.assertIn("authorization", {k.lower() for k in out.headers})


if __name__ == "__main__":
    unittest.main()
