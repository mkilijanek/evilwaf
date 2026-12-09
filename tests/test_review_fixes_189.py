import ipaddress
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
from _deps import install_dependency_stubs  # noqa: E402

install_dependency_stubs()

from evilwaf.core import destination_policy, mcp_server  # noqa: E402
from evilwaf.core.redaction import RedactionPolicy  # noqa: E402


class SchemeTest(unittest.TestCase):
    def test_only_http_and_https_are_composed(self):
        for bad in ("ftp://ok.example/", "file://127.0.0.1/etc/hostname", "gopher://ok.example/"):
            with self.assertRaises(mcp_server.ToolError):
                mcp_server._compose_url(bad, "")
        self.assertEqual(mcp_server._compose_url("HTTPS://ok.example", "/a"), "https://ok.example/a")
        self.assertEqual(mcp_server._compose_url("ok.example", ""), "http://ok.example/")


class GlobalAddressTest(unittest.TestCase):
    def test_wrapped_and_deprecated_ipv6_are_not_global(self):
        for text in ("64:ff9b::a00:1", "::10.0.0.1", "fec0::1", "::ffff:10.0.0.1", "64:ff9b::7f00:1"):
            self.assertFalse(
                destination_policy._is_global(ipaddress.ip_address(text)), text
            )

    def test_public_addresses_stay_global(self):
        for text in ("8.8.8.8", "2606:4700:4700::1111", "64:ff9b::808:808", "::ffff:8.8.8.8"):
            self.assertTrue(
                destination_policy._is_global(ipaddress.ip_address(text)), text
            )


class RedactionTest(unittest.TestCase):
    def test_deeply_nested_json_is_dropped_not_raised(self):
        deep = b"[" * 5000 + b"]" * 5000
        self.assertEqual(RedactionPolicy().body(deep, "application/json"), b"")

    def test_more_secret_names_are_redacted(self):
        out = RedactionPolicy().query(
            "user=a&pass=hunter2&passphrase=x&passcode=1&pw=2&access_key=3&ssn=4&bearer=5"
        )
        for secret in ("hunter2", "=x&", "passcode=1", "pw=2", "access_key=3", "ssn=4", "bearer=5"):
            self.assertNotIn(secret, out)
        self.assertIn("user=a", out)


if __name__ == "__main__":
    unittest.main()
