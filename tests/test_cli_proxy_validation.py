import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
from _deps import install_dependency_stubs  # noqa: E402

install_dependency_stubs()

import evilwaf.cli as cli  # noqa: E402


class CliProxyValidationTest(unittest.TestCase):
    def run_main(self, *extra):
        argv = ["evilwaf", "-t", "http://example.com", "--no-tui", *extra]
        with mock.patch.object(sys, "argv", argv), mock.patch.object(
            cli, "_detect_waf", side_effect=AssertionError("must exit before any network use")
        ):
            with self.assertRaises(SystemExit) as ctx:
                cli.main()
        return ctx.exception.code

    def test_bad_upstream_proxy_exits_before_any_traffic(self):
        self.assertEqual(self.run_main("--upstream-proxy", "socks6://127.0.0.1:1080"), 1)

    def test_bad_entry_in_proxy_file_exits_before_any_traffic(self):
        import tempfile

        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
            f.write("socks5://127.0.0.1:1080\nsocks6://typo:1\n")
        self.addCleanup(os.unlink, f.name)
        self.assertEqual(self.run_main("--proxy-file", f.name), 1)


if __name__ == "__main__":
    unittest.main()
