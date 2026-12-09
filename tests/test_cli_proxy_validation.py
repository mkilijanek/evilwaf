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


class TorPasswordResolutionTest(unittest.TestCase):
    def pwfile(self, content, mode=0o600):
        import tempfile

        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write(content)
        os.chmod(f.name, mode)
        self.addCleanup(os.unlink, f.name)
        return f.name

    def test_cli_value_works_but_warns_about_ps_visibility(self):
        self.assertEqual(cli.resolve_tor_password("hunter2", None, env={}), "hunter2")
        warnings = cli.tor_password_warnings("hunter2", None, env={})
        self.assertEqual(len(warnings), 1)
        self.assertIn("visible", warnings[0])
        self.assertNotIn("hunter2", warnings[0])

    def test_no_password_means_no_warning(self):
        self.assertEqual(cli.resolve_tor_password("", None, env={}), "")
        self.assertEqual(cli.tor_password_warnings("", None, env={}), [])

    def test_environment_beats_cli_without_warning(self):
        env = {cli.TOR_PASSWORD_ENV: "from-env"}
        self.assertEqual(cli.resolve_tor_password("cli", None, env=env), "from-env")
        self.assertEqual(cli.tor_password_warnings("cli", None, env=env), [])

    def test_file_beats_env_and_cli_and_strips_only_the_newline(self):
        path = self.pwfile("  spaced pw \n")
        env = {cli.TOR_PASSWORD_ENV: "env"}
        self.assertEqual(cli.resolve_tor_password("cli", path, env=env), "  spaced pw ")
        self.assertEqual(cli.tor_password_warnings("cli", path, env=env), [])

    def test_group_readable_file_warns(self):
        path = self.pwfile("pw\n", mode=0o644)
        self.assertEqual(cli.resolve_tor_password("", path, env={}), "pw")
        warnings = cli.tor_password_warnings("", path, env={})
        self.assertTrue(any("chmod 600" in w for w in warnings))

    def test_missing_file_raises(self):
        with self.assertRaises(OSError):
            cli.resolve_tor_password("", "/nonexistent/pw", env={})


class TorPasswordWiringTest(unittest.TestCase):
    def run_main(self, env=None, *extra):
        argv = ["evilwaf", "-t", "http://example.com", "--no-tui", *extra]
        captured = {}

        class Stop(Exception):
            pass

        class Orchestrator:
            def __init__(self, **kw):
                captured.update(kw)
                raise Stop()

        with mock.patch.object(sys, "argv", argv), mock.patch.dict(
            os.environ, env or {}, clear=False
        ), mock.patch.object(cli, "_detect_waf", return_value=None), mock.patch.object(
            cli, "EvilWAFOrchestrator", Orchestrator
        ):
            try:
                cli.main()
            except (Stop, SystemExit):
                pass
        return captured

    def test_password_file_reaches_the_orchestrator(self):
        import tempfile

        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write("filepw\n")
        os.chmod(f.name, 0o600)
        self.addCleanup(os.unlink, f.name)
        got = self.run_main(None, "--tor-password-file", f.name)
        self.assertEqual(got.get("tor_password"), "filepw")

    def test_env_password_reaches_the_orchestrator(self):
        got = self.run_main({cli.TOR_PASSWORD_ENV: "envpw"})
        self.assertEqual(got.get("tor_password"), "envpw")

    def test_unreadable_password_file_exits_before_any_traffic(self):
        argv = ["evilwaf", "-t", "http://example.com", "--no-tui",
                "--tor-password-file", "/nonexistent/pw"]
        with mock.patch.object(sys, "argv", argv), mock.patch.object(
            cli, "_detect_waf", side_effect=AssertionError("must exit first")
        ):
            with self.assertRaises(SystemExit) as ctx:
                cli.main()
        self.assertEqual(ctx.exception.code, 1)


if __name__ == "__main__":
    unittest.main()
