import io
import os
import signal
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
from _deps import install_dependency_stubs  # noqa: E402

install_dependency_stubs()

import evilwaf.cli as cli  # noqa: E402


def run(*args, target="http://example.com"):
    argv = ["evilwaf", "-t", target, "--no-tui", *args]
    out, err = io.StringIO(), io.StringIO()
    with mock.patch.object(sys, "argv", argv), mock.patch.object(
        cli, "_detect_waf", side_effect=AssertionError("must exit before network use")
    ), redirect_stdout(out), redirect_stderr(err):
        with mock.patch.object(signal, "signal"):
            try:
                cli.main()
            except SystemExit as exc:
                return exc.code, out.getvalue() + err.getvalue()
    return None, out.getvalue() + err.getvalue()


class ArgumentValidationTest(unittest.TestCase):
    def test_out_of_range_ports_are_rejected(self):
        for flag in ("--listen-port", "--tor-control-port"):
            for bad in ("0", "99999", "-1", "abc"):
                code, _ = run(flag, bad)
                self.assertEqual(code, 2, (flag, bad))

    def test_tor_rotate_every_must_be_positive(self):
        for bad in ("0", "-5"):
            self.assertEqual(run("--tor-rotate-every", bad)[0], 2)

    def test_target_must_be_http_or_https(self):
        code, out = run(target="ftp://x.test")
        self.assertEqual(code, 1)
        self.assertIn("http://", out)

    def test_server_ip_must_be_an_address(self):
        code, out = run("--server-ip", "not-an-ip")
        self.assertEqual(code, 1)
        self.assertIn("not an IP address", out)

    def test_private_server_ip_needs_an_explicit_flag(self):
        code, out = run("--server-ip", "10.0.0.5")
        self.assertEqual(code, 1)
        self.assertIn("--allow-private-origin", out)

    def test_private_server_ip_is_accepted_with_the_flag(self):
        self.assertIsNone(cli.check_server_ip("10.0.0.5", allow_private=True))
        self.assertIsNone(cli.check_server_ip("93.184.216.34"))


class AutoHuntPromptTest(unittest.TestCase):
    def test_closed_stdin_is_not_an_answer(self):
        with mock.patch("builtins.input", side_effect=EOFError), redirect_stdout(io.StringIO()):
            self.assertIsNone(cli._ask_connect_proxy("93.184.216.34"))

    def test_yes_no_and_garbage(self):
        with redirect_stdout(io.StringIO()):
            with mock.patch("builtins.input", return_value="y"):
                self.assertTrue(cli._ask_connect_proxy("1.1.1.1"))
            with mock.patch("builtins.input", return_value="n"):
                self.assertFalse(cli._ask_connect_proxy("1.1.1.1"))
            with mock.patch("builtins.input", side_effect=RuntimeError):
                self.assertFalse(cli._ask_connect_proxy("1.1.1.1"))

    def test_closed_stdin_exits_non_zero_without_starting_a_proxy(self):
        argv = ["evilwaf", "-t", "http://example.com", "--no-tui", "--auto-hunt"]
        started = []
        with mock.patch.object(sys, "argv", argv), mock.patch.object(
            cli, "_detect_waf", return_value=None
        ), mock.patch.object(
            cli, "_hunt_origin_ip_verbose", return_value="93.184.216.34"
        ), mock.patch.object(
            cli, "_ask_connect_proxy", return_value=None
        ), mock.patch.object(
            cli, "EvilWAFOrchestrator", side_effect=lambda **kw: started.append(kw)
        ), mock.patch.object(signal, "signal"), redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                cli.main()
        self.assertEqual(ctx.exception.code, 1)
        self.assertEqual(started, [])


class StartFailureAndSignalsTest(unittest.TestCase):
    def test_busy_port_is_a_message_not_a_traceback(self):
        class Orch:
            def __init__(self, **kw):
                pass

            def start(self):
                raise OSError(98, "Address already in use")

        argv = ["evilwaf", "-t", "http://example.com", "--no-tui"]
        out = io.StringIO()
        with mock.patch.object(sys, "argv", argv), mock.patch.object(
            cli, "_detect_waf", return_value=None
        ), mock.patch.object(cli, "EvilWAFOrchestrator", Orch), mock.patch.object(
            signal, "signal"
        ), redirect_stdout(out):
            with self.assertRaises(SystemExit) as ctx:
                cli.main()
        self.assertEqual(ctx.exception.code, 1)
        self.assertIn("Cannot start the proxy", out.getvalue())

    def test_signal_handler_raises_keyboard_interrupt(self):
        with self.assertRaises(KeyboardInterrupt):
            cli.signal_handler(signal.SIGTERM, None)


if __name__ == "__main__":
    unittest.main()
