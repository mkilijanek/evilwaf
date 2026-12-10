import socket
import unittest
from unittest import mock

from evilwaf.core.destination_policy import DestinationDenied, DestinationPolicy
from evilwaf.core.interceptor import Interceptor, MITMHandshaker
from evilwaf.core.mcp_scope import ScopeError, TargetScope, extract_host

PUBLIC = "93.184.216.34"


def resolver_for(mapping):
    def resolve(host, port, **kw):
        if host not in mapping:
            raise socket.gaierror("nxdomain")
        return [(2, 1, 6, "", (ip, port)) for ip in mapping[host]]

    return resolve


def policy(entries=("ok.test", "10.0.0.0/8"), mapping=None, **kw):
    mapping = mapping if mapping is not None else {"ok.test": [PUBLIC]}
    return DestinationPolicy(TargetScope(list(entries)), resolver_for(mapping), **kw)


class Resp:
    def __init__(self, status=200, location=None):
        self.status_code = status
        self.headers = {"Location": location} if location else {}


class CheckTest(unittest.TestCase):
    def test_in_scope_public_name_allowed(self):
        self.assertEqual(policy().check("ok.test", 443), [PUBLIC])

    def test_out_of_scope_denied(self):
        with self.assertRaises(DestinationDenied):
            policy().check("evil.test", 443)

    def test_dns_to_private_address_denied(self):
        p = policy(mapping={"ok.test": ["127.0.0.1"]})
        with self.assertRaisesRegex(DestinationDenied, "non-public"):
            p.check("ok.test", 443)

    def test_any_private_answer_denies_even_with_public_one(self):
        p = policy(mapping={"ok.test": [PUBLIC, "169.254.169.254"]})
        with self.assertRaises(DestinationDenied):
            p.check("ok.test", 80)

    def test_mapped_ipv6_loopback_denied(self):
        p = policy(mapping={"ok.test": ["::ffff:127.0.0.1"]})
        with self.assertRaises(DestinationDenied):
            p.check("ok.test", 80)

    def test_private_address_allowed_when_explicitly_in_scope(self):
        p = policy(mapping={"ok.test": ["10.1.2.3"]})
        self.assertEqual(p.check("ok.test", 80), ["10.1.2.3"])

    def test_ip_literal_in_scope_range_allowed_outside_denied(self):
        p = policy()
        self.assertEqual(p.check("10.0.0.5", 80), ["10.0.0.5"])
        with self.assertRaises(DestinationDenied):
            p.check("192.168.0.1", 80)

    def test_unresolvable_fails_closed(self):
        with self.assertRaisesRegex(DestinationDenied, "cannot resolve"):
            policy(mapping={}).check("ok.test", 80)

    def test_empty_resolution_fails_closed(self):
        p = DestinationPolicy(TargetScope(["ok.test"]), lambda *a, **k: [])
        with self.assertRaisesRegex(DestinationDenied, "no addresses"):
            p.check("ok.test", 80)

    def test_bad_resolver_address_fails_closed(self):
        p = DestinationPolicy(
            TargetScope(["ok.test"]), lambda h, port, **k: [(2, 1, 6, "", ("junk", port))]
        )
        with self.assertRaisesRegex(DestinationDenied, "bad address"):
            p.check("ok.test", 80)

    def test_ports(self):
        for bad in (0, 70000, -1, "80"):
            with self.assertRaisesRegex(DestinationDenied, "invalid port"):
                policy().check("ok.test", bad)
        p = policy(allowed_ports=[443])
        p.check("ok.test", 443)
        with self.assertRaisesRegex(DestinationDenied, "not an allowed port"):
            p.check("ok.test", 22)

    def test_proxied_checks_name_only_without_resolving(self):
        p = DestinationPolicy(TargetScope(["ok.test"]), mock.Mock(side_effect=AssertionError))
        self.assertEqual(p.check("ok.test", 80, resolve=False), [])
        with self.assertRaises(DestinationDenied):
            p.check("evil.test", 80, resolve=False)

    def test_check_url_scheme_and_host(self):
        p = policy()
        self.assertEqual(p.check_url("https://ok.test/x"), [PUBLIC])
        for bad in ("file:///etc/passwd", "gopher://ok.test/", "ftp://ok.test/",
                    "http://", "http://ok.test:99999/"):
            with self.assertRaises(DestinationDenied):
                p.check_url(bad)

    def test_scope_property(self):
        p = policy()
        self.assertIs(p.scope, p._scope)


class ConnectTest(unittest.TestCase):
    def test_connects_to_vetted_address_not_the_name(self):
        p = policy()
        with mock.patch("socket.create_connection") as cc:
            sock = p.create_connection("ok.test", 443, 7)
        cc.assert_called_once()
        self.assertEqual(cc.call_args.args, ((PUBLIC, 443),))
        self.assertAlmostEqual(cc.call_args.kwargs["timeout"], 7, delta=0.5)
        self.assertIs(sock, cc.return_value)

    def test_denied_never_opens_a_socket(self):
        with mock.patch("socket.create_connection") as cc:
            with self.assertRaises(DestinationDenied):
                policy(mapping={"ok.test": ["127.0.0.1"]}).create_connection("ok.test", 80, 5)
        cc.assert_not_called()

    def test_proxied_flag_skips_dns_and_has_no_address_to_connect_to(self):
        p = policy()
        with self.assertRaises(ValueError):
            p.create_connection("ok.test", 80, 5, proxied=True)

    def test_falls_through_to_the_next_vetted_address(self):
        p = policy(mapping={"ok.test": [PUBLIC, "8.8.4.4"]})
        good = mock.Mock()

        def connect(addr, timeout):
            if addr[0] == PUBLIC:
                raise OSError("unreachable")
            return good

        with mock.patch("socket.create_connection", side_effect=connect) as cc:
            sock = p.create_connection("ok.test", 443, 6)
        self.assertIs(sock, good)
        self.assertEqual([c.args[0] for c in cc.call_args_list], [(PUBLIC, 443), ("8.8.4.4", 443)])
        good.setsockopt.assert_called_once()

    def test_all_addresses_failing_raises_the_last_error(self):
        p = policy(mapping={"ok.test": [PUBLIC, "8.8.4.4"]})
        with mock.patch(
            "socket.create_connection", side_effect=[OSError("first"), OSError("last")]
        ):
            with self.assertRaises(OSError) as ctx:
                p.create_connection("ok.test", 443, 6)
        self.assertEqual(str(ctx.exception), "last")

    def test_attempts_share_one_deadline(self):
        p = policy(mapping={"ok.test": [PUBLIC, "8.8.4.4", "8.8.8.8"]})
        clock = iter([0.0, 0.0, 4.0, 9.0, 9.0, 9.0])
        seen = []

        def connect(addr, timeout):
            seen.append(round(timeout, 1))
            raise OSError("slow")

        with mock.patch("socket.create_connection", side_effect=connect):
            with mock.patch("evilwaf.core.destination_policy.time.monotonic", side_effect=lambda: next(clock)):
                with self.assertRaises(OSError):
                    p.create_connection("ok.test", 443, 5)
        self.assertEqual(seen, [5.0, 1.0])

    def test_expired_deadline_raises_timeout_not_a_hang(self):
        p = policy()
        clock = iter([0.0, 99.0])
        with mock.patch("socket.create_connection") as cc:
            with mock.patch("evilwaf.core.destination_policy.time.monotonic", side_effect=lambda: next(clock)):
                with self.assertRaises(TimeoutError):
                    p.create_connection("ok.test", 443, 5)
        cc.assert_not_called()


class RedirectTest(unittest.TestCase):
    def run_chain(self, chain, p=None, **kw):
        calls = []

        def get(url, timeout=None, allow_redirects=None):
            calls.append((url, allow_redirects))
            return chain[url]

        p = p or policy(mapping={"ok.test": [PUBLIC], "also.test": [PUBLIC]},
                        entries=("ok.test", "also.test"))
        return p, calls, lambda: p.follow_redirects(get, "https://ok.test/a", **kw)

    def test_permitted_redirect_followed_without_library_redirects(self):
        chain = {"https://ok.test/a": Resp(302, "https://also.test/b"),
                 "https://also.test/b": Resp(200)}
        _, calls, run = self.run_chain(chain)
        self.assertEqual(run().status_code, 200)
        self.assertEqual([c[0] for c in calls], ["https://ok.test/a", "https://also.test/b"])
        self.assertTrue(all(c[1] is False for c in calls))

    def test_relative_redirect_resolved(self):
        chain = {"https://ok.test/a": Resp(301, "/c"), "https://ok.test/c": Resp(200)}
        _, calls, run = self.run_chain(chain)
        run()
        self.assertEqual(calls[-1][0], "https://ok.test/c")

    def test_denied_redirect_is_not_requested(self):
        chain = {"https://ok.test/a": Resp(302, "https://evil.test/x")}
        _, calls, run = self.run_chain(chain)
        with self.assertRaises(DestinationDenied):
            run()
        self.assertEqual([c[0] for c in calls], ["https://ok.test/a"])

    def test_redirect_to_metadata_ip_denied(self):
        chain = {"https://ok.test/a": Resp(307, "http://169.254.169.254/latest")}
        _, calls, run = self.run_chain(chain)
        with self.assertRaises(DestinationDenied):
            run()
        self.assertEqual(len(calls), 1)

    def test_redirect_to_non_http_scheme_denied(self):
        chain = {"https://ok.test/a": Resp(302, "file:///etc/passwd")}
        _, _, run = self.run_chain(chain)
        with self.assertRaises(DestinationDenied):
            run()

    def test_redirect_loop_bounded(self):
        chain = {"https://ok.test/a": Resp(302, "https://ok.test/a")}
        _, calls, run = self.run_chain(chain, max_redirects=3)
        with self.assertRaisesRegex(DestinationDenied, "redirects"):
            run()
        self.assertEqual(len(calls), 4)

    def test_redirect_without_location_is_returned(self):
        chain = {"https://ok.test/a": Resp(302)}
        _, _, run = self.run_chain(chain)
        self.assertEqual(run().status_code, 302)

    def test_response_without_headers_is_returned(self):
        class Bare:
            status_code = 200

        p = policy()
        self.assertEqual(
            p.follow_redirects(lambda *a, **k: Bare(), "https://ok.test/").status_code, 200
        )


class InterceptorEnforcementTest(unittest.TestCase):
    def test_upstream_connection_blocked_before_any_socket(self):
        p = policy()
        ic = Interceptor(listen_port=0, destination_policy=p)
        with mock.patch("socket.create_connection") as cc:
            with self.assertRaises(DestinationDenied):
                ic._create_upstream_connection("evil.test", 443)
            with self.assertRaises(DestinationDenied):
                ic._create_upstream_connection("127.0.0.1", 80)
        cc.assert_not_called()

    def test_upstream_connection_allowed_uses_pinned_ip(self):
        ic = Interceptor(listen_port=0, destination_policy=policy())
        with mock.patch("socket.create_connection") as cc:
            ic._create_upstream_connection("ok.test", 443, timeout=3)
        cc.assert_called_once()
        self.assertEqual(cc.call_args.args, ((PUBLIC, 443),))
        self.assertAlmostEqual(cc.call_args.kwargs["timeout"], 3, delta=0.5)

    def test_proxied_upstream_checks_name_only(self):
        # No real proxy listens here, so skip the (fail-closed) liveness probe.
        with mock.patch.dict("os.environ", {"EVILWAF_PROXY_PROBE": "off"}):
            ic = Interceptor(listen_port=0, destination_policy=policy(),
                             upstream_proxies=["http://127.0.0.1:3128"])
        with self.assertRaises(DestinationDenied):
            ic._create_upstream_connection("evil.test", 443)
        rot = mock.Mock()
        ic._proxy_rotator = rot
        ic._create_upstream_connection("ok.test", 443, timeout=2)
        rot.create_connection.assert_called_once_with("ok.test", 443, 2)

    def test_no_policy_keeps_operator_behaviour(self):
        ic = Interceptor(listen_port=0)
        with mock.patch("socket.create_connection") as cc:
            ic._create_upstream_connection("anything.test", 80)
        cc.assert_called_once_with(("anything.test", 80), timeout=15)

    def test_mitm_handshake_denied_target_reports_error_and_never_connects(self):
        hs = MITMHandshaker(mock.Mock(), destination_policy=policy())
        hs.ca.get_certificate_for_host.side_effect = RuntimeError("no tls in test")
        # Denial must happen before any socket; with a broken CA the error is
        # reported through the result dict either way, never raised.
        with mock.patch("socket.create_connection") as cc:
            result = hs.perform(mock.Mock(), "evil.test", 443)
        self.assertFalse(result["success"])
        cc.assert_not_called()

    def test_mitm_direct_uses_policy_connection(self):
        pol = mock.Mock()
        pol.create_connection.side_effect = DestinationDenied("no")
        ca = mock.Mock()
        ca.get_certificate_for_host.return_value = ("c", "k")
        hs = MITMHandshaker(ca, destination_policy=pol)
        with mock.patch("evilwaf.core.interceptor.TLSContextFactory.server_context"):
            result = hs.perform(mock.MagicMock(), "ok.test", 443)
        pol.check.assert_any_call("ok.test", 443, resolve=False)
        pol.create_connection.assert_called_once_with("ok.test", 443, 15)
        self.assertFalse(result["success"])
        self.assertIn("no", str(result["error"]))

    def test_mitm_override_ip_and_proxy_paths_check_both_names(self):
        pol = mock.Mock()
        rot = mock.Mock()
        rot.create_connection.side_effect = OSError("stop")
        ca = mock.Mock()
        ca.get_certificate_for_host.return_value = ("c", "k")
        hs = MITMHandshaker(ca, override_ip="10.0.0.9",
                            proxy_rotator=rot, destination_policy=pol)
        with mock.patch("evilwaf.core.interceptor.TLSContextFactory.server_context"):
            hs.perform(mock.MagicMock(), "ok.test", 443)
        pol.check.assert_any_call("ok.test", 443, resolve=False)
        pol.check.assert_any_call("10.0.0.9", 443, resolve=False)


class McpWiringTest(unittest.TestCase):
    def test_server_passes_policy_to_interceptor_factory(self):
        from tests.test_mcp_server import call_tool, make_server

        server, created = make_server()
        is_error, _ = call_tool(server, "proxy_start", {"target": "target.test"})
        self.assertFalse(is_error)
        self.assertIsInstance(created[0].kwargs["destination_policy"], DestinationPolicy)

    def test_waf_detect_refuses_denied_redirect_and_never_requests_it(self):
        import sys
        import types

        from tests.test_mcp_server import call_tool, make_server

        seen = []
        mod = types.ModuleType("requests")

        class RequestException(Exception):
            pass

        mod.RequestException = RequestException

        def get(url, timeout=None, allow_redirects=None, **_kw):
            seen.append(url)
            r = mock.Mock(status_code=302, headers={"Location": "http://169.254.169.254/"})
            return r

        mod.get = get
        server, _ = make_server()
        with mock.patch.dict(sys.modules, {"requests": mod}), mock.patch(
            "evilwaf.core.mcp_server.pinned_session",
            lambda policy, _m=mod: types.SimpleNamespace(get=_m.get),
        ):
            is_error, payload = call_tool(server, "waf_detect", {"target": "target.test"})
        self.assertTrue(is_error)
        self.assertIn("refused destination", payload["error"])
        self.assertEqual(seen, ["https://target.test"])

    def test_waf_detect_refuses_target_resolving_to_loopback(self):
        import sys
        import types

        from evilwaf.core import mcp_server as ms

        mod = types.ModuleType("requests")
        mod.RequestException = Exception
        mod.get = mock.Mock(side_effect=AssertionError("must not connect"))
        server = ms.EvilWAFMCPServer(
            scope=TargetScope(["target.test"]),
            resolver=lambda h, p, **k: [(2, 1, 6, "", ("127.0.0.1", p))],
        )
        from tests.test_mcp_server import call_tool

        with mock.patch.dict(sys.modules, {"requests": mod}), mock.patch(
            "evilwaf.core.mcp_server.pinned_session",
            lambda policy, _m=mod: types.SimpleNamespace(get=_m.get),
        ):
            is_error, payload = call_tool(server, "waf_detect", {"target": "target.test"})
        self.assertTrue(is_error)
        self.assertIn("non-public", payload["error"])


if __name__ == "__main__":
    unittest.main()


class HostParsingAgreementTest(unittest.TestCase):
    def policy(self):
        return DestinationPolicy(TargetScope(["ok.com"]))

    def test_backslash_authority_is_refused(self):
        with self.assertRaises(DestinationDenied):
            self.policy().check_url("http://169.254.169.254\\@ok.com/latest/", resolve=False)

    def test_control_characters_are_refused(self):
        for url in ("http://ok.com\t.evil/x", "http://ok.com\x00/x", "http://ok.com/\x7f"):
            with self.subTest(url=url), self.assertRaises(DestinationDenied):
                self.policy().check_url(url, resolve=False)

    def test_extract_host_rejects_backslash(self):
        with self.assertRaises(ScopeError):
            extract_host("ok.com\\evil.com")

    def test_parser_disagreement_is_refused(self):
        with mock.patch("urllib3.util.parse_url", return_value=mock.Mock(host="evil.com")):
            with self.assertRaises(DestinationDenied):
                self.policy().check_url("http://ok.com/", resolve=False)

    def test_agreeing_url_still_allowed(self):
        self.policy().check_url("http://ok.com:8080/a?b=c", resolve=False)
        self.policy().check_url("http://OK.com./a", resolve=False)
