import unittest
from unittest import mock

import evilwaf.core.interceptor as i
from evilwaf.core.authority import AuthorityError, format_authority, parse_authority
from evilwaf.core.record_store import RecordStore

import test_interceptor_targeted as tit


class ParseTest(unittest.TestCase):
    def test_valid_forms(self):
        cases = {
            "example.com": ("example.com", 443),
            "example.com:8443": ("example.com", 8443),
            "10.0.0.1:80": ("10.0.0.1", 80),
            "[::1]": ("::1", 443),
            "[::1]:8443": ("::1", 8443),
            "[2001:db8::7]:1": ("2001:db8::7", 1),
            "[fe80::1%eth0]:65535": ("fe80::1%eth0", 65535),
            "  host.test:9  ": ("host.test", 9),
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(parse_authority(text, 443), expected)

    def test_malformed_rejected(self):
        bad = [
            "", "   ", ":80", "host:", "host:abc", "host:-1", "host:0", "host:65536",
            "host:+80", "host:8_0", "host:٨٠", "::1", "2001:db8::1", "[::1", "[::1]x",
            "[::1]:", "[::1]:abc", "[nothex]:80", "[1.2.3.4]:80", "[]:80", "ho st:80",
            "host\r\nX: y:80", "host/path:80", "user@host:80", "host?x:80", "host#:80",
            "host\x00:80", "host\x7f:80", "*:443", "*.example.com:443", "a*b:80",
        ]
        for text in bad:
            with self.subTest(text=text):
                with self.assertRaises(AuthorityError):
                    parse_authority(text, 443)

    def test_port_required_without_default(self):
        with self.assertRaises(AuthorityError):
            parse_authority("host")
        self.assertEqual(parse_authority("host:5"), ("host", 5))

    def test_authority_error_is_a_value_error(self):
        self.assertTrue(issubclass(AuthorityError, ValueError))

    def test_format_round_trips(self):
        for text in ("example.com:8443", "[::1]:8443", "[2001:db8::1]:1"):
            host, port = parse_authority(text)
            self.assertEqual(format_authority(host, port), text)
        self.assertEqual(format_authority("::1"), "[::1]")
        self.assertEqual(format_authority("[::1]", 80), "[::1]:80")
        self.assertEqual(format_authority("example.com"), "example.com")


class InterceptorIPv6Test(unittest.TestCase):
    _capture_handler_class = tit.InterceptorTargetedTest._capture_handler_class

    def make_inter(self):
        inter = i.Interceptor.__new__(i.Interceptor)
        inter._host = "::1"
        inter._port = 18899
        inter._running = False
        inter._thread = None
        inter._record_store = RecordStore(record_limit=1000)
        inter._callbacks = {"request": None, "response": None, "record": None}
        inter.intercept_https = False
        inter._create_upstream_connection = mock.Mock()
        inter._handle_tunnel = mock.Mock()
        inter._is_waf_block = lambda _: False
        inter._process_http_request = mock.Mock()
        inter._magic = mock.Mock()
        inter._forwarder = mock.Mock()
        inter._handshaker = mock.Mock()
        inter._advisor = mock.Mock()
        inter.ca = mock.Mock()
        return inter

    def handler(self, inter):
        hcls = self._capture_handler_class(inter)
        h = hcls.__new__(hcls)
        h.send_error = mock.Mock()
        h.send_response = mock.Mock()
        h.send_header = mock.Mock()
        h.end_headers = mock.Mock()
        h.request = mock.Mock()
        h.wfile = mock.Mock()
        return h

    def test_listen_address_brackets_ipv6(self):
        inter = self.make_inter()
        self.assertEqual(inter.get_listen_address(), "[::1]:18899")
        inter._host = "127.0.0.1"
        self.assertEqual(inter.get_listen_address(), "127.0.0.1:18899")

    def test_connect_ipv6_literal_reaches_upstream_unbracketed(self):
        inter = self.make_inter()
        h = self.handler(inter)
        h.path = "[2001:db8::7]:8443"
        h.do_CONNECT()
        inter._create_upstream_connection.assert_called_once()
        self.assertEqual(inter._create_upstream_connection.call_args.args[:2], ("2001:db8::7", 8443))
        self.assertNotIn(400, [c.args[0] for c in h.send_error.call_args_list])

    def test_connect_default_port(self):
        inter = self.make_inter()
        h = self.handler(inter)
        h.path = "[::1]"
        h.do_CONNECT()
        self.assertEqual(inter._create_upstream_connection.call_args.args[:2], ("::1", 443))

    def test_connect_malformed_is_400_and_never_connects(self):
        for bad in ("::1", "host:abc", "[::1", "host:99999", "", "a b:80", "*:443", "*.example.com:443"):
            with self.subTest(bad=bad):
                inter = self.make_inter()
                h = self.handler(inter)
                h.path = bad
                h.do_CONNECT()
                self.assertEqual(h.send_error.call_args.args[0], 400)
                inter._create_upstream_connection.assert_not_called()

    def parse(self, host_header, path="/x", url_path=None):
        inter = self.make_inter()
        h = self.handler(inter)
        h.command = "GET"
        h.path = url_path or path
        h.headers = {"Host": host_header}
        h.rfile = mock.Mock()
        return h._parse_request()

    def test_host_header_ipv6_with_and_without_port(self):
        req = self.parse("[2001:db8::1]:8080")
        self.assertEqual((req.host, req.port), ("2001:db8::1", 8080))
        self.assertEqual(req.url, "http://[2001:db8::1]:8080/x")
        req = self.parse("[::1]")
        self.assertEqual((req.host, req.port), ("::1", 80))
        self.assertEqual(req.url, "http://[::1]:80/x")

    def test_host_header_hostname(self):
        req = self.parse("example.com:81")
        self.assertEqual((req.host, req.port), ("example.com", 81))

    def test_absolute_url_authority(self):
        req = self.parse("ignored", url_path="http://[::1]:9000/p?q=1")
        self.assertEqual((req.host, req.port), ("::1", 9000))
        self.assertEqual(req.url, "http://[::1]:9000/p?q=1")
        req = self.parse("ignored", url_path="http://user:pw@example.com/p")
        self.assertEqual((req.host, req.port), ("example.com", 80))
        req = self.parse("ignored", url_path="https://example.com/p")
        self.assertEqual(req.port, 443)

    def test_malformed_authorities_raise(self):
        for host in ("::1", "host:abc", "", "[::1"):
            with self.subTest(host=host):
                with self.assertRaises(AuthorityError):
                    self.parse(host)
        with self.assertRaises(AuthorityError):
            self.parse("x", url_path="http://host:99999/")
        with self.assertRaises(AuthorityError):
            self.parse("x", url_path="http://[::1/")

    def test_dispatch_turns_bad_authority_into_400(self):
        inter = self.make_inter()
        h = self.handler(inter)
        h._parse_request = mock.Mock(side_effect=AuthorityError("bad"))
        h._dispatch()
        self.assertEqual(h.send_error.call_args.args[0], 400)
        inter._process_http_request.assert_not_called()
        h.send_error.side_effect = Exception("gone")
        h._dispatch()


class OriginReconstructionTest(unittest.TestCase):
    def test_host_header_brackets_ipv6_and_hides_default_ports(self):
        for host, port, expected in (
            ("::1", 8443, b"host: [::1]:8443"),
            ("::1", 443, b"host: [::1]"),
            ("example.com", 80, b"host: example.com"),
            ("example.com", 8080, b"host: example.com:8080"),
        ):
            with self.subTest(host=host, port=port):
                req = i.InterceptedRequest(method="GET", host=host, port=port, path="/")
                self.assertIn(expected, i.H1Parser.build_request(req))

    def test_mitm_request_url_brackets_ipv6(self):
        handler = i.H2SessionHandler(
            client_tls=mock.Mock(), server_tls=mock.Mock(), host="::1", port=8443,
            server_alpn="http/1.1", callbacks={}, magic=mock.Mock(),
            advisor=mock.Mock(), is_waf_block=lambda _: False, record_sink=mock.Mock(),
        )
        seen = []
        handler.callbacks["request"] = seen.append
        with mock.patch.object(
            i.H1Parser,
            "read_message",
            side_effect=[(b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n", b""), (b"", b"")],
        ):
            handler._handle_h1_to_h1()
        self.assertEqual(seen[0].url, "https://[::1]:8443/a")


if __name__ == "__main__":
    unittest.main()
