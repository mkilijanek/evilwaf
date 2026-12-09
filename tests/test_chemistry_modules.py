import unittest
from unittest import mock
import threading

from _deps import install_dependency_stubs

install_dependency_stubs()

import evilwaf.chemistry.proxy_rotator as p
import evilwaf.chemistry.tcp_options as t
import evilwaf.chemistry.tls_rotator as tls
import evilwaf.chemistry.tor_rotator as tor


class ChemistryModulesTest(unittest.TestCase):
    def test_tcp_options_profiles_rotate_and_send_syn(self):
        m = t.TCPOptionsManipulator()
        prof = m.get_profile("chrome")
        self.assertIn("options", prof)
        self.assertIn("options", m.firefox_profile())
        self.assertIn("options", m.safari_profile())
        self.assertIn("options", m.edge_profile())
        self.assertIn("options", m.linux_kernel_profile())
        self.assertIn("options", m.windows_11_profile())
        self.assertIn("options", m.macos_ventura_profile())
        self.assertIn("options", m.android_profile())
        self.assertIn("options", m.ios_profile())
        r = m.rotate()
        self.assertIn("window", r)
        self.assertIn("options", m.get_profile())
        self.assertIn("rotation_count", m.per_request_options())

        class Resp:
            def haslayer(self, layer):
                return True

            def __getitem__(self, item):
                class TLayer:
                    flags = "SA"

                return TLayer()

        with mock.patch.object(t, "sr1", return_value=Resp()):
            self.assertIsNotNone(m.send_syn("8.8.8.8", 443, "chrome"))
        with mock.patch.object(t, "sr1", return_value=None):
            self.assertIsNone(m.send_syn("8.8.8.8", 443, "chrome"))

    def test_tls_fingerprinter_paths(self):
        f = tls.TLSFingerprinter()
        _, random_id = f.get_session()
        self.assertTrue(random_id)
        _, id1 = f.get_session("chrome_120")
        self.assertEqual(id1, "chrome_120")

        _, id2 = f.rotate()
        self.assertNotEqual(id2, id1)

        _, custom = f.get_custom_session("chrome_android")
        self.assertEqual(custom, "chrome_android")

        _, mapped = f.paired_with_tcp("windows11")
        self.assertEqual(mapped, "chrome_150")
        _, fallback = f.paired_with_tcp("unknown-profile")
        self.assertTrue(fallback)

        data = f.per_request_session()
        self.assertIn("session", data)
        _, random_custom = f.get_custom_session()
        self.assertTrue(random_custom)
        _, fallback_custom = f.get_custom_session("missing-profile")
        self.assertTrue(fallback_custom)

    def test_proxy_rotator_flow(self):
        if True:
            r = p.ProxyRotator(["http://user:pass@127.0.0.1:8080"], probe_target="off")
            parsed = r._parse_proxy_url("socks5://127.0.0.1:9050")
            self.assertEqual(parsed["scheme"], "socks5")

            sock = mock.Mock()
            with mock.patch.object(p.socks, "create_connection", return_value=sock):
                out = r.create_connection("example.com", 80)
                self.assertIs(out, sock)

            self.assertTrue(r.get_proxy_dict())
            self.assertIn("proxies", r.per_request_proxy())
            self.assertIn("available_proxies", r.get_stats())

    def test_invalid_proxy_urls_fail_closed_instead_of_going_direct(self):
        for urls in (
            ["socks6://127.0.0.1:1080"],
            ["ftp://127.0.0.1:21", "socks5://"],
            ["socks5://127.0.0.1:1080", "socks6://typo:1"],
        ):
            with self.subTest(urls=urls), mock.patch.object(
                p.ProxyRotator, "_probe_proxies", return_value=[]
            ):
                with self.assertRaises(ValueError) as ctx:
                    p.ProxyRotator(urls)
                self.assertIn("invalid upstream proxy URL", str(ctx.exception))
        with mock.patch.object(p.ProxyRotator, "_probe_proxies", return_value=[]):
            self.assertEqual(len(p.ProxyRotator.validate(["socks5://127.0.0.1:1080"])), 1)
            self.assertEqual(p.ProxyRotator([])._proxies, [])

    def test_proxy_rotator_probe_and_fallback_paths(self):
        r = p.ProxyRotator.__new__(p.ProxyRotator)
        r._proxies = [{"type": 1, "addr": "127.0.0.1", "port": 9050, "url": "socks5://127.0.0.1:9050"}]
        r._lock = threading.Lock()
        r._current_index = 0
        r._rotation_counter = 0

        s = mock.Mock()
        with mock.patch.object(p.socks, "create_connection", return_value=s):
            alive = p.ProxyRotator._probe_proxies(r)
            self.assertEqual(len(alive), 1)
        with mock.patch.object(p.socks, "create_connection", side_effect=Exception("x")):
            alive2 = p.ProxyRotator._probe_proxies(r)
            self.assertEqual(alive2, [])

        r._proxies = []
        with mock.patch.object(p.socket, "create_connection", return_value=mock.Mock()) as cc:
            p.ProxyRotator.create_connection(r, "example.com", 80)
            self.assertTrue(cc.called)
        self.assertEqual(p.ProxyRotator.get_proxy_dict(r), {})
        self.assertIn("proxies", p.ProxyRotator.per_request_proxy(r))
        parsed_default = p.ProxyRotator._parse_proxy_url("//proxy.example:1080")
        self.assertIsNotNone(parsed_default)
        self.assertEqual(parsed_default["scheme"], "socks5")
        self.assertIsNone(p.ProxyRotator._parse_proxy_url("://bad"))
        self.assertIsNone(p.ProxyRotator._parse_proxy_url("gopher://x"))
        with mock.patch.object(p, "urlparse", side_effect=Exception("x")):
            self.assertIsNone(p.ProxyRotator._parse_proxy_url("http://x"))

    def test_probe_failing_for_every_proxy_fails_closed(self):
        with mock.patch.object(p.ProxyRotator, "_probe_proxies", return_value=[]):
            with self.assertRaises(ValueError) as ctx:
                p.ProxyRotator(["http://one:1", "socks5://two:2"])
        self.assertIn("none of the 2 upstream proxies", str(ctx.exception))
        self.assertIn(p.PROBE_ENV, str(ctx.exception))

    def test_probe_can_be_skipped_or_retargeted(self):
        with mock.patch.object(p.ProxyRotator, "_probe_proxies") as probe:
            r = p.ProxyRotator(["http://one:1"], probe_target="OFF")
            self.assertEqual(len(r._proxies), 1)
            probe.assert_not_called()
        with mock.patch.dict(p.os.environ, {p.PROBE_ENV: "off"}):
            with mock.patch.object(p.ProxyRotator, "_probe_proxies") as probe:
                p.ProxyRotator(["http://one:1"])
                probe.assert_not_called()
        with mock.patch.object(
            p.ProxyRotator, "_probe_proxies", return_value=[{"url": "u"}]
        ):
            r = p.ProxyRotator(["http://one:1"], probe_target="example.org:8443")
        self.assertEqual(r._probe_dest, ("example.org", 8443))
        for bad in ("nohost", "host:", ":80", "host:abc", "host:0", "host:70000"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    p.parse_probe_target(bad)

    def test_probe_runs_through_each_proxy_and_keeps_only_live_ones(self):
        r = p.ProxyRotator.__new__(p.ProxyRotator)
        r._probe_dest = ("probe.example", 443)
        r._proxies = [
            {"type": 1, "addr": "good", "port": 1, "url": "socks5://good:1"},
            {"type": 1, "addr": "bad", "port": 2, "url": "socks5://bad:2"},
        ]

        def fake(dest_pair, timeout, proxy_type, proxy_addr, **kw):
            self.assertEqual(dest_pair, ("probe.example", 443))
            if proxy_addr == "bad":
                raise OSError("refused")
            return mock.Mock()

        with mock.patch.object(p.socks, "create_connection", side_effect=fake):
            alive = p.ProxyRotator._probe_proxies(r)
        self.assertEqual([x["addr"] for x in alive], ["good"])
        r._proxies = []
        self.assertEqual(p.ProxyRotator._probe_proxies(r), [])

    def test_proxy_rotator_post_init_prefers_alive(self):
        with mock.patch.object(p.ProxyRotator, "_probe_proxies", return_value=[{"url": "http://alive", "type": 3, "addr": "a", "port": 1}]):
            r = p.ProxyRotator(["http://one:1"])
        self.assertEqual(len(r._proxies), 1)

    def test_tor_rotator_flow(self):
        with mock.patch.object(tor.TorRotator, "_probe_proxies", return_value=[{"http": "socks5://127.0.0.1:9050", "https": "socks5://127.0.0.1:9050"}]):
            with mock.patch.object(tor.TorRotator, "_probe_control_ports", return_value=[9051]):
                r = tor.TorRotator(control_password="")

        self.assertTrue(r.should_rotate(2, 2))
        self.assertIn("proxies", r.per_request_proxy())
        self.assertIn("available_proxies", r.get_stats())

        with mock.patch.object(r, "_rotate_all_circuits", return_value=True):
            with mock.patch.object(tor.time, "sleep", return_value=None):
                self.assertTrue(r.rotate_circuit())

        fake_resp = mock.Mock()
        fake_resp.json.return_value = {"ip": "203.0.113.5", "IsTor": True}
        with mock.patch.object(tor.requests, "get", return_value=fake_resp):
            self.assertEqual(r.get_current_ip(), "203.0.113.5")
            self.assertTrue(r.is_tor_alive())

        with mock.patch.object(r, "rotate_circuit", return_value=True):
            with mock.patch.object(r, "get_current_ip", return_value="203.0.113.6"):
                with mock.patch.object(tor.time, "sleep", return_value=None):
                    ok, ip = r.rotate_and_verify(max_attempts=1)
                    self.assertTrue(ok)
                    self.assertEqual(ip, "203.0.113.6")

    def test_tor_rotator_internal_probes_and_controller(self):
        r = tor.TorRotator.__new__(tor.TorRotator)
        r.control_password = ""
        r.control_port = 9051
        r.tor_proxy = "socks5://127.0.0.1:9050"
        r._available_control_ports = [9051]

        fake = mock.Mock()
        fake.__enter__ = mock.Mock(return_value=fake)
        fake.__exit__ = mock.Mock(return_value=False)

        good_resp = mock.Mock()
        good_resp.json.return_value = {"IsTor": True}
        with mock.patch.object(tor.requests, "get", return_value=good_resp):
            alive = tor.TorRotator._probe_proxies(r)
            self.assertTrue(alive)

        with mock.patch.object(tor.Controller, "from_port", return_value=fake):
            ports = tor.TorRotator._probe_control_ports(r)
            self.assertTrue(ports)
            self.assertTrue(tor.TorRotator._rotate_all_circuits(r))
            c = tor.TorRotator._controller(r)
            self.assertIsNotNone(c)
        with mock.patch.object(tor.Controller, "from_port", side_effect=Exception("x")):
            ports2 = tor.TorRotator._probe_control_ports(r)
            self.assertEqual(ports2, [])

    def test_tor_rotator_fallback_and_error_paths(self):
        with mock.patch.object(tor.TorRotator, "_probe_proxies", return_value=[]):
            with mock.patch.object(tor.TorRotator, "_probe_control_ports", return_value=[]):
                r = tor.TorRotator(control_port=9999, tor_proxy="socks5://x:1")
        self.assertEqual(r._available_control_ports, [9999])
        self.assertEqual(r._available_proxies, [{"http": "socks5://x:1", "https": "socks5://x:1"}])

        r._available_proxies = []
        self.assertEqual(r._next_proxy()["http"], "socks5://x:1")

        with mock.patch.object(tor.requests, "get", side_effect=Exception("x")):
            self.assertIsNone(r.get_current_ip())
            self.assertFalse(r.is_tor_alive())

        with mock.patch.object(r, "rotate_circuit", return_value=False):
            ok, ip = r.rotate_and_verify(max_attempts=1)
            self.assertFalse(ok)

    def test_tor_rotator_remaining_branches(self):
        r = tor.TorRotator.__new__(tor.TorRotator)
        r.control_password = ""
        r.control_port = 9051
        r.tor_proxy = "socks5://127.0.0.1:9050"
        r._available_proxies = [{"http": "h", "https": "h"}]
        r._available_control_ports = [9051]
        r._lock = threading.Lock()
        r._rotate_lock = threading.Lock()
        r._last_rotation_time = tor.time.time()
        r.min_rotate_interval = 5
        r._rotation_counter = 0
        r._current_ip = None
        r._current_proxy_index = 0

        with mock.patch.object(tor, "TOR_PROXIES", [{"http": "h", "https": "h"}]):
            with mock.patch.object(tor.requests, "get", side_effect=Exception("x")):
                self.assertEqual(tor.TorRotator._probe_proxies(r), [])

        with mock.patch.object(tor.Controller, "from_port", side_effect=Exception("x")):
            self.assertFalse(tor.TorRotator._rotate_all_circuits(r))
            with self.assertRaises(Exception):
                tor.TorRotator._controller(r)

        with mock.patch.object(tor.time, "sleep", return_value=None):
            with mock.patch.object(r, "_rotate_all_circuits", return_value=True):
                self.assertTrue(r.rotate_circuit())

        self.assertIn("http", r.get_proxy_dict())

        with mock.patch.object(tor.requests, "get", side_effect=Exception("x")):
            self.assertFalse(r.is_tor_alive())


class TorControlSafetyTest(unittest.TestCase):
    def _rotator(self, password="s3cret"):
        r = tor.TorRotator.__new__(tor.TorRotator)
        r.control_password = password
        r.control_port = 9051
        r.tor_proxy = "socks5://127.0.0.1:9050"
        r._available_control_ports = [9051]
        r._lock = threading.Lock()
        r._rotate_lock = threading.Lock()
        r._last_rotation_time = 0.0
        r.min_rotate_interval = 0
        r._rotation_counter = 0
        r._current_ip = None
        r._current_proxy_index = 0
        r._available_proxies = [{"http": "h", "https": "h"}]
        return r

    @staticmethod
    def _ctrl(tor_version):
        ctrl = mock.MagicMock()
        ctrl.__enter__.return_value = ctrl
        ctrl.get_protocolinfo.return_value = mock.Mock(tor_version=tor_version)
        return ctrl

    def test_password_is_not_sent_to_a_listener_that_is_not_tor(self):
        r = self._rotator()
        impostor = self._ctrl(None)
        with mock.patch.object(tor.Controller, "from_port", return_value=impostor):
            self.assertFalse(r._probe_one_control_port(9051))
            self.assertFalse(r._rotate_all_circuits())
        impostor.authenticate.assert_not_called()
        impostor.signal.assert_not_called()

    def test_protocolinfo_failure_means_not_tor(self):
        r = self._rotator()
        ctrl = self._ctrl("0.4.8")
        ctrl.get_protocolinfo.side_effect = OSError("not a control port")
        self.assertFalse(r._authenticate(ctrl))
        ctrl.authenticate.assert_not_called()

    def test_password_goes_to_a_confirmed_tor_only(self):
        r = self._rotator()
        real = self._ctrl("0.4.8.10")
        with mock.patch.object(tor.Controller, "from_port", return_value=real):
            self.assertTrue(r._probe_one_control_port(9051))
            self.assertTrue(r._rotate_all_circuits())
        real.authenticate.assert_called_with(password="s3cret")
        real.signal.assert_called_once()

    def test_probe_control_ports_keeps_only_tor_ports(self):
        r = self._rotator()
        by_port = {9051: self._ctrl("0.4.8"), 9053: self._ctrl(None)}

        def from_port(port):
            if port in by_port:
                return by_port[port]
            raise OSError("closed")

        with mock.patch.object(tor.Controller, "from_port", side_effect=from_port):
            self.assertEqual(r._probe_control_ports(), [9051])
        by_port[9053].authenticate.assert_not_called()

    def test_proxy_probe_is_concurrent_and_keeps_live_ones(self):
        r = self._rotator()
        live = {"http": "socks5://127.0.0.1:9050", "https": "socks5://127.0.0.1:9050"}
        dead = {"http": "socks5://tor1:9050", "https": "socks5://tor1:9050"}
        resp = mock.Mock()
        resp.json.return_value = {"IsTor": True}

        def get(url, proxies, timeout):
            if proxies is dead:
                raise OSError("down")
            return resp

        with mock.patch.object(tor, "TOR_PROXIES", [live, dead]):
            with mock.patch.object(tor.requests, "get", side_effect=get):
                self.assertEqual(r._probe_proxies(), [live])

    def test_concurrent_rotations_respect_the_interval(self):
        r = self._rotator()
        r.min_rotate_interval = 0.2
        stamps = []

        def rotate_all():
            stamps.append(tor.time.time())
            return True

        with mock.patch.object(r, "_rotate_all_circuits", side_effect=rotate_all):
            threads = [threading.Thread(target=r.rotate_circuit) for _ in range(4)]
            for th in threads:
                th.start()
            for th in threads:
                th.join()
        stamps.sort()
        self.assertEqual(len(stamps), 4)
        gaps = [b - a for a, b in zip(stamps, stamps[1:])]
        self.assertTrue(all(g >= 0.15 for g in gaps), gaps)
        self.assertEqual(r._rotation_counter, 4)

    def test_state_readers_take_the_lock(self):
        r = self._rotator()
        r._current_ip = "1.2.3.4"
        with mock.patch.object(r, "_next_proxy", return_value={"http": "h"}):
            self.assertEqual(r.per_request_proxy()["current_ip"], "1.2.3.4")
        self.assertEqual(r.get_stats()["current_ip"], "1.2.3.4")
        with mock.patch.object(r, "rotate_circuit", return_value=False):
            self.assertEqual(r.rotate_and_verify(max_attempts=1), (False, "1.2.3.4"))


if __name__ == "__main__":
    unittest.main()
