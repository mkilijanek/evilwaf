import json
import asyncio
import unittest
from unittest import mock

from _deps import install_dependency_stubs

install_dependency_stubs()

import evilwaf.chemistry.origin_server_ip as o


class OriginTargetedTest(unittest.IsolatedAsyncioTestCase):
    async def test_helper_branches(self):
        self.assertEqual(o._is_waf_ip("bad"), (False, o.WAFVendor.UNKNOWN))
        self.assertEqual(
            o._is_waf_ip("1.2.3.4", extra_ranges=["1.2.3.0/24"])[1], o.WAFVendor.UNKNOWN
        )
        with mock.patch.object(o, "WAF_IP_RANGES", {}):
            self.assertEqual(o._is_waf_ip("8.8.8.8"), (False, o.WAFVendor.UNKNOWN))
        self.assertTrue(o._is_private_ip("bad"))

        with mock.patch.object(o, "_open_url", side_effect=Exception("x")):
            self.assertIsNone(o._fetch_url("https://example.com"))
        with mock.patch.object(o, "_open_url", side_effect=Exception("x")):
            self.assertIsNone(
                o._fetch_url("https://example.com", headers={"X": "1"}, auth=("a", "b"))
            )

        with mock.patch.object(
            o.socket, "gethostbyname", side_effect=o.socket.gaierror()
        ):
            self.assertIsNone(o._resolve_hostname("x"))

    async def test_recon_report_merge_fields(self):
        report = o.ReconReport("example.com")
        a = o.OriginResult("8.8.8.8", "s1:a", 0.3)
        b = o.OriginResult(
            "8.8.8.8",
            "s2:b",
            0.9,
            verification=o.VerificationGrade.CONFIRMED,
            cert_verified=True,
            http_verified=True,
            asn="AS1",
            org="Org",
        )
        report.add(a)
        report.add(b)
        self.assertTrue(report.origin_candidates[0].verified)
        self.assertEqual(report.best_candidate.ip, "8.8.8.8")

    async def test_enricher_and_verifier_exceptions(self):
        e = o.IPEnricher()
        r = o.OriginResult("8.8.8.8", "x", 0.4)
        with mock.patch.object(o, "_fetch_url", side_effect=["{", "{"]):
            out = e.enrich(r)
            self.assertEqual(out.ip, "8.8.8.8")

        v = o.OriginVerifier("example.com")
        with mock.patch.object(v, "verify_cert", return_value=False):
            with mock.patch.object(v, "verify_http", return_value=True):
                self.assertEqual(v.verify("8.8.8.8"), (True, False, True))

        with mock.patch.object(
            o.socket, "create_connection", side_effect=Exception("x")
        ):
            self.assertFalse(v.verify_http("8.8.8.8"))
        with mock.patch.object(
            o, "_hardened_tls_client_context", side_effect=Exception("x")
        ):
            self.assertFalse(v.verify_cert("8.8.8.8"))

        class Conn:
            def __init__(self):
                self.calls = 0

            def sendall(self, _):
                return None

            def recv(self, _):
                self.calls += 1
                if self.calls == 1:
                    return b"HTTP/1.1 200 OK\r\n\r\n" + b"x" * 33000
                return b""

            def close(self):
                return None

        with mock.patch.object(
            o, "_hardened_tls_client_context", side_effect=Exception("x")
        ):
            with mock.patch.object(o.socket, "create_connection", return_value=Conn()):
                self.assertTrue(v.verify_http("8.8.8.8"))

    async def test_verify_http_accepts_only_2xx_and_3xx(self):
        v = o.OriginVerifier("example.com")

        def conn_for(status_line):
            class Conn:
                def __init__(self):
                    self.sent = False

                def sendall(self, _):
                    return None

                def recv(self, _):
                    if self.sent:
                        return b""
                    self.sent = True
                    return status_line + b"\r\n\r\n"

                def close(self):
                    return None

            return Conn

        cases = {
            b"HTTP/1.1 200 OK": True,
            b"HTTP/1.1 204 No Content": True,
            b"HTTP/1.1 301 Moved Permanently": True,
            b"HTTP/1.1 399 X": True,
            b"HTTP/1.1 199 X": False,
            b"HTTP/1.1 400 Bad Request": False,
            b"HTTP/1.1 401 Unauthorized": False,
            b"HTTP/1.1 403 Forbidden": False,
            b"HTTP/1.1 404 Not Found": False,
            b"HTTP/1.1 503 Unavailable": False,
        }
        for line, expected in cases.items():
            with self.subTest(status=line):
                with mock.patch.object(
                    o, "_hardened_tls_client_context", side_effect=Exception("x")
                ):
                    with mock.patch.object(
                        o.socket, "create_connection", side_effect=lambda *a, **k: conn_for(line)()
                    ):
                        self.assertEqual(v.verify_http("8.8.8.8"), expected)

    async def test_waf_vendor_resolver_branches(self):
        r = o._WAFVendorResolver("example.com")
        with mock.patch.object(
            o.socket, "gethostbyname", side_effect=o.socket.gaierror()
        ):
            with mock.patch.object(o, "_fetch_url", return_value="body"):
                with mock.patch.object(
                    r._sig, "detect_from_response", return_value=["cloudflare"]
                ):
                    vendor, names = r.detect()
                    self.assertEqual(vendor, o.WAFVendor.CLOUDFLARE)
                    self.assertTrue(names)
        with mock.patch.object(
            o.socket, "gethostbyname", side_effect=o.socket.gaierror()
        ):
            with mock.patch.object(o, "_fetch_url", return_value="body"):
                with mock.patch.object(
                    r._sig, "detect_from_response", side_effect=Exception("x")
                ):
                    vendor3, _ = r.detect()
                    self.assertEqual(vendor3, o.WAFVendor.UNKNOWN)
        with mock.patch.object(
            o.socket, "gethostbyname", side_effect=o.socket.gaierror()
        ):
            with mock.patch.object(o, "_fetch_url", return_value="body"):
                with mock.patch.object(
                    r._sig,
                    "detect_from_response",
                    return_value=["vendor cloudflare edge"],
                ):
                    vendor4, _ = r.detect()
                    self.assertEqual(vendor4, o.WAFVendor.CLOUDFLARE)

        with mock.patch.object(o.socket, "gethostbyname", return_value="1.1.1.1"):
            with mock.patch.object(
                o, "_is_waf_ip", return_value=(True, o.WAFVendor.AKAMAI)
            ):
                vendor2, _ = r.detect()
                self.assertEqual(vendor2, o.WAFVendor.AKAMAI)

    async def test_scanner_small_branches(self):
        s = o.DNSHistoryScanner("example.com")
        with mock.patch.object(o, "_DNS_HISTORY_SOURCES", ["https://a/{domain}"]):
            with mock.patch.object(o, "_fetch_url", side_effect=[Exception("x")]):
                out = await s.scan()
                self.assertEqual(out, [])
        with mock.patch.object(o, "_DNS_HISTORY_SOURCES", ["https://a/{domain}"]):
            with mock.patch.object(o, "_fetch_url", return_value="8.8.8.8"):
                with mock.patch.object(s, "_parse", return_value=["8.8.8.8"]):
                    with mock.patch.object(
                        o, "_is_waf_ip", return_value=(False, o.WAFVendor.UNKNOWN)
                    ):
                        self.assertTrue(await s.scan())

        self.assertTrue(
            s._parse("bad", "securitytrails_api") == []
            or isinstance(s._parse("bad", "securitytrails_api"), list)
        )

        ssl_sc = o.SSLCertificateScanner("example.com")
        self.assertTrue(
            ssl_sc._parse_ct("not-json") == []
            or isinstance(ssl_sc._parse_ct("not-json"), list)
        )
        with mock.patch.object(
            o.socket, "create_connection", side_effect=Exception("x")
        ):
            self.assertFalse(ssl_sc._probe_cert_san("8.8.8.8"))

        sub = o.SubdomainEnumerator("example.com")
        data = {
            "subdomains": [{"hostname": "a.example.com"}],
            "data": ["b.example.com"],
        }
        out_subs = sub._parse_passive(json.dumps(data))
        self.assertTrue(isinstance(out_subs, list))
        with mock.patch.object(o.socket, "gethostbyname", return_value="10.0.0.1"):
            self.assertIsNone(sub._resolve("x"))
        with mock.patch.object(o.socket, "gethostbyname", return_value="8.8.8.8"):
            with mock.patch.object(
                o, "_is_waf_ip", return_value=(True, o.WAFVendor.UNKNOWN)
            ):
                self.assertIsNone(sub._resolve("x"))
        with mock.patch.object(o.socket, "gethostbyname", return_value="8.8.8.8"):
            with mock.patch.object(
                o, "_is_waf_ip", return_value=(False, o.WAFVendor.UNKNOWN)
            ):
                out_ok = sub._resolve("x")
                self.assertEqual(out_ok.ip, "8.8.8.8")

    async def test_dns_misconfig_cloud_github_header_favicon(self):
        dns_sc = o.DNSMisconfigurationScanner("example.com")
        dns_sc.resolver.resolve = mock.Mock(side_effect=Exception("x"))
        self.assertEqual(dns_sc._query_record("A"), [])
        self.assertEqual(dns_sc._check_zone_transfer(), [])

        class RD3:
            def to_text(self):
                return "mx bad.example."

        dns_sc.resolver.resolve = mock.Mock(return_value=[RD3()])
        with mock.patch.object(
            o.socket, "gethostbyname", side_effect=o.socket.gaierror()
        ):
            self.assertEqual(dns_sc._query_record("MX"), [])

        class NS:
            target = "ns1.example.com."

        class Zone:
            nodes = {
                "n": mock.Mock(
                    rdatasets=[
                        [mock.Mock(to_text=mock.Mock(side_effect=Exception("x")))]
                    ]
                )
            }

        dns_sc.resolver.resolve = mock.Mock(return_value=[NS()])
        with mock.patch.object(o.dns.query, "xfr", return_value=object()):
            with mock.patch.object(o.dns.zone, "from_xfr", return_value=Zone()):
                self.assertEqual(dns_sc._check_zone_transfer(), [])
        with mock.patch.object(
            o.socket, "gethostbyname", side_effect=o.socket.gaierror()
        ):
            self.assertEqual(dns_sc._check_wildcard_dns(), [])
        with mock.patch.object(dns_sc, "_query_record", side_effect=Exception("x")):
            self.assertEqual(await dns_sc.scan(), [])

        cloud = o.CloudProviderLeakScanner("example.com")
        cloud.resolver.resolve = mock.Mock(side_effect=Exception("x"))
        self.assertEqual(cloud._follow_cname_chain("example.com"), [])

        class RD:
            def __init__(self, t):
                self._t = t

            def to_text(self):
                return self._t

        cloud.resolver.resolve = mock.Mock(
            return_value=[RD('"v=spf1 include:inc.example.com ~all"')]
        )
        with mock.patch.object(
            o.socket, "gethostbyname", side_effect=o.socket.gaierror()
        ):
            self.assertEqual(cloud._check_txt_spf_includes(), [])

        class RD2:
            def __init__(self, t):
                self.target = t

        cloud.resolver.resolve = mock.Mock(return_value=[RD2("a.cloudfront.net.")])
        with mock.patch.object(
            o.socket, "gethostbyname", side_effect=o.socket.gaierror()
        ):
            self.assertEqual(cloud._follow_cname_chain("example.com"), [])

        gh = o.GitHubLeakScanner("example.com")
        with mock.patch.object(o, "_CODE_SEARCH_SOURCES", ["u1"]):
            with mock.patch.object(o, "_fetch_url", return_value="1.2.3.4 and bad"):
                with mock.patch.object(
                    o, "_is_waf_ip", return_value=(False, o.WAFVendor.UNKNOWN)
                ):
                    out = await gh.scan()
                    self.assertTrue(out)
        with mock.patch.object(o, "_CODE_SEARCH_SOURCES", ["u1"]):
            with mock.patch.object(o, "_fetch_url", return_value=Exception("x")):
                self.assertEqual(await gh.scan(), [])
        with mock.patch.object(o, "_CODE_SEARCH_SOURCES", ["u1"]):
            with mock.patch.object(o, "_fetch_url", return_value="bad ip 999.999.1.1"):
                self.assertEqual(await gh.scan(), [])
        with mock.patch.object(o, "_CODE_SEARCH_SOURCES", ["u1"]):
            with mock.patch.object(o, "_fetch_url", return_value="xxx"):
                with mock.patch.object(
                    gh, "_extract_from_code", return_value=["bad-ip"]
                ):
                    self.assertEqual(await gh.scan(), [])

        h = o.HTTPHeaderLeakScanner("example.com")
        with mock.patch.object(
            o.http.client, "HTTPSConnection", side_effect=Exception("x")
        ):
            self.assertEqual(h._probe_path("/"), [])
        with mock.patch.object(o, "_HTTP_PROBE_PATHS", ["/a"]):
            with mock.patch.object(h, "_probe_path", return_value=Exception("x")):
                self.assertEqual(await h.scan(), [])

        f = o.FaviconHashScanner("example.com")
        with mock.patch.object(o, "SHODAN_API_KEY", "k"):
            with mock.patch.object(
                o, "_fetch_url", return_value='{"matches":[{"ip_str":"8.8.8.8"}]}'
            ):
                self.assertEqual(f._search_shodan(1), ["8.8.8.8"])
        with mock.patch.object(o, "_HTTP_LEAK_HEADERS", ["Server"]):

            class Resp:
                def getheader(self, *_):
                    return "origin.example.net"

            class Conn:
                def request(self, *_args, **_kwargs):
                    return None

                def getresponse(self):
                    return Resp()

            with mock.patch.object(
                o.http.client, "HTTPSConnection", return_value=Conn()
            ):
                with mock.patch.object(
                    o.socket, "gethostbyname", side_effect=o.socket.gaierror()
                ):
                    self.assertEqual(h._probe_path("/"), [])
        with mock.patch.object(o.FaviconHashScanner, "_FAVICON_PATHS", ["/f"]):
            with mock.patch.object(f, "_fetch_favicon", return_value=Exception("x")):
                self.assertEqual(await f.scan(), [])

    async def test_censys_asn_correlator_hunter_branches(self):
        c = o.CensysScanner("example.com")
        with mock.patch.object(o, "CENSYS_API_ID", "id"):
            with mock.patch.object(o, "CENSYS_API_SECRET", "sec"):
                with mock.patch.object(o, "_fetch_url", return_value="bad-json"):
                    self.assertEqual(await c.scan(), [])
                with mock.patch.object(
                    o,
                    "_fetch_url",
                    return_value=json.dumps({"result": {"hits": [{"ip": ""}]}}),
                ):
                    self.assertEqual(await c.scan(), [])
                with mock.patch.object(o, "_fetch_url", return_value=None):
                    self.assertEqual(await c.scan(), [])

        asn = o.ASNRangeScanner("example.com")
        with mock.patch.object(o.socket, "gethostbyname", side_effect=Exception("x")):
            self.assertIsNone(asn._get_asn())

        with mock.patch.object(o, "_fetch_url", return_value="{"):
            self.assertEqual(asn._get_asn_prefixes("AS1"), [])

        with mock.patch.object(o.ipaddress, "ip_network") as net:
            net.return_value.num_addresses = 70000
            self.assertEqual(asn._scan_prefix("8.8.8.0/16"), [])

        class Net:
            num_addresses = 10
            network_address = o.ipaddress.ip_address("8.8.8.0")

            def hosts(self):
                return [o.ipaddress.ip_address("8.8.8.8")]

        with mock.patch.object(o.ipaddress, "ip_network", return_value=Net()):
            with mock.patch.object(
                o.socket, "create_connection", side_effect=Exception("x")
            ):
                self.assertEqual(asn._scan_prefix("8.8.8.0/24"), [])

        class GoodSock:
            def close(self):
                return None

        with mock.patch.object(o.ipaddress, "ip_network", return_value=Net()):
            with mock.patch.object(
                o.socket, "create_connection", return_value=GoodSock()
            ):
                self.assertEqual(asn._scan_prefix("8.8.8.0/24"), ["8.8.8.8"])
        with mock.patch.object(asn, "_get_asn", return_value=None):
            self.assertEqual(await asn.scan(), [])
        with mock.patch.object(asn, "_get_asn", return_value="AS1"):
            with mock.patch.object(
                asn, "_get_asn_prefixes", return_value=["8.8.8.0/24"]
            ):
                with mock.patch.object(
                    asn, "_scan_prefix", return_value=Exception("x")
                ):
                    self.assertEqual(await asn.scan(), [])

        verifier = mock.Mock()
        verifier.verify.return_value = (True, True, True)
        corr = o.CrossSourceCorrelator(verifier, min_sources=1)
        report = o.ReconReport("example.com")
        out = await corr.feed([o.OriginResult("8.8.8.8", "src", 0.4)], report)
        self.assertTrue(out and out[0].verified)
        verifier2 = mock.Mock()
        verifier2.verify.return_value = (True, False, True)
        corr2 = o.CrossSourceCorrelator(verifier2, min_sources=1)
        report_b = o.ReconReport("example.com")
        out_b = await corr2.feed([o.OriginResult("1.1.1.1", "src", 0.4)], report_b)
        self.assertTrue(out_b and out_b[0].http_verified)
        # HTTP reachability alone neither verifies nor raises confidence,
        # including the cross-source bonus.
        self.assertFalse(out_b[0].verified)
        self.assertAlmostEqual(out_b[0].confidence, 0.4)
        verifier3 = mock.Mock()
        verifier3.verify.return_value = (True, True, False)
        corr3 = o.CrossSourceCorrelator(verifier3, min_sources=1)
        out_c = await corr3.feed(
            [o.OriginResult("2.2.2.2", "src", 0.4)], o.ReconReport("example.com")
        )
        self.assertTrue(out_c[0].verified)
        self.assertGreater(out_c[0].confidence, 0.4 + 0.15 - 1e-9)

        h = o.OriginServerIPHunter("example.com", verify=True, enrich=True)
        h._scanners = [mock.Mock(scan=mock.AsyncMock(side_effect=Exception("x")))]
        with mock.patch.object(
            h._waf_resolver, "detect", return_value=(o.WAFVendor.UNKNOWN, [])
        ):
            report2 = await h.hunt()
        self.assertEqual(report2.total_sources_checked, 1)
        h2 = o.OriginServerIPHunter(
            "example.com", verify=True, enrich=False, manual_ip="8.8.8.8"
        )
        with mock.patch.object(
            h2._verifier, "verify", return_value=(True, False, True)
        ):
            report3 = await h2.hunt()
            # HTTP reachability alone earns no confidence bonus and is not
            # listed as verified.
            self.assertAlmostEqual(
                report3.origin_candidates[0].confidence,
                o.ConfidenceLevel.CRITICAL.value,
            )
            self.assertEqual(report3.verified_ips, [])
        h2b = o.OriginServerIPHunter(
            "example.com", verify=True, enrich=False, manual_ip="8.8.8.8"
        )
        with mock.patch.object(
            h2b._verifier, "verify", return_value=(True, True, False)
        ):
            report3b = await h2b.hunt()
            self.assertEqual(report3b.verified_ips, ["8.8.8.8"])
        h3 = o.OriginServerIPHunter(
            "example.com", verify=True, enrich=False, manual_ip=None
        )
        h3._scanners = [
            mock.Mock(
                scan=mock.AsyncMock(return_value=[o.OriginResult("8.8.8.8", "s", 0.4)])
            )
        ]
        with mock.patch.object(
            h3._waf_resolver, "detect", return_value=(o.WAFVendor.UNKNOWN, [])
        ):
            with mock.patch.object(
                h3._verifier, "verify", return_value=(True, False, True)
            ):
                out3 = await h3.hunt()
                self.assertTrue(out3.origin_candidates[0].http_verified)


if __name__ == "__main__":
    unittest.main()


class SANEntriesTest(unittest.TestCase):
    """_san_entries narrows ssl.getpeercert()'s loosely typed SAN field."""

    def test_returns_dns_and_ip_pairs(self):
        cert = {
            "subjectAltName": (
                ("DNS", "example.com"),
                ("DNS", "*.example.com"),
                ("IP Address", "203.0.113.5"),
            )
        }
        self.assertEqual(
            o._san_entries(cert),
            [
                ("DNS", "example.com"),
                ("DNS", "*.example.com"),
                ("IP Address", "203.0.113.5"),
            ],
        )

    def test_accepts_lists_as_well_as_tuples(self):
        self.assertEqual(
            o._san_entries({"subjectAltName": [["DNS", "a.test"]]}),
            [("DNS", "a.test")],
        )

    def test_missing_empty_and_absent_certificates(self):
        self.assertEqual(o._san_entries(None), [])
        self.assertEqual(o._san_entries({}), [])
        self.assertEqual(o._san_entries({"subjectAltName": ()}), [])
        self.assertEqual(o._san_entries({"subjectAltName": None}), [])

    def test_bare_string_is_not_unpacked_into_characters(self):
        # The defect mypy's str-unpack check points at: iterating a string
        # here would yield characters rather than (type, value) pairs.
        self.assertEqual(o._san_entries({"subjectAltName": "DNS"}), [])

    def test_malformed_entries_are_skipped(self):
        cert = {
            "subjectAltName": (
                ("DNS",),                  # too short
                ("DNS", "ok.test", "x"),   # too long
                ("DNS", 42),               # non-string value
                (7, "ok.test"),            # non-string type
                "DNS",                     # bare string entry
                None,                      # not a sequence
                ("DNS", "good.test"),      # the only valid one
            )
        }
        self.assertEqual(o._san_entries(cert), [("DNS", "good.test")])


class SANCoversDomainTest(unittest.TestCase):
    """_san_covers_domain matches per DNS label, per RFC 6125 6.4.3."""

    def test_exact_names(self):
        self.assertTrue(o._san_covers_domain("example.com", "example.com"))
        self.assertFalse(o._san_covers_domain("example.com", "sub.example.com"))
        self.assertFalse(o._san_covers_domain("sub.example.com", "example.com"))

    def test_lookalike_domains_are_rejected(self):
        # The defect this replaces: endswith() has no notion of label
        # boundaries, so a certificate for example.com was accepted as
        # covering these attacker-registrable domains.
        for domain in (
            "notexample.com",
            "evil-example.com",
            "myexample.com",
            "wwwexample.com",
        ):
            with self.subTest(domain=domain):
                self.assertFalse(o._san_covers_domain("example.com", domain))
        self.assertFalse(o._san_covers_domain("*.example.com", "xexample.com"))

    def test_wildcard_covers_exactly_one_label(self):
        self.assertTrue(o._san_covers_domain("*.example.com", "a.example.com"))
        self.assertTrue(o._san_covers_domain("*.example.com", "www.example.com"))
        # A wildcard covers neither the apex nor a deeper name.
        self.assertFalse(o._san_covers_domain("*.example.com", "example.com"))
        self.assertFalse(o._san_covers_domain("*.example.com", "deep.a.example.com"))

    def test_malformed_wildcards_match_nothing(self):
        for san, domain in (
            ("*example.com", "aexample.com"),      # partial wildcard
            ("*.*.example.com", "a.b.example.com"),  # more than one wildcard
            ("foo.*.example.com", "foo.a.example.com"),  # not leftmost
            ("*.com", "example.com"),              # public-suffix wildcard
            ("*.", "example.com"),                 # degenerate
            ("*", "example.com"),                  # bare wildcard
        ):
            with self.subTest(san=san):
                self.assertFalse(o._san_covers_domain(san, domain))

    def test_normalization(self):
        # The old comparison was case- and trailing-dot-sensitive, so these
        # were false negatives.
        self.assertTrue(o._san_covers_domain("EXAMPLE.COM", "example.com"))
        self.assertTrue(o._san_covers_domain("example.com.", "example.com"))
        self.assertTrue(o._san_covers_domain("example.com", "EXAMPLE.COM."))
        self.assertTrue(o._san_covers_domain("  example.com  ", "example.com"))
        self.assertTrue(o._san_covers_domain("*.Example.COM", "A.example.com"))

    def test_empty_inputs(self):
        self.assertFalse(o._san_covers_domain("", "example.com"))
        self.assertFalse(o._san_covers_domain("example.com", ""))
        self.assertFalse(o._san_covers_domain("", ""))
        self.assertFalse(o._san_covers_domain(".", "example.com"))

    def test_normalize_dns_name(self):
        self.assertEqual(o._normalize_dns_name("  Example.COM.  "), "example.com")
        self.assertEqual(o._normalize_dns_name(""), "")
        self.assertEqual(o._normalize_dns_name("."), "")


class VerifyCertSANMatchingTest(unittest.TestCase):
    """OriginVerifier.verify_cert only accepts certificates that cover the target."""

    def _verify_with_san(self, domain, san_entries):
        verifier = o.OriginVerifier(domain)
        sock = mock.MagicMock()
        sock.__enter__ = mock.Mock(return_value=sock)
        sock.__exit__ = mock.Mock(return_value=False)
        sock.getpeercert.return_value = {"subjectAltName": tuple(san_entries)}
        ctx = mock.Mock()
        ctx.wrap_socket.return_value = sock
        with mock.patch.object(o, "_hardened_tls_client_context", return_value=ctx), \
             mock.patch.object(o.socket, "create_connection", return_value=mock.Mock()):
            return verifier.verify_cert("8.8.4.10")

    def test_accepts_certificate_covering_the_domain(self):
        self.assertTrue(
            self._verify_with_san("example.com", [("DNS", "example.com")])
        )
        self.assertTrue(
            self._verify_with_san("a.example.com", [("DNS", "*.example.com")])
        )

    def test_rejects_lookalike_certificate(self):
        self.assertFalse(
            self._verify_with_san("notexample.com", [("DNS", "example.com")])
        )

    def test_ignores_non_dns_san_types(self):
        # An IP Address entry cannot cover a domain name.
        self.assertFalse(
            self._verify_with_san("example.com", [("IP Address", "example.com")])
        )

    def test_scans_every_entry_before_giving_up(self):
        self.assertTrue(
            self._verify_with_san(
                "example.com",
                [("DNS", "other.test"), ("IP Address", "1.2.3.4"), ("DNS", "example.com")],
            )
        )

    def test_no_matching_entry(self):
        self.assertFalse(
            self._verify_with_san("example.com", [("DNS", "unrelated.test")])
        )


class ProbeCertSANTest(unittest.TestCase):
    """SSLCertificateScanner._probe_cert_san uses the same label-aware matching."""

    def _probe_with_san(self, domain, san_entries):
        scanner = o.SSLCertificateScanner(domain)
        sock = mock.MagicMock()
        sock.__enter__ = mock.Mock(return_value=sock)
        sock.__exit__ = mock.Mock(return_value=False)
        sock.getpeercert.return_value = {"subjectAltName": tuple(san_entries)}
        ctx = mock.Mock()
        ctx.wrap_socket.return_value = sock
        with mock.patch.object(o, "_hardened_tls_client_context", return_value=ctx), \
             mock.patch.object(o.socket, "create_connection", return_value=mock.Mock()):
            return scanner._probe_cert_san("203.0.113.11")

    def test_accepts_covering_certificate(self):
        self.assertTrue(self._probe_with_san("example.com", [("DNS", "example.com")]))

    def test_rejects_lookalike_and_non_dns_entries(self):
        self.assertFalse(
            self._probe_with_san("notexample.com", [("DNS", "example.com")])
        )
        self.assertFalse(
            self._probe_with_san("example.com", [("IP Address", "example.com")])
        )


class SubdomainOfTest(unittest.TestCase):
    """Label-aware domain membership (issue #64)."""

    def test_rejects_lookalike_domains(self):
        # Each of these contains or ends with "example.com" but belongs to
        # someone else; plain containment accepted all of them.
        for host in (
            "example.com.evil.net",
            "notexample.com",
            "evil-example.com",
            "example.community",
            "xexample.com",
        ):
            with self.subTest(host=host):
                self.assertFalse(o._is_subdomain_of(host, "example.com"))
                self.assertEqual(o._subdomain_prefix(host, "example.com"), "")

    def test_accepts_the_apex_and_real_subdomains(self):
        self.assertTrue(o._is_subdomain_of("example.com", "example.com"))
        self.assertTrue(o._is_subdomain_of("a.example.com", "example.com"))
        self.assertTrue(o._is_subdomain_of("deep.a.example.com", "example.com"))

    def test_normalizes_case_wildcard_and_root_dot(self):
        for host in ("A.EXAMPLE.COM", "a.example.com.", "*.a.example.com"):
            with self.subTest(host=host):
                self.assertTrue(o._is_subdomain_of(host, "example.com"))
        self.assertEqual(o._subdomain_prefix("A.EXAMPLE.COM", "example.com"), "a")
        self.assertEqual(o._subdomain_prefix("a.example.com.", "example.com"), "a")
        self.assertEqual(o._subdomain_prefix("*.a.example.com", "example.com"), "a")

    def test_prefix_is_empty_for_the_apex(self):
        self.assertEqual(o._subdomain_prefix("example.com", "example.com"), "")
        self.assertEqual(o._subdomain_prefix("*.example.com", "example.com"), "")

    def test_prefix_slices_rather_than_replaces(self):
        # str.replace is unanchored and global: "example.com.example.com"
        # collapsed to "" and "a.example.com.b" mangled mid-string.
        self.assertEqual(
            o._subdomain_prefix("example.com.example.com", "example.com"),
            "example.com",
        )

    def test_empty_inputs(self):
        self.assertFalse(o._is_subdomain_of("", "example.com"))
        self.assertFalse(o._is_subdomain_of("a.example.com", ""))
        self.assertEqual(o._subdomain_prefix("", "example.com"), "")


class EntryHostnamesTest(unittest.TestCase):
    """Feed entries arrive in several shapes (issue #64)."""

    def test_bare_string_entry(self):
        # jldc.me and sonar.omnisint.io return plain JSON string arrays.
        # These previously hit entry.get() and raised AttributeError.
        self.assertEqual(o._entry_hostnames("a.example.com"), ["a.example.com"])

    def test_multiline_name_value_is_split(self):
        # crt.sh packs several names into one newline-separated field.
        self.assertEqual(
            o._entry_hostnames({"name_value": "example.com\nwww.example.com\n"}),
            ["example.com", "www.example.com"],
        )

    def test_alternate_object_keys(self):
        for key in ("name_value", "subdomain", "hostname", "domain"):
            with self.subTest(key=key):
                self.assertEqual(
                    o._entry_hostnames({key: "a.example.com"}), ["a.example.com"]
                )

    def test_unusable_entries_yield_nothing(self):
        for entry in (None, 42, [], {}, {"hostname": None}, {"hostname": 7}):
            with self.subTest(entry=entry):
                self.assertEqual(o._entry_hostnames(entry), [])


class ParsePassiveTest(unittest.TestCase):
    """SubdomainEnumerator._parse_passive returns in-scope prefixes (#64)."""

    def setUp(self):
        self.scanner = o.SubdomainEnumerator("example.com")

    def _parse(self, payload):
        return sorted(set(self.scanner._parse_passive(json.dumps(payload))))

    def test_drops_lookalikes(self):
        self.assertEqual(
            self._parse([
                {"hostname": "example.com.evil.net"},
                {"hostname": "notexample.com"},
                {"hostname": "evil-example.com"},
            ]),
            [],
        )

    def test_crtsh_multiline_entry(self):
        # Previously str.replace mangled this into junk prefixes.
        self.assertEqual(
            self._parse([{"name_value": "example.com\nwww.example.com\n*.api.example.com"}]),
            ["api", "www"],
        )

    def test_bare_string_array(self):
        self.assertEqual(
            self._parse(["a.example.com", "b.example.com", "example.com.evil.net"]),
            ["a", "b"],
        )

    def test_dict_keys_with_objects_and_strings(self):
        self.assertEqual(
            self._parse({"subdomains": [{"hostname": "mail.example.com"}, "cdn.example.com"]}),
            ["cdn", "mail"],
        )
        self.assertEqual(
            self._parse({"passive_dns": [{"hostname": "x.example.com"}]}), ["x"]
        )

    def test_apex_yields_no_prefix(self):
        # An empty prefix would have been resolved as ".example.com".
        self.assertEqual(self._parse([{"hostname": "example.com"}]), [])

    def test_non_list_dict_values_are_ignored(self):
        self.assertEqual(self._parse({"subdomains": "a.example.com"}), [])

    def test_malformed_json_uses_regex_fallback(self):
        out = self.scanner._parse_passive("junk a.example.com junk b.example.com")
        self.assertEqual(sorted(set(out)), ["a", "b"])


class ParseCtLabelBoundaryTest(unittest.TestCase):
    """SSLCertificateScanner._parse_ct returns in-scope FQDNs (#64)."""

    def setUp(self):
        self.scanner = o.SSLCertificateScanner("example.com")

    def _parse(self, payload):
        return sorted(set(self.scanner._parse_ct(json.dumps(payload))))

    def test_drops_lookalikes_keeps_real_names(self):
        self.assertEqual(
            self._parse([{
                "name_value": "a.example.com\nexample.com.evil.net\n"
                              "*.b.example.com\nNOTexample.com"
            }]),
            ["a.example.com", "b.example.com"],
        )

    def test_certspotter_dns_names_key(self):
        self.assertEqual(
            self._parse([{"dns_names": ["q.example.com", "evil-example.com", "example.com"]}]),
            ["example.com", "q.example.com"],
        )

    def test_returns_fqdns_not_prefixes(self):
        # _parse_ct feeds _resolve_hostname directly, so it must stay fully
        # qualified - unlike _parse_passive, which returns bare prefixes.
        for name in self._parse([{"name_value": "a.example.com"}]):
            self.assertTrue(name.endswith(".example.com"))


class ResolveQualificationTest(unittest.TestCase):
    """SubdomainEnumerator._resolve qualifies names label-wise (#64)."""

    def test_lookalike_is_not_treated_as_already_qualified(self):
        scanner = o.SubdomainEnumerator("example.com")
        seen = []

        def fake_gethostbyname(host):
            seen.append(host)
            raise o.socket.gaierror("no")

        with mock.patch.object(o.socket, "gethostbyname", fake_gethostbyname):
            scanner._resolve("www")
            scanner._resolve("a.example.com")
            scanner._resolve("notexample.com")

        # "notexample.com" must not be probed as-is: bare endswith accepted it.
        self.assertIn("www.example.com", seen)
        self.assertIn("a.example.com", seen)
        self.assertNotIn("notexample.com", seen)


class VerificationGradeTest(unittest.TestCase):
    """Graded verification confidence (issue #55)."""

    def test_grade_from_checks(self):
        G = o.VerificationGrade
        self.assertIs(G.from_checks(False, False), G.UNVERIFIED)
        self.assertIs(G.from_checks(False, True), G.CONTENT_MATCH)
        self.assertIs(G.from_checks(True, False), G.CERT_MATCH)
        self.assertIs(G.from_checks(True, True), G.CONFIRMED)

    def test_rank_orders_evidence_strength(self):
        G = o.VerificationGrade
        self.assertLess(G.UNVERIFIED.rank, G.CONTENT_MATCH.rank)
        # A certificate is bound to the name; content can be served by any
        # cache or shared host fronting it.
        self.assertLess(G.CONTENT_MATCH.rank, G.CERT_MATCH.rank)
        self.assertLess(G.CERT_MATCH.rank, G.CONFIRMED.rank)

    def test_is_verified_covers_every_positive_grade(self):
        G = o.VerificationGrade
        self.assertFalse(G.UNVERIFIED.is_verified)
        for grade in (G.CONTENT_MATCH, G.CERT_MATCH, G.CONFIRMED):
            with self.subTest(grade=grade):
                self.assertTrue(grade.is_verified)

    def test_every_grade_has_a_summary(self):
        for grade in o.VerificationGrade:
            with self.subTest(grade=grade):
                self.assertTrue(grade.summary)

    def test_verified_is_derived_and_cannot_drift(self):
        r = o.OriginResult("1.2.3.4", "s", 0.5)
        self.assertFalse(r.verified)
        r.record_verification(cert_ok=False, http_ok=True)
        self.assertFalse(r.verified)
        self.assertTrue(r.has_evidence)
        self.assertIs(r.verification, o.VerificationGrade.CONTENT_MATCH)
        self.assertFalse(r.cert_verified)
        self.assertTrue(r.http_verified)
        # The old code assigned verified/cert_verified/http_verified as three
        # separate statements, so they could disagree. Now there is one source.
        self.assertIs(
            r.verified,
            r.verification.rank >= o.VerificationGrade.CERT_MATCH.rank,
        )
        self.assertIs(r.has_evidence, r.verification.is_verified)

    def test_verified_requires_a_covering_certificate(self):
        expected = {
            (False, False): (False, False),
            (False, True): (False, True),
            (True, False): (True, True),
            (True, True): (True, True),
        }
        for (cert_ok, http_ok), (verified, evidence) in expected.items():
            with self.subTest(cert_ok=cert_ok, http_ok=http_ok):
                r = o.OriginResult("1.2.3.4", "s", 0.5)
                r.record_verification(cert_ok, http_ok)
                self.assertEqual(r.verified, verified)
                self.assertEqual(r.has_evidence, evidence)

    def test_record_verification_returns_the_grade(self):
        r = o.OriginResult("1.2.3.4", "s", 0.5)
        self.assertIs(
            r.record_verification(True, True), o.VerificationGrade.CONFIRMED
        )


class CdnFrontedCandidateTest(unittest.TestCase):
    """A content match alone must not read as a confirmed origin (#55)."""

    def test_content_match_is_not_confirmed(self):
        # The scenario the upstream patch reacted to: an IP serves the
        # target's content but is a CDN node, shared host or cache. It keeps
        # its signal, but must not claim certificate evidence.
        cdn = o.OriginResult("1.2.3.4", "subdomain_enum:x", 0.6)
        cdn.record_verification(cert_ok=False, http_ok=True)
        self.assertIs(cdn.verification, o.VerificationGrade.CONTENT_MATCH)
        self.assertIsNot(cdn.verification, o.VerificationGrade.CONFIRMED)
        self.assertFalse(cdn.verified)
        self.assertTrue(cdn.has_evidence)

    def test_best_candidate_prefers_stronger_evidence_over_confidence(self):
        # The old pool filter treated every verified candidate alike, so a
        # high-confidence content match outranked a certificate match.
        report = o.ReconReport("example.com")
        content = o.OriginResult("1.1.1.1", "s:a", 0.95)
        content.record_verification(cert_ok=False, http_ok=True)
        cert = o.OriginResult("2.2.2.2", "s:b", 0.60)
        cert.record_verification(cert_ok=True, http_ok=False)
        report.add(content)
        report.add(cert)
        self.assertEqual(report.best_candidate.ip, "2.2.2.2")

    def test_unverified_never_outranks_verified(self):
        report = o.ReconReport("example.com")
        unver = o.OriginResult("1.1.1.1", "s:a", 0.99)
        weak = o.OriginResult("2.2.2.2", "s:b", 0.10)
        weak.record_verification(cert_ok=False, http_ok=True)
        report.add(unver)
        report.add(weak)
        self.assertEqual(report.best_candidate.ip, "2.2.2.2")

    def test_sorted_candidates_ranks_on_evidence_first(self):
        report = o.ReconReport("example.com")
        confirmed = o.OriginResult("3.3.3.3", "s:c", 0.20)
        confirmed.record_verification(cert_ok=True, http_ok=True)
        loud = o.OriginResult("1.1.1.1", "s:a", 0.99)
        report.add(loud)
        report.add(confirmed)
        self.assertEqual(
            [r.ip for r in report.sorted_candidates], ["3.3.3.3", "1.1.1.1"]
        )

    def test_merging_duplicates_upgrades_the_grade_consistently(self):
        report = o.ReconReport("example.com")
        first = o.OriginResult("9.9.9.9", "s:a", 0.5)
        first.record_verification(cert_ok=False, http_ok=True)
        second = o.OriginResult("9.9.9.9", "s:b", 0.7)
        second.record_verification(cert_ok=True, http_ok=False)
        report.add(first)
        report.add(second)
        merged = report.origin_candidates[0]
        # Both checks now hold, so the merged grade must be CONFIRMED rather
        # than whichever arrived last.
        self.assertTrue(merged.cert_verified)
        self.assertTrue(merged.http_verified)
        self.assertIs(merged.verification, o.VerificationGrade.CONFIRMED)

class HunterProgressTest(unittest.TestCase):
    """Per-scanner progress reporting (issue #46)."""

    def _hunter(self, scanners, **kw):
        h = o.OriginServerIPHunter("example.com", verify=False, enrich=False, **kw)
        h._scanners = scanners
        h._waf_resolver.detect = lambda: (o.WAFVendor.UNKNOWN, [])
        return h

    @staticmethod
    def _scanner(name, behaviour):
        async def scan():
            return await behaviour()

        return type(name, (), {"scan": staticmethod(scan)})()

    def test_callback_fires_once_per_scanner_with_outcomes(self):
        async def ok():
            return []

        async def slow():
            await asyncio.sleep(5)
            return []

        async def boom():
            raise RuntimeError("scanner exploded")

        seen = []
        hunter = self._hunter(
            [
                self._scanner("OkScanner", ok),
                self._scanner("SlowScanner", slow),
                self._scanner("BoomScanner", boom),
            ],
            scanner_timeout=5.0,
            progress_callback=seen.append,
        )
        # Floor is 5.0s, so shorten it directly to keep the test fast.
        hunter._scanner_timeout = 0.05
        asyncio.run(hunter.hunt())

        self.assertEqual(len(seen), 3)
        outcomes = {p["scanner"]: p["outcome"] for p in seen}
        self.assertEqual(outcomes["OkScanner"], "ok")
        # A scanner that timed out or failed is exactly what a caller wants
        # reported, so progress is not success-only.
        self.assertEqual(outcomes["SlowScanner"], "timeout")
        self.assertEqual(outcomes["BoomScanner"], "error")
        self.assertEqual([p["completed"] for p in seen], [1, 2, 3])
        self.assertTrue(all(p["total"] == 3 for p in seen))

    def test_result_counts_are_reported(self):
        async def two():
            return [
                o.OriginResult(ip="198.51.100.1", source="x", confidence=0.5),
                o.OriginResult(ip="198.51.100.2", source="x", confidence=0.5),
            ]

        seen = []
        hunter = self._hunter(
            [self._scanner("TwoScanner", two)], progress_callback=seen.append
        )
        asyncio.run(hunter.hunt())
        self.assertEqual(seen[0]["results"], 2)

    def test_counters_and_live_report_are_exposed(self):
        async def ok():
            return []

        hunter = self._hunter([self._scanner("OkScanner", ok)])
        self.assertEqual(hunter.scanners_total, 1)
        self.assertEqual(hunter.scanners_done, 0)
        self.assertIs(hunter.live_report, hunter._report)
        asyncio.run(hunter.hunt())
        self.assertEqual(hunter.scanners_done, 1)

    def test_a_broken_callback_does_not_abort_the_hunt(self):
        async def ok():
            return []

        def explode(_payload):
            raise RuntimeError("consumer went away")

        hunter = self._hunter(
            [self._scanner("OkScanner", ok)], progress_callback=explode
        )
        report = asyncio.run(hunter.hunt())
        self.assertIsNotNone(report)
        self.assertEqual(hunter.scanners_done, 1)

    def test_no_callback_is_fine(self):
        async def ok():
            return []

        hunter = self._hunter([self._scanner("OkScanner", ok)])
        hunter._note_progress({"anything": 1})
        self.assertIsNotNone(asyncio.run(hunter.hunt()))
