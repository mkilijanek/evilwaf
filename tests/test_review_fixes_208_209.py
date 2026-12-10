import asyncio
import os
import sys
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
from _deps import install_dependency_stubs  # noqa: E402

install_dependency_stubs()

import evilwaf.chemistry.origin_server_ip as o  # noqa: E402
from evilwaf.core.models import (  # noqa: E402
    InterceptedRequest,
    InterceptedResponse,
    ProxyRecord,
)
from evilwaf.core.record_store import RecordStore  # noqa: E402


def _record(i):
    return ProxyRecord(
        request=InterceptedRequest(url=f"http://h/{i}", path=f"/{i}"),
        response=InterceptedResponse(status_code=200),
        passed=True,
    )


class RecordsSinceTest(unittest.TestCase):
    def test_tail_keeps_working_after_the_buffer_is_full(self):
        store = RecordStore(record_limit=1000)
        seen, seq = [], 0
        for i in range(1500):
            store.append(_record(i))
            if i % 250 == 249:
                new, seq = store.records_since(seq)
                seen += [r.request.url for r in new]
        self.assertEqual(len(seen), 1500)
        self.assertEqual(seen[-1], "http://h/1499")
        self.assertEqual(len(store.get_records()), 1000)

    def test_nothing_new_returns_empty_and_same_sequence(self):
        store = RecordStore()
        store.append(_record(0))
        _, seq = store.records_since(0)
        self.assertEqual(store.records_since(seq), ([], seq))

    def test_evicted_records_are_skipped_not_replayed(self):
        store = RecordStore(record_limit=1000)
        for i in range(1200):
            store.append(_record(i))
        new, seq = store.records_since(0)
        self.assertEqual(len(new), 1000)
        self.assertEqual(seq, 1200)


class NonGlobalCandidatesTest(unittest.TestCase):
    def test_cname_chain_drops_loopback_targets(self):
        provider, pats = next(iter(o._CLOUD_ASN_PATTERNS.items()))
        scanner = o.CloudProviderLeakScanner("example.com")
        target = SimpleNamespace(target=f"x.{pats[0]}.")
        scanner.resolver = mock.Mock()
        scanner.resolver.resolve.side_effect = lambda host, kind: (
            [target] if host == "example.com" else []
        )
        with mock.patch.object(o.socket, "gethostbyname", return_value="127.0.0.1"):
            self.assertEqual(scanner._follow_cname_chain("example.com"), [])

    def test_header_leak_scanner_drops_private_ips(self):
        scanner = o.HTTPHeaderLeakScanner("example.com")
        with mock.patch.object(
            scanner, "_probe_path", return_value=["127.0.0.1", "100.100.100.200"]
        ):
            self.assertEqual(asyncio.run(scanner.scan()), [])

    def test_asn_scan_drops_private_ips(self):
        scanner = o.ASNRangeScanner("example.com")
        with mock.patch.object(scanner, "_get_asn", return_value="AS1"), \
                mock.patch.object(scanner, "_get_asn_prefixes", return_value=["10.0.0.0/24"]), \
                mock.patch.object(scanner, "_scan_prefix", return_value=["10.0.0.5"]):
            self.assertEqual(asyncio.run(scanner.scan()), [])



class HuntCorrelationTest(unittest.TestCase):
    def test_virustotal_v3_ip_address_attribute_is_parsed(self):
        scanner = o.DNSHistoryScanner("example.com")
        body = '{"data": [{"attributes": {"ip_address": "93.184.216.34"}}]}'
        self.assertEqual(scanner._parse(body, "virustotal"), ["93.184.216.34"])

    def test_wildcard_dns_hits_are_dropped(self):
        scanner = o.SubdomainEnumerator("example.com")

        def resolve(sub):
            return o.OriginResult(ip="93.184.216.34", source=f"subdomain_enum:{sub}", confidence=0.5)

        with mock.patch.object(scanner, "_passive_enum", new=mock.AsyncMock(return_value=[])), \
                mock.patch.object(o, "_SUBDOMAIN_WORDLIST", ["a", "b", "c"]), \
                mock.patch.object(scanner, "_wildcard_ip", return_value="93.184.216.34"), \
                mock.patch.object(scanner, "_resolve", side_effect=resolve):
            self.assertEqual(asyncio.run(scanner.scan()), [])

    def test_one_scanner_emitting_many_rows_is_one_source(self):
        report = o.ReconReport(target="example.com")
        verifier = mock.Mock()
        corr = o.CrossSourceCorrelator(verifier, min_sources=2)
        rows = [
            o.OriginResult(ip="93.184.216.34", source=f"subdomain_enum:s{i}.example.com", confidence=0.5)
            for i in range(5)
        ]
        asyncio.run(corr.feed(rows, report))
        verifier.verify.assert_not_called()
        cand = report.origin_candidates[0]
        self.assertEqual(cand.cross_source_count, 1)
        self.assertEqual(len(corr._seen["93.184.216.34"]), 1)

    def test_correlated_ip_is_verified_once(self):
        report = o.ReconReport(target="example.com")
        verifier = mock.Mock()
        verifier.verify.return_value = (False, False, False)
        corr = o.CrossSourceCorrelator(verifier, min_sources=2)
        ip = "93.184.216.34"
        for src in ("dns_history:a", "ssl_cert:b", "http_header_leak:/"):
            asyncio.run(corr.feed([o.OriginResult(ip=ip, source=src, confidence=0.5)], report))
        self.assertEqual(verifier.verify.call_count, 1)
        self.assertEqual(
            report.origin_candidates[0].details["sources"],
            ["dns_history:a", "ssl_cert:b", "http_header_leak:/"],
        )

    def test_extra_waf_ranges_are_honoured(self):
        hunter = o.OriginServerIPHunter(
            "example.com", verify=False, enrich=False, extra_waf_ranges=["93.184.216.0/24"]
        )

        class Scanner:
            async def scan(self):
                return [o.OriginResult(ip="93.184.216.34", source="dns_history:x", confidence=0.5)]

        hunter._scanners = [Scanner()]
        with mock.patch.object(
            hunter._waf_resolver, "detect", return_value=(o.WAFVendor.UNKNOWN, [])
        ):
            report = asyncio.run(hunter.hunt())
        self.assertEqual(report.origin_candidates, [])



class ZoneTransferTest(unittest.TestCase):
    def test_private_nameserver_is_not_queried(self):
        scanner = o.DNSMisconfigurationScanner("example.com")
        ns = SimpleNamespace(target="ns1.example.com.")
        scanner.resolver = mock.Mock()
        scanner.resolver.resolve.return_value = [ns]
        with mock.patch.object(o.socket, "gethostbyname", return_value="10.0.0.53"), \
                mock.patch.object(o.dns.query, "xfr") as xfr:
            self.assertEqual(scanner._check_zone_transfer(), [])
        xfr.assert_not_called()


class WafRangeTableTest(unittest.TestCase):
    def test_malformed_builtin_range_does_not_disable_later_checks(self):
        # 2600:1480::/24 has host bits set; it used to raise inside the lookup.
        self.assertTrue(o._is_waf_ip("2600:1400::1")[0])
        self.assertTrue(o._is_waf_ip("93.184.216.34", ["93.184.216.0/24"])[0])

    def test_bad_extra_range_is_skipped_not_fatal(self):
        self.assertEqual(o._is_waf_ip("93.184.216.34", ["not-a-cidr"])[0], False)
        self.assertTrue(o._is_waf_ip("93.184.216.34", ["not-a-cidr", "93.184.216.0/24"])[0])


if __name__ == "__main__":
    unittest.main()
