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


if __name__ == "__main__":
    unittest.main()
