import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
from _deps import install_dependency_stubs  # noqa: E402

install_dependency_stubs()

import evilwaf.chemistry.origin_server_ip as o  # noqa: E402

PUBLIC = ["8.8.8.8", "1.1.1.1", "2606:4700::1111", "::ffff:8.8.8.8", "64:ff9b::808:808"]
NON_ROUTABLE = [
    "10.0.0.1",
    "172.16.0.1",
    "192.168.1.1",
    "127.0.0.1",
    "169.254.169.254",
    "100.64.0.1",
    "100.100.100.200",
    "0.0.0.0",
    "224.0.0.1",
    "255.255.255.255",
    "198.18.0.1",
    "::1",
    "fd00::1",
    "fe80::1",
    "ff02::1",
    "::ffff:10.0.0.1",
    "::ffff:169.254.169.254",
    "64:ff9b::a9fe:a9fe",
    "64:ff9b::a00:1",
    "2002:a00:1::1",
    "not-an-ip",
    "",
]


class PrivateIpTest(unittest.TestCase):
    def test_public_addresses_are_not_private(self):
        for ip in PUBLIC:
            with self.subTest(ip=ip):
                self.assertFalse(o._is_private_ip(ip))

    def test_non_routable_forms_are_private(self):
        for ip in NON_ROUTABLE:
            with self.subTest(ip=ip):
                self.assertTrue(o._is_private_ip(ip))

    def test_extract_ips_drops_non_routable_addresses(self):
        text = "a 8.8.8.8 b 100.100.100.200 c 10.0.0.1 d 169.254.169.254 e 1.1.1.1"
        self.assertEqual(sorted(o._extract_ips(text)), ["1.1.1.1", "8.8.8.8"])


class VerifierRefusesNonRoutableTest(unittest.TestCase):
    def test_no_connection_is_attempted_to_non_routable_addresses(self):
        verifier = o.OriginVerifier("example.com")
        with mock.patch.object(o.socket, "create_connection") as cc:
            for ip in ("100.100.100.200", "169.254.169.254", "::ffff:10.0.0.1"):
                self.assertFalse(verifier.verify_cert(ip))
                self.assertFalse(verifier.verify_http(ip))
                self.assertEqual(verifier.verify(ip), (False, False, False))
        cc.assert_not_called()

    def test_public_address_is_still_probed(self):
        verifier = o.OriginVerifier("example.com")
        with mock.patch.object(
            o.socket, "create_connection", side_effect=OSError("down")
        ) as cc:
            self.assertFalse(verifier.verify_cert("8.8.8.8"))
        cc.assert_called()


class PrefixScanTest(unittest.TestCase):
    def test_non_routable_prefixes_are_not_scanned(self):
        scanner = o.ASNRangeScanner("example.com")
        with mock.patch.object(o.socket, "create_connection") as cc:
            for prefix in ("10.0.0.0/24", "100.64.0.0/24", "169.254.169.0/24"):
                self.assertEqual(scanner._scan_prefix(prefix), [])
        cc.assert_not_called()


if __name__ == "__main__":
    unittest.main()
