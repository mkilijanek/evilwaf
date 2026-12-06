import sys
import unittest

from _deps import install_dependency_stubs
from tls_client_identifiers import SUPPORTED_CLIENT_IDENTIFIERS

install_dependency_stubs()

import tls_client  # noqa: E402
from chemistry.tls_rotator import TLSFingerprinter  # noqa: E402


def rotator_identifiers():
    fp = TLSFingerprinter()
    names = set(fp.identifiers)
    names.update(p["client_identifier"] for p in fp.custom_profiles)
    return names


class RotatorIdentifierContract(unittest.TestCase):
    def test_every_rotator_identifier_is_supported(self):
        unsupported = rotator_identifiers() - SUPPORTED_CLIENT_IDENTIFIERS
        self.assertEqual(unsupported, set())

    def test_every_rotator_identifier_builds_a_session(self):
        for identifier in sorted(rotator_identifiers()):
            with self.subTest(identifier=identifier):
                tls_client.Session(client_identifier=identifier)


@unittest.skipIf(
    getattr(tls_client, "__file__", None) is not None,
    "real tls_client installed; stub contract not applicable",
)
class StubEnforcesContract(unittest.TestCase):
    def test_stub_rejects_unknown_identifier(self):
        with self.assertRaises(ValueError):
            tls_client.Session(client_identifier="chrome_999")

    def test_stub_accepts_default_and_none(self):
        tls_client.Session()
        tls_client.Session(client_identifier=None)


@unittest.skipIf(
    getattr(tls_client, "__file__", None) is None,
    "stubbed run; set EVILWAF_REAL_DEPS=1 with requirements.lock installed",
)
class RealPackageAcceptsRotatorIdentifiers(unittest.TestCase):
    def test_real_session_accepts_every_rotator_identifier(self):
        for identifier in sorted(rotator_identifiers()):
            with self.subTest(identifier=identifier):
                tls_client.Session(client_identifier=identifier)

    def test_supported_set_matches_real_package(self):
        for identifier in sorted(SUPPORTED_CLIENT_IDENTIFIERS):
            with self.subTest(identifier=identifier):
                tls_client.Session(client_identifier=identifier)


if __name__ == "__main__":
    unittest.main()
