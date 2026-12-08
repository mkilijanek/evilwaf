import types
import unittest
from unittest import mock

from _deps import install_dependency_stubs
from tls_client_identifiers import SUPPORTED_CLIENT_IDENTIFIERS

install_dependency_stubs()

import tls_client  # noqa: E402
import evilwaf.chemistry.tls_rotator as tls_rotator  # noqa: E402
from evilwaf.chemistry.tls_rotator import (  # noqa: E402
    TLSFingerprinter,
    TLSIdentifierError,
    library_identifiers,
)


def rotator_identifiers():
    fp = TLSFingerprinter()
    names = set(fp.identifiers)
    names.update(p["client_identifier"] for p in fp.custom_profiles)
    names.update(fp.TCP_PAIRING.values())
    return names


class RotatorIdentifierContract(unittest.TestCase):
    def test_every_rotator_identifier_is_supported(self):
        unsupported = rotator_identifiers() - SUPPORTED_CLIENT_IDENTIFIERS
        self.assertEqual(unsupported, set())

    def test_every_rotator_identifier_builds_a_session(self):
        for identifier in sorted(rotator_identifiers()):
            with self.subTest(identifier=identifier):
                tls_client.Session(client_identifier=identifier)


def fake_settings(names):
    return types.SimpleNamespace(CLIENT_IDENTIFIERS=tuple(names))


class StartupIdentifierValidation(unittest.TestCase):
    def test_no_published_set_means_no_validation(self):
        with mock.patch.object(
            tls_rotator.tls_client, "settings", types.SimpleNamespace(), create=True
        ):
            self.assertIsNone(library_identifiers())
            TLSFingerprinter()

    def test_library_without_settings_module_is_skipped(self):
        with mock.patch.object(tls_rotator, "tls_client", types.SimpleNamespace()):
            self.assertIsNone(library_identifiers())
            TLSFingerprinter()

    def test_all_identifiers_supported_passes(self):
        settings = fake_settings(rotator_identifiers())
        with mock.patch.object(
            tls_rotator.tls_client, "settings", settings, create=True
        ):
            self.assertEqual(library_identifiers(), frozenset(rotator_identifiers()))
            TLSFingerprinter()

    def test_unknown_identifier_fails_at_startup_with_names(self):
        supported = sorted(rotator_identifiers() - {"chrome_124", "safari_16_0"})
        with mock.patch.object(
            tls_rotator.tls_client, "settings", fake_settings(supported), create=True
        ):
            with self.assertRaises(TLSIdentifierError) as ctx:
                TLSFingerprinter()
        message = str(ctx.exception)
        self.assertIn("chrome_124", message)
        self.assertIn("safari_16_0", message)
        self.assertNotIn("firefox_123", message)

    def test_tcp_pairing_identifiers_are_checked(self):
        fp = TLSFingerprinter()
        supported = set(rotator_identifiers()) - {"firefox_148"}
        with mock.patch.object(
            tls_rotator.tls_client, "settings", fake_settings(sorted(supported)), create=True
        ):
            with self.assertRaises(TLSIdentifierError) as ctx:
                fp.validate_identifiers()
        self.assertIn("firefox_148", str(ctx.exception))

    def test_custom_profile_identifiers_are_checked(self):
        fp = TLSFingerprinter()
        fp.custom_profiles = [
            {"name": "x", "client_identifier": "chrome_999"}
        ]
        with mock.patch.object(
            tls_rotator.tls_client,
            "settings",
            fake_settings(fp.identifiers),
            create=True,
        ):
            with self.assertRaises(TLSIdentifierError):
                fp.validate_identifiers()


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
