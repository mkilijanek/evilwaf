import os
import stat
import tempfile
import unittest
from unittest import mock

from _deps import install_dependency_stubs

install_dependency_stubs()

import evilwaf.core.interceptor as i  # noqa: E402
from cryptography.hazmat.primitives.serialization import pkcs12  # noqa: E402


def private_key_files(directory):
    found = []
    for name in os.listdir(directory):
        path = os.path.join(directory, name)
        with open(path, "rb") as handle:
            data = handle.read()
        if b"PRIVATE KEY" in data or name.endswith(".p12"):
            found.append(name)
    return found


class CAExportTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ca_dir = tempfile.TemporaryDirectory()
        cls.ca = i.CertificateAuthority(ca_dir=cls.ca_dir.name)

    @classmethod
    def tearDownClass(cls):
        cls.ca_dir.cleanup()

    def test_default_export_creates_no_private_key_artifact(self):
        with tempfile.TemporaryDirectory() as out:
            paths = self.ca.export_ca_certificates(out)
            self.assertEqual(set(paths), {"pem", "cer"})
            self.assertEqual(private_key_files(out), [])
            with open(paths["pem"], "rb") as handle:
                self.assertIn(b"BEGIN CERTIFICATE", handle.read())

    def test_default_export_never_reads_the_private_key(self):
        real_open = open

        def guarded(path, *args, **kwargs):
            self.assertNotEqual(os.fspath(path), self.ca.ca_key_path)
            return real_open(path, *args, **kwargs)

        with tempfile.TemporaryDirectory() as out:
            with mock.patch("builtins.open", guarded):
                self.ca.export_ca_certificates(out)

    def test_private_bundle_requires_a_password(self):
        with tempfile.TemporaryDirectory() as out:
            for empty in ("", b""):
                with self.subTest(password=empty):
                    with self.assertRaises(ValueError):
                        self.ca.export_ca_private_bundle(empty, out)
            self.assertEqual(os.listdir(out), [])

    def test_private_bundle_is_encrypted_and_0600(self):
        with tempfile.TemporaryDirectory() as out:
            path = self.ca.export_ca_private_bundle("s3cret-pass", out)
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
            with open(path, "rb") as handle:
                data = handle.read()
            with self.assertRaises(Exception):
                pkcs12.load_key_and_certificates(data, None)
            with self.assertRaises(Exception):
                pkcs12.load_key_and_certificates(data, b"wrong")
            key, cert, _ = pkcs12.load_key_and_certificates(data, b"s3cret-pass")
            self.assertIsNotNone(key)
            self.assertIsNotNone(cert)

    def test_private_bundle_accepts_bytes_password(self):
        with tempfile.TemporaryDirectory() as out:
            path = self.ca.export_ca_private_bundle(b"bytes-pass", out)
            with open(path, "rb") as handle:
                key, _, _ = pkcs12.load_key_and_certificates(handle.read(), b"bytes-pass")
            self.assertIsNotNone(key)

    def test_interceptor_delegates_private_bundle_export(self):
        inter = i.Interceptor.__new__(i.Interceptor)
        inter.ca = mock.Mock(export_ca_private_bundle=mock.Mock(return_value="/x.p12"))
        self.assertEqual(inter.export_ca_private_bundle("pw", "/d"), "/x.p12")
        inter.ca.export_ca_private_bundle.assert_called_once_with("pw", "/d")


if __name__ == "__main__":
    unittest.main()
