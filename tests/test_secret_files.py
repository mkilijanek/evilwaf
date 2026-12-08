import os
import stat
import tempfile
import threading
import unittest
from unittest import mock

from _deps import install_dependency_stubs

install_dependency_stubs()

import evilwaf.core.interceptor as i  # noqa: E402


def mode_of(path):
    return stat.S_IMODE(os.stat(path).st_mode)


def current_umask():
    value = os.umask(0o022)
    os.umask(value)
    return value


class SecretFileTest(unittest.TestCase):
    def test_write_is_0600_even_under_permissive_umask(self):
        previous = os.umask(0)
        try:
            with tempfile.TemporaryDirectory() as d:
                path = os.path.join(d, "k.pem")
                i.CertificateAuthority._write_secret_file(path, b"secret")
                self.assertEqual(mode_of(path), 0o600)
                with open(path, "rb") as handle:
                    self.assertEqual(handle.read(), b"secret")
                self.assertEqual(os.listdir(d), ["k.pem"])
        finally:
            os.umask(previous)

    def test_write_replaces_existing_file_atomically_with_0600(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "k.pem")
            with open(path, "wb") as handle:
                handle.write(b"old")
            os.chmod(path, 0o644)
            i.CertificateAuthority._write_secret_file(path, b"new")
            self.assertEqual(mode_of(path), 0o600)
            with open(path, "rb") as handle:
                self.assertEqual(handle.read(), b"new")

    def test_failed_write_leaves_no_partial_file(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "k.pem")
            with mock.patch.object(i.os, "replace", side_effect=OSError("boom")):
                with self.assertRaises(OSError):
                    i.CertificateAuthority._write_secret_file(path, b"secret")
            self.assertEqual(os.listdir(d), [])

    def test_failed_cleanup_does_not_mask_the_error(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "k.pem")
            with mock.patch.object(i.os, "replace", side_effect=OSError("boom")):
                with mock.patch.object(i.os, "unlink", side_effect=OSError("gone")):
                    with self.assertRaisesRegex(OSError, "boom"):
                        i.CertificateAuthority._write_secret_file(path, b"s")


class CertificateAuthoritySecretsTest(unittest.TestCase):
    def test_keys_are_0600_umask_untouched_under_concurrency(self):
        previous = os.umask(0o022)
        try:
            with tempfile.TemporaryDirectory() as d:
                ca = i.CertificateAuthority(ca_dir=d)
                self.assertEqual(mode_of(ca.ca_key_path), 0o600)
                self.assertEqual(current_umask(), 0o022)

                results = {}
                errors = []

                def work(host):
                    try:
                        results[host] = ca.get_certificate_for_host(host)
                    except Exception as exc:  # pragma: no cover - failure path
                        errors.append(exc)

                threads = [
                    threading.Thread(target=work, args=(f"h{n}.example.com",))
                    for n in range(6)
                ]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join()

                self.assertEqual(errors, [])
                self.assertEqual(len(results), 6)
                for _, key_path in results.values():
                    self.assertEqual(mode_of(key_path), 0o600)
                self.assertEqual(current_umask(), 0o022)
                ca.cleanup()
        finally:
            os.umask(previous)

    def test_ca_has_no_umask_helper(self):
        self.assertFalse(hasattr(i.CertificateAuthority, "_umask_secret"))


if __name__ == "__main__":
    unittest.main()
