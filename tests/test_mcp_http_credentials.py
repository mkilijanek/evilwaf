import datetime
import os
import shutil
import ssl
import stat
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from unittest import mock

from _deps import install_dependency_stubs

install_dependency_stubs()

import evilwaf.core.mcp_http as mh
from evilwaf.core.mcp_scope import TargetScope


class _Err:
    def __init__(self, tty=False):
        self.text = ""
        self._tty = tty

    def write(self, chunk):
        self.text += chunk

    def flush(self):
        pass

    def isatty(self):
        return self._tty


class _FakeServer:
    server_address = ("127.0.0.1", 1)

    def __init__(self):
        self.hub = mh.NotificationHub()
        self.mcp = mock.Mock()

    def serve_forever(self):
        pass

    def server_close(self):
        pass


def make_cert(directory):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    cert_path = os.path.join(directory, "c.pem")
    key_path = os.path.join(directory, "k.pem")
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as f:
        f.write(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
    return cert_path, key_path


class TokenFileTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="evilwaf-tok-")
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.path = os.path.join(self.dir, "token")

    def test_creates_0600_file_then_reads_it_back(self):
        token, created = mh.load_or_create_token_file(self.path)
        self.assertTrue(created)
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)
        again, created2 = mh.load_or_create_token_file(self.path)
        self.assertEqual((again, created2), (token, False))

    def test_loose_permissions_refused(self):
        with open(self.path, "w") as f:
            f.write("secret\n")
        os.chmod(self.path, 0o644)
        with self.assertRaisesRegex(ValueError, "chmod 600"):
            mh.load_or_create_token_file(self.path)

    def test_empty_and_non_regular_and_symlink_refused(self):
        open(self.path, "w").close()
        os.chmod(self.path, 0o600)
        with self.assertRaisesRegex(ValueError, "empty"):
            mh.load_or_create_token_file(self.path)
        with self.assertRaisesRegex(ValueError, "not a regular file"):
            mh.load_or_create_token_file(self.dir)
        link = os.path.join(self.dir, "link")
        os.symlink(self.path, link)
        with self.assertRaisesRegex(ValueError, "cannot open"):
            mh.load_or_create_token_file(link)


class ServeCredentialsTest(unittest.TestCase):
    def serve(self, err, **kw):
        with mock.patch.object(
            mh, "build_http_server", return_value=(_FakeServer(), "GENERATED")
        ) as build:
            rc = mh.serve_http(scope=TargetScope([]), stderr=err, **kw)
        return rc, build

    def test_configured_token_is_never_logged(self):
        err = _Err()
        rc, _ = self.serve(err, token="CONFIGURED-SECRET")
        self.assertEqual(rc, 0)
        self.assertNotIn("CONFIGURED-SECRET", err.text)
        self.assertNotIn("bearer token:", err.text)

    def test_generated_token_refused_when_stderr_is_not_a_terminal(self):
        err = _Err(tty=False)
        rc, build = self.serve(err)
        self.assertEqual(rc, 2)
        self.assertIn("not a terminal", err.text)
        self.assertNotIn("GENERATED", err.text)
        build.assert_not_called()

    def test_generated_token_shown_to_a_terminal(self):
        err = _Err(tty=True)
        rc, _ = self.serve(err)
        self.assertEqual(rc, 0)
        self.assertIn("bearer token: GENERATED", err.text)

    def test_token_file_is_the_protected_channel(self):
        d = tempfile.mkdtemp(prefix="evilwaf-tok-")
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, "t")
        err = _Err()
        rc, build = self.serve(err, token_file=path)
        self.assertEqual(rc, 0)
        written = open(path).read().strip()
        self.assertTrue(written)
        self.assertNotIn(written, err.text)
        self.assertIn("written to", err.text)
        self.assertEqual(build.call_args.args[3], written)
        err2 = _Err()
        self.serve(err2, token_file=path)
        self.assertIn("read from", err2.text)

    def test_bad_token_file_exits_two(self):
        d = tempfile.mkdtemp(prefix="evilwaf-tok-")
        self.addCleanup(shutil.rmtree, d, True)
        err = _Err()
        rc, _ = self.serve(err, token_file=d)
        self.assertEqual(rc, 2)
        self.assertIn("not a regular file", err.text)


class RemoteTransportTest(unittest.TestCase):
    def test_remote_bind_needs_tls_or_trusted_termination(self):
        with self.assertRaisesRegex(ValueError, "without transport encryption"):
            mh.build_http_server("0.0.0.0", 0, TargetScope([]), allow_remote=True)

    def test_cert_and_key_must_come_together(self):
        with self.assertRaisesRegex(ValueError, "together"):
            mh.build_http_server("127.0.0.1", 0, TargetScope([]), tls_cert="c.pem")

    def test_loopback_stays_plain_by_default(self):
        server, _ = mh.build_http_server("127.0.0.1", 0, TargetScope([]))
        self.addCleanup(server.server_close)
        self.assertNotIsInstance(server.socket, ssl.SSLSocket)

    def test_tls_listener_serves_https_and_enforces_the_token(self):
        d = tempfile.mkdtemp(prefix="evilwaf-tls-")
        self.addCleanup(shutil.rmtree, d, True)
        cert, key = make_cert(d)
        server, _ = mh.build_http_server(
            "127.0.0.1", 0, TargetScope([]), token="t0ken",
            tls_cert=cert, tls_key=key,
        )
        self.assertIsInstance(server.socket, ssl.SSLSocket)
        self.assertGreaterEqual(
            server.socket.context.minimum_version, ssl.TLSVersion.TLSv1_2
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        url = f"https://127.0.0.1:{server.server_address[1]}{mh.MCP_PATH}"
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(
                urllib.request.Request(url, data=b"{}"), context=ctx, timeout=5
            )
        self.assertEqual(cm.exception.code, 401)
        cm.exception.close()

    def test_serve_reports_https_scheme(self):
        d = tempfile.mkdtemp(prefix="evilwaf-tls-")
        self.addCleanup(shutil.rmtree, d, True)
        err = _Err()
        with mock.patch.object(
            mh, "build_http_server", return_value=(_FakeServer(), "x")
        ):
            mh.serve_http(
                scope=TargetScope([]), stderr=err, token="x",
                tls_cert="c", tls_key="k",
            )
        self.assertIn("https://", err.text)


if __name__ == "__main__":
    unittest.main()
