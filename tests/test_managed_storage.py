import gzip
import os
import shutil
import stat
import tempfile
import unittest
from unittest import mock

from _deps import install_dependency_stubs

install_dependency_stubs()

import evilwaf.core.managed_storage as storage
from evilwaf.core.managed_storage import ManagedStorage, StoragePolicyError
from evilwaf.core.models import InterceptedRequest, InterceptedResponse, ProxyRecord
from evilwaf.core.record_store import RecordStore


class ManagedStorageTest(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp(prefix="evilwaf-storage-")
        self.addCleanup(shutil.rmtree, self.base, True)
        self.root = os.path.join(self.base, "root")
        self.store = ManagedStorage(self.root)

    def test_root_created_private_and_lazily(self):
        self.assertFalse(os.path.exists(self.root))
        real = self.store.root()
        self.assertEqual(real, os.path.realpath(self.root))
        self.assertEqual(stat.S_IMODE(os.stat(real).st_mode), 0o700)
        self.assertEqual(self.store.root(), real)

    def test_loose_existing_root_is_tightened(self):
        os.mkdir(self.root, 0o755)
        os.chmod(self.root, 0o755)
        self.store.root()
        self.assertEqual(stat.S_IMODE(os.stat(self.root).st_mode), 0o700)

    def test_default_and_env_roots(self):
        with mock.patch.dict(os.environ, {storage.ENV_VAR: self.root}):
            self.assertEqual(ManagedStorage()._configured, self.root)
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertIn("evilwaf-mcp-", ManagedStorage()._configured)

    def test_root_must_not_be_symlink_or_file(self):
        target = os.path.join(self.base, "real")
        os.mkdir(target)
        os.symlink(target, self.root)
        with self.assertRaisesRegex(StoragePolicyError, "symbolic link"):
            ManagedStorage(self.root).root()
        plain = os.path.join(self.base, "plain")
        open(plain, "w").close()
        with self.assertRaisesRegex(StoragePolicyError, "not a directory"):
            ManagedStorage(plain).root()

    def test_root_owner_checked(self):
        os.mkdir(self.root)
        with mock.patch("os.geteuid", return_value=os.geteuid() + 1):
            with self.assertRaisesRegex(StoragePolicyError, "not owned"):
                ManagedStorage(self.root).root()

    def test_relative_file_resolved_inside_with_private_parents(self):
        path = self.store.resolve_file("a/b/spool.jsonl")
        self.assertEqual(path, os.path.join(self.store.root(), "a", "b", "spool.jsonl"))
        self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(path)).st_mode), 0o700)

    def test_absolute_path_inside_root_allowed(self):
        inside = os.path.join(self.store.root(), "x.jsonl")
        self.assertEqual(self.store.resolve_file(inside), inside)

    def test_escapes_are_refused(self):
        for bad in ("../outside.jsonl", "/etc/passwd", "a/../../x", ".", ""):
            with self.assertRaises(StoragePolicyError, msg=bad):
                self.store.resolve_file(bad)
        with self.assertRaisesRegex(StoragePolicyError, "NUL"):
            self.store.resolve_file("a\x00b")
        with self.assertRaises(StoragePolicyError):
            self.store.resolve_dir(None)

    def test_symlinked_component_and_file_refused(self):
        outside = os.path.join(self.base, "outside")
        os.mkdir(outside)
        root = self.store.root()
        os.symlink(outside, os.path.join(root, "link"))
        with self.assertRaisesRegex(StoragePolicyError, "symbolic link"):
            self.store.resolve_file("link/spool.jsonl")
        os.symlink(os.path.join(outside, "t"), os.path.join(root, "f.jsonl"))
        with self.assertRaisesRegex(StoragePolicyError, "symbolic link"):
            self.store.resolve_file("f.jsonl")

    def test_non_directory_component_and_non_regular_file_refused(self):
        root = self.store.root()
        open(os.path.join(root, "file"), "w").close()
        with self.assertRaisesRegex(StoragePolicyError, "not a directory"):
            self.store.resolve_file("file/x.jsonl")
        os.mkdir(os.path.join(root, "adir"))
        with self.assertRaisesRegex(StoragePolicyError, "not a regular file"):
            self.store.resolve_file("adir")

    def test_resolve_dir_creates_private_directory(self):
        path = self.store.resolve_dir("ca/out")
        self.assertTrue(os.path.isdir(path))
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o700)
        self.assertEqual(self.store.resolve_dir("ca/out"), path)


class SpoolFilePermissionTest(unittest.TestCase):
    def setUp(self):
        self.base = tempfile.mkdtemp(prefix="evilwaf-spool-")
        self.addCleanup(shutil.rmtree, self.base, True)

    def record(self):
        return ProxyRecord(
            request=InterceptedRequest(url="http://t/"),
            response=InterceptedResponse(status_code=200),
        )

    def test_spool_created_0600_and_refuses_symlink(self):
        path = os.path.join(self.base, "s.jsonl")
        store = RecordStore(record_limit=1000, spool_path=path)
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        store.spool_fp.close()
        link = os.path.join(self.base, "l.jsonl")
        os.symlink(os.path.join(self.base, "target"), link)
        with self.assertRaises(OSError):
            RecordStore(record_limit=1000, spool_path=link)

    def test_rotated_gzip_is_private_and_readable(self):
        path = os.path.join(self.base, "r.jsonl")
        store = RecordStore(record_limit=1000, spool_path=path, spool_max_bytes=1024)
        store.spool_fp.write("x" * 2000 + "\n")
        store.spool_fp.flush()
        with store.spool_lock:
            store._rotate_spool_if_needed_unlocked()
        gz = path + ".1.gz"
        self.assertEqual(stat.S_IMODE(os.stat(gz).st_mode), 0o600)
        with gzip.open(gz, "rt") as f:
            self.assertIn("xxx", f.read())
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        store.spool_fp.close()


if __name__ == "__main__":
    unittest.main()
