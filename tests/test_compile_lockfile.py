"""scripts/compile-lockfile.sh: --check must not silently re-resolve pins.

uv honours pins only when they are already present in --output-file. The script
compiles into a fresh mktemp, so keep mode used to hand uv an empty file and
every --check re-resolved to the latest allowed version. CI then went red
whenever any transitive dependency published a release, with no change here.

These tests drive the real script with a stub `uv` on PATH, so they assert the
script's behaviour without a resolver or a network.
"""

import os
import pathlib
import shutil
import subprocess
import tempfile
import unittest

REPO = pathlib.Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "compile-lockfile.sh"

# Records what the script handed uv in --output-file, then emits a pin that
# depends on whether it was seeded -- standing in for uv preserving pins.
STUB_UV = """#!/usr/bin/env bash
set -euo pipefail
out=""
prev=""
while [ $# -gt 0 ]; do
  case "$1" in
    --output-file) out="$2"; shift 2 ;;
    --upgrade) prev="upgrade"; shift ;;
    *) shift ;;
  esac
done
cp "$out" "$EVILWAF_TEST_SEEN"
if [ "$prev" != "upgrade" ] && grep -q 'pinned==1.0.0' "$out" 2>/dev/null; then
  echo 'pinned==1.0.0' > "$out"
else
  echo 'pinned==2.0.0' > "$out"
fi
"""


class CompileLockfileScriptTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.repo = pathlib.Path(self.tmp) / "repo"
        (self.repo / "scripts").mkdir(parents=True)
        shutil.copy(SCRIPT, self.repo / "scripts" / "compile-lockfile.sh")
        os.chmod(self.repo / "scripts" / "compile-lockfile.sh", 0o755)
        (self.repo / "requirements.in").write_text("pinned>=1.0.0\n")

        self.bin = pathlib.Path(self.tmp) / "bin"
        self.bin.mkdir()
        stub = self.bin / "uv"
        stub.write_text(STUB_UV)
        os.chmod(stub, 0o755)
        self.seen = pathlib.Path(self.tmp) / "seen.txt"
        self._cached_header = None

    def _run(self, *args):
        env = dict(os.environ)
        env["PATH"] = f"{self.bin}:{env['PATH']}"
        env["EVILWAF_TEST_SEEN"] = str(self.seen)
        return subprocess.run(
            [str(self.repo / "scripts" / "compile-lockfile.sh"), *args],
            cwd=self.repo,
            env=env,
            capture_output=True,
            text=True,
        )

    def _header(self):
        """The script's own header, so these tests never duplicate its text."""
        if self._cached_header is None:
            self._run()  # regenerate mode writes header + stub pin
            text = (self.repo / "requirements.lock").read_text()
            lines = text.splitlines(keepends=True)
            cut = next(i for i, line in enumerate(lines) if not line.startswith("#"))
            self._cached_header = "".join(lines[:cut])
            (self.repo / "requirements.lock").unlink()
            self.seen.unlink(missing_ok=True)
        return self._cached_header

    def _lockfile(self, body):
        (self.repo / "requirements.lock").write_text(self._header() + body)

    def test_check_seeds_uv_with_the_committed_lockfile(self):
        """The regression: keep mode must hand uv the committed pins."""
        self._lockfile("pinned==1.0.0\n")
        result = self._run("--check")
        self.assertIn("pinned==1.0.0", self.seen.read_text())
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("consistent", result.stdout)

    def test_check_passes_when_a_newer_version_exists_upstream(self):
        """A new upstream release must not fail --check on its own."""
        self._lockfile("pinned==1.0.0\n")
        self._run("--check")
        # The stub offers 2.0.0 whenever it is not seeded; a seeded keep-mode
        # run returns 1.0.0, so the committed lockfile still matches.
        self.assertIn("pinned==1.0.0", (self.repo / "requirements.lock").read_text())

    def test_check_still_fails_when_the_lockfile_is_genuinely_stale(self):
        """The gate must keep catching a lockfile that does not match the input."""
        self._lockfile("pinned==0.9.0\n")
        result = self._run("--check")
        self.assertEqual(result.returncode, 1)
        self.assertIn("out of date", result.stderr)

    def test_check_tolerates_a_missing_lockfile(self):
        """No committed lockfile: nothing to seed, and the gate still reports."""
        result = self._run("--check")
        self.assertNotEqual(result.returncode, 0)

    def test_regenerate_mode_does_not_seed_and_takes_the_upgrade(self):
        """Refresh mode must ignore the old pins so --upgrade can move them."""
        self._lockfile("pinned==1.0.0\n")
        result = self._run()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.seen.read_text().strip(), "")
        self.assertIn("pinned==2.0.0", (self.repo / "requirements.lock").read_text())

    def test_regenerate_mode_writes_the_header(self):
        self._lockfile("pinned==1.0.0\n")
        self._run()
        self.assertIn("autogenerated", (self.repo / "requirements.lock").read_text())


if __name__ == "__main__":
    unittest.main()
