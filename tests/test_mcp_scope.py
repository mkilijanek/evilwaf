import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from evilwaf.core.mcp_scope import (  # noqa: E402
    SCOPE_ENV_VAR,
    SCOPE_FILE_ENV_VAR,
    ScopeError,
    TargetScope,
    extract_host,
    load_scope_from_env,
)


class ExtractHostTest(unittest.TestCase):
    def test_accepts_url_host_and_hostport(self):
        self.assertEqual(extract_host("https://Example.COM:8443/a?b=c"), "example.com")
        self.assertEqual(extract_host("example.com"), "example.com")
        self.assertEqual(extract_host("example.com:8080"), "example.com")
        self.assertEqual(extract_host("http://u:p@host.test/"), "host.test")
        self.assertEqual(extract_host("  example.com.  "), "example.com")
        self.assertEqual(extract_host("http://10.0.0.1:80/"), "10.0.0.1")

    def test_rejects_unusable_targets(self):
        for bad in ("", "   ", None):
            with self.assertRaises(ScopeError):
                extract_host(bad)
        with self.assertRaises(ScopeError):
            extract_host("http:///only-path")


class TargetScopeTest(unittest.TestCase):
    def test_empty_scope_refuses_everything(self):
        scope = TargetScope()
        self.assertTrue(scope.is_empty())
        self.assertEqual(scope.entries, [])
        allowed, reason = scope.permits("example.com")
        self.assertFalse(allowed)
        self.assertIn("no authorization scope configured", reason)
        with self.assertRaises(ScopeError):
            scope.require("example.com")

    def test_exact_host_match(self):
        scope = TargetScope(["Example.COM"])
        self.assertFalse(scope.is_empty())
        self.assertTrue(scope.permits("https://example.com/x")[0])
        self.assertEqual(scope.require("https://example.com/x"), "example.com")
        allowed, reason = scope.permits("sub.example.com")
        self.assertFalse(allowed)
        self.assertIn("not in the authorized scope", reason)

    def test_wildcard_excludes_apex_but_dot_prefix_includes_it(self):
        star = TargetScope(["*.example.com"])
        self.assertTrue(star.permits("a.example.com")[0])
        self.assertTrue(star.permits("deep.a.example.com")[0])
        self.assertFalse(star.permits("example.com")[0])

        dotted = TargetScope([".example.com"])
        self.assertTrue(dotted.permits("example.com")[0])
        self.assertTrue(dotted.permits("a.example.com")[0])

    def test_cidr_and_bare_ip_entries(self):
        scope = TargetScope(["10.0.0.0/8", "127.0.0.1", "fd00::/8"])
        self.assertTrue(scope.permits("10.1.2.3")[0])
        self.assertTrue(scope.permits("http://127.0.0.1:8080/")[0])
        self.assertTrue(scope.permits("fd00::1")[0])
        self.assertFalse(scope.permits("192.168.1.1")[0])
        # A hostname cannot satisfy an IP-only scope.
        self.assertFalse(scope.permits("example.com")[0])
        # An IPv4 address must not match an IPv6 network.
        self.assertFalse(TargetScope(["fd00::/8"]).permits("10.1.2.3")[0])

    def test_blank_and_comment_entries_are_ignored(self):
        scope = TargetScope(["", "   ", "# a comment", None, "example.com"])
        self.assertEqual(scope.entries, ["example.com"])

    def test_invalid_cidr_rejected(self):
        with self.assertRaises(ScopeError) as ctx:
            TargetScope(["10.0.0.0/99"])
        self.assertIn("invalid CIDR", str(ctx.exception))

    def test_require_raises_for_out_of_scope(self):
        scope = TargetScope(["example.com"])
        with self.assertRaises(ScopeError):
            scope.require("https://evil.test/")


class LoadScopeFromEnvTest(unittest.TestCase):
    def test_reads_inline_list(self):
        scope = load_scope_from_env({SCOPE_ENV_VAR: "a.test, b.test ,# skip\n c.test"})
        self.assertEqual(scope.entries, ["a.test", "b.test", "c.test"])

    def test_reads_scope_file_and_merges(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "scope.txt")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("# authorized hosts\nfile.test\n\n10.0.0.0/8\n")
            scope = load_scope_from_env(
                {SCOPE_ENV_VAR: "inline.test", SCOPE_FILE_ENV_VAR: path}
            )
        self.assertEqual(scope.entries, ["inline.test", "file.test", "10.0.0.0/8"])
        self.assertTrue(scope.permits("inline.test")[0])
        self.assertTrue(scope.permits("10.9.9.9")[0])

    def test_missing_scope_file_raises(self):
        with self.assertRaises(ScopeError) as ctx:
            load_scope_from_env({SCOPE_FILE_ENV_VAR: "/nonexistent/scope.txt"})
        self.assertIn("cannot read scope file", str(ctx.exception))

    def test_empty_env_yields_empty_scope(self):
        self.assertTrue(load_scope_from_env({}).is_empty())

    def test_defaults_to_process_environment(self):
        previous = os.environ.get(SCOPE_ENV_VAR)
        os.environ[SCOPE_ENV_VAR] = "from-environ.test"
        try:
            self.assertEqual(load_scope_from_env().entries, ["from-environ.test"])
        finally:
            if previous is None:
                os.environ.pop(SCOPE_ENV_VAR, None)
            else:
                os.environ[SCOPE_ENV_VAR] = previous


if __name__ == "__main__":
    unittest.main()
