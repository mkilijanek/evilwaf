import io
import json
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.dirname(__file__))
from _deps import install_dependency_stubs  # noqa: E402

install_dependency_stubs()

from evilwaf.core import mcp_scope, mcp_server  # noqa: E402
from evilwaf.core.waf_detector import WAFDetector  # noqa: E402
from test_mcp_server import IN_SCOPE, call_tool, make_server  # noqa: E402


class ReDoSTest(unittest.TestCase):
    def test_x_cache_body_is_linear(self):
        detector = WAFDetector()
        body = "x-cache " * 40000
        started = time.monotonic()
        detector.detect_from_response(body, {})
        self.assertLess(time.monotonic() - started, 2.0)

    def test_oversized_header_value_is_bounded(self):
        detector = WAFDetector()
        started = time.monotonic()
        detector.detect_from_response("", {"Via": "a" * 60000})
        self.assertLess(time.monotonic() - started, 2.0)

    def test_x_cache_cloudfront_still_detected(self):
        detector = WAFDetector()
        found = detector.detect_from_response("x-cache: Hit from cloudfront", {})
        self.assertTrue(any("CloudFront" in name for name in found))


class ArgumentHardeningTest(unittest.TestCase):
    def test_float_arg_rejects_nan_and_inf(self):
        for bad in (float("nan"), float("inf")):
            with self.assertRaises(mcp_server.ToolError):
                mcp_server._float_arg({"t": bad}, "t", 1.0, minimum=1.0, maximum=9.0)

    def test_extract_host_wraps_value_error(self):
        with self.assertRaises(mcp_scope.ScopeError):
            mcp_scope.extract_host("http://ok.com／@evil.com/")

    def test_stdio_survives_deeply_nested_json(self):
        out = io.StringIO()
        ping = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"})
        mcp_server.serve(io.StringIO("[" * 100000 + "\n" + ping + "\n"), out)
        lines = [json.loads(x) for x in out.getvalue().splitlines() if x]
        self.assertEqual(lines[0]["error"]["code"], mcp_server.PARSE_ERROR)
        self.assertEqual(lines[1]["id"], 1)


class HuntRegistrationTest(unittest.TestCase):
    def test_bad_args_do_not_leave_a_zombie_run(self):
        server, _ = make_server()
        for _ in range(mcp_server.MAX_HUNTS + 1):
            _, result = call_tool(
                server,
                "origin_hunt_start",
                {"target": IN_SCOPE, "scanner_concurrency": 999},
            )
            self.assertNotIn("hunt cap reached", json.dumps(result))
        self.assertEqual(server._hunts, {})


if __name__ == "__main__":
    unittest.main()
