import asyncio
import atexit
import io
import json
import os
import shutil
import socket
import sys
import tempfile
import types
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from _deps import install_dependency_stubs  # noqa: E402

install_dependency_stubs()

from evilwaf.core.managed_storage import ManagedStorage  # noqa: E402
from evilwaf.core.mcp_scope import SCOPE_ENV_VAR, TargetScope  # noqa: E402
from evilwaf.core.models import (  # noqa: E402
    InterceptedRequest,
    InterceptedResponse,
    ProxyRecord,
)
import evilwaf.core.mcp_server as ms  # noqa: E402

IN_SCOPE = "target.test"
OUT_OF_SCOPE = "https://not-authorized.example/"


class FakeInterceptor:
    """Stands in for evilwaf.core.interceptor.Interceptor over the MCP tool surface."""

    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self._host = kwargs.get("listen_host", "127.0.0.1")
        self._port = kwargs.get("listen_port", 8080) or 45555
        self.intercept_https = kwargs.get("intercept_https", True)
        self.https_intercepted = 2
        self.https_tunneled = 1
        self.https_errors = 0
        self.started = False
        self.stopped = False
        self.cleared = False
        self._records = []
        self.start_error = None

    def start(self):
        if self.start_error:
            raise self.start_error
        self.started = True

    def stop(self):
        self.stopped = True
        self.started = False

    def is_running(self):
        return self.started

    def get_listen_address(self):
        return f"{self._host}:{self._port}"

    def get_records(self):
        return list(self._records)

    def clear_records(self):
        self.cleared = True
        self._records = []

    def get_spooled_records(self, limit=200):
        return [{"host": "spooled.test", "blocked": True, "status_code": 403}][:limit]

    def get_metrics(self):
        return {"total_records": len(self._records), "passed_records": 1}

    def export_ca_certificates(self, export_dir=None):
        return {"ca_cert": f"{export_dir or '/tmp'}/evilwaf-ca.crt"}

    def add_record(self, host="target.test", status=200, blocked=False, request_id=None):
        headers = {"x-evilwaf-request-id": request_id} if request_id else {}
        self._records.append(
            ProxyRecord(
                request=InterceptedRequest(
                    method="GET", host=host, path="/", timestamp=1.0, headers=headers
                ),
                response=InterceptedResponse(status_code=status),
                passed=not blocked,
                blocked=blocked,
            )
        )


def make_server(scope_entries=(IN_SCOPE, "10.0.0.0/8")):
    created = []

    def factory(**kwargs):
        inst = FakeInterceptor(**kwargs)
        created.append(inst)
        return inst

    storage_root = tempfile.mkdtemp(prefix="evilwaf-mcp-test-")
    atexit.register(shutil.rmtree, storage_root, True)
    server = ms.EvilWAFMCPServer(
        scope=TargetScope(list(scope_entries)),
        interceptor_factory=factory,
        storage=ManagedStorage(storage_root),
        resolver=lambda host, port, **kw: [(2, 1, 6, "", ("93.184.216.34", port))],
    )
    return server, created


def call_tool(server, name, arguments=None, msg_id=1):
    response = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": msg_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments or {}},
        }
    )
    result = response["result"]
    payload = result.get("structuredContent")
    if payload is None:
        payload = json.loads(result["content"][0]["text"])
    return result.get("isError", False), payload


class ArgumentCoercionTest(unittest.TestCase):
    def test_str_arg(self):
        self.assertEqual(ms._str_arg({"a": "x"}, "a"), "x")
        self.assertEqual(ms._str_arg({}, "a", required=False, default="d"), "d")
        self.assertEqual(
            ms._str_arg({"a": None}, "a", required=False, default="d"), "d"
        )
        with self.assertRaises(ms.ToolError):
            ms._str_arg({}, "a")
        with self.assertRaises(ms.ToolError):
            ms._str_arg({"a": 5}, "a")

    def test_int_arg(self):
        self.assertEqual(ms._int_arg({"a": 7}, "a", 1), 7)
        self.assertEqual(ms._int_arg({}, "a", 1), 1)
        self.assertEqual(ms._int_arg({"a": None}, "a", 3), 3)
        with self.assertRaises(ms.ToolError):
            ms._int_arg({"a": True}, "a", 1)
        with self.assertRaises(ms.ToolError):
            ms._int_arg({"a": "x"}, "a", 1)
        with self.assertRaises(ms.ToolError):
            ms._int_arg({"a": 0}, "a", 1, minimum=1)
        with self.assertRaises(ms.ToolError):
            ms._int_arg({"a": 99}, "a", 1, maximum=10)

    def test_bool_arg(self):
        self.assertTrue(ms._bool_arg({"a": True}, "a", False))
        self.assertFalse(ms._bool_arg({}, "a", False))
        self.assertTrue(ms._bool_arg({"a": None}, "a", True))
        with self.assertRaises(ms.ToolError):
            ms._bool_arg({"a": "yes"}, "a", False)

    def test_float_arg(self):
        self.assertEqual(ms._float_arg({"a": 2}, "a", 1.0), 2.0)
        self.assertEqual(ms._float_arg({}, "a", 1.5), 1.5)
        self.assertEqual(ms._float_arg({"a": None}, "a", 1.5), 1.5)
        with self.assertRaises(ms.ToolError):
            ms._float_arg({"a": True}, "a", 1.0)
        with self.assertRaises(ms.ToolError):
            ms._float_arg({"a": "x"}, "a", 1.0)
        with self.assertRaises(ms.ToolError):
            ms._float_arg({"a": 1.0}, "a", 1.0, minimum=5.0)
        with self.assertRaises(ms.ToolError):
            ms._float_arg({"a": 9.0}, "a", 1.0, maximum=5.0)


class ProtocolTest(unittest.TestCase):
    def test_initialize_echoes_supported_version(self):
        server, _ = make_server()
        resp = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2024-11-05"},
            }
        )
        self.assertEqual(resp["result"]["protocolVersion"], "2024-11-05")
        self.assertEqual(resp["result"]["serverInfo"]["name"], "evilwaf")
        self.assertIn("scope", resp["result"]["instructions"])

    def test_initialize_falls_back_for_unknown_version(self):
        server, _ = make_server()
        for params in ({"protocolVersion": "1999-01-01"}, {"protocolVersion": 7}, {}):
            resp = server.handle_message(
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": params}
            )
            self.assertEqual(resp["result"]["protocolVersion"], ms.PROTOCOL_VERSION)

    def test_ping(self):
        server, _ = make_server()
        resp = server.handle_message({"jsonrpc": "2.0", "id": 9, "method": "ping"})
        self.assertEqual(resp["result"], {})

    def test_notifications_return_nothing(self):
        server, _ = make_server()
        self.assertIsNone(
            server.handle_message(
                {"jsonrpc": "2.0", "method": "notifications/initialized"}
            )
        )
        self.assertTrue(server._initialized)
        self.assertIsNone(server.handle_message({"jsonrpc": "2.0", "method": "other"}))
        self.assertIsNone(server.handle_message({"jsonrpc": "2.0"}))
        self.assertIsNone(
            server.handle_message({"jsonrpc": "2.0", "method": "x", "params": 5})
        )

    def test_malformed_requests(self):
        server, _ = make_server()
        self.assertEqual(
            server.handle_message(["not", "an", "object"])["error"]["code"],
            ms.INVALID_REQUEST,
        )
        self.assertEqual(
            server.handle_message({"jsonrpc": "2.0", "id": 1})["error"]["code"],
            ms.INVALID_REQUEST,
        )
        self.assertEqual(
            server.handle_message(
                {"jsonrpc": "2.0", "id": 1, "method": "ping", "params": 5}
            )["error"]["code"],
            ms.INVALID_PARAMS,
        )
        self.assertEqual(
            server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "nope"})[
                "error"
            ]["code"],
            ms.METHOD_NOT_FOUND,
        )

    def test_handler_tool_error_becomes_invalid_params(self):
        server, _ = make_server()
        resp = server.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": 5}}
        )
        self.assertEqual(resp["error"]["code"], ms.INVALID_PARAMS)

    def test_tools_list_schemas_are_wellformed(self):
        server, _ = make_server()
        tools = server.handle_message(
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
        )["result"]["tools"]
        names = {t["name"] for t in tools}
        self.assertIn("scope_describe", names)
        self.assertIn("proxy_start", names)
        self.assertIn("origin_hunt", names)
        for tool in tools:
            self.assertTrue(tool["description"])
            schema = tool["inputSchema"]
            self.assertEqual(schema["type"], "object")
            self.assertFalse(schema["additionalProperties"])
            for required in schema["required"]:
                self.assertIn(required, schema["properties"])
            self.assertIn("readOnlyHint", tool["annotations"])

    def test_unknown_and_malformed_tool_calls(self):
        server, _ = make_server()
        resp = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "nope", "arguments": {}},
            }
        )
        self.assertEqual(resp["error"]["code"], ms.INVALID_PARAMS)
        resp = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "proxy_status", "arguments": 5},
            }
        )
        self.assertEqual(resp["error"]["code"], ms.INVALID_PARAMS)

    def test_unexpected_tool_exception_is_sanitized_and_logged(self):
        server, _ = make_server()
        schema, _impl = server._tools["proxy_status"]
        secret = "/home/op/.evilwaf/token=hunter2"
        server._tools["proxy_status"] = (
            schema,
            lambda args: (_ for _ in ()).throw(RuntimeError(secret)),
        )
        with self.assertLogs("evilwaf.mcp", level="ERROR") as logs:
            is_error, payload = call_tool(server, "proxy_status")
        self.assertTrue(is_error)
        self.assertEqual(payload["error"], "internal error")
        self.assertEqual(payload["error_type"], "RuntimeError")
        self.assertRegex(payload["correlation_id"], r"^[0-9a-f]{12}$")
        self.assertNotIn("traceback", payload)
        self.assertNotIn(secret, json.dumps(payload))
        # The restricted diagnostics are retained, keyed by the same id.
        log_text = "\n".join(logs.output)
        self.assertIn(payload["correlation_id"], log_text)
        self.assertIn(secret, log_text)
        self.assertIn("Traceback", log_text)


class ScopeToolTest(unittest.TestCase):
    def test_describe_reports_entries(self):
        server, _ = make_server()
        is_error, payload = call_tool(server, "scope_describe")
        self.assertFalse(is_error)
        self.assertTrue(payload["scope_configured"])
        self.assertEqual(payload["scope_entries"], [IN_SCOPE, "10.0.0.0/8"])
        self.assertNotIn("notice", payload)

    def test_describe_tests_a_target(self):
        server, _ = make_server()
        _, payload = call_tool(
            server, "scope_describe", {"target": f"https://{IN_SCOPE}/a"}
        )
        self.assertTrue(payload["allowed"])
        _, payload = call_tool(server, "scope_describe", {"target": OUT_OF_SCOPE})
        self.assertFalse(payload["allowed"])
        self.assertIn("not in the authorized scope", payload["reason"])

    def test_describe_warns_when_scope_unset(self):
        server, _ = make_server(scope_entries=())
        _, payload = call_tool(server, "scope_describe")
        self.assertFalse(payload["scope_configured"])
        self.assertIn("No authorization scope is configured", payload["notice"])

    def test_default_scope_is_empty(self):
        self.assertTrue(ms.EvilWAFMCPServer().scope.is_empty())

    def test_every_outbound_tool_refuses_out_of_scope(self):
        server, created = make_server()
        for name in ("proxy_start", "waf_detect", "origin_hunt"):
            is_error, payload = call_tool(server, name, {"target": OUT_OF_SCOPE})
            self.assertTrue(is_error, name)
            self.assertIn("authorization scope refused target", payload["error"])
        self.assertEqual(created, [])

    def test_proxy_start_also_scopes_override_ip(self):
        server, created = make_server()
        is_error, payload = call_tool(
            server, "proxy_start", {"target": IN_SCOPE, "override_ip": "203.0.113.9"}
        )
        self.assertTrue(is_error)
        self.assertIn("authorization scope refused target", payload["error"])
        self.assertEqual(created, [])


class ProxyToolTest(unittest.TestCase):
    def test_spool_and_export_paths_outside_storage_root_refused(self):
        server, created = make_server()
        target = f"http://{IN_SCOPE}:8080/app"
        for bad in ("/etc/evil.jsonl", "../escape.jsonl"):
            is_error, payload = call_tool(
                server, "proxy_start", {"target": target, "record_spool_path": bad}
            )
            self.assertTrue(is_error, bad)
            self.assertIn("storage policy", json.dumps(payload))
        self.assertEqual(created, [])
        call_tool(server, "proxy_start", {"target": target, "listen_port": 0})
        is_error, payload = call_tool(server, "proxy_export_ca", {"export_dir": "/tmp/x"})
        self.assertTrue(is_error)
        self.assertIn("storage policy", json.dumps(payload))

    def test_listen_host_must_be_loopback_unless_the_operator_allows_it(self):
        target = f"http://{IN_SCOPE}:8080/app"
        for bad in ("0.0.0.0", "192.168.1.5", "::", "example.com", "[::ffff:10.0.0.1]"):
            with self.subTest(host=bad):
                server, created = make_server()
                is_error, payload = call_tool(
                    server,
                    "proxy_start",
                    {"target": target, "listen_host": bad, "listen_port": 0},
                )
                self.assertTrue(is_error)
                self.assertIn("not a loopback address", payload["error"])
                self.assertEqual(created, [])
        for good in ("127.0.0.1", "127.0.0.2", "::1", "[::1]", "localhost", "LocalHost"):
            with self.subTest(host=good):
                server, created = make_server()
                is_error, _ = call_tool(
                    server,
                    "proxy_start",
                    {"target": target, "listen_host": good, "listen_port": 0},
                )
                self.assertFalse(is_error)
                self.assertEqual(len(created), 1)

    def test_operator_opt_in_allows_a_non_loopback_listen_host(self):
        target = f"http://{IN_SCOPE}:8080/app"
        server, created = make_server()
        with mock.patch.dict(os.environ, {"EVILWAF_MCP_ALLOW_REMOTE_LISTEN": "1"}):
            is_error, _ = call_tool(
                server,
                "proxy_start",
                {"target": target, "listen_host": "0.0.0.0", "listen_port": 0},
            )
        self.assertFalse(is_error)
        self.assertEqual(len(created), 1)

    def test_start_status_and_duplicate_guard(self):
        server, created = make_server()
        is_error, payload = call_tool(
            server,
            "proxy_start",
            {
                "target": f"http://{IN_SCOPE}:8080/app",
                "listen_port": 0,
                "intercept_https": False,
                "override_ip": "10.1.2.3",
                "record_limit": 5000,
                "record_spool_path": "spool.jsonl",
            },
        )
        self.assertFalse(is_error)
        self.assertTrue(payload["started"])
        self.assertEqual(payload["target_host"], IN_SCOPE)
        self.assertEqual(payload["override_ip"], "10.1.2.3")
        self.assertIn("--proxy", payload["hint"])
        self.assertEqual(created[0].kwargs["record_limit"], 5000)
        self.assertEqual(
            created[0].kwargs["record_spool_path"],
            os.path.join(server._storage.root(), "spool.jsonl"),
        )
        self.assertEqual(created[0].kwargs["target_host"], IN_SCOPE)

        _, status = call_tool(server, "proxy_status")
        self.assertTrue(status["running"])
        self.assertEqual(status["https_intercepted"], 2)

        # The first session took an ephemeral port, so a second start is a
        # legitimate concurrent session now (#48) rather than a refusal.
        is_error, second = call_tool(
            server, "proxy_start", {"target": IN_SCOPE, "listen_port": 0}
        )
        self.assertFalse(is_error)
        self.assertNotEqual(second["session_id"], payload["session_id"])
        self.assertEqual(second["active_sessions"], 2)
        self.assertEqual(len(created), 2)

    def test_start_propagates_bind_failure(self):
        server, created = make_server()

        def failing_factory(**kwargs):
            inst = FakeInterceptor(**kwargs)
            inst.start_error = RuntimeError("Failed to start proxy: port busy")
            created.append(inst)
            return inst

        server._interceptor_factory = failing_factory
        is_error, payload = call_tool(server, "proxy_start", {"target": IN_SCOPE})
        self.assertTrue(is_error)
        self.assertEqual(payload["error"], "internal error")
        self.assertNotIn("port busy", json.dumps(payload))
        _, status = call_tool(server, "proxy_status")
        self.assertFalse(status["running"])

    def test_restart_after_stop_is_allowed(self):
        server, created = make_server()
        call_tool(server, "proxy_start", {"target": IN_SCOPE})
        call_tool(server, "proxy_stop")
        is_error, payload = call_tool(server, "proxy_start", {"target": IN_SCOPE})
        self.assertFalse(is_error)
        self.assertTrue(payload["started"])
        self.assertEqual(len(created), 2)

    def test_status_and_record_tools_without_session(self):
        server, _ = make_server()
        _, status = call_tool(server, "proxy_status")
        self.assertEqual(status, {"running": False, "target": None, "sessions": 0})

        _, stopped = call_tool(server, "proxy_stop")
        self.assertFalse(stopped["stopped"])
        self.assertIn("no proxy session", stopped["reason"])

        for name in (
            "proxy_get_records",
            "proxy_get_metrics",
            "proxy_clear_records",
            "proxy_export_ca",
        ):
            is_error, payload = call_tool(server, name)
            self.assertTrue(is_error, name)
            self.assertIn("call proxy_start first", payload["error"])

    def test_records_filtering_limit_and_spool(self):
        server, created = make_server()
        call_tool(server, "proxy_start", {"target": IN_SCOPE})
        interceptor = created[0]
        interceptor.add_record(status=200, blocked=False)
        interceptor.add_record(status=403, blocked=True)
        interceptor.add_record(status=200, blocked=False)

        _, payload = call_tool(server, "proxy_get_records")
        self.assertEqual(payload["total_in_memory"], 3)
        self.assertEqual(payload["returned"], 3)
        self.assertNotIn("spooled_records", payload)

        _, payload = call_tool(server, "proxy_get_records", {"limit": 1})
        self.assertEqual(payload["returned"], 1)

        _, payload = call_tool(server, "proxy_get_records", {"only_blocked": True})
        self.assertEqual(payload["returned"], 1)
        self.assertEqual(payload["records"][0]["status_code"], 403)

        _, payload = call_tool(
            server, "proxy_get_records", {"include_spooled": True, "only_blocked": True}
        )
        self.assertEqual(payload["spooled_returned"], 1)
        _, payload = call_tool(server, "proxy_get_records", {"include_spooled": True})
        self.assertEqual(payload["spooled_returned"], 1)

    def test_records_reject_out_of_range_limit(self):
        server, created = make_server()
        call_tool(server, "proxy_start", {"target": IN_SCOPE})
        is_error, payload = call_tool(server, "proxy_get_records", {"limit": 9999})
        self.assertTrue(is_error)
        self.assertIn("must be <= 500", payload["error"])

    def test_metrics_clear_and_export(self):
        server, created = make_server()
        call_tool(server, "proxy_start", {"target": IN_SCOPE})
        created[0].add_record()

        _, metrics = call_tool(server, "proxy_get_metrics")
        self.assertEqual(metrics["total_records"], 1)
        self.assertTrue(metrics["running"])
        self.assertEqual(metrics["target"], IN_SCOPE)

        _, cleared = call_tool(server, "proxy_clear_records")
        self.assertEqual(cleared["cleared"], 1)
        self.assertTrue(created[0].cleared)

        _, exported = call_tool(server, "proxy_export_ca", {"export_dir": "ca"})
        self.assertEqual(
            exported["exported"]["ca_cert"],
            os.path.join(server._storage.root(), "ca", "evilwaf-ca.crt"),
        )
        self.assertIn("Trust the CA", exported["hint"])
        _, exported = call_tool(server, "proxy_export_ca")
        self.assertIn("/tmp/evilwaf-ca.crt", exported["exported"]["ca_cert"])

    def test_metrics_tolerates_empty_metrics(self):
        server, created = make_server()
        call_tool(server, "proxy_start", {"target": IN_SCOPE})
        created[0].get_metrics = lambda: None
        _, metrics = call_tool(server, "proxy_get_metrics")
        self.assertEqual(metrics["target"], IN_SCOPE)

    def test_export_ca_tolerates_empty_result(self):
        server, created = make_server()
        call_tool(server, "proxy_start", {"target": IN_SCOPE})
        created[0].export_ca_certificates = lambda export_dir=None: None
        _, exported = call_tool(server, "proxy_export_ca")
        self.assertEqual(exported["exported"], {})

    def test_stop_reports_previous_state(self):
        server, created = make_server()
        call_tool(server, "proxy_start", {"target": IN_SCOPE})
        _, payload = call_tool(server, "proxy_stop")
        self.assertTrue(payload["stopped"])
        self.assertTrue(payload["was_running"])
        self.assertEqual(payload["target"], IN_SCOPE)
        self.assertTrue(created[0].stopped)

    def test_real_interceptor_factory_is_used_by_default(self):
        server = ms.EvilWAFMCPServer(scope=TargetScope([IN_SCOPE]))
        with mock.patch("evilwaf.core.interceptor.create_interceptor") as factory:
            factory.return_value = FakeInterceptor(
                listen_host="127.0.0.1", listen_port=1
            )
            is_error, payload = call_tool(server, "proxy_start", {"target": IN_SCOPE})
        self.assertFalse(is_error)
        self.assertTrue(payload["started"])
        factory.assert_called_once()


class WAFToolTest(unittest.TestCase):
    def _fake_requests(
        self, status=403, headers=None, body="blocked", raise_exc=None, cookies=None
    ):
        module = types.ModuleType("requests")

        class RequestException(Exception):
            pass

        module.RequestException = RequestException

        class Raw:
            def __init__(self, data):
                self._data = data.encode() if isinstance(data, str) else data
                self.asked = None

            def read(self, amt=None, decode_content=False):
                self.asked = amt
                if isinstance(body, Exception):
                    raise body
                return self._data[:amt]

        class Resp:
            def __init__(self):
                self.status_code = status
                self.headers = headers or {"Server": "cloudflare", "CF-RAY": "abc"}
                self.raw = Raw(body)
                self.encoding = None
                self.closed = False
                self.cookies = {"__cfduid": "x"} if cookies is None else cookies

            def close(self):
                self.closed = True

        module.last = []

        def get(url, timeout=None, allow_redirects=None, **_kw):
            if raise_exc:
                raise RequestException(raise_exc)
            module.stream = _kw.get("stream")
            resp = Resp()
            module.last.append(resp)
            return resp

        module.get = get
        return module, RequestException

    def test_detect_reports_findings(self):
        server, _ = make_server()
        module, _ = self._fake_requests()
        with mock.patch.dict(sys.modules, {"requests": module}), mock.patch(
            "evilwaf.core.mcp_server.pinned_session",
            lambda policy, _m=module: types.SimpleNamespace(get=_m.get),
        ):
            is_error, payload = call_tool(server, "waf_detect", {"target": IN_SCOPE})
        self.assertFalse(is_error)
        self.assertEqual(payload["url"], f"https://{IN_SCOPE}")
        self.assertEqual(payload["status_code"], 403)
        self.assertGreater(payload["signature_count"], 0)
        self.assertIsInstance(payload["wafs_detected"], list)

    def test_detect_keeps_explicit_scheme(self):
        server, _ = make_server()
        module, _ = self._fake_requests(
            status=200, headers={"Content-Type": "text/html"}, body="ok", cookies={}
        )
        with mock.patch.dict(sys.modules, {"requests": module}), mock.patch(
            "evilwaf.core.mcp_server.pinned_session",
            lambda policy, _m=module: types.SimpleNamespace(get=_m.get),
        ):
            _, payload = call_tool(
                server, "waf_detect", {"target": f"http://{IN_SCOPE}/login"}
            )
        self.assertEqual(payload["url"], f"http://{IN_SCOPE}/login")
        self.assertIsNone(payload["waf_summary"])

    def test_detect_surfaces_request_failure(self):
        server, _ = make_server()
        module, _ = self._fake_requests(raise_exc="connection refused")
        with mock.patch.dict(sys.modules, {"requests": module}), mock.patch(
            "evilwaf.core.mcp_server.pinned_session",
            lambda policy, _m=module: types.SimpleNamespace(get=_m.get),
        ):
            is_error, payload = call_tool(server, "waf_detect", {"target": IN_SCOPE})
        self.assertTrue(is_error)
        self.assertIn("failed", payload["error"])
        self.assertNotIn("connection refused", payload["error"])

    def test_detect_streams_and_caps_the_body(self):
        server, _ = make_server()
        big = "A" * (ms.WAF_DETECT_MAX_BYTES + 500)
        module, _ = self._fake_requests(status=200, headers={}, body=big, cookies={})
        with mock.patch.dict(sys.modules, {"requests": module}), mock.patch(
            "evilwaf.core.mcp_server.pinned_session",
            lambda policy, _m=module: types.SimpleNamespace(get=_m.get),
        ):
            is_error, payload = call_tool(server, "waf_detect", {"target": IN_SCOPE})
        self.assertFalse(is_error)
        self.assertTrue(module.stream)
        self.assertEqual(module.last[0].raw.asked, ms.WAF_DETECT_MAX_BYTES + 1)
        self.assertTrue(payload["body_truncated"])
        self.assertTrue(module.last[0].closed)

    def test_detect_survives_a_bogus_server_charset(self):
        server, _ = make_server()
        module, _ = self._fake_requests(status=200, headers={}, body="hello", cookies={})
        real_get = module.get

        def get(*args, **kwargs):
            resp = real_get(*args, **kwargs)
            resp.encoding = "not-a-charset"
            return resp

        module.get = get
        with mock.patch.dict(sys.modules, {"requests": module}), mock.patch(
            "evilwaf.core.mcp_server.pinned_session",
            lambda policy, _m=module: types.SimpleNamespace(get=_m.get),
        ):
            is_error, payload = call_tool(server, "waf_detect", {"target": IN_SCOPE})
        self.assertFalse(is_error)
        self.assertEqual(payload["status_code"], 200)

    def test_detect_small_body_is_not_flagged_truncated(self):
        server, _ = make_server()
        module, _ = self._fake_requests(status=200, headers={}, body="ok", cookies={})
        with mock.patch.dict(sys.modules, {"requests": module}), mock.patch(
            "evilwaf.core.mcp_server.pinned_session",
            lambda policy, _m=module: types.SimpleNamespace(get=_m.get),
        ):
            _, payload = call_tool(server, "waf_detect", {"target": IN_SCOPE})
        self.assertFalse(payload["body_truncated"])

    def test_detect_survives_a_body_read_failure(self):
        server, _ = make_server()
        module, _ = self._fake_requests(body=OSError("reset"))
        with mock.patch.dict(sys.modules, {"requests": module}), mock.patch(
            "evilwaf.core.mcp_server.pinned_session",
            lambda policy, _m=module: types.SimpleNamespace(get=_m.get),
        ):
            is_error, payload = call_tool(server, "waf_detect", {"target": IN_SCOPE})
        self.assertFalse(is_error)
        self.assertEqual(payload["status_code"], 403)
        self.assertTrue(module.last[0].closed)

    def test_detect_requires_target(self):
        server, _ = make_server()
        is_error, payload = call_tool(server, "waf_detect", {})
        self.assertTrue(is_error)
        self.assertIn("missing required argument", payload["error"])

    def test_list_signatures(self):
        server, _ = make_server()
        _, payload = call_tool(server, "waf_list_signatures")
        self.assertEqual(payload["count"], len(payload["wafs"]))
        self.assertGreater(payload["count"], 10)

        first = payload["wafs"][0]
        _, detail = call_tool(server, "waf_list_signatures", {"waf_name": first})
        self.assertEqual(detail["waf_name"], first)
        self.assertTrue(detail["info"])

        is_error, missing = call_tool(
            server, "waf_list_signatures", {"waf_name": "no-such-waf"}
        )
        self.assertTrue(is_error)
        self.assertIn("unknown WAF id", missing["error"])


class OriginToolTest(unittest.TestCase):
    def _fake_report(self):
        origin = types.SimpleNamespace(
            ip="203.0.113.10",
            source="dns_history:viewdns",
            confidence=0.85,
            verified=True,
            cert_verified=True,
            http_verified=False,
            cross_source_count=2,
            waf_vendor=types.SimpleNamespace(value="cloudflare"),
            asn="AS64496",
            org="Example Hosting",
            country="DE",
            ports=[80, 443],
            hostnames=["origin.target.test"],
            details={"sources": ["dns_history"]},
        )
        return types.SimpleNamespace(
            target=IN_SCOPE,
            origin_candidates=[origin],
            sorted_candidates=[origin],
            best_candidate=origin,
            waf_vendor=types.SimpleNamespace(value="cloudflare"),
            waf_names=["Cloudflare"],
            total_sources_checked=10,
            duration=12.3456,
            source_stats={"dns_history": 1},
            verified_ips=["203.0.113.10"],
        )

    def test_hunt_returns_ranked_candidates(self):
        server, _ = make_server()
        report = self._fake_report()
        hunter_cls = mock.Mock()
        hunter_cls.return_value = types.SimpleNamespace(
            hunt=mock.Mock(),
            scanners_done=10,
            scanners_total=10,
            live_report=report,
        )

        with (
            mock.patch("evilwaf.chemistry.origin_server_ip.OriginServerIPHunter", hunter_cls),
            mock.patch("asyncio.run", return_value=report),
        ):
            is_error, payload = call_tool(
                server,
                "origin_hunt",
                {
                    "target": f"https://{IN_SCOPE}/",
                    "verify": False,
                    "enrich": False,
                    "scanner_concurrency": 2,
                    "scanner_timeout": 30,
                    "limit": 5,
                },
            )

        self.assertFalse(is_error)
        self.assertEqual(payload["target_host"], IN_SCOPE)
        self.assertEqual(payload["duration_seconds"], 12.346)
        self.assertEqual(payload["waf_vendor"], "cloudflare")
        self.assertEqual(payload["best_candidate_ip"], "203.0.113.10")
        self.assertEqual(payload["returned_candidates"], 1)
        self.assertIn("heuristic", payload["caveat"])
        candidate = payload["candidates"][0]
        self.assertEqual(candidate["asn"], "AS64496")
        self.assertEqual(candidate["ports"], [80, 443])
        kwargs = hunter_cls.call_args.kwargs
        self.assertEqual(kwargs["domain"], IN_SCOPE)
        self.assertFalse(kwargs["verify"])
        self.assertEqual(kwargs["scanner_concurrency"], 2)
        self.assertEqual(kwargs["scanner_timeout"], 30.0)

    def test_hunt_handles_no_candidates_and_plain_enums(self):
        server, _ = make_server()
        report = types.SimpleNamespace(
            target=IN_SCOPE,
            origin_candidates=[],
            sorted_candidates=[],
            best_candidate=None,
            waf_vendor="unknown",
            waf_names=[],
            total_sources_checked=3,
            duration=1.0,
            source_stats={},
            verified_ips=[],
        )
        with (
            mock.patch("evilwaf.chemistry.origin_server_ip.OriginServerIPHunter"),
            mock.patch("asyncio.run", return_value=report),
        ):
            _, payload = call_tool(server, "origin_hunt", {"target": IN_SCOPE})
        self.assertIsNone(payload["best_candidate_ip"])
        self.assertEqual(payload["candidates"], [])
        self.assertEqual(payload["waf_vendor"], "unknown")

    def test_hunt_rejects_bad_bounds(self):
        server, _ = make_server()
        is_error, payload = call_tool(
            server, "origin_hunt", {"target": IN_SCOPE, "scanner_timeout": 1}
        )
        self.assertTrue(is_error)
        self.assertIn("must be >= 5", payload["error"])


class RotationToolTest(unittest.TestCase):
    def test_status_collects_all_layers(self):
        server, _ = make_server()
        _, payload = call_tool(server, "rotation_status")
        self.assertIn("tor", payload)
        self.assertIn("tcp", payload)
        self.assertIn("tls", payload)

    def test_status_reports_unavailable_layers(self):
        server, _ = make_server()
        with (
            mock.patch(
                "evilwaf.chemistry.tor_rotator.TorRotator", side_effect=RuntimeError("no tor")
            ),
            mock.patch(
                "evilwaf.chemistry.tcp_options.TCPOptionsManipulator",
                side_effect=RuntimeError("no scapy"),
            ),
            mock.patch(
                "evilwaf.chemistry.tls_rotator.TLSFingerprinter",
                side_effect=RuntimeError("no tls"),
            ),
        ):
            _, payload = call_tool(server, "rotation_status")
        for layer, msg in (("tor", "no tor"), ("tcp", "no scapy"), ("tls", "no tls")):
            self.assertFalse(payload[layer]["available"])
            self.assertEqual(payload[layer]["error"], "internal error")
            self.assertIn("correlation_id", payload[layer])
            self.assertNotIn(msg, json.dumps(payload[layer]))

    def test_rotate_requires_known_layer(self):
        server, _ = make_server()
        is_error, payload = call_tool(server, "rotation_rotate", {"layer": "quantum"})
        self.assertTrue(is_error)
        self.assertIn("must be one of", payload["error"])

    def test_rotate_tor(self):
        server, _ = make_server()
        fake = mock.Mock()
        fake.rotate_circuit.return_value = True
        fake.get_stats.return_value = {"rotations": 1}
        with mock.patch("evilwaf.chemistry.tor_rotator.TorRotator", return_value=fake):
            _, payload = call_tool(server, "rotation_rotate", {"layer": "tor"})
        self.assertTrue(payload["rotated"])
        self.assertEqual(payload["stats"], {"rotations": 1})

    def test_rotate_tor_with_verification(self):
        server, _ = make_server()
        fake = mock.Mock()
        fake.rotate_and_verify.return_value = (True, "198.51.100.7")
        fake.get_stats.return_value = {}
        with mock.patch("evilwaf.chemistry.tor_rotator.TorRotator", return_value=fake):
            _, payload = call_tool(
                server, "rotation_rotate", {"layer": "tor", "verify": True}
            )
        self.assertEqual(payload["exit_ip"], "198.51.100.7")
        fake.rotate_and_verify.assert_called_once()

    def test_rotate_tcp_next_and_named(self):
        server, _ = make_server()
        fake = mock.Mock()
        fake.rotate.return_value = {"name": "chrome"}
        fake.get_profile.return_value = {"name": "firefox"}
        with mock.patch(
            "evilwaf.chemistry.tcp_options.TCPOptionsManipulator", return_value=fake
        ):
            _, payload = call_tool(server, "rotation_rotate", {"layer": "tcp"})
            self.assertEqual(payload["profile"], {"name": "chrome"})
            _, payload = call_tool(
                server, "rotation_rotate", {"layer": "tcp", "profile": "firefox"}
            )
            self.assertEqual(payload["profile"], {"name": "firefox"})

    def test_rotate_tcp_tolerates_empty_profile(self):
        server, _ = make_server()
        fake = mock.Mock()
        fake.rotate.return_value = None
        with mock.patch(
            "evilwaf.chemistry.tcp_options.TCPOptionsManipulator", return_value=fake
        ):
            _, payload = call_tool(server, "rotation_rotate", {"layer": "tcp"})
        self.assertEqual(payload["profile"], {})

    def test_rotate_tls_next_and_named(self):
        server, _ = make_server()
        fake = mock.Mock()
        fake.rotate.return_value = (object(), "chrome_120")
        fake.get_session.return_value = (object(), "safari_17")
        with mock.patch("evilwaf.chemistry.tls_rotator.TLSFingerprinter", return_value=fake):
            _, payload = call_tool(server, "rotation_rotate", {"layer": "tls"})
            self.assertEqual(payload["profile"], "chrome_120")
            _, payload = call_tool(
                server, "rotation_rotate", {"layer": "tls", "profile": "safari_17"}
            )
            self.assertEqual(payload["profile"], "safari_17")
            fake.get_session.assert_called_once_with("safari_17")


class ResultEncodingTest(unittest.TestCase):
    def test_tool_result_shapes(self):
        result = ms._tool_result({"a": 1})
        self.assertEqual(result["structuredContent"], {"a": 1})
        self.assertEqual(json.loads(result["content"][0]["text"]), {"a": 1})
        self.assertNotIn("isError", result)

        err = ms._tool_result({"error": "x"}, is_error=True)
        self.assertTrue(err["isError"])

        listed = ms._tool_result([1, 2])
        self.assertNotIn("structuredContent", listed)
        self.assertEqual(json.loads(listed["content"][0]["text"]), [1, 2])

    def test_tool_result_serializes_unjsonable_values(self):
        result = ms._tool_result({"obj": object()})
        self.assertIn("object object", result["content"][0]["text"])

    def test_error_response_shape(self):
        err = ms._error_response(3, ms.INTERNAL_ERROR, "bad")
        self.assertEqual(
            err,
            {
                "jsonrpc": "2.0",
                "id": 3,
                "error": {"code": ms.INTERNAL_ERROR, "message": "bad"},
            },
        )


class StdioTransportTest(unittest.TestCase):
    def test_serve_handles_requests_notifications_and_blank_lines(self):
        server, _ = make_server()
        stdin = io.StringIO(
            '{"jsonrpc":"2.0","id":1,"method":"ping"}\n'
            "\n"
            '{"jsonrpc":"2.0","method":"notifications/initialized"}\n'
            '{"jsonrpc":"2.0","id":2,"method":"tools/call",'
            '"params":{"name":"scope_describe","arguments":{}}}\n'
        )
        stdout = io.StringIO()
        self.assertEqual(ms.serve(stdin=stdin, stdout=stdout, server=server), 0)
        lines = [json.loads(x) for x in stdout.getvalue().strip().splitlines()]
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[0]["id"], 1)
        self.assertEqual(lines[1]["id"], 2)

    def test_serve_reports_parse_errors_without_dying(self):
        server, _ = make_server()
        stdin = io.StringIO('{bad json\n{"jsonrpc":"2.0","id":5,"method":"ping"}\n')
        stdout = io.StringIO()
        ms.serve(stdin=stdin, stdout=stdout, server=server)
        lines = [json.loads(x) for x in stdout.getvalue().strip().splitlines()]
        self.assertEqual(lines[0]["error"]["code"], ms.PARSE_ERROR)
        self.assertEqual(lines[1]["id"], 5)

    def test_serve_defaults_to_process_stdio(self):
        server, _ = make_server()
        stdin = io.StringIO('{"jsonrpc":"2.0","id":1,"method":"ping"}\n')
        stdout = io.StringIO()
        with (
            mock.patch.object(ms.sys, "stdin", stdin),
            mock.patch.object(ms.sys, "stdout", stdout),
        ):
            ms.serve(server=server)
        self.assertEqual(json.loads(stdout.getvalue())["id"], 1)

    def test_serve_builds_default_server_from_env(self):
        stdin = io.StringIO('{"jsonrpc":"2.0","id":1,"method":"ping"}\n')
        stdout = io.StringIO()
        with mock.patch.dict(os.environ, {SCOPE_ENV_VAR: IN_SCOPE}, clear=False):
            ms.serve(stdin=stdin, stdout=stdout)
        self.assertEqual(json.loads(stdout.getvalue())["id"], 1)


class MainTest(unittest.TestCase):
    def test_main_warns_when_scope_missing(self):
        stderr = io.StringIO()
        with (
            mock.patch.dict(os.environ, {SCOPE_ENV_VAR: ""}, clear=True),
            mock.patch.object(ms.sys, "stderr", stderr),
            mock.patch.object(ms, "serve", return_value=0) as serve,
        ):
            self.assertEqual(ms.main([]), 0)
        self.assertIn("no authorization scope configured", stderr.getvalue())
        serve.assert_called_once()

    def test_main_is_quiet_when_scope_present(self):
        stderr = io.StringIO()
        with (
            mock.patch.dict(os.environ, {SCOPE_ENV_VAR: IN_SCOPE}, clear=True),
            mock.patch.object(ms.sys, "stderr", stderr),
            mock.patch.object(ms, "serve", return_value=0),
        ):
            self.assertEqual(ms.main([]), 0)
        self.assertEqual(stderr.getvalue(), "")

    def test_main_reports_unreadable_scope_file(self):
        stderr = io.StringIO()
        with (
            mock.patch.dict(
                os.environ,
                {"EVILWAF_MCP_SCOPE_FILE": "/nonexistent/scope.txt"},
                clear=True,
            ),
            mock.patch.object(ms.sys, "stderr", stderr),
        ):
            self.assertEqual(ms.main([]), 2)
        self.assertIn("cannot read scope file", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()


def call_method(server, method, params=None, msg_id=1):
    """Call a non-tool JSON-RPC method and return (error, result)."""
    response = server.handle_message(
        {"jsonrpc": "2.0", "id": msg_id, "method": method, "params": params or {}}
    )
    if "error" in response:
        return response["error"], None
    return None, response["result"]


def read_resource(server, uri):
    err, result = call_method(server, "resources/read", {"uri": uri})
    if err is not None:
        return err, None
    return None, result["contents"][0]


class CapabilityAdvertisementTest(unittest.TestCase):
    def test_resources_and_prompts_are_advertised(self):
        server, _ = make_server()
        _err, result = call_method(
            server, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {}}
        )
        caps = result["capabilities"]
        # A client that does not see the capability will never call the
        # methods, so advertising is part of the feature, not decoration.
        self.assertIn("resources", caps)
        self.assertIn("prompts", caps)
        self.assertFalse(caps["resources"]["subscribe"])


class ResourceListingTest(unittest.TestCase):
    def test_scope_is_listed_without_a_proxy_session(self):
        server, _ = make_server()
        _err, result = call_method(server, "resources/list")
        uris = [r["uri"] for r in result["resources"]]
        self.assertEqual(uris, [ms.EvilWAFMCPServer.SCOPE_URI])

    def test_listing_grows_with_captured_records(self):
        server, created = make_server()
        call_tool(server, "proxy_start", {"target": f"http://{IN_SCOPE}/"})
        created[0].add_record()
        created[0].add_record(status=403, blocked=True)
        _err, result = call_method(server, "resources/list")
        uris = [r["uri"] for r in result["resources"]]
        self.assertEqual(
            uris,
            [
                ms.EvilWAFMCPServer.SCOPE_URI,
                ms.EvilWAFMCPServer.CA_URI,
                "evilwaf://records/0",
                "evilwaf://records/1",
            ],
        )

    def test_every_listed_resource_declares_a_mime_type(self):
        server, created = make_server()
        call_tool(server, "proxy_start", {"target": f"http://{IN_SCOPE}/"})
        created[0].add_record()
        _err, result = call_method(server, "resources/list")
        for entry in result["resources"]:
            with self.subTest(uri=entry["uri"]):
                self.assertTrue(entry["mimeType"])
                self.assertTrue(entry["description"])

    def test_templates_are_listed(self):
        server, _ = make_server()
        _err, result = call_method(server, "resources/templates/list")
        templates = [r["uriTemplate"] for r in result["resourceTemplates"]]
        self.assertIn("evilwaf://records/{index}", templates)
        self.assertIn("evilwaf://spool/{limit}", templates)


class ResourceReadTest(unittest.TestCase):
    def test_scope_resource_matches_the_tool(self):
        server, _ = make_server()
        _err, content = read_resource(server, ms.EvilWAFMCPServer.SCOPE_URI)
        self.assertEqual(content["mimeType"], "application/json")
        payload = json.loads(content["text"])
        self.assertEqual(payload["scope_entries"], [IN_SCOPE, "10.0.0.0/8"])
        self.assertTrue(payload["scope_configured"])

    def test_scope_resource_is_readable_with_no_scope_configured(self):
        # The scope resource must work precisely when nothing is configured,
        # since that is the condition a client needs to discover.
        server = ms.EvilWAFMCPServer()
        _err, content = read_resource(server, ms.EvilWAFMCPServer.SCOPE_URI)
        payload = json.loads(content["text"])
        self.assertFalse(payload["scope_configured"])
        self.assertIn("notice", payload)

    def test_record_resource_returns_one_record(self):
        server, created = make_server()
        call_tool(server, "proxy_start", {"target": f"http://{IN_SCOPE}/"})
        created[0].add_record(status=200)
        created[0].add_record(status=403, blocked=True)
        _err, content = read_resource(server, "evilwaf://records/1")
        payload = json.loads(content["text"])
        self.assertEqual(payload["status_code"], 403)
        self.assertTrue(payload["blocked"])

    def test_ca_resource_returns_pem(self):
        server, created = make_server()
        call_tool(server, "proxy_start", {"target": f"http://{IN_SCOPE}/"})
        with tempfile.TemporaryDirectory() as d:
            pem = os.path.join(d, "ca.pem")
            with open(pem, "w", encoding="utf-8") as fh:
                fh.write("-----BEGIN CERTIFICATE-----\nxyz\n")
            created[0].export_ca_certificates = lambda export_dir=None: {"ca_cert": pem}
            _err, content = read_resource(server, ms.EvilWAFMCPServer.CA_URI)
        self.assertEqual(content["mimeType"], "application/x-pem-file")
        self.assertIn("BEGIN CERTIFICATE", content["text"])

    def test_ca_resource_reports_an_unreadable_path(self):
        server, created = make_server()
        call_tool(server, "proxy_start", {"target": f"http://{IN_SCOPE}/"})
        created[0].export_ca_certificates = lambda export_dir=None: {
            "ca_cert": "/nonexistent/ca.pem"
        }
        err, _ = read_resource(server, ms.EvilWAFMCPServer.CA_URI)
        self.assertIn("cannot read the CA certificate", err["message"])
        self.assertNotIn("/nonexistent", err["message"])

    def test_ca_resource_when_no_path_is_exported(self):
        server, created = make_server()
        call_tool(server, "proxy_start", {"target": f"http://{IN_SCOPE}/"})
        created[0].export_ca_certificates = lambda export_dir=None: {}
        err, _ = read_resource(server, ms.EvilWAFMCPServer.CA_URI)
        self.assertIn("exported no CA certificate path", err["message"])

    def test_ca_resource_falls_back_to_any_pem_value(self):
        server, created = make_server()
        call_tool(server, "proxy_start", {"target": f"http://{IN_SCOPE}/"})
        with tempfile.TemporaryDirectory() as d:
            pem = os.path.join(d, "other.pem")
            with open(pem, "w", encoding="utf-8") as fh:
                fh.write("-----BEGIN CERTIFICATE-----\nfallback\n")
            created[0].export_ca_certificates = lambda export_dir=None: {"zz": pem}
            _err, content = read_resource(server, ms.EvilWAFMCPServer.CA_URI)
        self.assertIn("fallback", content["text"])

    def test_spool_resource_reads_back_archived_records(self):
        server, _created = make_server()
        call_tool(server, "proxy_start", {"target": f"http://{IN_SCOPE}/"})
        # FakeInterceptor's spool row is for spooled.test, which is outside
        # the scope, so widen it rather than weakening the check under test.
        server._scope = TargetScope([IN_SCOPE, "spooled.test"])
        _err, content = read_resource(server, "evilwaf://spool/5")
        payload = json.loads(content["text"])
        self.assertEqual(payload["returned"], 1)
        self.assertTrue(payload["records"][0]["blocked"])


class ResourceErrorTest(unittest.TestCase):
    def test_unknown_uri(self):
        server, _ = make_server()
        err, _ = read_resource(server, "evilwaf://nope")
        self.assertIn("unknown resource uri", err["message"])

    def test_missing_uri(self):
        server, _ = make_server()
        err, _ = call_method(server, "resources/read", {})
        self.assertIn("requires a string 'uri'", err["message"])

    def test_non_string_uri(self):
        server, _ = make_server()
        err, _ = call_method(server, "resources/read", {"uri": 5})
        self.assertIn("requires a string 'uri'", err["message"])

    def test_record_read_without_a_proxy_session(self):
        server, _ = make_server()
        err, _ = read_resource(server, "evilwaf://records/0")
        self.assertIn("no proxy session", err["message"])

    def test_record_index_out_of_range(self):
        server, created = make_server()
        call_tool(server, "proxy_start", {"target": f"http://{IN_SCOPE}/"})
        created[0].add_record()
        err, _ = read_resource(server, "evilwaf://records/9")
        self.assertIn("no record at index 9", err["message"])

    def test_negative_record_index(self):
        server, created = make_server()
        call_tool(server, "proxy_start", {"target": f"http://{IN_SCOPE}/"})
        created[0].add_record()
        err, _ = read_resource(server, "evilwaf://records/-1")
        self.assertIn("no record at index -1", err["message"])

    def test_non_integer_record_index(self):
        server, _ = make_server()
        err, _ = read_resource(server, "evilwaf://records/abc")
        self.assertIn("must be an integer", err["message"])

    def test_non_integer_spool_limit(self):
        server, _ = make_server()
        err, _ = read_resource(server, "evilwaf://spool/abc")
        self.assertIn("must be an integer", err["message"])

    def test_spool_limit_bounds(self):
        server, _ = make_server()
        for bad in ("0", "501"):
            with self.subTest(limit=bad):
                err, _ = read_resource(server, f"evilwaf://spool/{bad}")
                self.assertIn("between 1 and 500", err["message"])


class ResourceScopeEnforcementTest(unittest.TestCase):
    """Resource reads apply the same scope rule as tools (issue #47)."""

    def test_record_for_a_now_out_of_scope_host_is_refused(self):
        server, created = make_server()
        call_tool(server, "proxy_start", {"target": f"http://{IN_SCOPE}/"})
        created[0].add_record(host=IN_SCOPE)
        # Narrowing the scope after capture must not leave stale records
        # readable: the record was in scope when collected, not now.
        server._scope = TargetScope(["other.test"])
        err, _ = read_resource(server, "evilwaf://records/0")
        self.assertIn("authorization scope refused", err["message"])

    def test_spool_rows_are_scope_checked(self):
        server, _ = make_server()
        call_tool(server, "proxy_start", {"target": f"http://{IN_SCOPE}/"})
        # The fake's spool row is for spooled.test, outside the scope.
        err, _ = read_resource(server, "evilwaf://spool/5")
        self.assertIn("authorization scope refused", err["message"])

    def test_record_without_a_host_is_not_refused(self):
        server, created = make_server()
        call_tool(server, "proxy_start", {"target": f"http://{IN_SCOPE}/"})
        created[0].add_record(host="")
        _err, content = read_resource(server, "evilwaf://records/0")
        self.assertIsNotNone(content)


class PromptTest(unittest.TestCase):
    def test_prompts_are_listed_with_arguments(self):
        server, _ = make_server()
        _err, result = call_method(server, "prompts/list")
        names = [p["name"] for p in result["prompts"]]
        self.assertEqual(
            names,
            ["waf_bypass_assessment", "origin_discovery", "rate_limit_evasion"],
        )
        for prompt in result["prompts"]:
            with self.subTest(prompt=prompt["name"]):
                self.assertTrue(prompt["description"])
                self.assertEqual(prompt["arguments"][0]["name"], "target")
                self.assertTrue(prompt["arguments"][0]["required"])

    def test_every_prompt_opens_with_the_scope(self):
        # The point of the preamble: scope is in context before any tool runs.
        server, _ = make_server()
        for name in ("waf_bypass_assessment", "origin_discovery", "rate_limit_evasion"):
            with self.subTest(prompt=name):
                _err, result = call_method(
                    server,
                    "prompts/get",
                    {"name": name, "arguments": {"target": IN_SCOPE}},
                )
                text = result["messages"][0]["content"]["text"]
                self.assertTrue(text.startswith("AUTHORIZATION:"))
                self.assertIn(IN_SCOPE, text)

    def test_prompt_preamble_when_no_scope_is_configured(self):
        server = ms.EvilWAFMCPServer()
        _err, result = call_method(
            server,
            "prompts/get",
            {"name": "origin_discovery", "arguments": {"target": IN_SCOPE}},
        )
        text = result["messages"][0]["content"]["text"]
        self.assertIn("no scope is configured", text)
        self.assertIn("Do not attempt to work around this", text)

    def test_prompt_body_interpolates_the_target(self):
        server, _ = make_server()
        _err, result = call_method(
            server,
            "prompts/get",
            {
                "name": "waf_bypass_assessment",
                "arguments": {"target": "app.target.test"},
            },
        )
        text = result["messages"][0]["content"]["text"]
        self.assertIn("target=app.target.test", text)
        self.assertNotIn("{target}", text)

    def test_unknown_prompt(self):
        server, _ = make_server()
        err, _ = call_method(server, "prompts/get", {"name": "nope"})
        self.assertIn("unknown prompt", err["message"])

    def test_prompt_name_must_be_a_string(self):
        server, _ = make_server()
        err, _ = call_method(server, "prompts/get", {"name": 5})
        self.assertIn("requires a string 'name'", err["message"])

    def test_prompt_requires_a_target(self):
        server, _ = make_server()
        err, _ = call_method(server, "prompts/get", {"name": "origin_discovery"})
        self.assertIn("requires a string 'target'", err["message"])

    def test_prompt_arguments_must_be_an_object(self):
        server, _ = make_server()
        # A non-empty non-dict: `[] or {}` would coerce to {} and fall
        # through to the missing-target branch instead.
        err, _ = call_method(
            server, "prompts/get", {"name": "origin_discovery", "arguments": [1]}
        )
        self.assertIn("must be an object", err["message"])


class ConcurrentSessionTest(unittest.TestCase):
    """Multiple proxies keyed by session_id (issue #48)."""

    def _start(self, server, target=IN_SCOPE):
        is_error, payload = call_tool(
            server, "proxy_start", {"target": target, "listen_port": 0}
        )
        self.assertFalse(is_error, payload)
        return payload["session_id"]

    def test_sessions_keep_separate_records_and_metrics(self):
        server, created = make_server()
        a = self._start(server)
        b = self._start(server)
        created[0].add_record(status=200)
        created[1].add_record(status=403, blocked=True)
        created[1].add_record(status=403, blocked=True)

        _, ra = call_tool(server, "proxy_get_records", {"session_id": a})
        _, rb = call_tool(server, "proxy_get_records", {"session_id": b})
        self.assertEqual(ra["returned"], 1)
        self.assertEqual(rb["returned"], 2)

        _, ma = call_tool(server, "proxy_get_metrics", {"session_id": a})
        _, mb = call_tool(server, "proxy_get_metrics", {"session_id": b})
        self.assertEqual(ma["session_id"], a)
        self.assertEqual(mb["session_id"], b)
        self.assertEqual(ma["total_records"], 1)
        self.assertEqual(mb["total_records"], 2)

    def test_session_id_is_optional_while_only_one_is_open(self):
        # This is what keeps existing single-session registrations working.
        server, created = make_server()
        self._start(server)
        created[0].add_record()
        for name in (
            "proxy_status",
            "proxy_get_records",
            "proxy_get_metrics",
            "proxy_export_ca",
        ):
            with self.subTest(tool=name):
                is_error, _ = call_tool(server, name)
                self.assertFalse(is_error)

    def test_ambiguous_calls_error_instead_of_guessing(self):
        server, _ = make_server()
        self._start(server)
        self._start(server)
        for name in (
            "proxy_status",
            "proxy_get_records",
            "proxy_get_metrics",
            "proxy_clear_records",
            "proxy_export_ca",
            "proxy_stop",
        ):
            with self.subTest(tool=name):
                is_error, payload = call_tool(server, name)
                self.assertTrue(is_error)
                self.assertIn("2 proxy sessions are open", payload["error"])

    def test_unknown_session_id_lists_the_open_ones(self):
        server, _ = make_server()
        sid = self._start(server)
        is_error, payload = call_tool(
            server, "proxy_get_records", {"session_id": "nope"}
        )
        self.assertTrue(is_error)
        self.assertIn("unknown session_id 'nope'", payload["error"])
        self.assertIn(sid, payload["error"])

    def test_list_sessions(self):
        server, _ = make_server()
        a = self._start(server)
        b = self._start(server)
        _, payload = call_tool(server, "proxy_list_sessions")
        self.assertEqual(payload["count"], 2)
        self.assertEqual(payload["max_sessions"], ms.MAX_SESSIONS)
        ids = [s["session_id"] for s in payload["sessions"]]
        self.assertEqual(ids, [a, b])
        for entry in payload["sessions"]:
            with self.subTest(session=entry["session_id"]):
                self.assertTrue(entry["running"])
                self.assertTrue(entry["listen_address"])
                self.assertGreaterEqual(entry["uptime_seconds"], 0)

    def test_session_cap_is_enforced(self):
        server, _ = make_server()
        for _ in range(ms.MAX_SESSIONS):
            self._start(server)
        is_error, payload = call_tool(
            server, "proxy_start", {"target": IN_SCOPE, "listen_port": 0}
        )
        self.assertTrue(is_error)
        self.assertIn("session cap reached", payload["error"])
        self.assertIn(f"{ms.MAX_SESSIONS} proxies", payload["error"])

    def test_explicit_port_clash_is_refused(self):
        server, _ = make_server()
        call_tool(server, "proxy_start", {"target": IN_SCOPE, "listen_port": 9999})
        is_error, payload = call_tool(
            server, "proxy_start", {"target": IN_SCOPE, "listen_port": 9999}
        )
        self.assertTrue(is_error)
        self.assertIn("already used by session", payload["error"])
        self.assertIn("listen_port 0", payload["error"])

    def test_stopping_one_session_leaves_the_other(self):
        server, created = make_server()
        a = self._start(server)
        b = self._start(server)
        _, payload = call_tool(server, "proxy_stop", {"session_id": a})
        self.assertTrue(payload["stopped"])
        self.assertEqual(payload["remaining_sessions"], 1)
        self.assertTrue(created[0].stopped)
        self.assertFalse(created[1].stopped)
        # The survivor is now unambiguous again.
        _, status = call_tool(server, "proxy_status")
        self.assertEqual(status["session_id"], b)

    def test_stop_all(self):
        server, created = make_server()
        self._start(server)
        self._start(server)
        _, payload = call_tool(server, "proxy_stop", {"all": True})
        self.assertEqual(payload["stopped"], 2)
        self.assertTrue(all(c.stopped for c in created))
        _, listed = call_tool(server, "proxy_list_sessions")
        self.assertEqual(listed["count"], 0)

    def test_close_stops_every_session(self):
        # Without this, a disconnecting client leaves listeners bound.
        server, created = make_server()
        self._start(server)
        self._start(server)
        result = server.close()
        self.assertEqual(result["stopped"], 2)
        self.assertTrue(all(c.stopped for c in created))

    def test_serve_closes_sessions_at_eof(self):
        server, created = make_server()
        self._start(server)
        ms.serve(stdin=io.StringIO(""), stdout=io.StringIO(), server=server)
        self.assertTrue(created[0].stopped)

    def test_dead_sessions_are_reaped_so_the_cap_reflects_reality(self):
        server, created = make_server()
        for _ in range(ms.MAX_SESSIONS):
            self._start(server)
        # A listener that died must not keep occupying a cap slot.
        created[0].started = False
        is_error, payload = call_tool(
            server, "proxy_start", {"target": IN_SCOPE, "listen_port": 0}
        )
        self.assertFalse(is_error, payload)

    def test_stop_with_no_sessions_reports_cleanly(self):
        server, _ = make_server()
        _, payload = call_tool(server, "proxy_stop")
        self.assertFalse(payload["stopped"])
        self.assertIn("no proxy session", payload["reason"])

    def test_stop_all_with_no_sessions(self):
        server, _ = make_server()
        _, payload = call_tool(server, "proxy_stop", {"all": True})
        self.assertEqual(payload["stopped"], 0)


class SessionScopedResourceTest(unittest.TestCase):
    """Resource URIs name their session when several are open (issue #48)."""

    def _start(self, server):
        _, payload = call_tool(
            server, "proxy_start", {"target": IN_SCOPE, "listen_port": 0}
        )
        return payload["session_id"]

    def test_short_uris_are_listed_for_a_single_session(self):
        server, created = make_server()
        self._start(server)
        created[0].add_record()
        _err, result = call_method(server, "resources/list")
        uris = [r["uri"] for r in result["resources"]]
        self.assertIn("evilwaf://records/0", uris)
        self.assertIn("evilwaf://ca/certificate", uris)

    def test_listing_qualifies_uris_once_several_sessions_exist(self):
        server, created = make_server()
        a = self._start(server)
        b = self._start(server)
        created[0].add_record()
        created[1].add_record()
        _err, result = call_method(server, "resources/list")
        uris = [r["uri"] for r in result["resources"]]
        self.assertIn(f"evilwaf://sessions/{a}/records/0", uris)
        self.assertIn(f"evilwaf://sessions/{b}/records/0", uris)
        # No bare record URI, which would be ambiguous.
        self.assertNotIn("evilwaf://records/0", uris)

    def test_qualified_uri_reads_the_named_session(self):
        server, created = make_server()
        a = self._start(server)
        b = self._start(server)
        created[0].add_record(status=200)
        created[1].add_record(status=403, blocked=True)
        _err, content = read_resource(server, f"evilwaf://sessions/{a}/records/0")
        self.assertEqual(json.loads(content["text"])["status_code"], 200)
        _err, content = read_resource(server, f"evilwaf://sessions/{b}/records/0")
        self.assertEqual(json.loads(content["text"])["status_code"], 403)

    def test_bare_uri_is_ambiguous_with_several_sessions(self):
        server, created = make_server()
        self._start(server)
        self._start(server)
        created[0].add_record()
        err, _ = read_resource(server, "evilwaf://records/0")
        self.assertIn("2 proxy sessions are open", err["message"])

    def test_qualified_ca_and_spool_uris(self):
        server, created = make_server()
        a = self._start(server)
        self._start(server)
        server._scope = TargetScope([IN_SCOPE, "spooled.test"])
        with tempfile.TemporaryDirectory() as d:
            pem = os.path.join(d, "ca.pem")
            with open(pem, "w", encoding="utf-8") as fh:
                fh.write("-----BEGIN CERTIFICATE-----\nq\n")
            created[0].export_ca_certificates = lambda export_dir=None: {"ca_cert": pem}
            _err, content = read_resource(
                server, f"evilwaf://sessions/{a}/ca/certificate"
            )
            self.assertIn("BEGIN CERTIFICATE", content["text"])
        _err, content = read_resource(server, f"evilwaf://sessions/{a}/spool/5")
        self.assertEqual(json.loads(content["text"])["returned"], 1)

    def test_malformed_session_uri(self):
        server, _ = make_server()
        for bad in (
            "evilwaf://sessions/",
            "evilwaf://sessions/s1",
            "evilwaf://sessions//records/0",
        ):
            with self.subTest(uri=bad):
                err, _ = read_resource(server, bad)
                self.assertIn("must look like", err["message"])

    def test_non_evilwaf_scheme_is_rejected(self):
        server, _ = make_server()
        err, _ = read_resource(server, "http://example.com/x")
        self.assertIn("unknown resource uri", err["message"])


class FakeHunter:
    """Stands in for OriginServerIPHunter over the MCP hunt surface."""

    def __init__(self, report, scanners=3, block=None, error=None):
        self._report = report
        self.scanners_total = scanners
        self.scanners_done = 0
        self._block = block
        self._error = error
        self.progress_callback = None

    @property
    def live_report(self):
        return self._report

    async def hunt(self):
        for i in range(self.scanners_total):
            self.scanners_done = i + 1
            if self.progress_callback:
                self.progress_callback(
                    {
                        "scanner": f"S{i}",
                        "outcome": "ok",
                        "results": i,
                        "completed": i + 1,
                        "total": self.scanners_total,
                    }
                )
        if self._block is not None:
            # Await rather than block: a blocking wait inside a coroutine
            # stalls the event loop, so asyncio.wait_for could never fire.
            deadline = time.time() + 5
            while not self._block.is_set() and time.time() < deadline:
                await asyncio.sleep(0.01)
        if self._error:
            raise RuntimeError(self._error)
        return self._report


def install_fake_hunter(server, report, **kw):
    """Point the server's hunter factory at a FakeHunter."""
    made = []

    def factory(host, args, **extra):
        h = FakeHunter(report, **kw)
        h.progress_callback = extra.get("progress_callback")
        made.append(h)
        return h

    server._make_hunter = factory
    return made


class HuntProgressTest(unittest.TestCase):
    """notifications/progress and partial results (issue #46)."""

    def _report(self):
        return OriginToolTest._fake_report(OriginToolTest())

    def test_sync_hunt_emits_progress_with_the_client_token(self):
        notes = []
        server, _ = make_server()
        server._notification_sink = notes.append
        install_fake_hunter(server, self._report())

        is_error, payload = call_tool(
            server, "origin_hunt", {"target": IN_SCOPE, "progressToken": "tok-1"}
        )
        self.assertFalse(is_error)
        progress = [n for n in notes if n["method"] == "notifications/progress"]
        self.assertEqual(len(progress), 3)
        self.assertEqual(progress[0]["params"]["progressToken"], "tok-1")
        self.assertEqual(progress[-1]["params"]["progress"], 3)
        self.assertEqual(progress[-1]["params"]["total"], 3)
        self.assertIn("S2: ok", progress[-1]["params"]["message"])
        self.assertEqual(payload["scanners_completed"], 3)
        self.assertFalse(payload["partial"])

    def test_progress_without_a_token_omits_it(self):
        # Spec: progressToken is echoed only when the client supplied one.
        notes = []
        server, _ = make_server()
        server._notification_sink = notes.append
        install_fake_hunter(server, self._report())
        call_tool(server, "origin_hunt", {"target": IN_SCOPE})
        self.assertNotIn("progressToken", notes[0]["params"])

    def test_no_sink_means_no_notifications_and_no_crash(self):
        server, _ = make_server()
        install_fake_hunter(server, self._report())
        is_error, payload = call_tool(server, "origin_hunt", {"target": IN_SCOPE})
        self.assertFalse(is_error)
        self.assertEqual(len(payload["progress"]), 3)

    def test_a_broken_sink_does_not_fail_the_tool(self):
        server, _ = make_server()

        def explode(_payload):
            raise OSError("client disconnected")

        server._notification_sink = explode
        install_fake_hunter(server, self._report())
        is_error, _ = call_tool(server, "origin_hunt", {"target": IN_SCOPE})
        self.assertFalse(is_error)

    def test_sync_hunt_is_complete_not_partial_by_default(self):
        server, _ = make_server()
        install_fake_hunter(server, self._report())
        _, payload = call_tool(server, "origin_hunt", {"target": IN_SCOPE})
        self.assertFalse(payload["partial"])
        self.assertNotIn("partial_reason", payload)
        # The pre-#46 fields are all still present and unchanged.
        self.assertEqual(payload["best_candidate_ip"], "203.0.113.10")
        self.assertEqual(payload["waf_vendor"], "cloudflare")
        self.assertIn("heuristic", payload["caveat"])

    def test_deadline_returns_partial_results_instead_of_raising(self):
        server, _ = make_server()
        gate = threading.Event()
        install_fake_hunter(server, self._report(), block=gate)
        try:
            is_error, payload = call_tool(
                server, "origin_hunt", {"target": IN_SCOPE, "deadline": 0.2}
            )
        finally:
            gate.set()
        # The point of #46: a hit deadline yields what was correlated, not
        # an error that discards it.
        self.assertFalse(is_error)
        self.assertTrue(payload["partial"])
        self.assertIn("deadline of 0.2s elapsed", payload["partial_reason"])
        self.assertEqual(payload["best_candidate_ip"], "203.0.113.10")
        self.assertEqual(payload["duration_seconds"], 0.2)


class AsyncHuntTest(unittest.TestCase):
    """origin_hunt_start / origin_hunt_status (issue #46)."""

    def _report(self):
        return OriginToolTest._fake_report(OriginToolTest())

    def _wait(self, server, hunt_id, state="complete", timeout=5.0):
        end = time.time() + timeout
        while time.time() < end:
            _, payload = call_tool(server, "origin_hunt_status", {"hunt_id": hunt_id})
            if payload.get("state") == state:
                return payload
            time.sleep(0.01)
        self.fail(f"hunt {hunt_id} never reached {state}: {payload}")

    def test_start_returns_immediately_then_completes(self):
        server, _ = make_server()
        install_fake_hunter(server, self._report())
        is_error, start = call_tool(server, "origin_hunt_start", {"target": IN_SCOPE})
        self.assertFalse(is_error)
        self.assertEqual(start["hunt_id"], "h1")
        self.assertEqual(start["scanners_total"], 3)
        self.assertIn("origin_hunt_status", start["hint"])

        done = self._wait(server, "h1")
        self.assertFalse(done["partial"])
        self.assertEqual(done["scanners_completed"], 3)
        self.assertEqual(done["scanners_pending"], 0)
        self.assertEqual(done["best_candidate_ip"], "203.0.113.10")
        self.assertEqual(len(done["progress"]), 3)

    def test_status_mid_run_is_marked_partial_and_still_has_candidates(self):
        server, _ = make_server()
        gate = threading.Event()
        install_fake_hunter(server, self._report(), block=gate)
        _, start = call_tool(server, "origin_hunt_start", {"target": IN_SCOPE})
        try:
            running = self._wait(server, start["hunt_id"], state="running")
            self.assertTrue(running["partial"])
            # The live report accumulates, so a mid-run read is useful.
            self.assertEqual(running["best_candidate_ip"], "203.0.113.10")
            self.assertGreaterEqual(running["elapsed_seconds"], 0)
        finally:
            gate.set()
        self._wait(server, start["hunt_id"])

    def test_a_failed_hunt_reports_its_error(self):
        server, _ = make_server()
        install_fake_hunter(server, self._report(), error="upstream exploded")
        _, start = call_tool(server, "origin_hunt_start", {"target": IN_SCOPE})
        failed = self._wait(server, start["hunt_id"], state="failed")
        # The exception message stays in the server log; the client sees the type.
        self.assertNotIn("upstream exploded", failed["error"])
        self.assertTrue(failed["error"])

    def test_unknown_hunt_id_lists_the_known_ones(self):
        server, _ = make_server()
        install_fake_hunter(server, self._report())
        _, start = call_tool(server, "origin_hunt_start", {"target": IN_SCOPE})
        is_error, payload = call_tool(server, "origin_hunt_status", {"hunt_id": "nope"})
        self.assertTrue(is_error)
        self.assertIn("unknown hunt_id 'nope'", payload["error"])
        self.assertIn(start["hunt_id"], payload["error"])

    def test_hunt_list(self):
        server, _ = make_server()
        install_fake_hunter(server, self._report())
        call_tool(server, "origin_hunt_start", {"target": IN_SCOPE})
        call_tool(server, "origin_hunt_start", {"target": IN_SCOPE})
        _, payload = call_tool(server, "origin_hunt_list")
        self.assertEqual(payload["count"], 2)
        self.assertEqual(payload["max_hunts"], ms.MAX_HUNTS)
        self.assertEqual([h["hunt_id"] for h in payload["hunts"]], ["h1", "h2"])

    def test_hunt_cap_is_enforced(self):
        server, _ = make_server()
        gate = threading.Event()
        install_fake_hunter(server, self._report(), block=gate)
        try:
            for _ in range(ms.MAX_HUNTS):
                is_error, _ = call_tool(
                    server, "origin_hunt_start", {"target": IN_SCOPE}
                )
                self.assertFalse(is_error)
            is_error, payload = call_tool(
                server, "origin_hunt_start", {"target": IN_SCOPE}
            )
            self.assertTrue(is_error)
            self.assertIn("hunt cap reached", payload["error"])
        finally:
            gate.set()

    def test_start_is_scope_checked(self):
        server, _ = make_server()
        install_fake_hunter(server, self._report())
        is_error, payload = call_tool(
            server, "origin_hunt_start", {"target": OUT_OF_SCOPE}
        )
        self.assertTrue(is_error)
        self.assertIn("authorization scope refused", payload["error"])
        _, listed = call_tool(server, "origin_hunt_list")
        self.assertEqual(listed["count"], 0)

    def test_async_progress_notifications_carry_the_hunt_id(self):
        notes = []
        server, _ = make_server()
        server._notification_sink = notes.append
        install_fake_hunter(server, self._report())
        _, start = call_tool(
            server,
            "origin_hunt_start",
            {"target": IN_SCOPE, "progressToken": "tok-9"},
        )
        self._wait(server, start["hunt_id"])
        progress = [n for n in notes if n["method"] == "notifications/progress"]
        self.assertEqual(len(progress), 3)
        self.assertEqual(progress[0]["params"]["hunt_id"], start["hunt_id"])
        self.assertEqual(progress[0]["params"]["progressToken"], "tok-9")


class ServeNotificationSinkTest(unittest.TestCase):
    def test_serve_wires_a_sink_that_serializes_writes(self):
        out = io.StringIO()
        server, _ = make_server()
        install_fake_hunter(server, OriginToolTest._fake_report(OriginToolTest()))
        request = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "origin_hunt",
                    "arguments": {"target": IN_SCOPE, "progressToken": "t"},
                },
            }
        )
        ms.serve(stdin=io.StringIO(request + "\n"), stdout=out, server=server)
        lines = [json.loads(line) for line in out.getvalue().splitlines() if line]
        methods = [line.get("method") for line in lines]
        self.assertEqual(methods.count("notifications/progress"), 3)
        # Progress precedes the response it belongs to.
        self.assertEqual(methods[-1], None)
        self.assertEqual(lines[-1]["id"], 1)

    def test_serve_does_not_replace_an_existing_sink(self):
        notes = []
        sink = notes.append
        server, _ = make_server()
        server._notification_sink = sink
        ms.serve(stdin=io.StringIO(""), stdout=io.StringIO(), server=server)
        self.assertIs(server._notification_sink, sink)


class HuntRetentionTest(unittest.TestCase):
    """The cap limits concurrency; finished hunts stay readable (issue #46)."""

    def _report(self):
        return OriginToolTest._fake_report(OriginToolTest())

    def _drain(self, server, hunt_id, timeout=5.0):
        end = time.time() + timeout
        while time.time() < end:
            _, p = call_tool(server, "origin_hunt_status", {"hunt_id": hunt_id})
            if p.get("state") != "running":
                return p
            time.sleep(0.01)
        self.fail(f"{hunt_id} never finished")

    def test_finished_hunts_do_not_consume_cap_slots(self):
        server, _ = make_server()
        install_fake_hunter(server, self._report())
        # More hunts than the cap, run to completion one after another.
        for i in range(ms.MAX_HUNTS + 2):
            is_error, start = call_tool(
                server, "origin_hunt_start", {"target": IN_SCOPE}
            )
            self.assertFalse(is_error, f"start {i} refused: {start}")
            self._drain(server, start["hunt_id"])

    def test_results_stay_readable_after_completion(self):
        server, _ = make_server()
        install_fake_hunter(server, self._report())
        _, start = call_tool(server, "origin_hunt_start", {"target": IN_SCOPE})
        self._drain(server, start["hunt_id"])
        # Read it twice: retention must not be consumed by reading.
        for _ in range(2):
            is_error, payload = call_tool(
                server, "origin_hunt_status", {"hunt_id": start["hunt_id"]}
            )
            self.assertFalse(is_error)
            self.assertEqual(payload["state"], "complete")
            self.assertEqual(payload["best_candidate_ip"], "203.0.113.10")

    def test_retained_finished_hunts_are_bounded(self):
        server, _ = make_server()
        install_fake_hunter(server, self._report())
        ids = []
        for _ in range(ms.MAX_HUNTS + 3):
            _, start = call_tool(server, "origin_hunt_start", {"target": IN_SCOPE})
            self._drain(server, start["hunt_id"])
            ids.append(start["hunt_id"])
        _, listed = call_tool(server, "origin_hunt_list")
        self.assertLessEqual(listed["count"], ms.MAX_HUNTS + 1)
        # The newest survive; the oldest are dropped.
        self.assertIn(ids[-1], [h["hunt_id"] for h in listed["hunts"]])
        self.assertNotIn(ids[0], [h["hunt_id"] for h in listed["hunts"]])

    def test_list_reports_running_separately(self):
        server, _ = make_server()
        gate = threading.Event()
        install_fake_hunter(server, self._report(), block=gate)
        try:
            call_tool(server, "origin_hunt_start", {"target": IN_SCOPE})
            _, listed = call_tool(server, "origin_hunt_list")
            self.assertEqual(listed["running"], 1)
            self.assertEqual(listed["max_concurrent_hunts"], ms.MAX_HUNTS)
        finally:
            gate.set()


class UrlCompositionTest(unittest.TestCase):
    def test_forms(self):
        for target, path, want in [
            ("target.test", "", "http://target.test/"),
            ("target.test", "/admin", "http://target.test/admin"),
            ("https://target.test", "/a?b=1", "https://target.test/a?b=1"),
            ("https://target.test/app?x=1", "", "https://target.test/app?x=1"),
            ("target.test:8443", "admin", "http://target.test:8443/admin"),
        ]:
            with self.subTest(target=target, path=path):
                self.assertEqual(ms._compose_url(target, path), want)

    def test_an_absolute_path_is_refused(self):
        # Allowing one would let a caller reach a host the scope never saw.
        with self.assertRaises(ms.ToolError) as ctx:
            ms._compose_url("target.test", "http://evil.test/x")
        self.assertIn("not an absolute URL", str(ctx.exception))


class StrMapArgTest(unittest.TestCase):
    def test_accepts_absent_and_string_maps(self):
        self.assertEqual(ms._str_map_arg({}, "headers"), {})
        self.assertEqual(ms._str_map_arg({"headers": None}, "headers"), {})
        self.assertEqual(
            ms._str_map_arg({"headers": {"X-A": "1"}}, "headers"), {"X-A": "1"}
        )

    def test_rejects_non_objects_and_non_string_values(self):
        for bad in ([("a", "b")], "x", 5):
            with self.subTest(value=bad):
                with self.assertRaises(ms.ToolError):
                    ms._str_map_arg({"headers": bad}, "headers")
        with self.assertRaises(ms.ToolError):
            ms._str_map_arg({"headers": {"X-A": 1}}, "headers")


class RateLimiterTest(unittest.TestCase):
    def test_allows_up_to_the_limit_then_refuses(self):
        rl = ms.RateLimiter(limit=3, window=60.0)
        remaining = [rl.check_and_consume() for _ in range(3)]
        self.assertTrue(all(r[0] for r in remaining))
        self.assertEqual([r[2] for r in remaining], [2, 1, 0])
        allowed, retry_after, left = rl.check_and_consume()
        self.assertFalse(allowed)
        self.assertEqual(left, 0)
        self.assertGreater(retry_after, 0)

    def test_the_window_slides(self):
        rl = ms.RateLimiter(limit=2, window=0.05)
        rl.check_and_consume()
        rl.check_and_consume()
        self.assertFalse(rl.check_and_consume()[0])
        time.sleep(0.06)
        self.assertTrue(rl.check_and_consume()[0])


class TechniqueListTest(unittest.TestCase):
    def test_lists_only_techniques_this_build_implements(self):
        server, _ = make_server()
        is_error, payload = call_tool(server, "technique_list")
        self.assertFalse(is_error)
        names = [t["name"] for t in payload["techniques"]]
        self.assertEqual(sorted(names), ["h2", "ip_rotation", "tcp_fp", "tls_fp"])
        # Every name must be one the interceptor really records, so a caller
        # can rely on it; no payload-mutation names are invented.
        self.assertTrue(all(t["layer"] == "transport" for t in payload["techniques"]))
        self.assertIn("no payload-mutation engine", payload["note"])
        self.assertEqual(payload["rate_limit"]["requests"], ms.SEND_RATE_LIMIT)

    def test_makes_no_network_requests_and_needs_no_session(self):
        server, created = make_server()
        call_tool(server, "technique_list")
        self.assertEqual(created, [])


class RequestSendTest(unittest.TestCase):
    """request_send / request_replay (issue #49)."""

    def _ready(self, status=200, blocked=False):
        server, created = make_server()
        call_tool(server, "proxy_start", {"target": IN_SCOPE, "listen_port": 0})
        interceptor = created[0]
        sent = {}

        def fake_send(session, url, method, headers, body, timeout):
            sent.update(
                url=url,
                method=method,
                headers=dict(headers),
                body=body,
                timeout=timeout,
                proxy=session.interceptor.get_listen_address(),
            )
            interceptor.add_record(
                host=IN_SCOPE, status=status, blocked=blocked, request_id="rid-1"
            )
            return {
                "request_id": "rid-1",
                "status_code": status,
                "response_bytes": 7,
                "elapsed_seconds": 0.01,
                "transport_error": None,
            }

        server._send_through_proxy = fake_send
        return server, interceptor, sent

    def test_sends_through_the_session_proxy_and_returns_the_record(self):
        server, interceptor, sent = self._ready(status=403, blocked=True)
        is_error, payload = call_tool(
            server,
            "request_send",
            {
                "target": IN_SCOPE,
                "method": "post",
                "path": "search?q=1",
                "headers": {"X-Probe": "a"},
                "body": "id=1 OR 1=1",
            },
        )
        self.assertFalse(is_error)
        self.assertTrue(payload["sent"])
        self.assertEqual(payload["method"], "POST")
        self.assertEqual(payload["url"], f"http://{IN_SCOPE}/search?q=1")
        # Traffic goes through the listener, which is what makes it scored.
        self.assertEqual(sent["proxy"], interceptor.get_listen_address())
        self.assertEqual(sent["headers"]["X-Probe"], "a")
        self.assertEqual(sent["body"], b"id=1 OR 1=1")
        # Same shape as proxy_get_records, per the issue.
        _, listed = call_tool(server, "proxy_get_records")
        self.assertEqual(set(payload["record"]), set(listed["records"][-1]))
        self.assertTrue(payload["record"]["blocked"])

    def test_out_of_scope_target_is_refused_before_sending(self):
        server, _interceptor, sent = self._ready()
        is_error, payload = call_tool(server, "request_send", {"target": OUT_OF_SCOPE})
        self.assertTrue(is_error)
        self.assertIn("authorization scope refused", payload["error"])
        self.assertEqual(sent, {})

    def test_requires_a_session(self):
        server, _ = make_server()
        is_error, payload = call_tool(server, "request_send", {"target": IN_SCOPE})
        self.assertTrue(is_error)
        self.assertIn("no proxy session", payload["error"])

    def test_rate_limit_is_enforced(self):
        server, _interceptor, _sent = self._ready()
        for _ in range(ms.SEND_RATE_LIMIT):
            is_error, _ = call_tool(server, "request_send", {"target": IN_SCOPE})
            self.assertFalse(is_error)
        is_error, payload = call_tool(server, "request_send", {"target": IN_SCOPE})
        self.assertTrue(is_error)
        self.assertIn("rate limit", payload["error"])
        self.assertIn("retry in", payload["error"])

    def _fake_send(self, server):
        def fake_send(session, url, method, headers, body, timeout):
            # Append a record so the settle wait returns at once; these tests
            # are about the budget, not about record arrival.
            session.interceptor.add_record(host=IN_SCOPE, request_id="rid-b")
            return {
                "request_id": "rid-b",
                "status_code": 200,
                "response_bytes": 0,
                "elapsed_seconds": 0.0,
                "transport_error": None,
            }

        server._send_through_proxy = fake_send

    def test_the_budget_is_shared_by_every_session(self):
        server, created = make_server()
        call_tool(server, "proxy_start", {"target": IN_SCOPE, "listen_port": 0})
        call_tool(server, "proxy_start", {"target": IN_SCOPE, "listen_port": 0})
        self._fake_send(server)
        for _ in range(ms.SEND_RATE_LIMIT):
            call_tool(server, "request_send", {"target": IN_SCOPE, "session_id": "s1"})
        # Four sessions used to mean four budgets; now s2 shares s1's.
        for sid in ("s1", "s2"):
            is_error, payload = call_tool(
                server, "request_send", {"target": IN_SCOPE, "session_id": sid}
            )
            self.assertTrue(is_error, sid)
            self.assertIn("rate limit", payload["error"])

    def test_restarting_the_proxy_does_not_reset_the_budget(self):
        server, created = make_server()
        call_tool(server, "proxy_start", {"target": IN_SCOPE, "listen_port": 0})
        self._fake_send(server)
        for _ in range(ms.SEND_RATE_LIMIT):
            call_tool(server, "request_send", {"target": IN_SCOPE})
        call_tool(server, "proxy_stop", {"session_id": "s1"})
        call_tool(server, "proxy_start", {"target": IN_SCOPE, "listen_port": 0})
        self._fake_send(server)
        is_error, payload = call_tool(server, "request_send", {"target": IN_SCOPE})
        self.assertTrue(is_error)
        self.assertIn("rate limit", payload["error"])

    def test_a_transport_error_is_reported_not_raised(self):
        server, _ = make_server()
        call_tool(server, "proxy_start", {"target": IN_SCOPE, "listen_port": 0})
        server._send_through_proxy = lambda *a, **k: {
            "status_code": None,
            "response_bytes": 0,
            "elapsed_seconds": 0.0,
            "transport_error": "OSError: refused",
        }
        is_error, payload = call_tool(server, "request_send", {"target": IN_SCOPE})
        self.assertFalse(is_error)
        self.assertFalse(payload["sent"])
        self.assertIn("refused", payload["transport_error"])
        self.assertIsNone(payload["record"])


class RequestReplayTest(unittest.TestCase):
    def _ready(self):
        server, created = make_server()
        call_tool(server, "proxy_start", {"target": IN_SCOPE, "listen_port": 0})
        interceptor = created[0]
        sent = {}

        def fake_send(session, url, method, headers, body, timeout):
            sent.update(url=url, method=method, headers=dict(headers), body=body)
            interceptor.add_record(host=IN_SCOPE, status=200, request_id="rid-r")
            return {
                "request_id": "rid-r",
                "status_code": 200,
                "response_bytes": 2,
                "elapsed_seconds": 0.01,
                "transport_error": None,
            }

        server._send_through_proxy = fake_send
        return server, interceptor, sent

    def test_replays_the_latest_record_by_default(self):
        server, interceptor, sent = self._ready()
        interceptor.add_record(host=IN_SCOPE, status=403, blocked=True)
        is_error, payload = call_tool(server, "request_replay")
        self.assertFalse(is_error)
        self.assertTrue(payload["replayed"])
        self.assertEqual(payload["source_record_index"], 0)
        self.assertTrue(payload["original"]["blocked"])
        self.assertIsNotNone(payload["record"])
        self.assertEqual(sent["method"], "GET")

    def test_overrides_are_applied(self):
        server, interceptor, sent = self._ready()
        interceptor.add_record(host=IN_SCOPE)
        call_tool(
            server,
            "request_replay",
            {
                "method": "put",
                "path": "/other?z=9",
                "headers": {"X-Mut": "1"},
                "body": "payload",
            },
        )
        self.assertEqual(sent["method"], "PUT")
        self.assertEqual(sent["url"], f"http://{IN_SCOPE}/other?z=9")
        self.assertEqual(sent["headers"]["X-Mut"], "1")
        self.assertEqual(sent["body"], b"payload")

    def test_hop_by_hop_headers_are_not_copied(self):
        server, interceptor, sent = self._ready()
        interceptor.add_record(host=IN_SCOPE)
        interceptor.get_records()[0].request.headers = {
            "Content-Length": "99",
            "Transfer-Encoding": "chunked",
            "Connection": "keep-alive",
            "Host": "stale.test",
            "X-Keep": "yes",
        }
        call_tool(server, "request_replay")
        # Copying these produces malformed traffic; the client recomputes them.
        self.assertEqual(sent["headers"], {"X-Keep": "yes"})

    def test_replay_rechecks_scope_against_the_recorded_host(self):
        server, interceptor, sent = self._ready()
        interceptor.add_record(host=IN_SCOPE)
        # Narrowing the scope after capture must not leave the record
        # replayable - this is the acceptance criterion from #49.
        server._scope = TargetScope(["other.test"])
        is_error, payload = call_tool(server, "request_replay")
        self.assertTrue(is_error)
        self.assertIn("authorization scope refused", payload["error"])
        self.assertEqual(sent, {})

    def test_a_record_without_a_host_is_replayed_against_the_session_target(self):
        server, interceptor, sent = self._ready()
        interceptor.add_record(host="")
        is_error, _ = call_tool(server, "request_replay")
        self.assertFalse(is_error)
        self.assertIn(IN_SCOPE, sent["url"])

    def test_no_records_to_replay(self):
        server, _interceptor, _sent = self._ready()
        is_error, payload = call_tool(server, "request_replay")
        self.assertTrue(is_error)
        self.assertIn("captured no records", payload["error"])

    def test_index_out_of_range(self):
        server, interceptor, _sent = self._ready()
        interceptor.add_record(host=IN_SCOPE)
        is_error, payload = call_tool(server, "request_replay", {"record_index": 9})
        self.assertTrue(is_error)
        self.assertIn("no record at index 9", payload["error"])

    def test_replay_consumes_the_rate_limit(self):
        server, interceptor, _sent = self._ready()
        interceptor.add_record(host=IN_SCOPE)
        first = call_tool(server, "request_replay")[1]
        second = call_tool(server, "request_replay")[1]
        self.assertEqual(
            second["requests_remaining_in_window"],
            first["requests_remaining_in_window"] - 1,
        )


class RequestSendIntegrationTest(unittest.TestCase):
    """request_send over a real proxy against a real origin (issue #49).

    The stubbed tests above pin the tool's contract; this one exercises the
    actual HTTP path, so the proxying, the WAF verdict and the record all come
    from the real code rather than a fake.
    """

    @classmethod
    def setUpClass(cls):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _reply(self):
                if self.path.startswith("/blocked"):
                    body, code = b"Request blocked by WAF", 403
                elif self.path.startswith("/redirect"):
                    self.send_response(302)
                    self.send_header("Location", "/challenge")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                else:
                    body, code = b"hello", 200
                self.send_response(code)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = _reply

            def log_message(self, *a):
                pass

        cls.origin = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.origin_port = cls.origin.server_address[1]
        cls.thread = threading.Thread(target=cls.origin.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.origin.shutdown()
        cls.origin.server_close()

    def _server(self):
        from evilwaf.core.interceptor import Interceptor

        server = ms.EvilWAFMCPServer(
            scope=TargetScope(["127.0.0.1"]), interceptor_factory=Interceptor
        )
        _, started = call_tool(
            server,
            "proxy_start",
            {
                "target": f"http://127.0.0.1:{self.origin_port}/",
                "listen_port": 0,
                "intercept_https": False,
            },
        )
        self.assertTrue(started.get("started"), started)
        self.addCleanup(call_tool, server, "proxy_stop", {"all": True})
        return server

    def test_a_passing_request_is_recorded_as_passed(self):
        server = self._server()
        is_error, payload = call_tool(
            server,
            "request_send",
            {"target": f"127.0.0.1:{self.origin_port}", "path": "/ok"},
        )
        self.assertFalse(is_error, payload)
        self.assertTrue(payload["sent"])
        self.assertEqual(payload["status_code"], 200)
        self.assertEqual(payload["response_bytes"], 5)
        self.assertIsNotNone(payload["record"])
        self.assertTrue(payload["record"]["passed"])
        self.assertFalse(payload["record"]["blocked"])

    def test_a_403_is_a_verdict_not_a_transport_failure(self):
        server = self._server()
        _, payload = call_tool(
            server,
            "request_send",
            {
                "target": f"127.0.0.1:{self.origin_port}",
                "path": "/blocked",
                "method": "POST",
                "body": "id=1 OR 1=1",
                "headers": {"X-Probe": "sqli"},
            },
        )
        # The whole point of the harness: a WAF block is the signal, so it
        # must arrive as a scored record rather than an error.
        self.assertTrue(payload["sent"])
        self.assertEqual(payload["status_code"], 403)
        self.assertIsNone(payload["transport_error"])
        self.assertTrue(payload["record"]["blocked"])

    def test_a_redirect_is_surfaced_not_followed(self):
        server = self._server()
        _, payload = call_tool(
            server,
            "request_send",
            {"target": f"127.0.0.1:{self.origin_port}", "path": "/redirect"},
        )
        self.assertEqual(payload["status_code"], 302)

    def test_replay_of_a_real_record_reaches_the_origin_again(self):
        server = self._server()
        call_tool(
            server,
            "request_send",
            {"target": f"127.0.0.1:{self.origin_port}", "path": "/blocked"},
        )
        is_error, payload = call_tool(server, "request_replay", {"path": "/ok"})
        self.assertFalse(is_error, payload)
        self.assertTrue(payload["replayed"])
        self.assertTrue(payload["original"]["blocked"])
        self.assertEqual(payload["status_code"], 200)
        self.assertTrue(payload["record"]["passed"])

    def test_an_unreachable_origin_reports_a_transport_error(self):
        from evilwaf.core.interceptor import Interceptor

        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            dead_port = probe.getsockname()[1]

        server = ms.EvilWAFMCPServer(
            scope=TargetScope(["127.0.0.1"]), interceptor_factory=Interceptor
        )
        call_tool(
            server,
            "proxy_start",
            {
                "target": f"http://127.0.0.1:{dead_port}/",
                "listen_port": 0,
                "intercept_https": False,
            },
        )
        self.addCleanup(call_tool, server, "proxy_stop", {"all": True})
        is_error, payload = call_tool(
            server,
            "request_send",
            {"target": f"127.0.0.1:{dead_port}", "timeout": 3},
        )
        self.assertFalse(is_error)
        self.assertEqual(payload["status_code"], 502)

    def test_record_settle_timeout_returns_none(self):
        server = self._server()
        # Force the wait to expire so the no-record branch is exercised.
        server.RECORD_SETTLE_SECONDS = 0.0
        _, payload = call_tool(
            server,
            "request_send",
            {"target": f"127.0.0.1:{self.origin_port}", "path": "/ok"},
        )
        self.assertEqual(payload["status_code"], 200)
        self.assertIsNone(payload["record"])


class SendTransportEdgeTest(unittest.TestCase):
    """The failure paths inside _send_through_proxy (issue #49)."""

    def _session(self):
        server, created = make_server()
        call_tool(server, "proxy_start", {"target": IN_SCOPE, "listen_port": 0})
        return server, created[0], server._resolve_session({})

    def test_an_unreachable_proxy_is_reported_as_a_transport_error(self):
        server, interceptor, session = self._session()
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            dead = probe.getsockname()[1]
        # The proxy listener itself is gone, so urllib cannot even connect.
        interceptor.get_listen_address = lambda: f"127.0.0.1:{dead}"
        is_error, payload = call_tool(
            server, "request_send", {"target": IN_SCOPE, "timeout": 3}
        )
        self.assertFalse(is_error)
        self.assertFalse(payload["sent"])
        self.assertIsNotNone(payload["transport_error"])
        self.assertIsNone(payload["record"])

    def test_an_http_error_whose_body_cannot_be_read_still_yields_its_status(self):
        import urllib.error

        _server, _interceptor, session = self._session()
        server = _server

        class Unreadable(urllib.error.HTTPError):
            def read(self, *a, **k):
                raise OSError("stream already closed")

        def boom(*_a, **_k):
            raise Unreadable("http://x", 403, "Forbidden", {}, None)

        with mock.patch("urllib.request.OpenerDirector.open", boom):
            outcome = server._send_through_proxy(
                session, f"http://{IN_SCOPE}/", "GET", {}, None, 5.0
            )
        # The status is the verdict; an unreadable body must not lose it.
        self.assertEqual(outcome["status_code"], 403)
        self.assertEqual(outcome["response_bytes"], 0)
        self.assertIsNone(outcome["transport_error"])

    def test_the_settle_loop_waits_for_a_late_record(self):
        server, interceptor, session = self._session()
        interceptor.add_record(host=IN_SCOPE, request_id="late")
        real = interceptor.get_records
        calls = {"n": 0}

        def late():
            calls["n"] += 1
            # Report the record as absent once, so the loop sleeps and retries.
            return [] if calls["n"] == 1 else real()

        interceptor.get_records = late
        summary = server._record_after_send(session, "late", 5.0)
        self.assertIsNotNone(summary)
        self.assertGreaterEqual(calls["n"], 2)


class RequestTargetEncodingTest(unittest.TestCase):
    """Payloads must survive the request line (issue #49)."""

    def test_payload_characters_are_encoded(self):
        for path, want in [
            ("/search?q=' OR '1'='1", "http://t.test/search?q='%20OR%20'1'='1"),
            (
                "/x?q=<script>alert(1)</script>",
                "http://t.test/x?q=%3Cscript%3Ealert(1)%3C/script%3E",
            ),
            ("/a b/c", "http://t.test/a%20b/c"),
        ]:
            with self.subTest(path=path):
                self.assertEqual(ms._compose_url("t.test", path), want)

    def test_traversal_payloads_are_sent_verbatim(self):
        # Normalising this away would silently defeat the test being run.
        self.assertEqual(
            ms._compose_url("t.test", "/../../etc/passwd"),
            "http://t.test/../../etc/passwd",
        )

    def test_existing_escapes_are_preserved_and_encoding_is_idempotent(self):
        self.assertEqual(
            ms._compose_url("t.test", "/p?q=%20already"),
            "http://t.test/p?q=%20already",
        )
        once = ms._compose_url("t.test", "/q?x=' a")
        twice = ms._compose_url("t.test", once.split("t.test", 1)[1])
        self.assertEqual(once, twice)

    def test_ordinary_query_syntax_is_untouched(self):
        self.assertEqual(
            ms._compose_url("t.test", "/s?a=1&b=2"), "http://t.test/s?a=1&b=2"
        )


class RequestSendPayloadIntegrationTest(RequestSendIntegrationTest):
    """A payload with spaces and quotes must reach the origin (issue #49)."""

    def test_a_sqli_payload_with_spaces_is_sent_and_scored(self):
        server = self._server()
        is_error, payload = call_tool(
            server,
            "request_send",
            {
                "target": f"127.0.0.1:{self.origin_port}",
                "path": "/blocked?q=' OR '1'='1",
            },
        )
        self.assertFalse(is_error, payload)
        # Before the encoding fix this was a transport error, not a verdict.
        self.assertIsNone(payload["transport_error"])
        self.assertEqual(payload["status_code"], 403)
        self.assertTrue(payload["record"]["blocked"])
