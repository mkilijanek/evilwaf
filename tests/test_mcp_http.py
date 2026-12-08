"""Tests for the Streamable HTTP transport (issue #45).

An HTTP-reachable EvilWAF is an HTTP-reachable scanner, so the tests that
matter most here are the ones that prove the listener stays closed: no token,
wrong token, and a browser Origin it does not recognise.
"""

from __future__ import annotations

import json
import threading
import unittest
import urllib.error
import urllib.request
from unittest import mock

from _deps import install_dependency_stubs

install_dependency_stubs()

import evilwaf.core.mcp_http as mh  # noqa: E402
from evilwaf.core.mcp_scope import TargetScope  # noqa: E402
from evilwaf.core.mcp_server import PARSE_ERROR  # noqa: E402

IN_SCOPE = "target.test"


class LoopbackTest(unittest.TestCase):
    def test_recognises_loopback_forms(self):
        for host in ("127.0.0.1", "localhost", "LOCALHOST", "::1", "[::1]"):
            with self.subTest(host=host):
                self.assertTrue(mh.is_loopback(host))

    def test_rejects_routable_addresses(self):
        for host in ("0.0.0.0", "192.168.1.5", "example.com", ""):
            with self.subTest(host=host):
                self.assertFalse(mh.is_loopback(host))


class TokenTest(unittest.TestCase):
    def test_tokens_are_long_and_unique(self):
        a, b = mh.generate_token(), mh.generate_token()
        self.assertNotEqual(a, b)
        self.assertGreaterEqual(len(a), 32)


class NotificationHubTest(unittest.TestCase):
    def test_publish_reaches_every_subscriber(self):
        hub = mh.NotificationHub()
        a, b = hub.subscribe(), hub.subscribe()
        self.assertEqual(hub.stream_count, 2)
        hub.publish({"x": 1})
        self.assertEqual(a.get_nowait(), {"x": 1})
        self.assertEqual(b.get_nowait(), {"x": 1})

    def test_unsubscribe_is_idempotent(self):
        hub = mh.NotificationHub()
        stream = hub.subscribe()
        hub.unsubscribe(stream)
        hub.unsubscribe(stream)
        self.assertEqual(hub.stream_count, 0)

    def test_a_full_queue_drops_rather_than_blocking(self):
        # A client that stopped reading must not stall the hunt thread.
        hub = mh.NotificationHub(limit=1)
        stream = hub.subscribe()
        hub.publish({"n": 1})
        hub.publish({"n": 2})
        self.assertEqual(stream.get_nowait(), {"n": 1})
        self.assertTrue(stream.empty())

    def test_close_sentinels_and_clears_streams(self):
        hub = mh.NotificationHub()
        stream = hub.subscribe()
        hub.close()
        self.assertIsNone(stream.get_nowait())
        self.assertEqual(hub.stream_count, 0)

    def test_close_tolerates_a_full_queue(self):
        hub = mh.NotificationHub(limit=1)
        stream = hub.subscribe()
        hub.publish({"n": 1})
        hub.close()
        self.assertEqual(stream.get_nowait(), {"n": 1})


class BuildServerTest(unittest.TestCase):
    def test_a_non_loopback_bind_is_refused_by_default(self):
        with self.assertRaises(ValueError) as ctx:
            mh.build_http_server("0.0.0.0", 0, TargetScope([]))
        self.assertIn("HTTP-reachable scanner", str(ctx.exception))
        self.assertIn("--allow-remote", str(ctx.exception))

    def test_allow_remote_permits_it(self):
        server, _token = mh.build_http_server(
            "0.0.0.0", 0, TargetScope([]), allow_remote=True,
            trusted_tls_termination=True,
        )
        self.addCleanup(server.server_close)
        self.assertEqual(server.server_address[0], "0.0.0.0")

    def test_a_token_is_generated_when_none_is_given(self):
        server, token = mh.build_http_server("127.0.0.1", 0, TargetScope([]))
        self.addCleanup(server.server_close)
        self.assertTrue(token)
        self.assertEqual(server.token, token)

    def test_an_explicit_token_is_used(self):
        server, token = mh.build_http_server(
            "127.0.0.1", 0, TargetScope([]), token="fixed-token"
        )
        self.addCleanup(server.server_close)
        self.assertEqual(token, "fixed-token")

    def test_the_hub_is_wired_as_the_notification_sink(self):
        server, _ = mh.build_http_server("127.0.0.1", 0, TargetScope([]))
        self.addCleanup(server.server_close)
        stream = server.hub.subscribe()
        server.mcp._notify("notifications/progress", {"progress": 1})
        self.assertEqual(stream.get_nowait()["method"], "notifications/progress")


class HTTPTransportTest(unittest.TestCase):
    """Drives the real listener over real sockets."""

    def setUp(self):
        self.server, self.token = mh.build_http_server(
            "127.0.0.1", 0, TargetScope([IN_SCOPE]), token="t0ken"
        )
        self.sid = self.server.claim()
        host, port = self.server.server_address[0], self.server.server_address[1]
        self.base = f"http://{host}:{port}{mh.MCP_PATH}"
        self.root = f"http://{host}:{port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self._stop)

    def _stop(self):
        self.server.hub.close()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)

    def _call(self, body=None, headers=None, method="POST", url=None, raw=None):
        hdrs = {"Content-Type": "application/json", "Accept": "application/json"}
        hdrs.update(headers or {})
        data = (
            raw
            if raw is not None
            else (json.dumps(body).encode() if body is not None else None)
        )
        req = urllib.request.Request(
            url or self.base, data=data, headers=hdrs, method=method
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()

    @property
    def _auth(self):
        return {
            "Authorization": f"Bearer {self.token}",
            mh.SESSION_HEADER: self.sid,
        }

    # ------------------------------------------------------------- auth
    def test_a_request_without_a_token_is_refused(self):
        code, body = self._call({"jsonrpc": "2.0", "id": 1, "method": "ping"})
        self.assertEqual(code, 401)
        self.assertIn("missing bearer token", json.loads(body)["error"])

    def test_a_wrong_token_is_refused(self):
        code, body = self._call(
            {"jsonrpc": "2.0", "id": 1, "method": "ping"},
            {"Authorization": "Bearer nope"},
        )
        self.assertEqual(code, 401)
        self.assertIn("invalid bearer token", json.loads(body)["error"])

    def test_a_non_bearer_scheme_is_refused(self):
        code, _ = self._call(
            {"jsonrpc": "2.0", "id": 1, "method": "ping"},
            {"Authorization": "Basic abc"},
        )
        self.assertEqual(code, 401)

    def test_an_empty_bearer_value_is_refused(self):
        code, _ = self._call(
            {"jsonrpc": "2.0", "id": 1, "method": "ping"},
            {"Authorization": "Bearer "},
        )
        self.assertEqual(code, 401)

    def test_a_valid_token_is_accepted(self):
        code, body = self._call(
            {"jsonrpc": "2.0", "id": 1, "method": "ping"}, self._auth
        )
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)["id"], 1)

    # ------------------------------------------------- DNS rebinding
    def test_a_remote_origin_is_refused(self):
        # Without this a page on another site could drive the scanner via a
        # loopback port it is allowed to reach.
        code, body = self._call(
            {"jsonrpc": "2.0", "id": 1, "method": "ping"},
            {**self._auth, "Origin": "http://evil.example"},
        )
        self.assertEqual(code, 403)
        self.assertIn("is not allowed", json.loads(body)["error"])

    def test_loopback_origins_are_accepted(self):
        for origin in ("http://localhost:3000", "http://127.0.0.1:5173"):
            with self.subTest(origin=origin):
                code, _ = self._call(
                    {"jsonrpc": "2.0", "id": 1, "method": "ping"},
                    {**self._auth, "Origin": origin},
                )
                self.assertEqual(code, 200)

    def test_an_origin_without_a_host_is_refused(self):
        code, _ = self._call(
            {"jsonrpc": "2.0", "id": 1, "method": "ping"},
            {**self._auth, "Origin": "null"},
        )
        self.assertEqual(code, 403)

    def test_an_explicit_allowlist_replaces_the_loopback_default(self):
        self.server.allowed_origins = ("https://studio.example",)
        code, _ = self._call(
            {"jsonrpc": "2.0", "id": 1, "method": "ping"},
            {**self._auth, "Origin": "https://studio.example"},
        )
        self.assertEqual(code, 200)
        # Once a list is set, loopback is no longer implicitly trusted.
        code, _ = self._call(
            {"jsonrpc": "2.0", "id": 1, "method": "ping"},
            {**self._auth, "Origin": "http://localhost:3000"},
        )
        self.assertEqual(code, 403)

    def test_a_wildcard_allowlist_accepts_anything(self):
        self.server.allowed_origins = ("*",)
        code, _ = self._call(
            {"jsonrpc": "2.0", "id": 1, "method": "ping"},
            {**self._auth, "Origin": "http://evil.example"},
        )
        self.assertEqual(code, 200)

    # ----------------------------------------------------------- framing
    def test_an_unknown_path_is_404(self):
        code, body = self._call(
            {"jsonrpc": "2.0", "id": 1, "method": "ping"},
            self._auth,
            url=f"{self.root}/elsewhere",
        )
        self.assertEqual(code, 404)
        self.assertIn(mh.MCP_PATH, json.loads(body)["error"])

    def test_the_bare_root_is_accepted(self):
        code, _ = self._call(
            {"jsonrpc": "2.0", "id": 1, "method": "ping"},
            self._auth,
            url=f"{self.root}/",
        )
        self.assertEqual(code, 200)

    def test_an_unacceptable_accept_header_is_406(self):
        code, _ = self._call(
            {"jsonrpc": "2.0", "id": 1, "method": "ping"},
            {**self._auth, "Accept": "text/plain"},
        )
        self.assertEqual(code, 406)

    def test_a_wildcard_accept_header_works(self):
        code, _ = self._call(
            {"jsonrpc": "2.0", "id": 1, "method": "ping"},
            {**self._auth, "Accept": "*/*"},
        )
        self.assertEqual(code, 200)

    def test_malformed_json_returns_a_jsonrpc_parse_error(self):
        code, body = self._call(headers=self._auth, raw=b"{not json")
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)["error"]["code"], PARSE_ERROR)

    def test_a_non_object_payload_is_rejected(self):
        code, body = self._call(headers=self._auth, raw=b"[1, 2]")
        self.assertEqual(code, 200)
        self.assertIn("JSON-RPC object", json.loads(body)["error"]["message"])

    def test_an_empty_body_is_rejected(self):
        code, body = self._call(headers=self._auth, raw=b"")
        self.assertEqual(code, 200)
        self.assertIn("JSON-RPC object", json.loads(body)["error"]["message"])

    def test_an_oversized_body_is_refused(self):
        code, body = self._call(
            headers={**self._auth, "Content-Length": str(mh.MAX_BODY_BYTES + 1)},
            raw=b"{}",
        )
        self.assertEqual(code, 413)
        self.assertIn("exceeds", json.loads(body)["error"])

    def test_a_notification_is_accepted_with_no_body(self):
        code, body = self._call(
            {"jsonrpc": "2.0", "method": "notifications/initialized"}, self._auth
        )
        self.assertEqual(code, 202)
        self.assertEqual(body, b"")

    # ------------------------------------------------------------- tools
    def test_a_real_tool_call_works_over_http(self):
        self._call(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {}},
            },
            self._auth,
        )
        code, body = self._call(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "scope_describe",
                    "arguments": {"target": IN_SCOPE},
                },
            },
            self._auth,
        )
        self.assertEqual(code, 200)
        result = json.loads(body)["result"]
        payload = result.get("structuredContent") or json.loads(
            result["content"][0]["text"]
        )
        self.assertEqual(payload["scope_entries"], [IN_SCOPE])

    def test_the_scope_allowlist_is_not_reachable_from_the_wire(self):
        code, body = self._call(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "waf_detect",
                    "arguments": {"target": "https://not-authorized.example/"},
                },
            },
            self._auth,
        )
        self.assertEqual(code, 200)
        result = json.loads(body)["result"]
        self.assertTrue(result["isError"])

    # --------------------------------------------------------------- SSE
    def test_get_streams_notifications(self):
        received: list = []

        def listen():
            req = urllib.request.Request(
                self.base,
                headers={**self._auth, "Accept": "text/event-stream"},
                method="GET",
            )
            try:
                with urllib.request.urlopen(req, timeout=10) as r:
                    for raw in r:
                        line = raw.decode().strip()
                        if line.startswith("data: "):
                            received.append(json.loads(line[6:]))
                            return
            except Exception:
                pass

        t = threading.Thread(target=listen, daemon=True)
        t.start()
        for _ in range(200):
            if self.server.hub.stream_count:
                break
            threading.Event().wait(0.02)
        self.assertEqual(self.server.hub.stream_count, 1)
        self.server.hub.publish(
            {"jsonrpc": "2.0", "method": "notifications/progress", "params": {"p": 1}}
        )
        t.join(10)
        self.assertEqual(received[0]["method"], "notifications/progress")

    def test_get_sends_keepalive_then_terminates_on_close(self):
        frames: list = []

        def listen():
            req = urllib.request.Request(
                self.base,
                headers={**self._auth, "Accept": "text/event-stream"},
                method="GET",
            )
            try:
                with urllib.request.urlopen(req, timeout=10) as r:
                    for raw in r:
                        frames.append(raw.decode())
            except Exception:
                pass

        t = threading.Thread(target=listen, daemon=True)
        t.start()
        for _ in range(200):
            if self.server.hub.stream_count:
                break
            threading.Event().wait(0.02)
        # Idle past the 1s poll so the keep-alive comment is emitted.
        threading.Event().wait(1.3)
        self.server.hub.close()
        t.join(10)
        self.assertTrue(any("keep-alive" in f for f in frames), frames)

    def test_get_without_the_sse_accept_header_is_406(self):
        code, _ = self._call(headers=self._auth, method="GET")
        self.assertEqual(code, 406)

    def test_get_is_authenticated_too(self):
        code, _ = self._call(headers={"Accept": "text/event-stream"}, method="GET")
        self.assertEqual(code, 401)

    # ------------------------------------------------------------ DELETE
    def test_delete_closes_proxy_sessions(self):
        code, body = self._call(headers=self._auth, method="DELETE")
        self.assertEqual(code, 200)
        self.assertIn("closed", json.loads(body))

    def test_delete_is_authenticated_too(self):
        code, _ = self._call(method="DELETE")
        self.assertEqual(code, 401)


class ServeHTTPTest(unittest.TestCase):
    def test_a_refused_bind_exits_two_and_explains(self):
        err = _Buffer()
        rc = mh.serve_http(host="0.0.0.0", scope=TargetScope([]), stderr=err, token="t")
        self.assertEqual(rc, 2)
        self.assertIn("refusing to bind", err.text)

    def test_the_token_goes_to_stderr_and_the_loop_runs(self):
        err = _Buffer(tty=True)
        captured = {}

        class FakeServer:
            server_address = ("127.0.0.1", 4321)

            def __init__(self):
                self.hub = mh.NotificationHub()
                self.mcp = mock.Mock()

            def serve_forever(self):
                captured["served"] = True

            def server_close(self):
                captured["closed"] = True

        fake = FakeServer()
        with mock.patch.object(
            mh, "build_http_server", return_value=(fake, "shhh-token")
        ):
            rc = mh.serve_http(scope=TargetScope([]), stderr=err)
        self.assertEqual(rc, 0)
        self.assertTrue(captured["served"])
        self.assertTrue(captured["closed"])
        # stdout is a protocol stream for stdio; the token must not go there.
        self.assertIn("shhh-token", err.text)
        self.assertIn("http://127.0.0.1:4321/mcp", err.text)
        self.assertNotIn("WARNING", err.text)
        fake.mcp.close.assert_called_once()

    def test_a_non_loopback_bind_warns(self):
        err = _Buffer()

        class FakeServer:
            server_address = ("0.0.0.0", 4321)

            def __init__(self):
                self.hub = mh.NotificationHub()
                self.mcp = mock.Mock()

            def serve_forever(self):
                pass

            def server_close(self):
                pass

        with mock.patch.object(
            mh, "build_http_server", return_value=(FakeServer(), "tok")
        ):
            mh.serve_http(
                scope=TargetScope([]), allow_remote=True, stderr=err,
                token="tok", trusted_tls_termination=True,
            )
        self.assertIn("WARNING", err.text)
        self.assertIn("drive the scanner", err.text)

    def test_keyboard_interrupt_shuts_down_cleanly(self):
        err = _Buffer(tty=True)
        closed = {}

        class FakeServer:
            server_address = ("127.0.0.1", 1)

            def __init__(self):
                self.hub = mh.NotificationHub()
                self.mcp = mock.Mock()

            def serve_forever(self):
                raise KeyboardInterrupt

            def server_close(self):
                closed["yes"] = True

        with mock.patch.object(
            mh, "build_http_server", return_value=(FakeServer(), "tok")
        ):
            rc = mh.serve_http(scope=TargetScope([]), stderr=err)
        self.assertEqual(rc, 0)
        self.assertTrue(closed["yes"])

    def test_defaults_to_real_stderr(self):
        with mock.patch.object(mh.sys, "stderr", _Buffer()) as err:
            rc = mh.serve_http(host="0.0.0.0", scope=TargetScope([]), token="t")
        self.assertEqual(rc, 2)
        self.assertIn("refusing to bind", err.text)


class _Buffer:
    def __init__(self, tty=False):
        self.text = ""
        self._tty = tty

    def isatty(self):
        return self._tty

    def write(self, chunk):
        self.text += chunk

    def flush(self):
        pass


class HandlerLoggingTest(unittest.TestCase):
    def test_access_logs_go_to_stderr_with_a_prefix(self):
        handler = mh._Handler.__new__(mh._Handler)
        with mock.patch.object(mh.sys, "stderr", _Buffer()) as err:
            handler.log_message("%s %s", "GET", "/mcp")
        self.assertIn("evilwaf-mcp: GET /mcp", err.text)


class RawRequestTest(HTTPTransportTest):
    """Cases urllib will not produce, sent over a raw socket."""

    def _raw(self, request: bytes) -> bytes:
        import socket

        host, port = self.server.server_address[0], self.server.server_address[1]
        with socket.create_connection((host, port), timeout=10) as sock:
            sock.sendall(request)
            chunks = []
            # Read to EOF: the request sets Connection: close, and stopping at
            # the header terminator would miss the JSON body.
            while True:
                part = sock.recv(4096)
                if not part:
                    break
                chunks.append(part)
        return b"".join(chunks)

    def test_a_non_numeric_content_length_is_400(self):
        response = self._raw(
            b"POST /mcp HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"Authorization: Bearer t0ken\r\n"
            b"Accept: application/json\r\n"
            b"Content-Length: banana\r\n"
            b"Connection: close\r\n\r\n"
        )
        self.assertIn(b"400", response.split(b"\r\n")[0])
        self.assertIn(b"invalid Content-Length", response)


class SSEDisconnectTest(unittest.TestCase):
    """A client vanishing mid-write must not raise out of the handler."""

    def test_a_broken_pipe_ends_the_stream_and_unsubscribes(self):
        server, _ = mh.build_http_server("127.0.0.1", 0, TargetScope([]))
        self.addCleanup(server.server_close)

        handler = mh._Handler.__new__(mh._Handler)
        handler.server = server
        handler.path = mh.MCP_PATH
        handler.headers = {
            "Authorization": "Bearer " + server.token,
            "Accept": "text/event-stream",
            mh.SESSION_HEADER: server.claim(),
        }
        handler.send_response = mock.Mock()
        handler.send_header = mock.Mock()
        handler.end_headers = mock.Mock()

        class Dead:
            def write(self, _data):
                raise BrokenPipeError("client went away")

            def flush(self):
                pass

        handler.wfile = Dead()
        server.hub.publish({"jsonrpc": "2.0", "method": "notifications/progress"})
        # Must return rather than propagate, and must leave no stream behind.
        handler.do_GET()
        self.assertEqual(server.hub.stream_count, 0)


class MainTransportTest(unittest.TestCase):
    def test_transport_http_delegates_with_the_parsed_flags(self):
        import evilwaf.core.mcp_server as ms

        with (
            mock.patch.dict(
                mh.__dict__.get("os", __import__("os")).environ,
                {"EVILWAF_MCP_ALLOWED_TARGETS": IN_SCOPE},
                clear=True,
            ),
            mock.patch("evilwaf.core.mcp_http.serve_http", return_value=0) as serve_http,
        ):
            rc = ms.main(
                [
                    "--transport",
                    "http",
                    "--host",
                    "127.0.0.1",
                    "--port",
                    "9999",
                    "--token",
                    "tok",
                    "--allowed-origin",
                    "https://a.example",
                    "--allow-remote",
                ]
            )
        self.assertEqual(rc, 0)
        kwargs = serve_http.call_args.kwargs
        self.assertEqual(kwargs["host"], "127.0.0.1")
        self.assertEqual(kwargs["port"], 9999)
        self.assertEqual(kwargs["token"], "tok")
        self.assertEqual(kwargs["allowed_origins"], ("https://a.example",))
        self.assertTrue(kwargs["allow_remote"])

    def test_stdio_remains_the_default(self):
        import evilwaf.core.mcp_server as ms

        with (
            mock.patch.dict(
                __import__("os").environ,
                {"EVILWAF_MCP_ALLOWED_TARGETS": IN_SCOPE},
                clear=True,
            ),
            mock.patch.object(ms, "serve", return_value=0) as serve,
            mock.patch("evilwaf.core.mcp_http.serve_http") as serve_http,
        ):
            self.assertEqual(ms.main([]), 0)
        serve.assert_called_once()
        serve_http.assert_not_called()
