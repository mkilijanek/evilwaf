"""SEC-007: one owner per server, authorised by an unguessable session id."""

import json
import os
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(__file__))
import _deps  # noqa: F401,E402

import evilwaf.core.mcp_http as mh  # noqa: E402
from evilwaf.core.mcp_scope import TargetScope  # noqa: E402

INIT = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "t", "version": "0"},
    },
}
PING = {"jsonrpc": "2.0", "id": 2, "method": "ping"}


class OwnershipTest(unittest.TestCase):
    def setUp(self):
        self.server, self.token = mh.build_http_server(
            "127.0.0.1", 0, TargetScope([]), token="tok"
        )
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}{mh.MCP_PATH}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self._stop)

    def _stop(self):
        self.server.hub.close()
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)

    def call(self, body=None, sid=None, method="POST", accept="application/json"):
        hdrs = {
            "Authorization": "Bearer tok",
            "Accept": accept,
            "Content-Type": "application/json",
        }
        if sid:
            hdrs[mh.SESSION_HEADER] = sid
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base, data=data, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, dict(r.headers), r.read()
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers), exc.read()

    def initialize(self):
        code, headers, _ = self.call(INIT)
        self.assertEqual(code, 200)
        return headers[mh.SESSION_HEADER]

    def test_initialize_issues_an_unguessable_session_id(self):
        a = self.initialize()
        self.assertGreaterEqual(len(a), 24)

    def test_requests_without_a_session_id_are_refused(self):
        self.initialize()
        self.assertEqual(self.call(PING)[0], 400)
        self.assertEqual(self.call(method="GET", accept="text/event-stream")[0], 400)
        self.assertEqual(self.call(method="DELETE")[0], 400)

    def test_a_second_client_cannot_take_over(self):
        owner = self.initialize()
        code, _, body = self.call(INIT)
        self.assertEqual(code, 409)
        self.assertIn("another client", json.loads(body)["error"])
        # The owner is unaffected.
        self.assertEqual(self.call(PING, owner)[0], 200)

    def test_a_guessed_session_id_cannot_read_or_delete(self):
        owner = self.initialize()
        self.assertEqual(self.call(PING, "x" * 32)[0], 404)
        self.assertEqual(
            self.call(method="GET", sid="x" * 32, accept="text/event-stream")[0], 404
        )
        self.assertEqual(self.call(method="DELETE", sid="x" * 32)[0], 404)
        self.assertEqual(self.call(PING, owner)[0], 200)

    def test_only_the_owner_receives_notifications(self):
        owner = self.initialize()
        got = []

        def listen():
            req = urllib.request.Request(
                self.base,
                headers={
                    "Authorization": "Bearer tok",
                    "Accept": "text/event-stream",
                    mh.SESSION_HEADER: owner,
                },
            )
            with urllib.request.urlopen(req, timeout=10) as r:
                for line in r:
                    if line.startswith(b"data:"):
                        got.append(line)
                        return

        t = threading.Thread(target=listen, daemon=True)
        t.start()
        deadline = time.monotonic() + 5
        while not self.server.hub.stream_count and time.monotonic() < deadline:
            time.sleep(0.02)
        # An intruder's stream is refused, so it cannot join the fan-out.
        self.assertEqual(
            self.call(method="GET", sid="y" * 32, accept="text/event-stream")[0], 404
        )
        self.assertEqual(self.server.hub.stream_count, 1)
        self.server.hub.publish({"jsonrpc": "2.0", "method": "notifications/progress"})
        t.join(5)
        self.assertEqual(len(got), 1)

    def test_delete_releases_ownership_and_ids_die_with_it(self):
        first = self.initialize()
        code, _, body = self.call(method="DELETE", sid=first)
        self.assertEqual(code, 200)
        # The old id is dead, and a new client may now claim the server.
        self.assertEqual(self.call(PING, first)[0], 404)
        second = self.initialize()
        self.assertNotEqual(first, second)
        self.assertEqual(self.call(PING, second)[0], 200)

    def test_reinitialize_by_the_owner_keeps_its_session(self):
        owner = self.initialize()
        code, headers, _ = self.call(INIT, owner)
        self.assertEqual(code, 200)
        self.assertEqual(headers[mh.SESSION_HEADER], owner)

    def test_an_idle_owner_is_evicted_and_its_state_closed(self):
        self.server.session_idle_seconds = 0.05
        old = self.initialize()
        closed = []
        real_close = self.server.mcp.close
        self.server.mcp.close = lambda: closed.append(1) or real_close()
        time.sleep(0.15)
        self.assertEqual(self.call(PING, old)[0], 404)
        new = self.initialize()
        self.assertNotEqual(old, new)
        self.assertEqual(closed, [1])

    def test_an_open_stream_keeps_the_owner_alive(self):
        self.server.session_idle_seconds = 0.05
        owner = self.initialize()
        stream = self.server.hub.subscribe()
        self.addCleanup(self.server.hub.unsubscribe, stream)
        time.sleep(0.15)
        self.assertEqual(self.call(INIT)[0], 409)
        self.assertTrue(self.server.owns(owner))


if __name__ == "__main__":
    unittest.main()
