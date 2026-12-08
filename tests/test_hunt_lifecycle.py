"""FUNC-012: the server owns hunt threads; close() cancels and joins them."""

import asyncio
import os
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
from _deps import install_dependency_stubs  # noqa: E402

install_dependency_stubs()

import evilwaf.core.mcp_server as ms  # noqa: E402
from test_mcp_server import IN_SCOPE, call_tool, make_server  # noqa: E402


class SleepyHunter:
    """Awaits forever, like a hunt stuck in a slow scanner."""

    scanners_total = 3
    scanners_done = 0
    live_report = None

    def __init__(self):
        self.started = threading.Event()
        self.cancelled = threading.Event()

    async def hunt(self):
        self.started.set()
        try:
            await asyncio.sleep(60)
        except asyncio.CancelledError:
            self.cancelled.set()
            raise


class StubbornHunter(SleepyHunter):
    """Ignores cancellation until released: a scanner blocked mid-call."""

    def __init__(self):
        super().__init__()
        self.release = threading.Event()

    async def hunt(self):
        self.started.set()
        while not self.release.is_set():
            try:
                await asyncio.sleep(0.01)
            except asyncio.CancelledError:
                self.cancelled.set()
                # swallow: keep "working" until released
        return None


def hunt_threads():
    return [
        t for t in threading.enumerate() if t.name.startswith("evilwaf-hunt-") and t.is_alive()
    ]


def install(server, hunter):
    server._make_hunter = lambda host, args, **kw: hunter


class HuntLifecycleTest(unittest.TestCase):
    def test_close_cancels_a_running_hunt_and_no_thread_remains(self):
        server, _ = make_server()
        hunter = SleepyHunter()
        install(server, hunter)
        call_tool(server, "origin_hunt_start", {"target": IN_SCOPE})
        self.assertTrue(hunter.started.wait(5))
        self.assertEqual(len(hunt_threads()), 1)

        started = time.monotonic()
        result = server.close()
        self.assertLess(time.monotonic() - started, 3.0)

        self.assertTrue(hunter.cancelled.is_set())
        self.assertEqual(result["hunts"], {"cancelled": 1, "still_running": []})
        self.assertEqual(hunt_threads(), [])

    def test_a_cancelled_hunt_reports_state_cancelled_and_partial(self):
        server, _ = make_server()
        hunter = SleepyHunter()
        hunter.live_report = mock.Mock()
        install(server, hunter)
        _, start = call_tool(server, "origin_hunt_start", {"target": IN_SCOPE})
        self.assertTrue(hunter.started.wait(5))
        server.close()
        run = server._hunts[start["hunt_id"]]
        self.assertEqual(run.state, "cancelled")
        self.assertIsNone(run.error)
        self.assertIsNotNone(run.finished_at)

    def test_close_bounds_the_wait_and_reports_a_stubborn_hunt(self):
        server, _ = make_server()
        hunter = StubbornHunter()
        install(server, hunter)
        call_tool(server, "origin_hunt_start", {"target": IN_SCOPE})
        self.assertTrue(hunter.started.wait(5))
        self.addCleanup(hunter.release.set)

        started = time.monotonic()
        with mock.patch.object(ms, "HUNT_JOIN_TIMEOUT", 0.3):
            result = server._stop_hunts(timeout=0.3)
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertEqual(result["still_running"], ["h1"])
        self.assertEqual(result["cancelled"], 0)
        # Once the blocked work returns, nothing is left behind.
        hunter.release.set()
        for t in hunt_threads():
            t.join(5)
        self.assertEqual(hunt_threads(), [])

    def test_close_leaves_finished_hunts_alone(self):
        server, _ = make_server()
        run = ms.HuntRun("h9", IN_SCOPE, "example.com", 10)
        run.finished_at = time.time()
        run.report = object()
        server._hunts["h9"] = run
        self.assertEqual(server.close()["hunts"], {"cancelled": 0, "still_running": []})
        self.assertEqual(run.state, "complete")
        self.assertFalse(run.cancel())

    def test_cancel_before_the_loop_exists_still_stops_the_hunt(self):
        run = ms.HuntRun("h1", IN_SCOPE, "example.com", 10)
        self.assertTrue(run.cancel())
        self.assertTrue(run.cancelled)

    def test_start_racing_close_never_runs_the_hunt(self):
        server, _ = make_server()
        hunter = SleepyHunter()
        install(server, hunter)
        real_thread = threading.Thread

        class Racing(real_thread):
            def start(self):
                # close() lands after the run exists but before its loop does.
                server._hunts["h1"].cancel()
                super().start()

        with mock.patch.object(ms.threading, "Thread", Racing):
            call_tool(server, "origin_hunt_start", {"target": IN_SCOPE})
        server._hunts["h1"].thread.join(5)
        self.assertFalse(hunter.started.is_set())
        self.assertEqual(server._hunts["h1"].state, "cancelled")

    def test_cancel_tolerates_a_loop_that_already_closed(self):
        run = ms.HuntRun("h1", IN_SCOPE, "example.com", 10)
        run.loop = mock.Mock(call_soon_threadsafe=mock.Mock(side_effect=RuntimeError))
        run.task = mock.Mock()
        self.assertTrue(run.cancel())

    def test_http_delete_cancels_hunts_too(self):
        import json
        import urllib.request

        import evilwaf.core.mcp_http as mh
        from evilwaf.core.mcp_scope import TargetScope

        server, _ = mh.build_http_server(
            "127.0.0.1", 0, TargetScope([IN_SCOPE]), token="tok"
        )
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        sid = server.claim()
        hunter = SleepyHunter()
        install(server.mcp, hunter)
        call_tool(server.mcp, "origin_hunt_start", {"target": IN_SCOPE})
        self.assertTrue(hunter.started.wait(5))
        req = urllib.request.Request(
            f"http://127.0.0.1:{server.server_address[1]}{mh.MCP_PATH}",
            method="DELETE",
            headers={"Authorization": "Bearer tok", mh.SESSION_HEADER: sid},
        )
        with urllib.request.urlopen(req, timeout=10) as r:
            body = json.loads(r.read())
        self.assertEqual(body["closed"]["hunts"]["cancelled"], 1)
        self.assertEqual(hunt_threads(), [])


if __name__ == "__main__":
    unittest.main()
