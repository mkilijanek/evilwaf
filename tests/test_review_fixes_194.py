import os
import sys
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
from _deps import install_dependency_stubs  # noqa: E402

install_dependency_stubs()

from evilwaf.core import mcp_server as ms  # noqa: E402
from test_mcp_server import IN_SCOPE, call_tool, make_server  # noqa: E402


class _Body:
    def __init__(self, chunks):
        self._chunks = list(chunks)

    def read(self, n=-1):
        return self._chunks.pop(0) if self._chunks else b""


class _Endless:
    def read(self, n=-1):
        return b"x" * n


class DrainTest(unittest.TestCase):
    def test_small_body_is_counted_exactly(self):
        self.assertEqual(ms._drain(_Body([b"abc", b"de"])), (5, False))

    def test_endless_body_is_cut_at_the_limit(self):
        self.assertEqual(ms._drain(_Endless(), limit=100_000), (100_000, True))

    def test_empty_body(self):
        self.assertEqual(ms._drain(_Body([])), (0, False))


def _hunter(sleep):
    report = SimpleNamespace(
        origin_candidates=[],
        sorted_candidates=[],
        best_candidate=None,
        waf_vendor="unknown",
        waf_names=[],
        total_sources_checked=0,
        duration=0.0,
        source_stats={},
        verified_ips=[],
    )

    async def hunt():
        import asyncio

        await asyncio.sleep(sleep)
        return report

    return SimpleNamespace(
        hunt=hunt, live_report=report, scanners_done=0, scanners_total=1
    )


class SynchronousHuntBoundsTest(unittest.TestCase):
    def test_a_hunt_without_a_deadline_is_still_bounded(self):
        server, _ = make_server()
        with mock.patch.object(ms, "DEFAULT_HUNT_DEADLINE", 0.05), mock.patch.object(
            server, "_make_hunter", return_value=_hunter(30)
        ):
            started = time.monotonic()
            is_error, payload = call_tool(server, "origin_hunt", {"target": IN_SCOPE})
        self.assertFalse(is_error)
        self.assertLess(time.monotonic() - started, 5)
        self.assertTrue(payload["partial"])

    def test_synchronous_hunts_are_capped(self):
        server, _ = make_server()
        server._sync_hunts = ms.MAX_HUNTS
        with mock.patch.object(server, "_make_hunter", return_value=_hunter(0)):
            is_error, payload = call_tool(server, "origin_hunt", {"target": IN_SCOPE})
        self.assertTrue(is_error)
        self.assertIn("hunt cap reached", payload["error"])

    def test_the_slot_is_released_after_a_hunt(self):
        server, _ = make_server()
        with mock.patch.object(server, "_make_hunter", return_value=_hunter(0)):
            call_tool(server, "origin_hunt", {"target": IN_SCOPE})
        self.assertEqual(server._sync_hunts, 0)


class SessionReadsAreLockedTest(unittest.TestCase):
    def test_resolve_session_waits_for_the_state_lock(self):
        server, _ = make_server()
        done = threading.Event()

        def reader():
            try:
                server._resolve_session({})
            except ms.ToolError:
                pass
            done.set()

        with server._lock:
            t = threading.Thread(target=reader)
            t.start()
            self.assertFalse(done.wait(0.3))
        self.assertTrue(done.wait(5))
        t.join()

    def test_hunt_list_and_status_read_under_the_lock(self):
        server, _ = make_server()
        _, listing = call_tool(server, "origin_hunt_list")
        self.assertEqual(listing["count"], 0)
        is_error, payload = call_tool(server, "origin_hunt_status", {"hunt_id": "nope"})
        self.assertTrue(is_error)
        self.assertIn("unknown hunt_id", payload["error"])


if __name__ == "__main__":
    unittest.main()
