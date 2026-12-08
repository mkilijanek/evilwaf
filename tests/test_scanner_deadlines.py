"""FUNC-009: a timed-out scanner cannot block the loop or keep starting work."""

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

import evilwaf.chemistry.origin_server_ip as o  # noqa: E402


class _Slow:
    """Simulated slow workers: block until released, count starts."""

    def __init__(self):
        self.release = threading.Event()
        self.started = []
        self.lock = threading.Lock()

    def call(self, n=0):
        with self.lock:
            self.started.append(n)
        self.release.wait(10)
        return f"done-{n}"


class BoundedExecutorTest(unittest.TestCase):
    def setUp(self):
        # Workers abandoned by an earlier test may still be draining.
        deadline = time.monotonic() + 5
        while o.BoundedExecutor.abandoned_workers() and time.monotonic() < deadline:
            time.sleep(0.02)
        self.base = o.BoundedExecutor.abandoned_workers()
        self.assertEqual(self.base, 0)

    def test_normal_use_returns_results_and_leaves_nothing_abandoned(self):
        async def go():
            loop = asyncio.get_running_loop()
            with o.BoundedExecutor(max_workers=3) as ex:
                return await asyncio.gather(
                    *[loop.run_in_executor(ex, lambda n=n: n * 2) for n in range(5)]
                )

        self.assertEqual(asyncio.run(go()), [0, 2, 4, 6, 8])
        self.assertEqual(o.BoundedExecutor.abandoned_workers(), self.base)

    def test_cancellation_does_not_wait_for_slow_workers(self):
        slow = _Slow()
        self.addCleanup(slow.release.set)

        async def scan():
            loop = asyncio.get_running_loop()
            with o.BoundedExecutor(max_workers=2) as ex:
                await asyncio.gather(
                    *[loop.run_in_executor(ex, slow.call, n) for n in range(10)]
                )

        async def go():
            started = time.monotonic()
            with self.assertRaises(asyncio.TimeoutError):
                await asyncio.wait_for(scan(), timeout=0.2)
            return time.monotonic() - started

        elapsed = asyncio.run(go())
        # The stock ThreadPoolExecutor would sit in shutdown(wait=True) for the
        # full 10s the workers block; the loop must be free at the deadline.
        self.assertLess(elapsed, 2.0)

    def test_queued_work_never_starts_after_the_deadline(self):
        slow = _Slow()
        self.addCleanup(slow.release.set)

        async def scan():
            loop = asyncio.get_running_loop()
            with o.BoundedExecutor(max_workers=2) as ex:
                await asyncio.gather(
                    *[loop.run_in_executor(ex, slow.call, n) for n in range(10)]
                )

        async def go():
            with self.assertRaises(asyncio.TimeoutError):
                await asyncio.wait_for(scan(), timeout=0.2)

        asyncio.run(go())
        slow.release.set()  # let the two running workers finish
        time.sleep(0.3)
        # Only the two that were already running ever started.
        self.assertEqual(len(slow.started), 2)

    def test_running_workers_are_counted_until_they_finish(self):
        slow = _Slow()
        self.addCleanup(slow.release.set)

        async def scan():
            loop = asyncio.get_running_loop()
            with o.BoundedExecutor(max_workers=2) as ex:
                await asyncio.gather(
                    *[loop.run_in_executor(ex, slow.call, n) for n in range(4)]
                )

        async def go():
            with self.assertRaises(asyncio.TimeoutError):
                await asyncio.wait_for(scan(), timeout=0.2)
            return o.BoundedExecutor.abandoned_workers() - self.base

        self.assertEqual(asyncio.run(go()), 2)
        slow.release.set()
        deadline = time.monotonic() + 3
        while (
            o.BoundedExecutor.abandoned_workers() != self.base
            and time.monotonic() < deadline
        ):
            time.sleep(0.02)
        self.assertEqual(o.BoundedExecutor.abandoned_workers(), self.base)

    def test_a_job_dequeued_after_abort_does_nothing(self):
        ex = o.BoundedExecutor(max_workers=1)
        gate = threading.Event()
        ran = []
        ex.submit(gate.wait, 5)  # occupies the only worker
        queued = ex.submit(ran.append, 1)
        ex.abort()
        gate.set()
        with self.assertRaises(Exception):
            queued.result(timeout=2)
        self.assertEqual(ran, [])
        # A direct submit after abort is also a no-op rather than new work.
        with self.assertRaises(RuntimeError):
            ex.submit(ran.append, 2)

    def test_a_job_that_dequeues_after_the_stop_flag_is_a_no_op(self):
        # The race the flag exists for: the job leaves the queue after abort
        # started but before cancel_futures could take it.
        ex = o.BoundedExecutor(max_workers=1)
        gate = threading.Event()
        ran = []
        ex.submit(gate.wait, 5)
        late = ex.submit(ran.append, 1)
        ex._stop.set()
        gate.set()
        self.assertIsNone(late.result(timeout=2))
        self.assertEqual(ran, [])
        ex.shutdown(wait=True)


class HunterDeadlineTest(unittest.TestCase):
    def test_a_slow_real_scanner_times_out_promptly_and_reports_workers(self):
        slow = _Slow()
        self.addCleanup(slow.release.set)
        seen = []
        hunter = o.OriginServerIPHunter(
            "example.com",
            verify=False,
            enrich=False,
            progress_callback=seen.append,
        )
        hunter._scanners = [o.DNSHistoryScanner("example.com")]
        hunter._scanner_timeout = 0.2
        hunter._waf_resolver = mock.Mock(detect=mock.Mock(return_value=("", [])))
        with mock.patch.object(o, "_fetch_url", side_effect=slow.call):
            started = time.monotonic()
            asyncio.run(hunter.hunt())
            elapsed = time.monotonic() - started
        self.assertLess(elapsed, 3.0)
        self.assertEqual(seen[0]["outcome"], "timeout")
        self.assertGreaterEqual(seen[0]["abandoned_workers"], 1)


if __name__ == "__main__":
    unittest.main()
