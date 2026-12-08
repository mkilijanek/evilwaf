"""FUNC-010: spool disk I/O is bounded, off the buffer lock, and observable."""

import gzip
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
from _deps import install_dependency_stubs  # noqa: E402

install_dependency_stubs()

import evilwaf.core.record_store as rs  # noqa: E402
from evilwaf.core.models import InterceptedRequest, InterceptedResponse, ProxyRecord  # noqa: E402
from evilwaf.core.redaction import RedactionPolicy  # noqa: E402


def rec(i=0, body=b""):
    return ProxyRecord(
        request=InterceptedRequest(host="h", path=f"/{i}", method="GET", body=body),
        response=InterceptedResponse(status_code=200),
        passed=True,
    )


def make(path, **kw):
    kw.setdefault("record_limit", 1000)
    kw.setdefault("redaction", RedactionPolicy("raw"))
    store = rs.RecordStore(spool_path=path, **kw)
    return store


class SpoolBoundsTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.path = os.path.join(self.d, "s.jsonl")

    def tearDown(self):
        import shutil

        shutil.rmtree(self.d, ignore_errors=True)

    def test_slow_rotation_does_not_block_appends_or_readers(self):
        store = make(self.path)
        self.addCleanup(store.close)
        gate = threading.Event()
        entered = threading.Event()
        real = store._rotate_spool_if_needed_unlocked

        def slow():
            entered.set()
            gate.wait(5)
            real()

        store._rotate_spool_if_needed_unlocked = slow
        for i in range(1001):  # the 1001st evicts the oldest
            store.append(rec(i))
        self.assertTrue(entered.wait(5))
        # The writer is stuck inside "rotation"; the buffer lock must be free.
        start = time.monotonic()
        store.append(rec(5000))
        store.get_records()
        store.get_metrics()
        self.assertLess(time.monotonic() - start, 1.0)
        gate.set()
        self.assertTrue(store.flush_spool())

    def test_a_full_queue_drops_and_counts_instead_of_blocking(self):
        store = make(self.path, spool_queue_size=1)
        self.addCleanup(store.close)
        gate = threading.Event()
        started = threading.Event()
        real = store.spill_record

        def stuck(record):
            started.set()
            gate.wait(5)
            real(record)

        store.spill_record = stuck
        for i in range(1000):
            store.append(rec(i))
        for i in range(1000, 1010):  # ten evictions into a one-slot queue
            store.append(rec(i))
        self.assertTrue(started.wait(5))
        metrics = store.get_metrics()
        self.assertGreaterEqual(metrics["spool_dropped_records"], 8)
        gate.set()
        store.flush_spool()

    def test_write_failures_are_counted_and_exposed(self):
        store = make(self.path)
        self.addCleanup(store.close)
        store.spool_fp.close()  # every write now raises ValueError
        store.spill_record(rec())
        m = store.get_metrics()
        self.assertEqual(m["spool_write_errors"], 1)
        self.assertEqual(m["spool_dropped_records"], 1)
        self.assertEqual(m["spool_last_error"], "ValueError")

    def test_disk_errors_are_counted(self):
        store = make(self.path)
        self.addCleanup(store.close)
        store.spool_fp.close()
        store.spool_fp = mock.Mock(
            write=mock.Mock(side_effect=OSError(28, "no space")), flush=mock.Mock()
        )
        store.spill_record(rec())
        self.assertEqual(store.get_metrics()["spool_last_error"], "OSError")

    def test_rotation_failure_is_counted_and_writing_continues(self):
        store = make(self.path, spool_max_bytes=1024)
        self.addCleanup(store.close)
        with open(self.path, "w") as fh:
            fh.write("x" * 2000)
        store.spool_fp.close()
        store.spool_fp = rs._open_private(self.path, "a")
        with mock.patch.object(rs.os, "replace", side_effect=OSError("denied")):
            with store.spool_lock:
                store._rotate_spool_if_needed_unlocked()
        self.assertEqual(store.get_metrics()["spool_write_errors"], 1)
        store.spill_record(rec())  # still writable
        self.assertEqual(store.get_metrics()["spool_write_errors"], 1)

    def test_rotation_streams_instead_of_reading_the_whole_file(self):
        store = make(self.path, spool_max_bytes=4096)
        self.addCleanup(store.close)
        with open(self.path, "w") as fh:
            fh.write(("y" * 99 + "\n") * 100)
        store.spool_fp.close()
        store.spool_fp = rs._open_private(self.path, "a")
        with mock.patch.object(
            rs.shutil, "copyfileobj", wraps=rs.shutil.copyfileobj
        ) as copy:
            with store.spool_lock:
                store._rotate_spool_if_needed_unlocked()
        copy.assert_called_once()
        with gzip.open(f"{self.path}.1.gz", "rt") as fh:
            self.assertEqual(len(fh.read().splitlines()), 100)

    def test_rotation_under_concurrent_load_loses_nothing_silently(self):
        store = make(self.path, spool_max_bytes=2048, spool_queue_size=100000)
        self.addCleanup(store.close)
        total = 3000

        def work(base):
            for i in range(total // 4):
                store.append(rec(base + i, body=b"z" * 50))

        threads = [threading.Thread(target=work, args=(n * 10000,)) for n in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(60)
        self.assertTrue(store.flush_spool(30))
        m = store.get_metrics()
        spooled = total - 1000  # records beyond the in-memory cap were evicted
        self.assertEqual(m["total_records"], total)
        self.assertEqual(m["spool_write_errors"], 0)
        self.assertEqual(m["spool_dropped_records"], 0)
        self.assertTrue(os.path.exists(f"{self.path}.1.gz"))
        # Rotation keeps one generation, so the survivors are a bounded tail.
        self.assertGreater(len(store.get_spooled_records(limit=100000)), 0)
        self.assertLessEqual(len(store.get_spooled_records(limit=100000)), spooled)

    def test_retrieval_holds_only_the_requested_tail(self):
        store = make(self.path, spool_max_bytes=10**9)
        self.addCleanup(store.close)
        with open(self.path, "w") as fh:
            for i in range(500):
                fh.write(json.dumps({"n": i}) + "\n")
        out = store.get_spooled_records(limit=7)
        self.assertEqual([e["n"] for e in out], list(range(493, 500)))
        self.assertEqual(len(store.get_spooled_records(limit=0)), 1)

    def test_oversize_and_garbage_lines_are_skipped_without_buffering_them(self):
        store = make(self.path, spool_read_max_line_bytes=1024)
        self.addCleanup(store.close)
        with open(self.path, "w") as fh:
            fh.write(json.dumps({"n": 1}) + "\n")
            fh.write("q" * 5000 + "\n")  # far over the line cap
            fh.write("\n")
            fh.write("not json\n")
            fh.write(json.dumps({"n": 2}) + "\n")
            fh.write("q" * 3000)  # oversize final line with no newline
        self.assertEqual([e["n"] for e in store.get_spooled_records()], [1, 2])

    def test_reading_survives_a_corrupt_gzip_generation(self):
        store = make(self.path)
        self.addCleanup(store.close)
        with open(f"{self.path}.1.gz", "wb") as fh:
            fh.write(b"not gzip")
        with open(self.path, "w") as fh:
            fh.write(json.dumps({"n": 9}) + "\n")
        self.assertEqual([e["n"] for e in store.get_spooled_records()], [9])

    def test_flush_reports_a_missed_deadline(self):
        store = make(self.path)
        self.addCleanup(store.close)
        store._spool_queue.put(rec())  # nothing drains it: worker is blocked
        with mock.patch.object(store, "spill_record", side_effect=lambda r: time.sleep(1)):
            store._spool_queue.put(rec())
            self.assertFalse(store.flush_spool(timeout=0.05))

    def test_close_stops_the_writer_and_is_idempotent(self):
        store = make(self.path)
        thread = store._spool_thread
        store.close()
        self.assertFalse(thread.is_alive())
        store.close()

    def test_enqueue_without_a_spool_is_a_no_op(self):
        store = rs.RecordStore(record_limit=1000, redaction=RedactionPolicy("raw"))
        store._enqueue_spill(rec())
        self.assertEqual(store._spool_queue.qsize(), 0)
        self.assertEqual(store.get_metrics()["spool_queue_depth"], 0)


if __name__ == "__main__":
    unittest.main()
