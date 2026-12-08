from __future__ import annotations

import contextlib
import dataclasses
import gzip
import json
import os
import threading
import time
from collections import deque
from typing import Any, Deque, Dict, List, Optional

from core.models import REQUEST_ID_HEADER, ProxyRecord
from core.redaction import RedactionPolicy


CAPTURE_BODY_LIMIT = 1024 * 1024
CAPTURE_TOTAL_BYTES = 256 * 1024 * 1024


def _record_bytes(record: ProxyRecord) -> int:
    """Approximate memory a retained record costs: bodies, headers, URL."""
    req, resp = record.request, record.response
    headers = sum(len(k) + len(v) for k, v in req.headers.items())
    headers += sum(len(k) + len(v) for k, v in resp.headers.items())
    return len(req.body) + len(resp.body) + headers + len(req.url) + len(req.path)


def _open_private(path: str, mode: str, truncate: bool = False):
    """Open ``path`` with 0600 permissions, refusing to follow a symlink."""
    flags = os.O_CREAT | os.O_NOFOLLOW if hasattr(os, "O_NOFOLLOW") else os.O_CREAT
    flags |= os.O_WRONLY | (os.O_TRUNC if truncate else os.O_APPEND)
    fd = os.open(path, flags, 0o600)
    return os.fdopen(fd, mode, encoding=None if "b" in mode else "utf-8")


class RecordStore:
    def __init__(
        self,
        record_limit: int = 20000,
        spool_path: Optional[str] = None,
        spool_max_bytes: int = 50 * 1024 * 1024,
        spool_max_record_bytes: int = 16 * 1024,
        spool_read_max_line_bytes: int = 64 * 1024,
        redaction: Optional[RedactionPolicy] = None,
        capture_body_limit: int = CAPTURE_BODY_LIMIT,
        capture_total_bytes: int = CAPTURE_TOTAL_BYTES,
    ):
        self.redaction = redaction if redaction is not None else RedactionPolicy.from_env()
        self.capture_body_limit = max(0, capture_body_limit)
        self.capture_total_bytes = max(1024, capture_total_bytes)
        self._buffer_bytes = 0
        self.truncated_records = 0
        self.budget_evicted = 0
        self.buffer: Deque[ProxyRecord] = deque(maxlen=max(1000, record_limit))
        self.buffer_lock = threading.Lock()
        self.metrics_lock = threading.Lock()
        self.started_at = time.time()
        self.total_records = 0
        self.total_passed = 0
        self.total_blocked = 0
        self.total_uncertain = 0
        self.total_transport_errors = 0

        self.spool_path = spool_path
        self.spool_max_bytes = max(1024, spool_max_bytes)
        self.spool_max_record_bytes = max(256, spool_max_record_bytes)
        self.spool_read_max_line_bytes = max(1024, spool_read_max_line_bytes)
        self.spool_lock = threading.Lock()
        self.spool_fp = None
        if self.spool_path:
            spool_dir = os.path.dirname(self.spool_path)
            if spool_dir:
                os.makedirs(spool_dir, exist_ok=True)
            self.spool_fp = _open_private(self.spool_path, "a")

    @staticmethod
    def serialize_record(record: ProxyRecord) -> Dict[str, Any]:
        return {
            "timestamp": record.request.timestamp,
            "method": record.request.method,
            "host": record.request.host,
            "path": record.request.path,
            "status_code": record.response.status_code,
            "passed": record.passed,
            "blocked": record.blocked,
            "technique": record.technique_applied,
            "operations": dict(record.operations),
            "is_https": record.request.is_https,
            "response_time": record.response.response_time,
            "outcome": record.outcome,
            "transport_error": record.response.transport_error,
            "request_body_truncated": record.request.body_truncated,
            "response_body_truncated": record.response.body_truncated,
            "request_id": record.request.headers.get(REQUEST_ID_HEADER),
        }

    def _rotate_spool_if_needed_unlocked(self):
        if not self.spool_path or not self.spool_fp:
            return
        try:
            size = os.path.getsize(self.spool_path)
        except OSError:
            return
        if size < self.spool_max_bytes:
            return
        self.spool_fp.close()
        rotated = f"{self.spool_path}.1"
        gz_path = f"{rotated}.gz"
        with contextlib.suppress(OSError):
            os.remove(gz_path)
        with contextlib.suppress(OSError):
            os.remove(rotated)
        os.replace(self.spool_path, rotated)
        with open(rotated, "rb") as src, _open_private(
            gz_path, "wb", truncate=True
        ) as raw, gzip.GzipFile(fileobj=raw, mode="wb", compresslevel=6) as dst:
            dst.write(src.read())
        with contextlib.suppress(OSError):
            os.remove(rotated)
        self.spool_fp = _open_private(self.spool_path, "a")

    def spill_record(self, record: ProxyRecord):
        if not self.spool_fp:
            return
        data = self.serialize_record(record)
        payload = json.dumps(data, separators=(",", ":"))
        if len(payload.encode("utf-8")) > self.spool_max_record_bytes:
            payload = json.dumps(
                {
                    "timestamp": data.get("timestamp"),
                    "method": data.get("method"),
                    "host": data.get("host"),
                    "path": "<truncated>",
                    "status_code": data.get("status_code"),
                    "passed": data.get("passed"),
                    "blocked": data.get("blocked"),
                    "truncated": True,
                },
                separators=(",", ":"),
            )
        with self.spool_lock:
            self._rotate_spool_if_needed_unlocked()
            self.spool_fp.write(payload + "\n")
            self.spool_fp.flush()

    def append(self, record: ProxyRecord):
        with self.metrics_lock:
            self.total_records += 1
            if record.passed:
                self.total_passed += 1
            if record.blocked:
                self.total_blocked += 1
            if record.outcome == "uncertain":
                self.total_uncertain += 1
            elif record.outcome == "transport_error":
                self.total_transport_errors += 1
        # Metrics above use the live record; everything stored (memory, spool,
        # MCP output) is the redacted, size-bounded copy.
        stored, was_truncated = self._bound_bodies(self.redaction.record(record))
        size = _record_bytes(stored)
        with self.buffer_lock:
            if was_truncated:
                self.truncated_records += 1
            if self.buffer.maxlen and len(self.buffer) >= self.buffer.maxlen:
                oldest = self.buffer.popleft()
                self._buffer_bytes -= _record_bytes(oldest)
                self.spill_record(oldest)
            # Global byte budget: a record count cap alone does not bound memory.
            while self.buffer and self._buffer_bytes + size > self.capture_total_bytes:
                oldest = self.buffer.popleft()
                self._buffer_bytes -= _record_bytes(oldest)
                self.budget_evicted += 1
                self.spill_record(oldest)
            self.buffer.append(stored)
            self._buffer_bytes += size

    def _bound_bodies(self, record: ProxyRecord) -> "tuple[ProxyRecord, bool]":
        """Cap retained bodies; mark what was cut so truncation is reported."""
        limit = self.capture_body_limit
        req, resp = record.request, record.response
        cut_req, cut_resp = len(req.body) > limit, len(resp.body) > limit
        if not (cut_req or cut_resp):
            return record, False
        if cut_req:
            req = dataclasses.replace(req, body=req.body[:limit], body_truncated=True)
        if cut_resp:
            resp = dataclasses.replace(resp, body=resp.body[:limit], body_truncated=True)
        return dataclasses.replace(record, request=req, response=resp), True

    def get_records(self) -> List[ProxyRecord]:
        with self.buffer_lock:
            return list(self.buffer)

    def clear(self):
        with self.buffer_lock:
            self.buffer.clear()
            self._buffer_bytes = 0

    def get_spooled_records(self, limit: int = 200) -> List[Dict[str, Any]]:
        if not self.spool_path:
            return []
        entries: List[Dict[str, Any]] = []
        paths = [f"{self.spool_path}.1.gz", self.spool_path]
        for path in paths:
            if not os.path.exists(path):
                continue
            try:
                if path.endswith(".gz"):
                    with gzip.open(path, "rt", encoding="utf-8", errors="ignore") as f:
                        for ln in f:
                            ln = ln.strip()
                            if not ln:
                                continue
                            if len(ln.encode("utf-8")) > self.spool_read_max_line_bytes:
                                continue
                            with contextlib.suppress(Exception):
                                entries.append(json.loads(ln))
                else:
                    with open(path, "rt", encoding="utf-8", errors="ignore") as f:
                        for ln in f:
                            ln = ln.strip()
                            if not ln:
                                continue
                            if len(ln.encode("utf-8")) > self.spool_read_max_line_bytes:
                                continue
                            with contextlib.suppress(Exception):
                                entries.append(json.loads(ln))
            except Exception:
                continue
        return entries[-max(1, limit):]

    def get_metrics(self) -> Dict[str, Any]:
        now = time.time()
        uptime = max(0.001, now - self.started_at)
        with self.metrics_lock:
            total = self.total_records
            passed = self.total_passed
            blocked = self.total_blocked
            uncertain = self.total_uncertain
            transport_errors = self.total_transport_errors
        with self.buffer_lock:
            in_memory = len(self.buffer)
            memory_cap = self.buffer.maxlen or 0
            buffer_bytes = self._buffer_bytes
            truncated = self.truncated_records
            evicted = self.budget_evicted
        spool_size = 0
        if self.spool_path and os.path.exists(self.spool_path):
            with contextlib.suppress(OSError):
                spool_size = os.path.getsize(self.spool_path)
        return {
            "uptime_seconds": uptime,
            "total_records": total,
            "passed_records": passed,
            "blocked_records": blocked,
            "uncertain_records": uncertain,
            "transport_error_records": transport_errors,
            "pass_rate": (passed / total) if total else 0.0,
            "block_rate": (blocked / total) if total else 0.0,
            "records_per_second": (total / uptime),
            "in_memory_records": in_memory,
            "in_memory_capacity": memory_cap,
            "in_memory_bytes": buffer_bytes,
            "in_memory_byte_budget": self.capture_total_bytes,
            "truncated_records": truncated,
            "budget_evicted_records": evicted,
            "spool_file": self.spool_path,
            "spool_size_bytes": spool_size,
        }

    def close(self):
        if self.spool_fp:
            with self.spool_lock:
                self.spool_fp.close()
                self.spool_fp = None
