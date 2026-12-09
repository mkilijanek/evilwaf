"""Bounded per-connection HTTP/2 stream bookkeeping (FUNC-002).

The MITM relay keeps a small record per in-flight stream so it can emit a
ProxyRecord when the response ends. Without limits that state lives until the
connection closes, so a long-lived local connection that opens many streams
grows without bound. ``StreamTable`` caps both the number of tracked streams
(oldest evicted first) and the bytes captured per stream; forwarding is not
affected by either cap, only what is retained for the record.
"""

from __future__ import annotations

import threading
from collections import OrderedDict
from typing import Any, Dict, Optional

MAX_TRACKED_STREAMS = 256
MAX_CAPTURED_BODY = 1024 * 1024
MAX_TOTAL_STREAM_BODY = 32 * 1024 * 1024
MAX_RETAINED_RECORDS = 1000


class StreamTable:
    def __init__(
        self,
        max_streams: int = MAX_TRACKED_STREAMS,
        max_body: int = MAX_CAPTURED_BODY,
        max_total_body: int = MAX_TOTAL_STREAM_BODY,
    ) -> None:
        self._max_total_body = max(0, max_total_body)
        self._total_body = 0
        self._streams: "OrderedDict[int, Dict[str, Any]]" = OrderedDict()
        self._lock = threading.Lock()
        self._max_streams = max(1, max_streams)
        self._max_body = max(0, max_body)

    def open(self, stream_id: int, headers: Dict[str, str]) -> None:
        with self._lock:
            self._streams[stream_id] = {
                "headers": headers,
                "body": b"",
                "done": False,
                "truncated": False,
            }
            self._streams.move_to_end(stream_id)
            while len(self._streams) > self._max_streams:
                _, evicted = self._streams.popitem(last=False)
                self._total_body -= len(evicted["body"])

    def append_body(self, stream_id: int, data: bytes) -> None:
        with self._lock:
            entry = self._streams.get(stream_id)
            if entry is None:
                return
            room = min(
                self._max_body - len(entry["body"]),
                self._max_total_body - self._total_body,
            )
            if len(data) > room:
                entry["truncated"] = True
                data = data[: max(room, 0)]
            entry["body"] += data
            self._total_body += len(data)

    def mark_done(self, stream_id: int) -> None:
        with self._lock:
            entry = self._streams.get(stream_id)
            if entry is not None:
                entry["done"] = True

    def pop(self, stream_id: int) -> Optional[Dict[str, Any]]:
        with self._lock:
            entry = self._streams.pop(stream_id, None)
            if entry is not None:
                self._total_body -= len(entry["body"])
            return entry

    def ids(self) -> list:
        with self._lock:
            return list(self._streams)

    def __contains__(self, stream_id: int) -> bool:
        with self._lock:
            return stream_id in self._streams

    def __len__(self) -> int:
        with self._lock:
            return len(self._streams)
