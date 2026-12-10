"""Model Context Protocol (MCP) server interface for EvilWAF.

Exposes the proxy, WAF detection, origin reconnaissance and rotation
subsystems as MCP tools over the stdio transport (newline-delimited
JSON-RPC 2.0). Implemented against the standard library only so the
repository's locked dependency set, ``pip-audit`` surface and coverage
gate stay unchanged.

Every tool that generates outbound traffic resolves its target through
:mod:`evilwaf.core.mcp_scope` first. The scope is empty unless the operator sets
``EVILWAF_MCP_ALLOWED_TARGETS`` or ``EVILWAF_MCP_SCOPE_FILE``, so an
unconfigured server cannot be used to probe anything.

Run with::

    EVILWAF_MCP_ALLOWED_TARGETS=target.example.com \
        python3 -m evilwaf.core.mcp_server
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import math
import os
import sys
import threading
import time
import urllib.parse
import urllib.request
import uuid
from collections import OrderedDict
from typing import Any, Callable, Dict, List, Optional, TextIO, Tuple

from evilwaf.core.managed_storage import ManagedStorage, StoragePolicyError
from evilwaf.core.destination_policy import (
    DestinationDenied,
    DestinationPolicy,
    pinned_session,
)
from evilwaf.core.mcp_scope import ScopeError, TargetScope, load_scope_from_env
from evilwaf.core.models import REQUEST_ID_HEADER

PROTOCOL_VERSION = "2025-06-18"
SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
_LOG = logging.getLogger("evilwaf.mcp")


def _internal_error(exc: BaseException, where: str = "") -> Dict[str, Any]:
    """Sanitized description of an unexpected failure, safe to return to a client.

    The full exception and traceback stay in the server log under the
    correlation id; the caller gets only the id and the exception type, never
    the message (which can carry local paths, URLs or credentials).
    """
    correlation_id = uuid.uuid4().hex[:12]
    _LOG.error(
        "internal error %s%s",
        correlation_id,
        f" in {where}" if where else "",
        exc_info=(type(exc), exc, exc.__traceback__),
    )
    return {
        "error": "internal error",
        "error_type": type(exc).__name__,
        "correlation_id": correlation_id,
    }


SERVER_NAME = "evilwaf"
SERVER_VERSION = "0.1.0"

# JSON-RPC 2.0 error codes.
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603


MAX_SESSIONS = 4


class ProxySession:
    """One running proxy, addressable by id.

    Sessions are capped so a model driving the server cannot exhaust ports or
    file descriptors by looping on proxy_start.
    """

    __slots__ = (
        "session_id",
        "interceptor",
        "target",
        "target_host",
        "started_at",
    )

    def __init__(
        self,
        session_id: str,
        interceptor: Any,
        target: str,
        target_host: str,
    ) -> None:
        self.session_id = session_id
        self.interceptor = interceptor
        self.target = target
        self.target_host = target_host
        self.started_at = time.time()

    def describe(self) -> Dict[str, Any]:
        return {
            "session_id": self.session_id,
            "target": self.target,
            "target_host": self.target_host,
            "listen_address": self.interceptor.get_listen_address(),
            "running": bool(self.interceptor.is_running()),
            "uptime_seconds": round(time.time() - self.started_at, 3),
        }


MAX_HUNTS = 4
# Largest response body the request probe reads; it only reports a length.
REQUEST_READ_MAX_BYTES = 1024 * 1024
# A synchronous origin_hunt with no deadline argument used to run unbounded.
DEFAULT_HUNT_DEADLINE = 900.0
# waf_detect only needs headers plus enough body to match signatures; an
# in-scope host answering with gigabytes must not exhaust memory.
WAF_DETECT_MAX_BYTES = 1024 * 1024
# How long close() waits, in total, for cancelled hunt threads to exit.
HUNT_JOIN_TIMEOUT = 5.0

# Requests a session may originate through request_send/request_replay.
# A model composing requests in a loop should not be able to mount a flood
# against an in-scope host by accident.
SEND_RATE_LIMIT = 30
SEND_RATE_WINDOW = 60.0


class RateLimiter:
    """Sliding-window counter; the server owns one shared by every session."""

    __slots__ = ("limit", "window", "_hits", "_lock")

    def __init__(self, limit: int = SEND_RATE_LIMIT, window: float = SEND_RATE_WINDOW):
        self.limit = limit
        self.window = window
        self._hits: List[float] = []
        self._lock = threading.Lock()

    def check_and_consume(self) -> Tuple[bool, float, int]:
        """Return (allowed, retry_after_seconds, remaining)."""
        now = time.monotonic()
        with self._lock:
            cutoff = now - self.window
            self._hits = [h for h in self._hits if h > cutoff]
            if len(self._hits) >= self.limit:
                retry = self._hits[0] + self.window - now
                return False, max(0.0, round(retry, 3)), 0
            self._hits.append(now)
            return True, 0.0, self.limit - len(self._hits)


class HuntRun:
    """One origin hunt running in a background thread.

    A hunt drives ten scanners with a 90s default timeout each, so the
    synchronous call can outlast a client's tool timeout. This lets the hunt
    outlive the call that started it and be polled instead.
    """

    __slots__ = (
        "hunt_id",
        "target",
        "target_host",
        "hunter",
        "thread",
        "started_at",
        "finished_at",
        "report",
        "error",
        "limit",
        "progress",
        "loop",
        "task",
        "cancelled",
    )

    def __init__(self, hunt_id: str, target: str, target_host: str, limit: int) -> None:
        self.hunt_id = hunt_id
        self.target = target
        self.target_host = target_host
        self.limit = limit
        self.hunter: Any = None
        self.thread: Optional[threading.Thread] = None
        self.started_at = time.time()
        self.finished_at: Optional[float] = None
        self.report: Any = None
        self.error: Optional[str] = None
        self.progress: List[Dict[str, Any]] = []
        self.loop: Any = None
        self.task: Any = None
        self.cancelled = False

    def cancel(self) -> bool:
        """Ask the hunt to stop. The hunt thread owns the loop; we only signal it.

        False if the hunt already finished. Safe to call before the loop
        exists: the worker checks ``cancelled`` as it starts.
        """
        if self.finished_at is not None:
            return False
        self.cancelled = True
        loop, task = self.loop, self.task
        if loop is not None and task is not None:
            try:
                loop.call_soon_threadsafe(task.cancel)
            except RuntimeError:
                # The loop closed between the check and the call: it is ending.
                pass
        return True

    @property
    def state(self) -> str:
        if self.error is not None:
            return "failed"
        if self.finished_at is not None:
            return "cancelled" if self.cancelled and self.report is None else "complete"
        return "running"


def _drain(response: Any, limit: int = REQUEST_READ_MAX_BYTES) -> "tuple[int, bool]":
    """Count up to ``limit`` body bytes; a hostile server must not fill memory."""
    total = 0
    while total <= limit:
        chunk = response.read(min(65536, limit + 1 - total))
        if not chunk:
            return total, False
        total += len(chunk)
    return limit, True


class ToolError(Exception):
    """A tool failed in a way the model should see and can act on."""


def _str_arg(
    args: Dict[str, Any], name: str, required: bool = True, default: str = ""
) -> str:
    value = args.get(name, default)
    if value in (None, "") and required:
        raise ToolError(f"missing required argument {name!r}")
    if value is None:
        return default
    if not isinstance(value, str):
        raise ToolError(f"argument {name!r} must be a string")
    return value


def _int_arg(
    args: Dict[str, Any],
    name: str,
    default: int,
    minimum: Optional[int] = None,
    maximum: Optional[int] = None,
) -> int:
    value = args.get(name, default)
    if value is None:
        value = default
    if isinstance(value, bool) or not isinstance(value, int):
        raise ToolError(f"argument {name!r} must be an integer")
    if minimum is not None and value < minimum:
        raise ToolError(f"argument {name!r} must be >= {minimum}")
    if maximum is not None and value > maximum:
        raise ToolError(f"argument {name!r} must be <= {maximum}")
    return int(value)


def _bool_arg(args: Dict[str, Any], name: str, default: bool) -> bool:
    value = args.get(name, default)
    if value is None:
        return default
    if not isinstance(value, bool):
        raise ToolError(f"argument {name!r} must be a boolean")
    return value


def _float_arg(
    args: Dict[str, Any],
    name: str,
    default: float,
    minimum: Optional[float] = None,
    maximum: Optional[float] = None,
) -> float:
    value = args.get(name, default)
    if value is None:
        value = default
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ToolError(f"argument {name!r} must be a number")
    value = float(value)
    if not math.isfinite(value):
        raise ToolError(f"argument {name!r} must be a finite number")
    if minimum is not None and value < minimum:
        raise ToolError(f"argument {name!r} must be >= {minimum}")
    if maximum is not None and value > maximum:
        raise ToolError(f"argument {name!r} must be <= {maximum}")
    return value


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Keep a 301/302 visible instead of following it.

    A redirect is a WAF signal worth seeing - some deployments answer a
    blocked request with a redirect to a challenge page.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        return None


def _str_map_arg(args: Dict[str, Any], name: str) -> Dict[str, str]:
    """Coerce an optional object of string values, rejecting anything else."""
    raw = args.get(name)
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ToolError(f"{name!r} must be an object of string values")
    out: Dict[str, str] = {}
    for key, value in raw.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise ToolError(f"{name!r} must map strings to strings")
        out[key] = value
    return out


def _record_origin(request: Any, fallback: str) -> str:
    """Rebuild the origin a captured request was sent to.

    The record keeps host, port and is_https separately, so composing from
    host alone silently retargets a replay at port 80.
    """
    host = getattr(request, "host", "") or ""
    if not host:
        return fallback
    scheme = "https" if getattr(request, "is_https", False) else "http"
    port = int(getattr(request, "port", 0) or 0)
    default = 443 if scheme == "https" else 80
    if ":" in host or port in (0, default):
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


# Characters left alone when encoding a request target. '%' is safe so a
# caller's own percent-escapes survive; send a literal percent as %25.
_PATH_SAFE = "/%:@&=+$,;!*'()[]~-._"
_QUERY_SAFE = _PATH_SAFE + "?"


def _encode_request_target(path: str, query: str) -> Tuple[str, str]:
    """Percent-encode a payload so it can ride in the request line.

    Payloads routinely contain spaces, quotes and angle brackets - exactly
    what WAF rules look for - and an unencoded space makes the request
    unsendable rather than blocked. Encoding is idempotent for input that is
    already escaped.
    """
    return (
        urllib.parse.quote(path, safe=_PATH_SAFE),
        urllib.parse.quote(query, safe=_QUERY_SAFE),
    )


def _compose_url(target: str, path: str) -> str:
    """Build an absolute URL from a target and an optional path.

    The target may already be a URL, a bare host or host:port; a path may be
    absolute, relative or carry a query string.
    """
    base = target if "://" in target else f"http://{target}"
    parsed = urllib.parse.urlsplit(base)
    scheme = (parsed.scheme or "http").lower()
    if scheme not in ("http", "https"):
        # urllib would otherwise open ftp:// and file:// directly, bypassing
        # both the proxy and the destination policy.
        raise ToolError(f"unsupported URL scheme {scheme!r}; use http or https")
    netloc = parsed.netloc or parsed.path
    if not path:
        chosen = parsed.path if parsed.netloc else "/"
        query = parsed.query
    elif path.startswith(("http://", "https://")):
        raise ToolError(
            "path must be a path, not an absolute URL; the host comes from "
            "target so it can be scope-checked"
        )
    else:
        split = urllib.parse.urlsplit(path if path.startswith("/") else "/" + path)
        chosen, query = split.path, split.query
    safe_path, safe_query = _encode_request_target(chosen or "/", query)
    return urllib.parse.urlunsplit((scheme, netloc, safe_path, safe_query, ""))


class EvilWAFMCPServer:
    """Transport-agnostic MCP request handler.

    ``handle_message`` takes a decoded JSON-RPC message and returns the
    response to send, or ``None`` for notifications. Keeping the transport
    out of this class is what makes the server unit-testable without pipes.
    """

    def __init__(
        self,
        scope: Optional[TargetScope] = None,
        interceptor_factory: Optional[Callable[..., Any]] = None,
        notification_sink: Optional[Callable[[Dict[str, Any]], None]] = None,
        storage: Optional[ManagedStorage] = None,
        resolver: Optional[Callable[..., Any]] = None,
    ):
        self._scope = scope if scope is not None else TargetScope()
        self._policy = DestinationPolicy(self._scope, resolver=resolver)
        self._storage = storage if storage is not None else ManagedStorage()
        self._interceptor_factory = interceptor_factory
        self._sessions: "OrderedDict[str, ProxySession]" = OrderedDict()
        self._session_seq = 0
        # One budget for the whole server: a per-session budget was reset by
        # proxy_stop/proxy_start and multiplied by the number of sessions.
        self._send_limiter = RateLimiter()
        self._hunts: "OrderedDict[str, HuntRun]" = OrderedDict()
        self._hunt_seq = 0
        self._notification_sink = notification_sink
        self._lock = threading.RLock()
        self._sync_hunts = 0
        self._initialized = False

        self._handlers: Dict[str, Callable[[Dict[str, Any]], Any]] = {
            "initialize": self._handle_initialize,
            "ping": lambda params: {},
            "tools/list": self._handle_tools_list,
            "tools/call": self._handle_tools_call,
            "resources/list": self._handle_resources_list,
            "resources/templates/list": self._handle_resource_templates_list,
            "resources/read": self._handle_resources_read,
            "prompts/list": self._handle_prompts_list,
            "prompts/get": self._handle_prompts_get,
        }
        self._tools: Dict[str, Tuple[Dict[str, Any], Callable[[Dict[str, Any]], Any]]]
        self._tools = self._build_tools()

    # ---------------------------------------------------------------- scope

    @property
    def scope(self) -> TargetScope:
        return self._scope

    def _require_scope(self, target: str) -> str:
        try:
            return self._scope.require(target)
        except ScopeError as exc:
            raise ToolError(f"authorization scope refused target: {exc}") from exc

    def _managed_path(self, user_path: str, directory: bool) -> str:
        try:
            if directory:
                return str(self._storage.resolve_dir(user_path))
            return str(self._storage.resolve_file(user_path))
        except (StoragePolicyError, OSError) as exc:
            raise ToolError(f"path refused by storage policy: {exc}") from exc

    # -------------------------------------------------------------- plumbing

    def handle_message(self, message: Any) -> Optional[Dict[str, Any]]:
        if not isinstance(message, dict):
            return _error_response(None, INVALID_REQUEST, "request must be an object")

        msg_id = message.get("id")
        method = message.get("method")
        is_notification = "id" not in message

        if not isinstance(method, str):
            if is_notification:
                return None
            return _error_response(msg_id, INVALID_REQUEST, "missing method")

        params = message.get("params") or {}
        if not isinstance(params, dict):
            if is_notification:
                return None
            return _error_response(msg_id, INVALID_PARAMS, "params must be an object")

        if is_notification:
            if method == "notifications/initialized":
                self._initialized = True
            return None

        handler = self._handlers.get(method)
        if handler is None:
            return _error_response(
                msg_id, METHOD_NOT_FOUND, f"unknown method {method!r}"
            )

        try:
            result = handler(params)
        except ToolError as exc:
            return _error_response(msg_id, INVALID_PARAMS, str(exc))
        except Exception as exc:  # pragma: no cover - defensive
            info = _internal_error(exc, f"method {method}")
            return _error_response(
                msg_id,
                INTERNAL_ERROR,
                f"internal error (correlation id {info['correlation_id']})",
            )
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    def _handle_initialize(self, params: Dict[str, Any]) -> Dict[str, Any]:
        requested = params.get("protocolVersion")
        version = (
            requested
            if isinstance(requested, str) and requested in SUPPORTED_PROTOCOL_VERSIONS
            else PROTOCOL_VERSION
        )
        return {
            "protocolVersion": version,
            "capabilities": {
                "tools": {"listChanged": False},
                "resources": {"listChanged": False, "subscribe": False},
                "prompts": {"listChanged": False},
            },
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
            "instructions": (
                "EvilWAF MCP server for authorized WAF testing. Every tool that "
                "sends traffic is restricted to the operator-configured target "
                "scope; call scope_describe first to see what is in scope. "
                "Treat refusals as authorization boundaries, not errors to retry."
            ),
        }

    def _handle_tools_list(self, params: Dict[str, Any]) -> Dict[str, Any]:
        return {"tools": [schema for schema, _ in self._tools.values()]}

    def _handle_tools_call(self, params: Dict[str, Any]) -> Dict[str, Any]:
        name = params.get("name")
        if not isinstance(name, str):
            raise ToolError("tools/call requires a string 'name'")
        entry = self._tools.get(name)
        if entry is None:
            raise ToolError(f"unknown tool {name!r}")

        args = params.get("arguments") or {}
        if not isinstance(args, dict):
            raise ToolError("'arguments' must be an object")

        _schema, impl = entry
        try:
            payload = impl(args)
        except ToolError as exc:
            return _tool_result({"error": str(exc)}, is_error=True)
        except Exception as exc:
            return _tool_result(_internal_error(exc, f"tool {name}"), is_error=True)
        return _tool_result(payload)

    # ------------------------------------------------------------ resources

    SCOPE_URI = "evilwaf://scope"
    CA_URI = "evilwaf://ca/certificate"
    RECORD_URI_PREFIX = "evilwaf://records/"
    SPOOL_URI_PREFIX = "evilwaf://spool/"

    def _handle_resources_list(self, params: Dict[str, Any]) -> Dict[str, Any]:
        """Concrete resources readable right now.

        The scope is always present; everything else depends on a live proxy
        session, so the list reflects what a read would actually return
        rather than advertising URIs that would immediately fail.
        """
        resources: List[Dict[str, Any]] = [
            {
                "uri": self.SCOPE_URI,
                "name": "Authorization scope",
                "description": (
                    "The hosts this server is permitted to generate traffic "
                    "against. Read this before planning any work."
                ),
                "mimeType": "application/json",
            }
        ]
        with self._lock:
            live = list(self._sessions.values())
        single = len(live) == 1
        for session in live:
            # With one session the short URIs are unambiguous and match the
            # single-session docs. With several, every URI names its session so
            # a listed URI is never ambiguous.
            prefix = "" if single else f"sessions/{session.session_id}/"
            suffix = "" if single else f" [{session.session_id}]"
            resources.append(
                {
                    "uri": f"evilwaf://{prefix}ca/certificate",
                    "name": f"MITM CA certificate{suffix}",
                    "description": (
                        "PEM for the generated CA. Trust it in the client "
                        "under test so HTTPS interception does not fail "
                        "certificate validation."
                    ),
                    "mimeType": "application/x-pem-file",
                }
            )
            for index in range(len(session.interceptor.get_records())):
                resources.append(
                    {
                        "uri": f"evilwaf://{prefix}records/{index}",
                        "name": f"Captured record {index}{suffix}",
                        "description": (
                            "One request/response pair with its pass or block "
                            "verdict."
                        ),
                        "mimeType": "application/json",
                    }
                )
        return {"resources": resources}

    def _handle_resource_templates_list(self, params: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "resourceTemplates": [
                {
                    "uriTemplate": self.RECORD_URI_PREFIX + "{index}",
                    "name": "Captured record by index",
                    "description": (
                        "Drill into a single record without re-fetching the "
                        "whole list. Index is 0-based over the in-memory "
                        "buffer, oldest first."
                    ),
                    "mimeType": "application/json",
                },
                {
                    "uriTemplate": self.SPOOL_URI_PREFIX + "{limit}",
                    "name": "Spooled record archive readback",
                    "description": (
                        "Records evicted from the in-memory buffer to the "
                        "JSONL spool. The segment is the maximum number of "
                        "records to read back."
                    ),
                    "mimeType": "application/json",
                },
            ]
        }

    def _resource_scope(self) -> Tuple[str, str]:
        return "application/json", _dumps(self._tool_scope_describe({}))

    def _resource_ca(self, args: Dict[str, Any]) -> Tuple[str, str]:
        interceptor = self._active_interceptor(args)
        paths = dict(interceptor.export_ca_certificates(None) or {})
        pem_path = (
            paths.get("ca_cert")
            or paths.get("cert")
            or next(
                (v for k, v in sorted(paths.items()) if str(v).endswith(".pem")), None
            )
        )
        if not pem_path:
            raise ToolError(
                "the proxy session exported no CA certificate path; "
                f"available keys: {sorted(paths)}"
            )
        try:
            with open(pem_path, "r", encoding="utf-8") as handle:
                return "application/x-pem-file", handle.read()
        except OSError as exc:
            _internal_error(exc, "resource ca")
            raise ToolError("cannot read the CA certificate") from exc

    def _resource_record(self, raw_index: str, args: Dict[str, Any]) -> Tuple[str, str]:
        try:
            index = int(raw_index)
        except ValueError:
            raise ToolError(
                f"record index must be an integer, got {raw_index!r}"
            ) from None
        interceptor = self._active_interceptor(args)
        records = interceptor.get_records()
        if index < 0 or index >= len(records):
            raise ToolError(
                f"no record at index {index}; {len(records)} record(s) buffered"
            )
        payload = self._summarize_record(records[index])
        self._require_recorded_host(payload)
        return "application/json", _dumps(payload)

    def _resource_spool(self, raw_limit: str, args: Dict[str, Any]) -> Tuple[str, str]:
        try:
            limit = int(raw_limit)
        except ValueError:
            raise ToolError(
                f"spool limit must be an integer, got {raw_limit!r}"
            ) from None
        if limit < 1 or limit > 500:
            raise ToolError("spool limit must be between 1 and 500")
        interceptor = self._active_interceptor(args)
        rows = list(interceptor.get_spooled_records(limit=limit) or [])
        for row in rows:
            self._require_recorded_host(row)
        return "application/json", _dumps({"returned": len(rows), "records": rows})

    def _require_recorded_host(self, payload: Dict[str, Any]) -> None:
        """Re-check a captured record's host against the current scope.

        proxy_start already gates the target, so a buffered record is
        in-scope by construction. This matters when the scope is narrowed
        after capture: stale records for a host no longer authorized must not
        be readable just because they were collected earlier.
        """
        host = payload.get("host")
        if not isinstance(host, str) or not host:
            return
        self._require_scope(host)

    SESSION_URI_PREFIX = "evilwaf://sessions/"

    @staticmethod
    def _split_session_uri(uri: str) -> Tuple[Dict[str, Any], str]:
        """Peel the sessions/{id}/ segment off a resource URI.

        Returns resolver args plus the remaining path, so the qualified and
        unqualified forms share one implementation.
        """
        rest = uri[len(EvilWAFMCPServer.SESSION_URI_PREFIX) :]
        session_id, _, tail = rest.partition("/")
        if not session_id or not tail:
            raise ToolError(
                "session resource uri must look like "
                f"{EvilWAFMCPServer.SESSION_URI_PREFIX}<id>/records/<index>, "
                f"got {uri!r}"
            )
        return {"session_id": session_id}, tail

    def _handle_resources_read(self, params: Dict[str, Any]) -> Dict[str, Any]:
        uri = params.get("uri")
        if not isinstance(uri, str) or not uri:
            raise ToolError("resources/read requires a string 'uri'")

        if uri == self.SCOPE_URI:
            mime, text = self._resource_scope()
            return {"contents": [{"uri": uri, "mimeType": mime, "text": text}]}

        if uri.startswith(self.SESSION_URI_PREFIX):
            args, path = self._split_session_uri(uri)
        elif uri.startswith("evilwaf://"):
            args, path = {}, uri[len("evilwaf://") :]
        else:
            raise ToolError(f"unknown resource uri {uri!r}")

        if path == "ca/certificate":
            mime, text = self._resource_ca(args)
        elif path.startswith("records/"):
            mime, text = self._resource_record(path[len("records/") :], args)
        elif path.startswith("spool/"):
            mime, text = self._resource_spool(path[len("spool/") :], args)
        else:
            raise ToolError(f"unknown resource uri {uri!r}")

        return {"contents": [{"uri": uri, "mimeType": mime, "text": text}]}

    # -------------------------------------------------------------- prompts

    def _scope_preamble(self) -> str:
        """Every prompt opens with this, so scope is in context before tools."""
        if self._scope.is_empty():
            return (
                "AUTHORIZATION: no scope is configured on this server, so every "
                "traffic-generating tool will refuse. Stop and tell the operator "
                "to set EVILWAF_MCP_ALLOWED_TARGETS or EVILWAF_MCP_SCOPE_FILE to "
                "the hosts they are explicitly authorized to test. Do not attempt "
                "to work around this."
            )
        return (
            "AUTHORIZATION: this server is restricted to "
            f"{', '.join(self._scope.entries)}. Anything outside that is refused, "
            "and a refusal is an authorization boundary, not an error to retry or "
            "work around. Confirm the target is in scope with scope_describe "
            "before sending traffic."
        )

    def _prompt_definitions(self) -> Dict[str, Dict[str, Any]]:
        target_arg = {
            "name": "target",
            "description": "Target URL or host, which must be inside the scope.",
            "required": True,
        }
        return {
            "waf_bypass_assessment": {
                "description": (
                    "Fingerprint the WAF, run traffic through the proxy and "
                    "report which techniques passed or were blocked."
                ),
                "arguments": [target_arg],
                "body": (
                    "Assess WAF bypass behaviour for {target}.\n\n"
                    "1. scope_describe with target={target} to confirm it is "
                    "authorized.\n"
                    "2. waf_detect against {target} to fingerprint the vendor.\n"
                    "3. proxy_start with target={target}; note the listen "
                    "address it returns.\n"
                    "4. Drive the tool under test through that proxy address.\n"
                    "5. proxy_get_metrics for pass and block counts, then "
                    "proxy_get_records to see which requests were blocked.\n"
                    "6. proxy_stop when finished.\n\n"
                    "Report what the evidence supports: a request passing the "
                    "WAF is not proof the payload reached anything exploitable."
                ),
            },
            "origin_discovery": {
                "description": (
                    "Hunt for the origin behind a WAF or CDN, then confirm a "
                    "candidate by addressing it directly."
                ),
                "arguments": [target_arg],
                "body": (
                    "Find the origin server behind {target}.\n\n"
                    "1. scope_describe with target={target}.\n"
                    "2. origin_hunt against {target}. This fans out many "
                    "outbound probes, so run it once and work from the "
                    "result.\n"
                    "3. Read the candidate grades, not just the confidence "
                    "numbers. A content match can be another CDN node, a "
                    "shared host or a cache; a certificate match is bound to "
                    "the name.\n"
                    "4. To confirm a candidate, proxy_start with "
                    "target={target} and override_ip set to that IP, then send "
                    "traffic and compare responses. override_ip is scope "
                    "checked separately, so an unauthorized IP is refused.\n"
                    "5. proxy_stop when finished.\n\n"
                    "State the evidence grade for any IP you report."
                ),
            },
            "rate_limit_evasion": {
                "description": (
                    "Observe rate limiting and rotate identity between "
                    "requests when blocks appear."
                ),
                "arguments": [target_arg],
                "body": (
                    "Investigate rate limiting on {target}.\n\n"
                    "1. scope_describe with target={target}.\n"
                    "2. rotation_status to see which layers are available; Tor "
                    "and TLS rotation need their own setup.\n"
                    "3. proxy_start with target={target}.\n"
                    "4. Drive traffic and poll proxy_get_metrics; a rising "
                    "blocked_records count is the signal.\n"
                    "5. When blocks appear, rotation_rotate the relevant layer "
                    "and compare the block rate before and after.\n"
                    "6. proxy_stop when finished.\n\n"
                    "Keep volume proportionate to what the engagement "
                    "authorizes; this is a rate limit study, not a load test."
                ),
            },
        }

    def _handle_prompts_list(self, params: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "prompts": [
                {
                    "name": name,
                    "description": spec["description"],
                    "arguments": spec["arguments"],
                }
                for name, spec in self._prompt_definitions().items()
            ]
        }

    def _handle_prompts_get(self, params: Dict[str, Any]) -> Dict[str, Any]:
        name = params.get("name")
        if not isinstance(name, str):
            raise ToolError("prompts/get requires a string 'name'")
        spec = self._prompt_definitions().get(name)
        if spec is None:
            raise ToolError(f"unknown prompt {name!r}")

        args = params.get("arguments") or {}
        if not isinstance(args, dict):
            raise ToolError("'arguments' must be an object")
        target = args.get("target")
        if not isinstance(target, str) or not target:
            raise ToolError(f"prompt {name!r} requires a string 'target' argument")

        text = f"{self._scope_preamble()}\n\n" + spec["body"].format(target=target)
        return {
            "description": spec["description"],
            "messages": [{"role": "user", "content": {"type": "text", "text": text}}],
        }

    # ----------------------------------------------------------- tool table

    def _build_tools(
        self,
    ) -> Dict[str, Tuple[Dict[str, Any], Callable[[Dict[str, Any]], Any]]]:
        target_prop = {
            "type": "string",
            "description": "Target URL, hostname or host:port. Must be inside the "
            "operator-configured authorization scope.",
        }
        hunt_props = {
            "verify": {
                "type": "boolean",
                "description": "Probe candidates to confirm they serve the "
                "target (default true).",
            },
            "enrich": {
                "type": "boolean",
                "description": "Annotate candidates with ASN/org/country "
                "(default true).",
            },
            "scanner_concurrency": {
                "type": "integer",
                "description": "Scanners to run in parallel (default 4).",
                "minimum": 1,
                "maximum": 16,
            },
            "scanner_timeout": {
                "type": "number",
                "description": "Per-scanner timeout in seconds (default 90).",
                "minimum": 5,
                "maximum": 600,
            },
            "limit": {
                "type": "integer",
                "description": "Maximum candidates to return (default 10).",
                "minimum": 1,
                "maximum": 100,
            },
        }
        session_prop = {
            "type": "string",
            "description": "Which proxy session to act on, from proxy_start or "
            "proxy_list_sessions. Optional while exactly one session is open; "
            "required once several are, so an ambiguous call fails instead of "
            "picking one.",
        }

        def tool(
            name: str,
            description: str,
            properties: Dict[str, Any],
            required: List[str],
            impl: Callable[[Dict[str, Any]], Any],
            read_only: bool = True,
            destructive: bool = False,
            open_world: bool = False,
        ) -> Tuple[str, Tuple[Dict[str, Any], Callable[[Dict[str, Any]], Any]]]:
            schema = {
                "name": name,
                "description": description,
                "inputSchema": {
                    "type": "object",
                    "properties": properties,
                    "required": required,
                    "additionalProperties": False,
                },
                "annotations": {
                    "readOnlyHint": read_only,
                    "destructiveHint": destructive,
                    "openWorldHint": open_world,
                },
            }
            return name, (schema, impl)

        entries = [
            tool(
                "scope_describe",
                "Report the authorization scope this server will act within, and "
                "optionally test whether a specific target is permitted. Always "
                "safe to call and makes no network requests.",
                {
                    "target": {
                        "type": "string",
                        "description": "Optional target to test against the scope.",
                    }
                },
                [],
                self._tool_scope_describe,
            ),
            tool(
                "proxy_start",
                "Start the intercepting proxy in the background and return its "
                "listen address. Tools that support --proxy can then be pointed "
                "at it. Returns a session_id; up to "
                f"{MAX_SESSIONS} sessions can run concurrently, so use "
                "listen_port 0 to avoid port clashes.",
                {
                    "target": target_prop,
                    "listen_host": {
                        "type": "string",
                        "description": "Local bind address (default 127.0.0.1). "
                        "Must be a loopback address unless the operator set "
                        "EVILWAF_MCP_ALLOW_REMOTE_LISTEN=1.",
                    },
                    "listen_port": {
                        "type": "integer",
                        "description": "Local bind port. Use 0 to let the OS pick "
                        "a free port (default 8080).",
                        "minimum": 0,
                        "maximum": 65535,
                    },
                    "intercept_https": {
                        "type": "boolean",
                        "description": "MITM CONNECT tunnels with generated certs "
                        "(default true). False tunnels them opaquely.",
                    },
                    "override_ip": {
                        "type": "string",
                        "description": "Send upstream traffic to this IP instead of "
                        "resolving the target (origin-direct testing). "
                        "Must also be in scope.",
                    },
                    "record_limit": {
                        "type": "integer",
                        "description": "Bound on in-memory traffic records "
                        "(default 20000, floor 1000).",
                        "minimum": 0,
                    },
                    "record_spool_path": {
                        "type": "string",
                        "description": "Optional JSONL file, relative to the managed "
                        "storage root (EVILWAF_MCP_STORAGE_DIR), for records "
                        "evicted once the in-memory cap is reached. Paths "
                        "outside the root or through symlinks are refused.",
                    },
                },
                ["target"],
                self._tool_proxy_start,
                read_only=False,
                open_world=True,
            ),
            tool(
                "proxy_list_sessions",
                "List every open proxy session with its id, target, listen "
                "address and uptime. Use the ids with the other proxy tools "
                "when more than one session is running.",
                {},
                [],
                self._tool_proxy_list_sessions,
            ),
            tool(
                "proxy_stop",
                "Stop a proxy session and release its listening socket. Captured "
                "records stay readable until proxy_clear_records. Pass all=true "
                "to stop every open session.",
                {
                    "session_id": session_prop,
                    "all": {
                        "type": "boolean",
                        "description": "Stop every open session (default false).",
                    },
                },
                [],
                self._tool_proxy_stop,
                read_only=False,
                destructive=True,
            ),
            tool(
                "proxy_status",
                "Report whether a proxy session is running, its listen address, "
                "target and HTTPS interception counters.",
                {
                    "session_id": session_prop,
                },
                [],
                self._tool_proxy_status,
            ),
            tool(
                "proxy_get_records",
                "Return captured request/response records, newest last. Each "
                "record carries the request line, status code, timing and the "
                "pass/block verdict used for WAF analysis.",
                {
                    "session_id": session_prop,
                    "limit": {
                        "type": "integer",
                        "description": "Maximum records to return (default 50, max 500).",
                        "minimum": 1,
                        "maximum": 500,
                    },
                    "only_blocked": {
                        "type": "boolean",
                        "description": "Return only records scored as WAF blocks.",
                    },
                    "include_spooled": {
                        "type": "boolean",
                        "description": "Also read back records evicted to the spool file.",
                    },
                },
                [],
                self._tool_proxy_get_records,
            ),
            tool(
                "proxy_get_metrics",
                "Return proxy accounting: uptime, total/passed/blocked record "
                "counts and spool state. Cheap to poll while traffic runs.",
                {
                    "session_id": session_prop,
                },
                [],
                self._tool_proxy_get_metrics,
            ),
            tool(
                "proxy_clear_records",
                "Discard all in-memory captured records. Use between test phases "
                "so analysis is not polluted by earlier traffic.",
                {
                    "session_id": session_prop,
                },
                [],
                self._tool_proxy_clear_records,
                read_only=False,
                destructive=True,
            ),
            tool(
                "proxy_export_ca",
                "Export the generated MITM CA certificate so the client under test "
                "can trust it. Returns the written file paths.",
                {
                    "session_id": session_prop,
                    "export_dir": {
                        "type": "string",
                        "description": "Directory, relative to the managed storage root "
                        "(EVILWAF_MCP_STORAGE_DIR), to write the CA material "
                        "into. Paths outside the root are refused.",
                    },
                },
                [],
                self._tool_proxy_export_ca,
                read_only=False,
            ),
            tool(
                "technique_list",
                "Enumerate the traffic-shaping techniques this build supports, "
                "with the server-wide request rate limit. Makes no network "
                "requests.",
                {},
                [],
                self._tool_technique_list,
            ),
            tool(
                "request_send",
                "Send one request through the active proxy session and return "
                "the resulting record, so a payload can be probed and its "
                "pass/block verdict read back without an external HTTP client. "
                f"Rate limited to {SEND_RATE_LIMIT} requests per "
                f"{SEND_RATE_WINDOW:g}s across all sessions.",
                {
                    "target": target_prop,
                    "session_id": session_prop,
                    "method": {
                        "type": "string",
                        "description": "HTTP method (default GET).",
                    },
                    "path": {
                        "type": "string",
                        "description": "Path and optional query, e.g. "
                        "/search?q=1. Must be a path, not an absolute URL: "
                        "the host comes from target so it is scope-checked.",
                    },
                    "headers": {
                        "type": "object",
                        "description": "Extra request headers.",
                        "additionalProperties": {"type": "string"},
                    },
                    "body": {
                        "type": "string",
                        "description": "Request body, sent as UTF-8.",
                    },
                    "timeout": {
                        "type": "number",
                        "description": "Seconds to wait (default 15).",
                        "minimum": 1,
                        "maximum": 120,
                    },
                },
                ["target"],
                self._tool_request_send,
                read_only=False,
                open_world=True,
            ),
            tool(
                "request_replay",
                "Replay a captured request, optionally overriding the method, "
                "path, headers or body, and return both the original and the "
                "new record so the verdicts can be compared. The replayed "
                "host is re-checked against the current scope.",
                {
                    "session_id": session_prop,
                    "record_index": {
                        "type": "integer",
                        "description": "0-based index into the session's "
                        "records; -1 (default) replays the most recent.",
                        "minimum": -1,
                    },
                    "method": {
                        "type": "string",
                        "description": "Override the method.",
                    },
                    "path": {
                        "type": "string",
                        "description": "Override the path and query.",
                    },
                    "headers": {
                        "type": "object",
                        "description": "Headers merged over the captured ones.",
                        "additionalProperties": {"type": "string"},
                    },
                    "body": {
                        "type": "string",
                        "description": "Replacement body, sent as UTF-8.",
                    },
                    "timeout": {
                        "type": "number",
                        "description": "Seconds to wait (default 15).",
                        "minimum": 1,
                        "maximum": 120,
                    },
                },
                [],
                self._tool_request_replay,
                read_only=False,
                open_world=True,
            ),
            tool(
                "waf_detect",
                "Fingerprint the WAF in front of a target with a single HTTP "
                "request, matching response headers, body, cookies and status "
                "code against the signature database.",
                {"target": target_prop},
                ["target"],
                self._tool_waf_detect,
                open_world=True,
            ),
            tool(
                "waf_list_signatures",
                "List the WAF vendors the signature database can identify, or "
                "look up detail for one vendor. Makes no network requests.",
                {
                    "waf_name": {
                        "type": "string",
                        "description": "Optional vendor id to describe in detail.",
                    }
                },
                [],
                self._tool_waf_list_signatures,
            ),
            tool(
                "origin_hunt",
                "Hunt for the origin IP behind a WAF/CDN by running the passive "
                "and active scanners (DNS history, CT logs, subdomain enumeration, "
                "DNS misconfiguration, cloud and code leaks, header and favicon "
                "probes, ASN ranges) and ranking candidates by confidence. This "
                "fans out many outbound requests and can take over a minute. "
                "Emits notifications/progress per scanner. Set deadline to cap "
                "the run and get partial results instead of nothing; or use "
                "origin_hunt_start if your client's tool timeout is short.",
                {
                    "target": target_prop,
                    **hunt_props,
                    "deadline": {
                        "type": "number",
                        "description": "Overall seconds to allow. On expiry the "
                        "candidates found so far are returned with "
                        "partial=true rather than raising. 0 (default) "
                        "waits for every scanner.",
                        "minimum": 0,
                        "maximum": 3600,
                    },
                },
                ["target"],
                self._tool_origin_hunt,
                open_world=True,
            ),
            tool(
                "origin_hunt_start",
                "Start an origin hunt in the background and return a hunt_id "
                "immediately, for clients whose tool timeout is shorter than a "
                "full run. Poll origin_hunt_status for candidates found so far.",
                {"target": target_prop, **hunt_props},
                ["target"],
                self._tool_origin_hunt_start,
                read_only=False,
                open_world=True,
            ),
            tool(
                "origin_hunt_status",
                "Report a background hunt's state, which scanners have settled "
                "and the candidates correlated so far. Results are marked "
                "partial=true while the hunt is still running.",
                {
                    "hunt_id": {
                        "type": "string",
                        "description": "Id returned by origin_hunt_start.",
                    }
                },
                ["hunt_id"],
                self._tool_origin_hunt_status,
            ),
            tool(
                "origin_hunt_list",
                "List background hunts with their state and scanner progress.",
                {},
                [],
                self._tool_origin_hunt_list,
            ),
            tool(
                "rotation_status",
                "Report the state of the traffic-rotation subsystems: Tor "
                "reachability and circuit stats, the active TLS fingerprint "
                "profile and the active TCP options profile.",
                {},
                [],
                self._tool_rotation_status,
            ),
            tool(
                "rotation_rotate",
                "Rotate traffic identity. 'tor' requests a new Tor circuit, "
                "'tls' switches the TLS/JA3 fingerprint profile, 'tcp' switches "
                "the TCP options profile. Use when a WAF starts rate-limiting.",
                {
                    "layer": {
                        "type": "string",
                        "enum": ["tor", "tls", "tcp"],
                        "description": "Which layer to rotate.",
                    },
                    "profile": {
                        "type": "string",
                        "description": "For 'tls'/'tcp', request a specific named "
                        "profile instead of the next one.",
                    },
                    "verify": {
                        "type": "boolean",
                        "description": "For 'tor', confirm the exit IP changed.",
                    },
                },
                ["layer"],
                self._tool_rotation_rotate,
                read_only=False,
            ),
        ]
        return dict(entries)

    # ------------------------------------------------------------- tool impls

    def _tool_scope_describe(self, args: Dict[str, Any]) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "scope_entries": self._scope.entries,
            "scope_configured": not self._scope.is_empty(),
            "scope_env_vars": [
                "EVILWAF_MCP_ALLOWED_TARGETS",
                "EVILWAF_MCP_SCOPE_FILE",
            ],
        }
        if not payload["scope_configured"]:
            payload["notice"] = (
                "No authorization scope is configured, so every traffic-generating "
                "tool will refuse. The operator must supply the hosts they are "
                "explicitly authorized to test."
            )
        target = args.get("target")
        if isinstance(target, str) and target:
            allowed, reason = self._scope.permits(target)
            payload["target"] = target
            payload["allowed"] = allowed
            payload["reason"] = reason
        return payload

    def _make_interceptor(self, **kwargs: Any) -> Any:
        if self._interceptor_factory is not None:
            return self._interceptor_factory(**kwargs)
        from evilwaf.core.interceptor import create_interceptor

        return create_interceptor(**kwargs)

    @staticmethod
    def _require_loopback_listen(host: str) -> None:
        """The proxy has no client authentication, so a non-loopback bind is an
        open forward proxy for the whole network. The model may not choose that;
        the operator can allow it with ``EVILWAF_MCP_ALLOW_REMOTE_LISTEN=1``."""
        bare = host.strip().strip("[]")
        try:
            loopback = ipaddress.ip_address(bare.split("%", 1)[0]).is_loopback
        except ValueError:
            loopback = bare.lower() == "localhost"
        if loopback or os.environ.get("EVILWAF_MCP_ALLOW_REMOTE_LISTEN") == "1":
            return
        raise ToolError(
            f"listen_host {host!r} is not a loopback address. The proxy has no "
            "client authentication, so binding it to a network address would "
            "expose an open proxy. Use 127.0.0.1, or have the operator set "
            "EVILWAF_MCP_ALLOW_REMOTE_LISTEN=1."
        )

    def _tool_proxy_start(self, args: Dict[str, Any]) -> Dict[str, Any]:
        target = _str_arg(args, "target")
        host = self._require_scope(target)

        override_ip = _str_arg(args, "override_ip", required=False)
        if override_ip:
            self._require_scope(override_ip)

        listen_host = (
            _str_arg(args, "listen_host", required=False, default="127.0.0.1")
            or "127.0.0.1"
        )
        self._require_loopback_listen(listen_host)
        listen_port = _int_arg(args, "listen_port", 8080, minimum=0, maximum=65535)
        intercept_https = _bool_arg(args, "intercept_https", True)
        record_limit = _int_arg(args, "record_limit", 20000, minimum=0)
        spool_path = _str_arg(args, "record_spool_path", required=False)
        if spool_path:
            spool_path = self._managed_path(spool_path, directory=False)

        with self._lock:
            self._reap_dead_sessions_unlocked()
            if len(self._sessions) >= MAX_SESSIONS:
                running = ", ".join(
                    f"{s.session_id} ({s.interceptor.get_listen_address()})"
                    for s in self._sessions.values()
                )
                raise ToolError(
                    f"session cap reached: {MAX_SESSIONS} proxies already "
                    f"running [{running}]; stop one before starting another"
                )
            if listen_port != 0:
                clash = next(
                    (
                        s
                        for s in self._sessions.values()
                        if s.interceptor.get_listen_address()
                        == f"{listen_host}:{listen_port}"
                    ),
                    None,
                )
                if clash is not None:
                    raise ToolError(
                        f"{listen_host}:{listen_port} is already used by session "
                        f"{clash.session_id!r}; use listen_port 0 to let the OS "
                        "pick a free port for a concurrent session"
                    )

            interceptor = self._make_interceptor(
                listen_host=listen_host,
                listen_port=listen_port,
                intercept_https=intercept_https,
                override_ip=override_ip or None,
                target_host=host,
                record_limit=record_limit,
                record_spool_path=spool_path or None,
                destination_policy=self._policy,
            )
            interceptor.start()
            self._session_seq += 1
            session_id = f"s{self._session_seq}"
            session = ProxySession(session_id, interceptor, target, host)
            self._sessions[session_id] = session

        return {
            "started": True,
            "session_id": session_id,
            "target": target,
            "target_host": host,
            "listen_address": interceptor.get_listen_address(),
            "intercept_https": intercept_https,
            "override_ip": override_ip or None,
            "record_spool_path": spool_path or None,
            "active_sessions": len(self._sessions),
            "hint": "Point the tool under test at this address, e.g. "
            f"curl --proxy http://{interceptor.get_listen_address()} {target}",
        }

    def _reap_dead_sessions_unlocked(self) -> None:
        """Drop sessions whose listener has died, so the cap reflects reality."""
        for session_id, session in list(self._sessions.items()):
            if not session.interceptor.is_running():
                del self._sessions[session_id]

    def _resolve_session(self, args: Dict[str, Any]) -> ProxySession:
        """Pick the session a tool call refers to.

        An explicit session_id always wins. With exactly one session the id is
        optional, which is what keeps single-session use unchanged. With
        several, the call is ambiguous and must fail rather than guess at
        which proxy the caller meant.
        """
        session_id = _str_arg(args, "session_id", required=False)
        with self._lock:
            if session_id:
                session = self._sessions.get(session_id)
                if session is None:
                    known = sorted(self._sessions) or ["none"]
                    raise ToolError(
                        f"unknown session_id {session_id!r}; open sessions: "
                        f"{', '.join(known)}"
                    )
                return session
            if not self._sessions:
                raise ToolError("no proxy session; call proxy_start first")
            if len(self._sessions) > 1:
                raise ToolError(
                    f"{len(self._sessions)} proxy sessions are open "
                    f"({', '.join(sorted(self._sessions))}); pass session_id to say "
                    "which one"
                )
            return next(iter(self._sessions.values()))

    def _active_interceptor(self, args: Optional[Dict[str, Any]] = None) -> Any:
        return self._resolve_session(args or {}).interceptor

    def _tool_proxy_list_sessions(self, args: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            self._reap_dead_sessions_unlocked()
            sessions = [s.describe() for s in self._sessions.values()]
        return {
            "count": len(sessions),
            "max_sessions": MAX_SESSIONS,
            "sessions": sessions,
        }

    def _tool_proxy_stop(self, args: Dict[str, Any]) -> Dict[str, Any]:
        stop_all = _bool_arg(args, "all", False)
        with self._lock:
            if stop_all:
                stopped = []
                for session in list(self._sessions.values()):
                    was_running = bool(session.interceptor.is_running())
                    session.interceptor.stop()
                    stopped.append(
                        {
                            "session_id": session.session_id,
                            "target": session.target,
                            "was_running": was_running,
                        }
                    )
                self._sessions.clear()
                return {"stopped": len(stopped), "sessions": stopped}

            if not self._sessions:
                return {"stopped": False, "reason": "no proxy session was running"}
            session = self._resolve_session(args)
            was_running = bool(session.interceptor.is_running())
            session.interceptor.stop()
            del self._sessions[session.session_id]
        return {
            "stopped": True,
            "session_id": session.session_id,
            "was_running": was_running,
            "target": session.target,
            "remaining_sessions": len(self._sessions),
        }

    def _tool_proxy_status(self, args: Dict[str, Any]) -> Dict[str, Any]:
        if not self._sessions:
            return {"running": False, "target": None, "sessions": 0}
        session = self._resolve_session(args)
        interceptor = session.interceptor
        payload = session.describe()
        payload.update(
            {
                "intercept_https": bool(getattr(interceptor, "intercept_https", False)),
                "https_intercepted": int(getattr(interceptor, "https_intercepted", 0)),
                "https_tunneled": int(getattr(interceptor, "https_tunneled", 0)),
                "https_errors": int(getattr(interceptor, "https_errors", 0)),
                "sessions": len(self._sessions),
            }
        )
        return payload

    def close(self) -> Dict[str, Any]:
        """Stop every session. Called when the stdio loop ends.

        Without this, a client disconnecting leaves listeners bound for the
        lifetime of the process.
        """
        result = self._tool_proxy_stop({"all": True})
        result["hunts"] = self._stop_hunts()
        return result

    def _stop_hunts(self, timeout: float = HUNT_JOIN_TIMEOUT) -> Dict[str, Any]:
        """Cancel every running hunt and wait, within one budget, for its thread.

        Ownership: this server starts hunt threads, so it ends them. A thread
        that outlives the budget (a call blocked inside a scanner's own socket
        timeout) is reported rather than hidden; threads are daemons, so they
        cannot keep the process alive.
        """
        with self._lock:
            running = [r for r in self._hunts.values() if r.state == "running"]
        for run in running:
            run.cancel()
        deadline = time.monotonic() + timeout
        for run in running:
            if run.thread is not None:
                run.thread.join(max(0.0, deadline - time.monotonic()))
        alive = [
            r.hunt_id for r in running if r.thread is not None and r.thread.is_alive()
        ]
        return {"cancelled": len(running) - len(alive), "still_running": alive}

    @staticmethod
    def _summarize_record(record: Any) -> Dict[str, Any]:
        from evilwaf.core.record_store import RecordStore

        return dict(RecordStore.serialize_record(record))

    def _tool_proxy_get_records(self, args: Dict[str, Any]) -> Dict[str, Any]:
        interceptor = self._active_interceptor(args)
        limit = _int_arg(args, "limit", 50, minimum=1, maximum=500)
        only_blocked = _bool_arg(args, "only_blocked", False)
        include_spooled = _bool_arg(args, "include_spooled", False)

        records = [self._summarize_record(r) for r in interceptor.get_records()]
        if only_blocked:
            records = [r for r in records if r.get("blocked")]

        payload: Dict[str, Any] = {
            "total_in_memory": len(records),
            "returned": 0,
            "records": [],
        }
        tail = records[-limit:]
        payload["records"] = tail
        payload["returned"] = len(tail)

        if include_spooled:
            spooled = interceptor.get_spooled_records(limit=limit)
            if only_blocked:
                spooled = [r for r in spooled if r.get("blocked")]
            payload["spooled_records"] = spooled
            payload["spooled_returned"] = len(spooled)
        return payload

    def _tool_proxy_get_metrics(self, args: Dict[str, Any]) -> Dict[str, Any]:
        session = self._resolve_session(args)
        interceptor = session.interceptor
        metrics = dict(interceptor.get_metrics() or {})
        metrics["target"] = session.target
        metrics["session_id"] = session.session_id
        metrics["running"] = bool(interceptor.is_running())
        return metrics

    def _tool_proxy_clear_records(self, args: Dict[str, Any]) -> Dict[str, Any]:
        interceptor = self._active_interceptor(args)
        cleared = len(interceptor.get_records())
        interceptor.clear_records()
        return {"cleared": cleared}

    def _tool_proxy_export_ca(self, args: Dict[str, Any]) -> Dict[str, Any]:
        interceptor = self._active_interceptor(args)
        export_dir = _str_arg(args, "export_dir", required=False)
        if export_dir:
            export_dir = self._managed_path(export_dir, directory=True)
        paths = interceptor.export_ca_certificates(export_dir or None)
        return {
            "exported": dict(paths or {}),
            "hint": "Trust the CA certificate in the client under test so MITM "
            "interception of HTTPS does not fail certificate validation.",
        }

    # Transport techniques this codebase actually implements. These are the
    # names the interceptor records in ProxyRecord.technique_applied; there is
    # no payload-mutation engine here (see #79), so technique_list reports
    # what exists rather than inventing names a caller could not rely on.
    TECHNIQUES: Dict[str, str] = {
        "tcp_fp": "Rotate TCP option fingerprints per request "
        "(TCPOptionsManipulator). Applied automatically by the proxy.",
        "tls_fp": "Rotate the TLS ClientHello fingerprint, paired with the TCP "
        "profile (TLSFingerprinter). Applied automatically by the proxy.",
        "ip_rotation": "Request a fresh Tor circuit before the next request "
        "(TorRotator). Requires a reachable Tor control port.",
        "h2": "Negotiate HTTP/2 upstream, so the request is framed differently "
        "from the HTTP/1.1 path.",
    }

    def _tool_technique_list(self, args: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "techniques": [
                {"name": name, "description": desc, "layer": "transport"}
                for name, desc in self.TECHNIQUES.items()
            ],
            "count": len(self.TECHNIQUES),
            "note": "These are transport-layer techniques. This build has no "
            "payload-mutation engine (case juggling, encoding, chunking), so "
            "no such technique names are offered. Compose payload variants in "
            "the request_send body or path and read the verdict back.",
            "rate_limit": {
                "requests": SEND_RATE_LIMIT,
                "window_seconds": SEND_RATE_WINDOW,
                "scope": "server-wide (all sessions)",
            },
        }

    def _require_send_budget(self, session: ProxySession) -> int:
        allowed, retry_after, remaining = self._send_limiter.check_and_consume()
        if not allowed:
            raise ToolError(
                f"rate limit: {SEND_RATE_LIMIT} requests per "
                f"{SEND_RATE_WINDOW:g}s across all sessions exceeded "
                f"(request via {session.session_id!r}); retry in {retry_after}s"
            )
        return remaining

    def _send_through_proxy(
        self,
        session: ProxySession,
        url: str,
        method: str,
        headers: Dict[str, str],
        body: Optional[bytes],
        timeout: float,
    ) -> Dict[str, Any]:
        """Issue one request through the session's proxy.

        Going through the listener rather than straight out is the point: the
        request traverses the full interception path, so it is scored and
        recorded exactly like external traffic and the returned record shape
        matches proxy_get_records for free.
        """
        import urllib.error
        import urllib.request

        proxy = session.interceptor.get_listen_address()
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler(
                {"http": f"http://{proxy}", "https": f"http://{proxy}"}
            ),
            _NoRedirect(),
        )
        request = urllib.request.Request(url, data=body, method=method)
        # A stable id travels with the request so its record can be found by
        # identity, not by guessing from buffer length or position.
        request_id = uuid.uuid4().hex
        for key, value in headers.items():
            if key.lower() != REQUEST_ID_HEADER:
                request.add_header(key, value)
        request.add_header(REQUEST_ID_HEADER, request_id)

        started = time.monotonic()
        status: Optional[int] = None
        error: Optional[str] = None
        length = 0
        truncated = False
        try:
            with opener.open(request, timeout=timeout) as response:
                status = int(response.status)
                length, truncated = _drain(response)
        except urllib.error.HTTPError as exc:
            # A 403 from a WAF is the signal under test, not a failure.
            status = int(exc.code)
            try:
                length, truncated = _drain(exc)
            except Exception:
                length = 0
        except Exception as exc:
            error = _internal_error(exc, "request probe")["error_type"]
        return {
            "request_id": request_id,
            "status_code": status,
            "response_bytes": length,
            "response_truncated": truncated,
            "elapsed_seconds": round(time.monotonic() - started, 3),
            "transport_error": error,
        }

    RECORD_SETTLE_SECONDS = 1.5

    def _record_after_send(
        self, session: ProxySession, request_id: str, timeout: float
    ) -> Optional[Dict[str, Any]]:
        """Wait briefly for the record carrying ``request_id``.

        Matching on the id keeps concurrent calls from taking each other's
        records and still works once the record buffer is full.

        The append happens milliseconds after the response, so the ceiling is
        short: a long wait would only stall a caller whose request produced no
        record at all.
        """
        deadline = time.monotonic() + min(timeout, self.RECORD_SETTLE_SECONDS)
        while time.monotonic() < deadline:
            for record in reversed(session.interceptor.get_records()):
                if record.request.headers.get(REQUEST_ID_HEADER) == request_id:
                    return self._summarize_record(record)
            time.sleep(0.02)
        return None

    def _tool_request_send(self, args: Dict[str, Any]) -> Dict[str, Any]:
        target = _str_arg(args, "target")
        host = self._require_scope(target)
        session = self._resolve_session(args)
        remaining = self._require_send_budget(session)

        method = (
            _str_arg(args, "method", required=False, default="GET") or "GET"
        ).upper()
        path = _str_arg(args, "path", required=False, default="") or ""
        headers = _str_map_arg(args, "headers")
        raw_body = _str_arg(args, "body", required=False)
        timeout = _float_arg(args, "timeout", 15.0, minimum=1.0, maximum=120.0)

        url = _compose_url(target, path)
        body = raw_body.encode("utf-8", "surrogateescape") if raw_body else None
        outcome = self._send_through_proxy(session, url, method, headers, body, timeout)
        record = (
            None
            if outcome["transport_error"]
            else self._record_after_send(session, outcome["request_id"], timeout)
        )

        return {
            "sent": outcome["transport_error"] is None,
            "session_id": session.session_id,
            "target_host": host,
            "url": url,
            "method": method,
            "requests_remaining_in_window": remaining,
            "record": record,
            **outcome,
        }

    def _tool_request_replay(self, args: Dict[str, Any]) -> Dict[str, Any]:
        session = self._resolve_session(args)
        index = _int_arg(args, "record_index", -1, minimum=-1)
        records = session.interceptor.get_records()
        if not records:
            raise ToolError(
                f"session {session.session_id!r} has captured no records to replay"
            )
        if index == -1:
            index = len(records) - 1
        if index >= len(records):
            raise ToolError(
                f"no record at index {index}; {len(records)} record(s) captured"
            )

        original = records[index]
        request = getattr(original, "request", None)
        record_host = getattr(request, "host", "") or ""
        # The record was in scope when captured, not necessarily now: a scope
        # narrowed after capture must not leave old requests replayable.
        if record_host:
            self._require_scope(record_host)

        remaining = self._require_send_budget(session)

        method = (
            _str_arg(args, "method", required=False, default="")
            or getattr(request, "method", "GET")
            or "GET"
        ).upper()
        path = _str_arg(
            args, "path", required=False, default=getattr(request, "path", "/") or "/"
        )
        headers = dict(getattr(request, "headers", {}) or {})
        headers.update(_str_map_arg(args, "headers"))
        # Hop-by-hop and length headers are recomputed by the client; copying
        # them from a captured request produces malformed traffic.
        for drop in ("content-length", "transfer-encoding", "connection", "host"):
            for key in [k for k in headers if k.lower() == drop]:
                headers.pop(key, None)

        raw_body = _str_arg(args, "body", required=False)
        timeout = _float_arg(args, "timeout", 15.0, minimum=1.0, maximum=120.0)
        url = _compose_url(_record_origin(request, session.target), path)
        body = raw_body.encode("utf-8", "surrogateescape") if raw_body else None

        outcome = self._send_through_proxy(session, url, method, headers, body, timeout)
        replayed = (
            None
            if outcome["transport_error"]
            else self._record_after_send(session, outcome["request_id"], timeout)
        )

        return {
            "replayed": outcome["transport_error"] is None,
            "session_id": session.session_id,
            "source_record_index": index,
            "url": url,
            "method": method,
            "requests_remaining_in_window": remaining,
            "original": self._summarize_record(original),
            "record": replayed,
            **outcome,
        }

    def _tool_waf_detect(self, args: Dict[str, Any]) -> Dict[str, Any]:
        target = _str_arg(args, "target")
        host = self._require_scope(target)

        import requests

        from evilwaf.core.waf_detector import WAFDetector

        url = target if "//" in target else f"https://{target}"
        detector = WAFDetector()
        session = pinned_session(self._policy)
        try:
            response = self._policy.follow_redirects(
                lambda u, **kw: session.get(u, stream=True, **kw), url, timeout=10
            )
        except DestinationDenied as exc:
            raise ToolError(f"authorization scope refused destination: {exc}") from exc
        except requests.RequestException as exc:
            _internal_error(exc, "waf_detect request")
            raise ToolError(f"request to {url} failed ({type(exc).__name__})") from exc

        try:
            raw = response.raw.read(WAF_DETECT_MAX_BYTES + 1, decode_content=True)
        except Exception as exc:
            _internal_error(exc, "waf_detect body read")
            raw = b""
        finally:
            response.close()
        truncated = len(raw) > WAF_DETECT_MAX_BYTES
        try:
            body = raw[:WAF_DETECT_MAX_BYTES].decode(
                response.encoding or "utf-8", errors="replace"
            )
        except LookupError:
            # The charset comes from the (attacker-controlled) response.
            body = raw[:WAF_DETECT_MAX_BYTES].decode("utf-8", errors="replace")

        found = detector.detect_all(
            response_body=body,
            headers=dict(response.headers),
            cookies={k: v for k, v in response.cookies.items()},
            status_code=response.status_code,
        )
        return {
            "target": target,
            "target_host": host,
            "url": url,
            "status_code": response.status_code,
            "body_truncated": truncated,
            "wafs_detected": list(found),
            "waf_summary": ", ".join(found) if found else None,
            "signature_count": detector.get_signature_count(),
        }

    def _tool_waf_list_signatures(self, args: Dict[str, Any]) -> Dict[str, Any]:
        from evilwaf.core.waf_detector import WAFDetector

        detector = WAFDetector()
        waf_name = _str_arg(args, "waf_name", required=False)
        if waf_name:
            info = detector.get_waf_info(waf_name)
            if info is None:
                raise ToolError(
                    f"unknown WAF id {waf_name!r}; call waf_list_signatures with "
                    "no arguments to see the available ids"
                )
            return {"waf_name": waf_name, "info": info}
        names = detector.list_all_wafs()
        return {
            "count": len(names),
            "signature_count": detector.get_signature_count(),
            "wafs": names,
        }

    def _notify(self, method: str, params: Dict[str, Any]) -> None:
        """Send a JSON-RPC notification, if the transport offers a sink.

        Called from hunt threads as well as the request thread, so the sink
        must serialize its own writes.
        """
        sink = self._notification_sink
        if sink is None:
            return
        try:
            sink({"jsonrpc": "2.0", "method": method, "params": params})
        except Exception:
            # A disconnected client must not abort work already in flight.
            pass

    def _candidate_payload(self, result: Any) -> Dict[str, Any]:
        return {
            "ip": result.ip,
            "source": result.source,
            "confidence": result.confidence,
            "verified": bool(result.verified),
            "cert_verified": bool(result.cert_verified),
            "http_verified": bool(result.http_verified),
            "cross_source_count": int(result.cross_source_count),
            "waf_vendor": getattr(result.waf_vendor, "value", str(result.waf_vendor)),
            "asn": result.asn,
            "org": result.org,
            "country": result.country,
            "ports": list(result.ports),
            "hostnames": list(result.hostnames),
            "details": dict(result.details),
        }

    HUNT_CAVEAT = (
        "Candidate confidence is heuristic. An IP that serves the target's "
        "content may still be a CDN or shared host, so confirm ownership "
        "before treating it as the origin."
    )

    def _make_hunter(self, host: str, args: Dict[str, Any], **extra: Any) -> Any:
        from evilwaf.chemistry.origin_server_ip import OriginServerIPHunter

        return OriginServerIPHunter(
            domain=host,
            verify=_bool_arg(args, "verify", True),
            enrich=_bool_arg(args, "enrich", True),
            scanner_concurrency=_int_arg(
                args, "scanner_concurrency", 4, minimum=1, maximum=16
            ),
            scanner_timeout=_float_arg(
                args, "scanner_timeout", 90.0, minimum=5.0, maximum=600.0
            ),
            **extra,
        )

    def _hunt_report_payload(
        self, target: str, host: str, report: Any, limit: int, partial: bool
    ) -> Dict[str, Any]:
        candidates = [
            self._candidate_payload(r) for r in report.sorted_candidates[:limit]
        ]
        best = report.best_candidate
        return {
            "target": target,
            "target_host": host,
            "partial": partial,
            "duration_seconds": round(float(report.duration), 3),
            "total_sources_checked": int(report.total_sources_checked),
            "waf_vendor": getattr(report.waf_vendor, "value", str(report.waf_vendor)),
            "waf_names": list(report.waf_names),
            "verified_ips": list(report.verified_ips),
            "source_stats": dict(report.source_stats),
            "total_candidates": len(report.origin_candidates),
            "returned_candidates": len(candidates),
            "best_candidate_ip": best.ip if best else None,
            "candidates": candidates,
            "caveat": self.HUNT_CAVEAT,
        }

    def _tool_origin_hunt_start(self, args: Dict[str, Any]) -> Dict[str, Any]:
        import asyncio

        target = _str_arg(args, "target")
        host = self._require_scope(target)
        limit = _int_arg(args, "limit", 10, minimum=1, maximum=100)
        token = args.get("progressToken")

        with self._lock:
            self._trim_finished_hunts_unlocked()
            # The cap limits concurrency - threads and outbound fan-out - so
            # it counts running hunts only. Finished hunts stay addressable
            # for their results without blocking new work.
            running = [r.hunt_id for r in self._hunts.values() if r.state == "running"]
            if len(running) >= MAX_HUNTS:
                raise ToolError(
                    f"hunt cap reached: {MAX_HUNTS} hunts already running "
                    f"({', '.join(running)}); poll or let one finish before "
                    "starting another"
                )
            self._hunt_seq += 1
            hunt_id = f"h{self._hunt_seq}"
            run = HuntRun(hunt_id, target, host, limit)
            self._hunts[hunt_id] = run

        def on_progress(payload: Dict[str, Any]) -> None:
            run.progress.append(payload)
            params: Dict[str, Any] = {
                "hunt_id": hunt_id,
                "progress": payload["completed"],
                "total": payload["total"],
                "message": (
                    f"{payload['scanner']}: {payload['outcome']} "
                    f"({payload['results']} result(s))"
                ),
            }
            if token is not None:
                params["progressToken"] = token
            self._notify("notifications/progress", params)

        try:
            run.hunter = self._make_hunter(host, args, progress_callback=on_progress)
        except BaseException:
            # The slot was reserved above to enforce the cap atomically; a
            # bad argument must not leave a zombie that counts as running.
            with self._lock:
                self._hunts.pop(hunt_id, None)
            raise

        async def main() -> Any:
            run.loop = asyncio.get_running_loop()
            run.task = asyncio.current_task()
            if run.cancelled:  # close() raced the start
                raise asyncio.CancelledError()
            return await run.hunter.hunt()

        def worker() -> None:
            try:
                run.report = asyncio.run(main())
            except asyncio.CancelledError:
                run.cancelled = True
            except Exception as exc:  # pragma: no cover - defensive
                run.error = _internal_error(exc, "origin hunt")["error_type"]
            finally:
                run.finished_at = time.time()

        run.thread = threading.Thread(
            target=worker, name=f"evilwaf-hunt-{hunt_id}", daemon=True
        )
        run.thread.start()

        return {
            "hunt_id": hunt_id,
            "started": True,
            "target": target,
            "target_host": host,
            "scanners_total": run.hunter.scanners_total,
            "hint": f"Poll origin_hunt_status with hunt_id {hunt_id!r}.",
        }

    def _trim_finished_hunts_unlocked(self) -> None:
        """Bound retained finished hunts, oldest first.

        Finished hunts are kept so their results stay readable, but not
        forever: without a bound, a long-lived server accumulates every
        report it ever produced.
        """
        finished = [r for r in self._hunts.values() if r.state != "running"]
        for run in finished[: max(0, len(finished) - MAX_HUNTS)]:
            del self._hunts[run.hunt_id]

    def _tool_origin_hunt_status(self, args: Dict[str, Any]) -> Dict[str, Any]:
        hunt_id = _str_arg(args, "hunt_id")
        with self._lock:
            run = self._hunts.get(hunt_id)
            known = sorted(self._hunts) or ["none"]
        if run is None:
            raise ToolError(
                f"unknown hunt_id {hunt_id!r}; known hunts: {', '.join(known)}"
            )

        done = int(run.hunter.scanners_done)
        total = int(run.hunter.scanners_total)
        # The live report accumulates as scanners settle, so a mid-run read
        # returns real candidates rather than nothing.
        report = run.report if run.report is not None else run.hunter.live_report
        payload = self._hunt_report_payload(
            run.target,
            run.target_host,
            report,
            run.limit,
            partial=run.state in ("running", "cancelled"),
        )
        payload.update(
            {
                "hunt_id": hunt_id,
                "state": run.state,
                "scanners_completed": done,
                "scanners_total": total,
                "scanners_pending": max(0, total - done),
                "elapsed_seconds": round(
                    (run.finished_at or time.time()) - run.started_at, 3
                ),
                "progress": list(run.progress),
            }
        )
        if run.error is not None:
            payload["error"] = run.error
        return payload

    def _tool_origin_hunt_list(self, args: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            runs = list(self._hunts.values())
        hunts = [
            {
                "hunt_id": r.hunt_id,
                "target": r.target,
                "state": r.state,
                "scanners_completed": int(r.hunter.scanners_done),
                "scanners_total": int(r.hunter.scanners_total),
                "elapsed_seconds": round(
                    (r.finished_at or time.time()) - r.started_at, 3
                ),
            }
            for r in runs
        ]
        return {
            "count": len(hunts),
            "running": sum(1 for h in hunts if h["state"] == "running"),
            "max_concurrent_hunts": MAX_HUNTS,
            "max_hunts": MAX_HUNTS,
            "hunts": hunts,
        }

    def _tool_origin_hunt(self, args: Dict[str, Any]) -> Dict[str, Any]:
        import asyncio

        target = _str_arg(args, "target")
        host = self._require_scope(target)
        limit = _int_arg(args, "limit", 10, minimum=1, maximum=100)
        deadline = _float_arg(args, "deadline", 0.0, minimum=0.0, maximum=3600.0)
        if deadline <= 0:
            deadline = DEFAULT_HUNT_DEADLINE
        token = args.get("progressToken")

        progress: List[Dict[str, Any]] = []

        def on_progress(payload: Dict[str, Any]) -> None:
            progress.append(payload)
            params: Dict[str, Any] = {
                "progress": payload["completed"],
                "total": payload["total"],
                "message": (
                    f"{payload['scanner']}: {payload['outcome']} "
                    f"({payload['results']} result(s))"
                ),
            }
            if token is not None:
                params["progressToken"] = token
            self._notify("notifications/progress", params)

        hunter = self._make_hunter(host, args, progress_callback=on_progress)

        partial = False

        async def bounded() -> Any:
            try:
                return await asyncio.wait_for(hunter.hunt(), timeout=deadline)
            except asyncio.TimeoutError:
                # Returning what the scanners already correlated beats
                # raising and discarding it.
                return None

        # Synchronous hunts count against the same cap as background ones; each
        # holds a worker and up to ten scanner threads.
        with self._lock:
            if self._sync_hunts >= MAX_HUNTS:
                raise ToolError(
                    f"hunt cap reached: {MAX_HUNTS} synchronous hunts already running"
                )
            self._sync_hunts += 1
        try:
            report = asyncio.run(bounded())
        finally:
            with self._lock:
                self._sync_hunts -= 1
        if report is None:
            partial = True
            report = hunter.live_report
            report.duration = deadline

        payload = self._hunt_report_payload(target, host, report, limit, partial)
        payload.update(
            {
                "scanners_completed": int(hunter.scanners_done),
                "scanners_total": int(hunter.scanners_total),
                "progress": progress,
            }
        )
        if partial:
            payload["partial_reason"] = (
                f"overall deadline of {deadline}s elapsed with "
                f"{hunter.scanners_done}/{hunter.scanners_total} scanners "
                "settled; results are what had been correlated by then"
            )
        return payload

    def _tool_rotation_status(self, args: Dict[str, Any]) -> Dict[str, Any]:
        payload: Dict[str, Any] = {}

        try:
            from evilwaf.chemistry.tor_rotator import TorRotator

            tor = TorRotator()
            payload["tor"] = {
                "alive": bool(tor.is_tor_alive()),
                "stats": dict(tor.get_stats() or {}),
            }
        except Exception as exc:
            payload["tor"] = {"available": False, **_internal_error(exc, "tor")}

        try:
            from evilwaf.chemistry.tcp_options import TCPOptionsManipulator

            tcp = TCPOptionsManipulator()
            payload["tcp"] = {"profile": dict(tcp.get_profile() or {})}
        except Exception as exc:
            payload["tcp"] = {"available": False, **_internal_error(exc, "tcp")}

        try:
            from evilwaf.chemistry.tls_rotator import TLSFingerprinter

            tls = TLSFingerprinter()
            payload["tls"] = {"profiles": list(getattr(tls, "PROFILES", []) or [])}
        except Exception as exc:
            payload["tls"] = {"available": False, **_internal_error(exc, "tls")}

        return payload

    def _tool_rotation_rotate(self, args: Dict[str, Any]) -> Dict[str, Any]:
        layer = _str_arg(args, "layer")
        if layer not in ("tor", "tls", "tcp"):
            raise ToolError("'layer' must be one of 'tor', 'tls', 'tcp'")
        profile = _str_arg(args, "profile", required=False)

        if layer == "tor":
            from evilwaf.chemistry.tor_rotator import TorRotator

            tor = TorRotator()
            if _bool_arg(args, "verify", False):
                ok, ip = tor.rotate_and_verify()
                return {
                    "layer": "tor",
                    "rotated": bool(ok),
                    "exit_ip": ip,
                    "stats": dict(tor.get_stats() or {}),
                }
            ok = tor.rotate_circuit()
            return {
                "layer": "tor",
                "rotated": bool(ok),
                "stats": dict(tor.get_stats() or {}),
            }

        if layer == "tcp":
            from evilwaf.chemistry.tcp_options import TCPOptionsManipulator

            tcp = TCPOptionsManipulator()
            selected = tcp.get_profile(profile) if profile else tcp.rotate()
            return {"layer": "tcp", "rotated": True, "profile": dict(selected or {})}

        from evilwaf.chemistry.tls_rotator import TLSFingerprinter

        tls = TLSFingerprinter()
        if profile:
            try:
                _session, name = tls.get_session(profile)
            except ValueError as exc:
                raise ToolError(str(exc)) from exc
        else:
            _session, name = tls.rotate()
        return {"layer": "tls", "rotated": True, "profile": name}


def _dumps(payload: Any) -> str:
    """Canonical JSON for both tool results and resource contents."""
    return json.dumps(payload, indent=2, default=str, sort_keys=True)


def _tool_result(payload: Any, is_error: bool = False) -> Dict[str, Any]:
    text = _dumps(payload)
    result: Dict[str, Any] = {"content": [{"type": "text", "text": text}]}
    if isinstance(payload, dict):
        result["structuredContent"] = payload
    if is_error:
        result["isError"] = True
    return result


def _error_response(msg_id: Any, code: int, message: str) -> Dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": code, "message": message},
    }


def serve(
    stdin: Optional[TextIO] = None,
    stdout: Optional[TextIO] = None,
    server: Optional[EvilWAFMCPServer] = None,
) -> int:
    """Run the newline-delimited JSON-RPC stdio loop until EOF."""
    source = stdin if stdin is not None else sys.stdin
    sink = stdout if stdout is not None else sys.stdout

    # Hunt threads emit progress notifications while the main loop may be
    # writing a response, so every write to the shared stream is serialized.
    write_lock = threading.Lock()

    def emit(payload: Dict[str, Any]) -> None:
        with write_lock:
            _write(sink, payload)

    if server is not None:
        srv = server
        if srv._notification_sink is None:
            srv._notification_sink = emit
    else:
        srv = EvilWAFMCPServer(load_scope_from_env(), notification_sink=emit)

    for line in source:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except (ValueError, RecursionError) as exc:
            emit(_error_response(None, PARSE_ERROR, f"invalid JSON: {exc}"))
            continue
        response = srv.handle_message(message)
        if response is not None:
            emit(response)
    # The client has gone. Without this, every proxy started in the session
    # keeps its listener bound for the lifetime of the process.
    srv.close()
    return 0


def _write(sink: TextIO, payload: Dict[str, Any]) -> None:
    sink.write(json.dumps(payload, default=str) + "\n")
    sink.flush()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="evilwaf-mcp",
        description="MCP server for EvilWAF. Defaults to the stdio transport.",
    )
    parser.add_argument(
        "--transport",
        choices=("stdio", "http"),
        default="stdio",
        help="stdio (default) for a client that launches this as a subprocess; "
        "http for a networked client.",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="HTTP bind address (default 127.0.0.1). A non-loopback address "
        "also needs --allow-remote.",
    )
    parser.add_argument(
        "--port", type=int, default=8765, help="HTTP bind port (default 8765)."
    )
    parser.add_argument(
        "--token",
        default=os.environ.get("EVILWAF_MCP_TOKEN"),
        help="Bearer token clients must present. Prefer EVILWAF_MCP_TOKEN or "
        "--token-file: command-line values are visible in the process list. "
        "A configured token is never logged.",
    )
    parser.add_argument(
        "--token-file",
        default=os.environ.get("EVILWAF_MCP_TOKEN_FILE"),
        help="File holding the bearer token (must be mode 0600). Created with "
        "a generated token if it does not exist. EVILWAF_MCP_TOKEN_FILE is "
        "also read. Without --token or a token file the token is generated "
        "and shown only when stderr is a terminal.",
    )
    parser.add_argument(
        "--tls-cert",
        help="PEM certificate chain: serve HTTPS (TLS 1.2+). Required for a "
        "non-loopback bind unless --trusted-tls-termination is given.",
    )
    parser.add_argument("--tls-key", help="PEM private key for --tls-cert.")
    parser.add_argument(
        "--trusted-tls-termination",
        action="store_true",
        help="Acknowledge that a trusted local proxy terminates TLS in front "
        "of this plain-HTTP port, so a non-loopback bind is allowed without "
        "--tls-cert.",
    )
    parser.add_argument(
        "--allowed-origin",
        action="append",
        default=[],
        dest="allowed_origins",
        help="Permit this Origin header value; repeatable. With none set, "
        "only loopback origins are accepted, which is what blocks "
        "DNS-rebinding from a browser.",
    )
    parser.add_argument(
        "--allow-remote",
        action="store_true",
        help="Permit a non-loopback bind. An HTTP-reachable EvilWAF is an "
        "HTTP-reachable scanner, so this is never implied.",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        scope = load_scope_from_env()
    except ScopeError as exc:
        sys.stderr.write(f"evilwaf-mcp: {exc}\n")
        return 2
    if scope.is_empty():
        sys.stderr.write(
            "evilwaf-mcp: warning: no authorization scope configured. Set "
            "EVILWAF_MCP_ALLOWED_TARGETS or EVILWAF_MCP_SCOPE_FILE; until then "
            "every traffic-generating tool will refuse.\n"
        )
    if args.transport == "http":
        from evilwaf.core.mcp_http import serve_http

        return serve_http(
            host=args.host,
            port=args.port,
            scope=scope,
            token=args.token,
            allowed_origins=tuple(args.allowed_origins),
            allow_remote=args.allow_remote,
            token_file=args.token_file,
            tls_cert=args.tls_cert,
            tls_key=args.tls_key,
            trusted_tls_termination=args.trusted_tls_termination,
        )
    return serve(server=EvilWAFMCPServer(scope))


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
