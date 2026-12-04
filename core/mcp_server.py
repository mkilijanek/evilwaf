"""Model Context Protocol (MCP) server interface for EvilWAF.

Exposes the proxy, WAF detection, origin reconnaissance and rotation
subsystems as MCP tools over the stdio transport (newline-delimited
JSON-RPC 2.0). Implemented against the standard library only so the
repository's locked dependency set, ``pip-audit`` surface and coverage
gate stay unchanged.

Every tool that generates outbound traffic resolves its target through
:mod:`core.mcp_scope` first. The scope is empty unless the operator sets
``EVILWAF_MCP_ALLOWED_TARGETS`` or ``EVILWAF_MCP_SCOPE_FILE``, so an
unconfigured server cannot be used to probe anything.

Run with::

    EVILWAF_MCP_ALLOWED_TARGETS=target.example.com \
        python3 -m core.mcp_server
"""

from __future__ import annotations

import json
import sys
import threading
import traceback
from typing import Any, Callable, Dict, List, Optional, TextIO, Tuple

from core.mcp_scope import ScopeError, TargetScope, load_scope_from_env

PROTOCOL_VERSION = "2025-06-18"
SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
SERVER_NAME = "evilwaf"
SERVER_VERSION = "0.1.0"

# JSON-RPC 2.0 error codes.
PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603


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
    if minimum is not None and value < minimum:
        raise ToolError(f"argument {name!r} must be >= {minimum}")
    if maximum is not None and value > maximum:
        raise ToolError(f"argument {name!r} must be <= {maximum}")
    return value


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
    ):
        self._scope = scope if scope is not None else TargetScope()
        self._interceptor_factory = interceptor_factory
        self._interceptor: Optional[Any] = None
        self._interceptor_target: Optional[str] = None
        self._lock = threading.Lock()
        self._initialized = False

        self._handlers: Dict[str, Callable[[Dict[str, Any]], Any]] = {
            "initialize": self._handle_initialize,
            "ping": lambda params: {},
            "tools/list": self._handle_tools_list,
            "tools/call": self._handle_tools_call,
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
            return _error_response(
                msg_id, INTERNAL_ERROR, f"{type(exc).__name__}: {exc}"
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
            "capabilities": {"tools": {"listChanged": False}},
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
            return _tool_result(
                {
                    "error": f"{type(exc).__name__}: {exc}",
                    "traceback": traceback.format_exc(limit=4),
                },
                is_error=True,
            )
        return _tool_result(payload)

    # ----------------------------------------------------------- tool table

    def _build_tools(
        self,
    ) -> Dict[str, Tuple[Dict[str, Any], Callable[[Dict[str, Any]], Any]]]:
        target_prop = {
            "type": "string",
            "description": "Target URL, hostname or host:port. Must be inside the "
            "operator-configured authorization scope.",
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
                "at it. Only one proxy session runs at a time.",
                {
                    "target": target_prop,
                    "listen_host": {
                        "type": "string",
                        "description": "Local bind address (default 127.0.0.1).",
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
                        "description": "Optional JSONL path for records evicted "
                        "once the in-memory cap is reached.",
                    },
                },
                ["target"],
                self._tool_proxy_start,
                read_only=False,
                open_world=True,
            ),
            tool(
                "proxy_stop",
                "Stop the running proxy session and release its listening socket. "
                "Captured records stay readable until proxy_clear_records.",
                {},
                [],
                self._tool_proxy_stop,
                read_only=False,
                destructive=True,
            ),
            tool(
                "proxy_status",
                "Report whether a proxy session is running, its listen address, "
                "target and HTTPS interception counters.",
                {},
                [],
                self._tool_proxy_status,
            ),
            tool(
                "proxy_get_records",
                "Return captured request/response records, newest last. Each "
                "record carries the request line, status code, timing and the "
                "pass/block verdict used for WAF analysis.",
                {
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
                {},
                [],
                self._tool_proxy_get_metrics,
            ),
            tool(
                "proxy_clear_records",
                "Discard all in-memory captured records. Use between test phases "
                "so analysis is not polluted by earlier traffic.",
                {},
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
                    "export_dir": {
                        "type": "string",
                        "description": "Directory to write the CA material into.",
                    }
                },
                [],
                self._tool_proxy_export_ca,
                read_only=False,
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
                "fans out many outbound requests and can take over a minute.",
                {
                    "target": target_prop,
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
                },
                ["target"],
                self._tool_origin_hunt,
                open_world=True,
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
        from core.interceptor import create_interceptor

        return create_interceptor(**kwargs)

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
        listen_port = _int_arg(args, "listen_port", 8080, minimum=0, maximum=65535)
        intercept_https = _bool_arg(args, "intercept_https", True)
        record_limit = _int_arg(args, "record_limit", 20000, minimum=0)
        spool_path = _str_arg(args, "record_spool_path", required=False)

        with self._lock:
            if self._interceptor is not None and self._interceptor.is_running():
                raise ToolError(
                    "a proxy session is already running at "
                    f"{self._interceptor.get_listen_address()} for target "
                    f"{self._interceptor_target!r}; call proxy_stop first"
                )

            interceptor = self._make_interceptor(
                listen_host=listen_host,
                listen_port=listen_port,
                intercept_https=intercept_https,
                override_ip=override_ip or None,
                target_host=host,
                record_limit=record_limit,
                record_spool_path=spool_path or None,
            )
            interceptor.start()
            self._interceptor = interceptor
            self._interceptor_target = target

        return {
            "started": True,
            "target": target,
            "target_host": host,
            "listen_address": interceptor.get_listen_address(),
            "intercept_https": intercept_https,
            "override_ip": override_ip or None,
            "record_spool_path": spool_path or None,
            "hint": "Point the tool under test at this address, e.g. "
            f"curl --proxy http://{interceptor.get_listen_address()} {target}",
        }

    def _active_interceptor(self) -> Any:
        interceptor = self._interceptor
        if interceptor is None:
            raise ToolError("no proxy session; call proxy_start first")
        return interceptor

    def _tool_proxy_stop(self, args: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            interceptor = self._interceptor
            if interceptor is None:
                return {"stopped": False, "reason": "no proxy session was running"}
            was_running = interceptor.is_running()
            interceptor.stop()
            self._interceptor = None
            target = self._interceptor_target
            self._interceptor_target = None
        return {"stopped": True, "was_running": was_running, "target": target}

    def _tool_proxy_status(self, args: Dict[str, Any]) -> Dict[str, Any]:
        interceptor = self._interceptor
        if interceptor is None:
            return {"running": False, "target": None}
        return {
            "running": bool(interceptor.is_running()),
            "target": self._interceptor_target,
            "listen_address": interceptor.get_listen_address(),
            "intercept_https": bool(getattr(interceptor, "intercept_https", False)),
            "https_intercepted": int(getattr(interceptor, "https_intercepted", 0)),
            "https_tunneled": int(getattr(interceptor, "https_tunneled", 0)),
            "https_errors": int(getattr(interceptor, "https_errors", 0)),
        }

    @staticmethod
    def _summarize_record(record: Any) -> Dict[str, Any]:
        from core.record_store import RecordStore

        return dict(RecordStore.serialize_record(record))

    def _tool_proxy_get_records(self, args: Dict[str, Any]) -> Dict[str, Any]:
        interceptor = self._active_interceptor()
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
        interceptor = self._active_interceptor()
        metrics = dict(interceptor.get_metrics() or {})
        metrics["target"] = self._interceptor_target
        metrics["running"] = bool(interceptor.is_running())
        return metrics

    def _tool_proxy_clear_records(self, args: Dict[str, Any]) -> Dict[str, Any]:
        interceptor = self._active_interceptor()
        cleared = len(interceptor.get_records())
        interceptor.clear_records()
        return {"cleared": cleared}

    def _tool_proxy_export_ca(self, args: Dict[str, Any]) -> Dict[str, Any]:
        interceptor = self._active_interceptor()
        export_dir = _str_arg(args, "export_dir", required=False)
        paths = interceptor.export_ca_certificates(export_dir or None)
        return {
            "exported": dict(paths or {}),
            "hint": "Trust the CA certificate in the client under test so MITM "
            "interception of HTTPS does not fail certificate validation.",
        }

    def _tool_waf_detect(self, args: Dict[str, Any]) -> Dict[str, Any]:
        target = _str_arg(args, "target")
        host = self._require_scope(target)

        import requests

        from core.waf_detector import WAFDetector

        url = target if "//" in target else f"https://{target}"
        detector = WAFDetector()
        try:
            response = requests.get(url, timeout=10, allow_redirects=True)
        except requests.RequestException as exc:
            raise ToolError(f"request to {url} failed: {exc}") from exc

        found = detector.detect_all(
            response_body=response.text,
            headers=dict(response.headers),
            cookies={k: v for k, v in response.cookies.items()},
            status_code=response.status_code,
        )
        return {
            "target": target,
            "target_host": host,
            "url": url,
            "status_code": response.status_code,
            "wafs_detected": list(found),
            "waf_summary": ", ".join(found) if found else None,
            "signature_count": detector.get_signature_count(),
        }

    def _tool_waf_list_signatures(self, args: Dict[str, Any]) -> Dict[str, Any]:
        from core.waf_detector import WAFDetector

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

    def _tool_origin_hunt(self, args: Dict[str, Any]) -> Dict[str, Any]:
        target = _str_arg(args, "target")
        host = self._require_scope(target)

        import asyncio

        from chemistry.origin_server_ip import OriginServerIPHunter

        hunter = OriginServerIPHunter(
            domain=host,
            verify=_bool_arg(args, "verify", True),
            enrich=_bool_arg(args, "enrich", True),
            scanner_concurrency=_int_arg(
                args, "scanner_concurrency", 4, minimum=1, maximum=16
            ),
            scanner_timeout=_float_arg(
                args, "scanner_timeout", 90.0, minimum=5.0, maximum=600.0
            ),
        )
        limit = _int_arg(args, "limit", 10, minimum=1, maximum=100)
        report = asyncio.run(hunter.hunt())

        candidates = []
        for result in report.sorted_candidates[:limit]:
            candidates.append(
                {
                    "ip": result.ip,
                    "source": result.source,
                    "confidence": result.confidence,
                    "verified": bool(result.verified),
                    "cert_verified": bool(result.cert_verified),
                    "http_verified": bool(result.http_verified),
                    "cross_source_count": int(result.cross_source_count),
                    "waf_vendor": getattr(
                        result.waf_vendor, "value", str(result.waf_vendor)
                    ),
                    "asn": result.asn,
                    "org": result.org,
                    "country": result.country,
                    "ports": list(result.ports),
                    "hostnames": list(result.hostnames),
                    "details": dict(result.details),
                }
            )

        best = report.best_candidate
        return {
            "target": target,
            "target_host": host,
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
            "caveat": "Candidate confidence is heuristic. An IP that serves the "
            "target's content may still be a CDN or shared host, so "
            "confirm ownership before treating it as the origin.",
        }

    def _tool_rotation_status(self, args: Dict[str, Any]) -> Dict[str, Any]:
        payload: Dict[str, Any] = {}

        try:
            from chemistry.tor_rotator import TorRotator

            tor = TorRotator()
            payload["tor"] = {
                "alive": bool(tor.is_tor_alive()),
                "stats": dict(tor.get_stats() or {}),
            }
        except Exception as exc:
            payload["tor"] = {
                "available": False,
                "error": f"{type(exc).__name__}: {exc}",
            }

        try:
            from chemistry.tcp_options import TCPOptionsManipulator

            tcp = TCPOptionsManipulator()
            payload["tcp"] = {"profile": dict(tcp.get_profile() or {})}
        except Exception as exc:
            payload["tcp"] = {
                "available": False,
                "error": f"{type(exc).__name__}: {exc}",
            }

        try:
            from chemistry.tls_rotator import TLSFingerprinter

            tls = TLSFingerprinter()
            payload["tls"] = {"profiles": list(getattr(tls, "PROFILES", []) or [])}
        except Exception as exc:
            payload["tls"] = {
                "available": False,
                "error": f"{type(exc).__name__}: {exc}",
            }

        return payload

    def _tool_rotation_rotate(self, args: Dict[str, Any]) -> Dict[str, Any]:
        layer = _str_arg(args, "layer")
        if layer not in ("tor", "tls", "tcp"):
            raise ToolError("'layer' must be one of 'tor', 'tls', 'tcp'")
        profile = _str_arg(args, "profile", required=False)

        if layer == "tor":
            from chemistry.tor_rotator import TorRotator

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
            from chemistry.tcp_options import TCPOptionsManipulator

            tcp = TCPOptionsManipulator()
            selected = tcp.get_profile(profile) if profile else tcp.rotate()
            return {"layer": "tcp", "rotated": True, "profile": dict(selected or {})}

        from chemistry.tls_rotator import TLSFingerprinter

        tls = TLSFingerprinter()
        if profile:
            _session, name = tls.get_session(profile), profile
        else:
            _session, name = tls.rotate()
        return {"layer": "tls", "rotated": True, "profile": name}


def _tool_result(payload: Any, is_error: bool = False) -> Dict[str, Any]:
    text = json.dumps(payload, indent=2, default=str, sort_keys=True)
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
    srv = server if server is not None else EvilWAFMCPServer(load_scope_from_env())

    for line in source:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError as exc:
            _write(sink, _error_response(None, PARSE_ERROR, f"invalid JSON: {exc}"))
            continue
        response = srv.handle_message(message)
        if response is not None:
            _write(sink, response)
    return 0


def _write(sink: TextIO, payload: Dict[str, Any]) -> None:
    sink.write(json.dumps(payload, default=str) + "\n")
    sink.flush()


def main(argv: Optional[List[str]] = None) -> int:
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
    return serve(server=EvilWAFMCPServer(scope))


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
