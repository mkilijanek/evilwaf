"""Operator-controlled redaction for captured traffic.

Captured requests carry credentials: bearer tokens, cookies, API keys in the
query string, passwords in form bodies. Records are kept in memory, spooled to
disk and returned over MCP, so the default is to store them already redacted.

``EVILWAF_CAPTURE_POLICY`` selects the policy:

``redact`` (default)
    Sensitive header values, every cookie value, sensitive query/form/JSON
    fields and URL credentials are replaced with ``[REDACTED]``.
``minimal``
    ``redact`` plus request and response bodies are not retained at all.
``raw``
    Nothing is redacted. This is an explicit opt-out for local debugging.

``EVILWAF_REDACT_NAMES`` adds comma-separated header, parameter and field names
to the sensitive set. Redaction is name based: a secret inside an unstructured
body is not detectable, which is why ``minimal`` exists.
"""

from __future__ import annotations

import dataclasses
import json
import os
import re
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple
from urllib.parse import unquote_plus, urlsplit, urlunsplit

POLICY_ENV_VAR = "EVILWAF_CAPTURE_POLICY"
NAMES_ENV_VAR = "EVILWAF_REDACT_NAMES"
REDACTED = "[REDACTED]"
POLICIES = ("redact", "minimal", "raw")

_EXACT = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "key",
        "sig",
        "sid",
        "jwt",
        "code",
        "otp",
        "pin",
        "csrf",
        "xsrf",
        "x-api-key",
        "pass",
        "passcode",
        "passphrase",
        "pw",
        "ssn",
        "bearer",
        "access_key",
        "access-key",
        "accesskey",
    }
)
# Headers whose value is a URL that can carry a token in its query or fragment
# (OAuth redirects, password-reset links), whatever the header name.
_URL_HEADERS = frozenset({"referer", "location", "content-location", "origin"})
_BOUNDARY = re.compile(r'boundary=(?:"([^"]+)"|([^;\s]+))', re.IGNORECASE)
_PART_NAME = re.compile(r'(?<![A-Za-z-])name=(?:"([^"]*)"|([^;\s]+))', re.IGNORECASE)

_SUBSTRINGS = (
    "token",
    "secret",
    "passw",
    "pwd",
    "apikey",
    "api_key",
    "api-key",
    "auth",
    "session",
    "credential",
    "signature",
    "csrf",
    "xsrf",
    "private",
)


class RedactionPolicy:
    def __init__(self, mode: str = "redact", extra_names: Iterable[str] = ()):
        if mode not in POLICIES:
            raise ValueError(
                f"unknown capture policy {mode!r}; expected one of {', '.join(POLICIES)}"
            )
        self.mode = mode
        self._extra = frozenset(n.strip().lower() for n in extra_names if n.strip())

    @classmethod
    def from_env(cls, env: Optional[Mapping[str, str]] = None) -> "RedactionPolicy":
        source = os.environ if env is None else env
        mode = (source.get(POLICY_ENV_VAR) or "redact").strip().lower()
        return cls(mode, (source.get(NAMES_ENV_VAR) or "").split(","))

    @property
    def active(self) -> bool:
        return self.mode != "raw"

    def sensitive(self, name: str) -> bool:
        lowered = name.strip().lower()
        return (
            lowered in _EXACT
            or lowered in self._extra
            or any(s in lowered for s in _SUBSTRINGS)
        )

    # ------------------------------------------------------------ fragments
    def query(self, query: str) -> str:
        """Redact sensitive values in ``a=1&b=2`` text, keeping order and shape."""
        parts = []
        for item in query.split("&"):
            name, sep, _ = item.partition("=")
            if sep and self.sensitive(unquote_plus(name)):
                parts.append(f"{name}={REDACTED}")
            else:
                parts.append(item)
        return "&".join(parts)

    def path(self, path: str) -> str:
        base, sep, query = path.partition("?")
        return f"{base}?{self.query(query)}" if sep else path

    def url(self, url: str) -> str:
        try:
            parts = urlsplit(url)
        except ValueError:
            return REDACTED
        netloc = parts.netloc
        if "@" in netloc:
            netloc = f"{REDACTED}@{netloc.rsplit('@', 1)[1]}"
        fragment = (
            self.query(parts.fragment) if "=" in parts.fragment else parts.fragment
        )
        return urlunsplit(
            parts._replace(
                netloc=netloc, query=self.query(parts.query), fragment=fragment
            )
        )

    def header_value(self, name: str, value: str) -> str:
        lowered = name.strip().lower()
        if self.sensitive(lowered):
            return REDACTED
        if lowered in _URL_HEADERS:
            return self.url(value)
        return value

    def headers(self, headers: Mapping[str, str]) -> Dict[str, str]:
        return {k: self.header_value(k, v) for k, v in headers.items()}

    def pairs(self, pairs: List[Tuple[str, str]]) -> List[Tuple[str, str]]:
        return [(k, self.header_value(k, v)) for k, v in pairs]

    def mapping(self, values: Mapping[str, Any]) -> Dict[str, Any]:
        return {k: (REDACTED if self.sensitive(k) else v) for k, v in values.items()}

    def cookies(self, cookies: Mapping[str, str]) -> Dict[str, str]:
        return {k: REDACTED for k in cookies}

    def _json(self, value: Any) -> Any:
        if isinstance(value, dict):
            return {
                k: (REDACTED if self.sensitive(str(k)) else self._json(v))
                for k, v in value.items()
            }
        if isinstance(value, list):
            return [self._json(v) for v in value]
        return value

    def _multipart(self, body: bytes, content_type: str) -> bytes:
        match = _BOUNDARY.search(content_type)
        if not match:
            return b""
        delimiter = b"--" + (match.group(1) or match.group(2)).encode("utf-8")
        chunks = body.split(delimiter)
        out = [chunks[0]]
        for chunk in chunks[1:]:
            head, sep, content = chunk.partition(b"\r\n\r\n")
            if not sep:
                # Closing "--" or an empty preamble: nothing to redact.
                out.append(chunk)
                continue
            name = _PART_NAME.search(head.decode("utf-8", errors="replace"))
            if name is None or self.sensitive(name.group(1) or name.group(2) or ""):
                # An unnamed part cannot be judged by name; drop its content.
                content = f"{REDACTED}\r\n".encode("utf-8")
            out.append(head + sep + content)
        return delimiter.join(out)

    def body(self, body: bytes, content_type: str) -> bytes:
        if self.mode == "minimal":
            return b""
        if not body:
            return body
        ctype = content_type.split(";", 1)[0].strip().lower()
        try:
            if ctype == "application/x-www-form-urlencoded":
                return self.query(body.decode("utf-8")).encode("utf-8")
            if ctype == "multipart/form-data":
                return self._multipart(body, content_type)
            if ctype == "application/json" or ctype.endswith("+json"):
                return json.dumps(
                    self._json(json.loads(body)), separators=(",", ":")
                ).encode("utf-8")
        except (UnicodeDecodeError, ValueError, RecursionError):
            # Looked structured but is not: nothing can be redacted by name,
            # and keeping it risks leaking, so drop it.
            return b""
        return body

    # -------------------------------------------------------------- records
    def record(self, record: Any) -> Any:
        """A redacted copy; the live record the pipeline holds is not touched."""
        if not self.active:
            return record
        req, resp = record.request, record.response
        rtype = req.headers.get("content-type", "")
        ptype = resp.headers.get("content-type", "")
        new_req = dataclasses.replace(
            req,
            url=self.url(req.url),
            path=self.path(req.path),
            headers=self.headers(req.headers),
            raw_headers=self.pairs(req.raw_headers),
            cookies=self.cookies(req.cookies),
            query_params=self.mapping(req.query_params),
            body=self.body(req.body, rtype),
        )
        new_resp = dataclasses.replace(
            resp,
            headers=self.headers(resp.headers),
            raw_headers=self.pairs(resp.raw_headers),
            cookies=self.cookies(resp.cookies),
            body=self.body(resp.body, ptype),
        )
        return dataclasses.replace(record, request=new_req, response=new_resp)
