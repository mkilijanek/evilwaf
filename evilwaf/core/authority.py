"""Validated ``host[:port]`` authority parsing and formatting.

CONNECT targets, ``Host`` headers and listen addresses all carry an authority.
Splitting on ``:`` breaks IPv6 literals (``[::1]:8443``), so every place that
reads or writes an authority goes through here instead.
"""

from __future__ import annotations

import ipaddress
from typing import Optional, Tuple


class AuthorityError(ValueError):
    """A malformed ``host[:port]`` authority."""


_BAD_CHARS = frozenset(" \t\r\n\x00/\\?#@*")


def parse_authority(text: str, default_port: Optional[int] = None) -> Tuple[str, int]:
    """Return ``(host, port)``; IPv6 brackets are removed from ``host``.

    Accepted: ``name``, ``name:port``, ``1.2.3.4[:port]``, ``[v6]`` and
    ``[v6]:port``. A bare IPv6 literal (``::1``) is ambiguous and rejected.
    Raises :class:`AuthorityError` (a ``ValueError``) for anything malformed.
    """
    raw = (text or "").strip()
    if not raw:
        raise AuthorityError("empty authority")
    if any(c in _BAD_CHARS or ord(c) < 0x20 or ord(c) == 0x7F for c in raw):
        raise AuthorityError(f"invalid character in authority {text!r}")

    if raw.startswith("["):
        end = raw.find("]")
        if end < 0:
            raise AuthorityError(f"unterminated IPv6 literal in {text!r}")
        host, rest = raw[1:end], raw[end + 1 :]
        try:
            ipaddress.IPv6Address(host.split("%", 1)[0])
        except ValueError as exc:
            raise AuthorityError(f"invalid IPv6 literal in {text!r}") from exc
        if rest and not rest.startswith(":"):
            raise AuthorityError(f"unexpected text after IPv6 literal in {text!r}")
        port_text = rest[1:] if rest else ""
        has_port = bool(rest)
    else:
        if raw.count(":") > 1:
            raise AuthorityError(f"IPv6 authority must be bracketed: {text!r}")
        host, sep, port_text = raw.partition(":")
        has_port = bool(sep)
        if not host:
            raise AuthorityError(f"missing host in {text!r}")

    if has_port:
        if not (port_text.isascii() and port_text.isdigit()):
            raise AuthorityError(f"invalid port in {text!r}")
        port = int(port_text)
    elif default_port is not None:
        port = default_port
    else:
        raise AuthorityError(f"missing port in {text!r}")
    if not 1 <= port <= 65535:
        raise AuthorityError(f"port out of range in {text!r}")
    return host, port


def format_authority(host: str, port: Optional[int] = None) -> str:
    """Inverse of :func:`parse_authority`: brackets IPv6 literals."""
    shown = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return shown if port is None else f"{shown}:{port}"
