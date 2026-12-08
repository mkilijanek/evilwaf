"""Operator-defined filesystem boundary for caller-supplied paths (SEC-006).

Paths that arrive over MCP (record spool, CA export directory) are untrusted.
They are resolved only inside one managed root, never through symlinks, and the
directories created for them are private (0700). The root is chosen by the
operator (``EVILWAF_MCP_STORAGE_DIR`` or the constructor) and defaults to a
per-user directory under the system temp dir.
"""

from __future__ import annotations

import os
import stat
import tempfile
from typing import Optional

ENV_VAR = "EVILWAF_MCP_STORAGE_DIR"


class StoragePolicyError(ValueError):
    """A requested path violates the managed-storage policy."""


def _is_symlink_or_other(path: str, want_dir: bool) -> Optional[str]:
    """Return a reason string if an existing ``path`` is unsafe, else None."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(st.st_mode):
        return "is a symbolic link"
    if want_dir and not stat.S_ISDIR(st.st_mode):
        return "exists and is not a directory"
    if not want_dir and not stat.S_ISREG(st.st_mode):
        return "exists and is not a regular file"
    return None


class ManagedStorage:
    def __init__(self, root: Optional[str] = None):
        configured = root or os.environ.get(ENV_VAR)
        if configured:
            self._configured = os.path.abspath(os.path.expanduser(configured))
        else:
            uid = os.geteuid() if hasattr(os, "geteuid") else 0
            self._configured = os.path.join(
                tempfile.gettempdir(), f"evilwaf-mcp-{uid}"
            )
        self._root: Optional[str] = None

    def root(self) -> str:
        """Create (0700) and validate the root on first use."""
        if self._root is not None:
            return self._root
        path = self._configured
        reason = _is_symlink_or_other(path, want_dir=True)
        if reason:
            raise StoragePolicyError(f"storage root {path!r} {reason}")
        os.makedirs(path, mode=0o700, exist_ok=True)
        st = os.lstat(path)
        if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
            raise StoragePolicyError(f"storage root {path!r} is not owned by this user")
        if st.st_mode & 0o077:
            os.chmod(path, 0o700)
        self._root = os.path.realpath(path)
        return self._root

    def _inside(self, user_path: str) -> str:
        if not isinstance(user_path, str) or not user_path.strip():
            raise StoragePolicyError("path must be a non-empty string")
        if "\x00" in user_path:
            raise StoragePolicyError("path contains a NUL byte")
        root = self.root()
        raw = user_path if os.path.isabs(user_path) else os.path.join(root, user_path)
        norm = os.path.normpath(raw)
        if os.path.commonpath([root, norm]) != root or norm == root:
            raise StoragePolicyError(
                f"path {user_path!r} is outside the managed storage root; "
                "use a relative path inside it"
            )
        return norm

    def _make_private_dirs(self, directory: str) -> None:
        """Create ``directory`` (inside the root) one component at a time,
        refusing symlinks and non-directories, with mode 0700."""
        root = self.root()
        rel = os.path.relpath(directory, root)
        current = root
        for part in ([] if rel == "." else rel.split(os.sep)):
            current = os.path.join(current, part)
            reason = _is_symlink_or_other(current, want_dir=True)
            if reason:
                raise StoragePolicyError(f"{current!r} {reason}")
            if not os.path.lexists(current):
                os.mkdir(current, 0o700)

    def resolve_dir(self, user_path: str) -> str:
        norm = self._inside(user_path)
        self._make_private_dirs(norm)
        return norm

    def resolve_file(self, user_path: str) -> str:
        """Return a safe file path; its parent directories are created."""
        norm = self._inside(user_path)
        self._make_private_dirs(os.path.dirname(norm))
        reason = _is_symlink_or_other(norm, want_dir=False)
        if reason:
            raise StoragePolicyError(f"{norm!r} {reason}")
        return norm
