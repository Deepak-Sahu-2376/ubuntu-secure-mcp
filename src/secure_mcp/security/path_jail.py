"""Filesystem jail enforcing ALLOWED_ROOTS, symlink resolution, and sensitive path denials."""

from __future__ import annotations

import os
from pathlib import Path

SENSITIVE_DIR_NAMES: frozenset[str] = frozenset(
    {
        ".ssh",
        ".gnupg",
        ".aws",
        ".kube",
        ".azure",
        ".config/gcloud",
        "google-chrome",
        "chromium",
        ".mozilla",
        "BraveSoftware",
    }
)

SENSITIVE_FILE_NAMES: frozenset[str] = frozenset(
    {
        ".env",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
        "authorized_keys",
        "known_hosts",
        "credentials",
        "credentials.json",
        "secrets.json",
        ".npmrc",
        ".pypirc",
        ".netrc",
        ".git-credentials",
        "Login Data",
        "Cookies",
        "Web Data",
        "logins.json",
        "key4.db",
        "cert9.db",
    }
)

SENSITIVE_SUFFIXES: tuple[str, ...] = (".pem", ".key", ".p12", ".pfx", ".kdbx")

SENSITIVE_ABSOLUTE_PATHS: frozenset[str] = frozenset(
    {
        "/etc/shadow",
        "/etc/gshadow",
        "/etc/sudoers",
        "/etc/passwd",
        "/root",
    }
)


class PathAccessDenied(PermissionError):
    """Raised when a path violates the filesystem jail or sensitive path policy."""


class PathJail:
    """Restricts filesystem operations to resolved ALLOWED_ROOTS (and optional read-only roots)."""

    def __init__(self, allowed_roots: list[str], read_only_roots: list[str] | None = None) -> None:
        if not allowed_roots:
            raise ValueError("PathJail requires at least one allowed root.")
        self.roots: list[Path] = [Path(os.path.realpath(os.path.expanduser(r))) for r in allowed_roots]
        self.read_only_roots: list[Path] = [
            Path(os.path.realpath(os.path.expanduser(r))) for r in (read_only_roots or [])
        ]

    def resolve(self, raw_path: str, *, must_exist: bool = False, write: bool = False) -> Path:
        """Resolve a user-supplied path, following symlinks, and enforce jail & deny-list."""
        if not raw_path or not isinstance(raw_path, str):
            raise PathAccessDenied("Path must be a non-empty string.")
        if "\x00" in raw_path:
            raise PathAccessDenied("Null byte in path is forbidden.")

        expanded = os.path.expanduser(raw_path)
        candidate = Path(expanded)
        if not candidate.is_absolute():
            candidate = self.roots[0] / candidate

        # Resolve symlinks across the entire path before checking boundaries.
        resolved = Path(os.path.realpath(candidate))

        # Check absolute sensitive system paths.
        resolved_str = str(resolved)
        for blocked in SENSITIVE_ABSOLUTE_PATHS:
            if resolved_str == blocked or resolved_str.startswith(blocked + "/"):
                raise PathAccessDenied(f"Access to sensitive system path '{blocked}' is denied.")

        # Verify containment inside writable roots (or read-only roots when write=False).
        in_writable = any(resolved.is_relative_to(root) for root in self.roots)
        in_readonly = (not write) and any(resolved.is_relative_to(root) for root in self.read_only_roots)
        if not (in_writable or in_readonly):
            raise PathAccessDenied(f"Path '{raw_path}' escapes allowed roots.")

        # Check every path component against sensitive names/patterns.
        for part in resolved.parts:
            lower = part.lower()
            if part in SENSITIVE_DIR_NAMES or part in SENSITIVE_FILE_NAMES:
                raise PathAccessDenied(f"Access to sensitive path component '{part}' is denied.")
            if lower.startswith(".env.") or lower == ".env":
                raise PathAccessDenied(f"Access to environment file '{part}' is denied.")
            if lower.endswith(SENSITIVE_SUFFIXES):
                raise PathAccessDenied(f"Access to sensitive key/certificate file '{part}' is denied.")

        if must_exist and not resolved.exists():
            raise FileNotFoundError(f"Path does not exist: {raw_path}")

        return resolved

