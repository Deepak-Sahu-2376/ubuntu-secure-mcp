"""Structured JSONL audit logging with log rotation and argument sanitization."""

from __future__ import annotations

import json
import logging
import os
import re
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

_SENSITIVE_KEY_RE = re.compile(
    r"(password|secret|token|key|authorization|totp|code_verifier|credential|cookie)",
    re.IGNORECASE,
)

_SECRET_VALUE_PATTERNS = (
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9_]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
)


def sanitize_for_audit(value: Any, *, _depth: int = 0) -> Any:
    """Recursively sanitize tool arguments before writing to the audit log."""
    if _depth > 5:
        return "<truncated-depth>"
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if _SENSITIVE_KEY_RE.search(key_str):
                sanitized[key_str] = "<REDACTED>"
            else:
                sanitized[key_str] = sanitize_for_audit(v, _depth=_depth + 1)
        return sanitized
    if isinstance(value, (list, tuple)):
        return [sanitize_for_audit(item, _depth=_depth + 1) for item in value[:50]]
    if isinstance(value, str):
        text = value
        for pattern in _SECRET_VALUE_PATTERNS:
            text = pattern.sub("<REDACTED_SECRET>", text)
        if len(text) > 512:
            return text[:512] + f"...<truncated:{len(text)}chars>"
        return text
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return str(value)[:256]


class _SecureRotatingFileHandler(RotatingFileHandler):
    """RotatingFileHandler that enforces restrictive 0600 permissions on log files."""

    def _open(self) -> Any:
        stream = super()._open()
        try:
            os.chmod(self.baseFilename, 0o600)
        except OSError:
            pass
        return stream


class AuditLogger:
    """Emits structured JSONL audit events for tool calls and security decisions."""

    def __init__(
        self,
        log_path: Path,
        max_bytes: int = 10 * 1024 * 1024,
        backup_count: int = 5,
    ) -> None:
        self.log_path = log_path
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.log_path.parent, 0o700)
        except OSError:
            pass

        self._logger = logging.getLogger(f"secure_mcp.audit.{id(self)}")
        self._logger.setLevel(logging.INFO)
        self._logger.propagate = False

        handler = _SecureRotatingFileHandler(
            filename=str(self.log_path),
            maxBytes=max_bytes,
            backupCount=backup_count,
            encoding="utf-8",
        )
        handler.setFormatter(logging.Formatter("%(message)s"))
        self._logger.addHandler(handler)
        self._handler = handler

    def log_tool_event(
        self,
        *,
        session_id: str | None,
        client_id: str | None,
        subject: str | None,
        tool_name: str,
        arguments: dict[str, Any] | None,
        decision: str,
        reason: str | None = None,
        exit_code: int | None = None,
        latency_ms: float = 0.0,
    ) -> None:
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": "tool_call",
            "session_id": session_id,
            "client_id": client_id,
            "subject": subject,
            "tool_name": tool_name,
            "arguments": sanitize_for_audit(arguments or {}),
            "decision": decision,
            "reason": reason,
            "exit_code": exit_code,
            "latency_ms": round(latency_ms, 2),
        }
        self._logger.info(json.dumps(record, separators=(",", ":"), ensure_ascii=False))

    def log_security_event(
        self,
        *,
        event_type: str,
        decision: str,
        client_id: str | None = None,
        subject: str | None = None,
        remote_ip: str | None = None,
        detail: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": event_type,
            "decision": decision,
            "client_id": client_id,
            "subject": subject,
            "remote_ip": remote_ip,
            "detail": detail,
            "metadata": sanitize_for_audit(metadata or {}),
        }
        self._logger.info(json.dumps(record, separators=(",", ":"), ensure_ascii=False))

    def close(self) -> None:
        self._handler.close()
        self._logger.removeHandler(self._handler)

