"""Tests for structured JSONL audit logging and sliding-window rate limiting."""

from __future__ import annotations

import json
from pathlib import Path

from starlette.testclient import TestClient

from secure_mcp.audit import AuditLogger
from secure_mcp.rate_limit import SlidingWindowRateLimiter


def test_audit_logger_writes_sanitized_jsonl(tmp_path: Path) -> None:
    log_file = tmp_path / "audit.jsonl"
    audit = AuditLogger(log_path=log_file)
    audit.log_tool_event(
        session_id="sess-1",
        client_id="client-1",
        subject="admin",
        tool_name="run_command",
        arguments={"command": "git status", "api_key": "secret1234567890"},
        decision="ALLOW",
        exit_code=0,
        latency_ms=12.34,
    )
    audit.close()

    lines = log_file.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 1
    rec = json.loads(lines[0])
    assert rec["tool_name"] == "run_command"
    assert rec["decision"] == "ALLOW"
    assert rec["arguments"]["api_key"] == "<REDACTED>"
    assert rec["exit_code"] == 0


def test_sliding_window_rate_limiter() -> None:
    limiter = SlidingWindowRateLimiter(max_requests=3, window_seconds=60)
    assert limiter.allow("c1")[0] is True
    assert limiter.allow("c1")[0] is True
    assert limiter.allow("c1")[0] is True
    allowed, retry_after = limiter.allow("c1")
    assert allowed is False
    assert retry_after >= 1


def test_mcp_endpoint_rate_limit(app_bundle) -> None:
    app, components = app_bundle
    components["general_limiter"].max_requests = 2
    with TestClient(app) as client:
        assert client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize"}).status_code == 401
        assert client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize"}).status_code == 401
        r3 = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        assert r3.status_code == 429

