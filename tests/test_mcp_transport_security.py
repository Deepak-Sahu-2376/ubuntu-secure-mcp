"""Security tests for MCP Streamable HTTP transport, Origin validation, and RBAC."""

from __future__ import annotations

import json
import time
import uuid
from pathlib import Path

import jwt
from starlette.testclient import TestClient


def _mint_jwt(settings, *, scopes: str, aud: str | None = None, ttl: int = 300) -> str:
    now = int(time.time())
    return jwt.encode(
        {
            "iss": settings.public_base_url,
            "aud": aud or settings.mcp_resource_url,
            "sub": "admin",
            "client_id": "test-client",
            "scope": scopes,
            "iat": now,
            "exp": now + ttl,
            "jti": str(uuid.uuid4()),
        },
        settings.jwt_signing_key,
        algorithm=settings.jwt_algorithm,
    )


def _init_mcp_session(client: TestClient, token: str, origin: str = "https://mcp.example.com") -> str:
    resp = client.post(
        "/mcp",
        headers={
            "Authorization": f"Bearer {token}",
            "Origin": origin,
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        },
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "pytest", "version": "1.0"},
            },
        },
    )
    assert resp.status_code == 200, resp.text
    session_id = resp.headers.get("mcp-session-id")
    assert session_id

    notif = client.post(
        "/mcp",
        headers={
            "Authorization": f"Bearer {token}",
            "Origin": origin,
            "Mcp-Session-Id": session_id,
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        },
        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
    )
    assert notif.status_code in (200, 202)
    return session_id


def _parse_mcp_response(resp) -> dict:
    ct = resp.headers.get("content-type", "")
    if "application/json" in ct:
        return resp.json()
    for line in resp.text.splitlines():
        if line.startswith("data: "):
            return json.loads(line[6:])
    raise AssertionError(f"Could not parse MCP response: {resp.text}")


def test_healthz_and_unauth_mcp_rejected(app_bundle) -> None:
    app, _ = app_bundle
    with TestClient(app) as client:
        h = client.get("/healthz")
        assert h.status_code == 200
        assert h.json()["status"] == "ok"

        unauth = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        assert unauth.status_code == 401


def test_origin_validation_blocks_dns_rebinding_and_csrf(app_bundle) -> None:
    app, components = app_bundle
    token = _mint_jwt(components["settings"], scopes="mcp:read")
    with TestClient(app) as client:
        bad_origin = client.post(
            "/mcp",
            headers={
                "Authorization": f"Bearer {token}",
                "Origin": "https://evil-attacker.com",
                "Accept": "application/json, text/event-stream",
            },
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
        )
        assert bad_origin.status_code == 403


def test_wrong_audience_jwt_rejected(app_bundle) -> None:
    app, components = app_bundle
    wrong_aud_token = _mint_jwt(components["settings"], scopes="mcp:read", aud="https://other-service.example.com/mcp")
    with TestClient(app) as client:
        resp = client.post(
            "/mcp",
            headers={
                "Authorization": f"Bearer {wrong_aud_token}",
                "Origin": "https://mcp.example.com",
                "Accept": "application/json, text/event-stream",
            },
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize"},
        )
        assert resp.status_code == 401


def test_rbac_scope_enforcement_and_secret_redaction_over_mcp(app_bundle, jail_root: Path) -> None:
    app, components = app_bundle
    secret_file = jail_root / "notes.txt"
    secret_file.write_text("token=ghp_1234567890abcdefghijklmnopqr\n", encoding="utf-8")

    read_only_token = _mint_jwt(components["settings"], scopes="mcp:read")
    with TestClient(app) as client:
        session_id = _init_mcp_session(client, read_only_token)

        # Read succeeds and redacts GitHub PAT
        r_read = client.post(
            "/mcp",
            headers={
                "Authorization": f"Bearer {read_only_token}",
                "Origin": "https://mcp.example.com",
                "Mcp-Session-Id": session_id,
                "Accept": "application/json, text/event-stream",
            },
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"path": "notes.txt"}},
            },
        )
        assert r_read.status_code == 200
        payload = _parse_mcp_response(r_read)
        text_out = payload["result"]["content"][0]["text"]
        assert "ghp_1234567890abcdefghijklmnopqr" not in text_out
        assert "[REDACTED:GITHUB_PAT]" in text_out
        assert "<<<BEGIN_UNTRUSTED_OUTPUT" in text_out

        # Write is denied under mcp:read-only token
        r_write = client.post(
            "/mcp",
            headers={
                "Authorization": f"Bearer {read_only_token}",
                "Origin": "https://mcp.example.com",
                "Mcp-Session-Id": session_id,
                "Accept": "application/json, text/event-stream",
            },
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "write_file", "arguments": {"path": "hack.txt", "content": "nope"}},
            },
        )
        assert r_write.status_code == 200
        write_payload = _parse_mcp_response(r_write)
        assert write_payload["result"]["isError"] is True
        assert "Insufficient scope" in write_payload["result"]["content"][0]["text"]


def test_delete_file_rbac_and_root_protection(app_bundle, jail_root: Path) -> None:
    app, components = app_bundle
    target = jail_root / "temp.txt"
    target.write_text("delete me", encoding="utf-8")

    write_token = _mint_jwt(components["settings"], scopes="mcp:read mcp:write")
    with TestClient(app) as client:
        session_id = _init_mcp_session(client, write_token)

        # Cannot delete the allowed root itself
        r_root = client.post(
            "/mcp",
            headers={
                "Authorization": f"Bearer {write_token}",
                "Origin": "https://mcp.example.com",
                "Mcp-Session-Id": session_id,
                "Accept": "application/json, text/event-stream",
            },
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "delete_file", "arguments": {"path": str(jail_root), "recursive": True}},
            },
        )
        root_payload = _parse_mcp_response(r_root)
        assert root_payload["result"]["isError"] is True
        assert "allowed root" in root_payload["result"]["content"][0]["text"]

        # Can delete regular file inside root
        r_del = client.post(
            "/mcp",
            headers={
                "Authorization": f"Bearer {write_token}",
                "Origin": "https://mcp.example.com",
                "Mcp-Session-Id": session_id,
                "Accept": "application/json, text/event-stream",
            },
            json={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "delete_file", "arguments": {"path": "temp.txt"}},
            },
        )
        del_payload = _parse_mcp_response(r_del)
        assert del_payload["result"].get("isError") is not True
        assert not target.exists()

