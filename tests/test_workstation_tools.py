"""Tests for upgraded workstation tools: file ops, PTY shell, bg processes, http_request, and elevation."""

from __future__ import annotations

import json
import time
import uuid
from pathlib import Path

import jwt
import pyotp
from starlette.testclient import TestClient


def _mint(settings, *, scopes: str) -> str:
    now = int(time.time())
    return jwt.encode(
        {
            "iss": settings.public_base_url,
            "aud": settings.mcp_resource_url,
            "sub": "admin",
            "client_id": "test-client",
            "scope": scopes,
            "iat": now,
            "exp": now + 300,
            "jti": str(uuid.uuid4()),
        },
        settings.jwt_signing_key,
        algorithm=settings.jwt_algorithm,
    )


def _init(client: TestClient, token: str) -> str:
    resp = client.post(
        "/mcp",
        headers={
            "Authorization": f"Bearer {token}",
            "Origin": "https://mcp.example.com",
            "Accept": "application/json, text/event-stream",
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
    assert resp.status_code == 200
    sid = resp.headers["mcp-session-id"]
    client.post(
        "/mcp",
        headers={
            "Authorization": f"Bearer {token}",
            "Origin": "https://mcp.example.com",
            "Mcp-Session-Id": sid,
            "Accept": "application/json, text/event-stream",
        },
        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
    )
    return sid


def _call_tool(client: TestClient, token: str, sid: str, name: str, arguments: dict, req_id: int = 2) -> dict:
    resp = client.post(
        "/mcp",
        headers={
            "Authorization": f"Bearer {token}",
            "Origin": "https://mcp.example.com",
            "Mcp-Session-Id": sid,
            "Accept": "application/json, text/event-stream",
        },
        json={
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        },
    )
    assert resp.status_code == 200
    ct = resp.headers.get("content-type", "")
    if "application/json" in ct:
        return resp.json()["result"]
    for line in resp.text.splitlines():
        if line.startswith("data: "):
            return json.loads(line[6:])["result"]
    raise AssertionError(f"Unparseable response: {resp.text}")


def test_file_management_tools(app_bundle, jail_root: Path) -> None:
    app, components = app_bundle
    token = _mint(components["settings"], scopes="mcp:read mcp:write")

    with TestClient(app) as client:
        sid = _init(client, token)

        r1 = _call_tool(client, token, sid, "create_directory", {"path": "work/sub"})
        assert r1.get("isError") is not True
        assert (jail_root / "work" / "sub").is_dir()

        (jail_root / "work" / "sub" / "hello.sh").write_text("#!/bin/sh\necho hi\n", encoding="utf-8")

        r2 = _call_tool(
            client,
            token,
            sid,
            "edit_file",
            {"path": "work/sub/hello.sh", "old_str": "echo hi", "new_str": "echo hello"},
        )
        assert r2.get("isError") is not True
        assert "echo hello" in (jail_root / "work" / "sub" / "hello.sh").read_text(encoding="utf-8")

        r3 = _call_tool(client, token, sid, "chmod_file", {"path": "work/sub/hello.sh", "mode": "755"})
        assert r3.get("isError") is not True

        r4 = _call_tool(client, token, sid, "copy_file", {"src": "work/sub/hello.sh", "dst": "work/sub/hello_copy.sh"})
        assert r4.get("isError") is not True
        assert (jail_root / "work" / "sub" / "hello_copy.sh").exists()

        r5 = _call_tool(client, token, sid, "move_file", {"src": "work/sub/hello_copy.sh", "dst": "work/moved.sh"})
        assert r5.get("isError") is not True
        assert (jail_root / "work" / "moved.sh").exists()

        r6 = _call_tool(client, token, sid, "stat_file", {"path": "work/moved.sh"})
        assert r6.get("isError") is not True
        assert "regular_file" in r6["content"][0]["text"]


def test_pty_shell_session_lifecycle_and_catastrophic_block(app_bundle, jail_root: Path) -> None:
    app, components = app_bundle
    exec_only = _mint(components["settings"], scopes="mcp:read mcp:exec")
    admin_token = _mint(components["settings"], scopes="mcp:read mcp:exec mcp:admin")

    with TestClient(app) as client:
        # PTY shell requires mcp:admin
        sid_exec = _init(client, exec_only)
        denied = _call_tool(client, exec_only, sid_exec, "shell_open", {"cwd": "."})
        assert denied["isError"] is True
        assert "Insufficient scope" in denied["content"][0]["text"]

        sid = _init(client, admin_token)
        opened = _call_tool(client, admin_token, sid, "shell_open", {"cwd": "."})
        assert opened.get("isError") is not True
        shell_id = opened["content"][0]["text"].split("'")[1]

        # Stateful cd + pipe works
        res1 = _call_tool(client, admin_token, sid, "shell_exec", {"shell_id": shell_id, "command": "mkdir -p pty_dir && cd pty_dir && pwd"})
        assert res1.get("isError") is not True
        assert "pty_dir" in res1["content"][0]["text"]

        # Catastrophic command and sensitive path access are blocked
        blocked = _call_tool(client, admin_token, sid, "shell_exec", {"shell_id": shell_id, "command": "rm -rf /"})
        assert blocked["isError"] is True
        assert "Blocked catastrophic pattern" in blocked["content"][0]["text"]

        blocked_ssh = _call_tool(client, admin_token, sid, "shell_exec", {"shell_id": shell_id, "command": "cat ~/.ssh/id_rsa"})
        assert blocked_ssh["isError"] is True
        assert "sensitive_path_access" in blocked_ssh["content"][0]["text"]

        closed = _call_tool(client, admin_token, sid, "shell_close", {"shell_id": shell_id})
        assert closed.get("isError") is not True


def test_background_process_lifecycle(app_bundle) -> None:
    app, components = app_bundle
    token = _mint(components["settings"], scopes="mcp:read mcp:exec")

    with TestClient(app) as client:
        sid = _init(client, token)

        started = _call_tool(
            client,
            token,
            sid,
            "start_background_process",
            {"command": "python3 -c 'import time; print(\"bg_ready\", flush=True); time.sleep(10)'", "cwd": "."},
        )
        assert started.get("isError") is not True
        proc_id = started["content"][0]["text"].split("'")[1]

        listed = _call_tool(client, token, sid, "list_processes", {})
        assert proc_id in listed["content"][0]["text"]

        stopped = _call_tool(client, token, sid, "stop_process", {"proc_id": proc_id})
        assert stopped.get("isError") is not True


def test_http_request_blocks_non_loopback_ssrf(app_bundle) -> None:
    app, components = app_bundle
    token = _mint(components["settings"], scopes="mcp:read")

    with TestClient(app) as client:
        sid = _init(client, token)
        res = _call_tool(client, token, sid, "http_request", {"url": "http://169.254.169.254/latest/meta-data/"})
        assert res["isError"] is True
        assert "loopback" in res["content"][0]["text"]


def test_request_elevation_totp_and_rbac(app_bundle, test_secrets: dict[str, str]) -> None:
    app, components = app_bundle
    settings = components["settings"]

    # Token without mcp:admin cannot elevate; token with mcp:admin + valid TOTP succeeds
    no_admin_token = _mint(settings, scopes="mcp:read mcp:exec")
    admin_token = _mint(settings, scopes="mcp:read mcp:exec mcp:admin")
    valid_totp = pyotp.TOTP(test_secrets["admin_totp_secret"]).now()
    with TestClient(app) as client:
        sid1 = _init(client, no_admin_token)
        denied = _call_tool(client, no_admin_token, sid1, "request_elevation", {"totp_code": "123456"})
        assert denied["isError"] is True
        assert "Insufficient scope" in denied["content"][0]["text"]

        sid2 = _init(client, admin_token)
        ok = _call_tool(client, admin_token, sid2, "request_elevation", {"totp_code": valid_totp, "duration_minutes": 5})
        assert ok.get("isError") is not True
        assert settings.allow_elevated_commands is True
        assert settings.elevation_expires_at is not None


def test_git_control_and_read_binary_info(app_bundle, jail_root: Path) -> None:
    import subprocess
    app, components = app_bundle

    # Initialize a tiny git repo inside jail_root
    subprocess.run(["git", "init"], cwd=jail_root, check=True, capture_output=True)
    # Minimal 1x1 PNG bytes
    png_bytes = (
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
        b"\x08\x06\x00\x00\x00\x1f\x15c4\x00\x00\x00\nIDATx\x9cc\x00\x01\x00\x00"
        b"\x05\x00\x01\r\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82"
    )
    (jail_root / "pixel.png").write_bytes(png_bytes)

    read_token = _mint(components["settings"], scopes="mcp:read")
    with TestClient(app) as client:
        sid = _init(client, read_token)

        git_st = _call_tool(client, read_token, sid, "git_control", {"action": "status", "cwd": "."})
        assert git_st.get("isError") is not True
        assert "pixel.png" in git_st["content"][0]["text"]

        # Mutating git action denied under mcp:read
        git_add = _call_tool(client, read_token, sid, "git_control", {"action": "add", "cwd": "."})
        assert git_add["isError"] is True
        assert "Insufficient scope" in git_add["content"][0]["text"]

        # Binary / image inspection
        bin_info = _call_tool(client, read_token, sid, "read_binary_info", {"path": "pixel.png", "include_base64": True})
        assert bin_info.get("isError") is not True
        text = bin_info["content"][0]["text"]
        assert "magic_signature: PNG" in text
        assert "dimensions: 1x1" in text
        assert "base64:" in text


def test_find_files_apply_edits_sqlite_and_web_guards(app_bundle, jail_root: Path) -> None:
    import sqlite3
    app, components = app_bundle

    (jail_root / "a.py").write_text("x = 1\ny = 2\n", encoding="utf-8")
    (jail_root / "node_modules").mkdir()
    (jail_root / "node_modules" / "skip.py").write_text("ignored", encoding="utf-8")

    db_path = jail_root / "app.db"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE items (id INT, name TEXT)")
    conn.execute("INSERT INTO items VALUES (1, 'alpha'), (2, 'beta')")
    conn.commit()
    conn.close()

    token = _mint(components["settings"], scopes="mcp:read mcp:write mcp:exec")
    with TestClient(app) as client:
        sid = _init(client, token)

        # find_files skips node_modules by default
        found = _call_tool(client, token, sid, "find_files", {"glob_pattern": "*.py", "root_path": "."})
        assert "a.py" in found["content"][0]["text"]
        assert "skip.py" not in found["content"][0]["text"]

        # apply_edits performs atomic multi-hunk update
        edited = _call_tool(
            client,
            token,
            sid,
            "apply_edits",
            {"path": "a.py", "edits": [{"old_str": "x = 1", "new_str": "x = 10"}, {"old_str": "y = 2", "new_str": "y = 20"}]},
        )
        assert edited.get("isError") is not True
        assert (jail_root / "a.py").read_text(encoding="utf-8") == "x = 10\ny = 20\n"

        # sqlite_query allows SELECT and blocks INSERT/DROP
        q_ok = _call_tool(client, token, sid, "sqlite_query", {"db_path": "app.db", "sql": "SELECT name FROM items ORDER BY id"})
        assert "alpha" in q_ok["content"][0]["text"]

        q_bad = _call_tool(client, token, sid, "sqlite_query", {"db_path": "app.db", "sql": "DROP TABLE items"})
        assert q_bad["isError"] is True

        # fetch_docs blocks non-allowlisted domain & http://
        doc_bad = _call_tool(client, token, sid, "fetch_docs", {"url": "https://evil.example.com/secret"})
        assert doc_bad["isError"] is True
        assert "ALLOWED_DOC_DOMAINS" in doc_bad["content"][0]["text"]

        # browser_verify blocks non-loopback SSRF
        br_bad = _call_tool(client, token, sid, "browser_verify", {"url": "http://169.254.169.254/"})
        assert br_bad["isError"] is True
        assert "loopback" in br_bad["content"][0]["text"]
