"""Shared pytest fixtures for secure-mcp security test suite."""

from __future__ import annotations

import secrets
from pathlib import Path

import pyotp
import pytest

from secure_mcp.auth.totp import hash_secret
from secure_mcp.config import Settings
from secure_mcp.server import create_app


@pytest.fixture()
def jail_root(tmp_path: Path) -> Path:
    root = tmp_path / "projects"
    root.mkdir(parents=True, exist_ok=True)
    return root


@pytest.fixture()
def test_secrets() -> dict[str, str]:
    totp_secret = pyotp.random_base32()
    admin_password = "SuperStrongTestPassword!123"
    static_secret = "StaticClientSecret!456"
    return {
        "jwt_signing_key": secrets.token_urlsafe(48),
        "consent_csrf_secret": secrets.token_urlsafe(32),
        "admin_username": "admin",
        "admin_password": admin_password,
        "admin_password_hash": hash_secret(admin_password, iterations=10_000),
        "admin_totp_secret": totp_secret,
        "static_client_id": "mcp_static_test",
        "static_client_secret": static_secret,
        "static_client_secret_hash": hash_secret(static_secret, iterations=10_000),
    }


@pytest.fixture()
def test_settings(tmp_path: Path, jail_root: Path, test_secrets: dict[str, str]) -> Settings:
    audit_path = tmp_path / "audit" / "audit.jsonl"
    return Settings(
        host="127.0.0.1",
        port=8000,
        public_base_url="https://mcp.example.com",
        allowed_origins=["https://mcp.example.com", "https://gemini.google.com"],
        allowed_hosts=["127.0.0.1:8000", "localhost:8000", "mcp.example.com", "testserver"],
        jwt_signing_key=test_secrets["jwt_signing_key"],
        consent_csrf_secret=test_secrets["consent_csrf_secret"],
        admin_username=test_secrets["admin_username"],
        admin_password_hash=test_secrets["admin_password_hash"],
        admin_totp_secret=test_secrets["admin_totp_secret"],
        static_client_id=test_secrets["static_client_id"],
        static_client_secret_hash=test_secrets["static_client_secret_hash"],
        static_client_redirect_uris=["https://gemini.google.com/oauth/callback"],
        static_client_scopes=["mcp:read", "mcp:write", "mcp:exec"],
        allowed_roots=[str(jail_root)],
        audit_log_path=str(audit_path),
        rate_limit_requests=100,
        rate_limit_window_seconds=60,
        auth_rate_limit_attempts=5,
        auth_rate_limit_window_seconds=300,
    )


@pytest.fixture()
def app_bundle(test_settings: Settings):
    app, components = create_app(test_settings)
    yield app, components
    components["audit"].close()

