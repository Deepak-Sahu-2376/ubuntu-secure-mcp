"""Configuration management for secure-mcp."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _parse_str_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            return []
        if raw.startswith("["):
            parsed = json.loads(raw)
            if isinstance(parsed, list):
                return [str(v).strip() for v in parsed if str(v).strip()]
        return [item.strip() for item in raw.split(",") if item.strip()]
    raise ValueError(f"Cannot parse list from {type(value).__name__}")


class Settings(BaseSettings):
    """Application settings loaded from environment variables and `.env`."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_prefix="SECURE_MCP_",
        case_sensitive=False,
        extra="ignore",
    )

    # Server & Transport
    host: str = Field(default="127.0.0.1", description="Bind address (must remain loopback behind TLS proxy).")
    port: int = Field(default=8000, ge=1, le=65535)
    public_base_url: str = Field(
        default="https://mcp.example.com",
        description="External HTTPS base URL terminated by Nginx / Cloudflare Tunnel.",
    )
    allowed_origins: list[str] = Field(
        default_factory=lambda: ["https://mcp.example.com"],
    )
    allowed_hosts: list[str] = Field(
        default_factory=lambda: ["127.0.0.1:8000", "localhost:8000", "mcp.example.com"],
    )
    trust_proxy_headers: bool = Field(default=True)

    # OAuth 2.1 & Authentication
    jwt_signing_key: str = Field(
        default="",
        description="HMAC-SHA256 signing key (>= 32 chars) for JWT access tokens.",
    )
    jwt_algorithm: str = Field(default="HS256")
    access_token_ttl_seconds: int = Field(default=900, ge=60, le=900)
    refresh_token_ttl_seconds: int = Field(default=604800, ge=300, le=2592000)
    auth_code_ttl_seconds: int = Field(default=120, ge=30, le=300)

    admin_username: str = Field(default="admin")
    admin_password_hash: str = Field(
        default="",
        description="PBKDF2-HMAC-SHA256 hash: pbkdf2_sha256$<iters>$<salt_b64>$<hash_b64>",
    )
    admin_totp_secret: str = Field(
        default="",
        description="Base32 TOTP secret for /authorize consent protection.",
    )
    consent_csrf_secret: str = Field(
        default="",
        description="Secret key for signing CSRF tokens on the /authorize consent form.",
    )

    static_client_id: str | None = Field(default=None)
    static_client_secret_hash: str | None = Field(default=None)
    static_client_redirect_uris: list[str] = Field(default_factory=list)
    static_client_scopes: list[str] = Field(
        default_factory=lambda: ["mcp:read", "mcp:write", "mcp:exec", "mcp:admin"],
    )
    required_scopes: list[str] = Field(
        default_factory=lambda: ["mcp:read"],
        description="Scopes advertised in WWW-Authenticate challenges on /mcp.",
    )
    allow_dynamic_client_registration: bool = Field(default=True)
    dcr_registration_token: str | None = Field(default=None)

    # Execution Guardrails
    allowed_roots: list[str] = Field(
        default_factory=lambda: ["/workspace"],
    )
    read_only_roots: list[str] = Field(
        default_factory=list,
        description="Optional additional roots for read-only inspection (e.g. ['/']).",
    )
    allowed_doc_domains: list[str] = Field(
        default_factory=lambda: [
            "docs.python.org",
            "pypi.org",
            "registry.npmjs.org",
            "github.com",
            "raw.githubusercontent.com",
            "developer.mozilla.org",
            "nodejs.org",
            "vitejs.dev",
            "react.dev",
        ],
        description="Explicit HTTPS domain allowlist for fetch_docs.",
    )
    default_command_timeout: int = Field(default=30, ge=1, le=300)
    max_command_timeout: int = Field(default=300, ge=1, le=300)
    max_output_bytes: int = Field(default=65536, ge=1024, le=262144)
    allow_elevated_commands: bool = Field(default=False)
    elevation_expires_at: int | None = Field(default=None)

    # Audit, Rate Limiting & Resilience
    audit_log_path: str = Field(default="~/.local/share/secure-mcp/audit.jsonl")
    audit_log_max_bytes: int = Field(default=10 * 1024 * 1024, ge=65536)
    audit_log_backup_count: int = Field(default=5, ge=1, le=50)

    rate_limit_requests: int = Field(default=60, ge=1)
    rate_limit_window_seconds: int = Field(default=60, ge=1)
    auth_rate_limit_attempts: int = Field(default=5, ge=1)
    auth_rate_limit_window_seconds: int = Field(default=300, ge=10)

    max_concurrent_tools: int = Field(default=4, ge=1, le=32)
    max_sessions: int = Field(default=64, ge=1, le=1024)
    session_idle_timeout: float = Field(default=1800.0, ge=60.0)
    stateless_http: bool = Field(default=False)

    @field_validator(
        "allowed_origins",
        "allowed_hosts",
        "static_client_redirect_uris",
        "static_client_scopes",
        "required_scopes",
        "allowed_roots",
        "read_only_roots",
        "allowed_doc_domains",
        mode="before",
    )
    @classmethod
    def _coerce_list(cls, v: Any) -> list[str]:
        return _parse_str_list(v)

    @field_validator("public_base_url", mode="after")
    @classmethod
    def _strip_trailing_slash(cls, v: str) -> str:
        return v.rstrip("/")

    @model_validator(mode="after")
    def _validate_security_invariants(self) -> Settings:
        if self.default_command_timeout > self.max_command_timeout:
            self.default_command_timeout = self.max_command_timeout
        return self

    @property
    def mcp_resource_url(self) -> str:
        return f"{self.public_base_url}/mcp"

    @property
    def resolved_audit_log_path(self) -> Path:
        return Path(self.audit_log_path).expanduser().resolve()

