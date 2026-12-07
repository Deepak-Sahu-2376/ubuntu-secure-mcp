"""OAuth 2.1 data models."""

from __future__ import annotations

from dataclasses import dataclass, field


ALL_SCOPES: tuple[str, ...] = ("mcp:read", "mcp:write", "mcp:exec", "mcp:admin")
ALLOWED_SCOPE_SET: frozenset[str] = frozenset(ALL_SCOPES)


@dataclass(slots=True)
class OAuthClient:
    client_id: str
    client_name: str
    redirect_uris: list[str]
    token_endpoint_auth_method: str = "none"  # "none", "client_secret_post", "client_secret_basic"
    client_secret_hash: str | None = None
    allowed_scopes: list[str] = field(default_factory=lambda: list(ALL_SCOPES))
    is_static: bool = False


@dataclass(slots=True)
class AuthorizationCode:
    code: str
    client_id: str
    redirect_uri: str
    code_challenge: str
    code_challenge_method: str
    scopes: list[str]
    resource: str
    subject: str
    expires_at: float
    used: bool = False


@dataclass(slots=True)
class RefreshTokenRecord:
    token_hash: str
    family_id: str
    client_id: str
    subject: str
    scopes: list[str]
    resource: str
    expires_at: float
    used: bool = False
    revoked: bool = False

