"""JWT TokenVerifier and RBAC scope enforcement for MCP tools."""

from __future__ import annotations

import jwt
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken, TokenVerifier

from secure_mcp.config import Settings


class JWTTokenVerifier(TokenVerifier):
    """Verifies OAuth 2.1 JWT access tokens bound to this MCP resource server."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    async def verify_token(self, token: str) -> AccessToken | None:
        if not token or not self._settings.jwt_signing_key:
            return None
        try:
            payload = jwt.decode(
                token,
                self._settings.jwt_signing_key,
                algorithms=[self._settings.jwt_algorithm],
                audience=self._settings.mcp_resource_url,
                issuer=self._settings.public_base_url,
                options={
                    "require": ["exp", "iat", "iss", "aud", "sub", "jti", "client_id"],
                    "verify_exp": True,
                    "verify_iat": True,
                    "verify_aud": True,
                    "verify_iss": True,
                },
            )
        except jwt.PyJWTError:
            return None

        exp = int(payload["exp"])
        iat = int(payload["iat"])
        if exp - iat > 900:
            # Enforce maximum 15-minute access token lifetime.
            return None

        raw_scope = payload.get("scope", "")
        scopes = [s for s in str(raw_scope).split() if s]

        aud = payload.get("aud")
        resource = aud if isinstance(aud, str) else (aud[0] if isinstance(aud, list) and aud else None)

        return AccessToken(
            token=token,
            client_id=str(payload["client_id"]),
            scopes=scopes,
            expires_at=exp,
            resource=resource,
            subject=str(payload["sub"]),
            claims=payload,
        )


def require_scopes(*required_scopes: str) -> AccessToken:
    """Verify the current request's AccessToken has all required RBAC scopes."""
    token = get_access_token()
    if token is None:
        raise PermissionError("Authentication required: missing bearer token.")
    granted = set(token.scopes)
    missing = [scope for scope in required_scopes if scope not in granted]
    if missing:
        raise PermissionError(f"Insufficient scope: missing {', '.join(missing)}.")
    return token


def get_auth_identity() -> tuple[str | None, str | None]:
    """Return (client_id, subject) for the current authenticated request, if any."""
    token = get_access_token()
    if token is None:
        return None, None
    return token.client_id, token.subject

