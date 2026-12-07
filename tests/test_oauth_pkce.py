"""Security tests for OAuth 2.1, PKCE S256, RFC 8414/9728/7591, TOTP consent, and refresh rotation."""

from __future__ import annotations

import re
import secrets
from urllib.parse import parse_qs, urlparse

import jwt
import pyotp
from starlette.testclient import TestClient

from secure_mcp.auth.oauth_server import compute_s256_challenge


def _extract_csrf(html_body: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html_body)
    assert match is not None, "CSRF token not found in consent page"
    return match.group(1)


def test_metadata_endpoints(app_bundle) -> None:
    app, _ = app_bundle
    with TestClient(app) as client:
        r1 = client.get("/.well-known/oauth-authorization-server")
        assert r1.status_code == 200
        d1 = r1.json()
        assert d1["issuer"] == "https://mcp.example.com"
        assert d1["code_challenge_methods_supported"] == ["S256"]
        assert "registration_endpoint" in d1

        r2 = client.get("/.well-known/oauth-protected-resource")
        assert r2.status_code == 200
        d2 = r2.json()
        assert d2["resource"] == "https://mcp.example.com/mcp"
        assert d2["authorization_servers"] == ["https://mcp.example.com"]


def test_dcr_and_full_pkce_flow_with_totp_and_refresh_reuse_detection(app_bundle, test_secrets: dict[str, str]) -> None:
    app, components = app_bundle
    settings = components["settings"]

    with TestClient(app) as client:
        # 1. DCR rejects invalid redirect_uri
        bad_dcr = client.post("/register", json={"redirect_uris": ["http://evil.example.com/cb"]})
        assert bad_dcr.status_code == 400

        # 2. DCR succeeds for HTTPS redirect_uri
        dcr = client.post(
            "/register",
            json={
                "client_name": "Gemini Test",
                "redirect_uris": ["https://gemini.google.com/oauth/callback"],
                "token_endpoint_auth_method": "none",
                "scope": "mcp:read mcp:write",
            },
        )
        assert dcr.status_code == 201
        client_id = dcr.json()["client_id"]

        # 3. /authorize rejects plain PKCE
        verifier = secrets.token_urlsafe(48)
        challenge = compute_s256_challenge(verifier)
        bad_auth = client.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": "https://gemini.google.com/oauth/callback",
                "code_challenge": challenge,
                "code_challenge_method": "plain",
            },
        )
        assert bad_auth.status_code == 400

        # 4. /authorize GET renders consent page
        auth_get = client.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": "https://gemini.google.com/oauth/callback",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "xyz123",
                "scope": "mcp:read mcp:write",
            },
        )
        assert auth_get.status_code == 200
        csrf_token = _extract_csrf(auth_get.text)

        # 5. Wrong TOTP is rejected
        bad_post = client.post(
            "/authorize",
            data={
                "csrf_token": csrf_token,
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": "https://gemini.google.com/oauth/callback",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "xyz123",
                "scope": "mcp:read mcp:write",
                "username": test_secrets["admin_username"],
                "password": test_secrets["admin_password"],
                "totp_code": "000000",
            },
            follow_redirects=False,
        )
        assert bad_post.status_code == 401
        csrf_token = _extract_csrf(bad_post.text)

        # 6. Valid password + TOTP issues authorization code
        valid_totp = pyotp.TOTP(test_secrets["admin_totp_secret"]).now()
        good_post = client.post(
            "/authorize",
            data={
                "csrf_token": csrf_token,
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": "https://gemini.google.com/oauth/callback",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "xyz123",
                "scope": "mcp:read mcp:write",
                "username": test_secrets["admin_username"],
                "password": test_secrets["admin_password"],
                "totp_code": valid_totp,
            },
            follow_redirects=False,
        )
        assert good_post.status_code == 302
        loc = urlparse(good_post.headers["location"])
        qs = parse_qs(loc.query)
        assert qs["state"] == ["xyz123"]
        code = qs["code"][0]

        # 7. /token rejects wrong PKCE verifier
        wrong_token = client.post(
            "/token",
            data={
                "grant_type": "authorization_code",
                "client_id": client_id,
                "redirect_uri": "https://gemini.google.com/oauth/callback",
                "code": code,
                "code_verifier": secrets.token_urlsafe(48),
            },
        )
        assert wrong_token.status_code == 400

        # 8. /token succeeds with valid PKCE verifier
        token_resp = client.post(
            "/token",
            data={
                "grant_type": "authorization_code",
                "client_id": client_id,
                "redirect_uri": "https://gemini.google.com/oauth/callback",
                "code": code,
                "code_verifier": verifier,
            },
        )
        assert token_resp.status_code == 200
        tok = token_resp.json()
        assert tok["token_type"] == "Bearer"
        assert tok["expires_in"] <= 900

        claims = jwt.decode(
            tok["access_token"],
            settings.jwt_signing_key,
            algorithms=[settings.jwt_algorithm],
            audience=settings.mcp_resource_url,
            issuer=settings.public_base_url,
        )
        assert claims["exp"] - claims["iat"] <= 900
        assert claims["aud"] == settings.mcp_resource_url
        assert claims["scope"] == "mcp:read mcp:write"

        # 9. Refresh token rotation
        rt1 = tok["refresh_token"]
        ref1 = client.post(
            "/token",
            data={
                "grant_type": "refresh_token",
                "client_id": client_id,
                "refresh_token": rt1,
            },
        )
        assert ref1.status_code == 200
        rt2 = ref1.json()["refresh_token"]
        assert rt2 != rt1

        # 10. Replaying rt1 triggers family revocation -> rt2 is also invalidated!
        replay = client.post(
            "/token",
            data={
                "grant_type": "refresh_token",
                "client_id": client_id,
                "refresh_token": rt1,
            },
        )
        assert replay.status_code == 400

        revoked_rt2 = client.post(
            "/token",
            data={
                "grant_type": "refresh_token",
                "client_id": client_id,
                "refresh_token": rt2,
            },
        )
        assert revoked_rt2.status_code == 400


def test_authorize_brute_force_rate_limit(app_bundle, test_secrets: dict[str, str]) -> None:
    app, _ = app_bundle
    verifier = secrets.token_urlsafe(48)
    challenge = compute_s256_challenge(verifier)

    with TestClient(app) as client:
        r = client.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": test_secrets["static_client_id"],
                "redirect_uri": "https://gemini.google.com/oauth/callback",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            },
        )
        assert r.status_code == 200
        csrf = _extract_csrf(r.text)

        statuses = []
        for _ in range(7):
            resp = client.post(
                "/authorize",
                data={
                    "csrf_token": csrf,
                    "response_type": "code",
                    "client_id": test_secrets["static_client_id"],
                    "redirect_uri": "https://gemini.google.com/oauth/callback",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "username": "admin",
                    "password": "wrong",
                    "totp_code": "000000",
                },
                follow_redirects=False,
            )
            statuses.append(resp.status_code)
            if resp.status_code == 401:
                csrf = _extract_csrf(resp.text)
        assert 429 in statuses

