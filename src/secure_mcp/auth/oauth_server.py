"""OAuth 2.1 Authorization Server with PKCE (S256), RFC 8414/9728 metadata, RFC 7591 DCR, and TOTP consent."""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import secrets
import time
import uuid
from typing import Any
from urllib.parse import urlencode, urlparse

import jwt
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from secure_mcp.audit import AuditLogger
from secure_mcp.auth.models import (
    ALL_SCOPES,
    ALLOWED_SCOPE_SET,
    AuthorizationCode,
    OAuthClient,
    RefreshTokenRecord,
)
from secure_mcp.auth.totp import (
    AdminAuthGuard,
    hash_secret,
    sign_csrf_token,
    verify_csrf_token,
    verify_secret,
)
from secure_mcp.config import Settings
from secure_mcp.rate_limit import SlidingWindowRateLimiter

_PKCE_VERIFIER_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")


def compute_s256_challenge(code_verifier: str) -> str:
    """Compute RFC 7636 S256 code_challenge from a code_verifier."""
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _hash_refresh_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _is_valid_redirect_uri(uri: str) -> bool:
    try:
        parsed = urlparse(uri)
    except ValueError:
        return False
    if parsed.fragment:
        return False
    if parsed.scheme == "https" and bool(parsed.netloc):
        return True
    if parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "localhost", "::1"}:
        return True
    return False


def _client_ip_from_request(request: Request, trust_proxy: bool) -> str:
    if trust_proxy:
        cf_ip = request.headers.get("cf-connecting-ip")
        if cf_ip:
            return cf_ip.strip()
        xff = request.headers.get("x-forwarded-for")
        if xff:
            return xff.split(",")[0].strip()
    if request.client:
        return request.client.host
    return "unknown"


def _oauth_error(error: str, description: str, status_code: int = 400) -> JSONResponse:
    return JSONResponse(
        {"error": error, "error_description": description},
        status_code=status_code,
        headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
    )


class OAuth21Server:
    """Self-contained OAuth 2.1 Authorization Server for the MCP endpoint."""

    def __init__(
        self,
        *,
        settings: Settings,
        audit: AuditLogger,
        auth_rate_limiter: SlidingWindowRateLimiter,
    ) -> None:
        self.settings = settings
        self.audit = audit
        self.auth_rate_limiter = auth_rate_limiter
        self.admin_guard = AdminAuthGuard(
            admin_username=settings.admin_username,
            admin_password_hash=settings.admin_password_hash,
            admin_totp_secret=settings.admin_totp_secret,
            rate_limiter=auth_rate_limiter,
        )

        self._clients: dict[str, OAuthClient] = {}
        self._auth_codes: dict[str, AuthorizationCode] = {}
        self._refresh_tokens: dict[str, RefreshTokenRecord] = {}
        self._refresh_families: dict[str, list[str]] = {}

        self._load_static_client()

    def _load_static_client(self) -> None:
        if self.settings.static_client_id:
            scopes = [s for s in self.settings.static_client_scopes if s in ALLOWED_SCOPE_SET]
            if not scopes:
                scopes = list(ALL_SCOPES)
            auth_method = "client_secret_post" if self.settings.static_client_secret_hash else "none"
            self._clients[self.settings.static_client_id] = OAuthClient(
                client_id=self.settings.static_client_id,
                client_name="Static Configured Client",
                redirect_uris=list(self.settings.static_client_redirect_uris),
                token_endpoint_auth_method=auth_method,
                client_secret_hash=self.settings.static_client_secret_hash,
                allowed_scopes=scopes,
                is_static=True,
            )

    def routes(self) -> list[Route]:
        return [
            Route("/.well-known/oauth-authorization-server", self.metadata_authorization_server, methods=["GET"]),
            Route("/.well-known/oauth-protected-resource", self.metadata_protected_resource, methods=["GET"]),
            Route("/.well-known/oauth-protected-resource/mcp", self.metadata_protected_resource, methods=["GET"]),
            Route("/register", self.register_client, methods=["POST"]),
            Route("/authorize", self.authorize_get, methods=["GET"]),
            Route("/authorize", self.authorize_post, methods=["POST"]),
            Route("/token", self.token_endpoint, methods=["POST"]),
        ]

    async def metadata_authorization_server(self, request: Request) -> JSONResponse:
        base = self.settings.public_base_url
        data: dict[str, Any] = {
            "issuer": base,
            "authorization_endpoint": f"{base}/authorize",
            "token_endpoint": f"{base}/token",
            "response_types_supported": ["code"],
            "response_modes_supported": ["query"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
            "code_challenge_methods_supported": ["S256"],
            "scopes_supported": list(ALL_SCOPES),
        }
        if self.settings.allow_dynamic_client_registration:
            data["registration_endpoint"] = f"{base}/register"
        return JSONResponse(data)

    async def metadata_protected_resource(self, request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "resource": self.settings.mcp_resource_url,
                "authorization_servers": [self.settings.public_base_url],
                "bearer_methods_supported": ["header"],
                "scopes_supported": list(ALL_SCOPES),
            }
        )

    async def register_client(self, request: Request) -> JSONResponse:
        client_ip = _client_ip_from_request(request, self.settings.trust_proxy_headers)
        if not self.settings.allow_dynamic_client_registration:
            return _oauth_error("access_denied", "Dynamic client registration is disabled.", 403)

        allowed, retry_after = self.auth_rate_limiter.allow(f"dcr:{client_ip}")
        if not allowed:
            self.audit.log_security_event(
                event_type="dcr_register",
                decision="DENY",
                remote_ip=client_ip,
                detail="rate_limited",
            )
            return JSONResponse(
                {"error": "rate_limit_exceeded", "error_description": "Too many registration requests."},
                status_code=429,
                headers={"Retry-After": str(retry_after)},
            )

        if self.settings.dcr_registration_token:
            auth_header = request.headers.get("authorization", "")
            expected = f"Bearer {self.settings.dcr_registration_token}"
            if not hmac.compare_digest(auth_header, expected):
                self.audit.log_security_event(
                    event_type="dcr_register",
                    decision="DENY",
                    remote_ip=client_ip,
                    detail="invalid_registration_token",
                )
                return _oauth_error("invalid_token", "Valid registration access token required.", 401)

        try:
            body = await request.json()
        except json.JSONDecodeError:
            return _oauth_error("invalid_client_metadata", "Invalid JSON body.")

        if not isinstance(body, dict):
            return _oauth_error("invalid_client_metadata", "JSON object required.")

        redirect_uris = body.get("redirect_uris")
        if not isinstance(redirect_uris, list) or not redirect_uris or not all(
            isinstance(u, str) and _is_valid_redirect_uri(u) for u in redirect_uris
        ):
            return _oauth_error(
                "invalid_redirect_uri",
                "redirect_uris must be a non-empty list of valid HTTPS or loopback redirect URIs.",
            )

        auth_method = str(body.get("token_endpoint_auth_method", "none"))
        if auth_method not in {"none", "client_secret_post", "client_secret_basic"}:
            return _oauth_error("invalid_client_metadata", "Unsupported token_endpoint_auth_method.")

        client_name = str(body.get("client_name", "MCP Dynamic Client"))[:128]
        requested_scope_str = str(body.get("scope", " ".join(ALL_SCOPES)))
        scopes = [s for s in requested_scope_str.split() if s in ALLOWED_SCOPE_SET]
        if not scopes:
            scopes = list(ALL_SCOPES)

        client_id = f"mcp_dyn_{secrets.token_urlsafe(16)}"
        client_secret: str | None = None
        client_secret_hash: str | None = None
        if auth_method != "none":
            client_secret = secrets.token_urlsafe(32)
            client_secret_hash = hash_secret(client_secret)

        self._clients[client_id] = OAuthClient(
            client_id=client_id,
            client_name=client_name,
            redirect_uris=list(redirect_uris),
            token_endpoint_auth_method=auth_method,
            client_secret_hash=client_secret_hash,
            allowed_scopes=scopes,
            is_static=False,
        )

        self.audit.log_security_event(
            event_type="dcr_register",
            decision="ALLOW",
            client_id=client_id,
            remote_ip=client_ip,
            detail=f"registered:{client_name}",
        )

        resp: dict[str, Any] = {
            "client_id": client_id,
            "client_name": client_name,
            "redirect_uris": redirect_uris,
            "token_endpoint_auth_method": auth_method,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "scope": " ".join(scopes),
            "client_id_issued_at": int(time.time()),
        }
        if client_secret is not None:
            resp["client_secret"] = client_secret
            resp["client_secret_expires_at"] = 0
        return JSONResponse(resp, status_code=201)

    def _validate_authorize_params(self, params: dict[str, str]) -> tuple[dict[str, Any] | None, Response | None]:
        response_type = params.get("response_type", "")
        client_id = params.get("client_id", "")
        redirect_uri = params.get("redirect_uri", "")
        code_challenge = params.get("code_challenge", "")
        code_challenge_method = params.get("code_challenge_method", "")
        state = params.get("state", "")
        scope_str = params.get("scope", "mcp:read")
        resource = params.get("resource", self.settings.mcp_resource_url)

        client = self._clients.get(client_id)
        if client is None:
            return None, _oauth_error("invalid_client", "Unknown client_id.", 400)

        if not redirect_uri or redirect_uri not in client.redirect_uris:
            return None, _oauth_error("invalid_redirect_uri", "redirect_uri does not match registered URIs.", 400)

        if response_type != "code":
            return None, _oauth_error("unsupported_response_type", "Only response_type=code is supported.", 400)

        if code_challenge_method != "S256" or not code_challenge or len(code_challenge) < 43 or len(code_challenge) > 128:
            return None, _oauth_error("invalid_request", "PKCE with code_challenge_method=S256 is mandatory.", 400)

        if resource and resource != self.settings.mcp_resource_url:
            return None, _oauth_error("invalid_target", "resource does not match this MCP server.", 400)

        requested_scopes = [s for s in scope_str.split() if s]
        invalid_scopes = [s for s in requested_scopes if s not in ALLOWED_SCOPE_SET]
        if invalid_scopes:
            return None, _oauth_error("invalid_scope", f"Unsupported scopes: {', '.join(invalid_scopes)}", 400)
        granted_scopes = [s for s in requested_scopes if s in client.allowed_scopes]
        if not granted_scopes:
            granted_scopes = [s for s in ["mcp:read"] if s in client.allowed_scopes]

        return {
            "client": client,
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "code_challenge": code_challenge,
            "code_challenge_method": code_challenge_method,
            "state": state,
            "scopes": granted_scopes,
            "resource": resource or self.settings.mcp_resource_url,
        }, None

    def _render_consent_page(self, parsed: dict[str, Any], *, error_msg: str = "", status_code: int = 200) -> HTMLResponse:
        client: OAuthClient = parsed["client"]
        context = f"{parsed['client_id']}|{parsed['redirect_uri']}|{parsed['code_challenge']}"
        csrf_token = sign_csrf_token(self.settings.consent_csrf_secret, context)
        nonce = secrets.token_urlsafe(16)

        scope_classes = {
            "mcp:read": "scope-read",
            "mcp:write": "scope-write",
            "mcp:exec": "scope-exec",
            "mcp:admin": "scope-admin",
        }
        scopes_html = "".join(
            f'<span class="scope-pill {scope_classes.get(s, "scope-read")}">{html.escape(s)}</span>'
            for s in parsed["scopes"]
        )
        err_html = f'<div class="err" role="alert">{html.escape(error_msg)}</div>' if error_msg else ""

        body = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Authorize MCP Access</title>
<link rel="icon" href="/logo.svg" type="image/svg+xml">
<style>
  :root {{
    --bg-app: #0c0c0e;
    --bg-card: #151518;
    --bg-surface: #222226;
    --border: #27272b;
    --border-input: #38383e;
    --accent: #f4f4f5;
    --accent-hover: #ffffff;
    --accent-soft: #e4e4e7;
    --text: #e4e4e7;
    --muted: #9898a0;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    min-height: 100vh;
    font-family: 'Inter', system-ui, -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
    background: radial-gradient(circle at 50% 0%, rgba(255, 255, 255, 0.05), transparent 55%), var(--bg-app);
    color: var(--text);
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 1.5rem;
  }}
  .card {{
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 16px;
    max-width: 440px;
    width: 100%;
    padding: 2rem;
    box-shadow: 0 20px 50px rgba(0, 0, 0, 0.45);
  }}
  .brand {{
    display: flex;
    align-items: center;
    gap: 0.65rem;
    margin-bottom: 1.1rem;
  }}
  .brand-icon {{
    width: 36px;
    height: 36px;
    border-radius: 10px;
    background: rgba(255, 255, 255, 0.06);
    border: 1px solid var(--border-input);
    display: flex;
    align-items: center;
    justify-content: center;
    color: var(--text);
    flex-shrink: 0;
  }}
  .brand-title {{ font-size: 0.78rem; color: var(--muted); font-weight: 600; letter-spacing: 0.06em; text-transform: uppercase; }}
  h1 {{ font-size: 1.3rem; font-weight: 600; margin: 0.15rem 0 0; color: #f8fafc; }}
  .info-box {{
    background: var(--bg-app);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 0.85rem 1rem;
    margin-bottom: 1.25rem;
  }}
  .info-row {{
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    gap: 0.75rem;
    font-size: 0.82rem;
    padding: 0.28rem 0;
  }}
  .info-label {{ color: var(--muted); flex-shrink: 0; }}
  .info-val {{ color: var(--text); text-align: right; word-break: break-all; font-family: 'JetBrains Mono', ui-monospace, monospace; font-size: 0.78rem; }}
  .scopes {{ display: flex; flex-wrap: wrap; gap: 0.4rem; margin-top: 0.55rem; padding-top: 0.55rem; border-top: 1px solid var(--border); }}
  .scope-pill {{
    font-family: 'JetBrains Mono', ui-monospace, monospace;
    font-size: 0.75rem;
    padding: 0.22rem 0.6rem;
    border-radius: 999px;
    font-weight: 500;
  }}
  .scope-read {{ background: rgba(255, 255, 255, 0.05); color: #d4d4d8; border: 1px solid #38383e; }}
  .scope-write {{ background: rgba(255, 255, 255, 0.08); color: #e4e4e7; border: 1px solid #4a4a52; }}
  .scope-exec {{ background: rgba(255, 255, 255, 0.11); color: #f4f4f5; border: 1px solid #5a5a64; }}
  .scope-admin {{ background: rgba(255, 255, 255, 0.16); color: #ffffff; border: 1px solid #71717a; }}
  .err {{
    background: rgba(255, 255, 255, 0.07);
    border: 1px solid #52525b;
    color: #f4f4f5;
    padding: 0.65rem 0.85rem;
    border-radius: 10px;
    font-size: 0.85rem;
    margin-bottom: 1rem;
  }}
  .field {{ margin-bottom: 0.95rem; }}
  label {{ display: flex; justify-content: space-between; font-size: 0.82rem; font-weight: 500; color: var(--muted); margin-bottom: 0.38rem; }}
  .input-wrap {{ position: relative; display: flex; align-items: center; }}
  input[type=text], input[type=password] {{
    width: 100%;
    padding: 0.65rem 0.8rem;
    border-radius: 10px;
    border: 1px solid var(--border-input);
    background: var(--bg-app);
    color: #f8fafc;
    font-size: 0.92rem;
    outline: none;
    transition: border-color 0.15s ease, box-shadow 0.15s ease;
  }}
  input:focus {{
    border-color: #a1a1aa;
    box-shadow: 0 0 0 3px rgba(255, 255, 255, 0.08);
  }}
  input[name=totp_code] {{
    font-family: 'JetBrains Mono', ui-monospace, monospace;
    letter-spacing: 0.28em;
    font-size: 1.05rem;
    text-align: center;
  }}
  .pw-toggle {{
    position: absolute;
    right: 0.55rem;
    background: transparent;
    border: 0;
    color: var(--muted);
    cursor: pointer;
    font-size: 0.78rem;
    padding: 0.25rem 0.45rem;
    border-radius: 6px;
    width: auto;
    margin: 0;
  }}
  .pw-toggle:hover {{ color: var(--text); background: var(--bg-surface); }}
  .totp-status {{ font-size: 0.75rem; color: var(--muted); }}
  .totp-status.ok {{ color: #ffffff; }}
  .submit-btn {{
    margin-top: 0.5rem;
    width: 100%;
    padding: 0.78rem;
    border: 0;
    border-radius: 10px;
    background: var(--accent);
    color: #0c0c0e;
    font-size: 0.95rem;
    font-weight: 600;
    cursor: pointer;
    transition: background 0.15s ease, transform 0.08s ease;
  }}
  .submit-btn:hover {{ background: var(--accent-hover); }}
  .submit-btn:active {{ transform: scale(0.99); }}
  .submit-btn:disabled {{ opacity: 0.7; cursor: wait; }}
  .footer {{
    margin-top: 1.15rem;
    text-align: center;
    font-size: 0.75rem;
    color: var(--muted);
  }}
</style>
</head>
<body>
<div class="card">
  <div class="brand">
    <div class="brand-icon">
      <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
    </div>
    <div>
      <div class="brand-title">Ubuntu Secure MCP</div>
      <h1>Authorize Access</h1>
    </div>
  </div>

  <div class="info-box">
    <div class="info-row"><span class="info-label">Client</span><span class="info-val">{html.escape(client.client_name)}</span></div>
    <div class="info-row"><span class="info-label">Client ID</span><span class="info-val">{html.escape(client.client_id)}</span></div>
    <div class="info-row"><span class="info-label">Resource</span><span class="info-val">{html.escape(parsed['resource'])}</span></div>
    <div class="scopes">{scopes_html}</div>
  </div>

  {err_html}

  <form id="auth-form" method="post" action="/authorize">
    <input type="hidden" name="csrf_token" value="{html.escape(csrf_token)}">
    <input type="hidden" name="response_type" value="code">
    <input type="hidden" name="client_id" value="{html.escape(parsed['client_id'])}">
    <input type="hidden" name="redirect_uri" value="{html.escape(parsed['redirect_uri'])}">
    <input type="hidden" name="code_challenge" value="{html.escape(parsed['code_challenge'])}">
    <input type="hidden" name="code_challenge_method" value="S256">
    <input type="hidden" name="state" value="{html.escape(parsed['state'])}">
    <input type="hidden" name="scope" value="{html.escape(' '.join(parsed['scopes']))}">
    <input type="hidden" name="resource" value="{html.escape(parsed['resource'])}">

    <div class="field">
      <label for="username">Admin Username</label>
      <div class="input-wrap">
        <input id="username" type="text" name="username" required autocomplete="username" placeholder="admin">
      </div>
    </div>

    <div class="field">
      <label for="password">Admin Password</label>
      <div class="input-wrap">
        <input id="password" type="password" name="password" required autocomplete="current-password" placeholder="••••••••••••">
        <button type="button" class="pw-toggle" id="toggle-pw">Show</button>
      </div>
    </div>

    <div class="field">
      <label for="totp_code"><span>TOTP Code</span><span id="totp-status" class="totp-status">0 / 6 digits</span></label>
      <div class="input-wrap">
        <input id="totp_code" type="text" name="totp_code" required inputmode="numeric" maxlength="6" autocomplete="one-time-code" placeholder="000000">
      </div>
    </div>

    <button id="submit-btn" class="submit-btn" type="submit">Approve &amp; Issue Token</button>
  </form>

  <div class="footer">OAuth 2.1 · PKCE S256 · Short-Lived JWT (≤15m)</div>
</div>
<script nonce="{nonce}">
(function () {{
  const pwInput = document.getElementById('password');
  const toggleBtn = document.getElementById('toggle-pw');
  if (pwInput && toggleBtn) {{
    toggleBtn.addEventListener('click', function () {{
      const isHidden = pwInput.type === 'password';
      pwInput.type = isHidden ? 'text' : 'password';
      toggleBtn.textContent = isHidden ? 'Hide' : 'Show';
    }});
  }}
  const totpInput = document.getElementById('totp_code');
  const totpStatus = document.getElementById('totp-status');
  if (totpInput && totpStatus) {{
    totpInput.addEventListener('input', function () {{
      const digits = totpInput.value.replace(/\\D/g, '').slice(0, 6);
      totpInput.value = digits;
      totpStatus.textContent = digits.length === 6 ? '✓ Ready' : digits.length + ' / 6 digits';
      totpStatus.classList.toggle('ok', digits.length === 6);
    }});
  }}
  const form = document.getElementById('auth-form');
  const submitBtn = document.getElementById('submit-btn');
  if (form && submitBtn) {{
    form.addEventListener('submit', function () {{
      submitBtn.disabled = true;
      submitBtn.textContent = 'Verifying…';
    }});
  }}
}})();
</script>
</body>
</html>"""
        return HTMLResponse(
            body,
            status_code=status_code,
            headers={
                "Cache-Control": "no-store",
                "Pragma": "no-cache",
                "X-Frame-Options": "DENY",
                "Content-Security-Policy": f"default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{nonce}'; img-src 'self' data:; form-action 'self' https:",
            },
        )

    async def authorize_get(self, request: Request) -> Response:
        params = dict(request.query_params)
        parsed, err = self._validate_authorize_params(params)
        if err is not None:
            return err
        assert parsed is not None
        return self._render_consent_page(parsed)

    async def authorize_post(self, request: Request) -> Response:
        client_ip = _client_ip_from_request(request, self.settings.trust_proxy_headers)
        form = await request.form()
        params = {k: str(v) for k, v in form.items()}
        parsed, err = self._validate_authorize_params(params)
        if err is not None:
            return err
        assert parsed is not None

        context = f"{parsed['client_id']}|{parsed['redirect_uri']}|{parsed['code_challenge']}"
        if not verify_csrf_token(self.settings.consent_csrf_secret, params.get("csrf_token", ""), context):
            self.audit.log_security_event(
                event_type="auth_attempt",
                decision="DENY",
                client_id=parsed["client_id"],
                remote_ip=client_ip,
                detail="invalid_csrf_token",
            )
            return self._render_consent_page(parsed, error_msg="Session expired or invalid CSRF token.", status_code=403)

        ok, reason, retry_after = self.admin_guard.authenticate(
            client_ip=client_ip,
            username=params.get("username", ""),
            password=params.get("password", ""),
            totp_code=params.get("totp_code", ""),
        )
        if not ok:
            self.audit.log_security_event(
                event_type="auth_attempt",
                decision="DENY",
                client_id=parsed["client_id"],
                subject=params.get("username", ""),
                remote_ip=client_ip,
                detail=reason,
            )
            if reason == "rate_limited":
                return JSONResponse(
                    {"error": "rate_limit_exceeded", "error_description": "Too many failed authentication attempts."},
                    status_code=429,
                    headers={"Retry-After": str(retry_after)},
                )
            return self._render_consent_page(parsed, error_msg="Invalid username, password, or TOTP code.", status_code=401)

        code_val = secrets.token_urlsafe(32)
        self._auth_codes[code_val] = AuthorizationCode(
            code=code_val,
            client_id=parsed["client_id"],
            redirect_uri=parsed["redirect_uri"],
            code_challenge=parsed["code_challenge"],
            code_challenge_method="S256",
            scopes=parsed["scopes"],
            resource=parsed["resource"],
            subject=self.settings.admin_username,
            expires_at=time.time() + self.settings.auth_code_ttl_seconds,
        )

        self.audit.log_security_event(
            event_type="auth_attempt",
            decision="ALLOW",
            client_id=parsed["client_id"],
            subject=self.settings.admin_username,
            remote_ip=client_ip,
            detail="authorization_code_issued",
            metadata={"scopes": parsed["scopes"]},
        )

        query = {"code": code_val}
        if parsed["state"]:
            query["state"] = parsed["state"]
        sep = "&" if "?" in parsed["redirect_uri"] else "?"
        return RedirectResponse(url=f"{parsed['redirect_uri']}{sep}{urlencode(query)}", status_code=302)

    def _authenticate_token_client(self, request: Request, form: dict[str, str]) -> tuple[OAuthClient | None, Response | None]:
        client_id = form.get("client_id", "")
        client_secret = form.get("client_secret", "")

        auth_header = request.headers.get("authorization", "")
        if auth_header.lower().startswith("basic "):
            try:
                decoded = base64.b64decode(auth_header[6:].strip()).decode("utf-8")
                basic_id, basic_secret = decoded.split(":", 1)
                client_id = basic_id
                client_secret = basic_secret
            except (ValueError, UnicodeDecodeError):
                return None, _oauth_error("invalid_client", "Malformed Basic authentication header.", 401)

        client = self._clients.get(client_id)
        if client is None:
            return None, _oauth_error("invalid_client", "Unknown client_id.", 401)

        if client.token_endpoint_auth_method != "none":
            if not client.client_secret_hash or not verify_secret(client_secret, client.client_secret_hash):
                return None, _oauth_error("invalid_client", "Invalid client credentials.", 401)

        return client, None

    def _mint_token_pair(
        self,
        *,
        client_id: str,
        subject: str,
        scopes: list[str],
        resource: str,
        family_id: str | None = None,
    ) -> dict[str, Any]:
        now = int(time.time())
        ttl = min(self.settings.access_token_ttl_seconds, 900)
        payload = {
            "iss": self.settings.public_base_url,
            "aud": resource,
            "sub": subject,
            "client_id": client_id,
            "scope": " ".join(scopes),
            "iat": now,
            "exp": now + ttl,
            "jti": str(uuid.uuid4()),
        }
        access_token = jwt.encode(payload, self.settings.jwt_signing_key, algorithm=self.settings.jwt_algorithm)

        raw_refresh = secrets.token_urlsafe(40)
        rt_hash = _hash_refresh_token(raw_refresh)
        fam = family_id or secrets.token_urlsafe(16)
        self._refresh_tokens[rt_hash] = RefreshTokenRecord(
            token_hash=rt_hash,
            family_id=fam,
            client_id=client_id,
            subject=subject,
            scopes=list(scopes),
            resource=resource,
            expires_at=time.time() + self.settings.refresh_token_ttl_seconds,
        )
        self._refresh_families.setdefault(fam, []).append(rt_hash)

        return {
            "access_token": access_token,
            "token_type": "Bearer",
            "expires_in": ttl,
            "refresh_token": raw_refresh,
            "scope": " ".join(scopes),
        }

    def _revoke_refresh_family(self, family_id: str) -> None:
        for rt_hash in self._refresh_families.get(family_id, []):
            rec = self._refresh_tokens.get(rt_hash)
            if rec is not None:
                rec.revoked = True

    async def token_endpoint(self, request: Request) -> Response:
        client_ip = _client_ip_from_request(request, self.settings.trust_proxy_headers)
        form_data = await request.form()
        form = {k: str(v) for k, v in form_data.items()}

        client, err = self._authenticate_token_client(request, form)
        if err is not None:
            return err
        assert client is not None

        grant_type = form.get("grant_type", "")

        if grant_type == "authorization_code":
            code_val = form.get("code", "")
            redirect_uri = form.get("redirect_uri", "")
            code_verifier = form.get("code_verifier", "")

            auth_code = self._auth_codes.get(code_val)
            if auth_code is None or auth_code.used or time.time() > auth_code.expires_at:
                return _oauth_error("invalid_grant", "Authorization code is invalid or expired.", 400)

            if auth_code.client_id != client.client_id or auth_code.redirect_uri != redirect_uri:
                return _oauth_error("invalid_grant", "Authorization code binding mismatch.", 400)

            if (
                not code_verifier
                or len(code_verifier) < 43
                or len(code_verifier) > 128
                or not all(c in _PKCE_VERIFIER_CHARS for c in code_verifier)
            ):
                return _oauth_error("invalid_grant", "Invalid PKCE code_verifier format.", 400)

            computed = compute_s256_challenge(code_verifier)
            if not hmac.compare_digest(computed, auth_code.code_challenge):
                self.audit.log_security_event(
                    event_type="pkce_verification",
                    decision="DENY",
                    client_id=client.client_id,
                    remote_ip=client_ip,
                    detail="code_verifier_mismatch",
                )
                return _oauth_error("invalid_grant", "PKCE verification failed.", 400)

            auth_code.used = True
            token_resp = self._mint_token_pair(
                client_id=client.client_id,
                subject=auth_code.subject,
                scopes=auth_code.scopes,
                resource=auth_code.resource,
            )
            self.audit.log_security_event(
                event_type="token_issued",
                decision="ALLOW",
                client_id=client.client_id,
                subject=auth_code.subject,
                remote_ip=client_ip,
                detail="authorization_code",
            )
            return JSONResponse(token_resp, headers={"Cache-Control": "no-store", "Pragma": "no-cache"})

        if grant_type == "refresh_token":
            raw_refresh = form.get("refresh_token", "")
            if not raw_refresh:
                return _oauth_error("invalid_request", "refresh_token is required.", 400)

            rt_hash = _hash_refresh_token(raw_refresh)
            rec = self._refresh_tokens.get(rt_hash)
            if rec is None:
                return _oauth_error("invalid_grant", "Unknown refresh token.", 400)

            if rec.used or rec.revoked:
                # Refresh token reuse detected -> revoke entire token family.
                self._revoke_refresh_family(rec.family_id)
                self.audit.log_security_event(
                    event_type="refresh_token_reuse",
                    decision="DENY",
                    client_id=rec.client_id,
                    subject=rec.subject,
                    remote_ip=client_ip,
                    detail=f"revoked_family:{rec.family_id}",
                )
                return _oauth_error("invalid_grant", "Refresh token has been revoked.", 400)

            if rec.client_id != client.client_id or time.time() > rec.expires_at:
                return _oauth_error("invalid_grant", "Refresh token is expired or client mismatch.", 400)

            rec.used = True
            token_resp = self._mint_token_pair(
                client_id=rec.client_id,
                subject=rec.subject,
                scopes=rec.scopes,
                resource=rec.resource,
                family_id=rec.family_id,
            )
            self.audit.log_security_event(
                event_type="token_refreshed",
                decision="ALLOW",
                client_id=rec.client_id,
                subject=rec.subject,
                remote_ip=client_ip,
                detail="refresh_token_rotated",
            )
            return JSONResponse(token_resp, headers={"Cache-Control": "no-store", "Pragma": "no-cache"})

        return _oauth_error("unsupported_grant_type", "Supported grant types: authorization_code, refresh_token.", 400)

