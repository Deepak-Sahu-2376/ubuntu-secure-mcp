"""Password hashing, TOTP verification, CSRF signing, and brute-force protection."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time

import pyotp

from secure_mcp.rate_limit import SlidingWindowRateLimiter

_PBKDF2_ITERATIONS = 600_000


def hash_secret(secret: str, *, iterations: int = _PBKDF2_ITERATIONS) -> str:
    """Hash a password or client secret using PBKDF2-HMAC-SHA256."""
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), salt, iterations)
    salt_b64 = base64.urlsafe_b64encode(salt).decode("ascii")
    dk_b64 = base64.urlsafe_b64encode(dk).decode("ascii")
    return f"pbkdf2_sha256${iterations}${salt_b64}${dk_b64}"


def verify_secret(secret: str, stored_hash: str) -> bool:
    """Constant-time verification of a PBKDF2-HMAC-SHA256 hash."""
    if not secret or not stored_hash:
        return False
    try:
        scheme, iter_str, salt_b64, dk_b64 = stored_hash.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iterations = int(iter_str)
        salt = base64.urlsafe_b64decode(salt_b64.encode("ascii"))
        expected_dk = base64.urlsafe_b64decode(dk_b64.encode("ascii"))
    except (ValueError, TypeError):
        return False
    actual_dk = hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(actual_dk, expected_dk)


def verify_totp_code(totp_secret: str, code: str) -> bool:
    """Verify a 6-digit TOTP code with +/- 1 step (30s) clock skew tolerance."""
    if not totp_secret or not code:
        return False
    cleaned = code.strip().replace(" ", "")
    if not cleaned.isdigit():
        return False
    totp = pyotp.TOTP(totp_secret)
    return bool(totp.verify(cleaned, valid_window=1))


def sign_csrf_token(secret: str, context: str, ttl_seconds: int = 600) -> str:
    """Create an HMAC-SHA256 signed CSRF token bound to a context string."""
    issued_at = str(int(time.time()))
    nonce = secrets.token_urlsafe(16)
    payload = f"{issued_at}.{nonce}.{context}"
    sig = hmac.new(secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{issued_at}.{nonce}.{sig}"


def verify_csrf_token(secret: str, token: str, context: str, ttl_seconds: int = 600) -> bool:
    """Verify an HMAC-SHA256 signed CSRF token and check expiry."""
    if not secret or not token:
        return False
    parts = token.split(".", 2)
    if len(parts) != 3:
        return False
    issued_str, nonce, provided_sig = parts
    try:
        issued_at = int(issued_str)
    except ValueError:
        return False
    now = int(time.time())
    if now - issued_at > ttl_seconds or issued_at > now + 30:
        return False
    payload = f"{issued_str}.{nonce}.{context}"
    expected_sig = hmac.new(secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(provided_sig, expected_sig)


class AdminAuthGuard:
    """Enforces admin password + TOTP verification with brute-force rate limiting."""

    def __init__(
        self,
        *,
        admin_username: str,
        admin_password_hash: str,
        admin_totp_secret: str,
        rate_limiter: SlidingWindowRateLimiter,
    ) -> None:
        self.admin_username = admin_username
        self.admin_password_hash = admin_password_hash
        self.admin_totp_secret = admin_totp_secret
        self.rate_limiter = rate_limiter

    def authenticate(self, *, client_ip: str, username: str, password: str, totp_code: str) -> tuple[bool, str, int]:
        """Return (ok, error_reason, retry_after_seconds)."""
        allowed, retry_after = self.rate_limiter.allow(f"auth:{client_ip}")
        if not allowed:
            return False, "rate_limited", retry_after

        user_ok = hmac.compare_digest(username.strip(), self.admin_username)
        pass_ok = verify_secret(password, self.admin_password_hash)
        totp_ok = verify_totp_code(self.admin_totp_secret, totp_code)

        if not (user_ok and pass_ok and totp_ok):
            return False, "invalid_credentials", 0
        return True, "", 0

