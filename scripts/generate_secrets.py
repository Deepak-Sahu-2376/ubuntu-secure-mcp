#!/usr/bin/env python3
"""Bootstrap script to generate cryptographic secrets, TOTP seed, and static OAuth credentials."""

from __future__ import annotations

import argparse
import getpass
import os
import secrets
import sys
from pathlib import Path

import pyotp
import qrcode

# Allow running directly from repo root without editable install
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from secure_mcp.auth.totp import hash_secret


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate secrets for secure-mcp.")
    parser.add_argument("--issuer", default="ubuntu-secure-mcp", help="TOTP issuer name.")
    parser.add_argument("--username", default="admin", help="Admin username.")
    parser.add_argument("--write-env", action="store_true", help="Write generated values to .env (chmod 0600).")
    parser.add_argument("--non-interactive", action="store_true", help="Auto-generate a random admin password.")
    parser.add_argument("--no-qr", action="store_true", help="Skip printing the ASCII TOTP QR code.")
    args = parser.parse_args()

    env_pw = os.environ.get("SECURE_MCP_SETUP_PASSWORD", "")
    if env_pw:
        admin_password = env_pw
    elif args.non_interactive:
        admin_password = secrets.token_urlsafe(20)
        print(f"Generated Admin Password (save this now): {admin_password}")
    else:
        pw1 = getpass.getpass("Enter admin password (leave blank to auto-generate): ")
        if not pw1:
            admin_password = secrets.token_urlsafe(20)
            print(f"Generated Admin Password (save this now): {admin_password}")
        else:
            pw2 = getpass.getpass("Confirm admin password: ")
            if pw1 != pw2:
                print("Error: passwords do not match.", file=sys.stderr)
                sys.exit(1)
            admin_password = pw1

    jwt_key = secrets.token_urlsafe(48)
    csrf_secret = secrets.token_urlsafe(32)
    totp_secret = pyotp.random_base32()
    admin_pw_hash = hash_secret(admin_password)

    static_client_id = f"mcp_static_{secrets.token_urlsafe(12)}"
    static_client_secret = secrets.token_urlsafe(32)
    static_client_secret_hash = hash_secret(static_client_secret)
    dcr_token = secrets.token_urlsafe(32)

    totp_uri = pyotp.TOTP(totp_secret).provisioning_uri(name=args.username, issuer_name=args.issuer)

    env_lines = [
        f"SECURE_MCP_JWT_SIGNING_KEY={jwt_key}",
        f"SECURE_MCP_CONSENT_CSRF_SECRET={csrf_secret}",
        f"SECURE_MCP_ADMIN_USERNAME={args.username}",
        f"SECURE_MCP_ADMIN_PASSWORD_HASH={admin_pw_hash}",
        f"SECURE_MCP_ADMIN_TOTP_SECRET={totp_secret}",
        f"SECURE_MCP_STATIC_CLIENT_ID={static_client_id}",
        f"SECURE_MCP_STATIC_CLIENT_SECRET_HASH={static_client_secret_hash}",
        f"SECURE_MCP_DCR_REGISTRATION_TOKEN={dcr_token}",
    ]

    print("\n=== Generated Secret Configuration ===")
    for line in env_lines:
        print(line)
    print(f"\nStatic Client Secret (save once, not stored in plaintext): {static_client_secret}")
    print(f"TOTP Secret: {totp_secret}")
    print(f"TOTP Provisioning URI: {totp_uri}")

    if not args.no_qr:
        print("\nScan this QR code with your Authenticator app:")
        qr = qrcode.QRCode(border=1)
        qr.add_data(totp_uri)
        qr.make(fit=True)
        qr.print_ascii(invert=True)

    if args.write_env:
        env_path = Path(".env")
        example_path = Path(".env.example")
        base_lines: list[str] = []
        if env_path.exists():
            base_lines = env_path.read_text(encoding="utf-8").splitlines()
        elif example_path.exists():
            base_lines = example_path.read_text(encoding="utf-8").splitlines()

        updates = dict(line.split("=", 1) for line in env_lines)
        new_lines: list[str] = []
        seen: set[str] = set()
        for line in base_lines:
            if "=" in line and not line.lstrip().startswith("#"):
                k = line.split("=", 1)[0].strip()
                if k in updates:
                    new_lines.append(f"{k}={updates[k]}")
                    seen.add(k)
                    continue
            new_lines.append(line)
        for k, v in updates.items():
            if k not in seen:
                new_lines.append(f"{k}={v}")

        env_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
        os.chmod(env_path, 0o600)
        print(f"\nWrote {env_path.resolve()} with permissions 0600.")


if __name__ == "__main__":
    main()

