# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in **Ubuntu Secure MCP** (such as a path-jail bypass, command-policy escape, OAuth/PKCE flaw, or SSRF bypass), please **do not** open a public GitHub issue.

Instead, report it privately via **GitHub Security Advisories** (`Security` → `Advisories` → `Report a vulnerability`) on this repository.

Please include:
- A clear description of the vulnerability and affected tool/module
- Minimal reproduction steps or proof-of-concept
- Expected vs. actual behavior

We aim to acknowledge reports within 48 hours and publish a patched release promptly.

## Security Design Principles

- **Loopback-Only Binding:** The HTTP server binds strictly to `127.0.0.1` and expects TLS termination via Cloudflare Tunnel or Nginx.
- **OAuth 2.1 + PKCE (`S256`) + TOTP:** Short-lived JWTs (`<= 15m`), rotating refresh tokens with reuse detection, and mandatory `aud` binding.
- **Defense-in-Depth Execution:** `os.path.realpath` symlink-resolving `PathJail`, `shell=False` command allowlisting, environment variable scrubbing, and `<<<BEGIN_UNTRUSTED_OUTPUT>>>` prompt-injection delimiters.
- **Time-Boxed Elevation:** `mcp:admin` elevation requires a live 6-digit TOTP code and automatically expires.

