# Ubuntu Secure MCP

[![Ubuntu Secure MCP server](https://mcprush.com/badge/ubuntu-secure-mcp/card.svg)](https://mcprush.com/to/ubuntu-secure-mcp?ref=badge)

<!-- mcp-name: io.github.Deepak-Sahu-2376/ubuntu-secure-mcp -->

A production-grade, security-hardened **Model Context Protocol (MCP)** server for controlled remote Ubuntu workstation access over **Streamable HTTP (`/mcp`)** and **`stdio`**.

Built with defense-in-depth: **OAuth 2.1 + PKCE (`S256`)**, **TOTP-gated consent & time-boxed `sudo` elevation**, **symlink-resolving `PathJail`**, **`shell=False` command allowlisting**, **loopback-only SSRF guards**, **secret redaction**, and **structured JSONL audit logging**.

---

## Architecture & Threat Model

```mermaid
flowchart LR
    Client["MCP Client (Gemini / Claude / Cursor / VS Code)"] -->|HTTPS + TLS| Proxy["Cloudflare Tunnel / Nginx"]
    Proxy -->|127.0.0.1:8000| Origin["Origin & Host DNS-Rebinding Guard"]
    Origin --> OAuth["OAuth 2.1 + PKCE S256 + TOTP Consent"]
    OAuth -->|JWT <=15m + RBAC| Tools["MCP Tool Router"]
    Tools -->|mcp:read / write| Jail["PathJail (realpath + Denylist)"]
    Tools -->|mcp:exec| Policy["CommandPolicy (shell=False + Scrubbed Env)"]
    Tools -->|mcp:admin| Elevation["TOTP Time-Boxed sudo + bwrap PTY"]
    Tools --> Sanitizer["Secret Redaction + UNTRUSTED_OUTPUT Delimiters"]
    Tools --> Audit["Rotating audit.jsonl"]
```

### Core Security Controls
- **Loopback-Only HTTP Binding:** Binds strictly to `127.0.0.1` behind a TLS-terminating reverse proxy (`cloudflared` or Nginx with `proxy_buffering off`).
- **OAuth 2.1 + PKCE (`S256`) + TOTP:** RFC 8414 & RFC 9728 metadata, RFC 7591 Dynamic Client Registration + static client credentials, short-lived JWTs (`exp <= 15m`) bound to `aud`, rotating refresh tokens with reuse detection, and brute-force rate limiting.
- **Filesystem Jail (`PathJail`):** Resolves symlinks via `os.path.realpath` before every operation, restricts access to `ALLOWED_ROOTS`, and blocks `.ssh`, `.gnupg`, `.aws`, `.env*`, browser credential stores, and `/etc/shadow`.
- **Command Guardrails:** `shell=False` allowlist (`git`, `rg`, `pytest`, `uv`, `npm`, `node`, `python3`, `go`, `cargo`, etc.), hard-blocked destructive patterns (`rm -rf /`, `mkfs`, `dd`, fork bombs, reverse shells), scrubbed subprocess `env`, `64 KB` output truncation, and `4`-way concurrency cap.
- **Prompt-Injection & SSRF Defense:** Redacts AWS keys, GitHub PATs, private keys, and JWTs; wraps outputs in `<<<BEGIN_UNTRUSTED_OUTPUT ...>>>` delimiters; restricts `http_request` and `browser_verify` to loopback hosts; restricts `fetch_docs` to an explicit HTTPS domain allowlist with private-IP DNS blocking.

---

## Quick Start

### Option 1: One-Command Setup (`uvx` / `pip`)
```bash
pip install ubuntu-secure-mcp
secure-mcp --init          # Generates .env, TOTP QR code, and starter IDE config
secure-mcp                 # Starts Streamable HTTP server on 127.0.0.1:8000
```

### Option 2: Ubuntu Workstation Installer (GUI / CLI + `systemd`)
```bash
git clone https://github.com/Deepak-Sahu-2376/ubuntu-secure-mcp.git
cd ubuntu-secure-mcp
./scripts/setup.sh gui     # Monochrome desktop wizard + scannable TOTP QR
# Or interactive CLI:
./scripts/setup.sh install
```

### Option 3: Docker
```bash
docker build -t ubuntu-secure-mcp .
docker run --rm -p 127.0.0.1:8000:8000 --env-file .env -v /path/to/projects:/workspace ubuntu-secure-mcp
```

---

## Client Configuration

### Remote Streamable HTTP (Gemini Connected Apps / Remote Clients)
1. Expose `http://127.0.0.1:8000` over HTTPS via `deploy/cloudflared-config.yml` or `deploy/nginx-secure-mcp.conf`.
2. Connect your client to:
   ```text
   https://mcp.example.com/mcp
   ```
3. Approve the `/authorize` prompt with your admin password + 6-digit TOTP code.

### Local `stdio` (Claude Desktop / Cursor / VS Code)
```json
{
  "mcpServers": {
    "ubuntu-secure-mcp": {
      "command": "secure-mcp",
      "args": ["--stdio"],
      "env": {
        "SECURE_MCP_ALLOWED_ROOTS": "[\"/workspace\"]"
      }
    }
  }
}
```

---

## Tool Reference (Grouped by RBAC Scope)

| Scope | Tools | Description |
| :--- | :--- | :--- |
| **`mcp:read`** | `read_file`, `list_directory`, `search_files`, `find_files`, `diff_file`, `stat_file`, `read_binary_info` | Jailed file inspection, recursive globbing, unified diffs, and binary/image metadata + base64 (`<= 256 KB`). |
| **`mcp:read`** | `sqlite_query`, `fetch_docs`, `http_request` | Read-only SQLite queries (`?mode=ro`), allowlisted HTTPS docs fetch, and loopback-only HTTP testing. |
| **`mcp:read`** | `system_info`, `list_ports`, `list_running_processes`, `service_status`, `read_journal_logs`, `list_processes`, `read_process_logs`, `take_screenshot`, `clipboard_get` | OS telemetry, systemd logs, background process logs, and GUI inspection. |
| **`mcp:write`** | `write_file`, `edit_file`, `apply_edits`, `delete_file`, `create_directory`, `move_file`, `copy_file`, `chmod_file`, `clipboard_set`, `git_control` | Jailed file/folder mutations, atomic multi-hunk edits, octal `chmod` (`<= 0777`), and scoped git operations. |
| **`mcp:exec`** | `run_command`, `start_background_process`, `stop_process`, `docker_control`, `pm2_control`, `manage_packages`, `browser_verify` | Allowlisted command execution (`shell=False`), managed background process groups, and headless Chromium verification. |
| **`mcp:admin`** | `shell_open`, `shell_exec`, `shell_send_input`, `shell_read_output`, `shell_close`, `service_control`, `request_elevation` | `bwrap`-sandboxed PTY sessions, systemd service control, and time-boxed TOTP `sudo` elevation. |

---

## Security & License

- See [SECURITY.md](SECURITY.md) for vulnerability reporting and security design details.
- Licensed under the [Apache License 2.0](LICENSE).

