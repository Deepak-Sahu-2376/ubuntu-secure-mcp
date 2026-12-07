#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

INSTALL_DIR="/opt/secure-mcp"
AUDIT_DIR="$HOME/.local/share/secure-mcp"
SERVICE_NAME="secure-mcp"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"

PORT="8986"
DOMAIN="mcp.example.com"
ALLOWED_ROOTS_CSV=""
SCOPES_CSV="mcp:read,mcp:write,mcp:exec"
OPEN_DCR="Y"
STATIC_REDIRECT_URI=""
WITH_PLAYWRIGHT="n"
NON_INTERACTIVE=false
AUTO_YES=false

usage() {
  cat <<EOF
Usage: $(basename "$0") [install|setup|gui|reset|uninstall] [OPTIONS]

Commands:
  install    Install and configure secure-mcp (alias for setup).
  setup      Interactive (or flag-driven) CLI setup.
  gui        Desktop GUI wizard (zenity, with whiptail/CLI fallback) + scannable TOTP QR.
  reset      Stop service and remove .env secrets and .venv (keeps installed files).
  uninstall  Completely remove systemd service, install directory (/opt/secure-mcp), and optionally logs.

Options (for install/setup):
  --dir PATH             Install directory (default: /opt/secure-mcp)
  --port PORT            Loopback port (default: 8986)
  --domain HOST          Public HTTPS domain (default: mcp.example.com)
  --roots CSV            Comma-separated allowed roots (default: /home/\$USER/projects)
  --scopes CSV           Comma-separated OAuth scopes (default: mcp:read,mcp:write,mcp:exec)
  --with-playwright      Also install Playwright + Chromium for browser_verify
  --non-interactive      Skip prompts and auto-generate admin password
  --yes, -y              Auto-confirm reset prompts
EOF
}

ACTION="setup"
if [[ $# -gt 0 && "${1}" != -* ]]; then
  ACTION="$1"
  shift
fi

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dir) INSTALL_DIR="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --domain) DOMAIN="$2"; shift 2 ;;
    --roots) ALLOWED_ROOTS_CSV="$2"; shift 2 ;;
    --scopes) SCOPES_CSV="$2"; shift 2 ;;
    --with-playwright) WITH_PLAYWRIGHT="y"; shift ;;
    --non-interactive) NON_INTERACTIVE=true; AUTO_YES=true; shift ;;
    --yes|-y) AUTO_YES=true; shift ;;
    --help|-h) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage; exit 1 ;;
  esac
done

json_array_from_csv() {
  python3 - "$1" <<'PY'
import json, sys
items = [x.strip() for x in sys.argv[1].split(",") if x.strip()]
print(json.dumps(items))
PY
}

upsert_env() {
  local file="$1" key="$2" val="$3"
  if grep -q "^${key}=" "$file" 2>/dev/null; then
    python3 - "$file" "$key" "$val" <<'PY'
import sys
path, key, val = sys.argv[1:4]
lines = open(path, encoding="utf-8").read().splitlines()
out = [f"{key}={val}" if line.startswith(f"{key}=") else line for line in lines]
open(path, "w", encoding="utf-8").write("\n".join(out) + "\n")
PY
  else
    printf '%s=%s\n' "$key" "$val" >> "$file"
  fi
}

print_totp_qr() {
  local python_bin="$1" uri="$2"
  "$python_bin" - "$uri" <<'PY'
import sys, qrcode
qr = qrcode.QRCode(border=1)
qr.add_data(sys.argv[1])
qr.make(fit=True)
qr.print_ascii(invert=True)
PY
}

GUI_ADMIN_PASSWORD=""

collect_gui_inputs() {
  if [[ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]] && python3 -c "import tkinter" 2>/dev/null && [[ -f "${SCRIPT_DIR}/setup_gui.py" ]]; then
    local gui_json
    gui_json="$(python3 "${SCRIPT_DIR}/setup_gui.py" --mode wizard --dir "$INSTALL_DIR" --port "$PORT" --domain "$DOMAIN" --roots "$ALLOWED_ROOTS_CSV")" || { echo "Cancelled."; exit 0; }
    eval "$(python3 - "$gui_json" <<'PY'
import json, shlex, sys
d = json.loads(sys.argv[1])
for k, env_k in [
    ("dir", "INSTALL_DIR"),
    ("port", "PORT"),
    ("domain", "DOMAIN"),
    ("roots", "ALLOWED_ROOTS_CSV"),
    ("scopes", "SCOPES_CSV"),
    ("open_dcr", "OPEN_DCR"),
    ("redirect_uri", "STATIC_REDIRECT_URI"),
    ("with_playwright", "WITH_PLAYWRIGHT"),
    ("admin_password", "GUI_ADMIN_PASSWORD"),
]:
    print(f"{env_k}={shlex.quote(str(d.get(k, '')))}")
PY
)"
  elif [[ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]] && command -v zenity >/dev/null 2>&1; then
    local result
    result="$(zenity --forms --width=680 --height=420 --title="Ubuntu Secure MCP Setup" \
      --text="Configure your hardened MCP workstation server:" \
      --add-entry="Install directory (${INSTALL_DIR})" \
      --add-entry="Loopback port (${PORT})" \
      --add-entry="Public HTTPS domain (${DOMAIN})" \
      --add-entry="Allowed roots CSV (${ALLOWED_ROOTS_CSV})" \
      --add-entry="OAuth scopes CSV (${SCOPES_CSV})" \
      --separator="|" 2>/dev/null)" || { echo "Cancelled."; exit 0; }

    IFS='|' read -r g_dir g_port g_domain g_roots g_scopes <<< "$result"
    INSTALL_DIR="${g_dir:-$INSTALL_DIR}"
    PORT="${g_port:-$PORT}"
    DOMAIN="${g_domain:-$DOMAIN}"
    ALLOWED_ROOTS_CSV="${g_roots:-$ALLOWED_ROOTS_CSV}"
    SCOPES_CSV="${g_scopes:-$SCOPES_CSV}"

    if zenity --question --title="Client Registration" --text="Allow automatic OAuth client registration (recommended for Gemini / IDE clients)?" 2>/dev/null; then
      OPEN_DCR="Y"
    else
      OPEN_DCR="N"
      STATIC_REDIRECT_URI="$(zenity --entry --title="Static Redirect URI" --text="Paste Redirect URI from Gemini (or leave blank):" 2>/dev/null || true)"
    fi

    if zenity --question --title="Playwright Browser Tool" --text="Install Playwright + Chromium for headless browser_verify?" 2>/dev/null; then
      WITH_PLAYWRIGHT="y"
    else
      WITH_PLAYWRIGHT="n"
    fi
  elif command -v whiptail >/dev/null 2>&1; then
    INSTALL_DIR="$(whiptail --inputbox "Install directory:" 8 60 "$INSTALL_DIR" 3>&1 1>&2 2>&3)"
    PORT="$(whiptail --inputbox "Loopback port:" 8 60 "$PORT" 3>&1 1>&2 2>&3)"
    DOMAIN="$(whiptail --inputbox "Public HTTPS domain:" 8 60 "$DOMAIN" 3>&1 1>&2 2>&3)"
    ALLOWED_ROOTS_CSV="$(whiptail --inputbox "Allowed roots (comma-separated):" 8 60 "$ALLOWED_ROOTS_CSV" 3>&1 1>&2 2>&3)"
    SCOPES_CSV="$(whiptail --inputbox "OAuth scopes (comma-separated):" 8 60 "$SCOPES_CSV" 3>&1 1>&2 2>&3)"
    if whiptail --yesno "Allow automatic client registration (recommended for Gemini)?" 8 60; then
      OPEN_DCR="Y"
    else
      OPEN_DCR="N"
    fi
  else
    echo "Neither zenity nor whiptail found; falling back to CLI prompts."
    collect_cli_inputs
  fi
}

collect_cli_inputs() {
  read -r -p "Install directory [${INSTALL_DIR}]: " input_dir
  INSTALL_DIR="${input_dir:-$INSTALL_DIR}"

  read -r -p "Loopback port [${PORT}]: " input_port
  PORT="${input_port:-$PORT}"

  read -r -p "Public HTTPS domain (e.g. mcp.example.com) [${DOMAIN}]: " input_domain
  DOMAIN="${input_domain:-$DOMAIN}"

  local default_roots="/home/${USER}/projects"
  read -r -p "Allowed filesystem roots (comma-separated) [${default_roots}]: " input_roots
  ALLOWED_ROOTS_CSV="${input_roots:-$default_roots}"

  read -r -p "OAuth scopes to require (mcp:read,mcp:write,mcp:exec,mcp:admin) [${SCOPES_CSV}]: " input_scopes
  SCOPES_CSV="${input_scopes:-$SCOPES_CSV}"

  read -r -p "Allow automatic client registration (recommended for Gemini / IDE clients)? [Y/n]: " open_dcr
  OPEN_DCR="${open_dcr:-Y}"

  if [[ ! "$OPEN_DCR" =~ ^[Yy]$ ]]; then
    echo "Tip: In Gemini's 'Connect to an MCP server' modal -> Additional settings -> click 'Copy redirect URI'."
    read -r -p "Static client Redirect URI (leave blank to configure in .env later) []: " STATIC_REDIRECT_URI
  fi

  read -r -p "Install Playwright + Chromium for browser_verify? [y/N]: " pw_ans
  WITH_PLAYWRIGHT="${pw_ans:-n}"
}

do_reset() {
  echo "=== Resetting ${SERVICE_NAME} ==="
  if [[ "$AUTO_YES" != "true" ]]; then
    read -r -p "This will stop ${SERVICE_NAME}, remove ${SERVICE_FILE}, and delete ${INSTALL_DIR}/.env & .venv. Continue? [y/N] " confirm
    if [[ ! "$confirm" =~ ^[Yy]$ ]]; then
      echo "Aborted."
      exit 0
    fi
  fi

  if systemctl list-unit-files | grep -q "^${SERVICE_NAME}.service"; then
    sudo systemctl disable --now "$SERVICE_NAME" || true
  fi
  if [[ -f "$SERVICE_FILE" ]]; then
    sudo rm -f "$SERVICE_FILE"
    sudo systemctl daemon-reload
  fi

  rm -rf "${INSTALL_DIR}/.env" "${INSTALL_DIR}/.venv"
  echo "Removed ${SERVICE_FILE}, ${INSTALL_DIR}/.env, and ${INSTALL_DIR}/.venv."

  if [[ "$AUTO_YES" != "true" ]]; then
    read -r -p "Also delete audit logs in ${AUDIT_DIR}? [y/N] " del_logs
    if [[ "$del_logs" =~ ^[Yy]$ ]]; then
      rm -rf "$AUDIT_DIR"
      echo "Deleted ${AUDIT_DIR}."
    fi
  fi

  echo "Reset complete. Run '$(basename "$0") install' to configure from scratch."
}

do_uninstall() {
  echo "=== Uninstalling ${SERVICE_NAME} ==="
  if [[ "$AUTO_YES" != "true" ]]; then
    read -r -p "This will stop ${SERVICE_NAME}, remove ${SERVICE_FILE}, and delete ${INSTALL_DIR}. Continue? [y/N] " confirm
    if [[ ! "$confirm" =~ ^[Yy]$ ]]; then
      echo "Aborted."
      exit 0
    fi
  fi

  if systemctl list-unit-files | grep -q "^${SERVICE_NAME}.service"; then
    sudo systemctl disable --now "$SERVICE_NAME" || true
  fi
  if [[ -f "$SERVICE_FILE" ]]; then
    sudo rm -f "$SERVICE_FILE"
    sudo systemctl daemon-reload
  fi

  if [[ -d "$INSTALL_DIR" ]]; then
    if [[ "$(realpath "$REPO_DIR")" == "$(realpath "$INSTALL_DIR")" ]]; then
      echo "Note: running from inside ${INSTALL_DIR}; removing ${INSTALL_DIR}/.venv, .env, and installed files..."
    fi
    sudo rm -rf "$INSTALL_DIR"
    echo "Removed ${INSTALL_DIR}."
  fi

  if [[ "$AUTO_YES" == "true" ]]; then
    rm -rf "$AUDIT_DIR"
    echo "Deleted ${AUDIT_DIR}."
  else
    read -r -p "Also delete audit logs in ${AUDIT_DIR}? [y/N] " del_logs
    if [[ "$del_logs" =~ ^[Yy]$ ]]; then
      rm -rf "$AUDIT_DIR"
      echo "Deleted ${AUDIT_DIR}."
    fi
  fi

  echo "Uninstall complete."
}

do_setup() {
  echo "=== Secure MCP Server Setup ==="
  if [[ "$ACTION" == "gui" ]]; then
    collect_gui_inputs
  elif [[ "$NON_INTERACTIVE" != "true" ]]; then
    collect_cli_inputs
  fi

  echo ""
  echo "[1/6] Syncing files to ${INSTALL_DIR}..."
  if [[ "$(realpath "$REPO_DIR")" != "$(realpath -m "$INSTALL_DIR")" ]]; then
    sudo mkdir -p "$INSTALL_DIR"
    sudo chown "$USER:$USER" "$INSTALL_DIR"
    tar --exclude=.venv --exclude=.pytest_cache --exclude=__pycache__ -C "$REPO_DIR" -cf - . | tar -C "$INSTALL_DIR" -xf -
  fi
  cd "$INSTALL_DIR"

  echo "[2/6] Creating virtual environment and installing dependencies..."
  if command -v uv >/dev/null 2>&1; then
    uv venv --clear .venv
    uv pip install --python .venv/bin/python -e .
  else
    python3 -m venv .venv
    .venv/bin/pip install --upgrade pip
    .venv/bin/pip install -e .
  fi

  if [[ "$WITH_PLAYWRIGHT" =~ ^[Yy]$ ]]; then
    echo "Installing Playwright + Chromium..."
    if command -v uv >/dev/null 2>&1; then
      uv pip install --python .venv/bin/python playwright
    else
      .venv/bin/pip install playwright
    fi
    .venv/bin/playwright install chromium
  fi

  echo "[3/6] Generating cryptographic secrets & TOTP QR..."
  if [[ -n "$GUI_ADMIN_PASSWORD" ]]; then
    SECURE_MCP_SETUP_PASSWORD="$GUI_ADMIN_PASSWORD" .venv/bin/python scripts/generate_secrets.py --write-env --no-qr
  elif [[ "$NON_INTERACTIVE" == "true" || "$ACTION" == "gui" ]]; then
    .venv/bin/python scripts/generate_secrets.py --write-env --non-interactive --no-qr
  else
    .venv/bin/python scripts/generate_secrets.py --write-env --no-qr
  fi

  echo "[4/6] Writing configuration to ${INSTALL_DIR}/.env..."
  ENV_FILE="${INSTALL_DIR}/.env"
  ALLOWED_ROOTS_JSON="$(json_array_from_csv "$ALLOWED_ROOTS_CSV")"
  REQUIRED_SCOPES_JSON="$(json_array_from_csv "$SCOPES_CSV")"

  upsert_env "$ENV_FILE" "SECURE_MCP_HOST" "127.0.0.1"
  upsert_env "$ENV_FILE" "SECURE_MCP_PORT" "$PORT"
  upsert_env "$ENV_FILE" "SECURE_MCP_PUBLIC_BASE_URL" "https://${DOMAIN}"
  upsert_env "$ENV_FILE" "SECURE_MCP_ALLOWED_ORIGINS" "[\"https://${DOMAIN}\",\"https://gemini.google.com\"]"
  upsert_env "$ENV_FILE" "SECURE_MCP_ALLOWED_HOSTS" "[\"127.0.0.1:${PORT}\",\"localhost:${PORT}\",\"${DOMAIN}\"]"
  upsert_env "$ENV_FILE" "SECURE_MCP_ALLOWED_ROOTS" "$ALLOWED_ROOTS_JSON"
  upsert_env "$ENV_FILE" "SECURE_MCP_REQUIRED_SCOPES" "$REQUIRED_SCOPES_JSON"
  upsert_env "$ENV_FILE" "SECURE_MCP_STATELESS_HTTP" "true"

  if [[ -n "$STATIC_REDIRECT_URI" ]]; then
    upsert_env "$ENV_FILE" "SECURE_MCP_STATIC_CLIENT_REDIRECT_URIS" "[\"${STATIC_REDIRECT_URI}\"]"
  fi
  if [[ "$OPEN_DCR" =~ ^[Yy]$ ]]; then
    upsert_env "$ENV_FILE" "SECURE_MCP_DCR_REGISTRATION_TOKEN" ""
  fi
  chmod 600 "$ENV_FILE"

  echo "[5/6] Preparing directories and hardened systemd unit..."
  mkdir -p "$AUDIT_DIR"
  chmod 700 "$AUDIT_DIR"

  READ_WRITE_PATHS="$AUDIT_DIR"
  IFS=',' read -ra ROOT_ARR <<< "$ALLOWED_ROOTS_CSV"
  for r in "${ROOT_ARR[@]}"; do
    r_trimmed="$(echo "$r" | xargs)"
    if [[ -n "$r_trimmed" ]]; then
      mkdir -p "$r_trimmed"
      resolved_r="$(realpath "$r_trimmed")"
      READ_WRITE_PATHS+=" \"${resolved_r}\""
    fi
  done

  TMP_UNIT="$(mktemp)"
  cat > "$TMP_UNIT" <<EOF
[Unit]
Description=Secure MCP Remote Workstation Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${USER}
Group=$(id -gn)
WorkingDirectory=${INSTALL_DIR}
EnvironmentFile=${INSTALL_DIR}/.env
ExecStart=${INSTALL_DIR}/.venv/bin/python -m secure_mcp.server

KillSignal=SIGTERM
TimeoutStopSec=20
Restart=on-failure
RestartSec=5

NoNewPrivileges=yes
ProtectSystem=full
ProtectHome=no
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
SystemCallArchitectures=native

ReadWritePaths=${READ_WRITE_PATHS}

LimitNOFILE=8192
MemoryMax=4G
CPUQuota=350%

[Install]
WantedBy=multi-user.target
EOF

  sudo cp "$TMP_UNIT" "$SERVICE_FILE"
  rm -f "$TMP_UNIT"
  sudo systemctl daemon-reload
  sudo systemctl enable "$SERVICE_NAME"
  sudo systemctl restart "$SERVICE_NAME"

  echo "[6/6] Verifying health endpoint..."
  HEALTH_OK=false
  for _ in $(seq 1 10); do
    if curl -fsS "http://127.0.0.1:${PORT}/healthz" >/dev/null 2>&1; then
      HEALTH_OK=true
      break
    fi
    sleep 1
  done
  if [[ "$HEALTH_OK" == "true" ]]; then
    curl -fsS "http://127.0.0.1:${PORT}/healthz"
    echo ""
    TOTP_SECRET_VAL="$(grep '^SECURE_MCP_ADMIN_TOTP_SECRET=' "$ENV_FILE" | cut -d= -f2-)"
    ADMIN_USER_VAL="$(grep '^SECURE_MCP_ADMIN_USERNAME=' "$ENV_FILE" | cut -d= -f2-)"
    TOTP_URI_VAL="otpauth://totp/ubuntu-secure-mcp:${ADMIN_USER_VAL}?secret=${TOTP_SECRET_VAL}&issuer=ubuntu-secure-mcp"
    echo "=== Setup Complete ==="
    echo "Service status : sudo systemctl status ${SERVICE_NAME}"
    echo "Local health   : http://127.0.0.1:${PORT}/healthz"
    echo "Public MCP URL : https://${DOMAIN}/mcp"
    echo "Audit log      : tail -f ${AUDIT_DIR}/audit.jsonl"
    echo ""
    echo "=== Next Steps ==="
    echo "1. Scan this TOTP QR code with your Authenticator app (or enter the secret manually):"
    echo "   Secret : ${TOTP_SECRET_VAL}"
    echo "   URI    : ${TOTP_URI_VAL}"
    print_totp_qr ".venv/bin/python" "$TOTP_URI_VAL"
    echo "2. Expose http://127.0.0.1:${PORT} at https://${DOMAIN} using either:"
    echo "   - Cloudflare Tunnel (see ${INSTALL_DIR}/deploy/cloudflared-config.yml or Zero Trust dashboard)"
    echo "   - Nginx + Certbot (see ${INSTALL_DIR}/deploy/nginx-secure-mcp.conf)"
    echo "3. Verify public HTTPS access: curl -s https://${DOMAIN}/healthz"
    echo "4. In your MCP client (e.g. Gemini -> Connectors -> + Custom), connect to:"
    echo "   https://${DOMAIN}/mcp"
    echo "   and sign in with username '${ADMIN_USER_VAL}', your admin password, and your 6-digit TOTP code."
    if [[ "$ACTION" == "gui" && -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]] && python3 -c "import tkinter" 2>/dev/null && [[ -f "${INSTALL_DIR}/scripts/setup_gui.py" ]]; then
      .venv/bin/python "${INSTALL_DIR}/scripts/setup_gui.py" --mode qr --secret "$TOTP_SECRET_VAL" --uri "$TOTP_URI_VAL" --mcp-url "https://${DOMAIN}/mcp" || true
    fi
  else
    echo ""
    echo "Warning: health check failed. Inspect logs with: journalctl -u ${SERVICE_NAME} -n 30 --no-pager"
    exit 1
  fi
}

case "$ACTION" in
  install|setup|gui) do_setup ;;
  reset) do_reset ;;
  uninstall) do_uninstall ;;
  *) usage; exit 1 ;;
esac
