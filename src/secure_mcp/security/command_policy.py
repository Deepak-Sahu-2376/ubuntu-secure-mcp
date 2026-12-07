"""Tiered command execution policy, env scrubbing, timeout clamping, and output truncation."""

from __future__ import annotations

import os
import re
import shlex
import time
from dataclasses import dataclass

from secure_mcp.config import Settings

SAFE_SINGLE_COMMANDS: frozenset[str] = frozenset(
    {
        "git",
        "ls",
        "cat",
        "head",
        "tail",
        "wc",
        "pwd",
        "which",
        "rg",
        "find",
        "tree",
        "file",
        "diff",
        "sort",
        "uniq",
        "jq",
        "du",
        "tar",
        "unzip",
        "uname",
        "lscpu",
        "lsblk",
        "ip",
        "dig",
        "pytest",
        "uv",
        "pip",
        "ruff",
        "mypy",
        "npm",
        "npx",
        "pnpm",
        "yarn",
        "tsc",
        "node",
        "python3",
        "go",
        "cargo",
        "make",
        "cloudflared",
    }
)

SAFE_TWO_TOKEN_COMMANDS: frozenset[tuple[str, str]] = frozenset(
    {
        ("docker", "ps"),
        ("pm2", "status"),
    }
)

PRIVILEGE_ESCALATION_COMMANDS: frozenset[str] = frozenset({"sudo", "su", "pkexec", "doas"})

_BLOCKED_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("destructive_rm_root", re.compile(r"\brm\s+.*(-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|--no-preserve-root).*(/\s*$|/\*|\s+/\s+)", re.IGNORECASE)),
    ("mkfs_format", re.compile(r"\bmkfs(\.[a-z0-9_]+)?\b", re.IGNORECASE)),
    ("raw_dd", re.compile(r"\bdd\b.*\bof=/dev/", re.IGNORECASE)),
    ("fork_bomb", re.compile(r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:")),
    ("chmod_777", re.compile(r"\bchmod\b.*\b0?777\b", re.IGNORECASE)),
    ("curl_pipe_shell", re.compile(r"\b(curl|wget)\b.*\|\s*(sh|bash|zsh|dash)\b", re.IGNORECASE)),
    ("reverse_shell_dev_tcp", re.compile(r"/dev/tcp/|/dev/udp/", re.IGNORECASE)),
    ("reverse_shell_nc", re.compile(r"\b(nc|ncat|netcat)\b.*\s-e\s", re.IGNORECASE)),
    ("sensitive_path_access", re.compile(r"(/etc/shadow|/etc/gshadow|/etc/sudoers|\.ssh/|\.gnupg/|\.aws/|id_rsa|id_ed25519)", re.IGNORECASE)),
    ("shell_injection_operators", re.compile(r"(;|&&|\|\||\||`|\$\(|>\s*|<\s*|\n|\r)")),
)

_SAFE_ENV_KEYS: frozenset[str] = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "LANG",
        "LC_ALL",
        "TERM",
        "TMPDIR",
        "TZ",
    }
)


class CommandPolicyError(PermissionError):
    """Raised when a command violates the tiered execution policy."""


@dataclass(slots=True)
class CommandDecision:
    allowed: bool
    argv: list[str]
    reason: str
    elevated: bool = False


class CommandPolicy:
    """Enforces tiered command execution rules without shell=True."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def is_elevation_active(self) -> bool:
        if not self.settings.allow_elevated_commands:
            return False
        if self.settings.elevation_expires_at is None:
            return True
        return time.time() < float(self.settings.elevation_expires_at)

    def evaluate(self, command: str) -> CommandDecision:
        if not command or not isinstance(command, str):
            return CommandDecision(allowed=False, argv=[], reason="Empty command.")
        if "\x00" in command:
            return CommandDecision(allowed=False, argv=[], reason="Null byte in command.")

        for name, pattern in _BLOCKED_PATTERNS:
            if pattern.search(command):
                return CommandDecision(allowed=False, argv=[], reason=f"Blocked pattern: {name}")

        try:
            argv = shlex.split(command, posix=True)
        except ValueError as exc:
            return CommandDecision(allowed=False, argv=[], reason=f"Malformed command quoting: {exc}")

        if not argv:
            return CommandDecision(allowed=False, argv=[], reason="Empty parsed command.")

        # Normalize binary name (e.g. /usr/bin/git -> git)
        exe = os.path.basename(argv[0])
        sub = argv[1] if len(argv) > 1 else ""

        if exe in PRIVILEGE_ESCALATION_COMMANDS:
            if not self.is_elevation_active():
                return CommandDecision(
                    allowed=False,
                    argv=[],
                    reason=f"Privilege escalation '{exe}' is blocked (elevation not active).",
                )
            # Even when elevation is active, re-validate the wrapped inner command!
            if len(argv) < 2:
                return CommandDecision(allowed=False, argv=[], reason="Missing target command for elevation.")
            inner_exe = os.path.basename(argv[1])
            inner_sub = argv[2] if len(argv) > 2 else ""
            if inner_exe in SAFE_SINGLE_COMMANDS or (inner_exe, inner_sub) in SAFE_TWO_TOKEN_COMMANDS:
                return CommandDecision(allowed=True, argv=argv, reason="elevated_allowlist", elevated=True)
            return CommandDecision(
                allowed=False,
                argv=[],
                reason=f"Elevated command '{inner_exe}' is not in the safe allowlist.",
            )

        if exe in SAFE_SINGLE_COMMANDS:
            return CommandDecision(allowed=True, argv=argv, reason="safe_allowlist")

        if (exe, sub) in SAFE_TWO_TOKEN_COMMANDS:
            return CommandDecision(allowed=True, argv=argv, reason="safe_subcommand_allowlist")

        return CommandDecision(
            allowed=False,
            argv=[],
            reason=f"Command '{exe}' is not in the safe allowlist.",
        )

    def clamp_timeout(self, requested_timeout: int | None) -> int:
        if requested_timeout is None:
            return self.settings.default_command_timeout
        if requested_timeout < 1:
            return 1
        return min(requested_timeout, self.settings.max_command_timeout)


def check_catastrophic_command(command: str, policy: CommandPolicy) -> str | None:
    """Check a raw shell string for catastrophic patterns or unauthorized elevation.

    Unlike CommandPolicy.evaluate(), this allows shell pipes/chaining for PTY/background shells
    while still blocking destructive patterns and unapproved privilege escalation.
    """
    if not command or not isinstance(command, str):
        return "Empty command."
    if "\x00" in command:
        return "Null byte in command."

    for name, pattern in _BLOCKED_PATTERNS:
        if name == "shell_injection_operators":
            continue
        if pattern.search(command):
            return f"Blocked catastrophic pattern: {name}"

    if not policy.is_elevation_active():
        for esc in PRIVILEGE_ESCALATION_COMMANDS:
            if re.search(rf"(?:^|[;&|\s]){re.escape(esc)}(?:\s|$)", command):
                return f"Privilege escalation '{esc}' is blocked (request_elevation required)."
    return None


def scrub_environment(extra_safe: dict[str, str] | None = None) -> dict[str, str]:
    """Return a minimal, secret-free environment dictionary for child processes."""
    env: dict[str, str] = {}
    for key in _SAFE_ENV_KEYS:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    if "PATH" not in env:
        env["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    if extra_safe:
        env.update(extra_safe)
    return env


def truncate_output(raw: bytes, max_bytes: int = 65536) -> tuple[str, bool]:
    """Decode UTF-8 safely and truncate to max_bytes."""
    truncated = len(raw) > max_bytes
    sliced = raw[:max_bytes] if truncated else raw
    text = sliced.decode("utf-8", errors="replace")
    if truncated:
        text += f"\n...[TRUNCATED: output exceeded {max_bytes} bytes]"
    return text, truncated

