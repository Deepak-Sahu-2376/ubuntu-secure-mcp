"""Dedicated system monitoring, systemd service, package/container, and loopback HTTP tools."""

from __future__ import annotations

import asyncio
import re
import time
from typing import Any
from urllib.parse import urlparse

import httpx
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from secure_mcp.audit import AuditLogger
from secure_mcp.auth.token_verifier import get_auth_identity, require_scopes
from secure_mcp.config import Settings
from secure_mcp.rate_limit import ConcurrencyLimiter
from secure_mcp.security.command_policy import CommandPolicy, scrub_environment, truncate_output
from secure_mcp.security.path_jail import PathJail
from secure_mcp.security.sanitizer import wrap_untrusted_output
from secure_mcp.tools.files import _session_id_from_ctx

_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9_.:@/-]+$")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


async def _exec_argv(
    argv: list[str],
    *,
    timeout: float = 30.0,
    max_output_bytes: int = 65536,
    cwd: str | None = None,
) -> tuple[int, str]:
    proc = await asyncio.create_subprocess_exec(
        *argv,
        cwd=cwd,
        env=scrub_environment(),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        start_new_session=True,
    )
    try:
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill()
        await proc.wait()
        raise TimeoutError(f"Command timed out after {timeout}s.")
    out_text, _ = truncate_output(stdout_b, max_output_bytes)
    err_text, _ = truncate_output(stderr_b, max_output_bytes)
    combined = out_text if not err_text else f"{out_text}\n--- stderr ---\n{err_text}"
    return int(proc.returncode or 0), combined


def register_system_tools(
    mcp: MCPServer,
    *,
    settings: Settings,
    jail: PathJail,
    policy: CommandPolicy,
    audit: AuditLogger,
    concurrency: ConcurrencyLimiter,
) -> None:
    """Register system monitoring, service, package, container, and local HTTP tools."""

    async def _run_audited(
        tool_name: str,
        args: dict[str, Any],
        required_scope: str,
        source: str,
        argv: list[str],
        *,
        timeout: float = 30.0,
        cwd: str | None = None,
        ctx: Context | None = None,
    ) -> str:
        started = time.monotonic()
        client_id, subject = get_auth_identity()
        session_id = _session_id_from_ctx(ctx)
        try:
            require_scopes(required_scope)
            async with concurrency.semaphore:
                rc, output = await _exec_argv(
                    argv,
                    timeout=timeout,
                    max_output_bytes=settings.max_output_bytes,
                    cwd=cwd,
                )
            wrapped = wrap_untrusted_output(source, f"exit_code: {rc}\n{output}")
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name=tool_name,
                arguments=args,
                decision="ALLOW",
                exit_code=rc,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            return wrapped
        except Exception as exc:
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name=tool_name,
                arguments=args,
                decision="DENY",
                reason=str(exc),
                exit_code=1,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            raise ToolError(str(exc)) from exc

    @mcp.tool()
    async def system_info(ctx: Context | None = None) -> str:
        """Return CPU uptime, memory usage (free -h), and disk usage (df -h) (requires mcp:read)."""
        started = time.monotonic()
        client_id, subject = get_auth_identity()
        session_id = _session_id_from_ctx(ctx)
        try:
            require_scopes("mcp:read")
            async with concurrency.semaphore:
                _, up = await _exec_argv(["uptime"], max_output_bytes=settings.max_output_bytes)
                _, mem = await _exec_argv(["free", "-h"], max_output_bytes=settings.max_output_bytes)
                _, disk = await _exec_argv(["df", "-h"], max_output_bytes=settings.max_output_bytes)
            body = f"=== uptime ===\n{up}\n=== memory ===\n{mem}\n=== disk ===\n{disk}"
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="system_info",
                arguments={},
                decision="ALLOW",
                exit_code=0,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            return wrap_untrusted_output("system_info", body)
        except Exception as exc:
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="system_info",
                arguments={},
                decision="DENY",
                reason=str(exc),
                exit_code=1,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            raise ToolError(str(exc)) from exc

    @mcp.tool()
    async def list_ports(ctx: Context | None = None) -> str:
        """List listening TCP/UDP sockets via ss -tulpn (requires mcp:read)."""
        return await _run_audited(
            "list_ports", {}, "mcp:read", "ss", ["ss", "-tulpn"], ctx=ctx
        )

    @mcp.tool()
    async def list_running_processes(filter_name: str = "", ctx: Context | None = None) -> str:
        """List running OS processes via ps aux, optionally filtered by substring (requires mcp:read)."""
        started = time.monotonic()
        client_id, subject = get_auth_identity()
        session_id = _session_id_from_ctx(ctx)
        args = {"filter_name": filter_name}
        try:
            require_scopes("mcp:read")
            async with concurrency.semaphore:
                rc, out = await _exec_argv(["ps", "aux"], max_output_bytes=settings.max_output_bytes)
            if filter_name:
                lines = out.splitlines()
                header = lines[:1]
                matched = [ln for ln in lines[1:] if filter_name.lower() in ln.lower()]
                out = "\n".join(header + matched[:200])
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="list_running_processes",
                arguments=args,
                decision="ALLOW",
                exit_code=rc,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            return wrap_untrusted_output("ps_aux", out)
        except Exception as exc:
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="list_running_processes",
                arguments=args,
                decision="DENY",
                reason=str(exc),
                exit_code=1,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            raise ToolError(str(exc)) from exc

    @mcp.tool()
    async def service_status(unit_name: str, ctx: Context | None = None) -> str:
        """Check systemd service status (requires mcp:read)."""
        if not unit_name or not _SAFE_NAME_RE.match(unit_name):
            raise ToolError("Invalid systemd unit_name.")
        return await _run_audited(
            "service_status",
            {"unit_name": unit_name},
            "mcp:read",
            f"systemctl:{unit_name}",
            ["systemctl", "status", unit_name, "--no-pager"],
            ctx=ctx,
        )

    @mcp.tool()
    async def service_control(unit_name: str, action: str, ctx: Context | None = None) -> str:
        """Start, stop, restart, or reload a systemd service (requires mcp:admin)."""
        if not unit_name or not _SAFE_NAME_RE.match(unit_name):
            raise ToolError("Invalid systemd unit_name.")
        if action not in {"start", "stop", "restart", "reload"}:
            raise ToolError("action must be one of: start, stop, restart, reload.")
        argv = ["sudo", "-n", "systemctl", action, unit_name] if policy.is_elevation_active() else ["systemctl", action, unit_name]
        return await _run_audited(
            "service_control",
            {"unit_name": unit_name, "action": action},
            "mcp:admin",
            f"systemctl:{action}:{unit_name}",
            argv,
            ctx=ctx,
        )

    @mcp.tool()
    async def read_journal_logs(unit_name: str = "", lines: int = 50, ctx: Context | None = None) -> str:
        """Read recent systemd journalctl logs (requires mcp:read)."""
        n = min(max(lines, 1), 500)
        argv = ["journalctl", "-n", str(n), "--no-pager"]
        if unit_name:
            if not _SAFE_NAME_RE.match(unit_name):
                raise ToolError("Invalid systemd unit_name.")
            argv.extend(["-u", unit_name])
        return await _run_audited(
            "read_journal_logs",
            {"unit_name": unit_name, "lines": n},
            "mcp:read",
            f"journalctl:{unit_name or 'system'}",
            argv,
            ctx=ctx,
        )

    @mcp.tool()
    async def manage_packages(
        manager: str,
        action: str,
        packages: list[str] | None = None,
        cwd: str = ".",
        ctx: Context | None = None,
    ) -> str:
        """Inspect or install packages via apt, pip, or npm (read: mcp:read; pip/npm install: mcp:exec; apt install: mcp:admin)."""
        if manager not in {"apt", "pip", "npm"}:
            raise ToolError("manager must be one of: apt, pip, npm.")
        if action not in {"list", "search", "install", "update"}:
            raise ToolError("action must be one of: list, search, install, update.")

        pkg_list = packages or []
        for p in pkg_list:
            if not _SAFE_NAME_RE.match(p):
                raise ToolError(f"Invalid package name: {p}")

        resolved_cwd = str(jail.resolve(cwd, must_exist=True, write=False))
        required_scope = "mcp:read" if action in {"list", "search"} else ("mcp:admin" if manager == "apt" else "mcp:exec")

        if manager == "apt":
            if action == "list":
                argv = ["apt", "list", "--installed"]
            elif action == "search":
                if not pkg_list:
                    raise ToolError("packages required for apt search.")
                argv = ["apt-cache", "search", *pkg_list]
            elif action == "update":
                argv = ["sudo", "-n", "apt-get", "update"] if policy.is_elevation_active() else ["apt-get", "update"]
            else:
                if not pkg_list:
                    raise ToolError("packages required for apt install.")
                base = ["apt-get", "install", "-y", *pkg_list]
                argv = ["sudo", "-n", *base] if policy.is_elevation_active() else base
        elif manager == "pip":
            if action == "list":
                argv = ["python3", "-m", "pip", "list"]
            elif action == "search":
                if not pkg_list:
                    raise ToolError("packages required for pip show/search.")
                argv = ["python3", "-m", "pip", "show", *pkg_list]
            elif action == "update":
                if not pkg_list:
                    raise ToolError("packages required for pip update.")
                argv = ["python3", "-m", "pip", "install", "--upgrade", *pkg_list]
            else:
                if not pkg_list:
                    raise ToolError("packages required for pip install.")
                argv = ["python3", "-m", "pip", "install", *pkg_list]
        else:  # npm
            if action == "list":
                argv = ["npm", "list", "--depth=0"]
            elif action == "search":
                if not pkg_list:
                    raise ToolError("packages required for npm search.")
                argv = ["npm", "search", *pkg_list]
            elif action == "update":
                argv = ["npm", "update", *pkg_list]
            else:
                argv = ["npm", "install", *pkg_list]

        return await _run_audited(
            "manage_packages",
            {"manager": manager, "action": action, "packages": pkg_list},
            required_scope,
            f"{manager}:{action}",
            argv,
            timeout=120.0,
            cwd=resolved_cwd,
            ctx=ctx,
        )

    @mcp.tool()
    async def docker_control(
        action: str,
        target: str = "",
        cwd: str = ".",
        ctx: Context | None = None,
    ) -> str:
        """Inspect or manage Docker containers/images/compose (read: mcp:read; mutate: mcp:exec)."""
        if action not in {"ps", "images", "logs", "up", "down", "build", "restart"}:
            raise ToolError("action must be one of: ps, images, logs, up, down, build, restart.")
        if target and not _SAFE_NAME_RE.match(target):
            raise ToolError("Invalid target name.")
        resolved_cwd = str(jail.resolve(cwd, must_exist=True, write=False))
        required_scope = "mcp:read" if action in {"ps", "images", "logs"} else "mcp:exec"

        if action == "ps":
            argv = ["docker", "ps", "-a"]
        elif action == "images":
            argv = ["docker", "images"]
        elif action == "logs":
            if not target:
                raise ToolError("target container name required for logs.")
            argv = ["docker", "logs", "--tail", "200", target]
        elif action == "up":
            argv = ["docker", "compose", "up", "-d"]
        elif action == "down":
            argv = ["docker", "compose", "down"]
        elif action == "build":
            argv = ["docker", "compose", "build"]
        else:
            if not target:
                raise ToolError("target container name required for restart.")
            argv = ["docker", "restart", target]

        return await _run_audited(
            "docker_control",
            {"action": action, "target": target, "cwd": cwd},
            required_scope,
            f"docker:{action}",
            argv,
            timeout=120.0,
            cwd=resolved_cwd,
            ctx=ctx,
        )

    @mcp.tool()
    async def pm2_control(
        action: str,
        target: str = "",
        ctx: Context | None = None,
    ) -> str:
        """Inspect or manage PM2 processes (read: mcp:read; mutate: mcp:exec)."""
        if action not in {"status", "list", "logs", "restart", "stop", "start"}:
            raise ToolError("action must be one of: status, list, logs, restart, stop, start.")
        if target and not _SAFE_NAME_RE.match(target):
            raise ToolError("Invalid target name.")
        required_scope = "mcp:read" if action in {"status", "list", "logs"} else "mcp:exec"

        if action in {"status", "list"}:
            argv = ["pm2", action]
        elif action == "logs":
            argv = ["pm2", "logs", "--nostream", "--lines", "100"] + ([target] if target else [])
        else:
            if not target:
                raise ToolError(f"target process name required for pm2 {action}.")
            argv = ["pm2", action, target]

        return await _run_audited(
            "pm2_control",
            {"action": action, "target": target},
            required_scope,
            f"pm2:{action}",
            argv,
            ctx=ctx,
        )

    @mcp.tool()
    async def git_control(
        action: str,
        cwd: str = ".",
        target: str = "",
        message: str = "",
        paths: list[str] | None = None,
        ctx: Context | None = None,
    ) -> str:
        """Run scoped git operations inside ALLOWED_ROOTS (read: mcp:read; mutate: mcp:write)."""
        read_actions = {"status", "diff", "log", "branch"}
        write_actions = {"checkout", "add", "commit", "pull", "push"}
        if action not in (read_actions | write_actions):
            raise ToolError(f"Unsupported git action: {action}")

        is_write = action in write_actions
        resolved_cwd = str(jail.resolve(cwd, must_exist=True, write=is_write))
        required_scope = "mcp:write" if is_write else "mcp:read"

        for p in paths or []:
            if not p or p.startswith("-") or "\x00" in p:
                raise ToolError(f"Invalid path argument for git: {p}")
        if target and (target.startswith("-") or not _SAFE_NAME_RE.match(target)):
            raise ToolError(f"Invalid git target/branch/remote: {target}")

        if action == "status":
            argv = ["git", "status", "--short", "--branch"]
        elif action == "diff":
            argv = ["git", "diff", "--"] + (paths or []) if paths else ["git", "diff"]
        elif action == "log":
            argv = ["git", "log", "-n", "20", "--oneline"]
        elif action == "branch":
            argv = ["git", "branch", "-a"]
        elif action == "checkout":
            if not target:
                raise ToolError("target branch required for git checkout.")
            argv = ["git", "checkout", target]
        elif action == "add":
            add_paths = paths or ["."]
            argv = ["git", "add", "--", *add_paths]
        elif action == "commit":
            if not message.strip():
                raise ToolError("message is required for git commit.")
            argv = ["git", "commit", "-m", message.strip()]
        elif action == "pull":
            argv = ["git", "pull", "--ff-only"] + ([target] if target else [])
        else:  # push
            argv = ["git", "push"] + ([target] if target else [])

        return await _run_audited(
            "git_control",
            {"action": action, "cwd": cwd, "target": target, "paths": paths or []},
            required_scope,
            f"git:{action}",
            argv,
            timeout=60.0,
            cwd=resolved_cwd,
            ctx=ctx,
        )

    @mcp.tool()
    async def http_request(
        url: str,
        method: str = "GET",
        body: str | None = None,
        headers: dict[str, str] | None = None,
        ctx: Context | None = None,
    ) -> str:
        """Send an HTTP request strictly to localhost/127.0.0.1 for local API testing (requires mcp:read)."""
        started = time.monotonic()
        client_id, subject = get_auth_identity()
        session_id = _session_id_from_ctx(ctx)
        args = {"url": url, "method": method}

        try:
            require_scopes("mcp:read")
            parsed = urlparse(url)
            if parsed.scheme not in {"http", "https"}:
                raise ValueError("Only http:// and https:// schemes are allowed.")
            if parsed.hostname not in _LOOPBACK_HOSTS:
                raise PermissionError("http_request is restricted to loopback hosts (127.0.0.1, localhost, ::1).")

            upper_method = method.upper()
            if upper_method not in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"}:
                raise ValueError(f"Unsupported HTTP method: {method}")

            async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as client:
                resp = await client.request(
                    upper_method,
                    url,
                    content=body.encode("utf-8") if body is not None else None,
                    headers=headers or {},
                )

            text_body, _ = truncate_output(resp.content, settings.max_output_bytes)
            result = f"status: {resp.status_code}\nheaders: {dict(resp.headers)}\n--- body ---\n{text_body}"
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="http_request",
                arguments=args,
                decision="ALLOW",
                exit_code=0,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            return wrap_untrusted_output(f"http:{parsed.netloc}{parsed.path}", result)
        except Exception as exc:
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="http_request",
                arguments=args,
                decision="DENY",
                reason=str(exc),
                exit_code=1,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            raise ToolError(str(exc)) from exc

