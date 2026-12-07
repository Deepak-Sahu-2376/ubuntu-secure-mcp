"""Guarded command execution MCP tool."""

from __future__ import annotations

import asyncio
import os
import signal
import time

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from secure_mcp.audit import AuditLogger
from secure_mcp.auth.token_verifier import get_auth_identity, require_scopes
from secure_mcp.auth.totp import verify_totp_code
from secure_mcp.config import Settings
from secure_mcp.rate_limit import ConcurrencyLimiter, SlidingWindowRateLimiter
from secure_mcp.security.command_policy import (
    CommandPolicy,
    CommandPolicyError,
    scrub_environment,
    truncate_output,
)
from secure_mcp.security.path_jail import PathJail
from secure_mcp.security.sanitizer import wrap_untrusted_output
from secure_mcp.tools.files import _session_id_from_ctx


def register_exec_tools(
    mcp: MCPServer,
    *,
    settings: Settings,
    jail: PathJail,
    policy: CommandPolicy,
    audit: AuditLogger,
    concurrency: ConcurrencyLimiter,
    auth_limiter: SlidingWindowRateLimiter | None = None,
) -> None:
    """Register the guarded command runner tool onto the MCPServer instance."""

    @mcp.tool()
    async def run_command(
        command: str,
        cwd: str = ".",
        timeout_seconds: int | None = None,
        ctx: Context | None = None,
    ) -> str:
        """Execute an allowlisted command inside ALLOWED_ROOTS without shell=True (requires mcp:exec)."""
        started = time.monotonic()
        client_id, subject = get_auth_identity()
        session_id = _session_id_from_ctx(ctx)
        clamped_timeout = policy.clamp_timeout(timeout_seconds)
        args = {"command": command, "cwd": cwd, "timeout_seconds": clamped_timeout}

        try:
            require_scopes("mcp:exec")
            resolved_cwd = jail.resolve(cwd, must_exist=True)
            if not resolved_cwd.is_dir():
                raise NotADirectoryError(f"cwd is not a directory: {cwd}")

            decision = policy.evaluate(command)
            if not decision.allowed:
                raise CommandPolicyError(decision.reason)

            async with concurrency.semaphore:
                proc = await asyncio.create_subprocess_exec(
                    *decision.argv,
                    cwd=str(resolved_cwd),
                    env=scrub_environment(),
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    start_new_session=True,
                )
                try:
                    stdout_bytes, stderr_bytes = await asyncio.wait_for(
                        proc.communicate(),
                        timeout=float(clamped_timeout),
                    )
                except asyncio.TimeoutError:
                    try:
                        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                    except OSError:
                        proc.kill()
                    await proc.wait()
                    raise TimeoutError(f"Command timed out after {clamped_timeout}s.")

            stdout_text, _ = truncate_output(stdout_bytes, settings.max_output_bytes)
            stderr_text, _ = truncate_output(stderr_bytes, settings.max_output_bytes)

            combined = (
                f"exit_code: {proc.returncode}\n"
                f"--- stdout ---\n{stdout_text}\n"
                f"--- stderr ---\n{stderr_text}"
            )
            wrapped = wrap_untrusted_output(f"cmd:{decision.argv[0]}", combined)

            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="run_command",
                arguments=args,
                decision="ALLOW",
                reason=decision.reason,
                exit_code=proc.returncode,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            return wrapped
        except Exception as exc:
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="run_command",
                arguments=args,
                decision="DENY",
                reason=str(exc),
                exit_code=1,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            raise ToolError(str(exc)) from exc

    @mcp.tool()
    async def request_elevation(
        totp_code: str,
        duration_minutes: int = 10,
        ctx: Context | None = None,
    ) -> str:
        """Unlock time-boxed sudo elevation (1-30 min) using a valid 6-digit TOTP code (requires mcp:admin)."""
        started = time.monotonic()
        client_id, subject = get_auth_identity()
        session_id = _session_id_from_ctx(ctx)
        clamped_mins = min(max(duration_minutes, 1), 30)
        args = {"duration_minutes": clamped_mins, "totp_code": "<REDACTED>"}

        try:
            require_scopes("mcp:admin")
            if auth_limiter is not None:
                allowed, retry_after = auth_limiter.allow(f"elevate:{client_id or 'unknown'}")
                if not allowed:
                    raise PermissionError(f"Too many elevation attempts; retry after {retry_after}s.")

            if not verify_totp_code(settings.admin_totp_secret, totp_code):
                raise PermissionError("Invalid TOTP code for elevation.")

            expires_at = int(time.time()) + (clamped_mins * 60)
            settings.allow_elevated_commands = True
            settings.elevation_expires_at = expires_at

            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="request_elevation",
                arguments=args,
                decision="ALLOW",
                reason=f"elevated_until:{expires_at}",
                exit_code=0,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            return f"Time-boxed sudo elevation enabled for {clamped_mins} minute(s) (expires_at={expires_at})."
        except Exception as exc:
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="request_elevation",
                arguments=args,
                decision="DENY",
                reason=str(exc),
                exit_code=1,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            raise ToolError(str(exc)) from exc
