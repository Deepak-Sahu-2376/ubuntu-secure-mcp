"""Desktop GUI inspection tools (Wayland/X11 screenshots and clipboard)."""

from __future__ import annotations

import asyncio
import os
import shutil
import time

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from secure_mcp.audit import AuditLogger
from secure_mcp.auth.token_verifier import get_auth_identity, require_scopes
from secure_mcp.config import Settings
from secure_mcp.rate_limit import ConcurrencyLimiter
from secure_mcp.security.command_policy import scrub_environment, truncate_output
from secure_mcp.security.path_jail import PathJail
from secure_mcp.security.sanitizer import wrap_untrusted_output
from secure_mcp.tools.files import _session_id_from_ctx


def _gui_env() -> dict[str, str]:
    extra: dict[str, str] = {}
    for var in ("DISPLAY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"):
        val = os.environ.get(var)
        if val:
            extra[var] = val
    return scrub_environment(extra)


def register_desktop_tools(
    mcp: MCPServer,
    *,
    settings: Settings,
    jail: PathJail,
    audit: AuditLogger,
    concurrency: ConcurrencyLimiter,
) -> None:
    """Register Wayland/X11 screenshot and clipboard tools."""

    @mcp.tool()
    async def take_screenshot(output_path: str, ctx: Context | None = None) -> str:
        """Capture a desktop screenshot into ALLOWED_ROOTS using grim (Wayland) or scrot (X11) (requires mcp:read)."""
        started = time.monotonic()
        client_id, subject = get_auth_identity()
        session_id = _session_id_from_ctx(ctx)
        args = {"output_path": output_path}

        try:
            require_scopes("mcp:read")
            resolved = jail.resolve(output_path, must_exist=False, write=True)
            resolved.parent.mkdir(parents=True, exist_ok=True)

            env = _gui_env()
            if "WAYLAND_DISPLAY" in env and shutil.which("grim"):
                argv = ["grim", str(resolved)]
            elif "DISPLAY" in env and shutil.which("scrot"):
                argv = ["scrot", "-o", str(resolved)]
            elif "DISPLAY" in env and shutil.which("import"):
                argv = ["import", "-window", "root", str(resolved)]
            else:
                raise RuntimeError("No active Wayland/X11 display or screenshot tool (grim/scrot/import) found.")

            async with concurrency.semaphore:
                proc = await asyncio.create_subprocess_exec(
                    *argv,
                    env=env,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                _, err_b = await asyncio.wait_for(proc.communicate(), timeout=10.0)
                if proc.returncode != 0:
                    raise RuntimeError(err_b.decode("utf-8", errors="replace") or "Screenshot failed.")

            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="take_screenshot",
                arguments=args,
                decision="ALLOW",
                exit_code=0,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            return f"Saved screenshot to {resolved}"
        except Exception as exc:
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="take_screenshot",
                arguments=args,
                decision="DENY",
                reason=str(exc),
                exit_code=1,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            raise ToolError(str(exc)) from exc

    @mcp.tool()
    async def clipboard_get(ctx: Context | None = None) -> str:
        """Read current Wayland/X11 clipboard contents (secret-redacted, requires mcp:read)."""
        started = time.monotonic()
        client_id, subject = get_auth_identity()
        session_id = _session_id_from_ctx(ctx)

        try:
            require_scopes("mcp:read")
            env = _gui_env()
            if "WAYLAND_DISPLAY" in env and shutil.which("wl-paste"):
                argv = ["wl-paste", "--no-newline"]
            elif "DISPLAY" in env and shutil.which("xclip"):
                argv = ["xclip", "-o", "-selection", "clipboard"]
            else:
                raise RuntimeError("No active display or clipboard tool (wl-paste/xclip) found.")

            async with concurrency.semaphore:
                proc = await asyncio.create_subprocess_exec(
                    *argv,
                    env=env,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                out_b, err_b = await asyncio.wait_for(proc.communicate(), timeout=5.0)
                if proc.returncode != 0:
                    raise RuntimeError(err_b.decode("utf-8", errors="replace") or "clipboard_get failed.")

            text, _ = truncate_output(out_b, settings.max_output_bytes)
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="clipboard_get",
                arguments={},
                decision="ALLOW",
                exit_code=0,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            return wrap_untrusted_output("clipboard", text)
        except Exception as exc:
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="clipboard_get",
                arguments={},
                decision="DENY",
                reason=str(exc),
                exit_code=1,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            raise ToolError(str(exc)) from exc

    @mcp.tool()
    async def clipboard_set(text: str, ctx: Context | None = None) -> str:
        """Write text (<=64 KB) to Wayland/X11 clipboard (requires mcp:write)."""
        started = time.monotonic()
        client_id, subject = get_auth_identity()
        session_id = _session_id_from_ctx(ctx)
        raw = text.encode("utf-8")
        args = {"bytes": len(raw)}

        try:
            require_scopes("mcp:write")
            if len(raw) > settings.max_output_bytes:
                raise ValueError(f"Clipboard payload exceeds {settings.max_output_bytes} bytes.")
            env = _gui_env()
            if "WAYLAND_DISPLAY" in env and shutil.which("wl-copy"):
                argv = ["wl-copy"]
            elif "DISPLAY" in env and shutil.which("xclip"):
                argv = ["xclip", "-i", "-selection", "clipboard"]
            else:
                raise RuntimeError("No active display or clipboard tool (wl-copy/xclip) found.")

            async with concurrency.semaphore:
                proc = await asyncio.create_subprocess_exec(
                    *argv,
                    env=env,
                    stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                _, err_b = await asyncio.wait_for(proc.communicate(input=raw), timeout=5.0)
                if proc.returncode != 0:
                    raise RuntimeError(err_b.decode("utf-8", errors="replace") or "clipboard_set failed.")

            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="clipboard_set",
                arguments=args,
                decision="ALLOW",
                exit_code=0,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            return f"Copied {len(raw)} bytes to clipboard."
        except Exception as exc:
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="clipboard_set",
                arguments=args,
                decision="DENY",
                reason=str(exc),
                exit_code=1,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            raise ToolError(str(exc)) from exc

