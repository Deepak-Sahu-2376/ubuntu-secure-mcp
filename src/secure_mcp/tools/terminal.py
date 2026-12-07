"""Managed PTY shell sessions and background process manager tools."""

from __future__ import annotations

import asyncio
import fcntl
import os
import pty
import re
import secrets
import shutil
import signal
import time
from collections import deque
from dataclasses import dataclass, field

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from secure_mcp.audit import AuditLogger
from secure_mcp.auth.token_verifier import get_auth_identity, require_scopes
from secure_mcp.config import Settings
from secure_mcp.security.command_policy import (
    CommandPolicy,
    CommandPolicyError,
    check_catastrophic_command,
    scrub_environment,
    truncate_output,
)
from secure_mcp.security.path_jail import PathJail
from secure_mcp.security.sanitizer import wrap_untrusted_output
from secure_mcp.tools.files import _session_id_from_ctx

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


@dataclass(slots=True)
class _PtySession:
    session_id: str
    pid: int
    master_fd: int
    cwd: str
    created_at: float = field(default_factory=time.time)
    last_used_at: float = field(default_factory=time.time)


@dataclass(slots=True)
class _BgProcess:
    proc_id: str
    command: str
    cwd: str
    proc: asyncio.subprocess.Process
    started_at: float
    logs: deque[str] = field(default_factory=lambda: deque(maxlen=1000))
    reader_task: asyncio.Task[None] | None = None


class TerminalAndProcessManager:
    """Manages lifecycle and cleanup of PTY shells and background process groups."""

    def __init__(self, *, max_shells: int = 8, max_bg_processes: int = 8) -> None:
        self.max_shells = max_shells
        self.max_bg_processes = max_bg_processes
        self.shells: dict[str, _PtySession] = {}
        self.processes: dict[str, _BgProcess] = {}

    def _read_available(self, master_fd: int, max_bytes: int = 65536) -> bytes:
        chunks: list[bytes] = []
        total = 0
        while total < max_bytes:
            try:
                data = os.read(master_fd, 4096)
                if not data:
                    break
                chunks.append(data)
                total += len(data)
            except BlockingIOError:
                break
            except OSError:
                break
        return b"".join(chunks)

    def close_shell(self, shell_id: str) -> None:
        sess = self.shells.pop(shell_id, None)
        if sess is None:
            return
        try:
            os.close(sess.master_fd)
        except OSError:
            pass
        try:
            os.killpg(sess.pid, signal.SIGTERM)
        except OSError:
            pass
        try:
            os.waitpid(sess.pid, os.WNOHANG)
        except ChildProcessError:
            pass

    async def stop_process(self, proc_id: str) -> int | None:
        rec = self.processes.get(proc_id)
        if rec is None:
            raise KeyError(f"Unknown process id: {proc_id}")
        if rec.proc.returncode is None:
            try:
                os.killpg(os.getpgid(rec.proc.pid), signal.SIGTERM)
            except OSError:
                rec.proc.terminate()
            try:
                await asyncio.wait_for(rec.proc.wait(), timeout=3.0)
            except asyncio.TimeoutError:
                try:
                    os.killpg(os.getpgid(rec.proc.pid), signal.SIGKILL)
                except OSError:
                    rec.proc.kill()
                await rec.proc.wait()
        if rec.reader_task and not rec.reader_task.done():
            rec.reader_task.cancel()
        return rec.proc.returncode

    async def shutdown_all(self) -> None:
        for sid in list(self.shells.keys()):
            self.close_shell(sid)
        for pid in list(self.processes.keys()):
            try:
                await self.stop_process(pid)
            except Exception:
                pass
        self.processes.clear()


def register_terminal_tools(
    mcp: MCPServer,
    *,
    settings: Settings,
    jail: PathJail,
    policy: CommandPolicy,
    audit: AuditLogger,
    manager: TerminalAndProcessManager,
) -> None:
    """Register PTY shell and background process management tools."""

    @mcp.tool()
    async def shell_open(cwd: str = ".", ctx: Context | None = None) -> str:
        """Open a persistent stateful bash PTY shell session (requires mcp:admin)."""
        started = time.monotonic()
        client_id, subject = get_auth_identity()
        session_id = _session_id_from_ctx(ctx)
        args = {"cwd": cwd}

        try:
            require_scopes("mcp:admin")
            if len(manager.shells) >= manager.max_shells:
                raise RuntimeError(f"Maximum open shell sessions ({manager.max_shells}) reached.")
            resolved_cwd = jail.resolve(cwd, must_exist=True, write=False)
            if not resolved_cwd.is_dir():
                raise NotADirectoryError(f"cwd is not a directory: {cwd}")

            master_fd, slave_fd = pty.openpty()
            shell_argv: list[str] = ["/bin/bash", "--norc", "--noprofile", "-i"]
            bwrap_bin = shutil.which("bwrap")
            if bwrap_bin:
                bwrap_cmd: list[str] = [
                    bwrap_bin,
                    "--ro-bind", "/usr", "/usr",
                    "--ro-bind", "/bin", "/bin",
                    "--ro-bind", "/lib", "/lib",
                    "--ro-bind-try", "/lib64", "/lib64",
                    "--ro-bind", "/etc", "/etc",
                    "--tmpfs", "/tmp",
                    "--dev", "/dev",
                    "--proc", "/proc",
                ]
                for root in jail.roots:
                    bwrap_cmd.extend(["--bind", str(root), str(root)])
                for ro_root in jail.read_only_roots:
                    bwrap_cmd.extend(["--ro-bind", str(ro_root), str(ro_root)])
                bwrap_cmd.extend(["--chdir", str(resolved_cwd), "--", "/bin/bash", "--norc", "--noprofile", "-i"])
                shell_argv = bwrap_cmd

            proc = await asyncio.create_subprocess_exec(
                *shell_argv,
                stdin=slave_fd,
                stdout=slave_fd,
                stderr=slave_fd,
                cwd=str(resolved_cwd),
                env=scrub_environment({"PS1": "", "TERM": "xterm-256color"}),
                start_new_session=True,
            )
            pid = proc.pid
            os.close(slave_fd)
            flags = fcntl.fcntl(master_fd, fcntl.F_GETFL)
            fcntl.fcntl(master_fd, fcntl.F_SETFL, flags | os.O_NONBLOCK)

            shell_id = f"sh_{secrets.token_hex(6)}"
            manager.shells[shell_id] = _PtySession(
                session_id=shell_id,
                pid=pid,
                master_fd=master_fd,
                cwd=str(resolved_cwd),
            )
            await asyncio.sleep(0.15)
            # Clear initial bash prompt noise and disable echo for cleaner output
            manager._read_available(master_fd)
            os.write(master_fd, b"stty -echo\n")
            await asyncio.sleep(0.05)
            manager._read_available(master_fd)

            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="shell_open",
                arguments=args,
                decision="ALLOW",
                exit_code=0,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            return f"Opened shell session '{shell_id}' in {resolved_cwd}"
        except Exception as exc:
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="shell_open",
                arguments=args,
                decision="DENY",
                reason=str(exc),
                exit_code=1,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            raise ToolError(str(exc)) from exc

    @mcp.tool()
    async def shell_exec(
        shell_id: str,
        command: str,
        timeout_seconds: int = 30,
        ctx: Context | None = None,
    ) -> str:
        """Execute a command in an open PTY shell session (requires mcp:exec)."""
        started = time.monotonic()
        client_id, subject = get_auth_identity()
        session_id = _session_id_from_ctx(ctx)
        clamped_timeout = policy.clamp_timeout(timeout_seconds)
        args = {"shell_id": shell_id, "command": command, "timeout_seconds": clamped_timeout}

        try:
            require_scopes("mcp:admin")
            sess = manager.shells.get(shell_id)
            if sess is None:
                raise KeyError(f"Unknown shell session: {shell_id}")
            err = check_catastrophic_command(command, policy)
            if err is not None:
                raise CommandPolicyError(err)

            sess.last_used_at = time.time()
            manager._read_available(sess.master_fd)

            marker = f"__MCP_DONE_{secrets.token_hex(6)}__"
            payload = f"{command}\nprintf '\\n{marker}:%d\\n' $?\n".encode("utf-8")
            os.write(sess.master_fd, payload)

            buf = bytearray()
            deadline = time.monotonic() + float(clamped_timeout)
            marker_re = re.compile(rf"{marker}:(\d+)")
            exit_code: int | None = None

            while time.monotonic() < deadline:
                chunk = manager._read_available(sess.master_fd)
                if chunk:
                    buf.extend(chunk)
                    text_so_far = buf.decode("utf-8", errors="replace")
                    m = marker_re.search(text_so_far)
                    if m:
                        exit_code = int(m.group(1))
                        clean_text = text_so_far[: m.start()].strip("\r\n")
                        clean_text = _ANSI_ESCAPE_RE.sub("", clean_text)
                        truncated_text, _ = truncate_output(clean_text.encode("utf-8"), settings.max_output_bytes)
                        wrapped = wrap_untrusted_output(
                            f"pty:{shell_id}",
                            f"exit_code: {exit_code}\n{truncated_text}",
                        )
                        audit.log_tool_event(
                            session_id=session_id,
                            client_id=client_id,
                            subject=subject,
                            tool_name="shell_exec",
                            arguments=args,
                            decision="ALLOW",
                            exit_code=exit_code,
                            latency_ms=(time.monotonic() - started) * 1000,
                        )
                        return wrapped
                await asyncio.sleep(0.05)

            partial, _ = truncate_output(bytes(buf), settings.max_output_bytes)
            wrapped_partial = wrap_untrusted_output(
                f"pty:{shell_id}:partial",
                f"Command still running after {clamped_timeout}s (use shell_send_input / shell_read_output):\n{partial}",
            )
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="shell_exec",
                arguments=args,
                decision="ALLOW",
                reason="timeout_partial_output",
                exit_code=None,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            return wrapped_partial
        except Exception as exc:
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="shell_exec",
                arguments=args,
                decision="DENY",
                reason=str(exc),
                exit_code=1,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            raise ToolError(str(exc)) from exc

    @mcp.tool()
    async def shell_send_input(shell_id: str, text: str, ctx: Context | None = None) -> str:
        """Send raw input (e.g. prompt response or Ctrl+C) to an open PTY shell (requires mcp:exec)."""
        started = time.monotonic()
        client_id, subject = get_auth_identity()
        session_id = _session_id_from_ctx(ctx)
        args = {"shell_id": shell_id, "text_len": len(text)}

        try:
            require_scopes("mcp:admin")
            sess = manager.shells.get(shell_id)
            if sess is None:
                raise KeyError(f"Unknown shell session: {shell_id}")
            sess.last_used_at = time.time()
            os.write(sess.master_fd, text.encode("utf-8"))
            await asyncio.sleep(0.2)
            out_bytes = manager._read_available(sess.master_fd)
            out_text, _ = truncate_output(out_bytes, settings.max_output_bytes)
            out_text = _ANSI_ESCAPE_RE.sub("", out_text)
            wrapped = wrap_untrusted_output(f"pty:{shell_id}", out_text)
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="shell_send_input",
                arguments=args,
                decision="ALLOW",
                exit_code=0,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            return wrapped
        except Exception as exc:
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="shell_send_input",
                arguments=args,
                decision="DENY",
                reason=str(exc),
                exit_code=1,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            raise ToolError(str(exc)) from exc

    @mcp.tool()
    async def shell_read_output(shell_id: str, wait_ms: int = 200, ctx: Context | None = None) -> str:
        """Read pending output from an open PTY shell session (requires mcp:exec)."""
        started = time.monotonic()
        client_id, subject = get_auth_identity()
        session_id = _session_id_from_ctx(ctx)
        args = {"shell_id": shell_id, "wait_ms": wait_ms}

        try:
            require_scopes("mcp:admin")
            sess = manager.shells.get(shell_id)
            if sess is None:
                raise KeyError(f"Unknown shell session: {shell_id}")
            await asyncio.sleep(min(max(wait_ms, 0), 5000) / 1000.0)
            out_bytes = manager._read_available(sess.master_fd)
            out_text, _ = truncate_output(out_bytes, settings.max_output_bytes)
            out_text = _ANSI_ESCAPE_RE.sub("", out_text)
            wrapped = wrap_untrusted_output(f"pty:{shell_id}", out_text)
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="shell_read_output",
                arguments=args,
                decision="ALLOW",
                exit_code=0,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            return wrapped
        except Exception as exc:
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="shell_read_output",
                arguments=args,
                decision="DENY",
                reason=str(exc),
                exit_code=1,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            raise ToolError(str(exc)) from exc

    @mcp.tool()
    async def shell_close(shell_id: str, ctx: Context | None = None) -> str:
        """Close and terminate an open PTY shell session (requires mcp:exec)."""
        started = time.monotonic()
        client_id, subject = get_auth_identity()
        session_id = _session_id_from_ctx(ctx)
        args = {"shell_id": shell_id}

        try:
            require_scopes("mcp:admin")
            if shell_id not in manager.shells:
                raise KeyError(f"Unknown shell session: {shell_id}")
            manager.close_shell(shell_id)
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="shell_close",
                arguments=args,
                decision="ALLOW",
                exit_code=0,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            return f"Closed shell session '{shell_id}'."
        except Exception as exc:
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="shell_close",
                arguments=args,
                decision="DENY",
                reason=str(exc),
                exit_code=1,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            raise ToolError(str(exc)) from exc

    @mcp.tool()
    async def start_background_process(
        command: str,
        cwd: str = ".",
        ctx: Context | None = None,
    ) -> str:
        """Start a long-running background process (dev server, watcher) in ALLOWED_ROOTS (requires mcp:exec)."""
        started = time.monotonic()
        client_id, subject = get_auth_identity()
        session_id = _session_id_from_ctx(ctx)
        args = {"command": command, "cwd": cwd}

        try:
            require_scopes("mcp:exec")
            active_count = sum(1 for p in manager.processes.values() if p.proc.returncode is None)
            if active_count >= manager.max_bg_processes:
                raise RuntimeError(f"Maximum active background processes ({manager.max_bg_processes}) reached.")

            resolved_cwd = jail.resolve(cwd, must_exist=True, write=False)
            if not resolved_cwd.is_dir():
                raise NotADirectoryError(f"cwd is not a directory: {cwd}")

            err = check_catastrophic_command(command, policy)
            if err is not None:
                raise CommandPolicyError(err)

            proc = await asyncio.create_subprocess_exec(
                "/bin/bash",
                "-c",
                command,
                cwd=str(resolved_cwd),
                env=scrub_environment(),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
                start_new_session=True,
            )
            proc_id = f"bg_{secrets.token_hex(6)}"
            rec = _BgProcess(
                proc_id=proc_id,
                command=command,
                cwd=str(resolved_cwd),
                proc=proc,
                started_at=time.time(),
            )

            async def _drain() -> None:
                assert proc.stdout is not None
                while True:
                    line = await proc.stdout.readline()
                    if not line:
                        break
                    rec.logs.append(line.decode("utf-8", errors="replace").rstrip("\n"))

            rec.reader_task = asyncio.create_task(_drain())
            manager.processes[proc_id] = rec

            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="start_background_process",
                arguments=args,
                decision="ALLOW",
                exit_code=0,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            return f"Started background process '{proc_id}' (pid={proc.pid}) in {resolved_cwd}"
        except Exception as exc:
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="start_background_process",
                arguments=args,
                decision="DENY",
                reason=str(exc),
                exit_code=1,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            raise ToolError(str(exc)) from exc

    @mcp.tool()
    async def list_processes(ctx: Context | None = None) -> str:
        """List managed background processes (requires mcp:read)."""
        started = time.monotonic()
        client_id, subject = get_auth_identity()
        session_id = _session_id_from_ctx(ctx)

        try:
            require_scopes("mcp:read")
            if not manager.processes:
                return "No managed background processes."
            now = time.time()
            lines = []
            for rec in manager.processes.values():
                status = "running" if rec.proc.returncode is None else f"exited({rec.proc.returncode})"
                uptime = round(now - rec.started_at, 1)
                lines.append(f"{rec.proc_id} | pid={rec.proc.pid} | {status} | uptime={uptime}s | cwd={rec.cwd} | cmd={rec.command}")
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="list_processes",
                arguments={},
                decision="ALLOW",
                exit_code=0,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            return wrap_untrusted_output("bg_processes", "\n".join(lines))
        except Exception as exc:
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="list_processes",
                arguments={},
                decision="DENY",
                reason=str(exc),
                exit_code=1,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            raise ToolError(str(exc)) from exc

    @mcp.tool()
    async def read_process_logs(
        proc_id: str,
        tail_lines: int = 100,
        ctx: Context | None = None,
    ) -> str:
        """Read recent combined stdout/stderr logs of a managed background process (requires mcp:read)."""
        started = time.monotonic()
        client_id, subject = get_auth_identity()
        session_id = _session_id_from_ctx(ctx)
        args = {"proc_id": proc_id, "tail_lines": tail_lines}

        try:
            require_scopes("mcp:read")
            rec = manager.processes.get(proc_id)
            if rec is None:
                raise KeyError(f"Unknown process id: {proc_id}")
            n = min(max(tail_lines, 1), 1000)
            text = "\n".join(list(rec.logs)[-n:]) or "(no output yet)"
            truncated, _ = truncate_output(text.encode("utf-8"), settings.max_output_bytes)
            wrapped = wrap_untrusted_output(f"bg:{proc_id}", truncated)
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="read_process_logs",
                arguments=args,
                decision="ALLOW",
                exit_code=0,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            return wrapped
        except Exception as exc:
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="read_process_logs",
                arguments=args,
                decision="DENY",
                reason=str(exc),
                exit_code=1,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            raise ToolError(str(exc)) from exc

    @mcp.tool()
    async def stop_process(proc_id: str, ctx: Context | None = None) -> str:
        """Stop a managed background process group (requires mcp:exec)."""
        started = time.monotonic()
        client_id, subject = get_auth_identity()
        session_id = _session_id_from_ctx(ctx)
        args = {"proc_id": proc_id}

        try:
            require_scopes("mcp:exec")
            rc = await manager.stop_process(proc_id)
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="stop_process",
                arguments=args,
                decision="ALLOW",
                exit_code=0,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            return f"Stopped process '{proc_id}' (exit_code={rc})."
        except Exception as exc:
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="stop_process",
                arguments=args,
                decision="DENY",
                reason=str(exc),
                exit_code=1,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            raise ToolError(str(exc)) from exc
