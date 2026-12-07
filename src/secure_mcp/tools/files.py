"""Path-jailed file read, write, list, search, and diff tools."""

from __future__ import annotations

import base64
import difflib
import fnmatch
import hashlib
import mimetypes
import os
import shutil
import stat
import struct
import time
from datetime import datetime, timezone
from pathlib import Path

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from secure_mcp.audit import AuditLogger
from secure_mcp.auth.token_verifier import get_auth_identity, require_scopes
from secure_mcp.config import Settings
from secure_mcp.rate_limit import ConcurrencyLimiter
from secure_mcp.security.path_jail import PathAccessDenied, PathJail
from secure_mcp.security.sanitizer import wrap_untrusted_output


def _session_id_from_ctx(ctx: Context | None) -> str | None:
    if ctx is None:
        return None
    try:
        req = ctx.request_context.request
        if req is not None and hasattr(req, "headers"):
            return req.headers.get("mcp-session-id")
    except Exception:
        pass
    return None


def register_file_tools(
    mcp: MCPServer,
    *,
    settings: Settings,
    jail: PathJail,
    audit: AuditLogger,
    concurrency: ConcurrencyLimiter,
) -> None:
    """Register path-jailed file tools onto the MCPServer instance."""

    @mcp.tool()
    async def read_file(
        path: str,
        start_line: int = 1,
        end_line: int = 200,
        ctx: Context | None = None,
    ) -> str:
        """Read a line range from a file inside ALLOWED_ROOTS (requires mcp:read)."""
        started = time.monotonic()
        client_id, subject = get_auth_identity()
        session_id = _session_id_from_ctx(ctx)
        args = {"path": path, "start_line": start_line, "end_line": end_line}

        try:
            require_scopes("mcp:read")
            if start_line < 1 or end_line < start_line:
                raise ValueError("Invalid line range: start_line >= 1 and end_line >= start_line required.")
            resolved = jail.resolve(path, must_exist=True)
            if not resolved.is_file():
                raise ValueError(f"Path is not a regular file: {path}")

            async with concurrency.semaphore:
                raw_bytes = resolved.read_bytes()

            if len(raw_bytes) > settings.max_output_bytes * 4:
                # Avoid loading huge binaries into memory line-by-line; slice first.
                raw_bytes = raw_bytes[: settings.max_output_bytes * 4]

            lines = raw_bytes.decode("utf-8", errors="replace").splitlines()
            selected = lines[start_line - 1 : end_line]
            content = "\n".join(selected)
            if len(content.encode("utf-8")) > settings.max_output_bytes:
                content = content.encode("utf-8")[: settings.max_output_bytes].decode("utf-8", errors="replace")
                content += f"\n...[TRUNCATED: exceeded {settings.max_output_bytes} bytes]"

            wrapped = wrap_untrusted_output(str(resolved), content)
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="read_file",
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
                tool_name="read_file",
                arguments=args,
                decision="DENY",
                reason=str(exc),
                exit_code=1,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            raise ToolError(str(exc)) from exc

    @mcp.tool()
    async def write_file(
        path: str,
        content: str,
        overwrite: bool = False,
        ctx: Context | None = None,
    ) -> str:
        """Write content to a file inside ALLOWED_ROOTS (requires mcp:write)."""
        started = time.monotonic()
        client_id, subject = get_auth_identity()
        session_id = _session_id_from_ctx(ctx)
        args = {"path": path, "overwrite": overwrite, "content_bytes": len(content.encode("utf-8"))}

        try:
            require_scopes("mcp:write")
            resolved = jail.resolve(path, must_exist=False, write=True)
            if resolved.exists() and not overwrite:
                raise FileExistsError(f"File already exists and overwrite=False: {path}")

            async with concurrency.semaphore:
                resolved.parent.mkdir(parents=True, exist_ok=True)
                # Re-verify parent after mkdir in case of race
                jail.resolve(str(resolved), must_exist=False, write=True)
                resolved.write_text(content, encoding="utf-8")

            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="write_file",
                arguments=args,
                decision="ALLOW",
                exit_code=0,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            return f"Wrote {len(content.encode('utf-8'))} bytes to {resolved}"
        except Exception as exc:
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="write_file",
                arguments=args,
                decision="DENY",
                reason=str(exc),
                exit_code=1,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            raise ToolError(str(exc)) from exc

    @mcp.tool()
    async def list_directory(
        path: str = ".",
        ctx: Context | None = None,
    ) -> str:
        """List directory entries inside ALLOWED_ROOTS (requires mcp:read)."""
        started = time.monotonic()
        client_id, subject = get_auth_identity()
        session_id = _session_id_from_ctx(ctx)
        args = {"path": path}

        try:
            require_scopes("mcp:read")
            resolved = jail.resolve(path, must_exist=True)
            if not resolved.is_dir():
                raise NotADirectoryError(f"Path is not a directory: {path}")

            entries: list[str] = []
            async with concurrency.semaphore:
                for entry in sorted(resolved.iterdir(), key=lambda p: p.name):
                    try:
                        jail.resolve(str(entry), must_exist=True)
                    except PathAccessDenied:
                        continue
                    suffix = "/" if entry.is_dir() else ""
                    entries.append(f"{entry.name}{suffix}")
                    if len(entries) >= 500:
                        entries.append("...[TRUNCATED: max 500 entries]")
                        break

            result = wrap_untrusted_output(str(resolved), "\n".join(entries))
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="list_directory",
                arguments=args,
                decision="ALLOW",
                exit_code=0,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            return result
        except Exception as exc:
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="list_directory",
                arguments=args,
                decision="DENY",
                reason=str(exc),
                exit_code=1,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            raise ToolError(str(exc)) from exc

    @mcp.tool()
    async def search_files(
        pattern: str,
        root_path: str = ".",
        file_glob: str = "*",
        ctx: Context | None = None,
    ) -> str:
        """Search for a substring across files inside ALLOWED_ROOTS (requires mcp:read)."""
        started = time.monotonic()
        client_id, subject = get_auth_identity()
        session_id = _session_id_from_ctx(ctx)
        args = {"pattern": pattern, "root_path": root_path, "file_glob": file_glob}

        try:
            require_scopes("mcp:read")
            if not pattern:
                raise ValueError("Search pattern must be non-empty.")
            resolved_root = jail.resolve(root_path, must_exist=True)
            if not resolved_root.is_dir():
                raise NotADirectoryError(f"root_path is not a directory: {root_path}")

            matches: list[str] = []
            async with concurrency.semaphore:
                for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False):
                    # Prune sensitive directories
                    kept_dirs: list[str] = []
                    for d in sorted(dirnames):
                        try:
                            jail.resolve(os.path.join(dirpath, d), must_exist=True)
                            kept_dirs.append(d)
                        except PathAccessDenied:
                            continue
                    dirnames[:] = kept_dirs

                    for fname in sorted(filenames):
                        if not fnmatch.fnmatch(fname, file_glob):
                            continue
                        fpath = Path(dirpath) / fname
                        try:
                            safe_file = jail.resolve(str(fpath), must_exist=True)
                        except PathAccessDenied:
                            continue
                        if not safe_file.is_file() or safe_file.stat().st_size > 1_048_576:
                            continue
                        try:
                            text = safe_file.read_text(encoding="utf-8", errors="ignore")
                        except OSError:
                            continue
                        for lineno, line in enumerate(text.splitlines(), start=1):
                            if pattern in line:
                                matches.append(f"{safe_file}:{lineno}: {line[:240]}")
                                if len(matches) >= 200:
                                    break
                        if len(matches) >= 200:
                            break
                    if len(matches) >= 200:
                        break

            output = "\n".join(matches) if matches else "No matches found."
            wrapped = wrap_untrusted_output(f"search:{resolved_root}", output)
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="search_files",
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
                tool_name="search_files",
                arguments=args,
                decision="DENY",
                reason=str(exc),
                exit_code=1,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            raise ToolError(str(exc)) from exc

    @mcp.tool()
    async def diff_file(
        path: str,
        new_content: str,
        ctx: Context | None = None,
    ) -> str:
        """Compute a unified diff against an existing file inside ALLOWED_ROOTS (requires mcp:read)."""
        started = time.monotonic()
        client_id, subject = get_auth_identity()
        session_id = _session_id_from_ctx(ctx)
        args = {"path": path, "new_content_bytes": len(new_content.encode("utf-8"))}

        try:
            require_scopes("mcp:read")
            resolved = jail.resolve(path, must_exist=True)
            if not resolved.is_file():
                raise ValueError(f"Path is not a regular file: {path}")

            async with concurrency.semaphore:
                old_lines = resolved.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)

            new_lines = new_content.splitlines(keepends=True)
            diff_text = "".join(
                difflib.unified_diff(
                    old_lines,
                    new_lines,
                    fromfile=f"a/{resolved.name}",
                    tofile=f"b/{resolved.name}",
                )
            )
            if not diff_text:
                diff_text = "(no differences)"
            if len(diff_text.encode("utf-8")) > settings.max_output_bytes:
                diff_text = diff_text.encode("utf-8")[: settings.max_output_bytes].decode("utf-8", errors="replace")
                diff_text += f"\n...[TRUNCATED: exceeded {settings.max_output_bytes} bytes]"

            wrapped = wrap_untrusted_output(f"diff:{resolved}", diff_text)
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="diff_file",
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
                tool_name="diff_file",
                arguments=args,
                decision="DENY",
                reason=str(exc),
                exit_code=1,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            raise ToolError(str(exc)) from exc

    @mcp.tool()
    async def delete_file(
        path: str,
        recursive: bool = False,
        ctx: Context | None = None,
    ) -> str:
        """Delete a file or directory inside ALLOWED_ROOTS (requires mcp:write)."""
        started = time.monotonic()
        client_id, subject = get_auth_identity()
        session_id = _session_id_from_ctx(ctx)
        args = {"path": path, "recursive": recursive}

        try:
            require_scopes("mcp:write")
            resolved = jail.resolve(path, must_exist=True, write=True)
            if resolved in jail.roots:
                raise PathAccessDenied("Cannot delete an allowed root directory.")

            async with concurrency.semaphore:
                if resolved.is_dir():
                    if recursive:
                        shutil.rmtree(resolved)
                        msg = f"Deleted directory recursively: {resolved}"
                    else:
                        resolved.rmdir()
                        msg = f"Deleted empty directory: {resolved}"
                else:
                    resolved.unlink()
                    msg = f"Deleted file: {resolved}"

            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="delete_file",
                arguments=args,
                decision="ALLOW",
                exit_code=0,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            return msg
        except Exception as exc:
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="delete_file",
                arguments=args,
                decision="DENY",
                reason=str(exc),
                exit_code=1,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            raise ToolError(str(exc)) from exc

    @mcp.tool()
    async def create_directory(
        path: str,
        ctx: Context | None = None,
    ) -> str:
        """Create a directory (and parents) inside ALLOWED_ROOTS (requires mcp:write)."""
        started = time.monotonic()
        client_id, subject = get_auth_identity()
        session_id = _session_id_from_ctx(ctx)
        args = {"path": path}

        try:
            require_scopes("mcp:write")
            resolved = jail.resolve(path, must_exist=False, write=True)
            async with concurrency.semaphore:
                resolved.mkdir(parents=True, exist_ok=True)
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="create_directory",
                arguments=args,
                decision="ALLOW",
                exit_code=0,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            return f"Directory ready: {resolved}"
        except Exception as exc:
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="create_directory",
                arguments=args,
                decision="DENY",
                reason=str(exc),
                exit_code=1,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            raise ToolError(str(exc)) from exc

    @mcp.tool()
    async def edit_file(
        path: str,
        old_str: str,
        new_str: str,
        replace_all: bool = False,
        ctx: Context | None = None,
    ) -> str:
        """Surgical search-and-replace inside an existing file in ALLOWED_ROOTS (requires mcp:write)."""
        started = time.monotonic()
        client_id, subject = get_auth_identity()
        session_id = _session_id_from_ctx(ctx)
        args = {"path": path, "replace_all": replace_all, "old_len": len(old_str), "new_len": len(new_str)}

        try:
            require_scopes("mcp:write")
            if not old_str:
                raise ValueError("old_str must be non-empty.")
            resolved = jail.resolve(path, must_exist=True, write=True)
            if not resolved.is_file():
                raise ValueError(f"Path is not a regular file: {path}")

            async with concurrency.semaphore:
                text = resolved.read_text(encoding="utf-8", errors="replace")
                occurrences = text.count(old_str)
                if occurrences == 0:
                    raise ValueError("old_str not found in target file.")
                if occurrences > 1 and not replace_all:
                    raise ValueError(
                        f"old_str matched {occurrences} times; make it unique or pass replace_all=True."
                    )
                updated = text.replace(old_str, new_str) if replace_all else text.replace(old_str, new_str, 1)
                resolved.write_text(updated, encoding="utf-8")

            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="edit_file",
                arguments=args,
                decision="ALLOW",
                exit_code=0,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            count_msg = occurrences if replace_all else 1
            return f"Updated {resolved} ({count_msg} replacement(s))."
        except Exception as exc:
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="edit_file",
                arguments=args,
                decision="DENY",
                reason=str(exc),
                exit_code=1,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            raise ToolError(str(exc)) from exc

    @mcp.tool()
    async def move_file(
        src: str,
        dst: str,
        overwrite: bool = False,
        ctx: Context | None = None,
    ) -> str:
        """Move or rename a file or directory inside ALLOWED_ROOTS (requires mcp:write)."""
        started = time.monotonic()
        client_id, subject = get_auth_identity()
        session_id = _session_id_from_ctx(ctx)
        args = {"src": src, "dst": dst, "overwrite": overwrite}

        try:
            require_scopes("mcp:write")
            resolved_src = jail.resolve(src, must_exist=True, write=True)
            if resolved_src in jail.roots:
                raise PathAccessDenied("Cannot move an allowed root directory.")
            resolved_dst = jail.resolve(dst, must_exist=False, write=True)
            if resolved_dst.exists() and not overwrite:
                raise FileExistsError(f"Destination exists and overwrite=False: {dst}")

            async with concurrency.semaphore:
                resolved_dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(resolved_src), str(resolved_dst))

            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="move_file",
                arguments=args,
                decision="ALLOW",
                exit_code=0,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            return f"Moved {resolved_src} -> {resolved_dst}"
        except Exception as exc:
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="move_file",
                arguments=args,
                decision="DENY",
                reason=str(exc),
                exit_code=1,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            raise ToolError(str(exc)) from exc

    @mcp.tool()
    async def copy_file(
        src: str,
        dst: str,
        overwrite: bool = False,
        ctx: Context | None = None,
    ) -> str:
        """Copy a file or directory inside ALLOWED_ROOTS (requires mcp:write)."""
        started = time.monotonic()
        client_id, subject = get_auth_identity()
        session_id = _session_id_from_ctx(ctx)
        args = {"src": src, "dst": dst, "overwrite": overwrite}

        try:
            require_scopes("mcp:write")
            resolved_src = jail.resolve(src, must_exist=True, write=False)
            resolved_dst = jail.resolve(dst, must_exist=False, write=True)
            if resolved_dst.exists() and not overwrite:
                raise FileExistsError(f"Destination exists and overwrite=False: {dst}")

            async with concurrency.semaphore:
                resolved_dst.parent.mkdir(parents=True, exist_ok=True)
                if resolved_src.is_dir():
                    shutil.copytree(resolved_src, resolved_dst, dirs_exist_ok=overwrite, symlinks=False)
                else:
                    shutil.copy2(resolved_src, resolved_dst)

            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="copy_file",
                arguments=args,
                decision="ALLOW",
                exit_code=0,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            return f"Copied {resolved_src} -> {resolved_dst}"
        except Exception as exc:
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="copy_file",
                arguments=args,
                decision="DENY",
                reason=str(exc),
                exit_code=1,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            raise ToolError(str(exc)) from exc

    @mcp.tool()
    async def chmod_file(
        path: str,
        mode: str,
        ctx: Context | None = None,
    ) -> str:
        """Set octal file permissions (0000..0777, no setuid/setgid) inside ALLOWED_ROOTS (requires mcp:write)."""
        started = time.monotonic()
        client_id, subject = get_auth_identity()
        session_id = _session_id_from_ctx(ctx)
        args = {"path": path, "mode": mode}

        try:
            require_scopes("mcp:write")
            cleaned = mode.strip().lower().removeprefix("0o")
            if not cleaned or not all(c in "01234567" for c in cleaned) or len(cleaned) > 3:
                raise ValueError("mode must be a 1-3 digit octal string (e.g. '755' or '0644').")
            mode_int = int(cleaned, 8)
            if mode_int > 0o777:
                raise ValueError("Special bits (setuid/setgid/sticky) are not permitted.")

            resolved = jail.resolve(path, must_exist=True, write=True)
            async with concurrency.semaphore:
                os.chmod(resolved, mode_int)

            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="chmod_file",
                arguments=args,
                decision="ALLOW",
                exit_code=0,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            return f"Set mode {oct(mode_int)} on {resolved}"
        except Exception as exc:
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="chmod_file",
                arguments=args,
                decision="DENY",
                reason=str(exc),
                exit_code=1,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            raise ToolError(str(exc)) from exc

    @mcp.tool()
    async def stat_file(
        path: str,
        ctx: Context | None = None,
    ) -> str:
        """Inspect file/directory metadata inside ALLOWED_ROOTS (requires mcp:read)."""
        started = time.monotonic()
        client_id, subject = get_auth_identity()
        session_id = _session_id_from_ctx(ctx)
        args = {"path": path}

        try:
            require_scopes("mcp:read")
            resolved = jail.resolve(path, must_exist=True, write=False)
            st = resolved.stat()
            ftype = "directory" if stat.S_ISDIR(st.st_mode) else ("regular_file" if stat.S_ISREG(st.st_mode) else "other")
            info = (
                f"path: {resolved}\n"
                f"type: {ftype}\n"
                f"size_bytes: {st.st_size}\n"
                f"mode: {oct(stat.S_IMODE(st.st_mode))}\n"
                f"uid: {st.st_uid}\n"
                f"gid: {st.st_gid}\n"
                f"modified_utc: {datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat()}"
            )
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="stat_file",
                arguments=args,
                decision="ALLOW",
                exit_code=0,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            return info
        except Exception as exc:
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="stat_file",
                arguments=args,
                decision="DENY",
                reason=str(exc),
                exit_code=1,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            raise ToolError(str(exc)) from exc

    @mcp.tool()
    async def read_binary_info(
        path: str,
        include_base64: bool = False,
        ctx: Context | None = None,
    ) -> str:
        """Inspect binary/image metadata (MIME, magic bytes, PNG/GIF/WebP dimensions, SHA-256) and optional base64 <=256KB (requires mcp:read)."""
        started = time.monotonic()
        client_id, subject = get_auth_identity()
        session_id = _session_id_from_ctx(ctx)
        args = {"path": path, "include_base64": include_base64}

        try:
            require_scopes("mcp:read")
            resolved = jail.resolve(path, must_exist=True, write=False)
            if not resolved.is_file():
                raise ValueError(f"Path is not a regular file: {path}")

            size = resolved.stat().st_size
            mime_type, _ = mimetypes.guess_type(str(resolved))
            header = resolved.read_bytes()[:64] if size <= 262144 else b""
            if not header:
                with resolved.open("rb") as fh:
                    header = fh.read(64)

            sig = "unknown"
            dims = ""
            if header.startswith(b"\x89PNG\r\n\x1a\n") and len(header) >= 24:
                sig = "PNG"
                w, h = struct.unpack(">II", header[16:24])
                dims = f"{w}x{h}"
            elif header.startswith(b"\xff\xd8\xff"):
                sig = "JPEG"
            elif header[:6] in (b"GIF87a", b"GIF89a") and len(header) >= 10:
                sig = "GIF"
                w, h = struct.unpack("<HH", header[6:10])
                dims = f"{w}x{h}"
            elif header[:4] == b"RIFF" and header[8:12] == b"WEBP":
                sig = "WebP"
            elif header.startswith(b"%PDF-"):
                sig = "PDF"
            elif header.startswith(b"\x7fELF"):
                sig = "ELF"
            elif header.startswith(b"PK\x03\x04"):
                sig = "ZIP"

            sha256 = hashlib.sha256()
            with resolved.open("rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    sha256.update(chunk)

            lines = [
                f"path: {resolved}",
                f"size_bytes: {size}",
                f"mime_type: {mime_type or 'application/octet-stream'}",
                f"magic_signature: {sig}",
                f"sha256: {sha256.hexdigest()}",
            ]
            if dims:
                lines.append(f"dimensions: {dims}")

            if include_base64:
                if size > 262144:
                    raise ValueError("File exceeds 256 KB limit for base64 encoding.")
                raw = resolved.read_bytes()
                lines.append(f"base64: {base64.b64encode(raw).decode('ascii')}")

            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="read_binary_info",
                arguments=args,
                decision="ALLOW",
                exit_code=0,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            return "\n".join(lines)
        except Exception as exc:
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="read_binary_info",
                arguments=args,
                decision="DENY",
                reason=str(exc),
                exit_code=1,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            raise ToolError(str(exc)) from exc

    @mcp.tool()
    async def find_files(
        glob_pattern: str = "*",
        root_path: str = ".",
        max_results: int = 200,
        exclude_dirs: list[str] | None = None,
        ctx: Context | None = None,
    ) -> str:
        """Recursively find files matching a glob pattern inside ALLOWED_ROOTS (requires mcp:read)."""
        started = time.monotonic()
        client_id, subject = get_auth_identity()
        session_id = _session_id_from_ctx(ctx)
        capped = min(max(max_results, 1), 1000)
        skipped = set(exclude_dirs if exclude_dirs is not None else [".git", "node_modules", ".venv", "__pycache__"])
        args = {"glob_pattern": glob_pattern, "root_path": root_path, "max_results": capped}

        try:
            require_scopes("mcp:read")
            resolved_root = jail.resolve(root_path, must_exist=True, write=False)
            if not resolved_root.is_dir():
                raise NotADirectoryError(f"root_path is not a directory: {root_path}")

            results: list[str] = []
            async with concurrency.semaphore:
                for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False):
                    kept_dirs: list[str] = []
                    for d in sorted(dirnames):
                        if d in skipped:
                            continue
                        try:
                            jail.resolve(os.path.join(dirpath, d), must_exist=True, write=False)
                            kept_dirs.append(d)
                        except PathAccessDenied:
                            continue
                    dirnames[:] = kept_dirs

                    for fname in sorted(filenames):
                        if not fnmatch.fnmatch(fname, glob_pattern):
                            continue
                        fpath = Path(dirpath) / fname
                        try:
                            safe_file = jail.resolve(str(fpath), must_exist=True, write=False)
                        except PathAccessDenied:
                            continue
                        results.append(str(safe_file))
                        if len(results) >= capped:
                            break
                    if len(results) >= capped:
                        break

            output = "\n".join(results) if results else "No matching files found."
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="find_files",
                arguments=args,
                decision="ALLOW",
                exit_code=0,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            return wrap_untrusted_output(f"find:{resolved_root}", output)
        except Exception as exc:
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="find_files",
                arguments=args,
                decision="DENY",
                reason=str(exc),
                exit_code=1,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            raise ToolError(str(exc)) from exc

    @mcp.tool()
    async def apply_edits(
        path: str,
        edits: list[dict[str, str]],
        ctx: Context | None = None,
    ) -> str:
        """Apply multiple atomic search-and-replace edits to a file in ALLOWED_ROOTS (requires mcp:write)."""
        started = time.monotonic()
        client_id, subject = get_auth_identity()
        session_id = _session_id_from_ctx(ctx)
        args = {"path": path, "edit_count": len(edits)}

        try:
            require_scopes("mcp:write")
            if not edits:
                raise ValueError("edits must be a non-empty list of {old_str, new_str} objects.")
            resolved = jail.resolve(path, must_exist=True, write=True)
            if not resolved.is_file():
                raise ValueError(f"Path is not a regular file: {path}")

            async with concurrency.semaphore:
                text = resolved.read_text(encoding="utf-8", errors="replace")
                # Validate all edits before mutating
                for idx, item in enumerate(edits):
                    old_s = item.get("old_str", "")
                    if not old_s:
                        raise ValueError(f"Edit #{idx + 1} has empty old_str.")
                    count = text.count(old_s)
                    if count == 0:
                        raise ValueError(f"Edit #{idx + 1} old_str not found.")
                    if count > 1:
                        raise ValueError(f"Edit #{idx + 1} old_str matched {count} times; must be unique.")

                updated = text
                for item in edits:
                    updated = updated.replace(item["old_str"], item.get("new_str", ""), 1)
                resolved.write_text(updated, encoding="utf-8")

            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="apply_edits",
                arguments=args,
                decision="ALLOW",
                exit_code=0,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            return f"Applied {len(edits)} atomic edit(s) to {resolved}."
        except Exception as exc:
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="apply_edits",
                arguments=args,
                decision="DENY",
                reason=str(exc),
                exit_code=1,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            raise ToolError(str(exc)) from exc
