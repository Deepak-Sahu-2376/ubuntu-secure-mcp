"""Read-only SQLite database inspection tool."""

from __future__ import annotations

import json
import re
import sqlite3
import time

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from secure_mcp.audit import AuditLogger
from secure_mcp.auth.token_verifier import get_auth_identity, require_scopes
from secure_mcp.config import Settings
from secure_mcp.rate_limit import ConcurrencyLimiter
from secure_mcp.security.path_jail import PathJail
from secure_mcp.security.sanitizer import wrap_untrusted_output
from secure_mcp.tools.files import _session_id_from_ctx

_READONLY_SQL_RE = re.compile(r"^\s*(SELECT|PRAGMA|EXPLAIN)\b", re.IGNORECASE)
_FORBIDDEN_SQL_RE = re.compile(
    r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|ATTACH|DETACH|VACUUM|REINDEX)\b",
    re.IGNORECASE,
)


def register_data_tools(
    mcp: MCPServer,
    *,
    settings: Settings,
    jail: PathJail,
    audit: AuditLogger,
    concurrency: ConcurrencyLimiter,
) -> None:
    """Register read-only data inspection tools."""

    @mcp.tool()
    async def sqlite_query(
        db_path: str,
        sql: str,
        max_rows: int = 100,
        ctx: Context | None = None,
    ) -> str:
        """Execute a read-only SELECT/PRAGMA/EXPLAIN query on a SQLite DB inside ALLOWED_ROOTS (requires mcp:read)."""
        started = time.monotonic()
        client_id, subject = get_auth_identity()
        session_id = _session_id_from_ctx(ctx)
        capped_rows = min(max(max_rows, 1), 500)
        args = {"db_path": db_path, "sql": sql, "max_rows": capped_rows}

        try:
            require_scopes("mcp:read")
            cleaned = sql.strip().rstrip(";").strip()
            if not cleaned or ";" in cleaned:
                raise ValueError("Only a single SQL statement is permitted.")
            if not _READONLY_SQL_RE.match(cleaned) or _FORBIDDEN_SQL_RE.search(cleaned):
                raise PermissionError("Only read-only SELECT, PRAGMA, or EXPLAIN queries are permitted.")

            resolved = jail.resolve(db_path, must_exist=True, write=False)
            if not resolved.is_file():
                raise ValueError(f"Not a regular file: {db_path}")

            async with concurrency.semaphore:
                conn = sqlite3.connect(f"file:{resolved}?mode=ro", uri=True, timeout=5.0)
                try:
                    conn.execute("PRAGMA query_only = ON;")
                    cur = conn.execute(cleaned)
                    cols = [desc[0] for desc in (cur.description or [])]
                    rows = cur.fetchmany(capped_rows)
                finally:
                    conn.close()

            payload = json.dumps({"columns": cols, "rows": rows, "row_count": len(rows)}, default=str)
            if len(payload.encode("utf-8")) > settings.max_output_bytes:
                payload = payload.encode("utf-8")[: settings.max_output_bytes].decode("utf-8", errors="replace")
                payload += f"\n...[TRUNCATED: exceeded {settings.max_output_bytes} bytes]"

            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="sqlite_query",
                arguments=args,
                decision="ALLOW",
                exit_code=0,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            return wrap_untrusted_output(f"sqlite:{resolved.name}", payload)
        except Exception as exc:
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="sqlite_query",
                arguments=args,
                decision="DENY",
                reason=str(exc),
                exit_code=1,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            raise ToolError(str(exc)) from exc

