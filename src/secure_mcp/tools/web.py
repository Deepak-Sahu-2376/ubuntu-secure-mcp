"""Domain-allowlisted documentation fetcher and loopback-only headless browser verification."""

from __future__ import annotations

import ipaddress
import socket
import time
from urllib.parse import urlparse

import httpx
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from secure_mcp.audit import AuditLogger
from secure_mcp.auth.token_verifier import get_auth_identity, require_scopes
from secure_mcp.config import Settings
from secure_mcp.rate_limit import ConcurrencyLimiter
from secure_mcp.security.command_policy import truncate_output
from secure_mcp.security.path_jail import PathJail
from secure_mcp.security.sanitizer import wrap_untrusted_output
from secure_mcp.tools.files import _session_id_from_ctx

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _validate_public_doc_url(url: str, allowed_domains: list[str]) -> tuple[str, str]:
    """Validate HTTPS scheme, domain allowlist, and non-private DNS resolution."""
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise PermissionError("fetch_docs only permits https:// URLs.")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("Missing hostname in URL.")

    allowed = {d.lower() for d in allowed_domains}
    if host not in allowed and not any(host.endswith("." + d) for d in allowed):
        raise PermissionError(f"Domain '{host}' is not in ALLOWED_DOC_DOMAINS.")

    # Resolve DNS and block any private/loopback/link-local/reserved IPs (anti-SSRF/rebinding).
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ConnectionError(f"DNS resolution failed for '{host}': {exc}") from exc

    for _, _, _, _, sockaddr in infos:
        ip_str = sockaddr[0]
        ip_obj = ipaddress.ip_address(ip_str)
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_reserved
            or ip_obj.is_multicast
            or ip_obj.is_unspecified
        ):
            raise PermissionError(f"Resolved IP '{ip_str}' for '{host}' is non-public and blocked.")

    return host, parsed.path or "/"


def register_web_tools(
    mcp: MCPServer,
    *,
    settings: Settings,
    jail: PathJail,
    audit: AuditLogger,
    concurrency: ConcurrencyLimiter,
) -> None:
    """Register domain-allowlisted docs fetch and loopback browser verification tools."""

    @mcp.tool()
    async def fetch_docs(url: str, ctx: Context | None = None) -> str:
        """Fetch public documentation from an allowlisted HTTPS domain (requires mcp:read)."""
        started = time.monotonic()
        client_id, subject = get_auth_identity()
        session_id = _session_id_from_ctx(ctx)
        args = {"url": url}

        try:
            require_scopes("mcp:read")
            host, path = _validate_public_doc_url(url, settings.allowed_doc_domains)

            async with concurrency.semaphore:
                async with httpx.AsyncClient(timeout=10.0, follow_redirects=False) as client:
                    resp = await client.get(url, headers={"User-Agent": "secure-mcp-docs/1.0"})

            text_body, _ = truncate_output(resp.content, settings.max_output_bytes)
            result = f"status: {resp.status_code}\ncontent_type: {resp.headers.get('content-type', '')}\n--- body ---\n{text_body}"
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="fetch_docs",
                arguments=args,
                decision="ALLOW",
                exit_code=0,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            return wrap_untrusted_output(f"docs:{host}{path}", result)
        except Exception as exc:
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="fetch_docs",
                arguments=args,
                decision="DENY",
                reason=str(exc),
                exit_code=1,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            raise ToolError(str(exc)) from exc

    @mcp.tool()
    async def browser_verify(
        url: str,
        wait_ms: int = 1000,
        click_selector: str = "",
        screenshot_path: str = "",
        ctx: Context | None = None,
    ) -> str:
        """Verify a localhost/127.0.0.1 web app in headless Chromium (console errors, network failures, optional screenshot) (requires mcp:exec)."""
        started = time.monotonic()
        client_id, subject = get_auth_identity()
        session_id = _session_id_from_ctx(ctx)
        args = {"url": url, "wait_ms": wait_ms, "click_selector": click_selector, "screenshot_path": screenshot_path}

        try:
            require_scopes("mcp:exec")
            parsed = urlparse(url)
            if parsed.scheme not in {"http", "https"}:
                raise ValueError("Only http:// and https:// schemes are allowed.")
            if parsed.hostname not in _LOOPBACK_HOSTS:
                raise PermissionError("browser_verify is restricted to loopback hosts (127.0.0.1, localhost, ::1).")

            resolved_shot = None
            if screenshot_path:
                resolved_shot = jail.resolve(screenshot_path, must_exist=False, write=True)

            try:
                from playwright.async_api import async_playwright
            except ImportError as exc:
                raise RuntimeError(
                    "Playwright is not installed. Run: pip install playwright && playwright install chromium"
                ) from exc

            console_errors: list[str] = []
            failed_requests: list[str] = []

            async with concurrency.semaphore:
                async with async_playwright() as p:
                    browser = await p.chromium.launch(headless=True)
                    try:
                        page = await browser.new_page()
                        page.on(
                            "console",
                            lambda msg: console_errors.append(f"[{msg.type}] {msg.text}")
                            if msg.type in {"error", "warning"}
                            else None,
                        )
                        page.on(
                            "response",
                            lambda res: failed_requests.append(f"{res.status} {res.url}")
                            if res.status >= 400
                            else None,
                        )
                        await page.goto(url, wait_until="domcontentloaded", timeout=15000)
                        if click_selector:
                            await page.click(click_selector, timeout=5000)
                        await page.wait_for_timeout(min(max(wait_ms, 0), 10000))
                        title = await page.title()
                        body_text = await page.inner_text("body")
                        if resolved_shot is not None:
                            resolved_shot.parent.mkdir(parents=True, exist_ok=True)
                            await page.screenshot(path=str(resolved_shot), full_page=True)
                    finally:
                        await browser.close()

            summary = (
                f"title: {title}\n"
                f"console_issues ({len(console_errors)}):\n" + ("\n".join(console_errors[:50]) or "none") + "\n"
                f"failed_requests ({len(failed_requests)}):\n" + ("\n".join(failed_requests[:50]) or "none") + "\n"
                f"screenshot: {resolved_shot or 'none'}\n"
                f"--- visible_text ---\n{body_text[:16384]}"
            )
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="browser_verify",
                arguments=args,
                decision="ALLOW",
                exit_code=0,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            return wrap_untrusted_output(f"browser:{parsed.netloc}{parsed.path}", summary)
        except Exception as exc:
            audit.log_tool_event(
                session_id=session_id,
                client_id=client_id,
                subject=subject,
                tool_name="browser_verify",
                arguments=args,
                decision="DENY",
                reason=str(exc),
                exit_code=1,
                latency_ms=(time.monotonic() - started) * 1000,
            )
            raise ToolError(str(exc)) from exc

