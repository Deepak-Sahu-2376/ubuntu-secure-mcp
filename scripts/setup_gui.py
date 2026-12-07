#!/usr/bin/env python3
"""Antigravity-inspired dark GUI wizard for Ubuntu Secure MCP setup and TOTP QR display."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tkinter as tk
from tkinter import filedialog, font as tkfont, messagebox

# Monochrome Dark Surface Palette
BG_APP = "#0c0c0e"
BG_CARD = "#151518"
BG_INPUT = "#0c0c0e"
BG_BTN_SEC = "#222226"
BG_BTN_SEC_HOVER = "#2e2e34"
BG_ACCENT = "#f4f4f5"
BG_ACCENT_HOVER = "#ffffff"
BORDER_SUBTLE = "#27272b"
BORDER_INPUT = "#38383e"
BORDER_FOCUS = "#a1a1aa"
FG_PRIMARY = "#e4e4e7"
FG_SECONDARY = "#9898a0"
FG_ACCENT = "#ffffff"


def _pick_fonts(root: tk.Tk) -> tuple[str, str]:
    available = set(tkfont.families(root))
    sans = next((f for f in ("Inter", "Ubuntu", "Cantarell", "Noto Sans", "DejaVu Sans") if f in available), "Sans")
    mono = next((f for f in ("JetBrains Mono", "Ubuntu Mono", "Fira Code", "DejaVu Sans Mono") if f in available), "Monospace")
    return sans, mono


def _make_button(
    parent: tk.Widget,
    text: str,
    command: object,
    *,
    primary: bool = False,
    sans: str = "Sans",
) -> tk.Button:
    bg = BG_ACCENT if primary else BG_BTN_SEC
    hover = BG_ACCENT_HOVER if primary else BG_BTN_SEC_HOVER
    fg = "#0c0c0e" if primary else FG_PRIMARY
    btn = tk.Button(
        parent,
        text=text,
        command=command,  # type: ignore[arg-type]
        bg=bg,
        fg=fg,
        activebackground=hover,
        activeforeground=fg,
        relief="flat",
        bd=0,
        highlightthickness=0 if primary else 1,
        highlightbackground=BORDER_INPUT,
        font=(sans, 10, "bold" if primary else "normal"),
        padx=16,
        pady=7,
        cursor="hand2",
    )
    btn.bind("<Enter>", lambda _e: btn.configure(bg=hover))
    btn.bind("<Leave>", lambda _e: btn.configure(bg=bg))
    return btn


def run_wizard(defaults: dict[str, str]) -> int:
    root = tk.Tk()
    root.title("Ubuntu Secure MCP — Setup")
    root.configure(bg=BG_APP)
    root.resizable(False, False)

    sans, mono = _pick_fonts(root)

    outer = tk.Frame(root, bg=BG_APP, padx=22, pady=20)
    outer.pack(fill="both", expand=True)

    # Header
    tk.Label(
        outer,
        text="Ubuntu Secure MCP",
        bg=BG_APP,
        fg=FG_PRIMARY,
        font=(sans, 16, "bold"),
    ).pack(anchor="w")
    tk.Label(
        outer,
        text="Configure your hardened remote workstation server (OAuth 2.1 · PKCE · TOTP)",
        bg=BG_APP,
        fg=FG_SECONDARY,
        font=(sans, 9),
    ).pack(anchor="w", pady=(2, 14))

    # Main Card
    card = tk.Frame(
        outer,
        bg=BG_CARD,
        padx=18,
        pady=16,
        highlightthickness=1,
        highlightbackground=BORDER_SUBTLE,
    )
    card.pack(fill="both", expand=True)

    def add_field(parent: tk.Widget, label: str, default: str, show: str = "") -> tuple[tk.Frame, tk.StringVar]:
        block = tk.Frame(parent, bg=BG_CARD)
        block.pack(fill="x", pady=(0, 10))
        tk.Label(block, text=label, bg=BG_CARD, fg=FG_SECONDARY, font=(sans, 9, "bold")).pack(anchor="w", pady=(0, 4))
        var = tk.StringVar(value=default)
        entry = tk.Entry(
            block,
            textvariable=var,
            show=show,
            bg=BG_INPUT,
            fg=FG_PRIMARY,
            insertbackground=FG_ACCENT,
            selectbackground=BG_ACCENT,
            selectforeground="#ffffff",
            relief="flat",
            bd=0,
            highlightthickness=1,
            highlightbackground=BORDER_INPUT,
            highlightcolor=BORDER_FOCUS,
            font=(mono, 10),
        )
        entry.pack(fill="x", ipady=6, ipadx=6)
        return block, var

    _, dir_var = add_field(card, "Install Directory", defaults["dir"])
    _, port_var = add_field(card, "Loopback Port", defaults["port"])
    _, domain_var = add_field(card, "Public HTTPS Domain (Cloudflare Tunnel / Nginx)", defaults["domain"])

    # Allowed Roots with Browse Button
    roots_block = tk.Frame(card, bg=BG_CARD)
    roots_block.pack(fill="x", pady=(0, 10))
    tk.Label(
        roots_block,
        text="Allowed Filesystem Roots (comma-separated)",
        bg=BG_CARD,
        fg=FG_SECONDARY,
        font=(sans, 9, "bold"),
    ).pack(anchor="w", pady=(0, 4))
    roots_row = tk.Frame(roots_block, bg=BG_CARD)
    roots_row.pack(fill="x")
    roots_var = tk.StringVar(value=defaults["roots"])
    roots_entry = tk.Entry(
        roots_row,
        textvariable=roots_var,
        bg=BG_INPUT,
        fg=FG_PRIMARY,
        insertbackground=FG_ACCENT,
        selectbackground=BG_ACCENT,
        selectforeground="#ffffff",
        relief="flat",
        bd=0,
        highlightthickness=1,
        highlightbackground=BORDER_INPUT,
        highlightcolor=BORDER_FOCUS,
        font=(mono, 10),
    )
    roots_entry.pack(side="left", fill="x", expand=True, ipady=6, ipadx=6)

    def browse_root() -> None:
        chosen = ""
        if shutil.which("zenity"):
            res = subprocess.run(
                ["zenity", "--file-selection", "--directory", "--title=Select Allowed Root Directory"],
                capture_output=True,
                text=True,
            )
            if res.returncode == 0:
                chosen = res.stdout.strip()
        else:
            chosen = filedialog.askdirectory(title="Add Allowed Root Directory")
        if chosen:
            cur = roots_var.get().strip()
            existing = [x.strip() for x in cur.split(",") if x.strip()]
            if chosen not in existing:
                existing.append(chosen)
            roots_var.set(",".join(existing))

    add_btn = _make_button(roots_row, "Add Folder…", browse_root, primary=False, sans=sans)
    add_btn.configure(pady=5, padx=12)
    add_btn.pack(side="right", padx=(8, 0))

    # Scopes
    tk.Label(card, text="OAuth RBAC Scopes", bg=BG_CARD, fg=FG_SECONDARY, font=(sans, 9, "bold")).pack(
        anchor="w", pady=(2, 4)
    )
    scope_row = tk.Frame(card, bg=BG_CARD)
    scope_row.pack(fill="x", pady=(0, 10))

    s_read = tk.BooleanVar(value=True)
    s_write = tk.BooleanVar(value=True)
    s_exec = tk.BooleanVar(value=True)
    s_admin = tk.BooleanVar(value=False)

    def make_check(parent: tk.Widget, text: str, var: tk.BooleanVar, cmd: object = None) -> tk.Checkbutton:
        return tk.Checkbutton(
            parent,
            text=text,
            variable=var,
            command=cmd,  # type: ignore[arg-type]
            bg=BG_CARD,
            fg=FG_PRIMARY,
            activebackground=BG_CARD,
            activeforeground=FG_PRIMARY,
            selectcolor=BG_INPUT,
            highlightthickness=0,
            bd=0,
            font=(sans, 10),
            cursor="hand2",
        )

    for label_text, var in [("mcp:read", s_read), ("mcp:write", s_write), ("mcp:exec", s_exec), ("mcp:admin", s_admin)]:
        make_check(scope_row, label_text, var).pack(side="left", padx=(0, 14))

    # Options
    dcr_var = tk.BooleanVar(value=True)
    pw_var = tk.BooleanVar(value=False)

    redirect_block = tk.Frame(card, bg=BG_CARD)
    tk.Label(
        redirect_block,
        text="Static Client Redirect URI (from Gemini → Additional settings)",
        bg=BG_CARD,
        fg=FG_SECONDARY,
        font=(sans, 9, "bold"),
    ).pack(anchor="w", pady=(0, 4))
    redirect_var = tk.StringVar(value="")
    tk.Entry(
        redirect_block,
        textvariable=redirect_var,
        bg=BG_INPUT,
        fg=FG_PRIMARY,
        insertbackground=FG_ACCENT,
        relief="flat",
        bd=0,
        highlightthickness=1,
        highlightbackground=BORDER_INPUT,
        highlightcolor=BORDER_FOCUS,
        font=(mono, 10),
    ).pack(fill="x", ipady=6, ipadx=6)

    def toggle_redirect() -> None:
        if dcr_var.get():
            redirect_block.pack_forget()
        else:
            redirect_block.pack(fill="x", pady=(4, 10), before=pass_block)

    make_check(
        card,
        "Allow automatic client registration (recommended for Gemini / IDE clients)",
        dcr_var,
        cmd=toggle_redirect,
    ).pack(anchor="w", pady=(2, 4))
    make_check(
        card,
        "Install Playwright + Chromium (headless browser verification)",
        pw_var,
    ).pack(anchor="w", pady=(0, 10))

    pass_block, pass_var = add_field(card, "Admin Password (leave blank to auto-generate)", "", show="•")

    # Action Footer
    result_holder: dict[str, object] = {"cancelled": True}

    def on_install() -> None:
        scopes = [
            name
            for name, var in [("mcp:read", s_read), ("mcp:write", s_write), ("mcp:exec", s_exec), ("mcp:admin", s_admin)]
            if var.get()
        ]
        if not scopes:
            messagebox.showerror("Validation Error", "Select at least one OAuth scope.")
            return
        if not roots_var.get().strip():
            messagebox.showerror("Validation Error", "Add at least one Allowed Filesystem Root.")
            return
        if not port_var.get().strip().isdigit():
            messagebox.showerror("Validation Error", "Port must be a number.")
            return
        result_holder.update(
            {
                "cancelled": False,
                "dir": dir_var.get().strip(),
                "port": port_var.get().strip(),
                "domain": domain_var.get().strip(),
                "roots": roots_var.get().strip(),
                "scopes": ",".join(scopes),
                "open_dcr": "Y" if dcr_var.get() else "N",
                "redirect_uri": redirect_var.get().strip(),
                "with_playwright": "y" if pw_var.get() else "n",
                "admin_password": pass_var.get(),
            }
        )
        root.destroy()

    footer = tk.Frame(outer, bg=BG_APP)
    footer.pack(fill="x", pady=(14, 0))
    _make_button(footer, "Install & Start Service", on_install, primary=True, sans=sans).pack(side="right")
    _make_button(footer, "Cancel", root.destroy, primary=False, sans=sans).pack(side="right", padx=(0, 10))

    # Auto-size & center window so nothing ever clips
    root.update_idletasks()
    w = max(620, root.winfo_reqwidth())
    h = root.winfo_reqheight()
    x = (root.winfo_screenwidth() - w) // 2
    y = (root.winfo_screenheight() - h) // 2
    root.geometry(f"{w}x{h}+{x}+{y}")

    root.mainloop()
    if result_holder.get("cancelled"):
        return 1
    print(json.dumps(result_holder))
    return 0


def show_qr_window(secret: str, uri: str, mcp_url: str) -> None:
    import qrcode

    qr = qrcode.QRCode(border=2, box_size=6)
    qr.add_data(uri)
    qr.make(fit=True)
    matrix = qr.get_matrix()

    root = tk.Tk()
    root.title("Ubuntu Secure MCP — TOTP Authenticator")
    root.configure(bg=BG_APP)
    root.resizable(False, False)
    sans, mono = _pick_fonts(root)

    outer = tk.Frame(root, bg=BG_APP, padx=24, pady=22)
    outer.pack()

    tk.Label(outer, text="Scan TOTP QR Code", bg=BG_APP, fg=FG_PRIMARY, font=(sans, 15, "bold")).pack()
    tk.Label(
        outer,
        text="Open Google Authenticator / 1Password / Bitwarden and scan below",
        bg=BG_APP,
        fg=FG_SECONDARY,
        font=(sans, 9),
    ).pack(pady=(2, 14))

    qr_card = tk.Frame(outer, bg="#ffffff", padx=12, pady=12)
    qr_card.pack()

    cell = 6
    size = len(matrix) * cell
    canvas = tk.Canvas(qr_card, width=size, height=size, bg="#ffffff", highlightthickness=0)
    canvas.pack()
    for r, row in enumerate(matrix):
        for c, val in enumerate(row):
            if val:
                canvas.create_rectangle(c * cell, r * cell, (c + 1) * cell, (r + 1) * cell, fill="#000000", outline="")

    info = tk.Frame(outer, bg=BG_CARD, padx=14, pady=10, highlightthickness=1, highlightbackground=BORDER_SUBTLE)
    info.pack(fill="x", pady=(14, 14))
    tk.Label(info, text=f"Secret: {secret}", bg=BG_CARD, fg=FG_ACCENT, font=(mono, 9)).pack(anchor="w")
    tk.Label(info, text=f"MCP URL: {mcp_url}", bg=BG_CARD, fg=FG_PRIMARY, font=(mono, 9)).pack(anchor="w", pady=(3, 0))

    btn_row = tk.Frame(outer, bg=BG_APP)
    btn_row.pack(fill="x")

    def copy_secret() -> None:
        root.clipboard_clear()
        root.clipboard_append(secret)
        copy_btn.configure(text="Copied!")

    copy_btn = _make_button(btn_row, "Copy Secret", copy_secret, primary=False, sans=sans)
    copy_btn.pack(side="left")
    _make_button(btn_row, "Done", root.destroy, primary=True, sans=sans).pack(side="right")

    root.update_idletasks()
    w, h = root.winfo_reqwidth(), root.winfo_reqheight()
    root.geometry(f"{w}x{h}+{(root.winfo_screenwidth() - w) // 2}+{(root.winfo_screenheight() - h) // 2}")
    root.mainloop()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=["wizard", "qr"], default="wizard")
    parser.add_argument("--dir", default="/opt/secure-mcp")
    parser.add_argument("--port", default="8986")
    parser.add_argument("--domain", default="mcp.example.com")
    parser.add_argument("--roots", default="")
    parser.add_argument("--secret", default="")
    parser.add_argument("--uri", default="")
    parser.add_argument("--mcp-url", default="")
    args = parser.parse_args()

    if args.mode == "wizard":
        return run_wizard(
            {
                "dir": args.dir,
                "port": args.port,
                "domain": args.domain,
                "roots": args.roots,
            }
        )
    show_qr_window(args.secret, args.uri, args.mcp_url)
    return 0


if __name__ == "__main__":
    sys.exit(main())
