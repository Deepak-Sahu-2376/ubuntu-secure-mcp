"""Security tests for PathJail: traversal, symlink escape, and sensitive path denials."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from secure_mcp.security.path_jail import PathAccessDenied, PathJail


def test_allows_valid_file_inside_root(jail_root: Path) -> None:
    target = jail_root / "app" / "main.py"
    target.parent.mkdir(parents=True)
    target.write_text("print('ok')\n", encoding="utf-8")

    jail = PathJail([str(jail_root)])
    resolved = jail.resolve("app/main.py", must_exist=True)
    assert resolved == target.resolve()


@pytest.mark.parametrize(
    "bad_path",
    [
        "../outside.txt",
        "../../etc/passwd",
        "/etc/shadow",
        "/etc/passwd",
        "/etc/sudoers",
        "subdir/../../outside.txt",
        "file\x00.txt",
        "",
    ],
)
def test_blocks_path_traversal_and_system_paths(jail_root: Path, bad_path: str) -> None:
    jail = PathJail([str(jail_root)])
    with pytest.raises(PathAccessDenied):
        jail.resolve(bad_path)


def test_blocks_symlink_escape(tmp_path: Path, jail_root: Path) -> None:
    outside_secret = tmp_path / "outside_secret.txt"
    outside_secret.write_text("top-secret", encoding="utf-8")

    escape_link = jail_root / "innocent_link.txt"
    os.symlink(outside_secret, escape_link)

    jail = PathJail([str(jail_root)])
    with pytest.raises(PathAccessDenied, match="escapes allowed roots"):
        jail.resolve(str(escape_link), must_exist=True)


@pytest.mark.parametrize(
    "sensitive_rel",
    [
        ".env",
        ".env.production",
        "sub/.env.local",
        ".ssh/id_rsa",
        ".gnupg/secring.gpg",
        ".aws/credentials",
        "certs/server.pem",
        "certs/private.key",
        "credentials.json",
        ".config/google-chrome/Default/Login Data",
        ".mozilla/firefox/default/logins.json",
    ],
)
def test_blocks_sensitive_files_inside_root(jail_root: Path, sensitive_rel: str) -> None:
    jail = PathJail([str(jail_root)])
    with pytest.raises(PathAccessDenied):
        jail.resolve(sensitive_rel)


def test_read_only_roots_allow_reads_but_block_writes(tmp_path: Path, jail_root: Path) -> None:
    ro_dir = tmp_path / "readonly_area"
    ro_dir.mkdir()
    ro_file = ro_dir / "info.txt"
    ro_file.write_text("readonly", encoding="utf-8")

    jail = PathJail([str(jail_root)], read_only_roots=[str(ro_dir)])
    assert jail.resolve(str(ro_file), must_exist=True, write=False) == ro_file.resolve()
    with pytest.raises(PathAccessDenied):
        jail.resolve(str(ro_file), must_exist=True, write=True)

