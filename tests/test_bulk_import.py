# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""import_directory planning and library matching (no Ghidra needed)."""

from __future__ import annotations

import os
from pathlib import Path

from re_mcp_ghidra.bulk_import import _match, plan


def _tree(root: Path) -> None:
    (root / "bin").mkdir(parents=True)
    (root / "lib" / "sub").mkdir(parents=True)
    (root / "bin" / "app").write_bytes(b"\x7fELF app")
    (root / "lib" / "liba.so.1.2").write_bytes(b"\x7fELF lib")
    os.symlink("liba.so.1.2", root / "lib" / "liba.so.1")
    os.symlink("../lib/liba.so.1.2", root / "bin" / "liba-link")
    os.symlink("/etc/hostname", root / "lib" / "outside")
    (root / "lib" / "fw.tar.gz").write_bytes(b"\x1f\x8b")
    (root / "lib" / "zero.bin").write_bytes(b"")
    (root / "lib" / "sub" / "deep.so").write_bytes(b"\x7fELF deep")
    (root / "ghidra_projects").mkdir()
    (root / "ghidra_projects" / "fw.gpr").write_bytes(b"project")


def test_plan_folds_symlinks_into_aliases_and_skips_with_reasons(tmp_path):
    _tree(tmp_path)
    p = plan(str(tmp_path), recursive=True, exclude=[str(tmp_path / "ghidra_projects")])

    by_name = {os.path.basename(c.path): c for c in p.candidates}
    assert set(by_name) == {"app", "liba.so.1.2", "deep.so"}
    assert by_name["liba.so.1.2"].aliases == {"liba.so.1", "liba-link"}
    assert by_name["liba.so.1.2"].folder == "/lib"
    assert by_name["deep.so"].folder == "/lib/sub"
    assert by_name["app"].folder == "/bin"

    reasons = {os.path.basename(s["path"]): s["reason"] for s in p.skipped}
    assert "archive" in reasons["fw.tar.gz"]
    assert reasons["zero.bin"] == "empty file"
    assert "not a file imported here" in reasons["outside"]
    assert "fw.gpr" not in reasons, "the project directory is not walked"


def test_plan_not_recursive_stays_at_the_top(tmp_path):
    _tree(tmp_path)
    (tmp_path / "top.so").write_bytes(b"\x7fELF top")
    p = plan(str(tmp_path), recursive=False, exclude=[])
    assert [os.path.basename(c.path) for c in p.candidates] == ["top.so"]


def test_match_elf_is_case_sensitive_pe_is_not():
    exact = {"libz.so.1": ["/lib/libz.so.1"], "KERNEL32.DLL": ["/w/kernel32.dll"]}
    folded = {k.lower(): v for k, v in exact.items()}
    assert _match("libz.so.1", "/bin/app", False, exact, folded) == ["/lib/libz.so.1"]
    assert _match("LIBZ.so.1", "/bin/app", False, exact, folded) == []
    assert _match("kernel32.DLL", "/w/app.exe", True, exact, folded) == ["/w/kernel32.dll"]


def test_match_narrows_to_the_programs_folder():
    exact = {"libc.so": ["/a/libc.so", "/b/libc.so"]}
    folded = {"libc.so": exact["libc.so"]}
    assert _match("libc.so", "/b/app", False, exact, folded) == ["/b/libc.so"]
    assert _match("libc.so", "/c/app", False, exact, folded) == ["/a/libc.so", "/b/libc.so"]


def test_match_never_links_a_program_to_itself():
    exact = {"libself.so": ["/lib/libself.so"]}
    assert _match("libself.so", "/lib/libself.so", False, exact, exact) == []
