# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""import_directory, library linking, link_library and resolve_import.

The tree is the host's xz and its liblzma, laid out as a firmware root would
be: ``lib/liblzma.so.5`` is a symlink to the versioned file, as installed.
A second tree has the library under a name only its SONAME matches.
"""

from __future__ import annotations

import asyncio
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from fastmcp import Client
from fastmcp.client.transports import StdioTransport

from tests.live.test_ghidra_live import GHIDRA, Recorder, pytestmark  # noqa: F401

XZ = shutil.which("xz") or "/usr/bin/xz"
PELINK = Path(__file__).with_name("fixtures") / "pelink"
LIBRARY = "liblzma.so.5"


def _liblzma() -> str | None:
    try:
        out = subprocess.run(["ldd", XZ], capture_output=True, text=True, check=False).stdout
    except OSError:
        return None
    for line in out.splitlines():
        if LIBRARY in line and "=>" in line:
            return line.split("=>")[1].split()[0]
    return None


LIBLZMA = _liblzma()
needs_xz = pytest.mark.skipif(
    not os.path.isfile(XZ) or LIBLZMA is None, reason="needs xz linked to liblzma.so.5"
)


def _tree(work: Path) -> tuple[Path, Path]:
    fw = work / "fw"
    (fw / "bin").mkdir(parents=True)
    (fw / "lib").mkdir()
    shutil.copy(XZ, fw / "bin" / "xz")
    shutil.copy(LIBLZMA, fw / "lib" / "liblzma.so.5.9.9")
    os.symlink("liblzma.so.5.9.9", fw / "lib" / LIBRARY)
    (fw / "lib" / "notes.txt").write_text("not a program\n")
    (fw / "lib" / "data.tar.gz").write_bytes(b"\x1f\x8b\x08\x00")
    (fw / "lib" / "empty.so").write_bytes(b"")

    soname = work / "soname"
    soname.mkdir()
    shutil.copy(XZ, soname / "xz")
    shutil.copy(LIBLZMA, soname / "lzma-renamed.so")
    return fw, soname


async def _scenario(work: Path) -> dict[str, Any]:
    fw, soname = _tree(work)
    gpr = fw / "ghidra_projects" / "fw.gpr"
    supervisor = Path(sys.executable).with_name("re-mcp-ghidra")
    env = {**os.environ, "GHIDRA_INSTALL_DIR": GHIDRA}
    out: dict[str, Any] = {}

    async with Client(StdioTransport(str(supervisor), [], env=env), timeout=900) as client:
        rec = Recorder(client)

        async def ready(**args: Any) -> dict[str, Any]:
            opened = await rec("open_database", **args)
            if opened.get("is_error"):
                return opened
            return {**opened, **await rec("wait_for_analysis", database=opened["database"])}

        out["first"] = await rec("import_directory", directory=str(fw))
        out["gpr_exists"] = gpr.is_file()
        out["soname"] = await rec("import_directory", directory=str(soname))

        out["xz"] = xz = await ready(
            file_path=str(gpr), program="/bin/xz", database_id="xz", run_auto_analysis=True
        )
        if xz.get("is_error"):
            return out
        x = Recorder(client, "xz")
        out["imports"] = await x.tool("list_imports", module_filter="lzma", limit=500)
        out["resolve"] = await x.tool("resolve_import", name="lzma_code")
        out["refs"] = await x.tool("find_import_references", name="lzma_code")
        out["resolve_missing"] = await x.tool("resolve_import", name="no_such_import")

        # With /bin/xz open, the import runs in its worker (no project lock).
        (fw / "bin" / "xz").write_bytes((fw / "bin" / "xz").read_bytes() + b"\0rebuilt")
        out["again"] = await rec("import_directory", directory=str(fw))

        out["unlink"] = await x.tool("link_library", library=LIBRARY, program="")
        out["resolve_unlinked"] = await x.tool("resolve_import", name="lzma_code")
        out["relink"] = await x.tool(
            "link_library", library=LIBRARY, program="/lib/liblzma.so.5.9.9"
        )
        out["link_bad"] = await x.tool("link_library", library=LIBRARY, program="/lib/nope")

        out["lib"] = await ready(
            file_path=str(gpr), program="/lib/liblzma.so.5.9.9", database_id="lzma"
        )
        out["resolve_live"] = await x.tool("resolve_import", name="lzma_code")
        await rec("close_database", database="lzma")
        await rec("close_database", database="xz")

        # PE: the import table says PELIB.DLL, the file is pelib.dll.
        pe = work / "pe"
        pe.mkdir()
        for name in ("peapp.exe", "pelib.dll"):
            shutil.copy(PELINK / name, pe / name)
        out["pe"] = await rec("import_directory", directory=str(pe))
        app = await ready(
            file_path=str(pe / "ghidra_projects" / "pe.gpr"),
            program="/peapp.exe",
            database_id="peapp",
            run_auto_analysis=True,
        )
        out["pe_app"] = app
        if not app.get("is_error"):
            p = Recorder(client, "peapp")
            out["pe_imports"] = await p.tool("list_imports")
            out["pe_by_name"] = await p.tool("resolve_import", name="pe_add")
            out["pe_by_ordinal"] = await p.tool("resolve_import", name="Ordinal_7")
            await rec("close_database", database="peapp")
    return out


@pytest.fixture(scope="module")
def run(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    if LIBLZMA is None:
        pytest.skip("needs xz linked to liblzma.so.5")
    return asyncio.run(_scenario(tmp_path_factory.mktemp("importdir")))


def _paths(entries: list[dict]) -> set[str]:
    return {os.path.basename(e["path"]) for e in entries}


@needs_xz
def test_imports_programs_and_skips_the_rest(run):
    first = run["first"]
    assert not first.get("is_error"), first
    assert run["gpr_exists"]
    assert {e["program"] for e in first["imported"]} == {"/bin/xz", "/lib/liblzma.so.5.9.9"}
    lib = next(e for e in first["imported"] if e["program"].startswith("/lib/"))
    assert LIBRARY in lib["names"], lib
    skipped = {os.path.basename(e["path"]): e["reason"] for e in first["skipped"]}
    assert {"notes.txt", "data.tar.gz", "empty.so"} <= set(skipped), skipped
    assert "archive" in skipped["data.tar.gz"]
    assert LIBRARY not in skipped, "a symlink to an imported file is an alias, not a skip"


@needs_xz
def test_links_through_symlink_name(run):
    links = {(e["program"], e["library"]): e["target"] for e in run["first"]["links"]}
    assert links[("/bin/xz", LIBRARY)] == "/lib/liblzma.so.5.9.9", run["first"]["links"]
    unresolved = {(e["program"], e["library"]) for e in run["first"]["unresolved"]}
    assert ("/bin/xz", "libc.so.6") in unresolved, "never linked to the host's libc"


@needs_xz
def test_links_through_soname(run):
    links = {(e["program"], e["library"]): e["target"] for e in run["soname"]["links"]}
    assert links[("/xz", LIBRARY)] == "/lzma-renamed.so", run["soname"]


@needs_xz
def test_imports_show_their_library_program(run):
    items = run["imports"]["items"]
    assert items and all(i["library_program"] == "/lib/liblzma.so.5.9.9" for i in items), items
    assert run["refs"]["libraries"] == {LIBRARY: "/lib/liblzma.so.5.9.9"}, run["refs"]


@needs_xz
def test_resolve_import_finds_the_export(run):
    r = run["resolve"]
    assert r["linked"] and r["library_program"] == "/lib/liblzma.so.5.9.9", r
    assert r["export"]["name"] == "lzma_code" and r["export"]["entry_point"], r
    assert r["project"].endswith("fw.gpr")
    assert run["resolve_missing"]["is_error"] and run["resolve_missing"]["error_type"] == "NotFound"


@needs_xz
def test_second_run_keeps_and_flags_changed_files(run):
    again = run["again"]
    assert not again.get("is_error"), again
    assert again["imported"] == []
    changed = {e["program"]: e.get("changed", False) for e in again["existing"]}
    assert changed == {"/bin/xz": True, "/lib/liblzma.so.5.9.9": False}, again["existing"]
    linked = {(e["program"], e["library"]) for e in again["already_linked"]}
    assert ("/bin/xz", LIBRARY) in linked, again


@needs_xz
def test_link_library_clears_and_sets(run):
    assert run["unlink"]["previous"] == "/lib/liblzma.so.5.9.9", run["unlink"]
    assert run["resolve_unlinked"]["linked"] is False and run["resolve_unlinked"]["hint"]
    assert run["relink"]["library_program"] == "/lib/liblzma.so.5.9.9", run["relink"]
    assert run["link_bad"]["is_error"] and run["link_bad"]["error_type"] == "NotFound"


@needs_xz
def test_resolve_names_the_open_library_database(run):
    assert not run["lib"].get("is_error"), run["lib"]
    assert run["resolve_live"]["library_database"] == "lzma", run["resolve_live"]
    assert run["resolve_live"]["export"]["name"] == "lzma_code"


@needs_xz
def test_pe_links_case_insensitively(run):
    pe = run["pe"]
    assert not pe.get("is_error"), pe
    links = {(e["program"], e["library"]): e["target"] for e in pe["links"]}
    assert links == {("/peapp.exe", "PELIB.DLL"): "/pelib.dll"}, pe


@needs_xz
def test_pe_resolves_by_name_and_ordinal(run):
    assert not run["pe_app"].get("is_error"), run["pe_app"]
    by_name = run["pe_by_name"]
    assert by_name["linked"] and by_name["export"]["name"] == "pe_add", by_name
    by_ordinal = run["pe_by_ordinal"]
    # Ordinal-only export: Ghidra gives it no Ordinal_7 label; the export table has it.
    assert by_ordinal["linked"] and by_ordinal["export"] is not None, by_ordinal
    assert by_ordinal["export"]["name"] == "Ordinal_7", by_ordinal
    assert by_ordinal["export"]["address"] == "0x180001010", by_ordinal
