# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""open_database(loader=..., loader_options=...): raw imports at a base, checked options.

Ghidra's ProgramLoader drops a loader argument it does not know with a log line
(measured: "Base Address" was ignored and a raw blob loaded at 0), so the server
resolves names itself and refuses what does not fit.
"""

from __future__ import annotations

import asyncio
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from fastmcp import Client
from fastmcp.client.transports import StdioTransport

from tests.live.test_ghidra_live import GHIDRA, SAMPLE, Recorder, pytestmark  # noqa: F401

RAW_LANGUAGE = "x86:LE:64:default"
ARM_LANGUAGE = "ARM:LE:32:v8"
# Spellings Ghidra's ARM assembler refuses as given (measured on 12.2), and one it takes.
ARM_LINES = ("NOP", "MOV R0, #1", "ldr r0, [r1, #4]", "bx lr")
BASE = 0x8000000
OFFSET = 0x100
LENGTH = 0x200


async def _open(rec: Recorder, path: Path, **params: Any) -> dict[str, Any]:
    """open_database then wait_for_analysis; an open's failure can surface in either."""
    opened = await rec("open_database", file_path=str(path), **params)
    if opened["is_error"]:
        return opened
    rec.database = opened["database"]
    return await rec("wait_for_analysis", database=rec.database)


def _partial_unit_elf(work: Path) -> Path:
    """The sample with a .debug_info holding one empty DWARF 5 DW_UT_partial unit."""
    folder = work / "partial"
    folder.mkdir()
    body = struct.pack("<HBBI", 5, 3, 8, 0) + b"\x00"  # version, unit type, addr size, abbrev
    (folder / "info.bin").write_bytes(struct.pack("<I", len(body)) + body)
    (folder / "abbrev.bin").write_bytes(b"\x00")
    target = folder / "partial"
    subprocess.run(
        [
            "objcopy",
            f"--add-section=.debug_info={folder / 'info.bin'}",
            f"--add-section=.debug_abbrev={folder / 'abbrev.bin'}",
            SAMPLE,
            str(target),
        ],
        check=True,
    )
    return target


async def _scenario(work: Path) -> dict[str, Any]:
    blob = work / "blob.bin"
    blob.write_bytes(bytes(range(256)) * 8)
    elf = work / "elf"
    elf.mkdir()
    shutil.copy(SAMPLE, elf / "sample")
    raw_elf = work / "raw_elf"
    raw_elf.mkdir()
    shutil.copy(SAMPLE, raw_elf / "sample")

    supervisor = Path(sys.executable).with_name("re-mcp-ghidra")
    env = {**os.environ, "GHIDRA_INSTALL_DIR": GHIDRA}
    out: dict[str, Any] = {"blob": blob.read_bytes()}
    async with Client(StdioTransport(str(supervisor), [], env=env), timeout=900) as client:
        rec = Recorder(client)
        raw = {"loader": "BinaryLoader", "language": RAW_LANGUAGE}
        out["bad_name"] = await _open(rec, blob, **raw, loader_options={"Base Adress": hex(BASE)})
        out["bad_value"] = await _open(rec, blob, **raw, loader_options={"Base Address": "zzz"})
        out["no_loader"] = await _open(rec, elf / "sample", loader="NoSuchLoader")

        out["raw"] = await _open(
            rec,
            blob,
            **raw,
            loader_options={
                "Base Address": hex(BASE),
                "-loader-fileOffset": hex(OFFSET),
                "length": hex(LENGTH),
            },
        )
        out["raw_blocks"] = await rec.tool("list_memory_blocks")
        out["raw_bytes"] = await rec.tool("read_bytes", address=hex(BASE), size=4)
        await rec("close_database", database=rec.database)
        out["reimport_refused"] = await _open(
            rec, blob, **raw, loader_options={"Base Address": "0x1000"}
        )

        out["forced_raw"] = await _open(rec, raw_elf / "sample", **raw)
        await rec("close_database", database=rec.database, save=False)

        # A DWARF 5 partial unit (what dwz writes): Ghidra's DWARF analyzer fails on it
        # and says so only in its analysis log, which must reach the caller.
        if shutil.which("objcopy"):
            out["partial"] = await _open(rec, _partial_unit_elf(work), run_auto_analysis=True)
            out["partial_rerun"] = await rec.tool("run_auto_analysis", analyzers=["DWARF"])
            await rec("close_database", database=rec.database, save=False)

        # Ghidra's ARM assembler takes only lower case and refuses a space after a
        # comma inside brackets ("[r1, #4]"); the tools respell what it refuses.
        arm = work / "arm"
        arm.mkdir()
        (arm / "blob.bin").write_bytes(bytes(64))
        out["arm"] = await _open(
            rec, arm / "blob.bin", loader="BinaryLoader", language=ARM_LANGUAGE
        )
        out["arm_asm"] = {
            line: await rec.tool("assemble_instruction", address="0x0", instruction=line)
            for line in ARM_LINES
        }
        await rec("close_database", database=rec.database, save=False)
    return out


@pytest.fixture(scope="module")
def run(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return asyncio.run(_scenario(tmp_path_factory.mktemp("import")))


def _error(result: dict[str, Any]) -> str:
    assert result.get("is_error") or result.get("status") == "error", result
    return str(result.get("error", "")) + str(result.get("message", ""))


def test_unknown_option_name_is_refused_with_the_valid_ones(run):
    text = _error(run["bad_name"])
    assert "Base Adress" in text and "Base Address" in text, text


def test_bad_option_value_is_refused(run):
    text = _error(run["bad_value"])
    assert "zzz" in text, text


def test_unknown_loader_is_refused_with_the_ones_that_can(run):
    text = _error(run["no_loader"])
    assert "ElfLoader" in text and "BinaryLoader" in text, text


def test_raw_blob_at_base_offset_and_length(run):
    assert run["raw"]["status"] == "ready", run["raw"]
    blocks = run["raw_blocks"]["items"] if "items" in run["raw_blocks"] else run["raw_blocks"]
    assert blocks[0]["start"].lower() in (hex(BASE), f"0x{BASE:08x}"), blocks
    assert blocks[0]["size"] == LENGTH, blocks
    expected = run["blob"][OFFSET : OFFSET + 4].hex()
    assert run["raw_bytes"]["hex_data"].replace(" ", "").lower() == expected, run["raw_bytes"]


def test_loader_options_on_a_reopen_are_refused(run):
    text = _error(run["reimport_refused"])
    assert "force_new" in text, text


def test_elf_loaded_as_raw_binary(run):
    assert run["forced_raw"]["status"] == "ready", run["forced_raw"]
    assert run["forced_raw"]["file_type"] == "Raw Binary", run["forced_raw"]


def test_arm_assembly_is_respelled(run):
    assert run["arm"]["status"] == "ready", run["arm"]
    asm = run["arm_asm"]
    for line, result in asm.items():
        assert result["is_error"] is False, (line, result)
    assert asm["NOP"]["assembled_as"] == ["NOP -> nop"]
    assert asm["MOV R0, #1"]["assembled_as"] == ["MOV R0, #1 -> mov r0, #1"]
    assert asm["ldr r0, [r1, #4]"]["assembled_as"] == ["ldr r0, [r1, #4] -> ldr r0,[r1,#4]"]
    assert asm["bx lr"]["assembled_as"] == []


@pytest.mark.skipif(not shutil.which("objcopy"), reason="objcopy not installed")
def test_analyzer_errors_reach_the_caller(run):
    # 12.0.3 puts the exception's class between the two: "...import:
    # ghidra.app.util.bin.format.dwarf.DWARFException: Unsupported unitType 3, ...".
    head, tail = "Error during DWARFAnalyzer import: ", "Unsupported unitType 3, DW_UT_partial"

    def is_partial_error(line: str) -> bool:
        return line.startswith(head) and line.endswith(tail)

    assert run["partial"]["status"] == "ready", run["partial"]
    log = [w.removeprefix("Analysis log: ") for w in run["partial"]["warnings"]]
    assert any(
        w != line and is_partial_error(line)
        for w, line in zip(run["partial"]["warnings"], log, strict=True)
    ), run["partial"]
    rerun = run["partial_rerun"]
    assert rerun["is_error"] is False, rerun
    assert len(rerun["messages"]) == 1 and is_partial_error(rerun["messages"][0]), rerun
