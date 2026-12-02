# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Peripheral memory: uninitialized and volatile blocks.

Measured on 12.2 with the decompiler respecting read-only flags (Ghidra's default): a
zero-filled read-only block folds every read from it into the constant 0, so a
function that adds two device registers decompiles to "return 0;". An uninitialized
block keeps the loads; a volatile one keeps each read as written.
"""

from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path
from typing import Any

import pytest
from fastmcp import Client
from fastmcp.client.transports import StdioTransport

from tests.live.test_ghidra_live import GHIDRA, Recorder, pytestmark  # noqa: F401

LANGUAGE = "x86:LE:64:default"
BASE = 0x1000
# One function per block, 0x10 apart: mov eax,[reg0]; add eax,[reg0+4]; ret
REGIONS = {"zero": 0x40000000, "uninit": 0x50000000, "volatile": 0x60000000, "later": 0x70000000}
BLOCK = 0x1000


def _reader(register: int) -> bytes:
    load = bytes.fromhex("8b0425") + register.to_bytes(4, "little")
    add = bytes.fromhex("030425") + (register + 4).to_bytes(4, "little")
    return (load + add + b"\xc3").ljust(0x10, b"\xcc")


async def _scenario(work: Path) -> dict[str, Any]:
    blob = work / "periph.bin"
    blob.write_bytes(b"".join(_reader(r) for r in REGIONS.values()))
    supervisor = Path(sys.executable).with_name("re-mcp-ghidra")
    env = {**os.environ, "GHIDRA_INSTALL_DIR": GHIDRA}
    out: dict[str, Any] = {}
    async with Client(StdioTransport(str(supervisor), [], env=env), timeout=900) as client:
        rec = Recorder(client)
        opened = await rec(
            "open_database",
            file_path=str(blob),
            loader="BinaryLoader",
            language=LANGUAGE,
            loader_options={"Base Address": hex(BASE)},
        )
        rec.database = opened["database"]
        await rec("wait_for_analysis", database=rec.database)

        def span(key: str) -> dict[str, str]:
            return {"start_address": hex(REGIONS[key]), "end_address": hex(REGIONS[key] + BLOCK)}

        out["zero"] = await rec.tool(
            "create_memory_block", name="zero", permissions="R--", **span("zero")
        )
        out["uninit"] = await rec.tool(
            "create_memory_block",
            name="uninit",
            permissions="R--",
            contents="uninitialized",
            **span("uninit"),
        )
        out["volatile"] = await rec.tool(
            "create_memory_block",
            name="volatile",
            permissions="R--",
            contents="uninitialized",
            volatile=True,
            **span("volatile"),
        )
        # A zero-filled read-only block made volatile afterwards stops folding.
        await rec.tool("create_memory_block", name="later", permissions="R--", **span("later"))
        out["made_volatile"] = await rec.tool(
            "set_memory_block_permissions",
            address=hex(REGIONS["later"]),
            permissions="R--",
            volatile=True,
        )
        out["blocks"] = await rec.tool("list_memory_blocks")

        out["c"] = {}
        for index, key in enumerate(REGIONS):
            entry = hex(BASE + 0x10 * index)
            await rec.tool("create_function", address=entry)
            result = await rec.tool("decompile_function", address=entry)
            out["c"][key] = result.get("decompiled_code", str(result))
        await rec("close_database", database=rec.database, save=False)
    return out


@pytest.fixture(scope="module")
def run(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return asyncio.run(_scenario(tmp_path_factory.mktemp("memblocks")))


def _block(run: dict[str, Any], name: str) -> dict[str, Any]:
    return next(b for b in run["blocks"]["items"] if b["name"] == name)


def test_read_only_zero_block_folds_and_warns(run):
    # The control: without it the other assertions could pass on a decompiler that
    # never folds anything.
    assert "return 0;" in run["c"]["zero"], run["c"]["zero"]
    assert run["zero"]["is_error"] is False, run["zero"]
    assert any("uninitialized" in w for w in run["zero"]["warnings"]), run["zero"]


def test_uninitialized_block_keeps_the_loads(run):
    assert run["uninit"]["is_error"] is False, run["uninit"]
    assert run["uninit"]["warnings"] == [], run["uninit"]
    assert _block(run, "uninit")["initialized"] is False
    c = run["c"]["uninit"]
    assert "return 0;" not in c and "50000000" in c and "50000004" in c, c


def test_volatile_block_keeps_the_reads(run):
    assert run["volatile"]["is_error"] is False, run["volatile"]
    assert _block(run, "volatile")["volatile"] is True
    assert _block(run, "uninit")["volatile"] is False
    c = run["c"]["volatile"]
    assert "return 0;" not in c and "60000000" in c, c


def test_volatile_set_on_an_existing_block(run):
    assert run["made_volatile"]["is_error"] is False, run["made_volatile"]
    assert run["made_volatile"]["volatile"] is True, run["made_volatile"]
    assert _block(run, "later")["volatile"] is True
    c = run["c"]["later"]
    assert "return 0;" not in c and "70000000" in c, c
