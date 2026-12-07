# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""find_image_base on raw images opened with BinaryLoader, then set_image_base.

The images come from tests/test_base_search_pure._image: code-like noise, a
string pool and a table of absolute pointers to the strings, laid out for a known
base. LE's base is a multiple of 0x100 but not of 0x1000, so the default
alignment matters; BE is opened at 0x1000 so delta differs from base.
"""

from __future__ import annotations

import asyncio
import os
import random
import sys
from pathlib import Path
from typing import Any

import pytest
from fastmcp import Client
from fastmcp.client.transports import StdioTransport

from tests.live.test_ghidra_live import GHIDRA, Recorder, pytestmark  # noqa: F401
from tests.test_base_search_pure import _image

LE_BASE = 0x08004200
BE_BASE = 0x80060000
BE_LOADED_AT = 0x1000


async def _open(rec: Recorder, path: Path, language: str, **params: Any) -> str:
    opened = await rec(
        "open_database",
        file_path=str(path),
        loader="BinaryLoader",
        language=language,
        run_auto_analysis=False,
        **params,
    )
    assert not opened["is_error"], opened
    await rec("wait_for_analysis", database=opened["database"])
    return opened["database"]


async def _scenario(work: Path) -> dict[str, Any]:
    supervisor = Path(sys.executable).with_name("re-mcp-ghidra")
    env = {**os.environ, "GHIDRA_INSTALL_DIR": GHIDRA}
    le = work / "le.bin"
    le.write_bytes(_image(LE_BASE, "<"))
    be = work / "be.bin"
    be.write_bytes(_image(BE_BASE, ">"))
    noise = work / "noise.bin"
    noise.write_bytes(random.Random(3).randbytes(1 << 18))
    out: dict[str, Any] = {}
    async with Client(StdioTransport(str(supervisor), [], env=env), timeout=900) as client:
        rec = Recorder(client)

        rec.database = await _open(rec, le, "ARM:LE:32:v8")
        out["le"] = await rec.tool("find_image_base")
        out["le_coarse"] = await rec.tool("find_image_base", alignment=0x1000)
        out["rebase"] = await rec.tool("set_image_base", delta=out["le"]["candidates"][0]["delta"])
        out["blocks"] = await rec.tool("list_memory_blocks")
        out["no_block"] = await rec.tool("find_image_base", block_address="0x1")
        await rec("close_database", database=rec.database, save=False)

        rec.database = await _open(
            rec, be, "MIPS:BE:32:default", loader_options={"Base Address": hex(BE_LOADED_AT)}
        )
        out["be"] = await rec.tool("find_image_base", byte_order="program")
        out["be_as_little"] = await rec.tool("find_image_base", byte_order="little")
        await rec("close_database", database=rec.database, save=False)

        rec.database = await _open(rec, noise, "ARM:LE:32:v8")
        out["noise"] = await rec.tool("find_image_base")
    return out


@pytest.fixture(scope="module")
def run(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return asyncio.run(_scenario(tmp_path_factory.mktemp("imagebase")))


def _ok(result: dict[str, Any]) -> dict[str, Any]:
    assert not result["is_error"], result
    return result


def test_little_endian_base_and_delta(run):
    r = _ok(run["le"])
    assert r["confident"] and r["byte_order"] == "little" and r["pointer_size"] == 4
    assert int(r["block_start"], 16) == 0
    best = r["candidates"][0]
    assert int(best["base"], 16) == LE_BASE
    assert int(best["delta"], 16) == LE_BASE
    assert r["strings_found"] == r["strings_used"] == 60


def test_alignment_too_coarse_for_the_base_misses_it(run):
    r = _ok(run["le_coarse"])
    assert all(int(c["base"], 16) != LE_BASE for c in r["candidates"])


def test_delta_moves_the_image_there(run):
    assert int(_ok(run["rebase"])["new_base"], 16) == LE_BASE
    starts = [int(b["start"], 16) for b in _ok(run["blocks"])["items"]]
    assert LE_BASE in starts


def test_big_endian_with_the_block_not_at_zero(run):
    r = _ok(run["be"])
    assert r["confident"] and r["byte_order"] == "big"
    assert int(r["block_start"], 16) == BE_LOADED_AT
    best = r["candidates"][0]
    assert int(best["base"], 16) == BE_BASE
    assert int(best["delta"], 16) == BE_BASE - BE_LOADED_AT


def test_wrong_byte_order_is_not_confident(run):
    assert not _ok(run["be_as_little"])["confident"]


def test_noise_is_not_confident(run):
    assert not _ok(run["noise"])["confident"]


def test_address_outside_memory_is_refused(run):
    r = run["no_block"]
    assert r["is_error"] and r["error_type"] in ("NotFound", "InvalidAddress"), r
