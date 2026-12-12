# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""emulate_function on committed fixtures.

- gotcall (x86-64 ELF): main follows got_direct and got_loaded, whose imports
  (getenv, strtol through GOT slots) are stubbed to return 0, so main returns 1.
- cryptotab (x86-64 ELF): use_sbox(1) reads the AES S-box from the program: 0x7c;
  0x55 with aes_sbox[1] preset to 0x55.
- jninatives_thumb (ARMv7 Thumb): widget_scale_int(env, self, 14) returns 42, with
  the return address in lr.
"""

from __future__ import annotations

import asyncio
import os
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest
from fastmcp import Client
from fastmcp.client.transports import StdioTransport

from tests.live.test_ghidra_live import GHIDRA, Recorder, pytestmark  # noqa: F401

FIXTURES = Path(__file__).with_name("fixtures")


async def _open(client: Client, work: Path, rel: str) -> Recorder:
    binary = work / Path(rel).name
    shutil.copy(FIXTURES / rel, binary)
    rec = Recorder(client)
    opened = await rec("open_database", file_path=str(binary), run_auto_analysis=True)
    rec.database = opened["database"]
    await rec("wait_for_analysis", database=rec.database)
    return rec


async def _scenario(work: Path) -> dict[str, Any]:
    supervisor = Path(sys.executable).with_name("re-mcp-ghidra")
    env = {**os.environ, "GHIDRA_INSTALL_DIR": GHIDRA}
    out: dict[str, Any] = {}
    async with Client(StdioTransport(str(supervisor), [], env=env), timeout=900) as client:
        rec = await _open(client, work, "gotcall/gotcall")
        out["main"] = await rec.tool("emulate_function", address="main")
        out["thunk"] = await rec.tool("emulate_function", address="getenv")
        out["limit"] = await rec.tool("emulate_function", address="main", max_steps=3)
        out["bad"] = await rec.tool(
            "emulate_function", address="main", arguments=[{"hex": "00", "text": "a"}]
        )

        rec = await _open(client, work, "cryptotab/cryptotab")
        out["sbox"] = await rec.tool(
            "emulate_function", address="use_sbox", arguments=[{"value": 1}]
        )
        out["preset"] = await rec.tool(
            "emulate_function",
            address="use_sbox",
            arguments=[{"value": 1}],
            memory=[{"address": "aes_sbox", "hex": "0055"}],
        )
        out["preset_overlap"] = await rec.tool(
            "emulate_function",
            address="use_sbox",
            arguments=[{"value": 1}],
            memory=[{"address": "0x7E000000", "value": 1}],
        )
        out["buffer"] = await rec.tool(
            "emulate_function",
            address="use_sbox",
            arguments=[{"text": "abc", "size": 8}],
        )

        rec = await _open(client, work, "jninatives/jninatives_thumb.so")
        await rec.tool("apply_jni_natives")  # Ghidra makes no function at these targets
        found = await rec.tool("find_jni_natives")
        scale = next(
            i["function"]
            for i in found["items"]
            if i["name"] == "scale" and i["signature"] == "(I)J"
        )
        out["thumb"] = await rec.tool(
            "emulate_function",
            address=scale,
            arguments=[{"value": 0}, {"value": 0}, {"value": 14}],
        )
    return out


@pytest.fixture(scope="module")
def run(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return asyncio.run(_scenario(tmp_path_factory.mktemp("emu")))


def _ok(result: dict[str, Any]) -> dict[str, Any]:
    assert not result["is_error"], result
    return result


def test_follows_internal_calls_and_stubs_imports(run):
    main = _ok(run["main"])
    assert main["stopped"] == "returned", main
    assert int(main["value"], 16) == 1, main
    names = [c["name"] for c in main["stubbed_calls"]]
    assert names == ["getenv", "strtol"], main["stubbed_calls"]


def test_reads_program_data(run):
    sbox = _ok(run["sbox"])
    assert (sbox["stopped"], int(sbox["value"], 16)) == ("returned", 0x7C), sbox


def test_memory_preset_overrides_program_data(run):
    preset = _ok(run["preset"])
    assert (preset["stopped"], int(preset["value"], 16)) == ("returned", 0x55), preset
    # Presets are setup, not the run's writes; use_sbox writes nothing.
    assert preset["memory_written"] == [] and preset["memory_written_ranges"] == 0, preset


def test_buffers_come_back(run):
    buf = _ok(run["buffer"])
    assert buf["stopped"] == "returned", buf
    assert buf["buffers"][0]["hex"] == "6162630000000000", buf
    assert buf["buffers"][0]["text"] == "abc", buf


def test_thumb_returns_through_lr(run):
    thumb = _ok(run["thumb"])
    assert thumb["stopped"] == "returned", (thumb["error"], thumb["pc"], thumb["steps"])
    assert int(thumb["value"], 16) & 0xFFFFFFFF == 42, thumb


def test_step_limit(run):
    limit = _ok(run["limit"])
    assert (limit["stopped"], limit["steps"], limit["value"]) == ("step_limit", 3, None), limit


def test_refusals(run):
    assert run["thunk"]["is_error"] and run["thunk"]["error_type"] == "InvalidArgument"
    assert run["bad"]["is_error"] and run["bad"]["error_type"] == "InvalidArgument"
    overlap = run["preset_overlap"]
    assert overlap["is_error"] and overlap["error_type"] == "InvalidArgument", overlap
