# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""emulate_function's stack arguments, memory presets and written-memory report.

Fixture emucall (emucall.c, built by fixtures.yml): the same functions as an
x86-64 ELF (sum8's last two arguments on the stack) and an i386 PE DLL (every
argument on the stack; purge_caller calls the stdcall import Sleep).

- sum8(1..8) weights each argument by its position: 204.
- xor_out("abcd", 4) xors with the global key into the global out, adds 4 to the
  global counter (100) and returns it; with key preset to 01020304 out holds
  60606060, and out and counter are the only memory written.
- deref(p) with p an unmapped address preset to 41 returns 42.
- purge_caller(1234) returns 1234 only if the stubbed Sleep popped its argument.
- xor_out with its counter update patched to `lock xadd [counter], eax` returns
  the old counter (100) and leaves 104 in it. x86 marks the lock prefix with the
  LOCK and UNLOCK userops, which the old EmulatorHelper could not run.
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

FIXTURES = Path(__file__).with_name("fixtures") / "emucall"
SUM8 = [{"value": v} for v in range(1, 9)]
POINTER = 0x30000000
# xor_out's `counter += n` (add then mov) as one `lock xadd [counter], eax`,
# same length: offset from xor_out, and the bytes.
LOCKED = {
    "emucall_x64.so": (0x53, "f00fc101"),  # add (%rcx),%eax; mov %eax,(%rcx)
    "emucall_x86.dll": (0x3A, "f00fc10540300010909090"),  # add/mov 0x10003040
}


async def _calls(rec: Recorder) -> dict[str, Any]:
    out = {"sum8": await rec.tool("emulate_function", address="sum8", arguments=SUM8)}
    out["xor"] = await rec.tool(
        "emulate_function", address="xor_out", arguments=[{"text": "abcd"}, {"value": 4}]
    )
    out["xor_preset"] = await rec.tool(
        "emulate_function",
        address="xor_out",
        arguments=[{"text": "abcd"}, {"value": 4}],
        memory=[{"address": "key", "hex": "01020304"}],
    )
    out["deref"] = await rec.tool(
        "emulate_function",
        address="deref",
        arguments=[{"value": POINTER}],
        memory=[{"address": hex(POINTER), "value": 41, "size": 4}],
    )
    return out


async def _locked(rec: Recorder, name: str) -> dict[str, Any]:
    """Patch xor_out's counter update to a lock-prefixed xadd and run it."""
    offset, code = LOCKED[name]
    entry = int((await rec.tool("get_function", address="xor_out"))["start"], 16)
    patched = await rec.tool("patch_bytes", address=hex(entry + offset), hex_bytes=code)
    assert not patched["is_error"], patched
    return await rec.tool(
        "emulate_function", address="xor_out", arguments=[{"text": "abcd"}, {"value": 4}]
    )


async def _scenario(work: Path) -> dict[str, Any]:
    supervisor = Path(sys.executable).with_name("re-mcp-ghidra")
    env = {**os.environ, "GHIDRA_INSTALL_DIR": GHIDRA}
    out: dict[str, Any] = {}
    async with Client(StdioTransport(str(supervisor), [], env=env), timeout=900) as client:
        for name in ("emucall_x64.so", "emucall_x86.dll"):
            binary = work / name
            shutil.copy(FIXTURES / name, binary)
            rec = Recorder(client)
            opened = await rec("open_database", file_path=str(binary), run_auto_analysis=True)
            rec.database = opened["database"]
            await rec("wait_for_analysis", database=rec.database)
            out[name] = await _calls(rec)
            out[name]["locked"] = await _locked(rec, name)
            if name.endswith(".dll"):
                out[name]["purge"] = await rec.tool(
                    "emulate_function", address="purge_caller", arguments=[{"value": 1234}]
                )
    return out


@pytest.fixture(scope="module")
def run(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return asyncio.run(_scenario(tmp_path_factory.mktemp("emustack")))


BINARIES = ["emucall_x64.so", "emucall_x86.dll"]


def _returned(result: dict[str, Any]) -> int:
    assert not result["is_error"], result
    assert result["stopped"] == "returned" and result["error"] is None, result
    return int(result["value"], 16) & 0xFFFFFFFF


@pytest.mark.parametrize("binary", BINARIES)
def test_stack_arguments(run, binary):
    assert _returned(run[binary]["sum8"]) == 204


@pytest.mark.parametrize("binary", BINARIES)
def test_globals_written(run, binary):
    plain = run[binary]["xor"]
    assert _returned(plain) == 104
    by_name = {w["name"]: w for w in plain["memory_written"]}
    assert by_name["out"]["hex"] == "2a273a45", plain["memory_written"]

    preset = run[binary]["xor_preset"]
    assert _returned(preset) == 104
    written = sorted((w["name"], w["size"], w["hex"]) for w in preset["memory_written"])
    assert written == [("counter", 4, "68000000"), ("out", 4, "60606060")], written
    assert preset["memory_written_ranges"] == 2


@pytest.mark.parametrize("binary", BINARIES)
def test_preset_at_unmapped_address(run, binary):
    assert _returned(run[binary]["deref"]) == 42


def test_stdcall_import_pops_its_arguments(run):
    purge = run["emucall_x86.dll"]["purge"]
    assert _returned(purge) == 1234
    assert [c["name"] for c in purge["stubbed_calls"]] == ["Sleep"], purge["stubbed_calls"]


@pytest.mark.parametrize("binary", BINARIES)
def test_lock_prefix(run, binary):
    locked = run[binary]["locked"]
    assert _returned(locked) == 100
    by_name = {w["name"]: w["hex"] for w in locked["memory_written"]}
    assert by_name["counter"] == "68000000", locked["memory_written"]
