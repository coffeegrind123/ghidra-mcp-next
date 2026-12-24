# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""repair_tail_jumps on fixtures/tailjump: clang -Os folds tail calls into conditional
jumps (tj_guard -> tj_slow; tj_first, tj_second -> tj_shared; tj_only -> tj_lone), which
Ghidra leaves as jumps, and gcc -O2 gives a function's cold part an unwind entry of its own.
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

FIXTURES = Path(__file__).with_name("fixtures") / "tailjump"
SLOW = "0x1234"  # only in tj_slow
SHARED = "0x5678"  # only in tj_shared
LONE = "0x6789"  # only in tj_lone, which nothing but tj_only refers to
COLD = "0x4321"  # only in cp_split's cold part

# Merge tj_slow into tj_guard's body, as a followed jump does.
_MERGE = """
from ghidra.app.cmd.function import CreateFunctionCmd
from ghidra.util.task import TaskMonitor
fm = currentProgram.getFunctionManager()
by_name = {str(f.getName()): f for f in fm.getFunctions(True)}
host, gone = by_name["tj_guard"], by_name["tj_slow"]
entry = gone.getEntryPoint()
fm.removeFunction(entry)
CreateFunctionCmd.fixupFunctionBody(currentProgram, host, TaskMonitor.DUMMY)
return {"entry": str(entry), "absorbed": host.getBody().contains(entry)}
"""


# A flow reference to cs_guessed's cold part from jumps in two functions.
_JUMP_TO_COLD = """
from ghidra.program.model.symbol import RefType, SourceType
fm = currentProgram.getFunctionManager()
listing = currentProgram.getListing()
cold = next(iter(currentProgram.getSymbolTable().getSymbols("cs_guessed.cold"))).getAddress()
sources = []
for name in ("cs_guessed", "cs_bounded"):
    func = next(iter(listing.getGlobalFunctions(name)))
    jump = next(i for i in listing.getInstructions(func.getBody(), True)
                if i.getFlowType().isJump() and i.getFlowType().isConditional())
    ref = currentProgram.getReferenceManager().addMemoryReference(
        jump.getAddress(), cold, RefType.CONDITIONAL_JUMP, SourceType.USER_DEFINED, 0)
    sources.append(str(jump.getAddress()))
return {"cold": str(cold), "sources": sources}
"""


# jumptab's mixed (clang, AArch64): LDP x29,x30,[sp],#32; B.HI to a block that is only
# `B cother`, then the second table. The B.HI goes straight to cother instead, as GCC's
# and hand-written code does (glibc's __memmove_chk: JB __chk_fail, then memmove's tables).
_LDP_B_HI = bytes.fromhex("fd7bc2a8") + (0x54000008 | 0x40 >> 2 << 5).to_bytes(4, "little")
_TO_COTHER = (0x54000008 | (0x11284 - 0x1146C >> 2 & 0x7FFFF) << 5).to_bytes(4, "little")
_NO_RETURN = """
func = next(iter(currentProgram.getListing().getGlobalFunctions("cother")))
func.setNoReturn(True)
return str(func.getEntryPoint())
"""


def _jump_to_cother(data: bytes) -> bytes:
    assert data.count(_LDP_B_HI) == 1
    return data.replace(_LDP_B_HI, _LDP_B_HI[:4] + _TO_COTHER)


async def _open(rec: Recorder, path: Path) -> None:
    opened = await rec("open_database", file_path=str(path), run_auto_analysis=True)
    rec.database = opened["database"]
    await rec("wait_for_analysis", database=rec.database)


async def _c(rec: Recorder, name: str) -> str:
    r = await rec.tool("decompile_function", address=name)
    return r.get("decompiled_code", "") if not r["is_error"] else f"ERROR {r}"


async def _scenario(work: Path) -> dict[str, Any]:
    supervisor = Path(sys.executable).with_name("re-mcp-ghidra")
    env = {**os.environ, "GHIDRA_INSTALL_DIR": GHIDRA}
    for name in ("tailjump", "coldpart"):
        shutil.copy(FIXTURES / name, work / name)
    shutil.copy(FIXTURES.parent / "coldswitch" / "coldswitch", work / "coldswitch")
    patched = _jump_to_cother((FIXTURES.parent / "jumptab" / "jumptab_arm64").read_bytes())
    (work / "jumptab").write_bytes(patched)
    merged = work / "tailjump_merged"
    shutil.copy(FIXTURES / "tailjump", merged)
    names = ("tj_guard", "tj_first", "tj_second", "tj_only")
    out: dict[str, Any] = {}
    async with Client(StdioTransport(str(supervisor), [], env=env), timeout=900) as client:
        rec = Recorder(client)
        await _open(rec, work / "tailjump")
        out["before"] = {n: await _c(rec, n) for n in names}
        out["one"] = await rec.tool("repair_tail_jumps", function="tj_guard")
        out["one_c"] = {n: await _c(rec, n) for n in names}
        out["undo"] = await rec.tool("undo")
        out["undo_c"] = {n: await _c(rec, n) for n in names}
        out["all"] = await rec.tool("repair_tail_jumps", verify=True)
        out["all_c"] = {n: await _c(rec, n) for n in names}
        out["again"] = await rec.tool("repair_tail_jumps")

        await _open(rec, merged)
        out["merged"] = await rec("execute", database=rec.database, code=_MERGE)
        out["split"] = await rec.tool("repair_tail_jumps", verify=True)
        out["split_c"] = await _c(rec, "tj_guard")

        await _open(rec, work / "coldpart")
        out["cold_before"] = await _c(rec, "cp_split")
        out["cold"] = await rec.tool("repair_tail_jumps")
        out["cold_c"] = await _c(rec, "cp_split")

        # Its cold part starts inside cs_bounded's frame. A planted jump from there makes
        # it a target of two functions, which would pass for a shared function.
        await _open(rec, work / "coldswitch")
        out["framed_plant"] = await rec("execute", database=rec.database, code=_JUMP_TO_COLD)
        out["framed"] = await rec.tool("repair_tail_jumps")

        await _open(rec, work / "jumptab")
        await rec.tool("recover_jump_tables")
        out["table_control"] = await rec.tool("repair_tail_jumps")
        out["table_control_c"] = await _c(rec, "mixed")
        await rec.tool("undo")
        out["cother"] = await rec("execute", database=rec.database, code=_NO_RETURN)
        out["table"] = await rec.tool("repair_tail_jumps", verify=True)
        out["table_c"] = await _c(rec, "mixed")
        out["table_again"] = await rec.tool("repair_tail_jumps")
    return out


@pytest.fixture(scope="module")
def run(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return asyncio.run(_scenario(tmp_path_factory.mktemp("tailjump")))


def _ok(result: dict[str, Any]) -> dict[str, Any]:
    assert not result["is_error"], result
    return result


def test_callee_code_in_the_caller_before(run):
    assert SLOW in run["before"]["tj_guard"], run["before"]
    assert SHARED in run["before"]["tj_first"], run["before"]
    assert SHARED in run["before"]["tj_second"], run["before"]


def test_one_function(run):
    one = _ok(run["one"])
    assert one["tail_calls"] == one["conditional"] == 1, one
    assert SLOW not in run["one_c"]["tj_guard"], run["one_c"]
    assert "tj_slow(" in run["one_c"]["tj_guard"], run["one_c"]
    assert run["one_c"]["tj_first"] == run["before"]["tj_first"]


def test_undo_restores(run):
    _ok(run["undo"])
    assert run["undo_c"] == run["before"]


def test_whole_program(run):
    r = _ok(run["all"])
    assert r["unwind_starts"] > 0 and r["conditional"] == 4, r
    assert r["spliced_before"] >= 4 and r["spliced_after"] == 0, r
    assert r["still_failing"] == [], r
    evidence = {i["function"]: i["evidence"] for i in r["items"] if i["status"] == "applied"}
    assert evidence["tj_guard"] == "called", r
    assert evidence["tj_first"] == evidence["tj_second"] == "shared", r
    assert evidence["tj_only"] == "stack", r
    assert LONE in run["before"]["tj_only"] and LONE not in run["all_c"]["tj_only"], run
    assert "tj_lone(" in run["all_c"]["tj_only"], run["all_c"]
    for name in ("tj_first", "tj_second"):
        assert "tj_shared(" in run["all_c"][name] and SHARED not in run["all_c"][name]


def test_second_run_changes_nothing(run):
    again = _ok(run["again"])
    assert again["tail_calls"] == again["new_functions"] == 0, again
    assert again["already"] >= 4, again


def test_function_merged_into_its_caller(run):
    merged = _ok(run["merged"])["result"]
    assert merged["absorbed"], merged
    split = _ok(run["split"])
    made = [i["target"] for i in split["items"] if i["change"] == "new_function"]
    assert made == ["0x" + merged["entry"].lstrip("0").upper()], split
    assert split["spliced_after"] == 0, split
    assert SLOW not in run["split_c"], run["split_c"]


def test_cold_part_stays_in_its_function(run):
    cold = _ok(run["cold"])
    assert cold["tail_calls"] == cold["new_functions"] == 0, cold
    assert COLD in run["cold_before"], run["cold_before"]
    assert run["cold_c"] == run["cold_before"]


def test_target_inside_a_frame_is_never_a_tail_call(run):
    plant = _ok(run["framed_plant"])["result"]
    framed = _ok(run["framed"])
    rows = [i for i in framed["items"] if i["target"] == "0x" + plant["cold"].lstrip("0").upper()]
    assert len(rows) == 2, framed
    assert {(r["status"], r["evidence"]) for r in rows} == {("skipped", "shared")}, rows
    assert all("inside a frame" in r["reason"] for r in rows), rows


def test_noreturn_target_beside_a_jump_table_stays_a_jump(run):
    # A callee that returns is no trouble.
    assert _ok(run["table_control"])["conditional"] == 1, run["table_control"]
    assert "cother(" in run["table_control_c"], run["table_control_c"]
    _ok(run["cother"])
    assert _ok(run["table"])["still_failing"] == [], run["table"]
    assert "switch" in run["table_c"], run["table_c"]
    for r in (run["table"], _ok(run["table_again"])):
        assert r["conditional"] == 0, r
        (row,) = [i for i in r["items"] if i["status"] == "skipped"]
        assert row["function"] == "mixed" and "does not return" in row["reason"], row
    assert run["table_again"]["tail_calls"] == 0, run["table_again"]
