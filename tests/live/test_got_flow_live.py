# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""repair_got_flow on fixtures/gotflow: -fno-plt shared libraries (x86-64, AArch64)
whose own functions call each other through GOT slots. gf_get ends in a GOT call
to the noreturn gf_index_fail, so its decompile runs on into gf_after; gf_forward,
gf_pick and gf_via_slot end in tail jumps through a slot.
"""

from __future__ import annotations

import asyncio
import os
import re
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest
from fastmcp import Client
from fastmcp.client.transports import StdioTransport

from tests.live.test_ghidra_live import GHIDRA, Recorder, pytestmark  # noqa: F401

FIXTURES = Path(__file__).with_name("fixtures") / "gotflow"
X64 = FIXTURES / "libgotflow_x64.so"
ARM64 = FIXTURES / "libgotflow_arm64_stripped.so"
# gf_after's body: what gf_get's decompile shows when it runs past the call.
SPLICED = "* param_3 + 7"
NORETURN = "Subroutine does not return"

# Takes gf_after's code into gf_get, as Ghidra does when a noreturn call's
# fallthrough reaches a function it has not found: remove gf_after, regrow
# gf_get, and store a switch override on gf_get for an address in that code.
_MERGE = """
from ghidra.app.cmd.disassemble import DisassembleCommand
from ghidra.app.cmd.function import CreateFunctionCmd
from ghidra.util.task import TaskMonitor
fm = currentProgram.getFunctionManager()
listing = currentProgram.getListing()
by_name = {str(f.getName()): f for f in fm.getFunctions(True)}
out = {}
for host_name, name in (("gf_get", "gf_after"), ("gf_index_fail", "gf_forward")):
    host, gone = by_name[host_name], by_name[name]
    entry = gone.getEntryPoint()
    last = listing.getInstructionContaining(gone.getBody().getMaxAddress())
    fm.removeFunction(entry)
    for ins in listing.getInstructions(host.getBody(), True):
        if ins.getFlowType().isCall() and listing.getInstructionAt(ins.getFallThrough()) is None:
            DisassembleCommand(ins.getFallThrough(), None, True).applyTo(currentProgram)
    CreateFunctionCmd.fixupFunctionBody(currentProgram, host, TaskMonitor.DUMMY)
    out[name] = {"entry": str(entry), "last": str(last.getAddress()),
                 "absorbed": host.getBody().contains(entry)}
return out
"""

# A switch override stored on gf_get for an address in gf_after's absorbed code.
# One the decompiler no longer reaches after a split killed its process on ls.
_OVERRIDE = """
from java.util import ArrayList
from re_mcp_ghidra.tools.switches import _new_override
fm = currentProgram.getFunctionManager()
get = [f for f in fm.getFunctions(True) if str(f.getName()) == "gf_get"][0]
dests = ArrayList()
dests.add(toAddr(ENTRY))
_new_override(get, toAddr(LAST), dests).writeOverride(get)
return True
"""

_STATE = """
from re_mcp_ghidra.tools.switches import _override_cases
fm = currentProgram.getFunctionManager()
by_name = {str(f.getName()): f for f in fm.getFunctions(True)}
get = by_name["gf_get"]
after = fm.getFunctionAt(toAddr(ENTRY))
forward = fm.getFunctionAt(toAddr(FORWARD))
last = toAddr(LAST)
return {
    "new_function": after is not None,
    "get_holds_entry": get.getBody().contains(toAddr(ENTRY)),
    "override_on_get": _override_cases(currentProgram, get, last) is not None,
    "override_on_new": after is not None
    and _override_cases(currentProgram, after, last) is not None,
    "forward_function": forward is not None,
    "index_fail_holds_forward": by_name["gf_index_fail"].getBody().contains(toAddr(FORWARD)),
}
"""


# Constant propagation past a noreturn call takes the panic's argument for the next
# function's and "resolves" its CALL [RAX] to a string (0x6c963c in Rust coreutils ls).
_FALSE_FUNCTION = """
from ghidra.program.model.address import AddressSet
from ghidra.program.model.symbol import RefType, SourceType
fm = currentProgram.getFunctionManager()
at = currentProgram.getMemory().getBlock(".dynstr").getStart().add(1)
unit = currentProgram.getListing().getCodeUnitContaining(at)
currentProgram.getListing().clearCodeUnits(unit.getMinAddress(), unit.getMaxAddress(), False)
fm.createFunction(None, at, AddressSet(at), SourceType.DEFAULT)
site = next(iter(currentProgram.getListing().getGlobalFunctions("gf_after"))).getEntryPoint()
currentProgram.getReferenceManager().addMemoryReference(
    site, at, RefType.COMPUTED_CALL, SourceType.ANALYSIS, 0)
return {"at": str(at), "site": str(site)}
"""
_FALSE_LEFT = """
at = currentProgram.getMemory().getBlock(".dynstr").getStart().add(1)
refs = currentProgram.getReferenceManager().getReferencesTo(at)
return {
    "function": currentProgram.getFunctionManager().getFunctionAt(at) is not None,
    "calls": sum(1 for r in refs if r.getReferenceType().isCall()),
}
"""


async def _open(rec: Recorder, path: Path) -> None:
    opened = await rec("open_database", file_path=str(path), run_auto_analysis=True)
    rec.database = opened["database"]
    await rec("wait_for_analysis", database=rec.database)


async def _c(rec: Recorder, name: str) -> str:
    r = await rec.tool("decompile_function", address=name)
    return r.get("decompiled_code", "") if not r["is_error"] else f"ERROR {r}"


async def _execute(rec: Recorder, code: str) -> dict[str, Any]:
    r = await rec("execute", database=rec.database, code=code)
    assert not r["is_error"], r
    return r["result"]


def _fill(code: str, merged: dict[str, Any]) -> str:
    after, forward = merged["gf_after"], merged["gf_forward"]
    return (
        code.replace("ENTRY", repr(after["entry"]))
        .replace("LAST", repr(after["last"]))
        .replace("FORWARD", repr(forward["entry"]))
    )


async def _scenario(work: Path) -> dict[str, Any]:
    supervisor = Path(sys.executable).with_name("re-mcp-ghidra")
    env = {**os.environ, "GHIDRA_INSTALL_DIR": GHIDRA}
    for src in (X64, ARM64):
        shutil.copy(src, work / src.name)
    split = work / "libgotflow_x64_split.so"
    shutil.copy(X64, split)
    out: dict[str, Any] = {}
    async with Client(StdioTransport(str(supervisor), [], env=env), timeout=900) as client:
        rec = Recorder(client)
        await _open(rec, work / X64.name)
        out["before"] = await _c(rec, "gf_get")
        out["one"] = await rec.tool("repair_got_flow", function="gf_get")
        out["one_c"] = await _c(rec, "gf_get")
        out["undo"] = await rec.tool("undo")
        out["undo_c"] = await _c(rec, "gf_get")
        out["all"] = await rec.tool("repair_got_flow", verify=True)
        out["all_c"] = {n: await _c(rec, n) for n in ("gf_get", "gf_forward", "gf_pick")}
        out["again"] = await rec.tool("repair_got_flow")

        out["false_plant"] = await _execute(rec, _FALSE_FUNCTION)
        out["false"] = await rec.tool("repair_got_flow")
        out["false_left"] = await _execute(rec, _FALSE_LEFT)

        await _open(rec, split)
        merged = await _execute(rec, _MERGE)
        out["merged"] = merged
        out["merged_c"] = await _c(rec, "gf_get")
        await _execute(rec, _fill(_OVERRIDE, merged))
        out["split"] = await rec.tool("repair_got_flow", verify=True)
        out["split_state"] = await _execute(rec, _fill(_STATE, merged))
        out["split_c"] = await _c(rec, "gf_get")

        await _open(rec, work / ARM64.name)
        out["arm64"] = await rec.tool("repair_got_flow", verify=True)
        names = ("gf_get", "gf_index_fail", "gf_forward", "gf_pick", "gf_via_slot")
        out["arm64_c"] = {n: await _c(rec, n) for n in names}
        out["arm64_again"] = await rec.tool("repair_got_flow")
        out["arm64_calls"] = await rec.tool("list_call_prototypes", address="gf_get")
        typed = "void gf_index_fail(int index, int count, int extra)"
        await rec.tool("set_function_prototype", address="gf_index_fail", type_string=typed)
        out["arm64_typed_c"] = await _c(rec, "gf_get")
        out["arm64_typed_calls"] = await rec.tool("list_call_prototypes", address="gf_get")
    return out


@pytest.fixture(scope="module")
def run(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return asyncio.run(_scenario(tmp_path_factory.mktemp("gotflow")))


def _ok(result: dict[str, Any]) -> dict[str, Any]:
    assert not result["is_error"], result
    return result


def test_decompile_runs_into_the_next_function_before(run):
    assert SPLICED in run["before"], run["before"]
    assert NORETURN not in run["before"]


def test_one_function(run):
    one = _ok(run["one"])
    assert one["noreturn_marked"] == 2, one  # gf_die, then gf_index_fail through it
    assert one["noreturn_calls"] == 1 and one["tail_calls"] == 0, one
    assert NORETURN in run["one_c"] and SPLICED not in run["one_c"], run["one_c"]


def test_undo_restores(run):
    _ok(run["undo"])
    assert run["undo_c"] == run["before"]


def test_whole_program(run):
    r = _ok(run["all"])
    # gf_get -> gf_index_fail, gf_index_fail -> gf_die; gf_forward, both of gf_pick's
    # (one is a call), and gf_via_slot's jump through its own constant pointer.
    assert r["noreturn_calls"] == 2, r
    assert r["tail_calls"] == 3, r
    assert r["new_functions"] == 0 and r["skipped"] == 0, r
    assert r["spliced_before"] >= 1 and r["spliced_after"] == 0, r
    assert r["still_failing"] == [], r
    assert SPLICED not in run["all_c"]["gf_get"], run["all_c"]
    assert "gf_get(" in run["all_c"]["gf_forward"], run["all_c"]
    assert "gf_after(" in run["all_c"]["gf_pick"], run["all_c"]


def test_second_run_changes_nothing(run):
    again = _ok(run["again"])
    assert again["noreturn_marked"] == 0, again
    assert again["noreturn_calls"] == again["tail_calls"] == again["new_functions"] == 0, again
    assert again["already"] == 5, again


def _hex(addr: str) -> str:
    return "0x" + addr.lstrip("0").upper()


def test_functions_split_from_merged_bodies(run):
    merged = run["merged"]
    assert merged["gf_after"]["absorbed"] and merged["gf_forward"]["absorbed"], merged
    assert SPLICED in run["merged_c"], run["merged_c"]
    split = _ok(run["split"])
    # gf_after: a slot target (gf_pick) inside gf_get; gf_forward: after gf_index_fail's
    # noreturn call, where its unwind FDE starts.
    assert split["new_functions"] == 2, split
    assert split["overrides_moved"] == 1, split
    made = {i["target"] for i in split["items"] if i["change"] == "new_function"}
    assert made == {_hex(merged["gf_after"]["entry"]), _hex(merged["gf_forward"]["entry"])}
    state = run["split_state"]
    assert state == {
        "new_function": True,
        "get_holds_entry": False,
        "override_on_get": False,
        "override_on_new": True,
        "forward_function": True,
        "index_fail_holds_forward": False,
    }, state
    # The test's override sits on gf_after's ret, which no decompile can use: it
    # moved with that code, and gf_get no longer carries it.
    assert split["still_failing"] == [_hex(merged["gf_after"]["entry"])], split
    assert NORETURN in run["split_c"] and SPLICED not in run["split_c"], run["split_c"]


def test_aarch64_adrp_ldr_branch(run):
    r = _ok(run["arm64"])
    assert r["noreturn_marked"] == 2, r
    assert r["noreturn_calls"] == 2 and r["tail_calls"] == 3, r
    assert r["spliced_after"] == 0 and r["still_failing"] == [], r
    assert NORETURN in run["arm64_c"]["gf_get"], run["arm64_c"]
    again = _ok(run["arm64_again"])
    assert again["already"] == 5 and again["arguments_set"] == 0, again


@pytest.mark.parametrize(
    ("function", "call"),
    [
        ("gf_get", "gf_index_fail(param_3,param_2)"),  # x1 only passes through
        ("gf_index_fail", "gf_die(param_2 + param_1 * 0x1f)"),
        ("gf_forward", "gf_get(param_1,param_2,param_2 + -1)"),
        ("gf_pick", "gf_after(param_2)"),
        ("gf_via_slot", "gf_hidden(param_1 + 1)"),
    ],
)
def test_aarch64_calls_do_not_pass_their_own_target(run, function, call):
    assert _ok(run["arm64"])["arguments_set"] == 5, run["arm64"]
    code = re.sub(r"FUN_[0-9a-f]+\(", "gf_hidden(", run["arm64_c"][function])
    assert call in re.sub(r"\((?:long|ulong|undefined8)\)", "", code), code


def test_a_prototype_on_the_callee_replaces_the_measured_one(run):
    assert _ok(run["arm64_calls"])["total"] == 1, run["arm64_calls"]
    assert _ok(run["arm64_typed_calls"])["total"] == 0, run["arm64_typed_calls"]
    (args,) = re.findall(r"gf_index_fail\((.*?)\);", run["arm64_typed_c"])
    assert args.count(",") == 2, run["arm64_typed_c"]


def test_x86_64_calls_need_no_prototype(run):
    assert _ok(run["all"])["arguments_set"] == 0, run["all"]


def test_function_on_data_is_removed(run):
    r = _ok(run["false"])
    (row,) = [i for i in r["items"] if i["change"] == "false_function"]
    assert (row["status"], row["target"]) == ("applied", _hex(run["false_plant"]["at"])), row
    assert r["false_functions"] == 1 and _ok(run["all"])["false_functions"] == 0, r
    assert run["false_left"] == {"function": False, "calls": 0}, run["false_left"]
