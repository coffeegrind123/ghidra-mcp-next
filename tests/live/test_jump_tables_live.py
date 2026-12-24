# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""recover_jump_tables on fixtures/jumptab: clang -O2 x86-64 PIE relative tables
with no bounds check (unreachable default), a Rust-style niche fold, an AND mask,
and a bounded switch beside an unbounded one; plus a real drcov log of one run.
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

FIXTURES = Path(__file__).with_name("fixtures")
BINARY = FIXTURES / "jumptab" / "jumptab"
LOG = FIXTURES / "jumptab" / "drcov_jumptab.log"
THUMB = FIXTURES / "jninatives" / "jninatives_thumb.so"
FUNCTIONS = ("unbounded", "folded", "mixed", "masked")

# States measured in ls that kept a table from being read whole, planted one at a time.
# TABLE and CASES are unbounded's: the table's address and its targets in order.
_PLANT_PRELUDE = """
from ghidra.app.cmd.disassemble import DisassembleCommand
from ghidra.app.cmd.function import CreateFunctionCmd
from ghidra.program.model.symbol import RefType, SourceType
listing = program.getListing()
refs = program.getReferenceManager()
def func(name):
    return next(iter(program.getListing().getGlobalFunctions(name)))
def table(name):
    ins = listing.getInstructionAt(func(name).getEntryPoint())
    while str(ins.getMnemonicString()) != "LEA":
        ins = ins.getNext()
    lea = ins
    while str(ins.getMnemonicString()) != "JMP":
        ins = ins.getNext()
    base = lea.getAddress().add(lea.getLength() + program.getMemory().getInt(
        lea.getAddress().add(3)))
    return ins, base
def case(name, k):
    _, base = table(name)
    return base.add(program.getMemory().getInt(base.add(4 * k)))
def code_at(at):
    if listing.getInstructionAt(at) is None:
        DisassembleCommand(at, None, True).applyTo(program, monitor)
    assert listing.getInstructionAt(at) is not None, str(at)
"""
PLANTS = {
    # The jump keeps a target from another function's table.
    "stale_target": """
jump, _ = table("unbounded")
other = case("folded", 0)
code_at(other)
jump.addOperandReference(0, other, RefType.COMPUTED_JUMP, SourceType.ANALYSIS)
""",
    # Code decoded one byte into case 4 (AND AL,imm8), which nothing refers to.
    "junk_code": """
at = case("unbounded", 4)
listing.clearCodeUnits(at, at.add(4), False)
DisassembleCommand(at.add(1), None, False).applyTo(program, monitor)
ins = listing.getInstructionAt(at.add(1))
assert ins is not None and listing.getInstructionAt(at) is None
for r in list(refs.getReferencesTo(at.add(1))):
    refs.delete(r)
""",
    # Constant propagation "resolved" a register operand into the table.
    "propagated_reference": """
_, base = table("unbounded")
src = func("folded").getEntryPoint()  # MOVZX EAX,byte ptr [RDI]
refs.addMemoryReference(src, base.add(5), RefType.READ, SourceType.ANALYSIS, 1)
""",
    # A function made at a case: a thunk (case 0 is only a jump) and a plain one.
    "false_functions": """
for name in ("unbounded", "mixed"):
    at = case(name, 0)
    code_at(at)
    assert CreateFunctionCmd(at).applyTo(program), name
    assert program.getFunctionManager().getFunctionAt(at) is not None, name
""",
    # A target read past another table's end is the jump itself: a merge on the way back.
    "self_reference": """
jump, _ = table("unbounded")
jump.addOperandReference(0, jump.getAddress(), RefType.COMPUTED_JUMP, SourceType.ANALYSIS)
""",
    # mixed's bounded switch: case 'a' is POP RBX; JMP c0, of which only the POP is code.
    "unfinished_case": """
code_at(case("mixed", 0))
lea = listing.getInstructionAt(func("mixed").getEntryPoint())
bounded = max(
    ins.getAddress()
    for ins in listing.getInstructions(lea.getAddress(), True)
    if str(ins.getMnemonicString()) == "LEA"
    and ins.getAddress() < func("masked").getEntryPoint()
)
base = bounded.add(7 + program.getMemory().getInt(bounded.add(3)))
at = base.add(program.getMemory().getInt(base))
code_at(at)
rest = listing.getInstructionAt(at).getFallThrough()
listing.clearCodeUnits(rest, listing.getInstructionAt(rest).getMaxAddress(), False)
assert listing.getInstructionAt(listing.getInstructionAt(at).getFallThrough()) is None
""",
    # The same function, called from elsewhere: it stays.
    "called_case": """
at = case("unbounded", 0)
code_at(at)
assert CreateFunctionCmd(at).applyTo(program)
refs.addMemoryReference(func("folded").getEntryPoint(), at, RefType.UNCONDITIONAL_CALL,
                        SourceType.USER_DEFINED, 0)
""",
}


async def _open(rec: Recorder, path: Path) -> None:
    opened = await rec("open_database", file_path=str(path), run_auto_analysis=True)
    rec.database = opened["database"]
    await rec("wait_for_analysis", database=rec.database)


async def _decompiled(rec: Recorder) -> dict[str, str]:
    out = {}
    for name in FUNCTIONS:
        r = await rec.tool("decompile_function", address=name)
        out[name] = r.get("decompiled_code", "") if not r["is_error"] else f"ERROR {r}"
    return out


async def _switch_targets(rec: Recorder, rows: list[dict]) -> dict[str, int]:
    out = {}
    for row in rows:
        info = await rec.tool("get_switch_info", address=row["address"])
        out[row["address"]] = info["num_cases"]
    return out


async def _scenario(work: Path) -> dict[str, Any]:
    supervisor = Path(sys.executable).with_name("re-mcp-ghidra")
    env = {**os.environ, "GHIDRA_INSTALL_DIR": GHIDRA}
    for src in (BINARY, LOG, THUMB):
        shutil.copy(src, work / src.name)
    out: dict[str, Any] = {}
    async with Client(StdioTransport(str(supervisor), [], env=env), timeout=900) as client:
        rec = Recorder(client)
        await _open(rec, work / BINARY.name)
        out["before"] = await _decompiled(rec)
        out["preview"] = await rec(
            "batch",
            database=rec.database,
            ops=[{"tool": "recover_jump_tables", "params": {}}],
            dry_run=True,
        )
        out["after_preview"] = await _decompiled(rec)
        out["one"] = await rec.tool("recover_jump_tables", function="unbounded")
        out["undo_one"] = await rec.tool("undo")
        out["all"] = await rec.tool("recover_jump_tables", verify=True)
        out["after"] = await _decompiled(rec)
        out["targets"] = await _switch_targets(rec, out["all"].get("items", []))
        out["again"] = await rec.tool("recover_jump_tables")
        out["undo_all"] = await rec.tool("undo")
        out["after_undo"] = await _decompiled(rec)
        out["refs_only"] = await rec.tool("recover_jump_tables", override="never")
        out["refs_only_c"] = await _decompiled(rec)
        out["complete"] = await rec.tool("recover_jump_tables")
        out["complete_c"] = await _decompiled(rec)
        out["undo_complete"] = await rec.tool("undo")
        out["undo_refs_only"] = await rec.tool("undo")
        out["planted"] = {}
        for name, code in PLANTS.items():
            planted = await rec(
                "execute", database=rec.database, code=_PLANT_PRELUDE + code, label=name
            )
            result = await rec.tool("recover_jump_tables")
            out["planted"][name] = {
                "result": result,
                "code": await _decompiled(rec),
                "again": await rec.tool("recover_jump_tables"),
                "functions": await rec.tool("list_functions", filter_pattern="^u0$"),
            }
            assert planted["applied"], planted
            while (await rec.tool("undo"))["step"] != f"MCP: {name}":
                pass
        out["import"] = await rec.tool("import_coverage", path=str(work / LOG.name), label="run")
        out["covered"] = await rec.tool("recover_jump_tables", label="run", override="never")
        out["no_label"] = await rec.tool("recover_jump_tables", label="nosuch")

        await _open(rec, work / THUMB.name)
        out["thumb"] = await rec.tool("recover_jump_tables")
    return out


@pytest.fixture(scope="module")
def run(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return asyncio.run(_scenario(tmp_path_factory.mktemp("jumptab")))


def _ok(result: dict[str, Any]) -> dict[str, Any]:
    assert not result["is_error"], result
    return result


def _rows(result: dict[str, Any]) -> dict[str, list[dict]]:
    by_function: dict[str, list[dict]] = {}
    for row in _ok(result)["items"]:
        by_function.setdefault(row["function"], []).append(row)
    return by_function


def _calls(code: str) -> set[str]:
    """The case labels, calls and strings of a decompiled switch."""
    return set(re.findall(r"case \w+|\w+\(\)|\"\w+\"", code))


def test_preview_changes_nothing(run):
    preview = _ok(run["preview"])
    assert preview["results"][0]["applied"] > 0, preview
    assert run["after_preview"] == run["before"]


def test_one_function(run):
    one = _rows(run["one"])
    assert set(one) == {"unbounded"}, one
    (row,) = one["unbounded"]
    assert row["status"] == "applied" and row["entries"] == 8, row
    assert row["length_rule"] == "next_reference" and row["refs_before"] < 8, row


def test_every_table_recovered(run):
    rows = _rows(run["all"])
    assert {"unbounded", "folded", "mixed"} <= set(rows), rows
    rules = {(f, r["length_rule"], r["entries"]) for f, rs in rows.items() for r in rs}
    assert ("unbounded", "next_reference", 8) in rules, rules
    assert ("folded", "enum_fold", 9) in rules, rules
    assert ("mixed", "next_reference", 6) in rules, rules
    # Ghidra's own switch analysis resolves the AND 7 table: already complete.
    if "masked" in rows:
        assert ("masked", "mask", 8) in rules, rules
    else:
        assert _ok(run["all"])["complete"] >= 1, run["all"]
    for rs in rows.values():
        for r in rs:
            assert r["status"] == "applied", r
    # Its table is followed by the bounded switch's, whose LEA only becomes code with
    # the first table's cases: the guess is cut there once they are disassembled.
    (cut,) = [r for r in rows["mixed"] if r["length_rule"] == "next_reference"]
    assert cut["reason"].startswith("cut at entry 6: the next table"), cut
    assert {r["reason"] for f, rs in rows.items() for r in rs if f != "mixed"} == {""}, rows
    assert _ok(run["all"])["skipped"] == 0, run["all"]


def test_targets_are_references_after(run):
    for row in _ok(run["all"])["items"]:
        assert run["targets"][row["address"]] == row["entries"], (row, run["targets"])


def test_decompiler_shows_the_switches(run):
    for name in ("unbounded", "folded"):
        assert "switch" in run["after"][name], run["after"][name]
        assert "Could not recover jumptable" not in run["after"][name], run["after"][name]
    # The cases tail-call u0..u7, which the decompiler shows inline.
    for case in ('puts("u0")', 'puts("u7")'):
        assert case in run["after"]["unbounded"], run["after"]["unbounded"]


def test_verify_reports_failed_functions(run):
    result = _ok(run["all"])
    assert set(result["decompiles_now"]) | set(result["still_failing"]) == set(
        result["failed_before"]
    ), result
    assert result["still_failing"] == [], result


def test_second_run_finds_them_complete(run):
    again = _ok(run["again"])
    assert again["applied"] == 0 and again["complete"] >= _ok(run["all"])["applied"], again


def test_one_undo_step(run):
    assert "jump" in _ok(run["undo_one"])["step"], run["undo_one"]
    assert "jump" in _ok(run["undo_all"])["step"], run["undo_all"]
    assert run["after_undo"] == run["before"]


def test_complete_table_the_decompiler_misses_gets_an_override(run):
    # override="never" leaves right references the decompiler does not read.
    assert _ok(run["refs_only"])["overrides"] == 0
    assert 'puts("u7")' not in run["refs_only_c"]["unbounded"], run["refs_only_c"]
    rows = _rows(run["complete"])
    for name in ("unbounded", "folded"):
        (row,) = rows[name]
        assert row["override"] and row["decompiler"] == "not_recovered", row
        assert run["complete_c"][name] == run["after"][name]
    assert "masked" not in rows, rows  # the decompiler reads that one right
    _ok(run["undo_complete"])
    _ok(run["undo_refs_only"])


def test_coverage_check(run):
    covered = _ok(run["covered"])
    assert covered["overrides"] == 0, covered
    executed = {f: rs[0]["executed"] for f, rs in _rows(run["covered"]).items()}
    # jumptab 3 c 5: one case of each table ran.
    assert executed["unbounded"] == 1 and executed["folded"] == 1, executed
    assert covered["executed_unreached_count"] == 0, covered


@pytest.mark.parametrize(
    ("name", "note"),
    [
        ("stale_target", ""),
        ("junk_code", "cleared junk code "),
        ("propagated_reference", ""),
        ("false_functions", "removed false function "),
        ("self_reference", ""),
        ("unfinished_case", ""),
    ],
)
def test_wrong_analysis_does_not_shorten_a_table(run, name, note):
    planted = run["planted"][name]
    assert _ok(planted["result"])["skipped"] == 0, planted["result"]
    rows = _rows(planted["result"])
    (row,) = rows["unbounded"]
    assert (row["status"], row["entries"]) == ("applied", 8), row
    assert row["reason"].startswith(note) and bool(row["reason"]) == bool(note), row
    (first, *_) = rows["mixed"]
    assert first["entries"] == 6, first
    # The switches come out whole. (Not compared as text: creating a function at a case
    # makes the decompiler infer int instead of undefined4 for mixed's ch, and print
    # the default as an if before the switch.)
    for function in ("unbounded", "mixed"):
        assert _calls(planted["code"][function]) == _calls(run["after"][function]), name
    assert _ok(planted["again"])["applied"] == 0 and planted["again"]["skipped"] == 0, planted


def test_an_unfinished_case_is_finished(run):
    rows = _rows(run["planted"]["unfinished_case"]["result"])["mixed"]
    (bounded,) = [r for r in rows if r["length_rule"] == "bound"]
    assert (bounded["entries"], bounded["disassembled"]) == (10, 10), bounded


def test_a_case_that_is_called_keeps_its_function(run):
    planted = run["planted"]["called_case"]
    (row,) = _rows(planted["result"])["unbounded"]
    assert row["status"] == "skipped" and "at the entry of" in row["reason"], row
    # u0 itself and the thunk made at the case, which takes its name.
    assert _ok(planted["functions"])["total"] == 2, planted["functions"]


def test_unknown_label(run):
    assert run["no_label"]["is_error"] and run["no_label"]["error_type"] == "NotFound"


def test_other_architectures_are_unsupported(run):
    thumb = _ok(run["thumb"])
    assert thumb["supported"] is False and "ARM" in thumb["note"], thumb
    assert thumb["scanned"] == 0, thumb
