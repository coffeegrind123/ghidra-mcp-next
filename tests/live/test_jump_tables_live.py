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
ARM64 = FIXTURES / "frags" / "libfrags_arm64.so"
FUNCTIONS = ("unbounded", "folded", "mixed", "masked")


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
    for src in (BINARY, LOG, ARM64):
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
        out["import"] = await rec.tool("import_coverage", path=str(work / LOG.name), label="run")
        out["covered"] = await rec.tool("recover_jump_tables", label="run", override="never")
        out["no_label"] = await rec.tool("recover_jump_tables", label="nosuch")

        await _open(rec, work / ARM64.name)
        out["arm64"] = await rec.tool("recover_jump_tables")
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


def test_unknown_label(run):
    assert run["no_label"]["is_error"] and run["no_label"]["error_type"] == "NotFound"


def test_other_architectures_are_unsupported(run):
    arm = _ok(run["arm64"])
    assert arm["supported"] is False and "AARCH64" in arm["note"], arm
    assert arm["scanned"] == 0, arm
