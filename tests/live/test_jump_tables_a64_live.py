# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""recover_jump_tables on AArch64: fixtures/jumptab by clang and by GCC, label tables
written by hand (fixtures/steptab, not position-independent) and a computed goto
(fixtures/threaded).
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
CLANG, GCC = "jumptab_arm64", "jumptab_arm64_gcc"
BINARIES = {CLANG: "jumptab", GCC: "jumptab", "steptab_arm64": "steptab"}
BINARIES["threaded_arm64"] = "threaded"
FUNCTIONS = {
    CLANG: ("unbounded", "folded", "mixed", "masked"),
    GCC: ("unbounded", "folded", "mixed", "masked"),
    "steptab_arm64": ("st_format", "st_run"),
    "threaded_arm64": ("th_run", "th_virtual"),
}
# Different targets of each function's jumps, in address order. GCC reads masked's index
# 0 apart from the table.
TARGETS = {
    CLANG: {"unbounded": [8], "folded": [9], "mixed": [6, 10], "masked": [8]},
    GCC: {"mixed": [6, 10], "masked": [7]},
    "steptab_arm64": {"st_format": [8, 8], "st_run": [6] * 6},
    "threaded_arm64": {"th_run": [8] * 8},
}
CONSTANTS = {
    "st_format": [f"0x5a0{n}" for n in range(1, 9)],
    "st_run": [f"0x5b0{n}" for n in range(1, 7)],
    "th_run": [f"0x7a0{n}" for n in range(1, 9)],
}

_READ = """
listing = currentProgram.getListing()
out = {"code": sum(int(i.getLength()) for i in listing.getInstructions(True)), "targets": {}}
for name in NAMES:
    f = next(iter(listing.getGlobalFunctions(name)))
    jumps = [i for i in listing.getInstructions(f.getBody(), True)
             if i.getFlowType().isJump() and i.getFlowType().isComputed()]
    out["targets"][name] = [sorted({str(r.getToAddress()) for r in i.getReferencesFrom()
                                    if r.getReferenceType().isJump()}) for i in jumps]
return out
"""


async def _one(client: Client, name: str, work: Path) -> dict[str, Any]:
    rec = Recorder(client)
    shutil.copy(FIXTURES / BINARIES[name] / name, work / name)
    opened = await rec("open_database", file_path=str(work / name), run_auto_analysis=True)
    rec.database = opened["database"]
    await rec("wait_for_analysis", database=rec.database)
    read = f"NAMES = {FUNCTIONS[name]!r}\n{_READ}"
    out: dict[str, Any] = {"before": await rec("execute", database=rec.database, code=read)}
    out["result"] = await rec.tool("recover_jump_tables", verify=True)
    out["after"] = await rec("execute", database=rec.database, code=read)
    out["c"] = {}
    for function in FUNCTIONS[name]:
        r = await rec.tool("decompile_function", address=function)
        out["c"][function] = r.get("decompiled_code", "") if not r["is_error"] else f"ERROR {r}"
    out["again"] = await rec.tool("recover_jump_tables")
    return out


async def _scenario(work: Path) -> dict[str, Any]:
    supervisor = Path(sys.executable).with_name("re-mcp-ghidra")
    env = {**os.environ, "GHIDRA_INSTALL_DIR": GHIDRA}
    async with Client(StdioTransport(str(supervisor), [], env=env), timeout=900) as client:
        return {name: await _one(client, name, work) for name in BINARIES}


@pytest.fixture(scope="module")
def run(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return asyncio.run(_scenario(tmp_path_factory.mktemp("a64")))


@pytest.mark.parametrize(
    ("name", "function"), [(name, f) for name, counts in TARGETS.items() for f in counts]
)
def test_every_case_is_a_target(run, name, function):
    targets = run[name]["after"]["result"]["targets"][function]
    assert [len(t) for t in targets] == TARGETS[name][function], targets


@pytest.mark.parametrize("name", BINARIES)
def test_all_applied_and_a_second_run_changes_nothing(run, name):
    result, again = run[name]["result"], run[name]["again"]
    assert not result["is_error"] and result["supported"], result
    assert result["skipped"] == 0 and result["still_failing"] == [], result
    assert again["applied"] == again["skipped"] == again["disassembled"] == 0, again
    assert again["complete"] == result["complete"] + result["applied"], again
    assert run[name]["after"]["result"]["code"] >= run[name]["before"]["result"]["code"]


def test_lengths(run):
    rows = {(i["function"], i["entries"]): i["length_rule"] for i in run[CLANG]["result"]["items"]}
    assert rows["unbounded", 8] == "next_reference", rows
    assert rows["folded", 9] == "enum_fold", rows
    # Two adjacent byte tables: the second one's code is not disassembled yet when the
    # first is measured.
    assert rows["mixed", 6] == "next_reference" and rows["mixed", 10] == "bound", rows


def test_padding_after_a_gcc_table_is_no_case(run):
    # 10 byte entries, then two zeros up to the next object: they would lead to the
    # instruction after the jump, a case of the function's other switch.
    first, second = run[GCC]["after"]["result"]["targets"]["mixed"]
    assert not set(first) & set(second), (first, second)


def test_two_level_table(run):
    rows = [i for i in run["steptab_arm64"]["result"]["items"] if i["function"] == "st_format"]
    assert [i["entries"] for i in rows] == [8, 8], rows
    assert rows[0]["length_rule"] == "classes", rows


@pytest.mark.parametrize("name", ["steptab_arm64", "threaded_arm64"])
def test_label_tables_show_every_handler(run, name):
    for function, code in run[name]["c"].items():
        missing = [c for c in CONSTANTS.get(function, []) if c not in code.lower()]
        assert not missing, code


@pytest.mark.parametrize("function", FUNCTIONS[CLANG])
def test_clang_switches_decompile(run, function):
    code = run[CLANG]["c"][function]
    assert "switch" in code and "Could not recover jumptable" not in code, code


def test_virtual_tail_call_is_left_alone(run):
    r = run["threaded_arm64"]
    before, after = (r[k]["result"]["targets"]["th_virtual"] for k in ("before", "after"))
    assert before == after, after
