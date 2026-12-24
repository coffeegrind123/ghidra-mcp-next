# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""recover_jump_tables on targets a table in the jump's own unwind entry does not give:
cases in a function's cold part (fixtures/coldswitch, gcc -O2, with and without a frame)
and the labels of a computed goto (fixtures/threaded).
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
BINARIES = ("coldswitch", "coldswitch_frameless", "threaded")
# Constants the cold cases of each function store.
COLD_CASES = {
    "cs_bounded": ("0xc01d1", "0xc01d2", "0xc01d3"),
    "cs_guessed": ("0xc01d4", "0xc01d5"),
}
ENTRIES = {"cs_bounded": 9, "cs_guessed": 7}
HANDLERS = 8  # labels in threaded.c, and dispatch jumps

_READ = """
listing = currentProgram.getListing()
fm = currentProgram.getFunctionManager()
out = {}
for name in ("cs_bounded", "cs_guessed", "th_run", "th_virtual"):
    for f in listing.getGlobalFunctions(name):
        jumps = [i for i in listing.getInstructions(f.getBody(), True)
                 if i.getFlowType().isJump() and i.getFlowType().isComputed()]
        targets = [[str(r.getToAddress()) for r in i.getReferencesFrom()
                    if r.getReferenceType().isJump()] for i in jumps]
        owners = sorted({str(fm.getFunctionContaining(toAddr(t)).getName())
                         for ts in targets for t in ts if fm.getFunctionContaining(toAddr(t))})
        out[name] = {"targets": targets, "owners": owners}
return out
"""


# y1's body ran into cs_guessed's cold part, as flow followed past a call that does not
# return does (libc: into fnmatch's).
_OVERRUN = """
from ghidra.app.cmd.disassemble import DisassembleCommand
from ghidra.program.model.address import AddressSet
fm = currentProgram.getFunctionManager()
listing = currentProgram.getListing()
cold = fm.getFunctionAt(next(iter(
    currentProgram.getSymbolTable().getSymbols("cs_guessed.cold"))).getAddress())
entry, body = cold.getEntryPoint(), AddressSet(cold.getBody())
fm.removeFunction(entry)
host = next(iter(listing.getGlobalFunctions("y1")))
host.setBody(host.getBody().union(body))
return {"entry": str(entry), "absorbed": host.getBody().contains(entry)}
"""
_HOST = """
f = next(iter(currentProgram.getListing().getGlobalFunctions("y1")))
return {"start": str(f.getEntryPoint()), "ranges": int(f.getBody().getNumAddressRanges())}
"""


async def _overrun(client: Client, path: Path) -> dict[str, Any]:
    rec = Recorder(client)
    opened = await rec("open_database", file_path=str(path), run_auto_analysis=True)
    rec.database = opened["database"]
    await rec("wait_for_analysis", database=rec.database)
    return {
        "planted": await rec("execute", database=rec.database, code=_OVERRUN),
        "result": await rec.tool("recover_jump_tables"),
        "after": await rec("execute", database=rec.database, code=_READ),
        "host": await rec("execute", database=rec.database, code=_HOST),
        "again": await rec.tool("recover_jump_tables"),
    }


async def _one(client: Client, path: Path) -> dict[str, Any]:
    rec = Recorder(client)
    opened = await rec("open_database", file_path=str(path), run_auto_analysis=True)
    rec.database = opened["database"]
    await rec("wait_for_analysis", database=rec.database)
    out: dict[str, Any] = {"before": await rec("execute", database=rec.database, code=_READ)}
    out["result"] = await rec.tool("recover_jump_tables", verify=True)
    out["after"] = await rec("execute", database=rec.database, code=_READ)
    names = ("th_run", "th_virtual") if path.name == "threaded" else tuple(COLD_CASES)
    out["code"] = {}
    for name in names:
        r = await rec.tool("decompile_function", address=name)
        out["code"][name] = r.get("decompiled_code", "") if not r["is_error"] else f"ERROR {r}"
    out["again"] = await rec.tool("recover_jump_tables")
    return out


async def _scenario(work: Path) -> dict[str, Any]:
    supervisor = Path(sys.executable).with_name("re-mcp-ghidra")
    env = {**os.environ, "GHIDRA_INSTALL_DIR": GHIDRA}
    out = {}
    async with Client(StdioTransport(str(supervisor), [], env=env), timeout=900) as client:
        for name in BINARIES:
            folder = "threaded" if name == "threaded" else "coldswitch"
            shutil.copy(FIXTURES / folder / name, work / name)
            out[name] = await _one(client, work / name)
        shutil.copy(FIXTURES / "coldswitch" / "coldswitch", work / "overrun")
        out["overrun"] = await _overrun(client, work / "overrun")
    return out


@pytest.fixture(scope="module")
def run(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return asyncio.run(_scenario(tmp_path_factory.mktemp("targets")))


@pytest.mark.parametrize("name", BINARIES[:2])
@pytest.mark.parametrize("function", list(COLD_CASES))
def test_cases_in_the_cold_part(run, name, function):
    r = run[name]
    assert not r["result"]["is_error"], r["result"]
    after = r["after"]["result"][function]
    assert len(set(after["targets"][0])) == ENTRIES[function], after
    # The cold part is in the function, not one of its own.
    assert after["owners"] == [function], after
    for constant in COLD_CASES[function]:
        assert constant in r["code"][function], r["code"][function]


@pytest.mark.parametrize("name", BINARIES[:2])
def test_guessed_table_is_not_cut_at_its_first_cold_case(run, name):
    rows = {i["function"]: i for i in run[name]["result"]["items"]}
    row = rows["cs_guessed"]
    assert (row["status"], row["entries"]) == ("applied", ENTRIES["cs_guessed"]), row


def test_every_dispatch_jump_reaches_every_label(run):
    r = run["threaded"]
    assert not r["result"]["is_error"], r["result"]
    rows = [i for i in r["result"]["items"] if i["function"] == "th_run"]
    assert len(rows) == HANDLERS, r["result"]
    assert {(i["status"], i["length_rule"], i["entries"]) for i in rows} == {
        ("applied", "labels", HANDLERS)
    }, rows
    targets = r["after"]["result"]["th_run"]["targets"]
    assert len(targets) == HANDLERS and all(set(t) == set(targets[0]) for t in targets), targets


def test_one_dispatch_jump_shows_every_handler(run):
    # An override on each of them is quadratic: ls's 94 jumps to 84 labels then time out.
    r = run["threaded"]
    assert [i["override"] for i in r["result"]["items"]].count(True) == 1, r["result"]
    code = r["code"]["th_run"].lower()
    missing = [n for n in range(1, HANDLERS + 1) if f"0x7a0{n}" not in code]
    assert not missing, code


def test_virtual_tail_call_is_not_a_computed_goto(run):
    r = run["threaded"]
    assert r["after"]["result"]["th_virtual"] == r["before"]["result"]["th_virtual"], r["after"]
    assert "th_virtual" not in {i["function"] for i in r["result"]["items"]}


@pytest.mark.parametrize("name", BINARIES)
def test_second_run_changes_nothing(run, name):
    again = run[name]["again"]
    assert again["applied"] == again["skipped"] == again["disassembled"] == 0, again
    assert again["complete"] == (HANDLERS if name == "threaded" else 2), again


def test_cold_part_another_functions_body_ran_into(run):
    r = run["overrun"]
    assert r["planted"]["result"]["absorbed"], r["planted"]
    row = {i["function"]: i for i in r["result"]["items"]}["cs_guessed"]
    assert (row["status"], row["entries"]) == ("applied", ENTRIES["cs_guessed"]), row
    assert "out of y1, which ran into it" in row["reason"], row
    assert r["after"]["result"]["cs_guessed"]["owners"] == ["cs_guessed"], r["after"]
    assert r["host"]["result"]["ranges"] == 1, r["host"]
    assert r["again"]["applied"] == r["again"]["skipped"] == 0, r["again"]
