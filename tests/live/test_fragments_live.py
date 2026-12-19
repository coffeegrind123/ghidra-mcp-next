# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""find_trap_functions / mark_trap_functions and find_outlined_functions /
inline_outlined_functions on fixtures/frags (AArch64 -Oz -moutline, x86-64), each
build with symbols (truth) and stripped (the detector alone).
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

FIXTURES = Path(__file__).with_name("fixtures") / "frags"
ARCHES = ["arm64", "x64"]
TRAP_TEXT = {"arm64": "brk #0x1", "x64": "UD2"}
TRAP_ONLY = {"die_plain", "die_code", "die_chain"}


async def _open(rec: Recorder, path: Path) -> str:
    opened = await rec("open_database", file_path=str(path), run_auto_analysis=True)
    rec.database = opened["database"]
    await rec("wait_for_analysis", database=rec.database)
    return rec.database


async def _scenario(work: Path, arch: str) -> dict[str, Any]:
    supervisor = Path(sys.executable).with_name("re-mcp-ghidra")
    env = {**os.environ, "GHIDRA_INSTALL_DIR": GHIDRA}
    out: dict[str, Any] = {}
    for name in (f"libfrags_{arch}.so", f"libfrags_{arch}_stripped.so"):
        shutil.copy(FIXTURES / name, work / name)
    async with Client(StdioTransport(str(supervisor), [], env=env), timeout=900) as client:
        rec = Recorder(client)
        await _open(rec, work / f"libfrags_{arch}.so")
        # Ghidra may mark die_code noreturn itself (die_chain's call falls into the
        # next function); clear both so the fixpoint has a chain to follow.
        for name in ("die_code", "die_chain"):
            await rec.tool("set_function_flags", address=name, noreturn=False)
        out["traps"] = await rec.tool("find_trap_functions")
        out["checked_before"] = await rec.tool("decompile_function", address="checked")
        out["mark"] = await rec.tool("mark_trap_functions")
        out["checked_after"] = await rec.tool("decompile_function", address="checked")
        out["traps_after"] = await rec.tool("find_trap_functions")
        out["outlined"] = await rec.tool("find_outlined_functions")
        out["use1_before"] = await rec.tool("decompile_function", address="use1")
        out["inline"] = await rec.tool("inline_outlined_functions")
        out["use1_after"] = await rec.tool("decompile_function", address="use1")
        first = (out["outlined"]["items"] or [{"address": "checked"}])[0]["address"]
        out["inline_again"] = await rec.tool(
            "inline_outlined_functions", addresses=["checked", first]
        )

        await _open(rec, work / f"libfrags_{arch}_stripped.so")
        out["stripped_traps"] = await rec.tool("find_trap_functions")
        out["stripped_outlined"] = await rec.tool("find_outlined_functions")
    return out


@pytest.fixture(scope="module", params=ARCHES)
def run(request, tmp_path_factory: pytest.TempPathFactory) -> tuple[str, dict[str, Any]]:
    return request.param, asyncio.run(_scenario(tmp_path_factory.mktemp("frags"), request.param))


def _ok(result: dict[str, Any]) -> dict[str, Any]:
    assert not result["is_error"], result
    return result


def _code(result: dict[str, Any]) -> str:
    return _ok(result)["decompiled_code"]


def test_trap_only_functions_found_with_the_chain(run):
    arch, r = run
    items = {i["name"]: i for i in _ok(r["traps"])["items"]}
    assert set(items) == TRAP_ONLY, items
    for name in ("die_plain", "die_code"):
        assert any(TRAP_TEXT[arch] in t for t in items[name]["traps"]), items[name]
    # die_chain has no trap of its own: found on the fixpoint's second pass.
    assert items["die_chain"]["traps"] == [], items["die_chain"]
    assert items["die_chain"]["via"] == ["die_code"], items["die_chain"]


def test_mark_makes_callers_stop_at_the_trap(run):
    _, r = run
    found = {i["address"] for i in _ok(r["traps"])["items"]}
    mark = _ok(r["mark"])
    assert set(mark["marked"]) == found and mark["not_detected"] == [], mark
    assert _code(r["checked_before"]).count("does not return") == 0
    assert _code(r["checked_after"]).count("does not return") == 2, _code(r["checked_after"])
    after = _ok(r["traps_after"])
    assert after["total"] == 0 and after["already_noreturn"] >= 2, after


def test_outlined_fragments_named_and_detected(run):
    arch, r = run
    items = _ok(r["outlined"])["items"]
    if arch == "x64":
        assert items == [], items
        return
    assert len(items) >= 2, items
    for i in items:
        assert i["name"].startswith("OUTLINED_FUNCTION_"), i
        assert i["reasons"][0] == "named OUTLINED_FUNCTION", i
        assert any(x.startswith(("reads x", "clobbers x")) for x in i["reasons"][1:]), i


def test_inline_restores_the_real_calls(run):
    arch, r = run
    if arch == "x64":
        assert _ok(r["inline"])["marked"] == []
        return
    marked = _ok(r["inline"])["marked"]
    assert marked == [i["address"] for i in r["outlined"]["items"]]
    before, after = _code(r["use1_before"]), _code(r["use1_after"])
    assert "OUTLINED_FUNCTION_" in before.split("{", 1)[1], before
    assert "OUTLINED_FUNCTION_" not in after.split("{", 1)[1], after
    assert after.count("sink4(") == 2, after
    assert "extraout_" not in after and "unaff_" not in after, after
    again = _ok(r["inline_again"])
    assert again["marked"] == [] and again["not_detected"] == ["checked"], again
    assert again["already"] == len(marked), again


def test_stripped_builds_match_the_truth(run):
    _, r = run
    truth_traps = {i["address"] for i in r["traps"]["items"]}
    stripped_traps = {i["address"] for i in _ok(r["stripped_traps"])["items"]}
    # Ghidra marks some of the chain noreturn on its own; die_plain it never does.
    assert stripped_traps and stripped_traps <= truth_traps, (stripped_traps, truth_traps)
    stripped = _ok(r["stripped_outlined"])["items"]
    truth = [i["address"] for i in r["outlined"]["items"]]
    assert [i["address"] for i in stripped] == truth, (stripped, truth)
    for i in stripped:
        assert "named OUTLINED_FUNCTION" not in i["reasons"], i
