# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""find_capabilities / mark_capabilities: capa rules on ../gotcall/gotcall.

gotcall's got_direct calls getenv("GOTCALL_HOME") through a GOT slot with no
PLT; got_loaded calls strtol through a register. fixtures/capa holds three
rules written for it: a function-scope rule (getenv and the string), a library
rule (getenv, basic block) and a file-scope rule (format elf).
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
RULES = FIXTURES / "capa"

pytest.importorskip("capa.rules")


async def _scenario(work: Path) -> dict[str, Any]:
    supervisor = Path(sys.executable).with_name("re-mcp-ghidra")
    env = {k: v for k, v in os.environ.items() if k != "GHIDRA_MCP_CAPA_RULES"}
    env["GHIDRA_INSTALL_DIR"] = GHIDRA
    out: dict[str, Any] = {}
    async with Client(StdioTransport(str(supervisor), [], env=env), timeout=900) as client:
        rec = Recorder(client)
        got = work / "gotcall"
        shutil.copy(FIXTURES / "gotcall" / got.name, got)
        opened = await rec("open_database", file_path=str(got), run_auto_analysis=True)
        rec.database = opened["database"]
        await rec("wait_for_analysis", database=rec.database)
        rules = str(RULES)

        out["no_rules"] = await rec.tool("find_capabilities")
        # Nothing cached yet: only that function is matched.
        out["one_first"] = await rec.tool(
            "find_capabilities", rules_path=rules, function="got_direct"
        )
        out["all"] = await rec.tool("find_capabilities", rules_path=rules)
        out["again"] = await rec.tool("find_capabilities", rules_path=rules)
        out["lib"] = await rec.tool("find_capabilities", rules_path=rules, include_lib=True)
        out["ns"] = await rec.tool(
            "find_capabilities", rules_path=rules, namespace="executable", include_lib=True
        )
        out["loaded"] = await rec.tool(
            "find_capabilities", rules_path=rules, function="got_loaded", include_lib=True
        )
        out["direct"] = (await rec.tool("get_function", address="got_direct"))["start"]
        out["mark"] = await rec.tool("mark_capabilities", rules_path=rules, include_lib=True)
        out["bookmarks"] = await rec.tool("list_bookmarks", category="capa")
    return out


@pytest.fixture(scope="module")
def run(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return asyncio.run(_scenario(tmp_path_factory.mktemp("capa")))


def _names(result: dict[str, Any]) -> list[str]:
    assert not result["is_error"], result
    return [r["rule"] for r in result["items"]]


def test_refuses_without_rules(run):
    r = run["no_rules"]
    assert r["is_error"] and r["error_type"] == "NotAvailable"
    assert "GHIDRA_MCP_CAPA_RULES" in r["error"]


def test_function_only_run_before_cache(run):
    r = run["one_first"]
    assert _names(r) == ["read gotcall home variable"]
    assert r["functions_scanned"] == 1 and not r["cached"]


def test_whole_program_matches(run):
    r = run["all"]
    # Library rules are hidden by default; the file rule has no address.
    assert _names(r) == ["elf file", "read gotcall home variable"]
    assert r["rules_loaded"] == 3 and r["functions_scanned"] > 1 and not r["cached"]
    elf, home = r["items"]
    assert elf["scope"] == "file"
    assert elf["matches"] == [{"address": None, "function": None, "function_name": None}]
    assert home["scope"] == "function"
    assert home["attack"] == ["Discovery::System Information Discovery [T1082]"]
    assert home["matches"] == [
        {"address": run["direct"], "function": run["direct"], "function_name": "got_direct"}
    ]


def test_cached_until_the_program_changes(run):
    assert run["again"]["cached"]
    assert _names(run["again"]) == _names(run["all"])


def test_filters(run):
    assert "call getenv" in _names(run["lib"])
    assert _names(run["ns"]) == ["elf file"]
    # got_loaded reads strtol into a register: none of the rules match there.
    assert _names(run["loaded"]) == []
    assert run["loaded"]["cached"]


def test_mark_capabilities_bookmarks(run):
    m = run["mark"]
    assert not m["is_error"], m
    assert m["category"] == "capa" and m["cached"]
    bms = {b["address"]: b["description"] for b in run["bookmarks"]["items"]}
    # Function match at got_direct's entry; the lib rule at its call's block.
    assert bms[run["direct"]].startswith("read gotcall home variable [T1082]")
    assert any("call getenv" in d for d in bms.values())
    assert m["bookmarks"] == len(bms)
    assert {b["type"] for b in run["bookmarks"]["items"]} == {"Info"}
