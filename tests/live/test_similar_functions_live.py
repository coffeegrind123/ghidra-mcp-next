# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""find_similar_functions on fixtures/cryptotab/cryptotab.

use_sbox, use_k256, use_crc, use_td and use_chacha are five-instruction siblings
(each loads one table); use_sbox and use_k256 compile to the same shape.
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

FIXTURE = Path(__file__).with_name("fixtures") / "cryptotab" / "cryptotab"
SIBLINGS = {"use_k256", "use_crc", "use_td", "use_chacha"}


async def _scenario(work: Path) -> dict[str, Any]:
    supervisor = Path(sys.executable).with_name("re-mcp-ghidra")
    env = {**os.environ, "GHIDRA_INSTALL_DIR": GHIDRA}
    out: dict[str, Any] = {}
    async with Client(StdioTransport(str(supervisor), [], env=env), timeout=900) as client:
        rec = Recorder(client)
        binary = work / FIXTURE.name
        shutil.copy(FIXTURE, binary)
        opened = await rec("open_database", file_path=str(binary), run_auto_analysis=True)
        rec.database = opened["database"]
        await rec("wait_for_analysis", database=rec.database)
        find = "find_similar_functions"
        out["small"] = await rec.tool(find, address="use_sbox", min_instructions=1, limit=6)
        out["default"] = await rec.tool(find, address="use_sbox")
        out["named"] = await rec.tool(find, address="main", names="named", limit=50)
        out["unnamed"] = await rec.tool(find, address="main", names="unnamed", limit=50)
        out["rename"] = await rec.tool("rename_function", address="use_crc", new_name="crc_user")
        out["after"] = await rec.tool(find, address="use_sbox", min_instructions=1, limit=6)
        out["missing"] = await rec.tool(find, address="no_such_function")
    return out


@pytest.fixture(scope="module")
def run(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return asyncio.run(_scenario(tmp_path_factory.mktemp("similar")))


def _names(result: dict[str, Any]) -> list[str]:
    assert not result["is_error"], result
    return [i["name"] for i in result["items"]]


def test_siblings_rank_first_and_self_is_left_out(run):
    r = run["small"]
    names = _names(r)
    assert r["function"] == "use_sbox"
    assert "use_sbox" not in names
    assert names[0] == "use_k256" and r["items"][0]["score"] == 1.0, r
    assert set(names) >= SIBLINGS, names
    scores = [i["score"] for i in r["items"]]
    assert scores == sorted(scores, reverse=True)


def test_min_instructions_drops_short_candidates(run):
    r = run["default"]
    assert all(i["instructions"] >= 8 for i in r["items"]), r
    assert not SIBLINGS & set(_names(r))
    assert r["candidates"] < run["small"]["candidates"]


def test_names_filter(run):
    named, unnamed = run["named"]["items"], run["unnamed"]["items"]
    assert named and not any(i["is_default_name"] for i in named)
    assert all(i["is_default_name"] for i in unnamed)


def test_a_rename_reaches_the_cached_signatures(run):
    assert not run["rename"]["is_error"], run["rename"]
    names = _names(run["after"])
    assert "crc_user" in names and "use_crc" not in names, names


def test_an_unknown_function_is_refused(run):
    assert run["missing"]["is_error"], run["missing"]
