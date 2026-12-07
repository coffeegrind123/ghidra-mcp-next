# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Checkpoints in a local project: add_to_version_control, checkin_file, undo_checkout,
restore_version and get_version_history on ../gotcall/gotcall, with no Ghidra Server.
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


async def _scenario(work: Path) -> dict[str, Any]:
    supervisor = Path(sys.executable).with_name("re-mcp-ghidra")
    env = {**os.environ, "GHIDRA_INSTALL_DIR": GHIDRA}
    out: dict[str, Any] = {}
    async with Client(StdioTransport(str(supervisor), [], env=env), timeout=900) as client:
        rec = Recorder(client)
        got = work / "gotcall"
        shutil.copy(FIXTURES / "gotcall" / got.name, got)
        opened = await rec("open_database", file_path=str(got), run_auto_analysis=True)
        rec.database = opened["database"]
        await rec("wait_for_analysis", database=rec.database)

        async def rename(name: str) -> None:
            r = await rec.tool("rename_function", address=entry, new_name=name)
            assert not r["is_error"], r

        async def name() -> str:
            return (await rec.tool("get_function", address=entry))["name"]

        entry = (await rec.tool("get_function", address="got_direct"))["start"]
        out["before"] = await rec.tool("get_version_state")
        out["history_unversioned"] = await rec.tool("get_version_history")
        out["added"] = await rec.tool("add_to_version_control", comment="analyzed")
        out["added_again"] = await rec.tool("add_to_version_control")
        await rename("step_a")
        out["v2"] = await rec.tool("checkin_file", comment="A")
        await rename("step_b")
        out["v3"] = await rec.tool("checkin_file", comment="B")
        await rename("step_c")  # never checked in
        out["undo"] = await rec.tool("undo_checkout")
        out["after_undo"] = await name()
        out["checkout"] = await rec.tool("checkout_file")
        out["too_far"] = await rec.tool("restore_version", version=9)
        await rename("step_d")
        out["restored"] = await rec.tool("restore_version", version=2)
        out["after_restore"] = await name()
        out["history"] = await rec.tool("get_version_history")
        await rename("step_e")
        out["saved"] = await rec("save_database", database=rec.database)
        out["to_first"] = await rec.tool("restore_version", version=1)
        out["after_first"] = await name()
    return out


@pytest.fixture(scope="module")
def run(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return asyncio.run(_scenario(tmp_path_factory.mktemp("localver")))


def _ok(result: dict[str, Any]) -> dict[str, Any]:
    assert not result["is_error"], result
    return result


def test_unversioned_points_to_add_to_version_control(run):
    assert not _ok(run["before"])["versioned"]
    r = run["history_unversioned"]
    assert r["is_error"] and r["error_type"] == "NotVersioned"
    assert "add_to_version_control" in r["error"]


def test_add_keeps_it_checked_out(run):
    added = _ok(run["added"])
    assert added["versioned"] and added["checked_out"] and added["can_save"]
    assert added["version"] == added["latest_version"] == 1
    assert _ok(run["added_again"])["latest_version"] == 1


def test_checkins_are_checkpoints(run):
    assert _ok(run["v2"])["latest_version"] == 2
    assert _ok(run["v3"])["latest_version"] == 3


def test_undo_checkout_returns_to_last_checkin(run):
    undo = _ok(run["undo"])
    assert not undo["checked_out"] and undo["version"] == 3
    assert run["after_undo"] == "step_b"
    assert _ok(run["checkout"])["checked_out"]


def test_restore_version(run):
    r = run["too_far"]
    assert r["is_error"] and r["error_type"] == "NotFound"
    restored = _ok(run["restored"])
    assert restored["checked_out"] and restored["latest_version"] == 2
    assert run["after_restore"] == "step_a"
    assert [v["comment"] for v in _ok(run["history"])["versions"]] == ["analyzed", "A"]


def test_restore_discards_saved_changes(run):
    _ok(run["saved"])
    first = _ok(run["to_first"])
    assert first["latest_version"] == 1 and first["checked_out"]
    assert run["after_first"] == "got_direct"
