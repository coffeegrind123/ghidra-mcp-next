# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""close_database when the save fails: refused, the database stays open with its changes.

Reproduced before the fix: edit, delete the project's .rep directory, close_database
returned {"status": "closed"} and the edit was gone. The save failed inside the
worker, which released the program anyway, and the supervisor never read the
error.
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

from tests.live.test_ghidra_live import GHIDRA, SAMPLE, Recorder, pytestmark  # noqa: F401

RENAME = """
from ghidra.program.model.symbol import SourceType
f = program.getFunctionManager().getFunctions(True).next()
f.setName("close_probe", SourceType.USER_DEFINED)
return str(f.getName())
"""


async def _scenario(work: Path) -> dict[str, Any]:
    binary = work / "sample"
    shutil.copy(SAMPLE, binary)
    supervisor = Path(sys.executable).with_name("re-mcp-ghidra")
    env = {**os.environ, "GHIDRA_INSTALL_DIR": GHIDRA}
    out: dict[str, Any] = {}
    async with Client(StdioTransport(str(supervisor), [], env=env), timeout=900) as client:
        rec = Recorder(client)
        opened = await rec("open_database", file_path=str(binary))
        db = opened["database"]
        await rec("wait_for_analysis", database=db)
        out["rename"] = await rec("execute", database=db, code=RENAME)

        shutil.rmtree(work / "ghidra_projects" / "sample.rep")
        out["close"] = await rec("close_database", database=db)
        out["listed"] = await rec("list_databases")
        out["still_renamed"] = await rec(
            "execute",
            database=db,
            read_only=True,
            code="return currentProgram.getFunctionManager().getFunctions(True).next().getName()",
        )
        out["discard"] = await rec("close_database", database=db, save=False)
    return out


@pytest.fixture(scope="module")
def run(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return asyncio.run(_scenario(tmp_path_factory.mktemp("closesave")))


def test_failed_save_refuses_to_close(run):
    assert run["rename"]["result"] == "close_probe", run["rename"]
    close = run["close"]
    assert close["is_error"] is True, close
    assert "still open" in close["error"], close
    ids = [d["database"] for d in run["listed"]["databases"]]
    assert ids, run["listed"]
    assert run["still_renamed"]["result"] == "close_probe", run["still_renamed"]


def test_close_without_save_then_succeeds(run):
    discard = run["discard"]
    assert discard["is_error"] is False, discard
    assert discard["status"] == "closed"
    assert discard["saved"] is False
