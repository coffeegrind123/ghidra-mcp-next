# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Auto-analysis stops at a deadline and leaves the program marked unanalyzed.

Analysis had no deadline, and ``pyghidra.analyze`` marks the program analyzed
even when its monitor was cancelled, so a stopped analysis would have looked
complete to the VT tools, which refuse unanalyzed programs.

``bash`` takes far longer than the deadlines used here to analyze; ``true`` is the
control that finishes.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import sys
import time
from pathlib import Path
from typing import Any

import pytest
from fastmcp import Client
from fastmcp.client.transports import StdioTransport

from tests.live.test_ghidra_live import GHIDRA, SAMPLE, pytestmark  # noqa: F401

BIG = shutil.which("bash") or "/bin/bash"

ANALYZED = """
from ghidra.program.util import GhidraProgramUtilities
return bool(GhidraProgramUtilities.isAnalyzed(program))
"""


async def _scenario(work: Path) -> dict[str, Any]:
    supervisor = Path(sys.executable).with_name("re-mcp-ghidra")
    env = {**os.environ, "GHIDRA_INSTALL_DIR": GHIDRA}
    env.pop("GHIDRA_MCP_ANALYSIS_TIMEOUT_S", None)
    big = work / "big"
    small = work / "small"
    shutil.copy(BIG, big)
    shutil.copy(SAMPLE, small)
    out: dict[str, Any] = {}

    async with Client(StdioTransport(str(supervisor), [], env=env), timeout=900) as client:

        async def call(name: str, /, **args: Any) -> dict[str, Any]:
            result = await client.call_tool(name, args, raise_on_error=False)
            text = result.content[0].text if result.content else ""
            if result.is_error:
                return {"is_error": True, "text": text}
            data = result.structured_content or {}
            return data.get("result", data) if isinstance(data, dict) else data

        async def analyzed(db: str) -> Any:
            return await call("execute", database=db, read_only=True, code=ANALYZED)

        start = time.monotonic()
        opened = await call(
            "open_database",
            file_path=str(big),
            run_auto_analysis=True,
            analysis_timeout_s=2,
        )
        out["open_big"] = opened
        if opened.get("is_error"):
            return out
        big_db = opened["database"]
        out["ready_big"] = await call("wait_for_analysis", database=big_db)
        out["big_seconds"] = time.monotonic() - start
        out["big_analyzed"] = await analyzed(big_db)

        out["rerun"] = await call(
            "call", database=big_db, tool="run_auto_analysis", arguments={"timeout_s": 1}
        )
        out["rerun_analyzed"] = await analyzed(big_db)

        opened = await call("open_database", file_path=str(small), run_auto_analysis=True)
        small_db = opened["database"]
        out["ready_small"] = await call("wait_for_analysis", database=small_db)
        out["small_analyzed"] = await analyzed(small_db)
    return out


@pytest.fixture(scope="module")
def run(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return asyncio.run(_scenario(tmp_path_factory.mktemp("deadline")))


def test_open_with_deadline_is_ready_but_not_analyzed(run):
    assert not run["open_big"].get("is_error"), json.dumps(run["open_big"])
    ready = run["ready_big"]
    assert ready.get("status") == "ready", json.dumps(ready)
    assert ready.get("analyzed") is False, json.dumps(ready)
    assert any("deadline" in w for w in ready.get("warnings", [])), json.dumps(ready)
    assert run["big_analyzed"] is False, json.dumps(run["big_analyzed"])


def test_open_deadline_stops_analysis_early(run):
    # Analyzers poll the monitor between steps, so allow overrun, but nowhere near
    # a full analysis of bash.
    assert run.get("big_seconds", 1e9) < 120, run.get("big_seconds")


def test_run_auto_analysis_deadline_reports_incomplete(run):
    rerun = run["rerun"]
    assert not rerun.get("is_error"), json.dumps(rerun)
    assert rerun.get("completed") is False, json.dumps(rerun)
    assert run["rerun_analyzed"] is False, json.dumps(run["rerun_analyzed"])


def test_without_deadline_analysis_completes(run):
    ready = run["ready_small"]
    assert ready.get("status") == "ready", json.dumps(ready)
    assert ready.get("analyzed") is True, json.dumps(ready)
    assert not any("deadline" in w for w in ready.get("warnings", [])), json.dumps(ready)
    assert run["small_analyzed"] is True, json.dumps(run["small_analyzed"])
