# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Binaries whose path or name Ghidra refuses as a project location still open.

Since Ghidra 12.1, ``GhidraURL.checkValidProjectPath`` runs
``NamingUtilities.checkName`` on every element of a project's absolute path: an
element starting with '.' (``.tmp/``, ``~/.local/share``) or holding a character
outside letters, digits and ``.-=@ _()[]~+`` is refused, and so is a project
name (the binary's file name) like ``.hidden``.  12.0.x had no such check.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest
from fastmcp import Client
from fastmcp.client.transports import StdioTransport

from tests.live.test_ghidra_live import GHIDRA, SAMPLE, pytestmark  # noqa: F401

REFUSAL = "starting with '.' is not permitted"


async def _scenario(work: Path) -> dict[str, Any]:
    supervisor = Path(sys.executable).with_name("re-mcp-ghidra")
    env = {
        **os.environ,
        "GHIDRA_INSTALL_DIR": GHIDRA,
        "GHIDRA_MCP_PROJECT_LINKS_DIR": str(work / "links"),
    }
    out: dict[str, Any] = {}

    async with Client(StdioTransport(str(supervisor), [], env=env), timeout=600) as client:

        async def call(name: str, /, **args: Any) -> dict[str, Any]:
            result = await client.call_tool(name, args, raise_on_error=False)
            text = result.content[0].text if result.content else ""
            if result.is_error:
                try:
                    return {"is_error": True, "text": text, **json.loads(text)}
                except ValueError:
                    return {"is_error": True, "text": text}
            data = result.structured_content or {}
            return data.get("result", data) if isinstance(data, dict) else data

        async def tool(db: str, name: str, **args: Any) -> dict[str, Any]:
            return await call("call", tool=name, arguments=args, database=db)

        async def open_ready(path: Path, **args: Any) -> dict[str, Any]:
            """open_database returns at once; a failed open shows at wait_for_analysis."""
            opened = await call("open_database", file_path=str(path), **args)
            if opened.get("is_error"):
                return opened
            ready = await call("wait_for_analysis", database=opened["database"])
            # Its result carries the worker's open warnings, or the open's error.
            merged = {**opened, **ready}
            if ready.get("error"):
                merged["is_error"] = True
            return merged

        def binary(*parts: str) -> Path:
            path = work.joinpath(*parts)
            path.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(SAMPLE, path)
            return path

        # File names Ghidra refuses as project names; each keeps its own project.
        for key, name in (("dotname", ".dotname"), ("oddname", "odd,name#1")):
            out[key] = named = await open_ready(binary("plain", name))
            if not named.get("is_error"):
                out[key + "_info"] = await tool(named["database"], "get_database_info")
                await call("close_database", database=named["database"])
        out["plain_projects"] = sorted(
            p.name for p in (work / "plain" / "ghidra_projects").glob("*.gpr")
        )

        # A file changed after its import: re-opening it warns that the project
        # holds the old analysis (bytes appended still load as the same ELF).
        changed = binary("stale", "prog")
        first_open = await open_ready(changed)
        if not first_open.get("is_error"):
            await call("close_database", database=first_open["database"])
            with changed.open("ab") as fh:
                fh.write(b"\0rebuilt")
            out["stale"] = stale = await open_ready(changed)
            if not stale.get("is_error"):
                await call("close_database", database=stale["database"])

        # A binary under a dot directory: edit, save, close, reopen.
        hidden = binary(".hidden", "sample")
        out["hidden"] = opened = await open_ready(hidden, run_auto_analysis=True)
        if opened.get("is_error"):
            return out
        db = opened["database"]
        first = (await tool(db, "list_functions", limit=1))["items"][0]
        out["renamed"] = await tool(db, "rename_function", address=first["start"], new_name="kept")
        await call("close_database", database=db)
        out["reopened"] = reopened = await open_ready(hidden)
        out["after_reopen"] = await tool(
            reopened["database"], "get_function", address=first["start"]
        )
        src = reopened["database"]

        # The same project through its .gpr, with the program path inside it.
        gpr = work / ".hidden" / "ghidra_projects" / "sample.gpr"
        out["gpr_exists"] = gpr.is_file()
        await call("close_database", database=src)
        out["gpr"] = by_gpr = await open_ready(gpr, program="/sample")
        if not by_gpr.get("is_error"):
            await call("close_database", database=by_gpr["database"])
        src = (await open_ready(hidden))["database"]

        # Version Tracking with both programs under dot directories.
        dst = await open_ready(binary(".other", "sample"), run_auto_analysis=True)
        out["vt_target"] = dst
        if not dst.get("is_error"):
            await call("save_database", database=src)
            out["vt"] = await call(
                "version_track", source_database=src, target_database=dst["database"]
            )
    return out


@pytest.fixture(scope="module")
def run(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return asyncio.run(_scenario(tmp_path_factory.mktemp("paths")))


def _get(run: dict[str, Any], key: str) -> dict[str, Any]:
    """A step the scenario never reached fails with the first open's error."""
    return run.get(key) or {"is_error": True, "not_reached_after": run["hidden"]}


def test_binary_under_dot_directory_opens(run):
    assert not run["hidden"].get("is_error"), json.dumps(run["hidden"])
    assert REFUSAL not in json.dumps(run["hidden"])


def test_edits_survive_reopen_under_dot_directory(run):
    assert not _get(run, "renamed").get("is_error"), json.dumps(_get(run, "renamed"))
    assert not _get(run, "reopened").get("is_error"), json.dumps(_get(run, "reopened"))
    assert _get(run, "after_reopen").get("name") == "kept", json.dumps(_get(run, "after_reopen"))


def test_project_stays_next_to_the_binary(run):
    assert run.get("gpr_exists"), json.dumps(run["hidden"])


def test_gpr_under_dot_directory_opens(run):
    assert not _get(run, "gpr").get("is_error"), json.dumps(_get(run, "gpr"))


@pytest.mark.parametrize("key", ["dotname", "oddname"])
def test_refused_file_names_open_with_a_warning(run, key):
    opened = run[key]
    assert not opened.get("is_error"), json.dumps(opened)
    assert any("project name" in w for w in opened.get("warnings", [])), json.dumps(opened)


def test_changed_binary_warns_on_reopen(run):
    stale = _get(run, "stale")
    assert not stale.get("is_error"), json.dumps(stale)
    assert any("changed since it was imported" in w for w in stale.get("warnings", [])), json.dumps(
        stale
    )
    # The unchanged binary re-opens without that warning.
    reopened = _get(run, "reopened")
    assert not any("changed since" in w for w in reopened.get("warnings", [])), json.dumps(reopened)


def test_renamed_projects_stay_distinct(run):
    assert len(run["plain_projects"]) == 2, json.dumps(run["plain_projects"])


def test_version_tracking_between_dot_directories(run):
    assert not _get(run, "vt_target").get("is_error"), json.dumps(_get(run, "vt_target"))
    assert not _get(run, "vt").get("is_error"), json.dumps(_get(run, "vt"))
