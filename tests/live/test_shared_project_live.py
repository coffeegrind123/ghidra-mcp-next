# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Several programs of one Ghidra project open at the same time.

A Ghidra project is locked by the process that opens it, and a second process
is refused ("Unable to lock project!"; measured on 12.2), so a worker per
program could open only one program of a project at a time. Programs of one
project now share a worker process, each with its own session.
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

# Imports a second program into the open program's project, as /b.
IMPORT_B = """
import pyghidra
from java.io import File
from re_mcp_ghidra.session import session
builder = (pyghidra.program_loader().project(session._project).source(File({path!r}))
           .projectFolderPath("/").name("b"))
with builder.load() as results:
    results.save(pyghidra.task_monitor())
return "imported"
"""

FIRST_FUNCTION = (
    "return str(currentProgram.getFunctionManager().getFunctions(True).next().getEntryPoint())"
)

RENAME = """
from ghidra.program.model.symbol import SourceType
f = currentProgram.getFunctionManager().getFunctionAt(toAddr({entry!r}))
f.setName({name!r}, SourceType.USER_DEFINED)
return [str(f.getName()), int(currentProgram.getModificationNumber())]
"""

# Edits a comment until the program reaches revision `goal` (one revision per edit).
CATCH_UP = """
f = currentProgram.getFunctionManager().getFunctionAt(toAddr({entry!r}))
for i in range(1000):
    if int(currentProgram.getModificationNumber()) >= {goal}:
        break
    f.setComment("pad %d" % i)
return [str(f.getName()), int(currentProgram.getModificationNumber())]
"""

NAME_AT = (
    "return str(currentProgram.getFunctionManager().getFunctionAt(toAddr({entry!r})).getName())"
)


async def _scenario(work: Path) -> dict[str, Any]:
    for name in ("a", "b"):
        shutil.copy(SAMPLE, work / name)
    gpr = work / "ghidra_projects" / "a.gpr"
    supervisor = Path(sys.executable).with_name("re-mcp-ghidra")
    env = {**os.environ, "GHIDRA_INSTALL_DIR": GHIDRA}
    out: dict[str, Any] = {}

    async with Client(StdioTransport(str(supervisor), [], env=env), timeout=900) as client:
        rec = Recorder(client)

        async def ready(**args: Any) -> dict[str, Any]:
            opened = await rec("open_database", **args)
            if opened.get("is_error"):
                return opened
            return {**opened, **await rec("wait_for_analysis", database=opened["database"])}

        first = await ready(file_path=str(work / "a"), run_auto_analysis=True)
        out["first"] = first
        db = first["database"]
        out["import_b"] = await rec(
            "execute", database=db, code=IMPORT_B.format(path=str(work / "b"))
        )
        await rec("close_database", database=db)

        # Both programs of the project at once.
        out["a"] = a = await ready(file_path=str(gpr), program="/a", database_id="pa")
        out["b"] = b = await ready(file_path=str(gpr), program="/b", database_id="pb")
        if a.get("is_error") or b.get("is_error"):
            return out
        entry = (await rec("execute", database="pa", read_only=True, code=FIRST_FUNCTION))["result"]
        out["entry"] = entry
        out["rename_a"] = await rec(
            "execute", database="pa", code=RENAME.format(entry=entry, name="only_in_a")
        )
        out["rename_b"] = await rec(
            "execute", database="pb", code=RENAME.format(entry=entry, name="only_in_b")
        )
        # Bring both programs to one revision, the case a revision-keyed cache gets wrong.
        for _ in range(6):
            rev_a, rev_b = out["rename_a"]["result"][1], out["rename_b"]["result"][1]
            if rev_a == rev_b:
                break
            db, key, goal = (
                ("pb", "rename_b", rev_a) if rev_a > rev_b else ("pa", "rename_a", rev_b)
            )
            out[key] = await rec(
                "execute", database=db, code=CATCH_UP.format(entry=entry, goal=goal)
            )
        out["name_a"] = await rec(
            "execute", database="pa", read_only=True, code=NAME_AT.format(entry=entry)
        )
        out["name_b"] = await rec(
            "execute", database="pb", read_only=True, code=NAME_AT.format(entry=entry)
        )

        # Caches keyed by the program revision must not cross programs: both
        # programs are at the same revision after one rename each.
        out["search_a"] = await rec(
            "call", tool="search_decompiled", database="pa", arguments={"pattern": "only_in_a"}
        )
        out["search_b"] = await rec(
            "call", tool="search_decompiled", database="pb", arguments={"pattern": "only_in_b"}
        )

        # The raw binary's project is the same project: it joins it too.
        out["raw_a"] = await ready(file_path=str(work / "a"))
        out["listed"] = await rec("list_databases")

        # Closing one program leaves the other working; its edit is saved.
        out["close_a"] = await rec("close_database", database="pa")
        out["b_after"] = await rec(
            "execute", database="pb", read_only=True, code=NAME_AT.format(entry=entry)
        )
        if not out["raw_a"].get("is_error"):
            await rec("close_database", database=out["raw_a"]["database"])
        out["close_b"] = await rec("close_database", database="pb")
        reopened = await ready(file_path=str(gpr), program="/a", database_id="pa2")
        out["reopened_a"] = await rec(
            "execute", database="pa2", read_only=True, code=NAME_AT.format(entry=entry)
        )
        await rec("close_database", database=reopened["database"])
    return out


@pytest.fixture(scope="module")
def run(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return asyncio.run(_scenario(tmp_path_factory.mktemp("shared")))


def test_second_program_of_a_project_opens(run):
    assert run["import_b"].get("result") == "imported", run["import_b"]
    assert not run["a"].get("is_error"), run["a"]
    assert not run["b"].get("is_error"), run["b"]
    assert run["b"]["status"] == "ready", run["b"]


def test_each_database_sees_its_own_program(run):
    assert run["rename_a"]["result"][0] == "only_in_a", run["rename_a"]
    assert run["rename_b"]["result"][0] == "only_in_b", run["rename_b"]
    assert run["name_a"]["result"] == "only_in_a"
    assert run["name_b"]["result"] == "only_in_b"


def test_revision_cache_does_not_cross_programs(run):
    assert run["rename_a"]["result"][1] == run["rename_b"]["result"][1], "precondition"
    assert run["search_a"]["items"], run["search_a"]
    assert run["search_b"]["items"], run["search_b"]


def test_raw_binary_joins_its_project(run):
    assert not run["raw_a"].get("is_error"), run["raw_a"]
    ids = {d["database"] for d in run["listed"]["databases"]}
    assert {"pa", "pb", run["raw_a"]["database"]} <= ids, run["listed"]


def test_closing_one_keeps_the_other(run):
    assert run["close_a"]["status"] == "closed", run["close_a"]
    assert run["b_after"]["result"] == "only_in_b", run["b_after"]
    assert run["close_b"]["status"] == "closed", run["close_b"]
    assert run["reopened_a"]["result"] == "only_in_a", run["reopened_a"]
