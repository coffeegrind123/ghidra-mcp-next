# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""apply_function_id with a Function ID database built in the worker.

Ghidra ships FID databases for MSVC only, so the test makes its own: it names the
three largest functions of the sample, builds a .fidb from the saved program, clears
those names again, and expects apply_function_id to bring them back.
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

PROBES = 3

NAME_PROBES = f"""
from ghidra.program.model.symbol import SourceType
listing = program.getListing()
sized = []
for f in program.getFunctionManager().getFunctions(True):
    if f.isThunk() or f.isExternal():
        continue
    n = sum(1 for _ in listing.getInstructions(f.getBody(), True))
    sized.append((n, f))
sized.sort(key=lambda p: -p[0])
out = []
for i, (n, f) in enumerate(sized[:{PROBES}]):
    f.setName("fidprobe_%d" % i, SourceType.USER_DEFINED)
    out.append([str(f.getEntryPoint()), "fidprobe_%d" % i, n])
return out
"""

# Builds the database, then re-attaches it: a FID file attached while empty is never
# offered for the program's language.
BUILD_FIDB = """
from java.io import File
from java.util import ArrayList
from ghidra.feature.fid.db import FidFileManager
from ghidra.feature.fid.service import FidService
path = File({path!r})
mgr = FidFileManager.getInstance()
mgr.createNewFidDatabase(path)
fid_file = mgr.addUserFidFile(path)
fdb = fid_file.getFidDB(True)
files = ArrayList()
files.add(program.getDomainFile())
try:
    from ghidra.feature.fid.db import FidFilter
    lang = FidFilter(str(program.getLanguageID()), str(program.getCompilerSpec().getCompilerSpecID()), None)
except ImportError:
    lang = program.getLanguageID()
res = FidService().createNewLibraryFromPrograms(
    fdb, "fidprobe", "1", "test", files, None, lang, None, None, monitor)
fdb.saveDatabase("test", monitor)
fdb.close()
mgr.removeUserFile(fid_file)
mgr.addUserFidFile(path)
return int(res.getTotalAdded())
"""

DETACH_FIDB = """
from ghidra.feature.fid.db import FidFileManager
mgr = FidFileManager.getInstance()
gone = 0
for f in list(mgr.getUserAddedFiles()):
    if str(f.getPath()) == {path!r}:
        mgr.removeUserFile(f)
        gone += 1
return gone
"""

CLEAR_PROBES = """
from ghidra.program.model.symbol import SourceType
cleared = 0
for f in program.getFunctionManager().getFunctions(True):
    if f.getName().startswith("fidprobe_"):
        f.setName(None, SourceType.DEFAULT)
        cleared += 1
return cleared
"""


async def _scenario(work: Path) -> dict[str, Any]:
    supervisor = Path(sys.executable).with_name("re-mcp-ghidra")
    env = {**os.environ, "GHIDRA_INSTALL_DIR": GHIDRA}
    out: dict[str, Any] = {}
    async with Client(StdioTransport(str(supervisor), [], env=env), timeout=900) as client:
        rec = Recorder(client)
        binary = work / "sample"
        shutil.copy(SAMPLE, binary)
        opened = await rec("open_database", file_path=str(binary), run_auto_analysis=True)
        rec.database = opened["database"]
        await rec("wait_for_analysis", database=rec.database)
        out["msvc_only"] = await rec.tool("apply_function_id")
        out["probes"] = await rec("execute", database=rec.database, code=NAME_PROBES)
        await rec("save_database", database=rec.database)
        out["built"] = await rec(
            "execute",
            database=rec.database,
            read_only=True,
            code=BUILD_FIDB.format(path=str(work / "probe.fidb")),
        )
        out["cleared"] = await rec("execute", database=rec.database, code=CLEAR_PROBES)
        out["applied"] = await rec.tool("apply_function_id", fid_name="probe")
        out["names"] = {
            addr: await rec.tool("get_function", address=addr)
            for addr, _, _ in out["probes"]["result"]
        }
        # Ghidra keeps user FID files in its preferences: detach this one.
        out["detached"] = await rec(
            "execute",
            database=rec.database,
            read_only=True,
            code=DETACH_FIDB.format(path=str(work / "probe.fidb")),
        )
    return out


@pytest.fixture(scope="module")
def run(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return asyncio.run(_scenario(tmp_path_factory.mktemp("fid")))


def test_without_a_gcc_database_it_applies_nothing_or_refuses(run):
    # Before any user database: 12.0 and 12.1 run the shipped MSVC x64 databases on
    # any x86-64 program, 12.2 matches the compiler and refuses. Either way the call
    # works (12.2 used to fail here on a removed openFidQueryService overload).
    r = run["msvc_only"]
    if r["is_error"]:
        assert r["error_type"] == "NotAvailable", r
        assert "gcc" in r["error"], r
    else:
        assert r["status"] == "applied", r


def test_the_built_database_holds_the_probes(run):
    assert not run["probes"]["is_error"], run["probes"]
    assert len(run["probes"]["result"]) == PROBES
    assert not run["built"]["is_error"], run["built"]
    assert run["built"]["result"] >= PROBES
    assert run["cleared"]["result"] == PROBES


def test_apply_names_the_matched_functions(run):
    r = run["applied"]
    assert not r["is_error"], r
    assert r["status"] == "applied"
    assert r["fid_name"] == "probe"
    for addr, name, _ in run["probes"]["result"]:
        assert run["names"][addr]["name"] == name, (addr, run["names"][addr])
    assert r["functions_named"] >= PROBES, r
    assert run["detached"]["result"] == 1, run["detached"]
