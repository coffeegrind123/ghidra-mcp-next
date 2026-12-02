# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""load_pdb on a PE built with its PDB (tests/live/fixtures/pdb, see pdbfix.c).

pdbfix.exe has no C runtime: pdb_entry calls pdb_manhattan(const pdb_point *,
const pdb_point *) and pdb_pick(int) -> pdb_color, and uses the global
pdb_origin. other.pdb is the same source built with one more function: a PDB of
another build, with another GUID. The symbol server is a local HTTP server over a
symbol-store layout (<name>/<GUID><age>/<name>), so no internet is needed.
"""

from __future__ import annotations

import asyncio
import functools
import http.server
import os
import shutil
import struct
import sys
import threading
import uuid
from pathlib import Path
from typing import Any

import pytest
from fastmcp import Client
from fastmcp.client.transports import StdioTransport

from tests.live.test_ghidra_live import GHIDRA, Recorder, pytestmark  # noqa: F401

FIXTURES = Path(__file__).with_name("fixtures") / "pdb"


def _codeview_dir(exe: Path) -> str:
    """The symbol-store directory of the PDB an exe names: GUID (no dashes) + age, hex."""
    data = exe.read_bytes()
    at = data.index(b"RSDS")
    guid = uuid.UUID(bytes_le=data[at + 4 : at + 20])
    (age,) = struct.unpack_from("<I", data, at + 20)
    return guid.hex.upper() + f"{age:X}"


def _serve(root: Path) -> tuple[http.server.ThreadingHTTPServer, str]:
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(root))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/"


async def _scenario(work: Path) -> dict[str, Any]:
    beside = work / "beside"
    alone = work / "alone"
    store = work / "server" / "pdbfix.pdb" / _codeview_dir(FIXTURES / "pdbfix.exe")
    for d in (beside, alone, store):
        d.mkdir(parents=True)
    shutil.copy(FIXTURES / "pdbfix.exe", beside / "pdbfix.exe")
    shutil.copy(FIXTURES / "pdbfix.pdb", beside / "pdbfix.pdb")
    shutil.copy(FIXTURES / "pdbfix.exe", alone / "pdbfix.exe")
    shutil.copy(FIXTURES / "pdbfix.pdb", store / "pdbfix.pdb")
    server, url = _serve(work / "server")

    supervisor = Path(sys.executable).with_name("re-mcp-ghidra")
    env = {
        **os.environ,
        "GHIDRA_INSTALL_DIR": GHIDRA,
        "GHIDRA_MCP_SYMBOL_CACHE": str(work / "cache"),
    }
    out: dict[str, Any] = {}
    try:
        async with Client(StdioTransport(str(supervisor), [], env=env), timeout=900) as client:
            rec = Recorder(client)
            opened = await rec("open_database", file_path=str(beside / "pdbfix.exe"))
            rec.database = opened["database"]
            await rec("wait_for_analysis", database=rec.database)
            out["mismatch"] = await rec.tool("load_pdb", pdb_path=str(FIXTURES / "other.pdb"))
            out["loaded"] = await rec.tool("load_pdb")
            out["manhattan"] = await rec.tool("get_function", address="pdb_manhattan")
            out["pick"] = await rec.tool("get_function", address="pdb_pick")
            out["src_files"] = await rec.tool("list_source_files")
            out["src_at"] = await rec.tool("get_source_lines", address="pdb_pick")
            out["src_find"] = await rec.tool("find_source_line", file="pdbfix.c", line=26)
            out["src_range"] = await rec.tool(
                "find_source_line", file="pdbfix.c", line=17, end_line=40
            )
            out["src_nofile"] = await rec.tool("find_source_line", file="nope.c", line=1)
            out["point"] = await rec.tool("get_structure", name="pdb_point")
            out["undo"] = await rec.tool("undo")
            out["after_undo"] = await rec.tool("get_function", address="pdb_manhattan")
            out["forced"] = await rec.tool(
                "load_pdb", pdb_path=str(FIXTURES / "other.pdb"), allow_mismatch=True
            )
            await rec("close_database", database=rec.database, save=False)

            opened = await rec("open_database", file_path=str(alone / "pdbfix.exe"))
            rec.database = opened["database"]
            await rec("wait_for_analysis", database=rec.database)
            out["not_found"] = await rec.tool("load_pdb")
            out["downloaded"] = await rec.tool("load_pdb", symbol_server=url)
            out["downloaded_fn"] = await rec.tool("get_function", address="pdb_pick")
            await rec("close_database", database=rec.database, save=False)
    finally:
        server.shutdown()
    out["cache"] = sorted(
        str(p.relative_to(work / "cache")) for p in (work / "cache").rglob("*.pdb")
    )
    return out


@pytest.fixture(scope="module")
def run(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return asyncio.run(_scenario(tmp_path_factory.mktemp("pdb")))


def test_mismatched_pdb_is_refused(run):
    refused = run["mismatch"]
    assert refused["is_error"] is True
    assert refused["error_type"] == "PdbMismatch", refused


def test_pdb_beside_binary_applies_names_and_types(run):
    loaded = run["loaded"]
    assert loaded["is_error"] is False, loaded
    assert loaded["found_by"] == "beside_binary"
    assert loaded["exact_match"] is True
    assert loaded["pdb_identity"] == loaded["program_expects"]
    assert loaded["completed"] is True
    assert loaded["data_types_added"] > 0
    manhattan = run["manhattan"]
    assert manhattan["is_error"] is False, manhattan
    assert "pdb_point" in manhattan["signature"], manhattan
    assert run["pick"]["signature"].startswith("pdb_color"), run["pick"]
    fields = [m["name"] for m in run["point"]["members"]]
    assert fields == ["x", "y", "label"], run["point"]


def test_pdb_load_is_one_undo_step(run):
    assert run["undo"]["step"] == "MCP: load_pdb", run["undo"]
    assert run["after_undo"]["is_error"] is True, run["after_undo"]


def test_mismatched_pdb_loads_when_allowed(run):
    forced = run["forced"]
    assert forced["is_error"] is False, forced
    assert forced["exact_match"] is False


def test_pdb_from_symbol_server(run):
    assert run["not_found"]["error_type"] == "NotFound", run["not_found"]
    got = run["downloaded"]
    assert got["is_error"] is False, got
    assert got["found_by"] == "symbol_server"
    assert got["exact_match"] is True
    assert run["downloaded_fn"]["name"] == "pdb_pick"
    assert run["cache"], "the downloaded PDB is kept in GHIDRA_MCP_SYMBOL_CACHE"


def test_source_lines_from_the_pdb(run):
    files = run["src_files"]
    assert files["is_error"] is False, files
    assert [f["filename"] for f in files["items"]] == ["pdbfix.c"], files
    at = run["src_at"]
    assert at["lines"] and all(x["file"].endswith("pdbfix.c") for x in at["lines"]), at
    # pdb_pick's body runs from line 25 (its brace) to 28 in pdbfix.c.
    assert all(25 <= x["line"] <= 28 for x in at["lines"]), at
    found = run["src_find"]["items"]
    assert found and {x["function"] for x in found} == {"pdb_pick"}, found
    by_function = {x["function"] for x in run["src_range"]["items"]}
    assert {"pdb_manhattan", "pdb_pick", "pdb_entry"} <= by_function, run["src_range"]
    assert run["src_nofile"]["error_type"] == "NotFound", run["src_nofile"]
