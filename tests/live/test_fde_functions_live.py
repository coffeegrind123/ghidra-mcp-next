# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""After auto-analysis, every unwind-table (FDE) start that is code is in a function.

Ghidra 12.2's GCC exception-handler analyzer stopped creating a function at each
FDE start (it only disassembles there, because a start can be a ``.cold`` part of
another function). Static functions reached only through pointer tables lost
their only creator: liblzma went from 521 functions on 12.1.4 to 379 on 12.2.
The server creates them again, but only where no function contains the start, so
``.cold`` parts 12.2 keeps inside their parent stay there. Older Ghidra already
creates them; the check holds there unchanged.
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

from tests.live.test_ghidra_live import GHIDRA, pytestmark  # noqa: F401

# zlib's deflate_stored/_fast/_slow are static and reached only through
# configuration_table, which is exactly the case 12.2 stopped creating.
CANDIDATES = (
    "/lib/x86_64-linux-gnu/libz.so.1",
    "/usr/lib/x86_64-linux-gnu/libz.so.1",
    "/lib/x86_64-linux-gnu/liblzma.so.5",
    "/usr/lib/x86_64-linux-gnu/liblzma.so.5",
)
LIBRARY = next((p for p in CANDIDATES if os.path.exists(p)), "")

ORPHANS = """
from ghidra.program.model.address import AddressSet
mem = program.getMemory()
listing = program.getListing()
refs = program.getReferenceManager()
blocks = [b for b in mem.getBlocks() if b.getName() in (".eh_frame", ".eh_frame_hdr")]
orphans = set()
for block in blocks:
    sources = refs.getReferenceSourceIterator(AddressSet(block.getStart(), block.getEnd()), True)
    for src in sources:
        for ref in refs.getReferencesFrom(src):
            to = ref.getToAddress()
            if not to.isMemoryAddress() or any(b.contains(to) for b in blocks):
                continue
            if listing.getInstructionAt(to) is None:
                continue
            if listing.getFunctionContaining(to) is None:
                orphans.add(str(to))
return {"blocks": [b.getName() for b in blocks], "orphans": sorted(orphans)}
"""


async def _scenario(work: Path) -> dict[str, Any]:
    supervisor = Path(sys.executable).with_name("re-mcp-ghidra")
    env = {**os.environ, "GHIDRA_INSTALL_DIR": GHIDRA}
    env.pop("GHIDRA_MCP_RESTORE_FDE_FUNCTIONS", None)
    binary = work / "lib.so"
    shutil.copy(LIBRARY, binary)
    out: dict[str, Any] = {}

    async with Client(StdioTransport(str(supervisor), [], env=env), timeout=900) as client:

        async def call(name: str, /, **args: Any) -> Any:
            result = await client.call_tool(name, args, raise_on_error=False)
            text = result.content[0].text if result.content else ""
            if result.is_error:
                return {"is_error": True, "text": text}
            data = result.structured_content or {}
            return data.get("result", data) if isinstance(data, dict) else data

        opened = await call("open_database", file_path=str(binary), run_auto_analysis=True)
        db = opened["database"]
        out["ready"] = await call("wait_for_analysis", database=db)
        out["check"] = await call("execute", database=db, read_only=True, code=ORPHANS)
    return out


@pytest.fixture(scope="module")
def run(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    if not LIBRARY:
        pytest.skip("no system libz or liblzma")
    return asyncio.run(_scenario(tmp_path_factory.mktemp("fde")))


def test_analysis_ready(run):
    assert run["ready"].get("status") == "ready", json.dumps(run["ready"])
    assert run["ready"].get("analyzed") is True, json.dumps(run["ready"])


def test_every_fde_start_that_is_code_is_in_a_function(run):
    check = run["check"]
    assert not check.get("is_error"), json.dumps(check)
    assert check["blocks"], json.dumps(check)
    assert check["orphans"] == [], json.dumps(check)
