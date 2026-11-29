# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""A worker opens databases when DISPLAY names an X server that is not running.

pyghidra's headless launcher does not pass ``-Djava.awt.headless=true``; Ghidra
sets the property at runtime, after AWT has read DISPLAY.  With a stale DISPLAY
(left behind by a stopped Xvfb, or forwarded over SSH and gone) every open
failed in ``PyGhidraProjectManager.<init>`` with ``java.awt.AWTError: Can't
connect to X11 window server``.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any

from fastmcp import Client
from fastmcp.client.transports import StdioTransport

from tests.live.test_ghidra_live import GHIDRA, SAMPLE, pytestmark  # noqa: F401

# A display number nothing listens on.
DEAD_DISPLAY = ":4242"


async def _open(work: Path) -> dict[str, Any]:
    supervisor = Path(sys.executable).with_name("re-mcp-ghidra")
    env = {**os.environ, "GHIDRA_INSTALL_DIR": GHIDRA, "DISPLAY": DEAD_DISPLAY}
    binary = work / "sample"
    shutil.copy(SAMPLE, binary)

    async with Client(StdioTransport(str(supervisor), [], env=env), timeout=600) as client:

        async def call(name: str, /, **args: Any) -> dict[str, Any]:
            result = await client.call_tool(name, args, raise_on_error=False)
            text = result.content[0].text if result.content else "{}"
            return {"is_error": result.is_error, **json.loads(text)}

        opened = await call("open_database", file_path=str(binary))
        if opened["is_error"]:
            return opened
        return await call("wait_for_analysis", database=opened["database"])


def test_stale_display_does_not_break_open(tmp_path: Path):
    assert not os.path.exists(f"/tmp/.X11-unix/X{DEAD_DISPLAY[1:]}")
    ready = asyncio.run(_open(tmp_path))
    assert not ready["is_error"], json.dumps(ready)
    assert ready.get("status") == "ready", json.dumps(ready)
