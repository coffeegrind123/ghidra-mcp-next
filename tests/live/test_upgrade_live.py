# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Language upgrade on open.

The fixture is a project made by Ghidra 12.0.3, whose x86 language is 4.6; 12.1.4
and 12.2 have 4.9. Opening it there upgrades the program in memory (8.2 s for a
4,279-function library, measured on 12.2), and unless it is saved the next open
does it again. On 12.0.3 nothing is upgraded: that job is the control.
"""

from __future__ import annotations

import asyncio
import os
import sys
import tarfile
from pathlib import Path
from typing import Any

import pytest
from fastmcp import Client
from fastmcp.client.transports import StdioTransport

from tests.live.test_ghidra_live import GHIDRA, Recorder, pytestmark  # noqa: F401

FIXTURE = Path(__file__).parent / "fixtures" / "upgrade" / "project-12.0.3.tgz"
PROGRAM = "/test_dataflow_x86_64"
LANGUAGE_VERSION = """
lang = program.getLanguage()
return "%d.%d" % (lang.getVersion(), lang.getMinorVersion())
"""


def _upgrade_warnings(opened: dict[str, Any]) -> list[str]:
    return [w for w in opened.get("warnings", []) if "upgraded" in w]


async def _scenario(work: Path) -> dict[str, Any]:
    out: dict[str, Any] = {}
    supervisor = Path(sys.executable).with_name("re-mcp-ghidra")
    env = {**os.environ, "GHIDRA_INSTALL_DIR": GHIDRA}
    async with Client(StdioTransport(str(supervisor), [], env=env), timeout=900) as client:
        rec = Recorder(client)
        for name in ("saved", "discarded"):
            folder = work / name
            folder.mkdir()
            with tarfile.open(FIXTURE) as tar:
                tar.extractall(folder, filter="data")
            gpr = str(folder / "p" / "p.gpr")

            db = (await rec("open_database", file_path=gpr, program=PROGRAM))["database"]
            out[f"{name}_first"] = await rec("wait_for_analysis", database=db)
            version = await rec("execute", database=db, read_only=True, code=LANGUAGE_VERSION)
            out["version"] = version["result"]
            if name == "saved":
                out["save"] = await rec("save_database", database=db)
            await rec("close_database", database=db, save=False)

            db = (await rec("open_database", file_path=gpr, program=PROGRAM))["database"]
            out[f"{name}_again"] = await rec("wait_for_analysis", database=db)
            await rec("close_database", database=db, save=False)
    return out


@pytest.fixture(scope="module")
def run(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return asyncio.run(_scenario(tmp_path_factory.mktemp("upgrade")))


def test_upgrade_on_open_is_reported(run):
    first = run["saved_first"]
    assert first["is_error"] is False, first
    warnings = _upgrade_warnings(first)
    if run["version"] == "4.6":
        # 12.0.3: the program is already on this Ghidra's language version.
        assert warnings == [], first
        return
    assert len(warnings) == 1, first
    warning = warnings[0]
    for part in ("x86:LE:64:default", "4.6", run["version"], "12.0.3", "save_database"):
        assert part in warning, warning


def test_saved_upgrade_is_not_repeated(run):
    assert run["save"]["is_error"] is False, run["save"]
    assert _upgrade_warnings(run["saved_again"]) == [], run["saved_again"]


def test_unsaved_upgrade_is_repeated(run):
    if run["version"] == "4.6":
        pytest.skip("nothing to upgrade on this Ghidra")
    assert len(_upgrade_warnings(run["discarded_first"])) == 1, run["discarded_first"]
    assert len(_upgrade_warnings(run["discarded_again"])) == 1, run["discarded_again"]
