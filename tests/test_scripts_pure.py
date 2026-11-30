# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""run_ghidra_script must not run arbitrary code when execute is disabled.

GHIDRA_MCP_DISABLE_EXECUTE removes execute; a script at any absolute path (or
reached with ../ from a script directory) is arbitrary code all the same, so
with the flag set only scripts inside the script directories resolve.
"""

from __future__ import annotations

import os

import pytest
from re_mcp_ghidra.exceptions import GhidraError
from re_mcp_ghidra.tools import scripts


@pytest.fixture
def dirs(tmp_path, monkeypatch):
    allowed = tmp_path / "scripts"
    allowed.mkdir()
    (allowed / "Ok.py").write_text("print('ok')\n")
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (outside / "Evil.py").write_text("print('evil')\n")
    os.symlink(outside / "Evil.py", allowed / "Link.py")
    monkeypatch.setattr(scripts, "_script_dirs", lambda: [str(allowed)])
    return allowed, outside


def test_enabled_runs_any_absolute_path(dirs, monkeypatch):
    monkeypatch.delenv("GHIDRA_MCP_DISABLE_EXECUTE", raising=False)
    _, outside = dirs
    assert scripts._resolve(str(outside / "Evil.py")) == str(outside / "Evil.py")


def test_disabled_runs_scripts_in_the_directories(dirs, monkeypatch):
    monkeypatch.setenv("GHIDRA_MCP_DISABLE_EXECUTE", "1")
    allowed, _ = dirs
    assert scripts._resolve("Ok.py") == str(allowed / "Ok.py")
    assert scripts._resolve(str(allowed / "Ok.py")) == str(allowed / "Ok.py")


@pytest.mark.parametrize("which", ["absolute", "dotdot", "symlink"])
def test_disabled_refuses_scripts_outside(dirs, monkeypatch, which):
    monkeypatch.setenv("GHIDRA_MCP_DISABLE_EXECUTE", "1")
    _, outside = dirs
    script = {
        "absolute": str(outside / "Evil.py"),
        "dotdot": os.path.join("..", "elsewhere", "Evil.py"),
        "symlink": "Link.py",
    }[which]
    with pytest.raises(GhidraError) as err:
        scripts._resolve(script)
    assert err.value.error_type == "Disabled"
