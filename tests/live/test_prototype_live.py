# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""set_function_prototype applies the whole declaration, not just types.

It used to apply the return type and parameters only, so a calling convention,
varargs and noreturn in the declaration were parsed and then dropped, and
``__thiscall`` (which Ghidra's CParser does not accept) failed to parse.

The program is ten raw x86-32 bytes, so no compiler is needed:
``push ebp; mov ebp, esp; mov eax, [ebp+8]; pop ebp; ret 4``.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest
from fastmcp import Client
from fastmcp.client.transports import StdioTransport

from tests.live.test_ghidra_live import GHIDRA, pytestmark  # noqa: F401

CODE = bytes.fromhex("5589e58b45085dc20400")
LANGUAGE = "x86:LE:32:default"
COMPILER = "windows"

READ_BACK = """
f = program.getFunctionManager().getFunctionAt(toAddr({entry!r}))
return {{
    "name": f.getName(),
    "convention": f.getCallingConventionName(),
    "varargs": bool(f.hasVarArgs()),
    "noreturn": bool(f.hasNoReturn()),
    "params": [str(p.getDataType()) for p in f.getParameters()],
    "signature": f.getPrototypeString(False, False),
}}
"""

# (case, declaration) applied in order to the same function.
CASES = [
    ("stdcall_varargs", "int __stdcall f(int a, ...)"),
    ("fastcall", "int __fastcall f(int a, int b)"),
    ("thiscall", "int __thiscall f(int a)"),
    ("plain_keeps_convention", "int f(int a)"),
    ("noreturn", "void __attribute__((noreturn)) f(void)"),
    ("cdecl", "int __cdecl f(int a)"),
]


async def _scenario(work: Path) -> dict[str, Any]:
    supervisor = Path(sys.executable).with_name("re-mcp-ghidra")
    env = {**os.environ, "GHIDRA_INSTALL_DIR": GHIDRA}
    binary = work / "raw32.bin"
    binary.write_bytes(CODE)
    out: dict[str, Any] = {}

    async with Client(StdioTransport(str(supervisor), [], env=env), timeout=600) as client:

        async def call(name: str, /, **args: Any) -> dict[str, Any]:
            result = await client.call_tool(name, args, raise_on_error=False)
            text = result.content[0].text if result.content else ""
            if result.is_error:
                return {"is_error": True, "text": text}
            data = result.structured_content or {}
            return data.get("result", data) if isinstance(data, dict) else {"value": data}

        opened = await call(
            "open_database", file_path=str(binary), language=LANGUAGE, compiler_spec=COMPILER
        )
        db = opened["database"]
        await call("wait_for_analysis", database=db)

        async def tool(name: str, **args: Any) -> dict[str, Any]:
            return await call("call", tool=name, arguments=args, database=db)

        made = await tool("create_function", address="0x0")
        out["created"] = made
        entry = made.get("address", "0x0")
        await tool("rename_function", address=entry, new_name="kept_name")
        read = READ_BACK.format(entry=entry)

        for case, decl in CASES:
            out[case + "_set"] = await tool(
                "set_function_prototype", address=entry, type_string=decl
            )
            out[case] = await call("execute", database=db, read_only=True, code=read)
    return out


@pytest.fixture(scope="module")
def run(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return asyncio.run(_scenario(tmp_path_factory.mktemp("proto")))


def _state(run: dict[str, Any], case: str) -> dict[str, Any]:
    assert not run[case + "_set"].get("is_error"), json.dumps(run[case + "_set"])
    return run[case]


def test_convention_and_varargs_applied(run):
    s = _state(run, "stdcall_varargs")
    assert (s["convention"], s["varargs"]) == ("__stdcall", True), json.dumps(s)


def test_convention_change_clears_varargs(run):
    s = _state(run, "fastcall")
    assert (s["convention"], s["varargs"]) == ("__fastcall", False), json.dumps(s)
    assert s["params"] == ["int", "int"], json.dumps(s)


def test_thiscall_parses_and_applies(run):
    s = _state(run, "thiscall")
    assert s["convention"] == "__thiscall", json.dumps(s)


def test_no_convention_keeps_the_current_one(run):
    s = _state(run, "plain_keeps_convention")
    assert s["convention"] == "__thiscall", json.dumps(s)


def test_noreturn_applied(run):
    s = _state(run, "noreturn")
    assert s["noreturn"], json.dumps(s)


def test_noreturn_kept_when_not_declared(run):
    # C has no "returns" keyword, so a declaration without noreturn leaves the flag.
    s = _state(run, "cdecl")
    assert (s["convention"], s["noreturn"]) == ("__cdecl", True), json.dumps(s)


def test_name_is_never_changed(run):
    for case, _ in CASES:
        assert _state(run, case)["name"] == "kept_name", json.dumps(run[case])
