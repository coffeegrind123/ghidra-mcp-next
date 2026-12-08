# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""apply_jni_natives on fixtures/jniexports (x86-64 and AArch64): a library linked by
name, with exported Java_* functions and a JNI_OnLoad that gets its env from GetEnv.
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

from tests.live.test_ghidra_live import GHIDRA, Recorder, pytestmark  # noqa: F401

FIXTURES = Path(__file__).with_name("fixtures") / "jniexports"
BUILDS = ["jniexports_x64.so", "jniexports_arm64.so"]

ADD = "Java_com_example_Counter_add"
FIND_STRING = "Java_com_example_Counter_find__ILjava_lang_String_2"
FIND_LONG = "Java_com_example_Counter_find__J"
RESET = "Java_com_example_Counter__1reset"


async def _scenario(work: Path, build: str) -> dict[str, Any]:
    supervisor = Path(sys.executable).with_name("re-mcp-ghidra")
    env = {**os.environ, "GHIDRA_INSTALL_DIR": GHIDRA}
    out: dict[str, Any] = {}
    binary = work / build
    shutil.copy(FIXTURES / build, binary)
    async with Client(StdioTransport(str(supervisor), [], env=env), timeout=900) as client:
        rec = Recorder(client)
        opened = await rec("open_database", file_path=str(binary), run_auto_analysis=True)
        rec.database = opened["database"]
        await rec("wait_for_analysis", database=rec.database)
        out["off"] = await rec.tool("apply_jni_natives", exports=False)
        out["apply"] = await rec.tool("apply_jni_natives")
        for name in (ADD, FIND_STRING, FIND_LONG, RESET, "JNI_OnLoad", "JNI_OnUnload"):
            out[name] = await rec.tool("decompile_function", address=name)
        await rec.tool(
            "set_function_prototype",
            address=FIND_LONG,
            type_string="int Java_com_example_Counter_find__J(void *a, void *b, long long k)",
        )
        out["again"] = await rec.tool("apply_jni_natives")
        out["kept"] = await rec.tool("get_function_prototype", address=FIND_LONG)
    return out


@pytest.fixture(scope="module", params=BUILDS)
def run(request, tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return asyncio.run(_scenario(tmp_path_factory.mktemp("jniexp"), request.param))


def _ok(result: dict[str, Any]) -> dict[str, Any]:
    assert not result["is_error"], result
    return result


def _code(run: dict[str, Any], name: str) -> str:
    # The decompiler wraps a long prototype: compare with whitespace collapsed.
    code = _ok(run[name])["decompiled_code"]
    return " ".join(code.split()).replace("( ", "(").replace(" (", "(")


def test_exports_off_types_nothing(run):
    off = _ok(run["off"])
    assert (off["exports_typed"], off["entry_points_typed"]) == (0, []), off


def test_every_export_and_entry_point_is_typed(run):
    applied = _ok(run["apply"])
    assert applied["tables"] == 0, applied
    assert applied["exports_typed"] == 4, applied
    assert applied["exports_with_arguments"] == 2, applied
    assert sorted(applied["entry_points_typed"]) == ["JNI_OnLoad", "JNI_OnUnload"], applied
    assert applied["env_locals_typed"] == 2, applied


def test_long_names_give_every_argument(run):
    assert f"{FIND_STRING}(JNIEnv *env,jobject this_or_class,jint a0,jstring a1)" in _code(
        run, FIND_STRING
    )
    assert f"{FIND_LONG}(JNIEnv *env,jobject this_or_class,jlong a0)" in _code(run, FIND_LONG)


def test_short_names_get_env_and_object(run):
    for name in (ADD, RESET):
        assert f"{name}(JNIEnv *env,jobject this_or_class" in _code(run, name)


def test_jni_calls_read_by_name(run):
    assert "(*env)->GetStringLength" in _code(run, FIND_STRING)
    assert "(*env)->NewGlobalRef" in _code(run, RESET)
    onload = _code(run, "JNI_OnLoad")
    assert "JNI_OnLoad(JavaVM *vm,void *reserved)" in onload
    assert "(*vm)->GetEnv" in onload
    assert "->FindClass" in onload and "->NewGlobalRef" in onload, onload
    assert "(code **)" not in onload, onload
    unload = _code(run, "JNI_OnUnload")
    assert "(*vm)->AttachCurrentThread" in unload and "->NewGlobalRef" in unload, unload


def test_a_user_prototype_is_kept(run):
    assert _ok(run["again"])["exports_typed"] == 3
    assert "longlong k" in _ok(run["kept"])["signature"], run["kept"]
