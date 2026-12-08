# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""find_jni_natives / apply_jni_natives on fixtures/jninatives (x86-64 and ARMv7 Thumb).

The library exports only JNI_OnLoad and registers two arrays: com/example/Widget
(width, scale(I), scale(J), visible) and Lcom/example/Codec; (encode, reset),
from two different functions. Nothing calls a native directly.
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

FIXTURES = Path(__file__).with_name("fixtures") / "jninatives"
BUILDS = ["jninatives_x64.so", "jninatives_thumb.so"]

WIDGET = {
    ("width", "()I"): "Java_com_example_Widget_width",
    ("scale", "(I)J"): "Java_com_example_Widget_scale__I",
    ("scale", "(J)J"): "Java_com_example_Widget_scale__J",
    ("visible", "(Lcom/example/View;)Z"): "Java_com_example_Widget_visible",
}
CODEC = {
    ("encode", "([B)I"): "Java_com_example_Codec_encode",
    ("reset", "()V"): "Java_com_example_Codec_reset",
}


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
        out["exports"] = await rec.tool("list_exports")
        out["find"] = await rec.tool("find_jni_natives")
        out["filtered"] = await rec.tool("find_jni_natives", filter_pattern="scale")
        out["bad_class"] = await rec.tool(
            "apply_jni_natives", classes={out["find"]["tables"][0]["address"]: "not a class"}
        )
        out["apply"] = await rec.tool("apply_jni_natives")
        out["again"] = await rec.tool("apply_jni_natives")
        out["after"] = await rec.tool("find_jni_natives")
        target = next(i["function"] for i in out["after"]["items"] if i["name"] == "visible")
        out["decompiled"] = await rec.tool("decompile_function", address=target)
        out["onload"] = await rec.tool("decompile_function", address="JNI_OnLoad")
        # Two applies, two undo steps.
        out["undo"] = [await rec.tool("undo"), await rec.tool("undo")]
        out["undone"] = await rec.tool("find_jni_natives")
    return out


@pytest.fixture(scope="module", params=BUILDS)
def run(request, tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return asyncio.run(_scenario(tmp_path_factory.mktemp("jni"), request.param))


def _ok(result: dict[str, Any]) -> dict[str, Any]:
    assert not result["is_error"], result
    return result


def test_exports_show_no_natives(run):
    names = [i["name"] for i in _ok(run["exports"])["items"]]
    assert "JNI_OnLoad" in names
    assert not [n for n in names if n.startswith("Java_")]


def test_finds_both_arrays_with_their_classes(run):
    found = _ok(run["find"])
    by_class = {t["java_class"]: t for t in found["tables"]}
    assert set(by_class) == {"com/example/Widget", "com/example/Codec"}
    assert by_class["com/example/Widget"]["methods"] == 4
    assert by_class["com/example/Codec"]["methods"] == 2
    assert found["total"] == 6


def test_each_method_has_its_java_name_and_prototype(run):
    items = {(i["name"], i["signature"]): i for i in _ok(run["find"])["items"]}
    assert {k: v["java_name"] for k, v in items.items()} == {**WIDGET, **CODEC}
    visible = items[("visible", "(Lcom/example/View;)Z")]
    assert visible["prototype"] == (
        "jboolean Java_com_example_Widget_visible(JNIEnv *env, jobject this_or_class, jobject a0)"
    )
    encode = items[("encode", "([B)I")]
    assert encode["prototype"].endswith("(JNIEnv *env, jobject this_or_class, jbyteArray a0)")


def test_filter(run):
    assert {i["java_name"] for i in _ok(run["filtered"])["items"]} == {
        WIDGET[("scale", "(I)J")],
        WIDGET[("scale", "(J)J")],
    }


def test_bad_class_is_refused_and_changes_nothing(run):
    r = run["bad_class"]
    assert r["is_error"] and r["error_type"] == "InvalidArgument", r


def test_apply_names_and_types_every_native(run):
    applied = _ok(run["apply"])
    assert (applied["tables"], applied["methods"]) == (2, 6)
    assert applied["renamed"] == 6 and applied["prototypes_set"] == 6
    assert applied["tables_without_class"] == []
    after = {i["java_name"]: i["function_name"] for i in _ok(run["after"])["items"]}
    assert all(k == v for k, v in after.items()), after


def test_second_apply_keeps_names(run):
    again = _ok(run["again"])
    assert again["functions_created"] == 0
    assert again["renamed"] == 6  # still analysis-sourced names, so renamed to the same


def test_decompiles_with_the_jni_prototype(run):
    code = _ok(run["decompiled"])["decompiled_code"]
    assert "Java_com_example_Widget_visible(JNIEnv *env,jobject this_or_class,jobject a0)" in code
    assert "Unknown calling convention" not in code


def test_undo_reverts_the_apply(run):
    for step in run["undo"]:
        _ok(step)
    names = {i["function_name"] for i in _ok(run["undone"])["items"]}
    assert not any(n.startswith("Java_") for n in names), names


def test_jni_onload_gets_javavm(run):
    applied = _ok(run["apply"])
    assert applied["entry_points_typed"] == ["JNI_OnLoad"], applied
    # The natives here are registered, not exported: the exports pass skips them.
    assert applied["exports_typed"] == 0, applied
    code = _ok(run["onload"])["decompiled_code"]
    assert "JNI_OnLoad(JavaVM *vm,void *reserved)" in code, code
    # This fixture's JavaVM has one indirection more than jni.h's ((*vm)->functions),
    # so its GetEnv local is not found; fixtures/jniexports has the real layout.
