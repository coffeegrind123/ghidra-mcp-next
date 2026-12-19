# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""import_coverage / list_coverage / get_coverage / clear_coverage on fixtures/cov:
real DynamoRIO drcov logs (file version 3, module table version 5) of a PIE and a
non-PIE executable and their shared library, binary and text block tables.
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

FIXTURES = Path(__file__).with_name("fixtures") / "cov"
BINARIES = ("cov_pie", "cov_nopie", "libcovlib.so")
LOGS = (
    "drcov_pie_a.log",
    "drcov_pie_b.log",
    "drcov_nopie_a.log",
    "drcov_pie_a_text.log",
    # Lighthouse's frida-drcov.py (fixtures.yml, frida_cov.py): file version 2, one
    # module row per module at its load address.
    "frida_pie_a.log",
)


async def _open(rec: Recorder, path: Path) -> None:
    opened = await rec("open_database", file_path=str(path), run_auto_analysis=True)
    rec.database = opened["database"]
    await rec("wait_for_analysis", database=rec.database)


def _names(result: dict[str, Any]) -> set[str]:
    return {i["name"] for i in _ok(result)["items"]}


async def _scenario(work: Path) -> dict[str, Any]:
    supervisor = Path(sys.executable).with_name("re-mcp-ghidra")
    env = {**os.environ, "GHIDRA_INSTALL_DIR": GHIDRA}
    for name in BINARIES + LOGS:
        shutil.copy(FIXTURES / name, work / name)
    out: dict[str, Any] = {}
    log = {name: str(work / name) for name in LOGS}
    async with Client(StdioTransport(str(supervisor), [], env=env), timeout=900) as client:
        rec = Recorder(client)
        await _open(rec, work / "cov_pie")
        out["empty"] = await rec.tool("list_coverage")
        out["wrong_base"] = await rec.tool(
            "import_coverage", path=log["drcov_pie_a.log"], label="wrong", base="0x7000"
        )
        out["shifted_base"] = await rec.tool(
            "import_coverage", path=log["drcov_pie_a.log"], label="wrong", base="0x100001"
        )
        await rec.tool("clear_coverage", label="wrong")
        out["a"] = await rec.tool(
            "import_coverage",
            path=log["drcov_pie_a.log"],
            label="a",
            color="#A0E0A0",
            bookmarks=True,
        )
        out["text"] = await rec.tool(
            "import_coverage", path=log["drcov_pie_a_text.log"], label="text"
        )
        out["b"] = await rec.tool("import_coverage", path=log["drcov_pie_b.log"], label="b")
        out["hit_a"] = await rec.tool("list_coverage", label="a")
        out["missed_a"] = await rec.tool("list_coverage", label="a", state="missed")
        out["partial_a"] = await rec.tool("list_coverage", label="a", state="partial")
        out["hit_all"] = await rec.tool("list_coverage")
        out["main_a"] = await rec.tool("get_coverage", address="main", label="a")
        out["color"] = await rec.tool("get_color", address="path_a")
        out["labels"] = await rec.tool("list_coverage_labels")
        out["marks_a"] = await rec.tool("list_bookmarks", category="coverage:a")
        out["no_module"] = await rec.tool(
            "import_coverage", path=log["drcov_pie_a.log"], module="nosuch.so"
        )
        out["not_drcov"] = await rec.tool("import_coverage", path=str(work / "cov_pie"))
        out["clear"] = await rec.tool("clear_coverage", label="a", uncolor=True)
        out["color_after"] = await rec.tool("get_color", address="path_a")
        out["marks_after"] = await rec.tool("list_bookmarks", category="coverage:a")
        await rec("close_database", database=rec.database)
        await _open(rec, work / "cov_pie")
        out["labels_reopened"] = await rec.tool("list_coverage_labels")
        out["frida"] = await rec.tool("import_coverage", path=log["frida_pie_a.log"], label="frida")
        out["frida_hit"] = await rec.tool("list_coverage", label="frida")

        await _open(rec, work / "cov_nopie")
        out["nopie"] = await rec.tool("import_coverage", path=log["drcov_nopie_a.log"])
        out["nopie_hit"] = await rec.tool("list_coverage")

        await _open(rec, work / "libcovlib.so")
        out["lib"] = await rec.tool("import_coverage", path=log["drcov_pie_b.log"])
        out["lib_hit"] = await rec.tool("list_coverage")
        out["lib_classify"] = await rec.tool("get_coverage", address="lib_classify")
        out["lib_frida"] = await rec.tool(
            "import_coverage", path=log["frida_pie_a.log"], label="frida"
        )
        out["lib_frida_hit"] = await rec.tool("list_coverage", label="frida")
    return out


@pytest.fixture(scope="module")
def run(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return asyncio.run(_scenario(tmp_path_factory.mktemp("cov")))


def _ok(result: dict[str, Any]) -> dict[str, Any]:
    assert not result["is_error"], result
    return result


def _clean(result: dict[str, Any]) -> dict[str, Any]:
    r = _ok(result)
    assert r["warning"] == "", r
    assert r["mapped"] == r["blocks"] > 0 and r["unmapped"] == 0, r
    assert r["inside_instruction"] == 0, r
    return r


def test_nothing_imported_yet(run):
    assert run["empty"]["is_error"] and run["empty"]["error_type"] == "NotFound", run["empty"]


def test_wrong_base_is_reported(run):
    r = _ok(run["wrong_base"])
    assert r["warning"], r
    assert r["unmapped"] + r["inside_instruction"] > r["blocks"] // 2, r


def test_shifted_base_starts_blocks_inside_instructions(run):
    r = _ok(run["shifted_base"])
    assert "likely wrong" in r["warning"], r
    assert r["inside_instruction"] > r["mapped"] // 2, r


def test_pie_maps_every_block(run):
    a = _clean(run["a"])
    assert a["module"].endswith("/cov_pie"), a
    assert a["not_disassembled_count"] == 0 and a["outside_functions_count"] == 0, a
    # puts / printf / atoi through lazy binding: the PLT tails after Ghidra's thunks.
    assert a["plt_stubs"] >= 2, a
    assert "libcovlib.so" in a["other_modules"], a
    assert a["colored"] >= a["instructions_hit"] > 0, a


def test_text_table_matches_binary(run):
    a, text = _clean(run["a"]), _clean(run["text"])
    assert text["blocks"] == a["blocks"] and text["instructions_hit"] == a["instructions_hit"]


def test_hit_and_missed_functions(run):
    hit = _names(run["hit_a"])
    assert {"main", "path_a"} <= hit, hit
    assert not {"path_b", "never_called"} & hit, hit
    missed = _names(run["missed_a"])
    assert {"path_b", "never_called"} <= missed, missed
    assert "main" in _names(run["partial_a"])
    merged = _names(run["hit_all"])
    assert {"main", "path_a", "path_b"} <= merged and "never_called" not in merged, merged
    assert set(_ok(run["hit_all"])["labels"]) == {"a", "b", "text"}


def test_one_sided_branches_in_main(run):
    main = _ok(run["main_a"])
    assert 0 < main["blocks_hit"] < len(main["blocks"]), main
    assert main["one_sided"], main
    hit = {b["start"] for b in main["blocks"] if b["hit"]}
    for branch in main["one_sided"]:
        assert branch["block"] in hit and branch["taken"] and branch["not_taken"], branch
        assert not set(branch["not_taken"]) & hit, branch


def test_color_set_and_removed(run):
    assert _ok(run["color"])["has_color"] is True, run["color"]
    cleared = _ok(run["clear"])
    assert cleared["cleared"] == ["a"] and cleared["uncolored"] > 0, cleared
    assert _ok(run["color_after"])["has_color"] is False, run["color_after"]


def test_bookmarks_set_and_removed(run):
    a = _ok(run["a"])
    marks = _ok(run["marks_a"])["items"]
    hit = _ok(run["hit_a"])["items"]
    by_addr = {m["address"]: m for m in marks}
    assert len(marks) == a["bookmarked"] and set(by_addr) == {f["address"] for f in hit}, (
        a,
        marks,
    )
    for f in hit:
        mark = by_addr[f["address"]]
        assert mark["type"] == "Info", mark
        assert mark["description"] == (
            f"a: {f['blocks_hit']}/{f['blocks']} blocks, "
            f"{f['instructions_hit']}/{f['instructions']} instructions"
        ), (mark, f)
    assert _ok(run["clear"])["unbookmarked"] == len(marks)
    assert _ok(run["marks_after"])["items"] == [], run["marks_after"]


def test_labels_persist_across_reopen(run):
    labels = {i["label"]: i for i in _ok(run["labels"])["items"]}
    assert set(labels) == {"a", "b", "text"}, labels
    assert labels["a"]["module"].endswith("/cov_pie") and labels["a"]["imports"] == 1
    reopened = {i["label"] for i in _ok(run["labels_reopened"])["items"]}
    assert reopened == {"b", "text"}, reopened


def test_errors(run):
    for key, kind in (("no_module", "NotFound"), ("not_drcov", "InvalidArguments")):
        assert run[key]["is_error"] and run[key]["error_type"] == kind, run[key]
    assert "libcovlib.so" in run["no_module"]["error"], run["no_module"]


def test_nopie_maps_every_block(run):
    _clean(run["nopie"])
    hit = _names(run["nopie_hit"])
    assert {"main", "path_a"} <= hit and "path_b" not in hit, hit


def test_library_segments(run):
    _clean(run["lib"])
    hit = _names(run["lib_hit"])
    assert "lib_classify" in hit and "lib_never" not in hit, hit
    detail = _ok(run["lib_classify"])
    assert 0 < detail["blocks_hit"] < len(detail["blocks"]), detail


def test_frida_log(run):
    # Frida's Interceptor runs main's first instructions from a relocated copy, so
    # main's entry block is not in the log; its later blocks are.
    assert _clean(run["frida"])["module"].endswith("/cov_pie"), run["frida"]
    hit = _names(run["frida_hit"])
    assert {"main", "path_a"} <= hit and not {"path_b", "never_called"} & hit, hit
    _clean(run["lib_frida"])
    lib = _names(run["lib_frida_hit"])
    assert "lib_classify" in lib and "lib_never" not in lib, lib
