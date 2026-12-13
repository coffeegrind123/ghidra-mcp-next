# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Files inside containers: list_container_files and open_database(member=).

A zip (made here around the ELF sample) and a fat Mach-O dylib (fixtures/fat,
an x86_64 and an arm64 slice, each with one function the other lacks). Ghidra's
Mach-O loader reads a fat file itself and takes the x86_64 slice silently, so
the open must say which slices exist.
"""

from __future__ import annotations

import asyncio
import os
import shutil
import sys
import zipfile
from pathlib import Path
from typing import Any

import pytest
from fastmcp import Client
from fastmcp.client.transports import StdioTransport

from tests.live.test_ghidra_live import GHIDRA, SAMPLE, Recorder, pytestmark  # noqa: F401

FAT = Path(__file__).with_name("fixtures") / "fat" / "libfat.dylib"
ELF_MEMBER = "/lib/x86_64/libsample.so"
FAT_IN_ZIP = "/macos/libfat.dylib"
ARM_SLICE = "/AARCH64-64-cpu0x0"


async def _open(rec: Recorder, path: Path, **params: Any) -> dict[str, Any]:
    """open_database then wait_for_analysis; an open's failure can surface in either."""
    opened = await rec("open_database", file_path=str(path), **params)
    if opened["is_error"]:
        return opened
    rec.database = opened["database"]
    return await rec("wait_for_analysis", database=rec.database)


async def _names(rec: Recorder) -> set[str]:
    listed = await rec.tool("list_functions", limit=500)
    return {f["name"] for f in listed["items"]}


async def _scenario(work: Path) -> dict[str, Any]:
    bundle = work / "bundle.zip"
    with zipfile.ZipFile(bundle, "w") as zf:
        zf.write(SAMPLE, ELF_MEMBER.lstrip("/"))
        zf.write(FAT, FAT_IN_ZIP.lstrip("/"))
        zf.writestr("README.txt", "not a program\n")
    fat = work / "fat" / "libfat.dylib"
    fat.parent.mkdir()
    shutil.copy(FAT, fat)

    supervisor = Path(sys.executable).with_name("re-mcp-ghidra")
    env = {**os.environ, "GHIDRA_INSTALL_DIR": GHIDRA}
    out: dict[str, Any] = {}
    async with Client(StdioTransport(str(supervisor), [], env=env), timeout=900) as client:
        rec = Recorder(client)
        out["listed"] = await rec("list_container_files", file_path=str(bundle))
        out["inside"] = await rec("list_container_files", file_path=str(bundle), inside=FAT_IN_ZIP)
        out["not_container"] = await rec("list_container_files", file_path=SAMPLE)
        out["whole_zip"] = await _open(rec, bundle)
        out["missing"] = await _open(rec, bundle, member="/lib/nope.so")

        out["elf"] = await _open(rec, bundle, member=ELF_MEMBER.lstrip("/"), run_auto_analysis=True)
        out["elf_info"] = await rec.tool("get_database_info")
        elf_db = rec.database

        out["fat"] = await _open(rec, fat, run_auto_analysis=True)
        out["fat_names"] = await _names(rec)
        out["arm"] = await _open(rec, fat, member=ARM_SLICE, run_auto_analysis=True)
        out["arm_names"] = await _names(rec)

        nested = f"{FAT_IN_ZIP}|{ARM_SLICE}"
        out["nested"] = await _open(rec, bundle, member=nested, run_auto_analysis=True)
        out["nested_names"] = await _names(rec)
        await rec("close_database", database=rec.database)

        # Again: the member's program is reopened, unchanged, with no warning. Then
        # force_new replaces that one program while the ELF member stays open.
        out["reopened"] = await _open(rec, bundle, member=nested)
        await rec("close_database", database=rec.database)
        out["forced"] = await _open(rec, bundle, member=nested, force_new=True)
        out["still_open"] = await rec("list_databases")
        out["elf_db"] = elf_db
    return out


@pytest.fixture(scope="module")
def run(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return asyncio.run(_scenario(tmp_path_factory.mktemp("containers")))


def _error(result: dict[str, Any]) -> tuple[str, str]:
    assert result.get("is_error"), result
    return str(result.get("error_type", "")), str(result.get("error", ""))


def test_list_names_every_file_with_its_size(run):
    listed = run["listed"]
    assert listed["container_type"] == "zip", listed
    members = {f["member"]: f["size"] for f in listed["files"]}
    assert members[ELF_MEMBER] == os.path.getsize(SAMPLE), members
    assert members[FAT_IN_ZIP] == os.path.getsize(FAT), members
    assert "/README.txt" in members and listed["count"] == 3 and not listed["truncated"]


def test_list_inside_a_member_gives_ready_member_paths(run):
    inside = run["inside"]
    assert inside["container_type"] == "universalbinary", inside
    assert {f["member"] for f in inside["files"]} == {
        f"{FAT_IN_ZIP}|{ARM_SLICE}",
        f"{FAT_IN_ZIP}|/x86-64-cpu0x3",
    }, inside


def test_a_plain_binary_is_not_a_container(run):
    assert _error(run["not_container"])[0] == "NotAContainer"


def test_a_container_opened_whole_points_at_its_members(run):
    _, text = _error(run["whole_zip"])
    assert "zip container" in text and "list_container_files" in text, text


def test_a_missing_member_is_not_found(run):
    _, text = _error(run["missing"])
    assert "No file /lib/nope.so" in text, text


def test_a_zip_member_opens_as_its_own_database(run):
    assert run["elf"]["status"] == "ready", run["elf"]
    assert run["elf"]["file_path"].endswith(f"bundle.zip|{ELF_MEMBER}"), run["elf"]
    assert run["elf"]["database"] == "libsample", run["elf"]
    assert run["elf"]["function_count"] > 0, run["elf"]
    assert run["elf_info"]["file_type"] == "Executable and Linking Format (ELF)", run["elf_info"]


def test_a_fat_file_opened_whole_says_which_slices_exist(run):
    fat = run["fat"]
    assert fat["status"] == "ready" and fat["processor"].startswith("x86:LE:64"), fat
    assert "fat_x86_64_only" in run["fat_names"] or "_fat_x86_64_only" in run["fat_names"]
    note = " ".join(fat.get("warnings", []))
    assert "universal (fat) Mach-O" in note and f'member="{ARM_SLICE}"' in note, fat


def _has(names: set[str], fn: str) -> bool:
    return fn in names or "_" + fn in names


def test_member_picks_a_slice(run):
    assert run["arm"]["processor"].startswith("AARCH64"), run["arm"]
    assert _has(run["arm_names"], "fat_arm64_only"), run["arm_names"]
    assert not _has(run["arm_names"], "fat_x86_64_only"), run["arm_names"]


def test_a_slice_of_a_member_opens_through_both_levels(run):
    assert run["nested"]["processor"].startswith("AARCH64"), run["nested"]
    assert _has(run["nested_names"], "fat_arm64_only"), run["nested_names"]
    assert not run["nested"].get("warnings"), run["nested"]


def test_reopening_a_member_reuses_its_program_quietly(run):
    assert run["reopened"]["status"] == "ready", run["reopened"]
    assert run["reopened"]["analyzed"] is True, run["reopened"]
    assert not run["reopened"].get("warnings"), run["reopened"]


def test_force_new_on_a_member_replaces_only_that_program(run):
    assert run["forced"]["status"] == "ready", run["forced"]
    assert run["forced"]["analyzed"] is False, run["forced"]
    open_ids = {d["database"] for d in run["still_open"]["databases"]}
    assert run["elf_db"] in open_ids, run["still_open"]
