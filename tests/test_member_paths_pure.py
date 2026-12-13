# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Member paths of files inside containers, and their dedup keys and program paths."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from re_mcp.worker_provider import _canonical_path_for, _normalize_id
from re_mcp_ghidra import member_paths
from re_mcp_ghidra.backend import GhidraBackend
from re_mcp_ghidra.exceptions import GhidraError


def test_segments_are_absolute_per_level():
    assert member_paths.segments("lib/x86/libfoo.so") == ["/lib/x86/libfoo.so"]
    assert member_paths.segments("/a//b.so | x86-64-cpu0x3") == ["/a/b.so", "/x86-64-cpu0x3"]
    assert member_paths.segments(r"lib\arm64\x.so") == ["/lib/arm64/x.so"]


@pytest.mark.parametrize("bad", ["", "/", "a.so|", "|a.so", "../etc/passwd", "lib/../../x"])
def test_segments_refuse_empty_and_climbing_parts(bad):
    with pytest.raises(GhidraError) as err:
        member_paths.segments(bad)
    assert err.value.error_type == "InvalidArgument"


def test_normalize_gives_one_spelling():
    assert member_paths.normalize("a/./b.so|x") == "/a/b.so|/x"
    assert member_paths.normalize("/a/b.so|/x") == "/a/b.so|/x"


def test_program_path_takes_every_level_and_sanitizes_each_element():
    folder, name = member_paths.program_path("/a/b.so|/x", lambda e: e)
    assert (folder, name) == ("/a/b.so", "x")
    assert member_paths.program_path("/only.so", lambda e: e) == ("/", "only.so")
    folder, name = member_paths.program_path("/.hidden/a,b", lambda e: e.replace(",", "_"))
    assert (folder, name) == ("/.hidden", "a_b")


def test_other_slices_skip_the_loaded_kind():
    names = ["/AARCH64-64-cpu0x0", "/x86-64-cpu0x3"]
    assert member_paths.other_slices(names, "x86:LE:64:default") == ["/AARCH64-64-cpu0x0"]
    assert member_paths.other_slices(names, "AARCH64:LE:64:AppleSilicon") == ["/x86-64-cpu0x3"]
    # x86 32-bit is not the x86-64 slice.
    assert member_paths.other_slices(names, "x86:LE:32:default") == names
    assert member_paths.other_slices(names, "odd") == names


def test_a_member_is_its_own_database_in_the_container_project(tmp_path):
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK")
    real = os.path.realpath(apk)

    whole = _canonical_path_for(GhidraBackend, str(apk))
    one = _canonical_path_for(GhidraBackend, str(apk), member="lib/x86/libfoo.so")
    other = _canonical_path_for(GhidraBackend, str(apk), member="/lib/arm64/libfoo.so")

    assert whole == real
    assert one == f"{real}|/lib/x86/libfoo.so"
    assert len({whole, one, other}) == 3
    # The same member spelled differently is the same database.
    assert _canonical_path_for(GhidraBackend, str(apk), member="/lib//x86/./libfoo.so") == one
    # Its id comes from the member's file name, as a plain binary's does.
    assert _normalize_id(Path(one).stem) == "libfoo"
    # Every member opens in the worker that holds the container's project.
    assert GhidraBackend.host_key(str(apk), member="lib/x86/libfoo.so") == GhidraBackend.host_key(
        str(apk)
    )
