# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""eh_frame: code ranges of the unwind entries in an .eh_frame section. No JVM."""

from __future__ import annotations

import struct

from re_mcp_ghidra.eh_frame import Ranges, parse

BASE = 0x9AE650


def record(body: bytes) -> bytes:
    body += b"\0" * (-len(body) % 4)
    return struct.pack("<I", len(body)) + body


def cie(augmentation: bytes, data: bytes) -> bytes:
    head = struct.pack("<IB", 0, 1) + augmentation + b"\0" + b"\x01\x78\x10"
    return record(head + (bytes([len(data)]) + data if augmentation else b""))


def fde(at: int, cie_at: int, pointers: bytes, augmented: bool = True) -> bytes:
    return record(struct.pack("<I", at + 4 - cie_at) + pointers + (b"\0" if augmented else b""))


def test_pc_relative_sdata4():
    # The encoding GCC and LLVM use on x86-64 (0x1b), with a personality before it.
    out = cie(b"zPLR", b"\x9b" + b"\0" * 4 + b"\x1b\x1b")
    want = []
    for start, size in ((0x3020CF, 0x98), (0x302B65, 0x1E2)):
        at = len(out)
        out += fde(at, 0, struct.pack("<iI", start - (BASE + at + 8), size))
        want.append((start, start + size))
    assert parse(out + b"\0" * 4, BASE) == want


def test_absolute_pointers_without_augmentation():
    out = cie(b"", b"")
    out += fde(len(out), 0, struct.pack("<QQ", 0x401000, 0x20), augmented=False)
    assert parse(out, BASE) == [(0x401000, 0x401020)]


def test_a_terminator_between_inputs_is_passed_over():
    out = cie(b"zR", b"\x1b") + b"\0" * 4
    at = len(out)
    out += fde(at, 0, struct.pack("<iI", 0x1000 - (BASE + at + 8), 0x10))
    assert parse(out, BASE) == [(0x1000, 0x1010)]


def test_unknown_encodings_and_truncated_data_give_nothing():
    out = cie(b"zR", b"\x3b")  # data-relative: its base is not in the section
    out += fde(len(out), 0, struct.pack("<iI", 0x100, 0x10))
    assert parse(out, BASE) == []
    assert parse(cie(b"zR", b"\x1b") + b"\xff\0\0\0ab", BASE) == []
    assert parse(b"", BASE) == []


def test_covering():
    ranges = Ranges([(0x30, 0x40), (0x10, 0x20)])
    assert ranges.covering(0x10) == (0x10, 0x20)
    assert ranges.covering(0x1F) == (0x10, 0x20)
    assert ranges.covering(0x20) is None
    assert ranges.covering(0x5) is None
    assert ranges.covering(0x3F) == (0x30, 0x40)
    assert Ranges([]).covering(0x10) is None
