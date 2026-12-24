# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""eh_frame: code ranges and stack states of the unwind entries in an .eh_frame section. No JVM."""

from __future__ import annotations

import struct

from re_mcp_ghidra.eh_frame import Frames, Ranges, parse

BASE = 0x9AE650


def record(body: bytes) -> bytes:
    body += b"\0" * (-len(body) % 4)
    return struct.pack("<I", len(body)) + body


def cie(augmentation: bytes, data: bytes) -> bytes:
    head = struct.pack("<IB", 0, 1) + augmentation + b"\0" + b"\x01\x78\x10"
    return record(head + (bytes([len(data)]) + data if augmentation else b""))


# CFA rsp+8, return address at CFA-8: the state a call leaves on x86-64.
AT_CALL = b"\x0c\x07\x08\x90\x01"
RBX, RBP = 3, 6


def frames(*entries: tuple[int, int, bytes], initial: bytes = AT_CALL) -> Frames:
    """Entries (start, size, call frame instructions) under one CIE (sdata4, PC-relative)."""
    head = struct.pack("<IB", 0, 1) + b"zR\0" + b"\x01\x78\x10" + b"\x01\x1b"
    out = record(head + initial)
    for start, size, program in entries:
        at = len(out)
        body = struct.pack("<IiI", at + 4, start - (BASE + at + 8), size) + b"\0" + program
        out += record(body)
    return Frames([(out, BASE)])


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


# push rbx (1 byte); sub rsp,0x20 (4 bytes); ...; at +0x40 the epilogue; ret; more code
PARENT = bytes([0x41, 0x0E, 0x10, 0x83, 0x02, 0x44, 0x0E, 0x30, 0x02, 0x3B])
PARENT += bytes([0x0A, 0x0E, 0x10, 0x41, 0x0E, 0x08, 0xC3, 0x41, 0x0B])
COLD = bytes([0x0E, 0x30, 0x83, 0x02])


def test_rows():
    f = frames((0x1000, 0x100, PARENT))
    saved = f.row(0x1010).saved
    assert f.row(0x1000).cfa == (7, 8)
    assert f.row(0x1001).cfa == (7, 16)
    assert f.row(0x1010).cfa == (7, 48)
    assert [reg for reg, _ in saved] == [RBX, 16]
    assert f.row(0x1040).cfa == (7, 16)
    assert f.row(0x1041).cfa == (7, 8)
    assert [reg for reg, _ in f.row(0x1041).saved] == [16]
    # restore_state after the ret: the code there still has the frame.
    assert f.row(0x1042) == f.row(0x1010)
    assert f.row(0x1100) is None
    assert f.as_called(0x1041) and not f.as_called(0x1040)


def test_cold_part_starts_inside_its_parents_frame():
    f = frames(
        (0x1000, 0x100, PARENT),
        (0x1100, 0x40, b""),
        (0x1140, 0x40, PARENT),
        (0x1180, 0x40, b""),
        (0x900, 0x20, COLD),
        (0x920, 0x20, bytes([0x0E, 0x30, 0x86, 0x02])),  # another one's: RBP saved
    )
    assert f.framed(0x910) and not f.framed(0x1010)
    assert f.one_function(0x1010, 0x908) and f.one_function(0x908, 0x1010)
    assert not f.one_function(0x1000, 0x908)  # before the frame is made
    assert not f.one_function(0x1010, 0x928)
    assert not f.one_function(0x1010, 0x1150)  # same state, but no cold part
    assert not f.one_function(0x1010, 0x5000)


def test_cold_part_of_a_function_without_a_frame():
    functions = [(0x1000 + 0x20 * k, 0x20, b"") for k in range(4)]
    f = frames(*functions, (0x90C, 0x14, b""))
    assert f.maybe_cold(0x90C) and not f.framed(0x90C)
    assert f.one_function(0x1000, 0x910)
    assert not f.maybe_cold(0x1000) and not f.one_function(0x1000, 0x1020)
    # Optimized for size nothing is aligned, so it says nothing.
    f = frames(*((start + 3, size, p) for start, size, p in functions), (0x90C, 0x14, b""))
    assert not f.maybe_cold(0x90C)


def test_frame_pointer_and_expression():
    # push rbp; mov rbp,rsp: CFA rbp+16. Then a CFA only an expression gives (PLT).
    program = bytes([0x41, 0x0E, 0x10, 0x86, 0x02, 0x43, 0x0D, 0x06, 0x50, 0x0F, 2, 0x77, 8])
    f = frames((0x1000, 0x40, program), (0x1040, 0x10, b""))
    assert f.row(0x1008).cfa == (RBP, 16)
    assert f.row(0x1020).cfa == b"\x77\x08"


def test_unknown_instruction_gives_no_state_but_a_range():
    f = frames((0x1000, 0x40, b"\x3f"), (0x1040, 0x10, b""))
    assert f.covering(0x1010) == (0x1000, 0x1040)
    assert f.row(0x1010) is None
    assert not f.framed(0x1010) and not f.as_called(0x1010)
    assert not Frames([]).framed(0x1000)
