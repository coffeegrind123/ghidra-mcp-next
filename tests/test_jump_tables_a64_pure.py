# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""jump_tables_a64: table shapes and lengths on AArch64 paths. No JVM.

The paths are instruction sequences of uutils coreutils (LLVM), glibc (GCC) and the
fixtures, written oldest first and reversed for match().
"""

from __future__ import annotations

import struct

import pytest
from re_mcp_ghidra import jump_tables as jt
from re_mcp_ghidra import jump_tables_a64 as a64
from re_mcp_ghidra.jump_tables import Insn, Mem

TABLE = 0x7B6F38
CODE = 0xF73A8


def path(*oldest_first):
    out = [Insn(**{**i.__dict__, "address": 0x1000 + 4 * k}) for k, i in enumerate(oldest_first)]
    return out[::-1]


def adr(reg, value):
    return Insn(0, "ADR", regs=(reg, None), const=value, writes=frozenset({reg}))


def adrp_add(reg, value):
    page = value & ~0xFFF
    low = Insn(
        0,
        "ADD",
        regs=(reg, reg, None),
        imms=(None, None, value - page),
        writes=frozenset({reg}),
        values={reg: {reg: 1, None: value - page}},
    )
    return Insn(0, "ADRP", regs=(reg, None), const=page, writes=frozenset({reg})), low


def load(dest, base, index, size, *, signed=False, disp=0):
    return Insn(
        0,
        {1: "LDRB", 2: "LDRH", 4: "LDRSW", 8: "LDR"}[size],
        regs=(dest, None),
        mem=Mem(base=base, index=index, scale=size, disp=disp),
        writes=frozenset({dest}),
        loads={dest: (size, signed)},
    )


def add(dest, base, entry, scale=4, ext=None):
    return Insn(
        0,
        "ADD",
        regs=(dest, base, None),
        writes=frozenset({dest}),
        values={dest: {base: 1, entry: scale}},
        exts={} if ext is None else {entry: ext},
    )


def cmp(reg, n, size=4):
    return Insn(0, "CMP", regs=(reg, None), sizes=(size, 0), imms=(None, n), sets_flags=True)


def bcc(cond, edge="fall"):
    return Insn(0, f"B.{cond}", edge=edge)


def mov(dest, value=None, src=None):
    return Insn(
        0,
        "MOV",
        regs=(dest, src),
        const=value,
        writes=frozenset({dest}),
        values={} if src is None else {dest: {src: 1}},
    )


def csel(dest, a, b, cond):
    return Insn(0, "CSEL", regs=(dest, a, b, None), writes=frozenset({dest}), cond=cond)


def br(reg):
    return Insn(0, "BR", regs=(reg,), writes=frozenset({"pc"}))


def llvm(*before, size=1, index="x8"):
    return path(
        *before,
        *adrp_add("x9", TABLE),
        adr("x10", CODE),
        load("x11", "x9", index, size),
        add("x10", "x10", "x11"),
        br("x10"),
    )


def test_llvm_shape_with_a_bound():
    s = a64.match(llvm(cmp("x8", 121), bcc("HI")))
    assert (s.table, s.origin, s.entry_size, s.signed, s.scale) == (TABLE, CODE, 1, False, 4)
    assert (s.length, s.rule, s.rule_at) == (122, "bound", 0x1000)
    assert jt.table_length(s, None) == 122


@pytest.mark.parametrize(
    ("cond", "edge", "count"),
    [("HI", "fall", 10), ("LS", "taken", 10), ("HS", "fall", 9), ("CC", "taken", 9)],
)
def test_bound_conditions(cond, edge, count):
    s = a64.match(llvm(cmp("x8", 9), bcc(cond, edge)))
    assert (s.length, s.rule) == (count, "bound")


def test_a_signed_or_foreign_compare_is_no_bound():
    assert a64.match(llvm(cmp("x8", 9), bcc("GT"))).rule == "next_reference"
    assert a64.match(llvm(cmp("x7", 9), bcc("HI"))).rule == "next_reference"


def test_gcc_shape_sign_extends_in_the_add():
    # ldrh w4,[x4,w10,uxtw #1]; adr x10; add x4,x10,w4,sxth #2; br x4
    s = a64.match(
        path(
            cmp("x10", 11),
            bcc("HI"),
            *adrp_add("x4", TABLE),
            load("x4", "x4", "x10", 2),
            adr("x10", CODE),
            add("x4", "x10", "x4", ext=(2, True)),
            br("x4"),
        )
    )
    assert (s.table, s.origin, s.entry_size, s.signed) == (TABLE, CODE, 2, True)
    assert (s.length, s.rule) == (12, "bound")


def test_four_byte_entries_are_not_scaled():
    s = a64.match(
        path(
            cmp("x21", 30),
            bcc("HI"),
            *adrp_add("x10", TABLE),
            adr("x8", CODE),
            load("x9", "x10", "x21", 4, signed=True),
            add("x8", "x8", "x9", scale=1),
            br("x8"),
        )
    )
    assert (s.entry_size, s.signed, s.scale, s.length) == (4, True, 1, 31)


def test_entry_address():
    s = a64.match(llvm())
    assert a64.target(s, b"\x03") == CODE + 12
    assert a64.target(s, b"\xff") == CODE + 0xFF * 4
    signed = jt.replace(s, signed=True)
    assert a64.target(signed, b"\xff") == CODE - 4


def test_byte_index_caps_the_guess():
    ldrb = Insn(0, "LDRB", regs=("x8", None), writes=frozenset({"x8"}), loads={"x8": (1, False)})
    s = a64.match(llvm(ldrb))
    assert (s.length, s.rule, s.cap) == (None, "next_reference", 256)


def test_mask():
    masked = Insn(
        0,
        "AND",
        regs=("x8", "x0", None),
        imms=(None, None, 7),
        writes=frozenset({"x8"}),
    )
    s = a64.match(llvm(masked))
    assert (s.length, s.rule) == (8, "mask")


def test_clz_caps_the_guess():
    clz = Insn(0, "CLZ", regs=("x8", "x8"), sizes=(4, 4), writes=frozenset({"x8"}))
    assert a64.match(llvm(clz)).cap == 33


@pytest.mark.parametrize(
    ("insns", "count"),
    [
        # cmp w8,#9; csel w8,wzr,w8,eq: tag 9 is case 0
        ([cmp("x8", 9), csel("x8", a64.ZERO, "x8", "EQ")], 9),
        # mov w9,#7; cmp x8,#15; csel x8,x8,x9,lo
        ([mov("x9", 7), cmp("x8", 15), csel("x8", "x8", "x9", "CC")], 15),
        # the default is a case of its own after the others
        ([mov("x9", 23), cmp("x8", 23), csel("x8", "x8", "x9", "CC")], 24),
        ([mov("x9", 0), cmp("x8", 14), csel("x8", "x9", "x8", "HI")], 15),
    ],
)
def test_enum_folds(insns, count):
    s = a64.match(llvm(*insns))
    assert (s.length, s.rule) == (count, "enum_fold")


def test_fold_with_an_unknown_other_value_is_no_length():
    s = a64.match(llvm(cmp("x8", 15), csel("x8", "x8", "x9", "CC")))
    assert s.rule == "next_reference"


def test_bound_on_the_copy_source():
    s = a64.match(llvm(mov("x8", src="x0"), cmp("x0", 5), bcc("HI")))
    assert (s.length, s.rule) == (6, "bound")


def test_bound_on_a_truncated_copy():
    # steptab: and w1,w8,#0xff; cmp w1,#15; b.hi, and the table indexed by w8
    low = Insn(0, "AND", regs=("x1", "x8", None), imms=(None, None, 0xFF), writes=frozenset({"x1"}))
    s = a64.match(llvm(low, cmp("x1", 15), bcc("HI")))
    assert (s.length, s.rule) == (16, "bound")


def test_base_kept_on_the_stack_is_asked_for():
    spill = Insn(
        0,
        "LDR",
        regs=("x4", None),
        mem=Mem(base="sp", disp=64),
        writes=frozenset({"x4"}),
        loads={"x4": (8, False)},
    )
    p = path(
        *adrp_add("x1", TABLE),
        load("x3", "x1", "x3", 4, signed=True),
        spill,
        add("x3", "x4", "x3", scale=1),
        br("x3"),
    )
    s = a64.match(p)
    assert (s.table, s.origin, s.origin_reg, s.resolved) == (TABLE, None, "x4", False)
    asked = []
    s = a64.match(p, value=lambda at, reg: asked.append((at, reg)) or CODE)
    assert asked == [(p[1].address, "x4")] and s.origin == CODE and s.resolved


def test_padding_after_a_gcc_table():
    s = jt.replace(a64.match(llvm()), signed=True)  # 0x7b6f38, byte entries
    cases = [CODE + 4 * k for k in range(1, 7)]
    assert a64.padding(s, [*cases, CODE, CODE]) == 2
    assert a64.padding(s, [*cases, CODE, CODE, CODE]) == 0  # ends unaligned
    assert a64.padding(s, [CODE, *cases, CODE]) == 0  # the origin is a case anyway
    assert a64.padding(s, [*cases, CODE + 40, CODE + 44]) == 0
    assert a64.padding(jt.replace(s, signed=False), [*cases, CODE, CODE]) == 0


def test_two_level_table_length_from_the_classes():
    classes = bytes([1, 0, 2, 0, 3, 7, 0, 5])

    def read(address, size):
        at = address - TABLE - 0x20
        return classes[at : at + size] if at >= 0 and at + size <= len(classes) else None

    # add x3,x1,w3,sxtw; ldrb w3,[x3,#0x20]; ldrsw x3,[x1,w3,sxtw #2]
    p = path(
        cmp("x3", 7),
        bcc("HI"),
        *adrp_add("x1", TABLE),
        add("x3", "x1", "x3", scale=1, ext=(4, True)),
        Insn(
            0,
            "LDRB",
            regs=("x3", None),
            mem=Mem(base="x3", disp=0x20),
            writes=frozenset({"x3"}),
            loads={"x3": (1, False)},
        ),
        load("x3", "x1", "x3", 4, signed=True),
        adr("x4", CODE),
        add("x3", "x4", "x3", scale=1),
        br("x3"),
    )
    s = a64.match(p, read)
    assert (s.length, s.rule, s.table) == (8, "classes", TABLE)
    assert a64.match(p, lambda a, n: None).rule == "next_reference"


def test_entries_relative_to_themselves_are_left_alone():
    # add x6,x6,x14,lsl #2; ldr w7,[x6]; add x6,x6,w7,sxtw; br x6
    word = Insn(
        0,
        "LDR",
        regs=("x7", None),
        mem=Mem(base="x6"),
        writes=frozenset({"x7"}),
        loads={"x7": (4, False)},
    )
    p = path(
        *adrp_add("x6", TABLE),
        add("x6", "x6", "x14"),
        word,
        add("x6", "x6", "x7", scale=1, ext=(4, True)),
        br("x6"),
    )
    assert isinstance(a64.match(p), jt.NoMatch)


def test_not_a_table():
    virtual = path(
        Insn(
            0,
            "LDR",
            regs=("x1", None),
            mem=Mem(base="x8", disp=24),
            writes=frozenset({"x1"}),
            loads={"x1": (8, False)},
        ),
        br("x1"),
    )
    assert isinstance(a64.match(virtual), jt.NoMatch)
    assert a64.through_pointer(virtual) and a64.pointer_table(virtual) is None


def test_table_of_pointers():
    p = path(*adrp_add("x1", TABLE), load("x3", "x1", "x3", 8), br("x3"))
    s = a64.pointer_table(p)
    assert (s.table, s.entry_size, s.rule, s.index) == (TABLE, 8, jt.LABELS, "x3")
    assert a64.through_pointer(p)


def _adrp(rd, at, target):
    delta = (target >> 12) - (at >> 12)
    return 0x90000000 | (delta & 3) << 29 | ((delta >> 2) & 0x7FFFF) << 5 | rd


def test_addresses_in_code():
    at = 0x10000
    words = [
        _adrp(9, at, 0x7B6F38),
        0x913CE129,  # add x9,x9,#0xf38
        0xD503201F,  # nop
        0x10000089,  # adr x9,#16
        _adrp(1, at + 16, 0x5000),
        0xF9400822,  # ldr x2,[x1,#16]
        0x91000463,  # add x3,x3,#1: no page
        0x91040022,  # add x2,x1,#0x100
        0x91008042,  # add x2,x2,#0x20
        0xAA0003E1,  # mov x1,x0
        0x91002021,  # add x1,x1,#8
        0xD65F03C0,  # ret ends what the pages hold
        0x91004021,  # add x1,x1,#16
    ]
    code = struct.pack(f"<{len(words)}I", *words)
    assert a64.addresses(code, at) == {0x7B6F38, at + 12 + 16, 0x5010, 0x5100, 0x5120}
