# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""jump_tables: relative-table shape and length rules on x86-64 paths. No JVM.

The paths are the instruction sequences measured in Rust coreutils ls (design.md
"Relative jump tables"), written oldest first and reversed for match().
"""

from __future__ import annotations

from re_mcp_ghidra import jump_tables as jt
from re_mcp_ghidra.jump_tables import Insn, Mem

TABLE = 0x6D6BD0
_FLAGS = {"CMP", "ADD", "SUB", "AND", "XOR", "TEST", "DEC", "INC"}


def ins(mnemonic, *ops, mem=None, const=None, writes=(), edge="fall"):
    """One instruction; ops are (reg, size) or ("#", imm) or None (a memory operand)."""
    regs, sizes, imms = [], [], []
    for op in ops:
        if op is None:
            regs.append(None)
            sizes.append(0)
            imms.append(None)
        elif op[0] == "#":
            regs.append(None)
            sizes.append(0)
            imms.append(op[1])
        else:
            regs.append(op[0])
            sizes.append(op[1])
            imms.append(None)
    return Insn(
        address=0,
        mnemonic=mnemonic,
        regs=tuple(regs),
        sizes=tuple(sizes),
        imms=tuple(imms),
        mem=mem,
        const=const,
        writes=frozenset(writes),
        sets_flags=mnemonic in _FLAGS,
        edge=edge,
    )


def path(*oldest_first):
    """Number the instructions and return them newest first, as match() takes them."""
    out = [Insn(**{**i.__dict__, "address": 0x1000 + 4 * k}) for k, i in enumerate(oldest_first)]
    return out[::-1]


def lea(reg, value):
    return ins("LEA", (reg, 8), None, const=value, writes={reg})


def load(dest, base, index, disp=0):
    return ins(
        "MOVSXD",
        (dest, 8),
        None,
        mem=Mem(base=base, index=index, scale=4, disp=disp),
        writes={dest},
    )


def add(dst, src):
    return ins("ADD", (dst, 8), (src, 8), writes={dst})


def jmp(reg):
    return ins("JMP", (reg, 8))


def cmp(reg, size, n):
    return ins("CMP", (reg, size), ("#", n))


def test_bound_ja_falls_into_the_table():
    # 0x20ef64: CMP R14,0x3; JA; LEA RAX,[T]; MOVSXD RCX,[RAX+R14*4]; ADD RCX,RAX; JMP RCX
    shape = jt.match(
        path(
            cmp("R14", 8, 3),
            ins("JA", None),
            lea("RAX", TABLE),
            load("RCX", "RAX", "R14"),
            add("RCX", "RAX"),
            jmp("RCX"),
        )
    )
    assert isinstance(shape, jt.Shape)
    assert (shape.base, shape.table, shape.index, shape.base_reg) == (TABLE, TABLE, "R14", "RAX")
    assert (shape.length, shape.rule, shape.rule_at) == (4, "bound", 0x1000)


def test_bound_jae_and_inverted_jumps():
    for jcc, edge, want in (("JNC", "fall", 3), ("JBE", "taken", 4), ("JC", "taken", 3)):
        shape = jt.match(
            path(
                cmp("RDI", 8, 3),
                ins(jcc, None, edge=edge),
                lea("RAX", TABLE),
                load("RCX", "RAX", "RDI"),
                add("RCX", "RAX"),
                jmp("RCX"),
            )
        )
        assert (shape.length, shape.rule) == (want, "bound"), jcc


def test_jump_the_wrong_way_out_of_a_bound_is_no_bound():
    # JA taken means the index is above N on this path: no bound.
    shape = jt.match(
        path(
            cmp("RDI", 8, 3),
            ins("JA", None, edge="taken"),
            lea("RAX", TABLE),
            load("RCX", "RAX", "RDI"),
            add("RCX", "RAX"),
            jmp("RCX"),
        )
    )
    assert shape.rule == "next_reference"


def test_rebased_bound_with_the_compare_on_the_index_width():
    # 0x335f13: ADD ECX,-0x25; CMP ECX,0x55; JA -> 86 cases
    shape = jt.match(
        path(
            ins("ADD", ("RCX", 4), ("#", 0xFFFFFFDB), writes={"RCX"}),
            cmp("RCX", 4, 0x55),
            ins("JA", None),
            lea("RDX", TABLE),
            load("RCX", "RDX", "RCX"),
            add("RCX", "RDX"),
            jmp("RCX"),
        )
    )
    assert (shape.length, shape.rule) == (86, "bound")


def test_enum_niche_fold():
    # XOR ECX,ECX; CMP AL,9; CMOVNZ ECX,EAX; MOVZX EAX,CL; ... 9 cases, no bounds check
    shape = jt.match(
        path(
            ins("XOR", ("RCX", 4), ("RCX", 4), writes={"RCX"}),
            cmp("RAX", 1, 9),
            ins("CMOVNZ", ("RCX", 4), ("RAX", 4), writes={"RCX"}),
            ins("MOVZX", ("RAX", 4), ("RCX", 1), writes={"RAX"}),
            lea("RDX", TABLE),
            load("RAX", "RDX", "RAX"),
            add("RAX", "RDX"),
            jmp("RAX"),
        )
    )
    assert (shape.length, shape.rule, shape.cap) == (9, "enum_fold", jt.BYTE_INDEX_CAP)


def test_mask():
    # 0x1fe452: AND EDX,0x3; ... MOVSXD RDX,[R15+RDX*4]; ADD RDX,R15
    shape = jt.match(
        path(
            lea("R15", TABLE),
            ins("MOV", ("RDX", 4), ("RAX", 4), writes={"RDX"}),
            ins("AND", ("RDX", 4), ("#", 3), writes={"RDX"}),
            load("RDX", "R15", "RDX"),
            add("RDX", "R15"),
            ins("MOV", ("R12", 4), ("RAX", 4), writes={"R12"}),
            jmp("RDX"),
        )
    )
    assert (shape.length, shape.rule) == (4, "mask")


def test_byte_index_without_a_bound_caps_the_guess():
    # 0x1fb3b8: MOVZX EDX,BL; LEA RCX,[T]; MOV [RSP+0x60],RDX; MOVSXD RDX,[RCX+RDX*4];
    # ADD RDX,RCX; MOV [RSP+0x20],RSI; JMP RDX
    shape = jt.match(
        path(
            ins("MOVZX", ("RDX", 4), ("RBX", 1), writes={"RDX"}),
            lea("RCX", TABLE),
            ins("MOV", None, ("RDX", 8)),
            load("RDX", "RCX", "RDX"),
            add("RDX", "RCX"),
            ins("MOV", None, ("RSI", 8)),
            jmp("RDX"),
        )
    )
    assert (shape.length, shape.rule, shape.cap) == (None, "next_reference", 256)
    assert shape.base == TABLE


def test_add_into_the_base_register():
    # LEA RAX,[T]; MOVSXD RCX,[RAX+RDX*4]; ADD RAX,RCX; JMP RAX
    shape = jt.match(
        path(
            lea("RAX", TABLE),
            load("RCX", "RAX", "RDX"),
            add("RAX", "RCX"),
            jmp("RAX"),
        )
    )
    assert (shape.base, shape.index, shape.base_reg) == (TABLE, "RDX", "RAX")


def test_another_flag_setter_between_compare_and_jump_is_no_bound():
    shape = jt.match(
        path(
            cmp("R14", 8, 3),
            ins("TEST", ("RAX", 1), ("RAX", 1)),
            ins("JA", None),
            lea("RAX", TABLE),
            load("RCX", "RAX", "R14"),
            add("RCX", "RAX"),
            jmp("RCX"),
        )
    )
    assert shape.rule == "next_reference"


def test_index_redefined_after_the_compare_is_no_bound():
    shape = jt.match(
        path(
            cmp("R14", 8, 3),
            ins("JA", None),
            ins("SHL", ("R14", 8), ("#", 1), writes={"R14"}),
            lea("RAX", TABLE),
            load("RCX", "RAX", "R14"),
            add("RCX", "RAX"),
            jmp("RCX"),
        )
    )
    assert shape.rule == "next_reference"


def late_bound(*between, size=1, first=()):
    """ls 0x3310e5: the index is copied out before the source register is compared."""
    return jt.match(
        path(
            *first,
            ins("MOVZX", ("RDX", 4), ("R15", 1), writes={"RDX"}),
            *between,
            cmp("R15", size, 3),
            ins("JA", None),
            lea("RAX", TABLE),
            load("RCX", "RAX", "RDX"),
            add("RCX", "RAX"),
            jmp("RCX"),
        )
    )


def test_bound_on_the_register_the_index_was_copied_from():
    # An older compare of the same register (CMP R15,0x100; JNC) must not win.
    older = (cmp("R15", 8, 0x100), ins("JNC", None))
    shape = late_bound(first=older)
    assert (shape.length, shape.rule, shape.rule_at) == (4, "bound", 0x100C)
    assert late_bound(size=4).length == 4


def test_copy_source_rewritten_before_the_compare_is_no_bound():
    shape = late_bound(ins("MOV", ("R15", 8), ("RSI", 8), writes={"R15"}))
    assert shape.rule == "next_reference"


def test_compare_narrower_than_the_copy_is_no_bound():
    shape = jt.match(
        path(
            ins("MOV", ("RDX", 4), ("R15", 4), writes={"RDX"}),
            cmp("R15", 1, 3),
            ins("JA", None),
            lea("RAX", TABLE),
            load("RCX", "RAX", "RDX"),
            add("RCX", "RAX"),
            jmp("RCX"),
        )
    )
    assert shape.rule == "next_reference"


def test_hoisted_base_is_left_to_the_caller():
    # 0x216d9b: the LEA of R10 sits before a merge; the path stops at it.
    shape = jt.match(path(load("RSI", "R10", "R15"), add("RSI", "R10"), jmp("RSI")))
    assert shape.base is None and shape.base_reg == "R10" and shape.table is None
    assert jt.with_base(shape, TABLE).table == TABLE


def test_displacement_moves_the_table_not_the_base():
    shape = jt.match(
        path(lea("RAX", TABLE), load("RCX", "RAX", "RDX", 0x40), add("RCX", "RAX"), jmp("RCX"))
    )
    assert (shape.base, shape.table) == (TABLE, TABLE + 0x40)


def test_not_tables():
    cases = {
        "not a jump through a register": [ins("JMP", None)],
        "jump register set by MOV, not ADD reg, reg": [
            ins("MOV", ("RAX", 8), None, writes={"RAX"}),
            jmp("RAX"),
        ],
        "no table load before the ADD": [add("RCX", "RAX"), jmp("RCX")],
        "ADD operand set by MOV, not a MOVSXD load": [
            ins("MOV", ("RCX", 8), None, writes={"RCX"}),
            add("RCX", "RAX"),
            jmp("RCX"),
        ],
    }
    for reason, insns in cases.items():
        result = jt.match(path(*insns))
        assert isinstance(result, jt.NoMatch), reason
        assert result.reason == reason
    # Scale 8: a table of absolute pointers, not of offsets.
    result = jt.match(
        path(
            lea("RAX", TABLE),
            ins("MOVSXD", ("RCX", 8), None, mem=Mem("RAX", "RDX", 8), writes={"RCX"}),
            add("RCX", "RAX"),
            jmp("RCX"),
        )
    )
    assert isinstance(result, jt.NoMatch)


def test_guess_length():
    assert jt.guess_length(0x100, 0x124, 256) == 9
    assert jt.guess_length(0x100, 0x102, 256) == 1
    assert jt.guess_length(0x100, None, 256) == 256
    assert jt.guess_length(0x100, 0x100 + 4 * 5000, jt.MAX_GUESS) == jt.MAX_GUESS


def test_accepted():
    assert jt.accepted([True, True, True], "bound") == (3, None)
    assert jt.accepted([True, False, True], "bound") == (0, 1)
    assert jt.accepted([True, True, False], "next_reference") == (2, 2)
    assert jt.accepted([True, True, False], "mask") == (2, 2)
    assert jt.accepted([True, False], "enum_fold") == (0, 1)
    assert jt.accepted([False], "next_reference") == (0, 0)


def test_table_length():
    def shape(rule, length, cap=jt.MAX_GUESS):
        return jt.Shape(
            jump=0,
            load=0,
            base_reg="RAX",
            base=TABLE,
            disp=0,
            index="RCX",
            length=length,
            rule=rule,
            rule_at=None,
            cap=cap,
        )

    # Exact rules ignore the next reference, even one inside the table.
    assert jt.table_length(shape("bound", 86), TABLE + 8) == 86
    # A mask is a cap: the next table cuts it (pointer tags: AND 7 over 6 entries).
    assert jt.table_length(shape("mask", 8), TABLE + 24) == 6
    assert jt.table_length(shape("mask", 8), TABLE + 400) == 8
    assert jt.table_length(shape("next_reference", None, 256), None) == 256
    assert jt.table_length(shape("next_reference", None, 256), TABLE + 36) == 9


def test_through_pointer():
    op = Mem(base="RBX")
    direct = ins("JMP", None, mem=op)
    assert jt.through_pointer(path(direct))
    # ls 0x691dc4: MOV RAX,[RBX], other instructions, JMP RAX.
    mov = ins("MOV", ("RAX", 8), None, mem=op, writes={"RAX"})
    other = ins("MOV", None, ("RDI", 8))
    assert jt.through_pointer(path(mov, other, jmp("RAX")))
    assert not jt.through_pointer(path(other, jmp("RAX")))
    # An index picks from a table; a RIP-relative slot is the GOT.
    table = Mem(base="RCX", index="RAX", scale=8)
    assert not jt.through_pointer(path(ins("JMP", None, mem=table)))
    assert not jt.through_pointer(path(ins("JMP", None, mem=Mem(disp=0xB36DA8))))
    assert not jt.through_pointer(path(ins("CALL", None, mem=op)))


def test_label_set_is_taken_whole():
    shape = jt.label_set(0x1010, [(0x3DC0, 0x1310), (0x3DC8, 0x12F0), (0x3DD0, 0x1310)])
    assert (shape.table, shape.length, shape.rule) == (0x3DC0, 2, "labels")
    assert jt.table_length(shape, 0x3DC4) == 2
    assert jt.accepted([True, False], shape.rule) == (0, 1)


def test_label_pointers_come_in_runs():
    # Without relocations any data word can look like a label: python3.11's program
    # headers held one that leads into its interpreter loop.
    table = [(0x5000 + 8 * k, 0x1000 + 4 * k) for k in range(4)]
    lone = (0x198, 0x1010)
    assert jt.in_runs([lone, *table]) == table
    assert jt.in_runs([lone]) == []
    assert jt.in_runs([]) == []
    # Next to each other in memory, not only in the list.
    assert jt.in_runs([(0x100, 1), (0x110, 2), (0x118, 3)]) == [(0x110, 2), (0x118, 3)]
    assert jt.run_starts([(0x100, 1), (0x110, 2), (0x118, 3)]) == [0x100, 0x110]
