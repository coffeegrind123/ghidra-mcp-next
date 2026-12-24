# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Jump tables on AArch64: their shape and their length. Bootstrap-safe.

The entries are 1, 2 or 4 bytes wide, scaled, and count from a code address of their
own, not from the table::

    ADRP t, T; ADD t, t, T          ; table (or ADR t, T)
    ADR  b, B                       ; where the entries count from
    LDRB x, [t, i]                  ; LDRH x,[t,i,LSL #1]; LDRSW x,[t,i,LSL #2]
    ADD  b, b, x, LSL #2            ; GCC: SXTB #2 / SXTH #2; none after LDRSW
    BR   b

The target of entry ``k`` is ``B + T[k] * scale``. The rules for the length are those of
:mod:`re_mcp_ghidra.jump_tables`, from CMP and B.HI / B.LS / B.HS / B.LO, CSEL and AND;
CLZ and a byte index cap a guess. One more:

``classes``
    The index is itself loaded from a byte table that has a bound (glibc's vfprintf):
    the largest class in it plus one.

A guess matters more here than on x86-64: a byte times 4 from inside the function nearly
always leads into the function, so a wrong entry does not show, and the end has to come
from the next address the code forms (:func:`addresses`). Padding after the table reads
as zeros, which lead to ``B``: a case already in LLVM's code, see :func:`padding` for
GCC's.

Paths and :class:`~re_mcp_ghidra.jump_tables.Insn` are those of ``jump_tables``.
"""

from __future__ import annotations

from collections.abc import Callable

from re_mcp_ghidra.jump_tables import (
    BYTE_INDEX_CAP,
    LABELS,
    MAX_BOUNDED,
    MAX_GUESS,
    POINTER_SIZE,
    WORD_INDEX_CAP,
    Insn,
    Mem,
    NoMatch,
    Shape,
    first_writer,
    next_flag_setter,
)

ZERO = "xzr"  # the zero register, as an operand
_ALIGNMENT = 4  # the least GCC pads a table of smaller entries to

# As jump_tables._BOUND_JUMPS: what to add to the compared constant for the entry count.
_BOUND_JUMPS = {
    ("HI", "fall"): 1,
    ("LS", "taken"): 1,
    ("HS", "fall"): 0,
    ("CS", "fall"): 0,
    ("LO", "taken"): 0,
    ("CC", "taken"): 0,
}
# CSEL d, a, b, cond after CMP s, #N: how many values of s reach d when d is s, by which
# operand s is; EQ/NE leave out N itself (Rust's niche).
_FOLD_FIRST = {"LO": 0, "CC": 0, "LS": 1, "NE": 0}
_FOLD_SECOND = {"HS": 0, "CS": 0, "HI": 1, "EQ": 0}

# BR, BLR and RET differ in bits 21-22; Rn is bits 5-9.
_BRANCH_MASK = 0xFF9FFC1F
_BR = 0xD61F0000 & _BRANCH_MASK

Read = Callable[[int, int], bytes | None]
# A register's value before the instruction at an address, from the whole function.
Value = Callable[[int, str], int | None]


def match(
    path: list[Insn], read: Read | None = None, value: Value | None = None
) -> Shape | NoMatch:
    """Match a table jump on *path* (``path[0]`` is the jump, older after).

    *read* gives bytes of the program, for the ``classes`` rule. *value* is asked for a
    base the path does not set: hoisted out of a loop, set before a merge or kept on
    the stack. Unknown even so, ``base`` or ``origin`` is None.
    """
    jump = path[0]
    x = jump.reg(0)
    if jump.mnemonic != "BR" or x is None:
        return NoMatch(jump.address, "not a jump through a register")
    at, x = _through_copies(path, 1, x)
    if at is None:
        return NoMatch(jump.address, "jump register not set on the path")
    add = path[at]
    terms = _registers(add.values.get(x))
    if len(terms) != 2 or None in add.values[x]:
        return NoMatch(jump.address, f"jump register set by {add.mnemonic}, not a sum")

    for entry, origin in (tuple(terms), tuple(terms)[::-1]):
        scale = terms[entry]
        load_at = first_writer(path, at + 1, {entry})
        if terms[origin] != 1 or scale < 1 or load_at is None:
            continue
        load = path[load_at]
        if entry not in load.loads or load.mem is None:
            continue
        size, signed = load.loads[entry]
        if entry in add.exts:
            width, extended = add.exts[entry]
            # A word entry's own W register is only its zero extension again.
            if width <= size:
                size, signed = width, extended
        if size not in (1, 2, 4):
            continue
        where = _indexed(path, load_at, load.mem, load.loads[entry][0])
        if where is None:
            continue
        table_reg, index, disp, from_at = where
        if from_at != load_at and origin == load.mem.base:
            # glibc's memset: each entry counts from its own address. Ghidra reads it.
            return NoMatch(jump.address, "entries relative to themselves")
        length, rule, rule_at, cap = _length(path, from_at + 1, index, read, value)
        return Shape(
            jump=jump.address,
            load=path[from_at].address,
            base_reg=table_reg,
            base=_known(path, from_at, table_reg, value),
            disp=disp,
            index=index,
            length=length,
            rule=rule,
            rule_at=rule_at,
            cap=cap,
            entry_size=size,
            signed=signed,
            scale=scale,
            origin=_known(path, at, origin, value),
            origin_reg=origin,
        )
    return NoMatch(jump.address, "no table load before the sum")


def pointer_table(path: list[Insn], value: Value | None = None) -> Shape | None:
    """A jump through a table of label pointers, ``LDR x,[t,i,LSL #3]; BR x``."""
    jump = path[0]
    if jump.mnemonic != "BR" or jump.reg(0) is None:
        return None
    at, x = _through_copies(path, 1, jump.reg(0))
    if at is None or path[at].mem is None or x not in path[at].loads:
        return None
    where = _indexed(path, at, path[at].mem, POINTER_SIZE)
    if where is None or path[at].loads[x][0] != POINTER_SIZE:
        return None
    table_reg, index, disp, from_at = where
    return Shape(
        jump=jump.address,
        load=path[from_at].address,
        base_reg=table_reg,
        base=_known(path, from_at, table_reg, value),
        disp=disp,
        index=index,
        length=None,
        rule=LABELS,
        rule_at=None,
        cap=MAX_GUESS,
        entry_size=POINTER_SIZE,
    )


def through_pointer(path: list[Insn]) -> bool:
    """Whether the jump goes where a pointer loaded from memory says."""
    jump = path[0]
    if jump.mnemonic != "BR" or jump.reg(0) is None:
        return False
    at, x = _through_copies(path, 1, jump.reg(0))
    return at is not None and path[at].loads.get(x, (0, False))[0] == POINTER_SIZE


def target(shape: Shape, entry: bytes) -> int:
    """Where *entry* leads (little-endian)."""
    return shape.origin + int.from_bytes(entry, "little", signed=shape.signed) * shape.scale


def padding(shape: Shape, targets: list[int | None]) -> int:
    """How many of the last *targets* of a guessed table can be padding, not entries:
    zeros up to an aligned address, with no zero among the entries before. Only in GCC's
    tables (signed), whose origin need not be a case; LLVM's is its first case."""
    if not shape.signed or shape.entry_size >= _ALIGNMENT:
        return 0
    count = 0
    while count < len(targets) and targets[-1 - count] == shape.origin:
        count += 1
    end = shape.table + len(targets) * shape.entry_size
    if end % _ALIGNMENT or count * shape.entry_size >= 2 * _ALIGNMENT:
        return 0
    return 0 if shape.origin in targets[: len(targets) - count] else count


def _known(path: list[Insn], at: int, reg: str, value: Value | None) -> int | None:
    """What *reg* holds when ``path[at]`` runs."""
    found = constant(path, at + 1, reg)
    if found is None and value is not None:
        found = value(path[at].address, reg)
    return found


def constant(path: list[Insn], start: int, reg: str) -> int | None:
    """The constant *reg* holds before ``path[start - 1]`` runs: ADR, MOV, ADRP and ADD."""
    offset = 0
    while True:
        at = first_writer(path, start, {reg})
        if at is None:
            return None
        if path[at].const is not None and reg not in path[at].values:
            return (path[at].const + offset) & ((1 << 64) - 1)
        value = path[at].values.get(reg)
        if value is None:
            return None
        terms = _registers(value)
        if not terms:
            return (value.get(None, 0) + offset) & ((1 << 64) - 1)
        if list(terms.values()) != [1]:
            return None
        offset += value.get(None, 0)
        (reg,) = terms
        start = at + 1


def addresses(code: bytes, start: int) -> set[int]:
    """The addresses the AArch64 instructions in *code* (loaded at *start*) form: ADR, and
    ADRP with the ADDs or the load or store that complete it.

    Read from the bytes, since the next table's own code may not be disassembled yet and
    Ghidra puts no reference on many of these pairs. What a register holds is
    forgotten at an unconditional branch.
    """
    out: set[int] = set()
    held: dict[int, int] = {}  # by register number
    usable = len(code) - len(code) % 4
    for k, word in enumerate(memoryview(code[:usable]).cast("I")):
        top = word >> 24
        rd, rn = word & 31, word >> 5 & 31
        if top & 0x1F == 0x10:  # ADR / ADRP
            value = (word >> 5 & 0x7FFFF) << 2 | word >> 29 & 3
            value -= (value & 1 << 20) << 1
            at = start + 4 * k
            if word >> 31:
                held[rd] = (at & ~0xFFF) + (value << 12)
            else:
                held[rd] = at + value
                out.add(held[rd])
        elif not held:
            continue
        elif top == 0x91 and rn in held:  # ADD Xd, Xn, #imm
            held[rd] = held[rn] + ((word >> 10 & 0xFFF) << (12 if word >> 22 & 1 else 0))
            out.add(held[rd])
        elif top & 0x3B == 0x39:  # load or store, unsigned immediate
            if rn in held:
                # Bit 26: a vector register, 128-bit when bit 23 is set too.
                size = 4 if top & 4 and word >> 23 & 1 else word >> 30
                out.add(held[rn] + ((word >> 10 & 0xFFF) << size))
            if not top & 4 and word >> 22 & 3:  # a load
                held.pop(rd, None)
        elif top & 0xFC == 0x14 or word & _BRANCH_MASK == _BR:
            held.clear()  # B, BR, RET
        elif top & 0x7C != 0x34 and top != 0x54:  # not CBZ, TBZ, B.cond: writes Rd
            held.pop(rd, None)
    return out


def _registers(value: dict | None) -> dict[str, int]:
    return {r: c for r, c in (value or {}).items() if r is not None}


def _through_copies(path: list[Insn], start: int, reg: str) -> tuple[int | None, str]:
    """(index of the instruction that computes *reg*, the register it has there)."""
    while True:
        at = first_writer(path, start, {reg})
        if at is None:
            return None, reg
        value = path[at].values.get(reg)
        terms = _registers(value)
        if value is None or None in value or list(terms.values()) != [1] or reg in path[at].exts:
            return at, reg
        (reg,) = terms
        start = at + 1


def _indexed(path: list[Insn], load_at: int, mem: Mem, size: int):
    """(table register, index, displacement, where to read them) of an indexed load; the
    sum may be made before it: ``ADD x,t,w,SXTW; LDRB w,[x,#d]``."""
    if mem.base is None:
        return None
    if mem.index is not None:
        return (mem.base, mem.index, mem.disp, load_at) if mem.scale == size else None
    at = first_writer(path, load_at + 1, {mem.base})
    if at is None:
        return None
    value = path[at].values.get(mem.base)
    terms = list(_registers(value).items())
    if len(terms) != 2:
        return None
    (table, one), (index, scale) = terms
    if one != 1 and scale == 1:
        (table, one), (index, scale) = terms[::-1]
    if one != 1 or scale != size:
        return None
    return table, index, mem.disp + value.get(None, 0), at


def _cmp_imm(insn: Insn | None, reg: str) -> int | None:
    if insn is None or insn.mnemonic != "CMP" or insn.reg(0) != reg:
        return None
    return insn.imm(1)


def _length(
    path: list[Insn], start: int, index: str, read: Read | None, value: Value | None
) -> tuple[int | None, str, int | None, int]:
    """Walk back from the table load for the index's bound; (length, rule, at, cap)."""
    cap = MAX_GUESS
    pending: int | None = None
    # Bounds on other registers, newest first: they hold for the index too if one is a
    # copy of the other made before the compare.
    others: dict[str, tuple[int, int]] = {}
    for k in range(start, len(path)):
        insn = path[k]
        if insn.mnemonic.startswith("B."):
            pending = _BOUND_JUMPS.get((insn.mnemonic[2:], insn.edge), pending)
            continue
        if insn.sets_flags:
            if pending is not None and insn.mnemonic == "CMP" and insn.imm(1) is not None:
                n = insn.imm(1) + pending
                if insn.reg(0) == index and n <= MAX_BOUNDED:
                    return n, "bound", insn.address, cap
                if insn.reg(0) is not None and 0 < n <= MAX_BOUNDED:
                    others.setdefault(insn.reg(0), (n, insn.address))
            pending = None

        source = _copy_source(insn)
        if source is not None and source[1] == index and index not in insn.writes:
            dest, _, mask = source
            count, at = others.get(dest, (0, 0))
            if count and mask >= count - 1:
                return count, "bound", at, cap
        if index not in insn.writes:
            for reg in insn.writes:
                others.pop(reg, None)
            continue

        if source is not None and source[2] >= WORD_INDEX_CAP:
            index = source[1]
            if index in others:
                return others[index][0], "bound", others[index][1], cap
            continue
        size, signed = insn.loads.get(index, (8, False))
        if size == 1 and not signed:
            count = _classes(path, k, insn, read, value)
            if count is not None:
                return count, "classes", insn.address, cap
            cap = min(cap, BYTE_INDEX_CAP)
        elif size == 2 and not signed:
            cap = min(cap, WORD_INDEX_CAP)
        elif insn.mnemonic == "CSEL":
            count = _fold(path, k, insn)
            if count is not None:
                return count, "enum_fold", insn.address, cap
        elif insn.mnemonic == "AND" and insn.imm(2) is not None:
            mask = insn.imm(2)
            if 0 < mask < MAX_BOUNDED and (mask + 1) & mask == 0:
                return mask + 1, "mask", insn.address, cap
        elif insn.mnemonic == "CLZ" and insn.size(1):
            cap = min(cap, 8 * insn.size(1) + 1)
        break
    return None, "next_reference", None, cap


def _copy_source(insn: Insn) -> tuple[str, str, int] | None:
    """(destination, source, bits kept as a mask) of a plain or truncating copy."""
    full = (1 << 32) - 1
    if insn.mnemonic == "AND" and insn.reg(1) is not None and insn.imm(2) is not None:
        mask = insn.imm(2)
        return (insn.reg(0), insn.reg(1), mask) if (mask + 1) & mask == 0 else None
    for dest, value in insn.values.items():
        terms = _registers(value)
        if None in value or list(terms.values()) != [1]:
            continue
        (source,) = terms
        width = insn.exts.get(source, (8, False))[0]
        return dest, source, full if width >= 4 else (1 << 8 * width) - 1
    return None


def _fold(path: list[Insn], k: int, insn: Insn) -> int | None:
    """The index's values after ``CMP s,#N; CSEL d, s, other, cond``."""
    first, second = insn.reg(1), insn.reg(2)
    compare = next_flag_setter(path, k + 1)
    for reg, other, table in (
        (first, second, _FOLD_FIRST),
        (second, first, _FOLD_SECOND),
    ):
        n = None if reg is None else _cmp_imm(compare, reg)
        if n is None or insn.cond not in table or other is None:
            continue
        rest = 0 if other == ZERO else constant(path, k + 1, other)
        if rest is None:
            return None
        count = max(n + table[insn.cond], rest + 1)
        return count if 0 < count <= MAX_BOUNDED else None
    return None


def _classes(
    path: list[Insn], k: int, insn: Insn, read: Read | None, value: Value | None
) -> int | None:
    """The largest entry plus one of the byte table *index* was loaded from."""
    if read is None or insn.mem is None:
        return None
    where = _indexed(path, k, insn.mem, 1)
    if where is None:
        return None
    table_reg, inner, disp, at = where
    base = _known(path, at, table_reg, value)
    count, rule, _, _ = _length(path, at + 1, inner, None, None)
    if base is None or rule != "bound" or not count:
        return None
    entries = read(base + disp, count)
    return None if not entries else max(entries) + 1
