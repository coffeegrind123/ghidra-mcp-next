# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Relative jump tables on x86-64: their shape and their length. Bootstrap-safe.

The types and the reading of lengths also serve AArch64 (:mod:`re_mcp_ghidra.jump_tables_a64`).

LLVM and GCC lower a dense switch in position-independent x86-64 code to a table of
32-bit offsets from the table itself::

    LEA    t, [T]               ; table base, RIP-relative
    MOVSXD x, dword ptr [t + i*4]
    ADD    x, t                 ; (or ADD t, x; JMP t)
    JMP    x

Other instructions may sit between them, and the LEA is often hoisted into an
earlier block. The table holds ``length`` entries; the target of entry ``k`` is
``T + int32(T[k])``. The length is not stored anywhere, so it comes from the code
before the jump, in this order (design.md "Relative jump tables"):

``bound``
    ``CMP i, N`` and a ``JA`` past the table (``N + 1`` entries) or ``JAE`` (``N``),
    or the inverted ``JBE`` / ``JB`` into it. The compare may also be of the register
    the index was copied from, after the copy.
``enum_fold``
    Rust's niche fold, ``CMP s, N; CMOVNZ i, s``: ``i`` is ``s`` unless ``s == N``,
    so ``N`` entries.
``mask``
    ``AND i, 2**k - 1``: at most ``2**k`` entries. Only a cap: a Rust pointer tag
    masked with 7 indexes a table of 6 (measured in ls), so it is cut like a guess.
``next_reference``
    None of those: up to the next referenced address after the table, at most 256
    for a byte index and :data:`MAX_GUESS` otherwise.

``bound`` and ``enum_fold`` are exact: every entry must point at code, or the table
is left alone. The others are upper bounds: the table ends at the first entry
that does not.

The compiler gives each function one unwind entry, and a table leads only into its
own function, so the caller also ends a table at the first target outside the jump's
entry (:mod:`re_mcp_ghidra.eh_frame`).

A computed goto (``goto *op->code`` in a threaded interpreter) has no table at the
jump, only a pointer loaded from memory: ``MOV RAX,[RBX]; JMP RAX``. It can go to every
label whose address the function takes, and those are the pointers in data that lead
into the middle of its unwind entry. The caller finds them (:func:`through_pointer`,
:func:`label_set`; rule ``labels``).

The caller turns Ghidra instructions into :class:`Insn` and hands over the path that
leads to the jump, newest first. Nothing here imports Ghidra.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace

ENTRY_SIZE = 4
POINTER_SIZE = 8
# Longest table a bound may describe; a larger N is a range check, not a switch.
MAX_BOUNDED = 4096
# Cap for the next_reference guess with a wider-than-byte index.
MAX_GUESS = 1024
BYTE_INDEX_CAP = 256
WORD_INDEX_CAP = 65536

# Conditional jumps that bound an unsigned index, by how the path to the table
# leaves them: "fall" (the jump is not taken) or "taken". The value is what to add
# to N, the compared constant, to get the entry count.
_BOUND_JUMPS = {
    ("JA", "fall"): 1,
    ("JNBE", "fall"): 1,
    ("JAE", "fall"): 0,
    ("JNB", "fall"): 0,
    ("JNC", "fall"): 0,
    ("JBE", "taken"): 1,
    ("JNA", "taken"): 1,
    ("JB", "taken"): 0,
    ("JC", "taken"): 0,
    ("JNAE", "taken"): 0,
}
_FOLD_MOVES = {"CMOVNZ", "CMOVNE"}
_ZERO_EXTEND = {"MOVZX"}
_COPY = {"MOV"}


@dataclass(frozen=True)
class Mem:
    """A memory operand as the instruction's p-code computes it: base + index*scale + disp."""

    base: str | None = None
    index: str | None = None
    scale: int = 1
    disp: int = 0


@dataclass(frozen=True)
class Insn:
    """One instruction, reduced to what the shape needs.

    ``regs[k]`` / ``sizes[k]`` / ``imms[k]`` describe operand ``k``: its register
    (the full 64-bit name, ``RCX`` for ``CL``), the register's width in bytes, and
    a constant operand's unsigned value. ``const`` is a constant the instruction
    writes to its destination register (``LEA t, [rip + d]`` gives the address).
    ``edge`` says how control gets from this instruction to the next one on the
    path: "fall" or "taken". The last fields serve AArch64 (jump_tables_a64), whose
    instructions compute more at once: ``values`` is what each written register gets as
    a sum of registers and a constant (key None), ``loads`` the (size, signed) of a
    register loaded from memory, ``exts`` the (size, signed) a source register is
    extended from, ``cond`` the condition of a CSEL.
    """

    address: int
    mnemonic: str
    regs: tuple[str | None, ...] = ()
    sizes: tuple[int, ...] = ()
    imms: tuple[int | None, ...] = ()
    mem: Mem | None = None
    const: int | None = None
    writes: frozenset[str] = field(default_factory=frozenset)
    sets_flags: bool = False
    edge: str = "fall"
    values: dict[str, dict] = field(default_factory=dict)
    loads: dict[str, tuple[int, bool]] = field(default_factory=dict)
    exts: dict[str, tuple[int, bool]] = field(default_factory=dict)
    cond: str = ""

    def reg(self, k: int) -> str | None:
        return self.regs[k] if k < len(self.regs) else None

    def imm(self, k: int) -> int | None:
        return self.imms[k] if k < len(self.imms) else None

    def size(self, k: int) -> int:
        return self.sizes[k] if k < len(self.sizes) else 0


@dataclass(frozen=True)
class Shape:
    """A matched relative table at one jump.

    On x86-64 the entries count from ``base``. On AArch64 they count from ``origin``
    (the value of ``origin_reg`` at the sum).
    """

    jump: int
    load: int
    base_reg: str
    base: int | None
    disp: int
    index: str
    length: int | None
    rule: str
    rule_at: int | None
    cap: int
    entry_size: int = ENTRY_SIZE
    signed: bool = True
    scale: int = 1
    origin: int | None = None
    origin_reg: str | None = None

    @property
    def table(self) -> int | None:
        return None if self.base is None else self.base + self.disp

    @property
    def resolved(self) -> bool:
        """Whether the addresses the table needs are known."""
        return self.base is not None and (self.origin_reg is None or self.origin is not None)


@dataclass(frozen=True)
class NoMatch:
    jump: int
    reason: str


def match(path: list[Insn]) -> Shape | NoMatch:
    """Match the relative-table shape on *path* (``path[0]`` is the jump, older after).

    A :class:`Shape` with ``base`` None means the table base register is not set by
    a constant on the path; the caller may know its value another way and fill it
    in with :func:`with_base`.
    """
    jump = path[0]
    x = jump.reg(0)
    if jump.mnemonic != "JMP" or x is None:
        return NoMatch(jump.address, "not a jump through a register")

    add_at = first_writer(path, 1, {x})
    if add_at is None:
        return NoMatch(jump.address, "jump register not set on the path")
    add = path[add_at]
    if add.mnemonic != "ADD" or add.reg(0) != x or add.reg(1) is None or add.reg(1) == x:
        return NoMatch(jump.address, f"jump register set by {add.mnemonic}, not ADD reg, reg")
    pair = {x, add.reg(1)}

    load_at = first_writer(path, add_at + 1, pair)
    if load_at is None:
        return NoMatch(jump.address, "no table load before the ADD")
    load = path[load_at]
    mem = load.mem
    dest = load.reg(0)
    if load.mnemonic != "MOVSXD" or dest not in pair or mem is None:
        return NoMatch(jump.address, f"ADD operand set by {load.mnemonic}, not a MOVSXD load")
    other = (pair - {dest}).pop()
    if mem.base != other or mem.index is None or mem.scale != ENTRY_SIZE:
        return NoMatch(jump.address, "load is not [base + index*4] off the ADD's other register")

    base = _base_value(path, load_at + 1, other)
    length, rule, rule_at, cap = _length(path, load_at + 1, mem.index)
    return Shape(
        jump=jump.address,
        load=load.address,
        base_reg=other,
        base=base,
        disp=mem.disp,
        index=mem.index,
        length=length,
        rule=rule,
        rule_at=rule_at,
        cap=cap,
    )


def with_base(shape: Shape, base: int) -> Shape:
    return replace(shape, base=base)


def through_pointer(path: list[Insn]) -> bool:
    """Whether the jump ``path[0]`` goes where a pointer in memory says, not picked by
    an index: ``JMP [r + d]``, or ``MOV x,[r + d]`` and ``JMP x``."""
    jump = path[0]
    load = jump
    if jump.mnemonic != "JMP":
        return False
    if jump.mem is None:
        at = None if jump.reg(0) is None else first_writer(path, 1, {jump.reg(0)})
        if at is None or path[at].mnemonic not in _COPY:
            return False
        load = path[at]
    return load.mem is not None and load.mem.base is not None and load.mem.index is None


def label_set(jump: int, pointers: list[tuple[int, int]]) -> Shape:
    """The labels of a computed goto at *jump*; *pointers*: (address, label), sorted."""
    return Shape(
        jump=jump,
        load=jump,
        base_reg="",
        base=pointers[0][0],
        disp=0,
        index="",
        length=len({label for _, label in pointers}),
        rule=LABELS,
        rule_at=None,
        cap=len(pointers),
    )


def in_runs(pointers: list[tuple[int, int]]) -> list[tuple[int, int]]:
    """The *pointers*, (address, label) sorted, with another right beside them."""
    addresses = {at for at, _ in pointers}
    beside = {at + step for at in addresses for step in (-POINTER_SIZE, POINTER_SIZE)}
    return [p for p in pointers if p[0] in beside]


def run_starts(pointers: list[tuple[int, int]]) -> list[int]:
    """Where each table of adjacent *pointers* starts."""
    addresses = {at for at, _ in pointers}
    return sorted(at for at in addresses if at - POINTER_SIZE not in addresses)


LABELS = "labels"
EXACT_RULES = frozenset({"bound", "enum_fold", "classes", LABELS})


def table_length(shape: Shape, next_ref: int | None) -> int:
    """Entries to read: the derived length, or the guess up to *next_ref* under the cap."""
    if shape.rule in EXACT_RULES and shape.length is not None:
        return shape.length
    cap = shape.cap if shape.length is None else min(shape.cap, shape.length)
    return guess_length(shape.table, next_ref, cap, shape.entry_size)


def guess_length(table: int, next_ref: int | None, cap: int, size: int = ENTRY_SIZE) -> int:
    """The next_reference rule: whole entries up to *next_ref*, at most *cap*."""
    if next_ref is None or next_ref <= table:
        return cap
    return max(1, min(cap, (next_ref - table) // size))


def accepted(valid: list[bool], rule: str) -> tuple[int, int | None]:
    """How many entries to take, and the first bad entry (None if every one is good).

    An exact length must be all good, or nothing is taken; an upper bound stops at
    the first bad entry.
    """
    for k, ok in enumerate(valid):
        if not ok:
            if rule in EXACT_RULES:
                return 0, k
            return k, k
    return len(valid), None


def first_writer(path: list[Insn], start: int, regs: set[str]) -> int | None:
    for k in range(start, len(path)):
        if path[k].writes & regs:
            return k
    return None


def _base_value(path: list[Insn], start: int, reg: str) -> int | None:
    at = first_writer(path, start, {reg})
    if at is None:
        return None
    return path[at].const


def next_flag_setter(path: list[Insn], start: int) -> Insn | None:
    for k in range(start, len(path)):
        if path[k].sets_flags:
            return path[k]
    return None


def _cmp_imm(insn: Insn | None, reg: str) -> int | None:
    if insn is None or insn.mnemonic != "CMP" or insn.reg(0) != reg:
        return None
    return insn.imm(1)


def _length(path: list[Insn], start: int, index: str) -> tuple[int | None, str, int | None, int]:
    """Walk back from the table load for the index's bound; (length, rule, at, cap)."""
    cap = MAX_GUESS
    pending: int | None = None
    # Bounds on other registers, newest first: (count, compare width, address). One
    # holds for the index too if the index turns out to be a copy of that register
    # made before the compare (MOVZX EDX,R15B; CMP R15B,3; JA).
    others: dict[str, tuple[int, int, int]] = {}
    for k in range(start, len(path)):
        insn = path[k]

        bound = _BOUND_JUMPS.get((insn.mnemonic, insn.edge))
        if bound is not None:
            pending = bound
            continue

        if pending is not None and insn.sets_flags:
            n = _cmp_imm(insn, index)
            if n is not None and n + pending <= MAX_BOUNDED:
                return n + pending, "bound", insn.address, cap
            other, n = insn.reg(0), insn.imm(1)
            if insn.mnemonic == "CMP" and other not in (None, index) and n is not None:
                others.setdefault(other, (n + pending, insn.size(0), insn.address))
            pending = None

        if index not in insn.writes:
            for reg in insn.writes:
                others.pop(reg, None)
            continue

        m = insn.mnemonic
        if m in _ZERO_EXTEND and insn.reg(1) is not None:
            width = insn.size(1)
            if width == 1:
                cap = min(cap, BYTE_INDEX_CAP)
            elif width == 2:
                cap = min(cap, WORD_INDEX_CAP)
        if m in _ZERO_EXTEND | _COPY and insn.reg(1) is not None:
            index = insn.reg(1)
            count, width, at = others.get(index, (0, 0, 0))
            if 0 < count <= MAX_BOUNDED and width >= insn.size(1):
                return count, "bound", at, cap
            continue
        if m in _FOLD_MOVES and insn.reg(1) is not None:
            n = _cmp_imm(next_flag_setter(path, k + 1), insn.reg(1))
            if n is not None and 0 < n <= MAX_BOUNDED:
                return n, "enum_fold", insn.address, cap
            break
        if m == "AND" and insn.reg(0) == index and insn.imm(1) is not None:
            mask = insn.imm(1)
            if 0 < mask < MAX_BOUNDED and (mask + 1) & mask == 0:
                return mask + 1, "mask", insn.address, cap
        break
    return None, "next_reference", None, cap
