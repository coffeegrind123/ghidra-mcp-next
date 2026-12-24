# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Code ranges and stack states of the unwind entries (FDEs) in .eh_frame. Bootstrap-safe.

Each FDE names the first address and the size of the code one compiled function (or
its ``.cold`` part) occupies, so it bounds that function even where the disassembly
is wrong. Little-endian, 64-bit pointers.

Its call frame instructions give the stack state at every address: where the caller's
frame is (the CFA) and which registers are saved where. A function starts in the state
a call leaves; the ``.cold`` part GCC splits off starts in the state its parent has at
the jump to it::

    foo:       push rbx; ...; ja foo.cold     CFA rsp+16, rbx at CFA-16
    foo.cold:  (first row)                    CFA rsp+16, rbx at CFA-16
    bar:       (first row)                    CFA rsp+8

A parent without a frame gives a cold part without one. Then only its alignment is
left: compilers align functions, and not cold parts, unless told to optimize for size.

design.md "Cold parts and stack states" has the measurements.
"""

from __future__ import annotations

import struct
from bisect import bisect_left, bisect_right
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass
from typing import NamedTuple

# DWARF pointer encodings (LSB, "DWARF Exception Header Encoding").
_PE_FORMATS = {0x00: "<Q", 0x02: "<H", 0x03: "<I", 0x04: "<Q", 0x0A: "<h", 0x0B: "<i", 0x0C: "<q"}
_PE_ABSOLUTE = 0x00
_PE_PC_RELATIVE = 0x10
_PE_OMIT = 0xFF
_EXTENDED_LENGTH = 0xFFFFFFFF
_ADDRESS_MASK = (1 << 64) - 1
_FUNCTION_ALIGNMENT = 16  # what GCC and LLVM align functions to on x86-64 and AArch64

# Call frame instructions (DWARF 5, table 7.29). The first three keep an operand in
# the low six bits.
_CFA_ADVANCE_LOC = 0x40
_CFA_OFFSET = 0x80
_CFA_RESTORE = 0xC0
_CFA_NOP = 0x00
_CFA_ADVANCE = {0x02: 1, 0x03: 2, 0x04: 4}  # DW_CFA_advance_loc1/2/4: operand bytes
_CFA_OFFSET_EXTENDED = 0x05
_CFA_RESTORE_EXTENDED = 0x06
_CFA_UNDEFINED = 0x07
_CFA_SAME_VALUE = 0x08
_CFA_REGISTER = 0x09
_CFA_REMEMBER_STATE = 0x0A
_CFA_RESTORE_STATE = 0x0B
_CFA_DEF_CFA = 0x0C
_CFA_DEF_CFA_REGISTER = 0x0D
_CFA_DEF_CFA_OFFSET = 0x0E
_CFA_DEF_CFA_EXPRESSION = 0x0F
_CFA_EXPRESSION = 0x10
_CFA_OFFSET_EXTENDED_SF = 0x11
_CFA_DEF_CFA_SF = 0x12
_CFA_DEF_CFA_OFFSET_SF = 0x13
_CFA_VAL_OFFSET = 0x14
_CFA_VAL_OFFSET_SF = 0x15
_CFA_VAL_EXPRESSION = 0x16
_CFA_AARCH64_NEGATE_RA_STATE = 0x2D  # no operand; GNU_window_save on SPARC
_CFA_GNU_ARGS_SIZE = 0x2E


class Ranges:
    """Half-open, non-overlapping address ranges, looked up by an address inside."""

    def __init__(self, ranges: list[tuple[int, int]]) -> None:
        self._ranges = sorted(ranges)
        self._starts = [start for start, _ in self._ranges]

    def covering(self, address: int) -> tuple[int, int] | None:
        k = bisect_right(self._starts, address) - 1
        if k < 0 or address >= self._ranges[k][1]:
            return None
        return self._ranges[k]

    def __len__(self) -> int:
        return len(self._ranges)

    def meets(self, start: int, end: int) -> bool:
        """Whether a range starts in [start, end)."""
        k = bisect_left(self._starts, start)
        return k < len(self._starts) and self._starts[k] < end


@dataclass(frozen=True)
class Row:
    """The stack state at one address: the CFA, as (register, offset) or an expression's
    bytes, and how each saved register is found, sorted."""

    cfa: tuple[int, int] | bytes | None
    saved: tuple[tuple[int, tuple], ...] = ()


class _Cie(NamedTuple):
    encoding: int  # of the FDEs' pointers
    code_align: int
    data_align: int
    augmented: bool  # its FDEs carry augmentation data
    program: bytes  # initial call frame instructions


class _Fde(NamedTuple):
    start: int
    end: int
    cie: _Cie
    program: bytes


class Frames(Ranges):
    """The unwind entries of a program, with the stack state at each address."""

    def __init__(self, sections: list[tuple[bytes, int]]) -> None:
        """*sections*: the bytes and load address of each .eh_frame."""
        fdes = [f for data, address in sections for f in _walk(data, address)]
        super().__init__([(f.start, f.end) for f in fdes])
        self._fdes = {f.start: f for f in fdes}
        self._rows: dict[int, list[tuple[int, Row]] | None] = {}
        # The state a call leaves differs by architecture; most entries are functions.
        first = Counter(row.cfa for f in fdes if (row := self.row(f.start)) is not None)
        self._at_call = first.most_common(1)[0][0] if first else None
        aligned = sum(1 for f in fdes if f.start % _FUNCTION_ALIGNMENT == 0)
        self._functions_aligned = 2 * aligned > len(fdes)

    def row(self, address: int) -> Row | None:
        """The stack state at *address*; None without an entry, or one not understood."""
        own = self.covering(address)
        if own is None:
            return None
        if own[0] not in self._rows:
            self._rows[own[0]] = _rows(self._fdes[own[0]])
        rows = self._rows[own[0]]
        if rows is None:
            return None
        return rows[bisect_right(rows, address, key=lambda r: r[0]) - 1][1]

    def as_called(self, address: int) -> bool:
        """Whether the stack at *address* is as a call leaves it: no frame."""
        row = self.row(address)
        return row is not None and row.cfa == self._at_call

    def framed(self, address: int) -> bool:
        """Whether the entry *address* is in starts inside a frame: only a cold part does."""
        own = self.covering(address)
        return own is not None and self.row(own[0]) is not None and not self.as_called(own[0])

    def maybe_cold(self, address: int) -> bool:
        """Whether the entry *address* is in starts inside a frame, or unaligned where
        functions are aligned."""
        own = self.covering(address)
        if own is None:
            return False
        unaligned = self._functions_aligned and own[0] % _FUNCTION_ALIGNMENT != 0
        return unaligned or self.framed(address)

    def one_function(self, a: int, b: int) -> bool:
        """Whether *a* and *b* are in one function: in the same entry, or one of them in a
        cold part and both in the same stack state."""
        own, other = self.covering(a), self.covering(b)
        if own is None or other is None:
            return False
        if own == other:
            return True
        state = self.row(a)
        if state is None or state != self.row(b):
            return False
        return self.maybe_cold(a) or self.maybe_cold(b)


def parse(data: bytes, address: int) -> list[tuple[int, int]]:
    """(start, end) of every FDE in *data*, the section's bytes loaded at *address*.

    An FDE whose encoding needs a base the section does not hold is left out.
    """
    return [(f.start, f.end) for f in _walk(data, address)]


def _walk(data: bytes, address: int) -> Iterator[_Fde]:
    cies: dict[int, _Cie | None] = {}
    pos = 0
    while pos + 8 <= len(data):
        (length,) = struct.unpack_from("<I", data, pos)
        if length == 0:  # a terminator; the linker can leave one between inputs
            pos += 4
            continue
        end = pos + 4 + length
        if length == _EXTENDED_LENGTH or end > len(data):
            break
        (cie_offset,) = struct.unpack_from("<I", data, pos + 4)
        if cie_offset != 0:
            cie = pos + 4 - cie_offset
            if cie not in cies:
                cies[cie] = _cie(data, cie)
            found = _fde(data, pos + 8, end, address, cies[cie])
            if found is not None:
                yield found
        pos = end


def _fde(data: bytes, pos: int, end: int, address: int, cie: _Cie | None) -> _Fde | None:
    if cie is None:
        return None
    encoding = cie.encoding
    if encoding & 0xF0 not in (_PE_ABSOLUTE, _PE_PC_RELATIVE):
        return None
    form = _PE_FORMATS.get(encoding & 0x0F)
    if form is None:
        return None
    width = struct.calcsize(form)
    if pos + 2 * width > end:
        return None
    (start,) = struct.unpack_from(form, data, pos)
    # The size has the pointer's width but is never relative or negative.
    (size,) = struct.unpack_from(form.upper(), data, pos + width)
    if encoding & 0xF0 == _PE_PC_RELATIVE:
        start += address + pos
    start &= _ADDRESS_MASK
    if not start or not size:
        return None
    pos += 2 * width
    if cie.augmented:
        try:
            length, pos = _uleb(data, pos)
        except IndexError:
            return None
        pos += length
    return _Fde(start, start + size, cie, data[pos:end])


def _cie(data: bytes, pos: int) -> _Cie | None:
    """The CIE at *pos*; None when it cannot be read."""
    try:
        end = pos + 4 + struct.unpack_from("<I", data, pos)[0]
        version = data[pos + 8]
        nul = data.index(b"\0", pos + 9)
        augmentation = data[pos + 9 : nul]
        code_align, pos = _uleb(data, nul + 1)
        data_align, pos = _sleb(data, pos)
        pos = pos + 1 if version == 1 else _uleb(data, pos)[1]  # return register
        if not augmentation:
            return _Cie(_PE_ABSOLUTE, code_align, data_align, False, data[pos:end])
        if augmentation[:1] != b"z":
            return None
        length, pos = _uleb(data, pos)
        program = data[pos + length : end]
        encoding = _PE_ABSOLUTE
        for letter in augmentation[1:].decode("ascii", "replace"):
            if letter == "R":
                encoding = data[pos]
                pos += 1
            elif letter == "L":
                pos += 1
            elif letter == "P":
                form = _PE_FORMATS.get(data[pos] & 0x0F)
                if data[pos] != _PE_OMIT and form is None:
                    return None
                pos += 1 + (struct.calcsize(form) if data[pos] != _PE_OMIT else 0)
            elif letter not in "SB":  # signal frame, AArch64 B key: no data
                return None
    except (IndexError, ValueError, struct.error):
        return None
    return _Cie(encoding, code_align, data_align, True, program)


def _rows(fde: _Fde) -> list[tuple[int, Row]] | None:
    """(first address, state) of every row of *fde*; None if an instruction is unknown."""
    try:
        initial = _run(fde.cie.program, fde.cie, fde.start, Row(None))
        return _run(fde.program, fde.cie, fde.start, initial[-1][1])
    except (IndexError, ValueError, KeyError):
        return None


def _run(program: bytes, cie: _Cie, start: int, initial: Row) -> list[tuple[int, Row]]:
    """Execute call frame instructions from the state *initial* at *start*."""
    at = start
    cfa = initial.cfa
    saved = dict(initial.saved)
    first = dict(initial.saved)
    stack = []
    out = []
    pos = 0

    def restore(reg: int) -> None:
        saved.pop(reg, None)
        if reg in first:
            saved[reg] = first[reg]

    while pos < len(program):
        op = program[pos]
        pos += 1
        low = op & 0x3F
        advance = None
        if op & 0xC0 == _CFA_ADVANCE_LOC:
            advance = low
        elif op & 0xC0 == _CFA_OFFSET:
            n, pos = _uleb(program, pos)
            saved[low] = (_CFA_OFFSET, n * cie.data_align)
        elif op & 0xC0 == _CFA_RESTORE:
            restore(low)
        elif op in _CFA_ADVANCE:
            width = _CFA_ADVANCE[op]
            advance = int.from_bytes(program[pos : pos + width], "little")
            pos += width
        elif op in (_CFA_NOP, _CFA_AARCH64_NEGATE_RA_STATE):
            continue
        elif op == _CFA_REMEMBER_STATE:
            stack.append((cfa, dict(saved)))
        elif op == _CFA_RESTORE_STATE:
            cfa, saved = stack.pop()
        elif op == _CFA_GNU_ARGS_SIZE:
            _, pos = _uleb(program, pos)
        elif op == _CFA_DEF_CFA_OFFSET_SF:
            n, pos = _sleb(program, pos)
            cfa = (cfa[0], n * cie.data_align)
        elif op == _CFA_DEF_CFA_EXPRESSION:
            cfa, pos = _block(program, pos)
        else:
            n, pos = _uleb(program, pos)
            if op == _CFA_DEF_CFA_OFFSET:
                cfa = (cfa[0], n)
            elif op == _CFA_DEF_CFA_REGISTER:
                cfa = (n, cfa[1])
            elif op == _CFA_DEF_CFA:
                offset, pos = _uleb(program, pos)
                cfa = (n, offset)
            elif op == _CFA_DEF_CFA_SF:
                offset, pos = _sleb(program, pos)
                cfa = (n, offset * cie.data_align)
            elif op == _CFA_RESTORE_EXTENDED:
                restore(n)
            elif op == _CFA_SAME_VALUE:
                saved.pop(n, None)
            elif op == _CFA_UNDEFINED:
                saved[n] = (op,)
            elif op == _CFA_REGISTER:
                other, pos = _uleb(program, pos)
                saved[n] = (op, other)
            elif op in (_CFA_OFFSET_EXTENDED, _CFA_VAL_OFFSET):
                offset, pos = _uleb(program, pos)
                kind = _CFA_OFFSET if op == _CFA_OFFSET_EXTENDED else op
                saved[n] = (kind, offset * cie.data_align)
            elif op in (_CFA_OFFSET_EXTENDED_SF, _CFA_VAL_OFFSET_SF):
                offset, pos = _sleb(program, pos)
                kind = _CFA_OFFSET if op == _CFA_OFFSET_EXTENDED_SF else _CFA_VAL_OFFSET
                saved[n] = (kind, offset * cie.data_align)
            elif op in (_CFA_EXPRESSION, _CFA_VAL_EXPRESSION):
                block, pos = _block(program, pos)
                saved[n] = (op, block)
            else:
                raise ValueError(f"call frame instruction {op:#x}")
        if advance:
            out.append((at, Row(cfa, tuple(sorted(saved.items())))))
            at += advance * cie.code_align
    out.append((at, Row(cfa, tuple(sorted(saved.items())))))
    return out


def _block(data: bytes, pos: int) -> tuple[bytes, int]:
    length, pos = _uleb(data, pos)
    return data[pos : pos + length], pos + length


def _uleb(data: bytes, pos: int) -> tuple[int, int]:
    """(value, position after it)."""
    value = shift = 0
    while True:
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            return value, pos


def _sleb(data: bytes, pos: int) -> tuple[int, int]:
    value, end = _uleb(data, pos)
    bits = 7 * (end - pos)
    return (value - (1 << bits) if value >> (bits - 1) else value), end
