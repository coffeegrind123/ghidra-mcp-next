# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Code ranges of the unwind entries (FDEs) in an .eh_frame section. Bootstrap-safe.

Each FDE names the first address and the size of the code one compiled function (or
its ``.cold`` part) occupies, so it bounds that function even where the disassembly
is wrong. Little-endian, 64-bit pointers.
"""

from __future__ import annotations

import struct
from bisect import bisect_right

# DWARF pointer encodings (LSB, "DWARF Exception Header Encoding").
_PE_FORMATS = {0x00: "<Q", 0x02: "<H", 0x03: "<I", 0x04: "<Q", 0x0A: "<h", 0x0B: "<i", 0x0C: "<q"}
_PE_ABSOLUTE = 0x00
_PE_PC_RELATIVE = 0x10
_PE_OMIT = 0xFF
_EXTENDED_LENGTH = 0xFFFFFFFF
_ADDRESS_MASK = (1 << 64) - 1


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


def parse(data: bytes, address: int) -> list[tuple[int, int]]:
    """(start, end) of every FDE in *data*, the section's bytes loaded at *address*.

    An FDE whose encoding needs a base the section does not hold is left out.
    """
    encodings: dict[int, int | None] = {}
    out = []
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
            if cie not in encodings:
                encodings[cie] = _cie_encoding(data, cie)
            found = _fde_range(data, pos + 8, end, address, encodings[cie])
            if found is not None:
                out.append(found)
        pos = end
    return out


def _fde_range(
    data: bytes, pos: int, end: int, address: int, encoding: int | None
) -> tuple[int, int] | None:
    if encoding is None or encoding & 0xF0 not in (_PE_ABSOLUTE, _PE_PC_RELATIVE):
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
    return (start, start + size) if start and size else None


def _cie_encoding(data: bytes, pos: int) -> int | None:
    """The FDE pointer encoding the CIE at *pos* sets; None when it cannot be read."""
    try:
        version = data[pos + 8]
        nul = data.index(b"\0", pos + 9)
        augmentation = data[pos + 9 : nul]
        if not augmentation:
            return _PE_ABSOLUTE
        if augmentation[:1] != b"z":
            return None
        pos = _skip_leb(data, _skip_leb(data, nul + 1))  # code and data alignment
        pos = pos + 1 if version == 1 else _skip_leb(data, pos)  # return register
        pos = _skip_leb(data, pos)  # augmentation length
        for letter in augmentation[1:].decode("ascii", "replace"):
            if letter == "R":
                return data[pos]
            if letter == "L":
                pos += 1
            elif letter == "P":
                form = _PE_FORMATS.get(data[pos] & 0x0F)
                if data[pos] != _PE_OMIT and form is None:
                    return None
                pos += 1 + (struct.calcsize(form) if data[pos] != _PE_OMIT else 0)
            elif letter not in "SB":  # signal frame, AArch64 B key: no data
                return None
    except (IndexError, ValueError):
        return None
    return _PE_ABSOLUTE


def _skip_leb(data: bytes, pos: int) -> int:
    while data[pos] & 0x80:
        pos += 1
    return pos + 1
