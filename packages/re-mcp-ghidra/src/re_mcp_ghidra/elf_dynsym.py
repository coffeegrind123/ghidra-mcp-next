# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Detect an ELF whose .dynsym section header hides dynamic symbols. Bootstrap-safe.

Ghidra's ELF loader reads dynamic symbols through the .dynsym section header. A
packed or hardened library can shrink that header's size while the dynamic table
(DT_HASH / DT_GNU_HASH, which the run-time linker uses) still covers every symbol.
Measured on zlib 1.2.13 arm64 with sh_size cut from 128 entries to 3: Ghidra found
4 entry points instead of 93, and named 60 functions instead of 164.

``hidden_dynamic_symbols`` compares the two counts from the file's bytes alone.
"""

from __future__ import annotations

import struct

_SHT_DYNSYM = 11
_PT_LOAD = 1
_PT_DYNAMIC = 2
_DT_NULL = 0
_DT_HASH = 4
_DT_GNU_HASH = 0x6FFFFEF5


class _Elf:
    def __init__(self, data: bytes) -> None:
        if data[:4] != b"\x7fELF" or data[4] not in (1, 2) or data[5] not in (1, 2):
            raise ValueError("not an ELF file")
        self.data = data
        self.wide = data[4] == 2
        self.end = "<" if data[5] == 1 else ">"
        self.word = 8 if self.wide else 4

    def unpack(self, fmt: str, offset: int) -> tuple:
        return struct.unpack_from(self.end + fmt, self.data, offset)

    def header(self) -> dict[str, int]:
        if self.wide:
            phoff, shoff = self.unpack("QQ", 0x20)
            phentsize, phnum, shentsize, shnum = self.unpack("HHHH", 0x36)
        else:
            phoff, shoff = self.unpack("II", 0x1C)
            phentsize, phnum, shentsize, shnum = self.unpack("HHHH", 0x2A)
        return {
            "phoff": phoff,
            "shoff": shoff,
            "phentsize": phentsize,
            "phnum": phnum,
            "shentsize": shentsize,
            "shnum": shnum,
        }

    def segments(self) -> list[tuple[int, int, int, int]]:
        """(type, file offset, vaddr, file size) per program header."""
        h = self.header()
        out = []
        for i in range(h["phnum"]):
            at = h["phoff"] + i * h["phentsize"]
            if self.wide:
                p_type, _flags, off, vaddr, _paddr, filesz = self.unpack("IIQQQQ", at)
            else:
                p_type, off, vaddr, _paddr, filesz = self.unpack("IIIII", at)
            out.append((p_type, off, vaddr, filesz))
        return out

    def dynsym_section_entries(self) -> int | None:
        h = self.header()
        for i in range(h["shnum"]):
            at = h["shoff"] + i * h["shentsize"]
            if at + h["shentsize"] > len(self.data):
                return None
            (sh_type,) = self.unpack("I", at + 4)
            if sh_type != _SHT_DYNSYM:
                continue
            if self.wide:
                (size,) = self.unpack("Q", at + 0x20)
                (entsize,) = self.unpack("Q", at + 0x38)
            else:
                (size,) = self.unpack("I", at + 0x14)
                (entsize,) = self.unpack("I", at + 0x24)
            return size // entsize if entsize else None
        return None

    def offset_of(self, vaddr: int) -> int | None:
        for p_type, off, start, filesz in self.segments():
            if p_type == _PT_LOAD and start <= vaddr < start + filesz:
                return off + (vaddr - start)
        return None

    def dynamic(self) -> dict[int, int]:
        tags: dict[int, int] = {}
        for p_type, off, _vaddr, filesz in self.segments():
            if p_type != _PT_DYNAMIC:
                continue
            step = 2 * self.word
            for at in range(off, min(off + filesz, len(self.data) - step + 1), step):
                tag, val = self.unpack("qQ" if self.wide else "iI", at)
                if tag == _DT_NULL:
                    break
                tags.setdefault(tag, val)
        return tags

    def hash_symbol_count(self) -> int | None:
        """Dynamic symbols the hash tables cover, as the run-time linker sees them."""
        tags = self.dynamic()
        if _DT_HASH in tags:
            at = self.offset_of(tags[_DT_HASH])
            if at is not None:
                return self.unpack("I", at + 4)[0]  # nchain
        if _DT_GNU_HASH in tags:
            at = self.offset_of(tags[_DT_GNU_HASH])
            if at is not None:
                return self._gnu_count(at)
        return None

    def _gnu_count(self, at: int) -> int:
        nbuckets, symoffset, bloom_size, _shift = self.unpack("IIII", at)
        buckets = at + 16 + bloom_size * self.word
        last = max((self.unpack("I", buckets + 4 * i)[0] for i in range(nbuckets)), default=0)
        if last < symoffset:
            return symoffset
        chains = buckets + 4 * nbuckets
        while True:
            (value,) = self.unpack("I", chains + 4 * (last - symoffset))
            if value & 1:
                return last + 1
            last += 1


def hidden_dynamic_symbols(data: bytes) -> tuple[int, int] | None:
    """(section entries, hash-table entries) when the section shows fewer, else None.

    None also for a file that is not ELF, has no .dynsym or no hash table, or is
    truncated: this is a warning, never a reason to refuse a file.
    """
    try:
        elf = _Elf(data)
        section = elf.dynsym_section_entries()
        table = elf.hash_symbol_count()
    except (ValueError, struct.error):
        return None
    if section is None or table is None or table <= section:
        return None
    return section, table


def warning(data: bytes) -> str | None:
    """The open_database warning for a hidden-symbol ELF, or None."""
    found = hidden_dynamic_symbols(data)
    if found is None:
        return None
    section, table = found
    return (
        f"ELF .dynsym section header lists {section} symbols but the dynamic hash table "
        f"has {table}: Ghidra loaded only the section's, so most imports and exports are "
        "missing (a packed or hardened library). Fix sh_size of .dynsym to "
        f"{table} * sh_entsize in a copy of the file and open that."
    )
