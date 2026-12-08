# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""elf_dynsym on committed fixtures, real and with a forged .dynsym size. No JVM."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest
from re_mcp_ghidra import elf_dynsym

FIXTURES = Path(__file__).parent / "live" / "fixtures"
ELFS = [
    "jniexports/jniexports_x64.so",
    "jniexports/jniexports_arm64.so",
    "jninatives/jninatives_thumb.so",
    "gotcall/gotcall",
]


def _forge(data: bytes, entries: int) -> bytes:
    """Shrink .dynsym's sh_size to *entries* (what a hardened library does)."""
    out = bytearray(data)
    wide = data[4] == 2
    end = "<" if data[5] == 1 else ">"
    shoff = struct.unpack_from(end + ("Q" if wide else "I"), data, 0x28 if wide else 0x20)[0]
    shentsize, shnum = struct.unpack_from(end + "HH", data, 0x3A if wide else 0x2E)
    for i in range(shnum):
        at = shoff + i * shentsize
        if struct.unpack_from(end + "I", data, at + 4)[0] == 11:
            size_at, ent_at = (at + 0x20, at + 0x38) if wide else (at + 0x14, at + 0x24)
            fmt = end + ("Q" if wide else "I")
            entsize = struct.unpack_from(fmt, data, ent_at)[0]
            struct.pack_into(fmt, out, size_at, entries * entsize)
            return bytes(out)
    raise AssertionError("no .dynsym")


@pytest.mark.parametrize("rel", ELFS)
def test_real_files_are_clean(rel):
    assert elf_dynsym.hidden_dynamic_symbols((FIXTURES / rel).read_bytes()) is None


@pytest.mark.parametrize("rel", ELFS)
def test_forged_size_is_found(rel):
    data = (FIXTURES / rel).read_bytes()
    elf = elf_dynsym._Elf(data)
    real = elf.dynsym_section_entries()
    assert elf.hash_symbol_count() == real  # the hash table covers .dynsym exactly
    assert elf_dynsym.hidden_dynamic_symbols(_forge(data, 1)) == (1, real)
    assert f"has {real}" in elf_dynsym.warning(_forge(data, 1))


@pytest.mark.parametrize(
    "data", [b"", b"MZ\x90\x00" * 20, b"\x7fELF\x02\x01" + b"\0" * 10, b"\x7fELF\x09\x01"]
)
def test_not_elf_or_truncated_is_none(data):
    assert elf_dynsym.hidden_dynamic_symbols(data) is None
