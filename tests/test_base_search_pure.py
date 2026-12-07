# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""base_search on synthetic images whose load address is known. No JVM."""

from __future__ import annotations

import random
import struct

import pytest
from re_mcp_ghidra import base_search as bs

WORDS = ["flash", "error", "usb", "timeout", "invalid", "sector", "boot", "config", "dma", "ok"]


def _image(base: int, order: str = "<", size: int = 4, strings: int = 60, seed: int = 1) -> bytes:
    """Code-like noise, a string pool, then a table of pointers to the strings."""
    rnd = random.Random(seed)
    buf = bytearray(rnd.randbytes(4096))
    offsets = []
    for i in range(strings):
        while len(buf) % 4:
            buf.append(0)
        buf.append(0)
        offsets.append(len(buf))
        # Real strings vary in length; equal lengths put them at a regular spacing
        # that lets shifted bases collect votes too.
        words = " ".join(rnd.choice(WORDS) for _ in range(rnd.randrange(3, 12)))
        buf += f"{words} {i}".encode() + b"\0"
    while len(buf) % size:
        buf.append(0)
    fmt = order + ("I" if size == 4 else "Q")
    for off in offsets:
        buf += struct.pack(fmt, base + off)
        buf += rnd.randbytes(size)  # other fields of the struct holding the pointer
    buf += rnd.randbytes(2048)
    return bytes(buf)


def test_string_starts_need_a_nul_on_both_sides():
    data = b"\0hello world!\0" + b"\x01xx no nul before\0" + b"\0unterminated string"
    assert bs.string_starts(data, 10) == [1]
    assert bs.string_starts(b"starts the image\0", 10) == [0]


def test_string_starts_is_fast_on_long_printable_runs():
    # A NUL in the pattern made the regex backtrack over every long run.
    data = (b"A" * 5000 + b"\x01") * 400
    assert bs.string_starts(data, 10) == []


@pytest.mark.parametrize(
    ("base", "order", "size"),
    [
        (0x08000000, "<", 4),
        (0x10000000, "<", 4),
        (0x80060000, ">", 4),
        (0x2000, "<", 4),
        (0xFFFF800000100000, "<", 8),
        (0x40080000, ">", 8),
    ],
)
def test_finds_the_base(base, order, size):
    r = bs.search(_image(base, order, size), pointer_size=size)
    assert r.candidates[0].base == base
    assert r.confident
    assert r.byte_order == ("little" if order == "<" else "big")


def test_base_off_the_alignment_needs_a_finer_alignment():
    data = _image(0x08000200)
    assert bs.search(data, align=0x100).candidates[0].base == 0x08000200
    coarse = bs.search(data, align=0x1000)
    assert not coarse.candidates or coarse.candidates[0].base != 0x08000200


def test_byte_order_can_be_fixed():
    data = _image(0x08000000, ">")
    wrong = bs.search(data, byte_orders=("little",))
    assert not wrong.confident
    assert bs.search(data, byte_orders=("big",)).candidates[0].base == 0x08000000


def test_random_bytes_are_not_confident():
    r = bs.search(random.Random(7).randbytes(1 << 20))
    assert not r.confident


def test_no_strings_is_not_confident():
    # A partial dump with code only.
    r = bs.search(random.Random(8).randbytes(1 << 16).replace(b"\0", b"\1"))
    assert r.strings_found == 0
    assert r.candidates == [] and not r.confident


def test_strings_are_sampled_evenly():
    data = _image(0x08000000, strings=300)
    r = bs.search(data, max_strings=50)
    assert r.strings_found == 300
    assert 45 <= r.strings_used <= 50
    assert r.candidates[0].base == 0x08000000 and r.confident


def test_bases_leave_room_for_the_image():
    data = _image(0x08000000)
    r = bs.search(data)
    assert all(c.base + len(data) <= 1 << 32 for c in r.candidates)


def test_check_can_cancel():
    calls = []

    def check():
        calls.append(1)
        raise RuntimeError("cancelled")

    with pytest.raises(RuntimeError):
        bs.search(_image(0x08000000), check=check)
    assert calls == [1]


def test_bad_arguments():
    with pytest.raises(ValueError):
        bs.search(b"", pointer_size=2)
    with pytest.raises(ValueError):
        bs.search(b"", align=0)
