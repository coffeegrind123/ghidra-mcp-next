# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Guess where a raw image is loaded: pointer values that land on string starts vote.

Bootstrap-safe (no Ghidra imports): find_image_base reads a memory block and
calls search().

The idea is rbasefind's (sgayou/rbasefind). Firmware holds absolute pointers to
its own strings, so for the right base B, many pointer values v satisfy
v - B = offset of a string start. Brute force over every aligned B is too slow in
Python, so pointers and string offsets are bucketed by value mod *align*: only a
pointer and a string in the same bucket can give an aligned base, and each such
pair votes for v - s.

Measured (design.md "Image base search"): 8 release images with known load
addresses (CircuitPython for SAMD21, SAMD51, nRF52840, STM32F405, RP2040,
i.MX RT; MicroPython for STM32; a big-endian MIPS OpenWrt kernel), each also
shifted by 0x200: 16 of 16 right and confident, 0.15-0.8 s per firmware, 8 s for
the 22 MB kernel. With align 0x1000 the shifted ones came out wrong, so the
default alignment is 0x100. Truncated dumps (first 256 KiB, where firmware has
few strings) gave no confident answer rather than a wrong one.
"""

from __future__ import annotations

import re
import struct
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field

DEFAULT_ALIGN = 0x100
DEFAULT_MAX_STRINGS = 500
DEFAULT_MIN_STRING = 10
# A result is confident when the best base has at least MIN_VOTES votes and
# CONFIDENT_RATIO times the runner-up's.
MIN_VOTES = 10
CONFIDENT_RATIO = 2
# Pointers between cancellation checks.
CHECK_EVERY = 1 << 16

_FORMATS = {4: "I", 8: "Q"}


@dataclass(frozen=True)
class Candidate:
    base: int
    votes: int


@dataclass
class SearchResult:
    byte_order: str
    candidates: list[Candidate] = field(default_factory=list)
    confident: bool = False
    strings_found: int = 0
    strings_used: int = 0
    pointers: int = 0


def string_starts(data: bytes, min_length: int = DEFAULT_MIN_STRING) -> list[int]:
    """Offsets of NUL-terminated printable runs of at least *min_length* that start
    the image or follow a NUL.

    The NUL is checked after the match: putting it in the pattern makes the regex
    backtrack over every long printable run (22 MB took 5.9 s instead of 0.2 s).
    """
    run = re.compile(rb"[\x20-\x7e\t\r\n]{%d,}" % min_length)
    out = []
    for m in run.finditer(data):
        end = m.end()
        if end < len(data) and data[end] == 0 and (m.start() == 0 or data[m.start() - 1] == 0):
            out.append(m.start())
    return out


def pointer_values(data: bytes, size: int, order: str) -> set[int]:
    """Every aligned *size*-byte word of *data* read in byte *order* ('<' or '>')."""
    n = len(data) // size
    return set(struct.unpack(f"{order}{n}{_FORMATS[size]}", data[: n * size]))


def _sample(offsets: list[int], limit: int) -> list[int]:
    if limit <= 0 or len(offsets) <= limit:
        return offsets
    step = -(-len(offsets) // limit)
    return offsets[::step]


def _vote(
    strings: list[int],
    pointers: set[int],
    highest: int,
    align: int,
    top: int,
    check: Callable[[], None] | None,
) -> list[Candidate]:
    by_bucket: dict[int, list[int]] = defaultdict(list)
    for off in strings:
        by_bucket[off % align].append(off)
    votes: Counter[int] = Counter()
    for i, value in enumerate(pointers):
        if check is not None and i % CHECK_EVERY == 0:
            check()
        for off in by_bucket.get(value % align, ()):
            base = value - off
            if 0 <= base <= highest:
                votes[base] += 1
    return [Candidate(b, n) for b, n in votes.most_common(top)]


def _confident(candidates: list[Candidate]) -> bool:
    if not candidates or candidates[0].votes < MIN_VOTES:
        return False
    second = candidates[1].votes if len(candidates) > 1 else 0
    return candidates[0].votes >= CONFIDENT_RATIO * second


def search(
    data: bytes,
    pointer_size: int = 4,
    byte_orders: tuple[str, ...] = ("little", "big"),
    align: int = DEFAULT_ALIGN,
    max_strings: int = DEFAULT_MAX_STRINGS,
    min_string: int = DEFAULT_MIN_STRING,
    top: int = 5,
    check: Callable[[], None] | None = None,
) -> SearchResult:
    """Rank load addresses for *data*; with several byte orders, the one whose best
    base has the most votes wins (the wrong order scores near zero)."""
    if pointer_size not in _FORMATS:
        raise ValueError(f"pointer_size must be 4 or 8, not {pointer_size}")
    if align < 1:
        raise ValueError("align must be at least 1")
    found = string_starts(data, min_string)
    used = _sample(found, max_strings)
    results = []
    for order in byte_orders:
        pointers = pointer_values(data, pointer_size, "<" if order == "little" else ">")
        # A base must leave room for the whole image in the address space.
        highest = (1 << (8 * pointer_size)) - len(data)
        cands = _vote(used, pointers, highest, align, top, check)
        results.append(
            SearchResult(
                byte_order=order,
                candidates=cands,
                confident=_confident(cands),
                strings_found=len(found),
                strings_used=len(used),
                pointers=len(pointers),
            )
        )
    return max(results, key=lambda r: r.candidates[0].votes if r.candidates else 0)
