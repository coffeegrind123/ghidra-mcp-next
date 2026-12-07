# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""crypto_tables: derivations, layouts, near misses, chunked reads. No JVM."""

from __future__ import annotations

import random
import struct

import pytest
from re_mcp_ghidra import crypto_tables as ct


def _noise(n: int, seed: int = 1) -> bytes:
    return random.Random(seed).randbytes(n)


def _table(algorithm: str, table: str, layout: str) -> bytes:
    return next(
        t.data
        for t in ct.tables()
        if (t.algorithm, t.table, t.layout) == (algorithm, table, layout)
    )


def _found(data: bytes) -> list[tuple[int, int, str, str]]:
    return [(m.start, m.end, m.algorithm, m.table) for m in ct.scan(data)]


def test_derivations_match_published_values():
    ct.self_check()


def test_random_bytes_match_nothing():
    assert ct.scan(_noise(1 << 20)) == []


@pytest.mark.parametrize(
    ("algorithm", "table", "layout"),
    [
        ("AES", "S-box", "bytes"),
        ("AES", "inverse S-box", "bytes"),
        ("AES", "encryption T-table 2", "u32 big-endian"),
        ("AES", "decryption T-table 0", "u32 little-endian, each word twice"),
        ("SHA-256", "round constants K", "u32 big-endian"),
        ("SHA-512", "round constants K", "u64 little-endian"),
        ("SHA-1", "initial hash value", "u32 little-endian"),
        ("MD5", "sine table T", "u32 little-endian"),
        ("SHA-3/Keccak", "round constants", "u64 little-endian"),
        ("CRC-32C", "table (reflected 0x82F63B78)", "u32 little-endian"),
        ("Blowfish", "initial S-box 4", "u32 big-endian"),
        ("ChaCha20/Salsa20", "constant (256-bit key)", "ASCII"),
        ("DEFLATE", "length base values", "u16 little-endian"),
    ],
)
def test_finds_a_table_at_an_odd_offset(algorithm, table, layout):
    data = _table(algorithm, table, layout)
    at = 4097
    buf = _noise(at) + data + _noise(3000, seed=2)
    assert _found(buf) == [(at, at + len(data), algorithm, table)]
    (m,) = ct.scan(buf)
    assert m.layout == layout
    assert m.covered == m.length == len(data)


def test_rows_stored_twice_are_one_table():
    # OpenSSL's K256 for AVX2: every 16-byte row of K repeated.
    k = _table("SHA-256", "round constants K", "u32 little-endian")
    doubled = b"".join(k[i : i + 16] * 2 for i in range(0, len(k), 16))
    (m,) = ct.scan(_noise(64) + doubled + _noise(64, seed=3))
    assert (m.start, m.end - m.start, m.covered) == (64, len(doubled), len(k))


def test_rotated_t_tables_are_one_match():
    # The four T-tables of one direction in a row are reported per copy, and a
    # copy is not also reported as its rotations.
    te = [_table("AES", f"encryption T-table {r}", "u32 little-endian") for r in range(4)]
    found = _found(_noise(32) + b"".join(te))
    assert [(f[0] - 32, f[3]) for f in found] == [
        (i * 1024, f"encryption T-table {i}") for i in range(4)
    ]


def test_sha1_prefix_alone_is_not_sha1():
    # 0123456789abcdeffedcba9876543210 also opens test vectors (camellia's).
    prefix = struct.pack("<4I", 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)
    assert ct.scan(_noise(100) + prefix + _noise(100, seed=4)) == []


def test_counting_prefix_is_not_deflate():
    # zlib's own base_dist starts 0, 1, 2, 3, 4, 6, 8: four words match the
    # u32 distance bases, far short of the table.
    words = [0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192]
    assert ct.scan(_noise(64) + struct.pack(f"<{len(words)}I", *words)) == []


def test_partial_table_needs_min_cover():
    k = _table("SHA-512", "round constants K", "u64 little-endian")
    assert ct.scan(_noise(64) + k[: ct.MIN_COVER - 8] + _noise(64, seed=5)) == []
    (m,) = ct.scan(_noise(64) + k[: ct.MIN_COVER] + _noise(64, seed=5))
    assert m.covered == ct.MIN_COVER


def test_check_is_called_and_can_cancel():
    calls = []

    def check():
        calls.append(1)
        if len(calls) > 1:
            raise RuntimeError("cancelled")

    with pytest.raises(RuntimeError):
        ct.scan(_noise(ct.CHECK_EVERY + 100), check=check)
    assert len(calls) == 2


@pytest.mark.parametrize("cut", [-300, -16, -1, 0, 1, 15, 200])
def test_chunked_reads_find_a_table_across_the_boundary_once(cut):
    chunk = 4096
    data = _table("Blowfish", "initial S-box 1", "u32 little-endian")
    at = chunk + cut
    buf = _noise(at) + data + _noise(5000, seed=6)
    reads = []

    def read(offset, n):
        reads.append((offset, n))
        return buf[offset : offset + n]

    matches, size = ct.scan_reader(read, len(buf), chunk=chunk, overlap=2048)
    assert size == len(buf)
    assert [(m.start, m.end, m.table) for m in matches] == [(at, at + len(data), "initial S-box 1")]
    assert all(n <= chunk + 2048 for _, n in reads)
