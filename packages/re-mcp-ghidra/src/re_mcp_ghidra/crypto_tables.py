# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Crypto and compression constant tables, and a scan for them in raw bytes.

Bootstrap-safe (no Ghidra imports): find_crypto_constants reads the program's
memory and calls scan().

Every table is computed from its definition, not copied from an implementation:
the AES S-box from inversion in GF(2^8) plus the affine map, the T-tables from
it, SHA-2 constants from the cube and square roots of primes, MD5's T from sin,
Blowfish's P-array and S-boxes from the hex digits of pi, Keccak's round
constants from its LFSR, CRC tables from their polynomials. self_check() pins
each derivation to the first values its standard publishes.

Matching tolerates the layouts real code uses. Every 16-byte window of every
table variant is indexed; a scan looks up the window at each byte position,
groups hits of one variant that lie close together, and reports a group once
it covers min(table length, MIN_COVER) distinct bytes of that variant. So a
table stored with each 16-byte row twice (OpenSSL's K256 and K512 for AVX2)
is found whole, and so is one split around other data.

Measured on Debian 13 libraries against their dbgsym symbols (design.md "Crypto
constants"): every table of a covered algorithm present in the file was found
(libcrypto 3.5.10, libmbedcrypto 3.6.6, zlib 1.3.1), and no match fell outside
a real table. Requiring MIN_COVER bytes is what rejects the near misses: the
first 16 bytes of the SHA-1 initial value (0123456789abcdeffedcba9876543210)
also open camellia test vectors, and 1, 2, 3, 4 opens many u32 arrays.
"""

from __future__ import annotations

import math
import struct
from collections.abc import Callable
from dataclasses import dataclass, replace
from functools import cache

WINDOW = 16
MIN_COVER = 64
# How far apart two hits of one table may be and still belong to one copy of it,
# in table lengths. Two covers a table stored with every row or word twice.
GROUP_SPAN = 2
# Positions between cancellation checks during a scan.
CHECK_EVERY = 1 << 20
# scan_reader reads this much at a time, plus OVERLAP bytes of the next chunk:
# more than the widest group one table forms (GROUP_SPAN x the 4 KiB largest).
CHUNK = 64 << 20
OVERLAP = 16 << 10


@dataclass(frozen=True)
class Table:
    """One stored form of a constant table."""

    algorithm: str
    table: str
    layout: str
    data: bytes


@dataclass(frozen=True)
class Match:
    """A copy of a table found in a buffer; start/end are buffer offsets."""

    start: int
    end: int
    algorithm: str
    table: str
    layout: str
    covered: int
    length: int


# ---------------------------------------------------------------------------
# Derivations
# ---------------------------------------------------------------------------


def _primes(n: int) -> list[int]:
    out: list[int] = []
    k = 2
    while len(out) < n:
        if all(k % p for p in out if p * p <= k):
            out.append(k)
        k += 1
    return out


def _iroot(x: int, k: int) -> int:
    """floor(x ** (1/k)) for big ints."""
    lo, hi = 0, 1 << (x.bit_length() // k + 1)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid**k <= x:
            lo = mid
        else:
            hi = mid - 1
    return lo


def _frac_root(p: int, k: int, bits: int) -> int:
    """The first *bits* fraction bits of p ** (1/k)."""
    return _iroot(p << (k * bits), k) & ((1 << bits) - 1)


def _xtime(a: int) -> int:
    a <<= 1
    return (a ^ 0x11B) & 0xFF if a & 0x100 else a


def _gmul(a: int, b: int) -> int:
    r = 0
    while b:
        if b & 1:
            r ^= a
        a, b = _xtime(a), b >> 1
    return r


def aes_sbox() -> list[int]:
    """FIPS 197 5.1.1: multiplicative inverse in GF(2^8), then the affine map."""
    inv = [0] * 256
    for a in range(1, 256):
        for b in range(1, 256):
            if _gmul(a, b) == 1:
                inv[a] = b
                break
    out = []
    for x in range(256):
        b = r = inv[x]
        for i in range(1, 5):
            r ^= ((b << i) | (b >> (8 - i))) & 0xFF
        out.append(r ^ 0x63)
    return out


def _t_table(sbox: list[int], coefs: list[int], rot: int) -> list[int]:
    words = []
    for x in range(256):
        col = [_gmul(sbox[x], c) for c in coefs]
        if rot:
            col = col[-rot:] + col[:-rot]
        words.append(col[0] << 24 | col[1] << 16 | col[2] << 8 | col[3])
    return words


def _keccak_rc() -> list[int]:
    """FIPS 202 3.2.5: rc(t) from the LFSR x^8 + x^6 + x^5 + x^4 + 1."""

    def rc(t: int) -> int:
        r = 1
        for _ in range(t % 255):
            r <<= 1
            if r & 0x100:
                r ^= 0x171
        return r & 1

    return [sum(rc(j + 7 * i) << ((1 << j) - 1) for j in range(7)) for i in range(24)]


def _crc_lsb(poly: int) -> list[int]:
    out = []
    for n in range(256):
        c = n
        for _ in range(8):
            c = (c >> 1) ^ poly if c & 1 else c >> 1
        out.append(c)
    return out


def _crc_msb(poly: int) -> list[int]:
    out = []
    for n in range(256):
        c = n << 24
        for _ in range(8):
            c = ((c << 1) ^ poly) & 0xFFFFFFFF if c & 0x80000000 else (c << 1) & 0xFFFFFFFF
        out.append(c)
    return out


def _pi_words(count: int) -> list[int]:
    """The first *count* 32-bit words of pi's fraction (Machin's formula)."""
    prec = count * 32 + 64
    one = 1 << prec

    def arctan_inv(x: int) -> int:
        total = term = one // x
        x2, n, sign = x * x, 1, 1
        while term:
            term //= x2
            n += 2
            sign = -sign
            total += sign * (term // n)
        return total

    frac = 16 * arctan_inv(5) - 4 * arctan_inv(239) - 3 * one
    out = []
    for _ in range(count):
        frac <<= 32
        out.append(frac >> prec)
        frac &= one - 1
    return out


# RFC 1951 3.2.5
_LEN_BASE = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83,
             99, 115, 131, 163, 195, 227, 258]  # fmt: skip
_DIST_BASE = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769,
              1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577]  # fmt: skip


# ---------------------------------------------------------------------------
# Table set
# ---------------------------------------------------------------------------


def _pack(values: list[int], size: int, order: str) -> bytes:
    return struct.pack(f"{order}{len(values)}{'I' if size == 4 else 'Q'}", *values)


def _words(algorithm: str, table: str, values: list[int], size: int) -> list[Table]:
    bits = size * 8
    return [
        Table(algorithm, table, f"u{bits} little-endian", _pack(values, size, "<")),
        Table(algorithm, table, f"u{bits} big-endian", _pack(values, size, ">")),
    ]


def _doubled(t: Table) -> Table:
    """Each 32-bit word stored twice (OpenSSL aes-x86_64: `.long w,w`)."""
    data = b"".join(t.data[i : i + 4] * 2 for i in range(0, len(t.data), 4))
    return Table(t.algorithm, t.table, t.layout + ", each word twice", data)


@cache
def tables() -> tuple[Table, ...]:
    """Every table variant the scan looks for."""
    sbox = aes_sbox()
    inv = [0] * 256
    for i, v in enumerate(sbox):
        inv[v] = i
    out: list[Table] = [
        Table("AES", "S-box", "bytes", bytes(sbox)),
        Table("AES", "inverse S-box", "bytes", bytes(inv)),
    ]
    for name, box, coefs in (
        ("encryption T-table", sbox, [2, 1, 1, 3]),
        ("decryption T-table", inv, [0xE, 0x9, 0xD, 0xB]),
    ):
        for rot in range(4):
            variants = _words("AES", f"{name} {rot}", _t_table(box, coefs, rot), 4)
            out += variants + [_doubled(v) for v in variants]
    rcon, r = [], 1
    for _ in range(10):
        rcon.append(r)
        r = _xtime(r)
    out += _words("AES", "round constants", rcon, 4)
    out += _words("AES", "round constants (high byte)", [x << 24 for x in rcon], 4)

    primes = _primes(80)
    out += _words("SHA-256", "round constants K", [_frac_root(p, 3, 32) for p in primes[:64]], 4)
    out += _words("SHA-256", "initial hash value", [_frac_root(p, 2, 32) for p in primes[:8]], 4)
    out += _words(
        "SHA-224",
        "initial hash value",
        [_frac_root(p, 2, 64) & 0xFFFFFFFF for p in primes[8:16]],
        4,
    )
    out += _words("SHA-512", "round constants K", [_frac_root(p, 3, 64) for p in primes], 8)
    out += _words("SHA-512", "initial hash value", [_frac_root(p, 2, 64) for p in primes[:8]], 8)
    out += _words("SHA-384", "initial hash value", [_frac_root(p, 2, 64) for p in primes[8:16]], 8)
    out += _words(
        "SHA-1",
        "initial hash value",
        [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0],
        4,
    )
    out += _words("MD5", "sine table T", [int(abs(math.sin(i + 1)) * 2**32) for i in range(64)], 4)
    out += _words("SHA-3/Keccak", "round constants", _keccak_rc(), 8)

    out += _words("CRC-32", "table (reflected 0xEDB88320)", _crc_lsb(0xEDB88320), 4)
    out += _words("CRC-32C", "table (reflected 0x82F63B78)", _crc_lsb(0x82F63B78), 4)
    out += _words("CRC-32", "table (MSB-first 0x04C11DB7)", _crc_msb(0x04C11DB7), 4)

    pi = _pi_words(18 + 1024)
    out += _words("Blowfish", "initial P-array", pi[:18], 4)
    out += _words("Blowfish", "initial S-box 1", pi[18 : 18 + 256], 4)
    for n in range(1, 4):
        lo = 18 + 256 * n
        out += _words("Blowfish", f"initial S-box {n + 1}", pi[lo : lo + 256], 4)

    sigma = [_frac_root(p, 2, 68) & (2**64 - 1) for p in (2, 3, 5, 7, 11, 13)]
    out += _words("Camellia", "key schedule constants Sigma", sigma, 8)
    halves = [w for s in sigma for w in (s >> 32, s & 0xFFFFFFFF)]
    out += _words("Camellia", "key schedule constants Sigma (32-bit halves)", halves, 4)

    out.append(Table("ChaCha20/Salsa20", "constant (256-bit key)", "ASCII", b"expand 32-byte k"))
    out.append(Table("ChaCha20/Salsa20", "constant (128-bit key)", "ASCII", b"expand 16-byte k"))

    for table, values in (
        ("length base values", _LEN_BASE),
        ("distance base values", _DIST_BASE),
    ):
        for code, bits in (("H", 16), ("I", 32)):
            data = struct.pack(f"<{len(values)}{code}", *values)
            out.append(Table("DEFLATE", table, f"u{bits} little-endian", data))
    return tuple(out)


@cache
def _index() -> dict[bytes, tuple[tuple[int, int], ...]]:
    """16-byte window -> ((table index, offset in table), ...)."""
    idx: dict[bytes, list[tuple[int, int]]] = {}
    for ti, t in enumerate(tables()):
        for off in range(len(t.data) - WINDOW + 1):
            idx.setdefault(t.data[off : off + WINDOW], []).append((ti, off))
    return {k: tuple(v) for k, v in idx.items()}


def scan(
    data: bytes,
    min_cover: int = MIN_COVER,
    check: Callable[[], None] | None = None,
) -> list[Match]:
    """Find copies of every table in *data*; one Match per copy, best layout only.

    *check* is called every CHECK_EVERY positions (raise there to cancel).
    """
    idx = _index()
    get = idx.get
    hits: dict[int, list[tuple[int, int]]] = {}
    for pos in range(len(data) - WINDOW + 1):
        if check is not None and pos % CHECK_EVERY == 0:
            check()
        found = get(data[pos : pos + WINDOW])
        if found:
            for ti, off in found:
                hits.setdefault(ti, []).append((pos, off))

    all_tables = tables()
    groups: list[Match] = []
    for ti, points in hits.items():
        t = all_tables[ti]
        span = GROUP_SPAN * len(t.data)
        run = [points[0]]
        for point in points[1:]:
            if point[0] - run[-1][0] <= span:
                run.append(point)
                continue
            groups.append(_match(t, run))
            run = [point]
        groups.append(_match(t, run))

    found_any = [g for g in groups if g.covered >= min(g.length, min_cover)]
    return _best(found_any)


def scan_reader(
    read: Callable[[int, int], bytes],
    size: int,
    chunk: int = CHUNK,
    overlap: int = OVERLAP,
    check: Callable[[], None] | None = None,
) -> tuple[list[Match], int]:
    """scan() over *size* bytes fetched by read(offset, length), a chunk at a time.

    Each chunk reads *overlap* bytes of the next one, so a table that starts
    near the end of a chunk is still found whole there; the next chunk then
    finds its tail, which _best drops as an overlapping, smaller match of the
    same algorithm. Returns (matches with offsets from 0, bytes scanned).
    """
    out: list[Match] = []
    for at in range(0, size, chunk):
        data = read(at, min(chunk + overlap, size - at))
        out.extend(replace(m, start=m.start + at, end=m.end + at) for m in scan(data, check=check))
    return _best(out), size


def _match(t: Table, run: list[tuple[int, int]]) -> Match:
    covered: set[int] = set()
    for _, off in run:
        covered.update(range(off, off + WINDOW))
    return Match(
        start=run[0][0],
        end=run[-1][0] + WINDOW,
        algorithm=t.algorithm,
        table=t.table,
        layout=t.layout,
        covered=len(covered),
        length=len(t.data),
    )


def _best(matches: list[Match]) -> list[Match]:
    """Among matches of one algorithm that overlap, keep the one covering most bytes."""
    kept: list[Match] = []
    for m in sorted(matches, key=lambda m: (-m.covered, m.start)):
        if any(k.algorithm == m.algorithm and m.start < k.end and k.start < m.end for k in kept):
            continue
        kept.append(m)
    return sorted(kept, key=lambda m: m.start)


def self_check() -> None:
    """Pin every derivation to the first values its standard publishes."""
    by = {(t.algorithm, t.table, t.layout): t.data for t in tables()}

    def first(alg: str, table: str, fmt: str = "<I", layout: str = "u32 little-endian") -> int:
        return struct.unpack_from(fmt, by[(alg, table, layout)])[0]

    sbox = by[("AES", "S-box", "bytes")]
    assert sbox[:4] == bytes([0x63, 0x7C, 0x77, 0x7B]), "FIPS 197 S-box"
    assert by[("AES", "inverse S-box", "bytes")][:2] == bytes([0x52, 0x09]), "FIPS 197 inverse"
    assert first("AES", "encryption T-table 0") == 0xC66363A5
    assert first("AES", "decryption T-table 0") == 0x51F4A750
    assert first("SHA-256", "round constants K") == 0x428A2F98, "FIPS 180-4 4.2.2"
    assert first("SHA-256", "initial hash value") == 0x6A09E667, "FIPS 180-4 5.3.3"
    assert first("SHA-224", "initial hash value") == 0xC1059ED8, "FIPS 180-4 5.3.2"
    q = "u64 little-endian"
    assert first("SHA-512", "round constants K", "<Q", q) == 0x428A2F98D728AE22
    assert first("SHA-384", "initial hash value", "<Q", q) == 0xCBBB9D5DC1059ED8
    assert first("MD5", "sine table T") == 0xD76AA478, "RFC 1321 3.4"
    kec = by[("SHA-3/Keccak", "round constants", q)]
    assert struct.unpack_from("<Q", kec, 8)[0] == 0x8082, "FIPS 202 RC[1]"
    assert struct.unpack_from("<Q", kec, 23 * 8)[0] == 0x8000000080008008, "FIPS 202 RC[23]"
    crc = by[("CRC-32", "table (reflected 0xEDB88320)", "u32 little-endian")]
    assert struct.unpack_from("<I", crc, 4)[0] == 0x77073096, "CRC-32 table[1]"
    assert first("Blowfish", "initial P-array") == 0x243F6A88
    assert first("Blowfish", "initial S-box 1") == 0xD1310BA6
    assert first("Camellia", "key schedule constants Sigma", "<Q", q) == 0xA09E667F3BCC908B
