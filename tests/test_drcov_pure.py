# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""drcov log parsing: every module table version, binary and text block tables,
segment offsets, and the errors. No JVM."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest
from re_mcp_ghidra import drcov


def _bin(blocks):
    return b"".join(struct.pack("<IHH", start, size, mod) for mod, start, size in blocks)


def _log(header: str, blocks, text=False) -> bytes:
    body = header.encode() + f"BB Table: {len(blocks)} bbs\n".encode()
    if text:
        body += b"module id, start, size:\n"
        body += b"".join(f"module[{m:3}]: 0x{s:016x}, {z:3}\n".encode() for m, s, z in blocks)
        return body
    return body + _bin(blocks)


# DynamoRIO 11 on Linux: file version 3, table version 5, the executable mapped as
# three segments (ids 0-2, containing_id 0), a library as two (3-4).
LINUX_V3 = (
    "DRCOV VERSION: 3\n"
    "DRCOV FLAVOR: drcov-64\n"
    "Module Table: version 5, count 5\n"
    "Columns: id, containing_id, start, end, entry, offset, preferred_base, path\n"
    "  0,   0, 0x0000555555554000, 0x0000555555555000, 0x0000555555555040, "
    "0x00000000, 0x00000000, /work/cov_pie\n"
    "  1,   0, 0x0000555555555000, 0x0000555555556000, 0x0000555555555040, "
    "0x00001000, 0x00000000, /work/cov_pie\n"
    "  2,   0, 0x0000555555556000, 0x0000555555557000, 0x0000555555555040, "
    "0x00002000, 0x00000000, /work/cov_pie\n"
    "  3,   3, 0x00007ffff7fb0000, 0x00007ffff7fb1000, 0x0000000000000000, "
    "0x00000000, 0x00000000, /work/libcovlib.so\n"
    "  4,   3, 0x00007ffff7fb1000, 0x00007ffff7fb2000, 0x0000000000000000, "
    "0x00001000, 0x00000000, /work/libcovlib.so\n"
)


def test_v3_segment_offsets_are_rebased_to_the_module():
    log = drcov.parse(
        _log(LINUX_V3, [(1, 0x40, 8), (1, 0x130, 12), (0, 0x10, 4), (4, 0x20, 6), (1, 0x40, 8)])
    )
    assert (log.version, log.flavor, log.module_table_version) == (3, "drcov-64", 5)
    segs = log.find_module(["cov_pie"])
    assert [s.id for s in segs] == [0, 1, 2]
    # Segment 1 starts 0x1000 into the module; the duplicate block is kept once.
    assert log.module_offsets(segs) == [(0x10, 4), (0x1040, 8), (0x1130, 12)]
    lib = log.find_module(["libcovlib.so"])
    assert log.module_offsets(lib) == [(0x1020, 6)]
    assert lib[0].offset == 0 and lib[1].offset == 0x1000
    assert segs[0].preferred_base == 0


def test_find_module_by_path_or_name_any_case():
    log = drcov.parse(_log(LINUX_V3, []))
    assert log.find_module(["/work/libcovlib.so"])[0].id == 3
    assert log.find_module(["", "COV_PIE"])[0].id == 0
    assert log.find_module(["ls"]) is None


# DynamoRIO 7 on Windows (Lighthouse's testcase layout): file version 2, table 2,
# checksum and timestamp columns, offsets relative to the module start.
WINDOWS_V2 = (
    "DRCOV VERSION: 2\n"
    "DRCOV FLAVOR: drcov\n"
    "Module Table: version 2, count 2\n"
    "Columns: id, base, end, entry, checksum, timestamp, path\n"
    "  0, 0x00007ff641e30000, 0x00007ff641e3b000, 0x00007ff641e3419c, 0x00000000, "
    "0x5645634a, C:\\Users\\u\\testcase\\boombox.exe\n"
    "  1, 0x00007ff87c160000, 0x00007ff87c24f000, 0x00007ff87c1829cc, 0x000f105d, "
    "0x524f83ff, C:\\Windows\\SYSTEM32\\MSVCR120.dll\n"
)


def test_v2_windows_offsets_are_module_relative():
    log = drcov.parse(_log(WINDOWS_V2, [(0, 0x419C, 16), (1, 0x29CC, 5), (0, 0x1000, 3)]))
    exe = log.find_module(["boombox.exe"])
    assert exe[0].name == "boombox.exe"
    assert exe[0].start == 0x7FF641E30000 and exe[0].end == 0x7FF641E3B000
    assert log.module_offsets(exe) == [(0x1000, 3), (0x419C, 16)]
    assert log.find_module(["msvcr120.dll"])[0].id == 1


def test_text_block_table():
    log = drcov.parse(_log(LINUX_V3, [(1, 0x40, 8), (3, 0x7, 2)], text=True))
    assert log.text_table
    assert log.blocks == [(1, 0x40, 8), (3, 0x7, 2)]


def test_module_table_v1_has_no_columns():
    header = "DRCOV VERSION: 1\nDRCOV FLAVOR: drcov\nModule Table: 1\n  0, 4096, /bin/true\n"
    log = drcov.parse(_log(header, [(0, 0x10, 4)]))
    assert log.module_table_version == 1
    m = log.modules[0]
    assert (m.id, m.path, m.end - m.start) == (0, "/bin/true", 4096)


def test_frida_flavor_and_path_with_comma():
    # Lighthouse's frida-drcov.py: table version 2 with Windows columns on any OS.
    header = (
        "DRCOV VERSION: 2\n"
        "DRCOV FLAVOR: frida\n"
        "Module Table: version 2, count 1\n"
        "Columns: id, base, end, entry, checksum, timestamp, path\n"
        "  0, 0x00005555, 0x00006555, 0x00000000, 0x000000, 0x000000, /tmp/a, b/prog\n"
    )
    log = drcov.parse(_log(header, [(0, 4, 2)]))
    assert log.modules[0].path == "/tmp/a, b/prog"
    assert log.modules[0].name == "prog"


def test_custom_fields_come_before_the_path():
    header = (
        "DRCOV VERSION: 3\n"
        "DRCOV FLAVOR: drcov\n"
        "Module Table: version 4, count 1\n"
        "Columns: id, containing_id, start, end, entry, offset, (custom fields), path\n"
        "  0,   0, 0x1000, 0x2000, 0x1000, 0x0, tag=x, y, /bin/prog\n"
    )
    log = drcov.parse(_log(header, []))
    assert log.modules[0].path == "/bin/prog"


def test_unknown_module_blocks_belong_to_no_module():
    log = drcov.parse(_log(LINUX_V3, [(drcov.UNKNOWN_MODULE_ID, 0x1234, 4)]))
    assert log.module_offsets(log.find_module(["cov_pie"])) == []


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"hello\n", "not a drcov log"),
        (b"DRCOV VERSION: 9\n", "version 9"),
        (b"DRCOV VERSION: 2\nDRCOV FLAVOR: x\nModule Table: version 6, count 0\n", "6"),
        (b"DRCOV VERSION: 2\nDRCOV FLAVOR: x\n", "Module Table"),
        (
            b"DRCOV VERSION: 2\nDRCOV FLAVOR: x\nModule Table: version 2, count 1\n"
            b"Columns: id, base, end, entry, path\n  0, zz, 0x2, 0x0, /a\n",
            "'base' is not a number",
        ),
        (
            b"DRCOV VERSION: 2\nDRCOV FLAVOR: x\nModule Table: version 2, count 0\n"
            b"Columns: id, base, end, entry, path\nBB Table: 3 bbs\n" + _bin([(0, 1, 1)]),
            "truncated: 1 of 3",
        ),
        (
            b"DRCOV VERSION: 2\nDRCOV FLAVOR: x\nModule Table: version 2, count 0\n"
            b"Columns: id, base, end, entry, path\nBB Table: 1 bbs\n"
            b"module id, start, size:\nmodule[0]: nonsense\n",
            "BB entry 0",
        ),
    ],
)
def test_errors_name_what_does_not_fit(data, message):
    with pytest.raises(drcov.DrcovError, match=message):
        drcov.parse(data)


# Real DynamoRIO 11.3 logs (fixtures.yml job cov). Block counts per module are
# Lighthouse's parser's (plugins/lighthouse/reader/parsers/drcov.py) on the same files.
COV = Path(__file__).parent / "live" / "fixtures" / "cov"


@pytest.mark.parametrize(
    ("log_name", "module", "blocks"),
    [
        ("drcov_pie_a.log", "cov_pie", 29),
        ("drcov_pie_b.log", "cov_pie", 33),
        ("drcov_nopie_a.log", "cov_nopie", 26),
        ("drcov_pie_a.log", "libcovlib.so", 17),
        ("drcov_pie_a.log", "libc.so.6", 607),
    ],
)
def test_dynamorio_logs(log_name, module, blocks):
    log = drcov.parse((COV / log_name).read_bytes())
    assert (log.version, log.module_table_version, log.text_table) == (3, 5, False)
    segs = log.find_module([module])
    assert len(segs) >= 4 and {s.containing_id for s in segs} == {segs[0].id}
    assert len(log.module_offsets(segs)) == blocks


def test_dynamorio_text_log_matches_its_binary_twin():
    binary = drcov.parse((COV / "drcov_pie_a.log").read_bytes())
    text = drcov.parse((COV / "drcov_pie_a_text.log").read_bytes())
    assert text.text_table
    for name in ("cov_pie", "libcovlib.so"):
        assert text.module_offsets(text.find_module([name])) == binary.module_offsets(
            binary.find_module([name])
        )
