# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""drcov coverage log parser. Bootstrap-safe (pure Python).

drcov is DynamoRIO's block-coverage format, also written by Frida, Pin and QEMU
tracers for Lighthouse. Layout, from DynamoRIO's ``ext/drcovlib`` (drcovlib.c,
modules.c) and the logs Lighthouse parses::

    DRCOV VERSION: 3
    DRCOV FLAVOR: drcov-64
    Module Table: version 5, count 12          (version 1: "Module Table: 12")
    Columns: id, containing_id, start, end, entry, offset, preferred_base, path
      0,   0, 0x00007f..., 0x00007f..., 0x..., 0x00000000, 0x00000000, /path/x
    BB Table: 1234 bbs
    <binary: 1234 x {uint32 start; uint16 size; uint16 mod_id}, little-endian>
      or, with drcov -dump_text:
    module id, start, size:
    module[  4]: 0x0000000000001130,  12

Block starts are offsets. In file version 2 they are relative to the module's
start; in version 3 to the start of the segment whose id the block carries
(``containing_id`` names the module's first segment), so a block's offset in the
module is ``segment.start - first_segment.start + block.start``. Windows logs add
``checksum, timestamp`` columns; a ``(custom fields)`` column holds a tracer's own
fields. A block in no module carries ``UNKNOWN_MODULE_ID`` (0xffff).
"""

from __future__ import annotations

import ntpath
import posixpath
import re
import struct
from dataclasses import dataclass, field

UNKNOWN_MODULE_ID = 0xFFFF
_BB_ENTRY = struct.Struct("<IHH")
_TEXT_ENTRY = re.compile(r"^module\[\s*(\d+)\]:\s*(0x[0-9a-fA-F]+),\s*(\d+)\s*$")
_TEXT_TABLE_HEADER = b"module id, start, size:"
# Module table version 1 has no Columns line.
_V1_COLUMNS = ["id", "size", "path"]
_HEX_COLUMNS = {
    "base",
    "start",
    "end",
    "entry",
    "offset",
    "preferred_base",
    "checksum",
    "timestamp",
}


class DrcovError(ValueError):
    """The file is not a drcov log this parser can read; the message says where."""


@dataclass
class DrcovModule:
    id: int
    path: str
    start: int = 0
    end: int = 0
    containing_id: int | None = None
    entry: int = 0
    offset: int = 0
    preferred_base: int | None = None

    @property
    def name(self) -> str:
        """File name of the path, for Windows and POSIX paths alike."""
        return ntpath.basename(posixpath.basename(self.path)) if self.path else ""


@dataclass
class DrcovLog:
    version: int
    flavor: str
    module_table_version: int
    modules: list[DrcovModule]
    # (module id, start, size), in file order, duplicates kept.
    blocks: list[tuple[int, int, int]] = field(default_factory=list)
    text_table: bool = False

    def module_groups(self) -> dict[int, list[DrcovModule]]:
        """Modules keyed by their first segment's id, each list in start order."""
        groups: dict[int, list[DrcovModule]] = {}
        for m in self.modules:
            key = m.containing_id if m.containing_id is not None else m.id
            groups.setdefault(key, []).append(m)
        for segs in groups.values():
            segs.sort(key=lambda s: s.start)
        return groups

    def find_module(self, names: list[str]) -> list[DrcovModule] | None:
        """The module (all its segments) whose file name or path matches one of
        ``names``, compared case-insensitively; a path matches by full path or by
        file name. None when nothing matches."""
        wanted = [n.lower() for n in names if n]
        for segs in self.module_groups().values():
            head = segs[0]
            for n in wanted:
                if head.path.lower() == n or head.name.lower() == n:
                    return segs
        return None

    def module_offsets(self, segs: list[DrcovModule]) -> list[tuple[int, int]]:
        """Unique (offset in module, size) blocks of one module, sorted."""
        base = segs[0].start
        delta = {s.id: (s.start - base if self.version >= 3 else 0) for s in segs}
        out = {(delta[m] + start, size) for m, start, size in self.blocks if m in delta}
        return sorted(out)


def parse(data: bytes) -> DrcovLog:
    """Parse a drcov log. Raises DrcovError naming the line that does not fit."""
    pos = 0

    def line(what: str) -> str:
        nonlocal pos
        end = data.find(b"\n", pos)
        if end < 0:
            raise DrcovError(f"file ends before the {what} line (offset {pos})")
        raw = data[pos:end]
        pos = end + 1
        try:
            return raw.decode("utf-8").rstrip("\r")
        except UnicodeDecodeError:
            raise DrcovError(f"{what} line is not text: {raw[:40]!r}") from None

    head = line("DRCOV VERSION")
    m = re.fullmatch(r"DRCOV VERSION:\s*(\d+)", head.strip())
    if not m:
        raise DrcovError(f"not a drcov log: first line is {head[:60]!r}")
    version = int(m.group(1))
    if version not in (1, 2, 3):
        raise DrcovError(f"drcov version {version} is not supported (1-3)")

    flavor_line = line("DRCOV FLAVOR")
    if not flavor_line.startswith("DRCOV FLAVOR:"):
        raise DrcovError(f"expected 'DRCOV FLAVOR:', got {flavor_line[:60]!r}")
    flavor = flavor_line.split(":", 1)[1].strip()

    table = line("Module Table")
    m = re.fullmatch(r"Module Table:\s*version\s+(\d+),\s*count\s+(\d+)", table.strip())
    if m:
        table_version, count = int(m.group(1)), int(m.group(2))
    else:
        m = re.fullmatch(r"Module Table:\s*(\d+)", table.strip())
        if not m:
            raise DrcovError(f"expected 'Module Table: ...', got {table[:60]!r}")
        table_version, count = 1, int(m.group(1))
    if table_version > 5:
        raise DrcovError(f"module table version {table_version} is not supported (1-5)")

    if table_version == 1:
        columns = _V1_COLUMNS
    else:
        cols = line("Columns")
        if not cols.startswith("Columns:"):
            raise DrcovError(f"expected 'Columns: ...', got {cols[:60]!r}")
        columns = [c.strip() for c in cols.split(":", 1)[1].split(",")]
        if columns[-1] != "path" or columns[0] != "id":
            raise DrcovError(f"module columns must run from id to path, got {columns}")

    modules = [_module(line(f"module {i}"), columns, i) for i in range(count)]

    bb = line("BB Table")
    m = re.fullmatch(r"BB Table:\s*(\d+)\s+bbs", bb.strip())
    if not m:
        raise DrcovError(f"expected 'BB Table: N bbs', got {bb[:60]!r}")
    n_blocks = int(m.group(1))

    log = DrcovLog(version, flavor, table_version, modules)
    if data[pos : pos + len(_TEXT_TABLE_HEADER)] == _TEXT_TABLE_HEADER:
        line("BB text header")
        log.text_table = True
        for i in range(n_blocks):
            if pos >= len(data):
                raise DrcovError(f"BB table ends after {i} of {n_blocks} entries")
            entry = line(f"BB entry {i}").strip()
            em = _TEXT_ENTRY.match(entry)
            if not em:
                raise DrcovError(f"BB entry {i} does not parse: {entry[:60]!r}")
            log.blocks.append((int(em.group(1)), int(em.group(2), 16), int(em.group(3))))
        return log

    need = n_blocks * _BB_ENTRY.size
    if len(data) - pos < need:
        have = (len(data) - pos) // _BB_ENTRY.size
        raise DrcovError(f"BB table is truncated: {have} of {n_blocks} entries")
    log.blocks = [
        (mod_id, start, size)
        for start, size, mod_id in _BB_ENTRY.iter_unpack(data[pos : pos + need])
    ]
    return log


def _module(text: str, columns: list[str], index: int) -> DrcovModule:
    fixed = columns[:-1]
    custom = "(custom fields)" in fixed
    if custom:
        fixed = fixed[: fixed.index("(custom fields)")]
    parts = [p.strip() for p in text.split(",", len(fixed))]
    if len(parts) < len(fixed) + 1:
        raise DrcovError(f"module {index} has {len(parts)} fields, expected {len(columns)}")
    # A path may itself contain ", "; custom fields come between the fixed columns
    # and the path, so with them the path is the last field.
    rest = parts[len(fixed)]
    path = rest.rsplit(",", 1)[-1].strip() if custom else rest
    values: dict[str, int] = {}
    for name, raw in zip(fixed, parts[: len(fixed)], strict=True):
        try:
            values[name] = int(raw, 16) if name in _HEX_COLUMNS else int(raw, 10)
        except ValueError:
            raise DrcovError(f"module {index} column {name!r} is not a number: {raw!r}") from None
    start = values.get("start", values.get("base", 0))
    end = values.get("end", start + values.get("size", 0))
    return DrcovModule(
        id=values["id"],
        path=path,
        start=start,
        end=end,
        containing_id=values.get("containing_id"),
        entry=values.get("entry", 0),
        offset=values.get("offset", 0),
        preferred_base=values.get("preferred_base"),
    )
