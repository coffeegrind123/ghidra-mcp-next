# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Write the program out: the patched original file, memory, a packed database, C, XML.

Measured on Ghidra 12.0.3-12.2 (context/design.md "Program export"):

- OriginalFileExporter writes the imported file with every byte change, then puts
  the file's own bytes back over each applied relocation. An unpatched PIE exports
  byte-identical; a patch over a relocated byte is silently dropped. Hence
  relocations="keep", which writes memory as it stands (loader-applied values too).
- GzfExporter refuses inside a transaction ("Unable to lock due to active
  transaction"), so this tool runs outside one (NOT_IN_TRANSACTION).
- Exporters report most failures in their message log, not by raising, and can
  leave a partial file (Intel HEX on a 64-bit space leaves 0 bytes). XML and SARIF
  write a ".bytes" sidecar next to the named file.

Every format is written into a fresh directory beside the target and moved into
place only when the exporter succeeded, so a failure leaves nothing behind and an
existing file is replaced only with overwrite=true.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import tempfile
from typing import Annotated, Literal

from fastmcp import FastMCP
from pydantic import BaseModel, Field

from re_mcp_ghidra.exceptions import GhidraError
from re_mcp_ghidra.helpers import ANNO_DESTRUCTIVE, resolve_function
from re_mcp_ghidra.session import session

ExportFormat = Literal["original", "raw", "gzf", "c", "xml", "sarif", "intel_hex", "ascii"]

# Changed ranges listed in a result; the count covers them all.
_MAX_RANGES = 200
_CHUNK = 1 << 16
_BLOCK = 256
_WHOLE_PROGRAM = ("original", "gzf")
_HASH_CHUNK = 1 << 20


class ExportedFile(BaseModel):
    path: str = Field(description="Absolute path written.")
    size: int = Field(description="Size in bytes.")
    sha256: str = Field(description="SHA-256 of the file.")


class ChangedRange(BaseModel):
    offset: int = Field(description="File offset of the first changed byte.")
    length: int = Field(description="Number of consecutive changed bytes.")


class ExportResult(BaseModel):
    format: str = Field(description="The format written.")
    files: list[ExportedFile] = Field(
        description="Files written: the named one first, then sidecars (XML/SARIF .bytes)."
    )
    changed_bytes: int = Field(
        default=0, description="original: bytes that differ from the imported file."
    )
    changed_ranges: list[ChangedRange] = Field(
        default_factory=list,
        description=f"original: the differing byte runs, first {_MAX_RANGES}.",
    )
    relocations_reverted: int = Field(
        default=0,
        description='original with relocations="revert": relocations put back to file bytes.',
    )
    warnings: list[str] = Field(default_factory=list, description="What was not exported.")


def _exporter(fmt: str):
    from ghidra.app.util.exporter import (  # noqa: PLC0415
        AsciiExporter,
        BinaryExporter,
        CppExporter,
        GzfExporter,
        IntelHexExporter,
        OriginalFileExporter,
        XmlExporter,
    )

    if fmt == "sarif":
        from sarif.export import SarifExporter  # noqa: PLC0415

        return SarifExporter()
    return {
        "original": OriginalFileExporter,
        "raw": BinaryExporter,
        "gzf": GzfExporter,
        "c": CppExporter,
        "xml": XmlExporter,
        "intel_hex": IntelHexExporter,
        "ascii": AsciiExporter,
    }[fmt]()


def _address_set(program, functions: list[str]):
    from ghidra.program.model.address import AddressSet  # noqa: PLC0415

    if not functions:
        return None
    found = AddressSet()
    for ref in functions:
        found.add(resolve_function(ref).getBody())
    return found


def _run_exporter(fmt: str, program, target: str, addr_set) -> None:
    from ghidra.util.task import TaskMonitor  # noqa: PLC0415
    from java.io import File  # noqa: PLC0415

    exporter = _exporter(fmt)
    try:
        ok = exporter.export(File(target), program, addr_set, TaskMonitor.DUMMY)
    except Exception as e:
        raise GhidraError(f"{fmt} export failed: {e}", error_type="ExportFailed") from e
    log = str(exporter.getMessageLog()).strip()
    if not ok:
        raise GhidraError(f"{fmt} export failed: {log or 'no reason given'}", "ExportFailed")


def _primary_file_bytes(program):
    sources = list(program.getMemory().getAllFileBytes())
    if not sources:
        raise GhidraError(
            "The program has no imported file bytes (it was not loaded from a file); "
            'use format="raw" or "gzf".',
            error_type="Unsupported",
        )
    return sources


def _applied_file_relocations(program) -> int:
    from ghidra.program.model.reloc import Relocation  # noqa: PLC0415

    applied = {Relocation.Status.APPLIED, Relocation.Status.APPLIED_OTHER}
    memory = program.getMemory()
    count = 0
    for reloc in program.getRelocationTable().getRelocations():
        if reloc.getStatus() not in applied:
            continue
        info = memory.getAddressSourceInfo(reloc.getAddress())
        if info is not None and info.getFileOffset() >= 0:
            count += 1
    return count


def _write_modified(file_bytes, target: str) -> None:
    """Memory as it stands: user patches and loader-applied relocation values."""
    import jpype  # noqa: PLC0415

    size = int(file_bytes.getSize())
    buf = jpype.JArray(jpype.JByte)(_HASH_CHUNK)
    with open(target, "wb") as out:
        for offset in range(0, size, _HASH_CHUNK):
            count = int(
                file_bytes.getModifiedBytes(offset, buf, 0, min(_HASH_CHUNK, size - offset))
            )
            out.write(bytes(memoryview(buf).cast("B")[:count]))


def _original_bytes(file_bytes) -> bytes:
    import jpype  # noqa: PLC0415

    size = int(file_bytes.getSize())
    buf = jpype.JArray(jpype.JByte)(size)
    file_bytes.getOriginalBytes(0, buf, 0, size)
    return bytes(memoryview(buf).cast("B"))


def _diff(original: bytes, path: str) -> tuple[int, list[ChangedRange]]:
    """Count and list the byte runs where *path* differs from *original*.

    Equal 64 KiB chunks and 256-byte blocks are skipped whole, so only the blocks
    that differ are walked byte by byte.
    """
    with open(path, "rb") as f:
        written = f.read()
    size = max(len(original), len(written))
    differing = bytearray(size)  # 1 where the bytes differ
    for base in range(0, size, _CHUNK):
        if original[base : base + _CHUNK] == written[base : base + _CHUNK]:
            continue
        for block in range(base, min(base + _CHUNK, size), _BLOCK):
            a, b = original[block : block + _BLOCK], written[block : block + _BLOCK]
            if a == b:
                continue
            for i in range(min(_BLOCK, size - block)):
                if i >= len(a) or i >= len(b) or a[i] != b[i]:
                    differing[block + i] = 1

    total = differing.count(1)
    ranges: list[ChangedRange] = []
    pos = differing.find(1)
    while pos >= 0 and len(ranges) < _MAX_RANGES:
        end = differing.find(0, pos)
        end = size if end < 0 else end
        ranges.append(ChangedRange(offset=pos, length=end - pos))
        pos = differing.find(1, end)
    return total, ranges


def _sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(_HASH_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def _source_mode(program) -> int | None:
    path = program.getExecutablePath()
    if not path:
        return None
    try:
        return os.stat(str(path)).st_mode & 0o7777
    except OSError:
        return None


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations=ANNO_DESTRUCTIVE, tags={"export", "patching"})
    @session.require_open
    def export_program(
        path: Annotated[
            str,
            Field(
                description=(
                    "Output file; its directory must exist. XML and SARIF also write "
                    "<name without extension>.bytes beside it. "
                    'Example: "/work/out/server_patched.dll"'
                )
            ),
        ],
        format: Annotated[
            ExportFormat,
            Field(
                description=(
                    "original: the imported file with your byte patches (to run or ship "
                    "a patched binary). raw: initialized memory blocks back to back. "
                    "gzf: packed Ghidra database with all analysis and unsaved changes "
                    "(import it with open_database). c: decompiled C for the whole "
                    "program or the given functions. xml / sarif: program markup for "
                    "other tools. intel_hex: memory as Intel HEX (32-bit address spaces "
                    'only). ascii: the listing as text. Example: "original"'
                )
            ),
        ] = "original",
        relocations: Annotated[
            Literal["revert", "keep"],
            Field(
                description=(
                    "original only. revert (Ghidra's behaviour): relocated bytes get the "
                    "file's own bytes back, so the file loads like the input; a patch "
                    "over a relocation is lost. keep: write memory as it is, including "
                    "the values the loader applied at Ghidra's image base. "
                    'Example: "revert"'
                )
            ),
        ] = "revert",
        functions: Annotated[
            list[str],
            Field(
                description=(
                    "c, ascii, raw, xml, sarif, intel_hex: only these functions (names "
                    'or addresses); empty exports everything. Example: ["main", '
                    '"0x401000"]'
                )
            ),
        ] = [],  # noqa: B006
        overwrite: Annotated[
            bool,
            Field(description="Replace files that already exist. Example: false"),
        ] = False,
    ) -> ExportResult:
        """Write the program to a file: a patched binary, memory, a .gzf, C, XML or SARIF.

        Use after patch_bytes / patch_instruction to get a runnable patched binary
        (format "original"), or to hand the analysis to another Ghidra (gzf) or tool.
        Runs on its own, not inside batch or execute. Unsaved changes are included.
        Refuses an existing file unless overwrite; a failed export leaves no file.
        Returns format, files [{path, size, sha256}], and for original: changed_bytes,
        changed_ranges [{offset, length}] against the imported file,
        relocations_reverted, and warnings (e.g. other file sources not written).
        """
        program = session.program
        target = os.path.abspath(os.path.expanduser(path))
        parent = os.path.dirname(target)
        if not os.path.isdir(parent):
            raise GhidraError(f"Directory does not exist: {parent}", error_type="NotFound")
        if os.path.isdir(target):
            raise GhidraError(f"{target} is a directory; give a file path.", "InvalidArguments")
        if functions and format in _WHOLE_PROGRAM:
            raise GhidraError(
                f"{format} always writes the whole program; functions applies to "
                "c, ascii, raw, xml, sarif and intel_hex.",
                error_type="InvalidArguments",
            )
        if relocations != "revert" and format != "original":
            raise GhidraError('relocations applies to format="original" only.', "InvalidArguments")
        if not overwrite and os.path.exists(target):
            raise GhidraError(
                f"{target} exists; pass overwrite=true to replace it.", error_type="FileExists"
            )

        result = ExportResult(format=format, files=[])
        stage = tempfile.mkdtemp(prefix=".ghidra-export-", dir=parent)
        try:
            staged = os.path.join(stage, os.path.basename(target))
            if format == "original":
                sources = _primary_file_bytes(program)
                if len(sources) > 1:
                    others = ", ".join(str(s.getFilename()) for s in sources[1:])
                    result.warnings.append(
                        f"only the primary file source was written; not written: {others}."
                    )
                if relocations == "keep":
                    _write_modified(sources[0], staged)
                else:
                    _run_exporter(format, program, staged, None)
                    result.relocations_reverted = _applied_file_relocations(program)
                    if result.relocations_reverted:
                        result.warnings.append(
                            f"{result.relocations_reverted} relocated byte ranges were "
                            "written as the file's own bytes; a patch over one of them "
                            'is not in this file (relocations="keep" writes it).'
                        )
                changed, ranges = _diff(_original_bytes(sources[0]), staged)
                result.changed_bytes, result.changed_ranges = changed, ranges
            else:
                _run_exporter(format, program, staged, _address_set(program, functions))

            produced = sorted(os.listdir(stage), key=lambda n: (n != os.path.basename(target), n))
            if not produced:
                raise GhidraError(f"{format} export wrote no file.", error_type="ExportFailed")
            clashes = [
                os.path.join(parent, n)
                for n in produced
                if not overwrite and os.path.exists(os.path.join(parent, n))
            ]
            if clashes:
                raise GhidraError(
                    f"{', '.join(clashes)} exists; pass overwrite=true to replace it.",
                    error_type="FileExists",
                )

            mode = _source_mode(program) if format == "original" else None
            for name in produced:
                dest = os.path.join(parent, name)
                os.replace(os.path.join(stage, name), dest)
                if mode is not None and name == os.path.basename(target):
                    os.chmod(dest, mode)
                result.files.append(
                    ExportedFile(path=dest, size=os.path.getsize(dest), sha256=_sha256(dest))
                )
        finally:
            shutil.rmtree(stage, ignore_errors=True)
        return result
