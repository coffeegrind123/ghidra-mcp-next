# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Apply a data type archive's function signatures to functions of the same name.

Ghidra's ApplyFunctionDataTypesCmd (the "Apply Function Data Types" action and
the Apply Data Archives analyzer) matches each FunctionDefinition by name (also
with one leading "_") to function and label symbols, external ones included,
creates a function at a matching label that looks like code, and applies the
signature when its source outranks the function's most trusted one (or always,
with replace). It reports nothing: a name defined twice in the archive is
skipped with a log line only. So this tool snapshots every function's prototype
before and after, and lists the ambiguous names that matched a program symbol.

Measured on 12.2 with generic_clib_64.gdt on /bin/true loaded without analysis:
60 import signatures applied (e.g. strncmp -> int strncmp(char *, char *,
size_t)); replace=true re-applies identical prototypes (only the source changes).
"""

from __future__ import annotations

import glob
import os
from typing import Annotated

from fastmcp import FastMCP
from pydantic import BaseModel, Field

from re_mcp_ghidra.exceptions import GhidraError
from re_mcp_ghidra.helpers import ANNO_MUTATE, format_address, resolve_function
from re_mcp_ghidra.session import session

PROGRAM_ARCHIVE = "program"
_TYPEINFO_GLOB = os.path.join("Ghidra", "Features", "*", "data", "typeinfo", "**", "*.gdt")
_MAX_AMBIGUOUS = 100


class AppliedSignature(BaseModel):
    address: str = Field(description="Function entry, or EXTERNAL:<name> for an import.")
    name: str = Field(description="Function name.")
    before: str = Field(description="Prototype before.")
    after: str = Field(description="Prototype now.")


class ApplySignaturesResult(BaseModel):
    archive: str = Field(description="Archive file applied, or 'program'.")
    definitions: int = Field(description="Function definitions in the archive.")
    applied: list[AppliedSignature] = Field(
        description="Functions whose prototype changed (first `limit`)."
    )
    applied_count: int = Field(description="All functions whose prototype changed.")
    source_only: int = Field(
        description="Functions that got the same prototype again, now marked as imported."
    )
    created_functions: int = Field(description="Functions created at matching labels.")
    ambiguous: list[str] = Field(
        description="Names defined more than once in the archive that match a program "
        "symbol: skipped by Ghidra, apply one with set_function_prototype."
    )


def _bundled_archives() -> dict[str, str]:
    from ghidra.framework import Application  # noqa: PLC0415

    root = str(Application.getInstallationDirectory().getAbsolutePath())
    found = glob.glob(os.path.join(root, _TYPEINFO_GLOB), recursive=True)
    return {os.path.splitext(os.path.basename(p))[0]: p for p in sorted(found)}


def _resolve_archive(archive: str) -> str:
    path = os.path.abspath(os.path.expanduser(archive))
    if os.path.isfile(path):
        return path
    bundled = _bundled_archives()
    name = os.path.splitext(os.path.basename(archive))[0]
    if name in bundled:
        return bundled[name]
    raise GhidraError(
        f"No archive {archive!r}: not a file and not one of Ghidra's bundled archives "
        f"({', '.join(bundled)}).",
        error_type="NotFound",
    )


def _function_key(func) -> str:
    if func.isExternal():
        return f"EXTERNAL:{func.getName(True)}"
    return format_address(func.getEntryPoint().getOffset())


def _snapshot(program) -> dict[str, tuple[str, str, str]]:
    fm = program.getFunctionManager()
    out = {}
    for it in (fm.getFunctions(True), fm.getExternalFunctions()):
        for func in it:
            out[_function_key(func)] = (
                str(func.getName()),
                str(func.getPrototypeString(False, False)),
                str(func.getSignatureSource()),
            )
    return out


def _definition_names(managers) -> tuple[int, set[str]]:
    from ghidra.program.model.data import FunctionDefinition  # noqa: PLC0415

    seen: set[str] = set()
    dups: set[str] = set()
    total = 0
    for dtm in managers:
        it = dtm.getAllDataTypes()
        while it.hasNext():
            dt = it.next()
            if not isinstance(dt, FunctionDefinition):
                continue
            total += 1
            name = str(dt.getName())
            (dups if name in seen else seen).add(name)
    return total, dups


def _ambiguous_matches(program, dups: set[str]) -> list[str]:
    if not dups:
        return []
    table = program.getSymbolTable()
    hits = []
    for name in sorted(dups):
        for candidate in (name, "_" + name):
            if table.getSymbols(candidate).hasNext() or table.getExternalSymbol(candidate):
                hits.append(name)
                break
    return hits[:_MAX_AMBIGUOUS]


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations=ANNO_MUTATE, tags={"types", "signatures"})
    @session.require_open
    def apply_function_signatures(
        archive: Annotated[
            str,
            Field(
                description=(
                    "Path to any .gdt file; or the file name, without .gdt, of an archive "
                    "Ghidra ships (an unknown name lists them); or the word program for "
                    "function definitions already in the program (e.g. from "
                    "parse_c_source). "
                    'Example: "windows_vs12_64"'
                )
            ),
        ],
        functions: Annotated[
            list[str],
            Field(
                description=(
                    "Only these functions (names or addresses); empty means every "
                    "function, import and label. Imports are matched only when empty. "
                    'Example: ["FUN_00401000", "main"]'
                )
            ),
        ] = [],  # noqa: B006
        replace: Annotated[
            bool,
            Field(
                description=(
                    "false: only where the current signature is less trusted than an "
                    "imported one (default or analysis-made); your own prototypes stay. "
                    "true: replace every matched function's signature. Example: false"
                )
            ),
        ] = False,
        limit: Annotated[
            int, Field(description="Most applied entries listed. Example: 200", ge=1)
        ] = 200,
    ) -> ApplySignaturesResult:
        """Apply function signatures from a type archive to functions with the same name.

        Ghidra's Apply Function Data Types: each function definition in the archive
        is matched by name (or with one leading "_") to functions, imports and code
        labels; a function is created at a matching label that is code. Use it to
        type a library's functions from its header archive, or after parse_c_source
        with archive="program". Returns archive, definitions, applied [{address,
        name, before, after}], applied_count, source_only, created_functions and
        ambiguous (names defined twice in the archive, skipped).
        """
        from ghidra.app.cmd.function import ApplyFunctionDataTypesCmd  # noqa: PLC0415
        from ghidra.program.model.address import AddressSet  # noqa: PLC0415
        from ghidra.program.model.data import FileDataTypeManager  # noqa: PLC0415
        from ghidra.program.model.symbol import SourceType  # noqa: PLC0415
        from ghidra.util.task import TaskMonitor  # noqa: PLC0415
        from java.io import File  # noqa: PLC0415
        from java.util import ArrayList  # noqa: PLC0415

        program = session.program
        address_set = None
        if functions:
            address_set = AddressSet()
            for ref in functions:
                func = resolve_function(ref)
                address_set.add(func.getEntryPoint())

        opened = None
        if archive == PROGRAM_ARCHIVE:
            path = PROGRAM_ARCHIVE
            manager = program.getDataTypeManager()
        else:
            path = _resolve_archive(archive)
            try:
                opened = FileDataTypeManager.openFileArchive(File(path), False)
            except Exception as e:
                raise GhidraError(f"Cannot open {path}: {e}", error_type="InvalidArgument") from e
            manager = opened

        try:
            definitions, dups = _definition_names([manager])
            before = _snapshot(program)
            managers = ArrayList()
            managers.add(manager)
            cmd = ApplyFunctionDataTypesCmd(
                managers, address_set, SourceType.IMPORTED, replace, False
            )
            if not cmd.applyTo(program, TaskMonitor.DUMMY):
                raise GhidraError(
                    f"Applying signatures failed: {cmd.getStatusMsg()}", "ApplyFailed"
                )
            after = _snapshot(program)
            ambiguous = _ambiguous_matches(program, dups)
        finally:
            if opened is not None:
                opened.close()

        applied, source_only = [], 0
        for key, (name, proto, source) in after.items():
            old = before.get(key)
            if old is None or old == (name, proto, source):
                continue
            if old[1] == proto:
                source_only += 1
                continue
            applied.append(AppliedSignature(address=key, name=name, before=old[1], after=proto))

        return ApplySignaturesResult(
            archive=path,
            definitions=definitions,
            applied=applied[:limit],
            applied_count=len(applied),
            source_only=source_only,
            created_functions=len(set(after) - set(before)),
            ambiguous=ambiguous,
        )
