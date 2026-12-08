# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Data types to and from .gdt archives (export_data_types, import_data_types).

Export resolves the chosen types into a new FileDataTypeManager archive, which
brings every type they use along. Import resolves an archive's types into the
program. Measured on 12.2 (design.md "Type archives"): Ghidra's KEEP_HANDLER does
not keep a local type that differs from a file archive's type of the same path;
it counts it as equivalent and then replaces it with the archive's version. So
"keep" never uses it: conflicting chosen types are skipped, and the rest are
resolved with the renaming handler, so a conflicting type they use comes in as
<name>.conflict and the local one stays.
"""

from __future__ import annotations

import os
from typing import Annotated, Literal

from fastmcp import FastMCP
from pydantic import BaseModel, Field

from re_mcp_ghidra.exceptions import GhidraError
from re_mcp_ghidra.helpers import ANNO_DESTRUCTIVE, ANNO_MUTATE
from re_mcp_ghidra.session import session

GDT_SUFFIX = ".gdt"
LIST_CAP = 200  # paths listed per result field; the counts are always whole

Conflict = Literal["keep", "rename", "replace"]


class ExportTypesResult(BaseModel):
    archive: str = Field(description="The archive written.")
    exported: list[str] = Field(description="The chosen types (paths), first 200.")
    exported_count: int = Field(description="All chosen types.")
    archive_types: int = Field(description="Types in the archive, with the ones they use.")


class ImportTypesResult(BaseModel):
    archive: str = Field(description="The archive read.")
    added: list[str] = Field(description="Types new to the program (paths), first 200.")
    added_count: int = Field(description="All types added.")
    same: int = Field(description="Chosen or used types the program already had, identical.")
    kept: list[str] = Field(
        description="conflict=keep: chosen types left out because the program's differ."
    )
    renamed: list[str] = Field(
        description="Types that came in as <name>.conflict beside a differing local one."
    )
    replaced: list[str] = Field(description="conflict=replace: local types overwritten.")


def _select(dtm, types: list[str], category: str) -> list:
    """The manager's own named types: the listed paths or names, or a category's, or all."""
    from ghidra.program.model.data import Array, BuiltInDataType, Pointer  # noqa: PLC0415

    def own(dt) -> bool:
        return not isinstance(dt, Array | Pointer | BuiltInDataType)

    everything = [dt for dt in dtm.getAllDataTypes() if own(dt)]
    if types:
        by_name: dict[str, list] = {}
        for dt in everything:
            by_name.setdefault(str(dt.getName()), []).append(dt)
        chosen = []
        for want in types:
            if want.startswith("/"):
                dt = dtm.getDataType(want)
                if dt is None or not own(dt):
                    raise GhidraError(f"No data type {want!r}.", error_type="NotFound")
                chosen.append(dt)
                continue
            found = by_name.get(want, [])
            if not found:
                raise GhidraError(f"Data type {want!r} does not exist.", error_type="NotFound")
            if len(found) > 1:
                paths = ", ".join(str(d.getPathName()) for d in found[:10])
                raise GhidraError(
                    f"Data type {want!r} is ambiguous ({paths}); give its path.",
                    error_type="Ambiguous",
                )
            chosen.append(found[0])
        return chosen
    if category:
        prefix = category.rstrip("/") + "/"
        return [dt for dt in everything if str(dt.getPathName()).startswith(prefix)]
    return everything


def _used(dt, seen: dict[str, object]) -> None:
    """dt and every named type it uses, by path, into seen."""
    from ghidra.program.model.data import (  # noqa: PLC0415
        Array,
        BitFieldDataType,
        BuiltInDataType,
        Composite,
        FunctionDefinition,
        Pointer,
        TypeDef,
    )

    stack = [dt]
    while stack:
        cur = stack.pop()
        if cur is None or isinstance(cur, BuiltInDataType):
            continue
        if isinstance(cur, Pointer | Array):
            stack.append(cur.getDataType())
            continue
        if isinstance(cur, BitFieldDataType):
            stack.append(cur.getBaseDataType())
            continue
        path = str(cur.getPathName())
        if path in seen:
            continue
        seen[path] = cur
        if isinstance(cur, Composite):
            stack.extend(c.getDataType() for c in cur.getDefinedComponents())
        elif isinstance(cur, TypeDef):
            stack.append(cur.getDataType())
        elif isinstance(cur, FunctionDefinition):
            stack.append(cur.getReturnType())
            stack.extend(a.getDataType() for a in cur.getArguments())


def _paths(dtm) -> set[str]:
    return {str(dt.getPathName()) for dt in dtm.getAllDataTypes()}


def import_types(archive_path: str, types: list[str], category: str, conflict: str) -> dict:
    """Resolve an archive's types into the open program (one transaction)."""
    from ghidra.program.model.data import (  # noqa: PLC0415
        DataTypeConflictHandler,
        FileDataTypeManager,
    )
    from java.io import File  # noqa: PLC0415

    program = session.program
    dtm = program.getDataTypeManager()
    handler = (
        DataTypeConflictHandler.REPLACE_HANDLER
        if conflict == "replace"
        else DataTypeConflictHandler.DEFAULT_HANDLER
    )
    src = FileDataTypeManager.openFileArchive(File(archive_path), False)
    try:
        chosen = _select(src, types, category)
        used: dict[str, object] = {}
        for dt in chosen:
            _used(dt, used)
        differs, same = set(), 0
        for path, dt in used.items():
            local = dtm.getDataType(path)
            if local is None:
                continue
            if local.isEquivalent(dt):
                same += 1
            else:
                differs.add(path)
        kept = [str(dt.getPathName()) for dt in chosen if conflict == "keep"]
        kept = [p for p in kept if p in differs]
        before = _paths(dtm)
        tx_id = program.startTransaction("Import data types")
        try:
            if conflict == "replace":
                # resolve() alone can settle on an identical <name>.conflict sibling
                # and leave the type at the path as it was; overwrite it directly.
                for path in sorted(differs):
                    dtm.getDataType(path).replaceWith(used[path])
            for dt in chosen:
                if str(dt.getPathName()) not in kept:
                    dtm.resolve(dt, handler)
            program.endTransaction(tx_id, True)
        except Exception as e:
            program.endTransaction(tx_id, False)
            raise GhidraError(f"Import failed: {e}", error_type="ImportFailed") from e
        replaced = []
        if conflict == "replace":
            replaced = [p for p in sorted(differs) if dtm.getDataType(p).isEquivalent(used[p])]
    finally:
        src.close()

    new = sorted(_paths(dtm) - before)
    renamed = [p for p in new if ".conflict" in p.rsplit("/", 1)[-1]]
    added = [p for p in new if p not in renamed]
    return {
        "added": added,
        "same": same,
        "kept": kept,
        "renamed": renamed,
        "replaced": replaced,
    }


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations=ANNO_DESTRUCTIVE, tags={"types"})
    @session.require_open
    def export_data_types(
        archive: Annotated[
            str,
            Field(
                description="Output .gdt file; its directory must exist. "
                'Example: "/work/types/firmware.gdt"'
            ),
        ],
        types: Annotated[
            list[str],
            Field(
                description="Types to export, by path (/my.h/config_t) or unique name; "
                "empty exports the category, or every type. "
                'Example: ["config_t", "/my.h/state_e"]',
                examples=[["config_t", "/my.h/state_e"]],
            ),
        ] = [],  # noqa: B006
        category: Annotated[
            str,
            Field(
                description="With no types: only this category and its subcategories. "
                'Example: "/my.h"'
            ),
        ] = "",
        overwrite: Annotated[
            bool, Field(description="Replace an archive that already exists. Example: false")
        ] = False,
    ) -> ExportTypesResult:
        """Save data types to a .gdt archive, with every type they use.

        Use to carry structures, enums, typedefs and function definitions to
        another program or Ghidra (import_data_types, or Ghidra's Data Type
        Manager). Returns {archive, exported, exported_count, archive_types}.
        """
        from ghidra.program.model.data import FileDataTypeManager  # noqa: PLC0415
        from java.io import File  # noqa: PLC0415

        path = os.path.abspath(os.path.expanduser(archive))
        if not path.endswith(GDT_SUFFIX):
            raise GhidraError(
                f"{archive!r} must end in {GDT_SUFFIX}.", error_type="InvalidArguments"
            )
        if not os.path.isdir(os.path.dirname(path)):
            raise GhidraError(
                f"Directory {os.path.dirname(path)!r} does not exist.", error_type="NotFound"
            )
        if os.path.exists(path) and not overwrite:
            raise GhidraError(
                f"{path} exists; pass overwrite=true to replace it.",
                error_type="InvalidArguments",
            )

        chosen = _select(session.program.getDataTypeManager(), types, category)
        if not chosen:
            raise GhidraError(
                f"No data types in category {category!r}." if category else "No data types.",
                error_type="NotFound",
            )
        if os.path.exists(path):
            os.remove(path)
        out = FileDataTypeManager.createFileArchive(File(path))
        try:
            tx = out.startTransaction("Export data types")
            try:
                for dt in chosen:
                    out.resolve(dt, None)
            finally:
                out.endTransaction(tx, True)
            out.save()
            count = sum(1 for _ in out.getAllDataTypes())
        finally:
            out.close()
        exported = sorted(str(dt.getPathName()) for dt in chosen)
        return ExportTypesResult(
            archive=path,
            exported=exported[:LIST_CAP],
            exported_count=len(exported),
            archive_types=count,
        )

    @mcp.tool(annotations=ANNO_MUTATE, tags={"types"})
    @session.require_open
    def import_data_types(
        archive: Annotated[
            str,
            Field(
                description="A .gdt file, or the name of an archive Ghidra ships "
                '(generic_clib_64, windows_vs12_64, ...). Example: "/work/types/firmware.gdt"'
            ),
        ],
        types: Annotated[
            list[str],
            Field(
                description="Only these types, by path or unique name, with what they "
                'use; empty takes the category, or every type. Example: ["config_t"]',
                examples=[["config_t"]],
            ),
        ] = [],  # noqa: B006
        category: Annotated[
            str,
            Field(
                description="With no types: only this category and its subcategories. "
                'Example: "/my.h"'
            ),
        ] = "",
        conflict: Annotated[
            Conflict,
            Field(
                description="When the program has a different type at the same path. "
                "keep: leave the program's; a chosen type is skipped, a type it uses comes "
                "in as <name>.conflict. rename: bring the archive's in as <name>.conflict. "
                'replace: overwrite the program\'s. Example: "keep"'
            ),
        ] = "keep",
    ) -> ImportTypesResult:
        """Add data types from a .gdt archive to the program, with every type they use.

        Use to bring in types saved with export_data_types or from another
        project; apply_function_signatures applies an archive's function
        signatures instead. Identical types are left as they are. Returns
        {archive, added, added_count, same, kept, renamed, replaced}.
        """
        from re_mcp_ghidra.tools.signature_archives import _resolve_archive  # noqa: PLC0415

        path = _resolve_archive(archive)
        got = import_types(path, types, category, conflict)
        return ImportTypesResult(
            archive=path,
            added=got["added"][:LIST_CAP],
            added_count=len(got["added"]),
            same=got["same"],
            kept=got["kept"][:LIST_CAP],
            renamed=got["renamed"][:LIST_CAP],
            replaced=got["replaced"][:LIST_CAP],
        )
