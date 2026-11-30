# SPDX-FileCopyrightText: © 2026 Joe T. Sylve, Ph.D. <joe.sylve@gmail.com>
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Source language parsing tools -- import C declarations via Ghidra's CParser."""

from __future__ import annotations

from typing import Annotated, Literal

from fastmcp import FastMCP
from pydantic import BaseModel, Field

from re_mcp_ghidra.exceptions import GhidraError
from re_mcp_ghidra.helpers import ANNO_MUTATE
from re_mcp_ghidra.session import session


class ParseSourceResult(BaseModel):
    """Result of parsing source declarations."""

    status: str = Field(description="Status message.")
    type_name: str = Field(description="Name of the last type the source declares.")
    kind: str = Field(description="That type's kind (struct, union, enum, typedef, other).")
    types: list[str] = Field(description="Every type the source added, in declaration order.")
    warnings: list[str] = Field(
        default_factory=list,
        description="Same-named types left elsewhere, and structures that now clip a "
        "changed member.",
    )


def kind_of(dt) -> str:
    from ghidra.program.model.data import Enum, Structure, TypeDef, Union  # noqa: PLC0415

    for cls, name in (
        (Structure, "struct"),
        (Union, "union"),
        (Enum, "enum"),
        (TypeDef, "typedef"),
    ):
        if isinstance(dt, cls):
            return name
    return "other"


# Shown in a ParseSourceResult / ParseTypeResult; the counts cover them all.
_MAX_WARNINGS = 20

Category = Annotated[
    str,
    Field(
        description=(
            "Put the declared types in this category; a type of the same name already "
            "there is replaced in place, so everything typed with it follows. Empty: the "
            "root category (a same-named type elsewhere is left as is and reported). "
            'Example: "/net"'
        )
    ),
]


def _category_path(category: str):
    from ghidra.program.model.data import CategoryPath  # noqa: PLC0415

    path = "/" + category.strip().strip("/")
    if "//" in path or not category.strip():
        raise GhidraError(f"Invalid category {category!r}.", error_type="InvalidArgument")
    try:
        return CategoryPath(path)
    except Exception as exc:
        raise GhidraError(
            f"Invalid category {category!r}: {exc}", error_type="InvalidArgument"
        ) from exc


def _declared(parser) -> list:
    out, seen = [], set()
    for declared in (parser.getComposites(), parser.getEnums(), parser.getTypes()):
        for dt in declared.values():
            key = str(dt.getPathName())
            if key not in seen:
                seen.add(key)
                out.append(dt)
    return out


def _shadow_warnings(dtm, stored) -> list[str]:
    """Same-named types in other categories: their uses do not see this definition."""
    from java.util import ArrayList  # noqa: PLC0415

    warnings = []
    for dt in stored:
        found = ArrayList()
        dtm.findDataTypes(dt.getName(), found)
        others = sorted(
            str(o.getPathName()) for o in found if str(o.getPathName()) != str(dt.getPathName())
        )
        if others:
            where = str(others[0]).rsplit("/", 1)[0] or "/"
            warnings.append(
                f"Defined {dt.getPathName()}; {', '.join(others)} also exists and what "
                f'uses it is unchanged (category="{where}" replaces that one instead).'
            )
    return warnings


def _clipped_warnings(dtm, stored) -> list[str]:
    """Structures embedding a changed type in fewer bytes than it now needs.

    Ghidra grows an embedded member of a non-packed structure only over undefined
    bytes, never over the next field, so the container keeps the old length.
    """
    from ghidra.program.model.data import Composite  # noqa: PLC0415

    changed = {str(dt.getPathName()): dt for dt in stored if isinstance(dt, Composite)}
    if not changed:
        return []
    warnings = []
    it = dtm.getAllComposites()
    while it.hasNext():
        container = it.next()
        for comp in container.getDefinedComponents():
            inner = comp.getDataType()
            path = str(inner.getPathName())
            if path in changed and comp.getLength() < inner.getLength():
                warnings.append(
                    f"{container.getPathName()}.{comp.getFieldName()} holds {path} in "
                    f"{comp.getLength()} bytes but it is now {inner.getLength()}: Ghidra does "
                    "not grow a member over the next field; fix the containing structure."
                )
    return warnings


def parse_c_declarations(source: str, category: str = ""):
    """Parse C declarations and store EVERY type they declare in the program.

    ``CParser(dtm)`` with a single argument returns only the last type parsed,
    and callers used to add just that one, so a header declaring several types
    silently kept only its last. ``CParser(dtm, True, None)`` stores each type
    in the data type manager as it is parsed (in the root category).

    With *category*, the parser does not store; every declared type is moved into
    the category and resolved with REPLACE, which replaces a same-named type there
    in place (same id, so its uses follow; measured on 12.2). Types the
    declarations refer to move with them.

    Returns ``(last_type, names, warnings)``: the stored types' names in declaration
    order, plus same-named types left in other categories and containing
    structures that now clip a changed member. Raises ``GhidraError(ParseError)``
    and stores nothing on failure.
    """
    from ghidra.app.util.cparser.C import CParser  # noqa: PLC0415
    from ghidra.program.model.data import DataTypeConflictHandler  # noqa: PLC0415

    program = session.program
    dtm = program.getDataTypeManager()
    target = _category_path(category) if category else None
    tx_id = program.startTransaction("Parse C declarations")
    ok = False
    try:
        parser = CParser(dtm, target is None, None)
        try:
            last = parser.parse(source)
        except Exception as exc:
            raise GhidraError(f"Failed to parse source: {exc}", error_type="ParseError") from exc
        if last is None:
            raise GhidraError(f"Failed to parse source: {source!r}", error_type="ParseError")

        stored, names = [], []
        if target is None:
            for dt in _declared(parser):
                kept = dtm.getDataType(dt.getDataTypePath())
                if kept is not None and str(kept.getName()) not in names:
                    names.append(str(kept.getName()))
                    stored.append(kept)
            stored_last = dtm.getDataType(last.getDataTypePath()) or dtm.resolve(last, None)
        else:
            declared = _declared(parser)
            for dt in declared:
                dt.setCategoryPath(target)
            for dt in declared:
                kept = dtm.resolve(dt, DataTypeConflictHandler.REPLACE_HANDLER)
                if str(kept.getName()) not in names:
                    names.append(str(kept.getName()))
                    stored.append(kept)
            stored_last = dtm.getDataType(target, last.getName())
            if stored_last is None:
                last.setCategoryPath(target)
                stored_last = dtm.resolve(last, DataTypeConflictHandler.REPLACE_HANDLER)

        warnings = _shadow_warnings(dtm, stored) + _clipped_warnings(dtm, stored)
        ok = True
        return stored_last, names, warnings[:_MAX_WARNINGS]
    finally:
        program.endTransaction(tx_id, ok)


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations=ANNO_MUTATE, tags={"types"})
    @session.require_open
    def parse_c_source(
        source: Annotated[
            str,
            Field(
                description="C type declaration text. "
                "Example: 'typedef struct { int x; int y; } point_t;'"
            ),
        ],
        language: Annotated[
            Literal["c"],
            Field(description="Source language; Ghidra's CParser supports only C. Example: 'c'"),
        ] = "c",
        category: Category = "",
    ) -> ParseSourceResult:
        """Parse C declarations (a whole header) and add every type they declare.

        Use for several related types at once; parse_type_declaration takes one.
        Nothing is added if parsing fails. Apply a new type with
        apply_type_at_address. With category, a type of the same name there is
        replaced in place. Returns status "parsed", types (every type added, in
        order), type_name / kind of the last one, and warnings.
        """
        if language.lower() != "c":
            raise GhidraError(
                f"Only C declarations are supported, got language={language!r}",
                error_type="InvalidArgument",
            )
        dt, names, warnings = parse_c_declarations(source, category)
        return ParseSourceResult(
            status="parsed",
            type_name=str(dt.getName()),
            kind=kind_of(dt),
            types=names,
            warnings=warnings,
        )
