# SPDX-FileCopyrightText: © 2026 Joe T. Sylve, Ph.D. <joe.sylve@gmail.com>
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Naming and labeling tools."""

from __future__ import annotations

from typing import Annotated, Literal

from fastmcp import FastMCP
from pydantic import BaseModel, Field

from re_mcp_ghidra.exceptions import GhidraError
from re_mcp_ghidra.helpers import (
    ANNO_DESTRUCTIVE,
    ANNO_MUTATE,
    ANNO_READ_ONLY,
    Address,
    FilterPattern,
    Limit,
    Offset,
    compile_filter,
    format_address,
    format_location,
    paginate_iter,
    resolve_address,
    set_symbol_name,
)
from re_mcp_ghidra.models import RenameResult
from re_mcp_ghidra.session import session


class NameItem(BaseModel):
    address: str = Field(description="Address (hex; space:offset outside the default space).")
    name: str = Field(description="Symbol name.")
    type: str = Field(description="Symbol type.")
    namespace: str = Field(default="", description="Namespace.")
    source: str = Field(default="", description="user, imported, analysis or default.")


_SOURCES = {"USER_DEFINED": "user", "IMPORTED": "imported", "ANALYSIS": "analysis"}


def _source(sym) -> str:
    return _SOURCES.get(str(sym.getSource()), "default")


class DeleteNamespaceResult(BaseModel):
    deleted: list[str] = Field(
        description="Namespaces removed, full paths, the one named first, then empty "
        "child namespaces, then empty parents."
    )
    moved: int = Field(description="Symbols moved to the parent namespace (move_to_parent).")
    parent: str = Field(description="Full path of the parent namespace ('Global' at the top).")


# Ghidra deletes a namespace's symbols with it, functions included (measured on 12.2:
# deleting a namespace symbol removed the function, label and class inside it).
_NAMESPACE_TYPES = ("NAMESPACE", "CLASS")
_BLOCKERS_SHOWN = 10


def _namespace(path: str):
    from ghidra.app.util import NamespaceUtils  # noqa: PLC0415

    program = session.program
    bare = path.removeprefix("::").removeprefix("Global::")
    if bare in ("", "Global"):
        raise GhidraError("The global namespace cannot be deleted.", error_type="InvalidArgument")
    found = NamespaceUtils.getNamespaceByPath(program, None, bare)
    spaces = [] if found is None else list(found)
    if not spaces:
        raise GhidraError(
            f"No namespace {path!r}. list_names shows namespaces in its namespace column.",
            error_type="NotFound",
        )
    if len(spaces) > 1:
        paths = ", ".join(str(n.getName(True)) for n in spaces)
        raise GhidraError(f"{path!r} names several namespaces: {paths}.", error_type="Ambiguous")
    ns = spaces[0]
    kind = str(ns.getSymbol().getSymbolType())
    if ns.isExternal() or kind.upper() not in _NAMESPACE_TYPES:
        raise GhidraError(
            f"{ns.getName(True)!r} is a {kind}, not a namespace or class; only those are "
            "deleted (delete_function removes a function).",
            error_type="InvalidArgument",
        )
    return ns


def _children(ns) -> list:
    return list(session.program.getSymbolTable().getChildren(ns.getSymbol()))


def _blockers(ns) -> list:
    """Symbols under *ns* that are not themselves empty namespaces."""
    out = []
    for child in _children(ns):
        if str(child.getSymbolType()).upper() in _NAMESPACE_TYPES:
            out.extend(_blockers(child.getObject()))
        else:
            out.append(child)
    return out


def _nested(ns) -> list[str]:
    out = []
    for child in _children(ns):
        if str(child.getSymbolType()).upper() in _NAMESPACE_TYPES:
            out.append(str(child.getName(True)))
            out.extend(_nested(child.getObject()))
    return out


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"names"})
    @session.require_open
    def list_names(
        offset: Offset = 0,
        limit: Limit = 100,
        filter_pattern: FilterPattern = "",
        source: Annotated[
            Literal["any", "user", "imported", "analysis", "default"],
            Field(
                description=(
                    "Who named it: user, imported (symbols/debug info), analysis, or "
                    'default (FUN_/DAT_-style). Example: "user"'
                )
            ),
        ] = "any",
        symbol_type: Annotated[
            str,
            Field(
                description=(
                    "Only this symbol type (function, label, class, namespace, "
                    'library, global_var, ...); empty for all. Example: "label"'
                )
            ),
        ] = "",
        include_external: Annotated[
            bool, Field(description="Include imported (EXTERNAL) symbols. Example: false")
        ] = True,
        exclude_default_names: Annotated[
            bool,
            Field(
                description=(
                    "Leave out names Ghidra made up (FUN_, LAB_, thunk_FUN_, switchD_, "
                    "s_..._addr), by their source, not their spelling. Example: true"
                )
            ),
        ] = False,
    ) -> dict:
        """List named locations: functions, labels, classes, imports and more.

        Use to find what has been named, by whom (source) or of what kind
        (symbol_type); list_functions lists functions with their bounds.
        Paginated, with an optional regex on the name; a space in it also
        matches "_", since names cannot contain spaces. Returns {items:
        [{address, name, type, namespace, source}], total, offset, limit,
        has_more}.
        """
        program = session.program
        sym_table = program.getSymbolTable()
        filt = compile_filter(filter_pattern)
        # Ghidra refuses spaces in symbol names, and labels made from string
        # content (DEX strings::, string_data::) have spaces turned into "_"
        # (SymbolUtilities.replaceInvalidChars). A pattern with a space could
        # never match anything, so let it match the underscored spelling.
        space_query = filt is not None and " " in filter_pattern
        wanted_type = symbol_type.strip().lower().replace(" ", "_")

        def _gen():
            sym_iter = sym_table.getAllSymbols(True)
            for sym in sym_iter:
                if sym.isDynamic():
                    continue
                if not include_external and sym.isExternal():
                    continue
                src = _source(sym)
                if exclude_default_names and src == "default":
                    continue
                if source != "any" and src != source:
                    continue
                kind = str(sym.getSymbolType())
                if wanted_type and kind.lower().replace(" ", "_") != wanted_type:
                    continue
                name = sym.getName()
                if filt and not (
                    filt.search(name) or (space_query and filt.search(name.replace("_", " ")))
                ):
                    continue
                ns = sym.getParentNamespace()
                yield NameItem(
                    address=format_location(sym.getAddress()),
                    name=name,
                    type=kind,
                    namespace=ns.getName() if ns and not ns.isGlobal() else "",
                    source=src,
                ).model_dump()

        return paginate_iter(_gen(), offset, limit)

    @mcp.tool(annotations=ANNO_MUTATE, tags={"names"})
    @session.require_open
    def rename_symbol(
        address: Address,
        new_name: Annotated[
            str,
            Field(
                description="New name for the symbol; a '::' path also moves it into that "
                "namespace, creating it if needed; '::name' moves it back to the global "
                "namespace. Example: 'net::g_config_key'"
            ),
        ],
    ) -> RenameResult:
        """Rename the primary symbol at an address, or create a label if it has none.

        Works for any address (data, code labels, function entries); rename_function
        is the function-specific variant. "ns::name" moves the symbol into namespace
        ns (created when missing), "::name" moves it to the global namespace, and a bare
        name keeps its namespace. Returns address,
        old_name (the address itself when there was no symbol) and new_name.
        """
        from ghidra.program.model.symbol import SourceType  # noqa: PLC0415

        program = session.program
        addr = resolve_address(address)
        sym_table = program.getSymbolTable()

        sym = sym_table.getPrimarySymbol(addr)
        old_name = sym.getName() if sym else format_address(addr.getOffset())

        tx_id = program.startTransaction("Rename address")
        try:
            if sym is None:
                sym = sym_table.createLabel(addr, f"LAB_{addr}", SourceType.USER_DEFINED)
            set_symbol_name(sym, new_name)
            program.endTransaction(tx_id, True)
        except Exception as e:
            program.endTransaction(tx_id, False)
            raise GhidraError(f"Failed to rename: {e}", error_type="RenameFailed") from e

        return RenameResult(
            address=format_address(addr.getOffset()),
            old_name=old_name,
            new_name=new_name,
        )

    @mcp.tool(annotations=ANNO_DESTRUCTIVE, tags={"names"})
    @session.require_open
    def delete_namespace(
        namespace: Annotated[
            str,
            Field(
                description="Namespace or class to remove, full '::' path. Example: 'net::proto'"
            ),
        ],
        contents: Annotated[
            Literal["refuse", "move_to_parent"],
            Field(
                description="What to do with symbols still inside: 'refuse' fails and lists "
                "them; 'move_to_parent' moves them (functions, labels, nested namespaces) "
                "up one level first. Example: 'refuse'"
            ),
        ] = "refuse",
        empty_parents: Annotated[
            bool,
            Field(description="Also delete parent namespaces this leaves empty. Example: true"),
        ] = False,
    ) -> DeleteNamespaceResult:
        """Delete a namespace or class, such as the empty shell left after moving symbols out.

        Moving a symbol out with rename_symbol leaves its old namespace behind, empty.
        Ghidra deletes whatever a namespace holds along with it, functions included, so
        by default a namespace holding anything but empty namespaces is refused, naming
        what blocks it; contents='move_to_parent' moves that up one level instead. The
        global namespace and library (external) namespaces are refused. Returns
        {deleted, moved, parent}.
        """
        ns = _namespace(namespace)
        parent = ns.getParentNamespace()
        parent_path = str(parent.getName(True))
        moved = 0
        if contents == "move_to_parent":
            for child in _children(ns):
                try:
                    child.setNamespace(parent)
                except Exception as e:
                    raise GhidraError(
                        f"Cannot move {child.getName(True)!r} to {parent.getName(True)!r}: "
                        f"{e}. Nothing was changed.",
                        error_type="NameConflict",
                    ) from e
                moved += 1
        else:
            blockers = _blockers(ns)
            if blockers:
                shown = ", ".join(
                    f"{b.getName(True)} ({b.getSymbolType()})" for b in blockers[:_BLOCKERS_SHOWN]
                )
                more = len(blockers) - _BLOCKERS_SHOWN
                raise GhidraError(
                    f"{ns.getName(True)!r} still holds {len(blockers)} symbol(s): {shown}"
                    + (f" and {more} more" if more > 0 else "")
                    + ". Deleting it would delete them. Move them out (rename_symbol "
                    "'::name'), or pass contents='move_to_parent'.",
                    error_type="NotEmpty",
                )

        deleted = [str(ns.getName(True)), *_nested(ns)]
        ns.getSymbol().delete()
        while empty_parents and not parent.isGlobal() and not _children(parent):
            above = parent.getParentNamespace()
            deleted.append(str(parent.getName(True)))
            parent.getSymbol().delete()
            parent = above
        return DeleteNamespaceResult(deleted=deleted, moved=moved, parent=parent_path)
