# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Programs of one project linked to their libraries: import, link, resolve.

``_import_directory`` is the worker half of the supervisor's import_directory
(see :mod:`re_mcp_ghidra.bulk_import`). ``link_library`` sets one link by hand;
``resolve_import`` follows an import into the linked library's program.
"""

from __future__ import annotations

import os
import time
from typing import Annotated

from fastmcp import FastMCP
from pydantic import Field

from re_mcp_ghidra import bulk_import, project_paths
from re_mcp_ghidra.exceptions import GhidraError
from re_mcp_ghidra.helpers import ANNO_MUTATE, ANNO_READ_ONLY, format_address
from re_mcp_ghidra.session import _close_project, _shared_project, open_sessions, session

# Entries kept per list in an import_directory result; counts are always whole.
MAX_LISTED = 500
ORDINAL_PREFIX = "Ordinal_"


def _cap(result: dict, key: str, items: list) -> None:
    result[key + "_count"] = len(items)
    result[key] = items[:MAX_LISTED]
    if len(items) > MAX_LISTED:
        result.setdefault("truncated", []).append(key)


def _gpr_path(project) -> str:
    """The .gpr file of *project*, as a real path."""
    marker = project.getProjectLocator().getMarkerFile()
    return os.path.realpath(str(marker.getAbsolutePath()))


def _held(project) -> dict[str, object]:
    """Programs of *project* open in a session of this worker, by project path."""
    return {s._program_path: s.program for s in open_sessions() if s._project is project}


def _database_for(project, program_path: str) -> str | None:
    from re_mcp_ghidra.session import _sessions  # noqa: PLC0415

    for key, held in _sessions.items():
        same = held.is_open() and held._project is project
        if key and same and held._program_path == program_path:
            return key
    return None


def _externals(program, name: str, library: str) -> list:
    """External functions or locations matching *name* (any case, original or current)."""
    wanted = name.lower()
    ext = program.getExternalManager()
    found = []
    for lib in ext.getExternalLibraryNames():
        if library and str(lib).lower() != library.lower():
            continue
        for loc in ext.getExternalLocations(lib):
            names = {str(loc.getLabel()).lower()}
            original = loc.getOriginalImportedName()
            if original:
                names.add(str(original).lower())
            if wanted in names:
                found.append(loc)
    return found


def _from_address(program, text: str) -> list:
    """The external location at an EXTERNAL address, or behind a thunk at *text*."""
    from re_mcp_ghidra.helpers import resolve_address  # noqa: PLC0415

    try:
        addr = resolve_address(text)
    except GhidraError:
        return []
    fm = program.getFunctionManager()
    func = fm.getFunctionAt(addr)
    if func is not None and func.isThunk():
        func = func.getThunkedFunction(True)
    if func is not None and func.isExternal():
        loc = func.getExternalLocation()
        return [loc] if loc is not None else []
    symbol = program.getSymbolTable().getPrimarySymbol(addr)
    if symbol is not None and symbol.isExternal():
        loc = program.getExternalManager().getExternalLocation(symbol)
        return [loc] if loc is not None else []
    return []


def _find_export(library, names: list[str]):
    """The symbol *library* exports under one of *names* (entry points first)."""
    table = library.getSymbolTable()
    fallback = None
    for name in names:
        for sym in table.getSymbols(name):
            if sym.isExternal() or not sym.getAddress().isMemoryAddress():
                continue
            if sym.isExternalEntryPoint():
                return sym
            if fallback is None and sym.isGlobal():
                fallback = sym
    return fallback


def _in_program(program, addr) -> str:
    """*addr* of *program* (not the current one) as resolve_address would read it."""
    if addr.getAddressSpace().equals(program.getAddressFactory().getDefaultAddressSpace()):
        return format_address(addr.getOffset())
    return str(addr)


def _ordinal(names: list[str]) -> int | None:
    for name in names:
        tail = name[len(ORDINAL_PREFIX) :]
        if name.startswith(ORDINAL_PREFIX) and tail.isdigit():
            return int(tail)
    return None


def _pe_export(library, names: list[str]):
    """(name, address, forwarded) from a PE library's export table, or None.

    Ghidra labels an export that has only an ordinal (a .def NONAME entry) with
    a default EXT_<addr> label and no Ordinal_N (measured on 12.0.3 and 12.2:
    pe_add got "pe_add" and "Ordinal_8"; the ordinal-7 export got only
    EXT_180001010), so an import by ordinal finds no symbol. The export
    directory, parsed from the loaded image, has every ordinal.
    """
    from ghidra.app.util.bin import MemoryByteProvider  # noqa: PLC0415
    from ghidra.app.util.bin.format.pe import (  # noqa: PLC0415
        ExportDataDirectory,
        PortableExecutable,
    )
    from ghidra.app.util.importer import MessageLog  # noqa: PLC0415
    from ghidra.util.task import TaskMonitor  # noqa: PLC0415

    if str(library.getExecutableFormat() or "") != bulk_import.PE_FORMAT:
        return None
    ordinal = _ordinal(names)
    wanted = {n.lower() for n in names}
    try:
        provider = MemoryByteProvider(library.getMemory(), library.getImageBase())
        pe = PortableExecutable(provider, PortableExecutable.SectionLayout.MEMORY, False, False)
        header = pe.getNTHeader().getOptionalHeader()
        header.processDataDirectories(MessageLog(), TaskMonitor.DUMMY)
        directories = header.getDataDirectories() or []
    except Exception:
        return None
    space = library.getAddressFactory().getDefaultAddressSpace()
    for directory in directories:
        if not isinstance(directory, ExportDataDirectory):
            continue
        for export in directory.getExports():
            name = str(export.getName() or "")
            if export.getOrdinal() == ordinal or (name and name.lower() in wanted):
                label = name or f"{ORDINAL_PREFIX}{export.getOrdinal()}"
                return label, space.getAddress(export.getAddress()), bool(export.isForwarded())
    return None


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations=ANNO_MUTATE, tags={"internal"})
    def _import_directory(
        directory: str,
        project_dir: str,
        project_name: str,
        recursive: bool = True,
        link: bool = True,
        language: str = "",
        compiler_spec: str = "",
        loader_options: dict[str, str] | None = None,
        max_files: int = 2000,
        time_limit_s: float = 0,
    ) -> dict:
        """Import a directory into a project and link libraries (supervisor's import_directory)."""
        import pyghidra  # noqa: PLC0415

        directory = os.path.realpath(os.path.expanduser(directory))
        if not os.path.isdir(directory):
            raise GhidraError(f"Not a directory: {directory}", error_type="FileNotFoundError")
        os.makedirs(project_dir, exist_ok=True)
        location = project_paths.ghidra_location(project_dir)
        name, _ = project_paths.project_name(project_name)
        key = os.path.join(os.path.realpath(project_dir), name)

        planned = bulk_import.plan(directory, recursive, exclude=[project_dir])
        if len(planned.candidates) > max_files:
            raise GhidraError(
                f"{directory} has {len(planned.candidates)} files to import, over max_files "
                f"({max_files}). Raise max_files, or import a subdirectory.",
                error_type="TooManyFiles",
                files=len(planned.candidates),
            )

        started = time.monotonic()
        deadline = started + time_limit_s if time_limit_s > 0 else None
        project = _shared_project(key, lambda: pyghidra.open_project(location, name, create=True))
        try:
            imported, existing, skipped, failed = bulk_import.import_candidates(
                project,
                planned.candidates,
                language=language,
                compiler_spec=compiler_spec,
                loader_options=loader_options or {},
                deadline=deadline,
            )
            links = bulk_import.link_project(project, _held(project)) if link else None
            result: dict = {"project": _gpr_path(project), "directory": directory}
        finally:
            _close_project(project)

        _cap(result, "imported", imported)
        _cap(result, "existing", existing)
        _cap(result, "skipped", planned.skipped + skipped)
        _cap(result, "failed", failed)
        if links is not None:
            for k in ("links", "already_linked", "unresolved", "ambiguous"):
                _cap(result, k, links[k])
            result["unsaved"] = links["unsaved"]
        result["seconds"] = round(time.monotonic() - started, 2)
        return result

    @mcp.tool(annotations=ANNO_MUTATE, tags={"imports"})
    @session.require_open
    def link_library(
        library: Annotated[
            str,
            Field(
                description=(
                    'A library this program imports from (list_imports module). Example: "libc.so.6"'
                )
            ),
        ],
        program: Annotated[
            str,
            Field(
                description=(
                    "The library's program in this project (list_project_files); empty "
                    'clears the link. Example: "/lib/libc.so.6"'
                )
            ),
        ] = "",
    ) -> dict:
        """Link an imported library to its program in this project, or clear the link.

        Use when import_directory left a library unresolved or ambiguous, or
        for a library imported later. Afterwards list_imports shows the program
        and resolve_import follows imports into it. Returns {library,
        library_program, previous}.
        """
        prog = session.program
        ext = prog.getExternalManager()
        names = [str(n) for n in ext.getExternalLibraryNames()]
        if library not in names:
            raise GhidraError(
                f"This program imports nothing from {library!r}. Its libraries: "
                + ", ".join(sorted(names)),
                error_type="NotFound",
            )
        target = program or None
        if target is not None:
            if not target.startswith("/"):
                target = "/" + target
            df = session._project.getProjectData().getFile(target)
            if df is None or df.getContentType() != bulk_import.PROGRAM_CONTENT_TYPE:
                raise GhidraError(
                    f"No program {target} in this project; list_project_files lists them.",
                    error_type="NotFound",
                )
            if target == session._program_path:
                raise GhidraError(
                    "A program cannot be linked to itself.", error_type="InvalidArgument"
                )
        previous = ext.getExternalLibraryPath(library)
        ext.setExternalPath(library, target, True)
        return {
            "library": library,
            "library_program": target,
            "previous": str(previous) if previous else None,
        }

    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"imports"})
    @session.require_open
    def resolve_import(
        name: Annotated[
            str,
            Field(
                description=(
                    'Imported function or data: its name (any case), "Ordinal_N", its '
                    'EXTERNAL address, or the address of a stub that jumps to it. Example: "lzma_code"'
                )
            ),
        ],
        library: Annotated[
            str, Field(description='Only from this library (any case). Example: "liblzma.so.5"')
        ] = "",
    ) -> dict:
        """Follow an import into the program of the library that exports it.

        Needs the library linked (import_directory links a directory's programs;
        link_library sets one). Reads the library's saved state, or its live
        state when it is open as a database of this project. Returns {name,
        library, library_program, linked, export: {name, address, function,
        entry_point} or null, library_database, project}. Open the library with
        open_database(file_path=project, program=library_program) to work in it.
        """
        from ghidra.framework.model import DomainFile  # noqa: PLC0415
        from ghidra.util.task import TaskMonitor  # noqa: PLC0415
        from java.lang import Object  # noqa: PLC0415

        prog = session.program
        locations = _externals(prog, name, library) or _from_address(prog, name)
        if not locations:
            raise GhidraError(
                f"No import {name!r}"
                + (f" from {library!r}" if library else "")
                + ". list_imports lists them.",
                error_type="NotFound",
            )
        libs = sorted({str(loc.getLibraryName()) for loc in locations})
        if len(libs) > 1:
            raise GhidraError(
                f"{name!r} is imported from several libraries: {', '.join(libs)}. Pass library.",
                error_type="Ambiguous",
                libraries=libs,
            )
        loc = locations[0]
        lib = libs[0]
        label = str(loc.getLabel())
        original = loc.getOriginalImportedName()
        wanted = list(dict.fromkeys(n for n in (str(original) if original else None, label) if n))
        result: dict = {
            "name": label,
            "library": lib,
            "library_program": None,
            "linked": False,
            "export": None,
            "library_database": None,
            "project": _gpr_path(session._project),
        }

        linked = prog.getExternalManager().getExternalLibraryPath(lib)
        if not linked:
            result["hint"] = (
                f"{lib} is not linked to a program of this project: import_directory "
                "imports and links a directory; link_library sets one link."
            )
            return result
        linked = str(linked)
        result["library_program"] = linked
        df = session._project.getProjectData().getFile(linked)
        if df is None:
            result["hint"] = f"{lib} is linked to {linked}, which is not in this project."
            return result
        result["linked"] = True
        result["library_database"] = _database_for(session._project, linked)

        held = _held(session._project).get(linked)
        consumer = None
        target = held
        if target is None:
            consumer = Object()
            target = df.getReadOnlyDomainObject(
                consumer, DomainFile.DEFAULT_VERSION, TaskMonitor.DUMMY
            )
        try:
            sym = _find_export(target, wanted)
            forwarded = False
            if sym is not None:
                label, address, entry = (
                    str(sym.getName()),
                    sym.getAddress(),
                    sym.isExternalEntryPoint(),
                )
            else:
                found = _pe_export(target, wanted)
                if found is None:
                    result["hint"] = f"{linked} exports no symbol named {' or '.join(wanted)}."
                    return result
                label, address, forwarded = found
                entry = True
            func = None if forwarded else target.getFunctionManager().getFunctionAt(address)
            result["export"] = {
                "name": label,
                "address": _in_program(target, address),
                "function": str(func.getName()) if func is not None else None,
                "entry_point": bool(entry),
            }
            if forwarded:
                result["export"]["forwarded"] = True
        finally:
            if consumer is not None:
                target.release(consumer)
        return result
