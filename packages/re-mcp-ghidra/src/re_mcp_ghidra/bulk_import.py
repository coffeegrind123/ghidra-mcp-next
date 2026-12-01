# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Import a directory into one Ghidra project and link programs to their libraries.

Measured on Ghidra 12.2 (xz and its liblzma.so.5 in one directory):

- The loader links a library only if it is already in the project when the
  program that needs it is imported (library first: linked; program first:
  not). So linking is a pass over the whole project after every import.
- "Load Libraries From Disk" searches ``.``, ``/lib``, ``/usr/lib`` ... and
  imported the host's libc.so.6. Libraries are never loaded from disk here:
  only files under the directory are imported, and links point only at them.
- Ghidra stores no SONAME. A program is named after its file, while trees
  install ``liblzma.so.5 -> liblzma.so.5.4.5``. Each program therefore
  records the names it answers to (file name, symlink names in the tree,
  DT_SONAME read with ElfHeader) in a Program Information option, which
  ``DomainFile.getMetadata()`` returns without opening the program.

Engine-required: runs in a worker.
"""

from __future__ import annotations

import hashlib
import logging
import os
from dataclasses import dataclass, field

from re_mcp_ghidra import cancel, project_paths
from re_mcp_ghidra.exceptions import GhidraError

log = logging.getLogger(__name__)

# Program Information option holding the other names a program answers to as a
# library (symlink names, SONAME), one per line.
LIBRARY_NAMES = "ghidra-mcp-next Library Names"
NAME_SEPARATOR = "\n"
PROGRAM_CONTENT_TYPE = "Program"

PROJECT_SUBDIR = "ghidra_projects"
ARCHIVE_SUFFIXES = (
    ".zip",
    ".jar",
    ".apk",
    ".ipa",
    ".tar",
    ".tgz",
    ".tar.gz",
    ".gz",
    ".bz2",
    ".xz",
    ".zst",
    ".7z",
    ".rar",
    ".cpio",
)
RAW_LOADER = "BinaryLoader"
PE_FORMAT = "Portable Executable (PE)"


@dataclass
class Candidate:
    path: str  # real path of a regular file under the directory
    folder: str  # project folder, "/" + relative directory
    aliases: set[str] = field(default_factory=set)  # symlink names in the tree


@dataclass
class Plan:
    candidates: list[Candidate]
    skipped: list[dict]


def plan(directory: str, recursive: bool, exclude: list[str]) -> Plan:
    """Regular files under *directory*, symlinks folded in as aliases.

    *exclude*: real paths of directories not to walk (the project's own).
    """
    root = os.path.realpath(directory)
    excluded = {os.path.realpath(e) for e in exclude}
    found: dict[str, Candidate] = {}
    links: list[tuple[str, str]] = []
    skipped: list[dict] = []

    for here, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(
            d
            for d in dirs
            if os.path.realpath(os.path.join(here, d)) not in excluded
            and not os.path.islink(os.path.join(here, d))
        )
        if not recursive:
            dirs[:] = []
        rel = os.path.relpath(here, root)
        folder = "/" if rel == "." else "/" + rel.replace(os.sep, "/")
        for name in sorted(files):
            path = os.path.join(here, name)
            if os.path.islink(path):
                links.append((path, name))
                continue
            if not os.path.isfile(path):
                skipped.append({"path": path, "reason": "not a regular file"})
            elif name.lower().endswith(ARCHIVE_SUFFIXES):
                skipped.append({"path": path, "reason": "archive (import its contents instead)"})
            elif os.path.getsize(path) == 0:
                skipped.append({"path": path, "reason": "empty file"})
            else:
                found[path] = Candidate(path=path, folder=folder)

    for path, name in links:
        target = os.path.realpath(path)
        if target in found:
            found[target].aliases.add(name)
        else:
            skipped.append(
                {"path": path, "reason": f"symlink to {target}, not a file imported here"}
            )
    return Plan(candidates=list(found.values()), skipped=skipped)


def _loaders(path: str) -> list:
    """Loaders other than the raw-binary one that accept *path*."""
    from ghidra.app.util.bin import FileByteProvider  # noqa: PLC0415
    from ghidra.app.util.opinion import LoaderService  # noqa: PLC0415
    from java.io import File  # noqa: PLC0415
    from java.nio.file import AccessMode  # noqa: PLC0415

    with FileByteProvider(File(path), None, AccessMode.READ) as provider:
        specs = LoaderService.getSupportedLoadSpecs(provider, LoaderService.ACCEPT_ALL)
        return [ld for ld in specs.keySet() if ld.getClass().getSimpleName() != RAW_LOADER]


def elf_soname(path: str) -> str | None:
    """DT_SONAME of an ELF file, or None (not ELF, no dynamic table, no SONAME)."""
    from ghidra.app.util.bin import FileByteProvider  # noqa: PLC0415
    from ghidra.app.util.bin.format.elf import ElfDynamicType, ElfHeader  # noqa: PLC0415
    from java.io import File  # noqa: PLC0415
    from java.nio.file import AccessMode  # noqa: PLC0415

    try:
        with FileByteProvider(File(path), None, AccessMode.READ) as provider:
            elf = ElfHeader(provider, None)
            elf.parse()
            table = elf.getDynamicTable()
            strings = elf.getDynamicStringTable()
            if table is None or strings is None:
                return None
            if not table.containsDynamicValue(ElfDynamicType.DT_SONAME):
                return None
            offset = table.getDynamicValue(ElfDynamicType.DT_SONAME)
            name = strings.readString(elf.getReader(), offset)
            return str(name) if name else None
    except Exception:
        return None


def _sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def library_names(df) -> list[str]:
    """Names the program in domain file *df* answers to as a library."""
    names = [str(df.getName())]
    stored = df.getMetadata().get(LIBRARY_NAMES)
    names.extend(n for n in str(stored or "").split(NAME_SEPARATOR) if n)
    return list(dict.fromkeys(names))


def _record_names(program, names: list[str]) -> None:
    from ghidra.program.model.listing import Program  # noqa: PLC0415

    tx = program.startTransaction("Record library names")
    try:
        program.getOptions(Program.PROGRAM_INFO).setString(
            LIBRARY_NAMES, NAME_SEPARATOR.join(names)
        )
    finally:
        program.endTransaction(tx, True)


def _ensure_folder(project, folder: str):
    current = project.getProjectData().getRootFolder()
    for part in [p for p in folder.split("/") if p]:
        current = current.getFolder(part) or current.createFolder(part)
    return current


def import_candidates(
    project,
    candidates: list[Candidate],
    *,
    language: str,
    compiler_spec: str,
    loader_options: dict[str, str],
    deadline: float | None = None,
) -> tuple[list[dict], list[dict], list[dict], list[dict]]:
    """Import each candidate not yet in *project*. Returns (imported, existing, skipped, failed)."""
    import time  # noqa: PLC0415

    import pyghidra  # noqa: PLC0415
    from java.io import File  # noqa: PLC0415

    from re_mcp_ghidra import import_options  # noqa: PLC0415

    imported: list[dict] = []
    existing: list[dict] = []
    skipped: list[dict] = []
    failed: list[dict] = []
    data = project.getProjectData()

    for cand in candidates:
        cancel.check()
        if deadline is not None and time.monotonic() > deadline:
            failed.append({"path": cand.path, "reason": "not attempted: time limit reached"})
            continue
        name, _renamed = project_paths.project_name(os.path.basename(cand.path))
        program_path = cand.folder.rstrip("/") + "/" + name
        found = data.getFile(program_path)
        if found is not None:
            entry = {"path": cand.path, "program": program_path}
            stored = str(found.getMetadata().get("Executable SHA256") or "").lower()
            if stored and stored != _sha256(cand.path):
                entry["changed"] = True
            existing.append(entry)
            continue
        try:
            if not language and not _loaders(cand.path):
                skipped.append(
                    {"path": cand.path, "reason": "no loader recognises it (raw bytes only)"}
                )
                continue
            builder = (
                pyghidra.program_loader()
                .project(project)
                .source(File(cand.path))
                .projectFolderPath(cand.folder)
                .name(name)
            )
            if language:
                builder = builder.language(language)
                if compiler_spec:
                    builder = builder.compiler(compiler_spec)
            if loader_options or language:
                choice = import_options.resolve(
                    cand.path, "", loader_options, language, compiler_spec
                )
                builder = builder.loaders(choice.loader_class)
                for arg, value in choice.args:
                    builder = builder.addLoaderArg(arg, value)
            _ensure_folder(project, cand.folder)
            with builder.load() as results:
                program = results.getPrimaryDomainObject()
                names = sorted(cand.aliases)
                soname = elf_soname(cand.path)
                if soname:
                    names.append(soname)
                if names:
                    _record_names(program, names)
                results.save(pyghidra.task_monitor())
                entry = {
                    "path": cand.path,
                    "program": program_path,
                    "format": str(program.getExecutableFormat() or ""),
                    "language": str(program.getLanguageID()),
                }
                if names:
                    entry["names"] = list(dict.fromkeys(names))
                imported.append(entry)
        except GhidraError as exc:
            failed.append({"path": cand.path, "reason": str(exc)})
        except Exception as exc:
            log.warning("Import of %s failed", cand.path, exc_info=True)
            failed.append({"path": cand.path, "reason": f"{type(exc).__name__}: {exc}"})
    return imported, existing, skipped, failed


def project_programs(project) -> list:
    """Every Program file in *project*, sorted by path."""
    out = []
    pending = [project.getProjectData().getRootFolder()]
    while pending:
        folder = pending.pop()
        out.extend(f for f in folder.getFiles() if f.getContentType() == PROGRAM_CONTENT_TYPE)
        pending.extend(folder.getFolders())
    return sorted(out, key=lambda f: str(f.getPathname()))


def _parent(path: str) -> str:
    return path.rsplit("/", 1)[0] or "/"


def _match(lib: str, path: str, fold: bool, exact, folded) -> list[str]:
    """Project programs answering to *lib* for the program at *path*.

    PE resolves DLL names case-insensitively; ELF and Mach-O do not. Several
    candidates narrow to the one in the program's own folder, if just one.
    """
    found = list(
        dict.fromkeys(
            p for p in (folded.get(lib.lower(), []) if fold else exact.get(lib, [])) if p != path
        )
    )
    if len(found) > 1:
        near = [p for p in found if _parent(p) == _parent(path)]
        if len(near) == 1:
            return near
    return found


def link_project(project, held: dict[str, object]) -> dict:
    """Point each program's needed libraries at the project's programs.

    One program is open at a time. *held*: program path -> Program already open
    in a session of this worker; those get the link in a transaction but are not
    saved (the session may hold unsaved work) and are listed under ``unsaved``.

    Returns {links, already_linked, unresolved, ambiguous, unsaved}.
    """
    from ghidra.program.model.listing import Library  # noqa: PLC0415
    from ghidra.util.task import TaskMonitor  # noqa: PLC0415
    from java.lang import Object  # noqa: PLC0415

    files = project_programs(project)
    exact: dict[str, list[str]] = {}
    folded: dict[str, list[str]] = {}
    for df in files:
        path = str(df.getPathname())
        for name in library_names(df):
            exact.setdefault(name, []).append(path)
            folded.setdefault(name.lower(), []).append(path)

    result: dict[str, list] = {
        "links": [],
        "already_linked": [],
        "unresolved": [],
        "ambiguous": [],
        "unsaved": [],
    }
    data = project.getProjectData()
    for df in files:
        cancel.check()
        path = str(df.getPathname())
        consumer = None
        program = held.get(path)
        if program is None:
            consumer = Object()
            program = df.getDomainObject(consumer, False, False, TaskMonitor.DUMMY)
        try:
            fold = str(program.getExecutableFormat() or "") == PE_FORMAT
            ext = program.getExternalManager()
            changes: list[tuple[str, str]] = []
            for lib in [str(n) for n in ext.getExternalLibraryNames()]:
                if lib == Library.UNKNOWN:
                    continue
                current = ext.getExternalLibraryPath(lib)
                if current and data.getFile(str(current)) is not None:
                    result["already_linked"].append(
                        {"program": path, "library": lib, "target": str(current)}
                    )
                    continue
                found = _match(lib, path, fold, exact, folded)
                if not found:
                    result["unresolved"].append({"program": path, "library": lib})
                elif len(found) > 1:
                    result["ambiguous"].append(
                        {"program": path, "library": lib, "candidates": found}
                    )
                else:
                    changes.append((lib, found[0]))
            if not changes:
                continue
            tx = program.startTransaction("Link libraries")
            ok = False
            try:
                for lib, target in changes:
                    ext.setExternalPath(lib, target, True)
                ok = True
            finally:
                program.endTransaction(tx, ok)
            result["links"].extend(
                {"program": path, "library": lib, "target": target} for lib, target in changes
            )
            if consumer is None:
                result["unsaved"].append(path)
            else:
                program.save("Link libraries", TaskMonitor.DUMMY)
        finally:
            if consumer is not None:
                program.release(consumer)
    return result
