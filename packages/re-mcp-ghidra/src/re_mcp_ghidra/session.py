# SPDX-FileCopyrightText: © 2026 Joe T. Sylve, Ph.D. <joe.sylve@gmail.com>
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Database session manager for Ghidra via pyghidra.

Tracks whether a program is currently open and provides guards
for tools that require an open database.
"""

from __future__ import annotations

import contextlib
import functools
import hashlib
import inspect
import logging
import os
import re
import shutil
import signal
import threading
import time
from collections import OrderedDict
from collections.abc import Callable

from re_mcp_ghidra import project_paths
from re_mcp_ghidra.exceptions import GhidraError
from re_mcp_ghidra.server_url import GHIDRA_URL_SCHEME, ServerProgram, parse_server_url

log = logging.getLogger(__name__)

_PROJECT_SUBDIR = "ghidra_projects"
_PROJECT_EXT = ".gpr"


DECOMPILER_MAX_PAYLOAD_MB = 100
# Completed decompiles kept for the current program revision (each holds its
# HighFunction and token tree, up to a few MB for a large function).
DECOMPILE_CACHE_SIZE = 64


class _SharedDecompiler:
    """The shared DecompInterface, with per-call open/dispose made harmless.

    Completed results are cached per function for the program's current
    modification number, which every change bumps (renames, types, comments,
    inside an open transaction too; a rollback moves it on as well; measured on
    12.2), so a hit is always the decompile of the program as it is now. A repeat
    of a large function cost 0.2-2 s each time before (/bin/ls). Failed and
    timed-out results are not kept.

    The process keeps the options it started with, so when the program's
    Decompiler options change (set_program_option; that bumps the modification
    number too) they are read again and sent to it.
    """

    def __init__(self, iface, options_factory) -> None:
        self._iface = iface
        self._options_factory = options_factory
        self._options_key = _decompiler_options_key(iface.getProgram())
        self._cache: OrderedDict[str, object] = OrderedDict()
        self._revision = -1

    def decompileFunction(self, func, timeout_s, monitor):
        revision = int(func.getProgram().getModificationNumber())
        if revision != self._revision:
            self._cache.clear()
            self._revision = revision
            key = _decompiler_options_key(func.getProgram())
            if key != self._options_key:
                self._iface.setOptions(self._options_factory())
                self._options_key = key
        key = str(func.getEntryPoint())
        hit = self._cache.get(key)
        if hit is not None:
            self._cache.move_to_end(key)
            return hit
        result = self._iface.decompileFunction(func, timeout_s, monitor)
        if result is not None and result.decompileCompleted():
            self._cache[key] = result
            while len(self._cache) > DECOMPILE_CACHE_SIZE:
                self._cache.popitem(last=False)
        return result

    def openProgram(self, program) -> bool:
        return True

    def dispose(self) -> None:
        pass

    def close(self) -> None:
        self._cache.clear()
        self._iface.dispose()

    def __getattr__(self, name: str):
        return getattr(self._iface, name)


def _decompiler_options_key(program) -> tuple:
    """The program's Decompiler option values, to notice a change."""
    from ghidra.program.database import ProgramCompilerSpec  # noqa: PLC0415

    opts = program.getOptions(ProgramCompilerSpec.DECOMPILER_PROPERTY_LIST_NAME)
    return tuple(sorted((str(n), str(opts.getObject(n, None))) for n in opts.getOptionNames()))


def _file_sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


# Larger files are not read for the .dynsym check (it needs the whole file).
_DYNSYM_CHECK_MAX = 512 << 20


def _read_small(path: str) -> bytes | None:
    """The file's bytes if it is an ELF of at most _DYNSYM_CHECK_MAX bytes."""
    try:
        if os.path.getsize(path) > _DYNSYM_CHECK_MAX:
            return None
        with open(path, "rb") as fh:
            if fh.read(4) != b"\x7fELF":
                return None
            fh.seek(0)
            return fh.read()
    except OSError:
        return None


def _warn_if_hidden_symbols(data: bytes | None, warnings: list[str]) -> None:
    """Warn when an ELF's .dynsym section header hides symbols the hash table has."""
    from re_mcp_ghidra import elf_dynsym  # noqa: PLC0415

    if data is None or data[:4] != b"\x7fELF":
        return
    message = elf_dynsym.warning(data)
    if message:
        warnings.append(message)


def _delete_program(project, program_path: str) -> None:
    """Delete one program of *project* (force_new on a container member)."""
    df = project.getProjectData().getFile(program_path)
    if df is None:
        return
    try:
        df.delete()
    except Exception as exc:
        raise GhidraError(
            f"force_new cannot delete {program_path}: {exc}. Close the database that has it "
            "open first.",
            error_type="ProjectInUse",
        ) from exc


def _container_hint(path: str, member: str) -> str:
    """Advice for an import that failed on a file that is itself a container."""
    from re_mcp_ghidra import containers  # noqa: PLC0415

    try:
        kind = containers.container_type(path, member)
    except Exception:
        return ""
    if not kind:
        return ""
    return (
        f". It is a {kind} container: list_container_files shows its files, and "
        "open_database(member=...) imports one."
    )


def _warn_if_changed(path: str, prog, warnings: list[str], current: str = "") -> None:
    """Warn when the file on disk is not the one the project's program was imported from.

    Re-opening reuses the existing project, so a rebuilt or replaced binary would
    otherwise be answered from the old analysis without a word. *current* is
    the file's SHA-256 when it is not *path* itself (a member of a container).
    """
    stored = str(prog.getExecutableSHA256() or "").lower()
    if not stored:
        return
    current = current or _file_sha256(path)
    if current != stored:
        warnings.append(
            f"{path} has changed since it was imported (SHA-256 now {current[:16]}..., "
            f"imported {stored[:16]}...): this is the old file's analysis. "
            "open_database with force_new=true imports the current file and discards "
            "the project's analysis and annotations."
        )


# The language version a program was saved with, as its metadata spells it:
# "x86:LE:64:default (4.6)".
_STORED_LANGUAGE = re.compile(r"\((\d+\.\d+)\)\s*$")


def _upgrade_warning(prog) -> str:
    """Say so when opening upgraded the program, or "".

    consume_program upgrades a program saved by an older Ghidra (its language,
    say x86 4.6 from 12.0.3 to 4.9) in memory, and the program is changed right
    after the open. Measured on 12.2 with a 4,279-function library: 8.2 s, and
    every open repeats it until the program is saved. The domain file's metadata
    keeps the stored language version until then.
    """
    if not prog.isChanged():
        return ""
    meta = prog.getDomainFile().getMetadata()
    made = str(meta.get("Created With Ghidra Version") or "an older Ghidra")
    stored = _STORED_LANGUAGE.search(str(meta.get("Language ID") or ""))
    lang = prog.getLanguage()
    now = f"{lang.getVersion()}.{lang.getMinorVersion()}"
    what = "this program"
    if stored and stored.group(1) != now:
        what = f"this program's language {prog.getLanguageID()} from {stored.group(1)} to {now}"
    domain_file = prog.getDomainFile()
    keep = "save_database keeps the upgrade"
    if domain_file.isVersioned() and not domain_file.isCheckedOut():
        keep = "checking the file out and then save_database keep the upgrade"
    return (
        f"Opening upgraded {what} (made with Ghidra {made}). The upgrade is in memory "
        f"only: {keep}; until then every open repeats it, which takes seconds on a "
        "large program."
    )


# ---------------------------------------------------------------------------
# Projects shared by the sessions of one worker
# ---------------------------------------------------------------------------

# A Ghidra project is locked by the process that opens it; a second process is
# refused ("Unable to lock project!", measured on 12.2), and a lock-free
# DefaultProjectData is read-only. So the supervisor routes every program of a
# project to one worker, and that worker's sessions share one Project here.
# key (real project directory + name, or "server:<repository>") -> [project, users]
_projects: dict[str, list] = {}


def _shared_project(key: str, opener: Callable[[], object]):
    """The open project for *key*, opened by *opener* on first use; counts a user."""
    entry = _projects.get(key)
    if entry is None:
        entry = _projects[key] = [opener(), 0]
    entry[1] += 1
    return entry[0]


def _close_project(project) -> None:
    """Drop one user of *project*; the last one closes it."""
    for key, entry in list(_projects.items()):
        if entry[0] is project:
            entry[1] -= 1
            if entry[1] <= 0:
                del _projects[key]
                project.close()
            return
    project.close()


class Session:
    """One open program: its project, consumer, decompiler and per-program state."""

    def __init__(self):
        self._program = None
        self._program_path = ""
        self._decompiler = None
        # The read lane's own DecompInterface: one is not safe across threads.
        self._lane_decompiler = None
        self._consumer = None
        self._project = None
        self._project_location = None
        self._current_path: str | None = None
        self._flat_api = None
        self._attached: dict[str, Callable[[], None]] = {}
        self._scratch: dict[str, object] = {}
        self.capabilities: dict[str, bool] = {}

    def scratch(self, name: str, factory: Callable[[], object]):
        """Per-program state kept by a tool module (caches, live objects).

        Module globals are shared by every program in the worker, and caches keyed
        by the program revision would answer for the wrong program (two programs
        reach the same revision). Cleared when the program is released.
        """
        if name not in self._scratch:
            self._scratch[name] = factory()
        return self._scratch[name]

    def is_open(self) -> bool:
        return self._current_path is not None and self._program is not None

    @property
    def current_path(self) -> str | None:
        return self._current_path

    @property
    def program(self):
        return self._program

    @property
    def flat_api(self):
        return self._flat_api

    def open(
        self,
        file_path: str,
        run_auto_analysis: bool = False,
        force_new: bool = False,
        language: str = "",
        compiler_spec: str = "",
        program: str = "",
        loader: str = "",
        loader_options: dict[str, str] | None = None,
        member: str = "",
    ) -> dict:
        """Open a binary, or a program inside an existing Ghidra project.

        *file_path* is either a raw binary (imported into
        ``<dir>/ghidra_projects/<name>``) or a ``.gpr`` project file, in which
        case *program* names the program's path inside the project. With
        *member*, the binary is a container and *member* the file in it to
        import, into the container's project (:mod:`member_paths`).

        Programs are opened through the project API (``consume_program``),
        never through ``GhidraProject``: ``GhidraProject`` keeps a "Batch
        Processing" transaction open on every program it opens, which defers
        aborts, blocks undo, and makes save fail with "Unable to lock due to
        active transaction".

        Returns a status dict on success.  Raises :class:`GhidraError` on failure.
        """
        from ghidra.program.flatapi import FlatProgramAPI  # noqa: PLC0415
        from ghidra.util.task import TaskMonitor  # noqa: PLC0415

        is_url = file_path.startswith(GHIDRA_URL_SCHEME)
        path = file_path if is_url else os.path.realpath(os.path.expanduser(file_path))

        if not is_url and not os.path.isfile(path):
            raise GhidraError(f"File not found: {path}", error_type="FileNotFoundError")
        if member and (is_url or path.endswith(_PROJECT_EXT)):
            raise GhidraError(
                "member is only valid with a container file_path (a zip, APK, fat Mach-O, "
                "dyld shared cache, ...), not a project or server URL.",
                error_type="InvalidArgument",
            )

        if self.is_open():
            self.close(save=True)

        warnings: list[str] = []
        project = None
        try:
            if is_url:
                project, prog, consumer = self._open_from_server(parse_server_url(path))
            elif path.endswith(_PROJECT_EXT):
                project, prog, consumer = self._open_in_project(path, program)
            else:
                if program:
                    raise GhidraError(
                        "program is only valid with a .gpr project file_path",
                        error_type="InvalidArgument",
                    )
                project, prog, consumer = self._open_binary(
                    path,
                    force_new,
                    language,
                    compiler_spec,
                    warnings,
                    loader=loader,
                    loader_options=loader_options or {},
                    member=member,
                )

            upgraded = _upgrade_warning(prog)
            if upgraded:
                warnings.append(upgraded)

            if run_auto_analysis:
                outcome = analyze(prog)
                warnings.extend(f"Analysis log: {line}" for line in outcome["messages"])

        except GhidraError:
            if project is not None:
                _close_project(project)
            raise
        except Exception as exc:
            if project is not None:
                _close_project(project)
            log.exception("Failed to open database: %s", path)
            raise GhidraError(f"Failed to open database: {exc}", error_type="RuntimeError") from exc

        self._program = prog
        self._program_path = str(prog.getDomainFile().getPathname())
        self._consumer = consumer
        self._project = project
        self._project_location = None if is_url else os.path.dirname(path)
        self._current_path = path
        self._flat_api = FlatProgramAPI(prog, TaskMonitor.DUMMY)
        self.capabilities = self._probe_capabilities()
        log.info("Opened database: %s (capabilities: %s)", path, self.capabilities)
        return {"status": "ok", "path": path, "warnings": warnings}

    @staticmethod
    def _open_in_project(gpr_path: str, program_path: str):
        """Open *program_path* inside the existing project *gpr_path*."""
        import pyghidra  # noqa: PLC0415

        if not program_path:
            raise GhidraError(
                "Opening a .gpr project needs program: the program's path inside the "
                "project, e.g. /firmware/app.bin. list_project_files shows them.",
                error_type="InvalidArgument",
            )
        if not program_path.startswith("/"):
            program_path = "/" + program_path

        location = project_paths.ghidra_location(os.path.dirname(gpr_path))
        name = os.path.basename(gpr_path)[: -len(_PROJECT_EXT)]
        try:
            project = _shared_project(
                os.path.join(os.path.realpath(os.path.dirname(gpr_path)), name),
                lambda: pyghidra.open_project(location, name, create=False),
            )
        except Exception as exc:
            raise GhidraError(
                f"Cannot open project {gpr_path}: {exc}. Another process has it open "
                "(the Ghidra GUI, or another server); close it there first.",
                error_type="ProjectLocked" if "lock" in str(exc).lower() else "OpenFailed",
            ) from exc

        try:
            prog, consumer = pyghidra.consume_program(project, program_path)
        except FileNotFoundError as exc:
            _close_project(project)
            raise GhidraError(
                f"No program {program_path} in project {gpr_path}. "
                "list_project_files shows the project's programs.",
                error_type="NotFound",
            ) from exc
        except Exception:
            _close_project(project)
            raise
        return project, prog, consumer

    @staticmethod
    def _open_from_server(target: ServerProgram):
        """Open a program from a Ghidra Server repository.

        The repository is bound to a local shared project (see
        :func:`re_mcp_ghidra.server_projects.shared_project`), which is where
        checked-out copies live.  The program opens read-only until checkout.
        """
        import pyghidra  # noqa: PLC0415

        from re_mcp_ghidra.server_projects import shared_project  # noqa: PLC0415

        project = _shared_project("server:" + target.key, lambda: shared_project(target))
        try:
            prog, consumer = pyghidra.consume_program(project, target.path)
        except FileNotFoundError as exc:
            _close_project(project)
            raise GhidraError(
                f"No program {target.path} in repository {target.repository}.",
                error_type="NotFound",
            ) from exc
        except Exception:
            _close_project(project)
            raise
        return project, prog, consumer

    def reopen(self, while_closed=None) -> None:
        """Release the current program, optionally run *while_closed*, open it again.

        A program object opened before a checkout stays read-only, and undoing
        a checkout needs the file released; re-opening picks up the file's new
        state either way.
        """
        import pyghidra  # noqa: PLC0415
        from ghidra.program.flatapi import FlatProgramAPI  # noqa: PLC0415
        from ghidra.util.task import TaskMonitor  # noqa: PLC0415

        path = self._program_path
        self._release_attached()
        self._dispose_decompiler()
        self._program.release(self._consumer)
        try:
            if while_closed is not None:
                while_closed()
        finally:
            self._program, self._consumer = pyghidra.consume_program(self._project, path)
            self._flat_api = FlatProgramAPI(self._program, TaskMonitor.DUMMY)

    def attach(self, key: str, release: Callable[[], None]) -> None:
        """Register an object that holds the program (e.g. a Version Tracking session).

        *release* runs before the program is released, on close and on reopen:
        an object still holding the program as a consumer would keep it open.
        """
        self._attached[key] = release

    def detach(self, key: str) -> None:
        """Release and forget the object registered under *key*."""
        release = self._attached.pop(key, None)
        if release is not None:
            release()

    def _release_attached(self) -> None:
        for key in list(self._attached):
            try:
                self.detach(key)
            except Exception:
                log.exception("Error releasing %s", key)

    def decompiler(self):
        """The worker's shared decompiler for the open program.

        One instance, configured from the program's own decompiler options
        (grabFromProgram), reused by every tool: starting a decompiler process
        per call made each decompile ~14x slower, and without the program's
        options some functions decompiled differently from Ghidra itself.
        Completed decompiles are cached for the current program revision (see
        _SharedDecompiler), so they stay correct after edits and undo. Tools run
        on the main thread one at a time, so it needs no pool; the read lane's
        thread gets a second one (lane.py). Callers' dispose()/openProgram() are
        no-ops; both are disposed when the program closes or is re-opened.
        """
        from re_mcp_ghidra.lane import is_lane_thread  # noqa: PLC0415

        if is_lane_thread():
            if self._lane_decompiler is None:
                self._lane_decompiler = _SharedDecompiler(
                    self.new_decompiler(), self._decompile_options
                )
            return self._lane_decompiler
        if self._decompiler is None:
            self._decompiler = _SharedDecompiler(self.new_decompiler(), self._decompile_options)
        return self._decompiler

    def new_decompiler(self):
        """A new DecompInterface on the open program, configured as decompiler() is.

        The caller owns it and must dispose() it. For work that needs its own
        decompiler process, such as one per thread in a parallel decompile.
        """
        from ghidra.app.decompiler import DecompInterface  # noqa: PLC0415

        iface = DecompInterface()
        iface.setOptions(self._decompile_options())
        if not iface.openProgram(self._program):
            message = iface.getLastMessage()
            iface.dispose()
            raise GhidraError(
                f"Decompiler failed to start: {message}", error_type="DecompilationFailed"
            )
        return iface

    def _decompile_options(self):
        from ghidra.app.decompiler import DecompileOptions  # noqa: PLC0415

        options = DecompileOptions()
        options.grabFromProgram(self._program)
        options.setMaxPayloadMBytes(DECOMPILER_MAX_PAYLOAD_MB)
        return options

    def _dispose_decompiler(self) -> None:
        if self._decompiler is not None:
            self._decompiler.close()
            self._decompiler = None
        if self._lane_decompiler is not None:
            self._lane_decompiler.close()
            self._lane_decompiler = None

    @property
    def domain_file(self):
        """The program's file in its project.

        Not ``program.getDomainFile()``: a versioned file opened before checkout
        is an immutable copy whose domain file is a proxy that reports itself
        as unversioned.
        """
        return self._project.getProjectData().getFile(self._program_path)

    @staticmethod
    def _open_binary(
        path: str,
        force_new: bool,
        language: str,
        compiler_spec: str,
        warnings: list[str],
        *,
        loader: str = "",
        loader_options: dict[str, str] | None = None,
        member: str = "",
    ):
        """Import *path* into ``<dir>/ghidra_projects/<name>`` (or reopen it).

        A directory or name Ghidra refuses goes through :mod:`project_paths`.
        With *member*, the file inside *path* is imported into *path*'s
        project at the member's own path; force_new then replaces only it.
        """
        import pyghidra  # noqa: PLC0415
        from java.io import File  # noqa: PLC0415

        from re_mcp_ghidra import containers, member_paths  # noqa: PLC0415

        binary_dir = os.path.dirname(path)
        project_dir = os.path.join(binary_dir, _PROJECT_SUBDIR)
        os.makedirs(project_dir, exist_ok=True)
        location = project_paths.ghidra_location(project_dir)
        binary_name, renamed = project_paths.project_name(os.path.basename(path))
        if renamed:
            warnings.append(
                f"Ghidra refuses {os.path.basename(path)!r} as a project name; the project "
                f"and program are named {binary_name!r} (program path /{binary_name})."
            )

        project_key = os.path.join(os.path.realpath(project_dir), binary_name)
        source = containers.resolve(path, member) if member else None
        if member:
            folder, program_name = member_paths.program_path(
                member, lambda e: project_paths.project_name(e)[0]
            )
        else:
            folder, program_name = "/", binary_name
        if force_new and not member and project_key in _projects:
            raise GhidraError(
                "force_new deletes the project, and another database open in this server "
                "uses it. Close the project's other databases first.",
                error_type="ProjectInUse",
            )
        if force_new and not member:
            gpr = os.path.join(project_dir, binary_name + _PROJECT_EXT)
            rep = os.path.join(project_dir, binary_name + ".rep")
            if os.path.isfile(gpr):
                os.remove(gpr)
            if os.path.isdir(rep):
                shutil.rmtree(rep)
            log.info("force_new: removed existing project files")

        project = _shared_project(
            project_key, lambda: pyghidra.open_project(location, binary_name, create=True)
        )
        try:
            program_path = folder.rstrip("/") + "/" + program_name
            if force_new and member:
                _delete_program(project, program_path)
            reopened = project.getProjectData().getFile(program_path) is not None
            if reopened and (loader or loader_options):
                raise GhidraError(
                    "This binary was imported already; loader and loader_options apply "
                    "only to an import. Pass force_new=true to re-import with them.",
                    error_type="InvalidArgument",
                )
            if not reopened:
                builder = (
                    pyghidra.program_loader()
                    .project(project)
                    .source(source if member else File(path))
                    .projectFolderPath(folder)
                    .name(program_name)
                )
                if language:
                    _check_language(language, compiler_spec)
                    builder = builder.language(language)
                    if compiler_spec:
                        builder = builder.compiler(compiler_spec)
                if loader or loader_options:
                    from re_mcp_ghidra import import_options  # noqa: PLC0415

                    choice = import_options.resolve(
                        path, loader, loader_options or {}, language, compiler_spec, source
                    )
                    builder = builder.loaders(choice.loader_class)
                    for arg, value in choice.args:
                        builder = builder.addLoaderArg(arg, value)
                try:
                    with builder.load() as results:
                        results.save(pyghidra.task_monitor())
                except GhidraError:
                    raise
                except Exception as exc:
                    raise GhidraError(
                        f"Failed to import binary: {path}"
                        + (f"|{member}" if member else "")
                        + f": {exc}{_container_hint(path, member)}",
                        error_type="ImportFailed",
                    ) from exc
            prog, consumer = pyghidra.consume_program(project, program_path)
            if reopened:
                _warn_if_changed(path, prog, warnings, containers.sha256(source) if member else "")
            else:
                local = source or containers.local_fsrl(path)
                note = containers.slices_note(local, str(prog.getLanguageID()), member)
                if note:
                    warnings.append(note)
            _warn_if_hidden_symbols(
                containers.head(source, _DYNSYM_CHECK_MAX, b"\x7fELF")
                if member
                else _read_small(path),
                warnings,
            )
        except Exception:
            _close_project(project)
            raise
        return project, prog, consumer

    def _probe_capabilities(self) -> dict[str, bool]:
        """Detect which optional features are available."""
        return {
            "decompiler": True,
        }

    def save(self, comment: str = "ghidra-mcp-next") -> None:
        """Persist the current program to its project."""
        if self._program is None or self._project is None:
            raise GhidraError("No database is open.", error_type="NoDatabase")

        from ghidra.util.task import TaskMonitor  # noqa: PLC0415

        info = self._program.getCurrentTransactionInfo()
        if info is not None:
            raise GhidraError(
                f"Cannot save while transaction {info.getDescription()!r} is open.",
                error_type="TransactionOpen",
            )

        df = self._program.getDomainFile()
        if df is None or not df.canSave():
            raise GhidraError(
                "This program cannot be saved: it is read-only, or it is a versioned "
                "file that is not checked out (checkout_file first).",
                error_type="ReadOnly",
            )
        self._program.save(comment, TaskMonitor.DUMMY)

    def close(self, save: bool = True) -> dict:
        """Close the current database.

        Raises :class:`GhidraError` on failure.
        """
        if not self.is_open():
            return {"status": "no_database_open"}

        path = self._current_path
        try:
            if save and self._program is not None and self._program.isChanged():
                self.save()
        except Exception as exc:
            # Keep the program open: releasing it now would discard the changes
            # that could not be saved.
            log.exception("Error saving database %s", path)
            raise GhidraError(
                f"Error saving database {path}: {exc}. It is still open with its changes.",
                error_type="CloseFailed",
            ) from exc
        self._release()
        log.info("Closed database: %s (saved=%s)", path, save)
        return {"status": "closed", "path": path, "saved": save}

    def _release(self) -> None:
        """Release the program, project and decompiler; discards unsaved changes."""
        path = self._current_path
        try:
            self._release_attached()
            self._dispose_decompiler()
            if self._program is not None:
                self._program.release(self._consumer)
            if self._project is not None:
                _close_project(self._project)
        except Exception:
            log.exception("Error releasing database %s", path)
        self._program = None
        self._consumer = None
        self._project = None
        self._project_location = None
        self._current_path = None
        self._flat_api = None
        self._scratch = {}


# ---------------------------------------------------------------------------
# One session per database
# ---------------------------------------------------------------------------

# A worker serves every program of one project, one Session each, keyed by the
# supervisor's database id, which arrives with each request (see
# helpers.call_ghidra). Tools run on the main thread one at a time, and the job
# runs inside scope(key), so the module-level ``session`` resolves to the
# request's Session. "" is the session of a request without a key.
_sessions: dict[str, Session] = {"": Session()}
# The current key is per thread: the main thread and the read lane (lane.py) each
# run a job of their own database. A thread that never entered a scope gets "".
_current = threading.local()
_sessions_lock = threading.Lock()


def _current_key() -> str:
    return getattr(_current, "key", "")


def current() -> Session:
    key = _current_key()
    with _sessions_lock:
        found = _sessions.get(key)
        if found is None:
            found = _sessions[key] = Session()
    return found


@contextlib.contextmanager
def scope(key: str):
    """Make the session for *key* this thread's current one while the block runs."""
    previous = _current_key()
    _current.key = key or ""
    try:
        yield current()
    finally:
        with _sessions_lock:
            if key and key in _sessions and not _sessions[key].is_open():
                del _sessions[key]
        _current.key = previous


def open_sessions() -> list[Session]:
    """Every session with an open program (for shutdown)."""
    return [s for s in _sessions.values() if s.is_open()]


class _CurrentSession:
    """``session``: forwards to the current request's Session.

    Tools import it once and decorate with ``session.require_open`` at import
    time, so the check must look up the session when it runs, not bind one.
    """

    __slots__ = ()

    def __getattr__(self, name: str):
        return getattr(current(), name)

    def __setattr__(self, name: str, value) -> None:
        setattr(current(), name, value)

    def require_open(self, fn):
        def _check():
            if not current().is_open():
                raise GhidraError(
                    "No database is open. Use open_database first.",
                    error_type="NoDatabase",
                )

        if inspect.iscoroutinefunction(fn):

            @functools.wraps(fn)
            async def async_wrapper(*args, **kwargs):
                from re_mcp_ghidra.helpers import call_ghidra  # noqa: PLC0415

                await call_ghidra(_check)
                return await fn(*args, **kwargs)

            return async_wrapper

        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            _check()
            return fn(*args, **kwargs)

        return wrapper


session = _CurrentSession()


def analysis_monitor(timeout_s: float):
    """A TaskMonitor that cancels itself after *timeout_s* (0: never), and with the job."""
    from ghidra.util.task import TimeoutTaskMonitor  # noqa: PLC0415
    from java.util.concurrent import TimeUnit  # noqa: PLC0415

    from re_mcp_ghidra import cancel  # noqa: PLC0415

    if timeout_s <= 0:
        return cancel.job_monitor()
    millis = max(1, round(timeout_s * 1000))
    return cancel.register(
        TimeoutTaskMonitor.timeoutIn(millis, TimeUnit.MILLISECONDS, cancel.job_monitor())
    )


def timed_out(monitor) -> bool:
    """Whether *monitor* (from analysis_monitor) hit its deadline; stops its callback.

    Read right after the work returns: the timer is not cancelled by
    ``finished()`` and fires later anyway.
    """
    if not hasattr(monitor, "didTimeout"):
        return False
    hit = bool(monitor.didTimeout())
    monitor.finished()
    return hit


# Lines of Ghidra's analysis log kept per run; the rest are counted.
MAX_ANALYSIS_MESSAGES = 20


@contextlib.contextmanager
def analysis_log(mgr):
    """Collect what analyzers write to Ghidra's analysis log while the block runs.

    The manager clears its MessageLog at the end of every startAnalysis, right
    after telling its listeners, so the log is read from a listener (measured on
    12.2: read afterwards it is always empty). Analyzer failures land only there
    and in application.log: a DWARF import that failed on dwz-compressed debug
    info ("Unsupported unitType 3, DW_UT_partial") left run_auto_analysis
    reporting completed with no warning. Yields a list filled as runs end.
    """
    from jpype import JImplements, JOverride  # noqa: PLC0415

    lines: list[str] = []

    @JImplements("ghidra.app.plugin.core.analysis.AutoAnalysisManagerListener")
    class _Catcher:
        @JOverride
        def analysisEnded(self, manager, is_cancelled):
            text = str(manager.getMessageLog().toString())
            lines.extend(line.strip() for line in text.splitlines() if line.strip())

    catcher = _Catcher()
    mgr.addListener(catcher)
    try:
        yield lines
    finally:
        mgr.removeListener(catcher)


def capped_messages(lines: list[str]) -> list[str]:
    """*lines* cut to MAX_ANALYSIS_MESSAGES, with a count of the rest."""
    if len(lines) <= MAX_ANALYSIS_MESSAGES:
        return list(lines)
    rest = len(lines) - MAX_ANALYSIS_MESSAGES
    return [*lines[:MAX_ANALYSIS_MESSAGES], f"... and {rest} more line(s) of analysis log"]


def analyze(program, timeout_s: float = 0.0) -> dict:
    """Run full auto-analysis on *program* inside its own transaction.

    Not ``GhidraProject.analyze``: it opens no transaction and relied on the
    one ``GhidraProject`` holds open, so on a cleanly opened program every
    analyzer write fails with NoTransactionException and analysis silently
    finds a fraction of the code.

    Not ``pyghidra.analyze`` either: it marks the program analyzed even when
    its monitor was cancelled. These are its steps, with a deadline
    (*timeout_s*, else GHIDRA_MCP_ANALYSIS_TIMEOUT_S, else none). On a timeout
    the queued tasks are dropped, the partial results are committed and the
    program is left unmarked. Returns {completed, timed_out, cancelled, timeout_s,
    seconds, restored_functions, messages (the analysis log, see analysis_log)}.
    """
    from ghidra.app.plugin.core.analysis import AutoAnalysisManager  # noqa: PLC0415
    from ghidra.app.script import GhidraScriptUtil  # noqa: PLC0415
    from ghidra.program.util import GhidraProgramUtilities  # noqa: PLC0415

    from re_mcp_ghidra.analysis_deadline import resolve_timeout  # noqa: PLC0415

    deadline = resolve_timeout(timeout_s)
    monitor = analysis_monitor(deadline)
    start = time.monotonic()
    hit = False
    restored = 0

    tx = program.startTransaction("Analyze")
    ok = False
    GhidraScriptUtil.acquireBundleHostReference()
    try:
        mgr = AutoAnalysisManager.getAnalysisManager(program)
        mgr.initializeOptions()
        mgr.reAnalyzeAll(None)
        with analysis_log(mgr) as messages:
            mgr.startAnalysis(monitor, True)
            if _restore_fde_enabled():
                for _round in range(_FDE_RESTORE_ROUNDS):
                    if monitor.isCancelled():
                        break
                    made = restore_fde_functions(program)
                    if not made:
                        break
                    restored += made
                    program.flushEvents()
                    mgr.startAnalysis(monitor, True)
        hit = timed_out(monitor)
        stopped = hit or bool(monitor.isCancelled())
        if stopped:
            # A deadline or a client cancel: keep what was found, do not mark analyzed.
            mgr.cancelQueuedTasks()
        else:
            GhidraProgramUtilities.markProgramAnalyzed(program)
        ok = True
    finally:
        GhidraScriptUtil.releaseBundleHostReference()
        program.endTransaction(tx, ok)

    seconds = round(time.monotonic() - start, 2)
    if restored:
        log.info("Created %d functions at unwind-table starts", restored)
    if hit:
        log.warning("Auto-analysis stopped at its %g s deadline after %.2f s", deadline, seconds)
    return {
        "completed": not stopped,
        "timed_out": hit,
        "cancelled": stopped and not hit,
        "timeout_s": deadline,
        "seconds": seconds,
        "restored_functions": restored,
        "messages": capped_messages(messages),
    }


# Blocks holding DWARF unwind tables (ELF, Mach-O). Their references to code are
# FDE start addresses (pc_begin), written by Ghidra's GCC exception-handler analyzer.
_FDE_BLOCKS = (".eh_frame", ".eh_frame_hdr", "__eh_frame")
_FDE_RESTORE_ROUNDS = 5
ENV_RESTORE_FDE = "GHIDRA_MCP_RESTORE_FDE_FUNCTIONS"


def _restore_fde_enabled() -> bool:
    return os.environ.get(ENV_RESTORE_FDE, "1").strip().lower() not in ("0", "false", "no", "off")


def restore_fde_functions(program) -> int:
    """Create a function at each FDE start that is code and inside no function.

    Ghidra 12.2 stopped creating functions at FDE starts (it only disassembles
    there, since a start may be a ``.cold`` part of another function), so static
    functions reached only through pointer tables were never made functions
    (liblzma: 521 functions on 12.1.4, 379 on 12.2, 514 with this). A start that
    an existing function already contains is left alone: that is the ``.cold``
    case. Older Ghidra creates them itself, so this finds nothing there. Runs in
    the caller's transaction. Returns how many functions it created.
    """
    from ghidra.app.cmd.function import CreateFunctionCmd  # noqa: PLC0415
    from ghidra.program.model.address import AddressSet  # noqa: PLC0415

    blocks = [b for b in program.getMemory().getBlocks() if b.getName() in _FDE_BLOCKS]
    if not blocks:
        return 0

    listing = program.getListing()
    refs = program.getReferenceManager()
    starts = set()
    for block in blocks:
        sources = refs.getReferenceSourceIterator(
            AddressSet(block.getStart(), block.getEnd()), True
        )
        for src in sources:
            for ref in refs.getReferencesFrom(src):
                to = ref.getToAddress()
                if to.isMemoryAddress() and not any(b.contains(to) for b in blocks):
                    starts.add(to)

    made = 0
    for to in sorted(starts, key=lambda a: a.getOffset()):
        if listing.getInstructionAt(to) is None or listing.getFunctionContaining(to) is not None:
            continue
        if CreateFunctionCmd(to).applyTo(program):
            made += 1
    return made


def _check_language(language: str, compiler_spec: str) -> None:
    """Raise InvalidArgument for an unknown language or compiler spec."""
    from ghidra.program.model.lang import CompilerSpecID, LanguageID  # noqa: PLC0415

    try:
        lang = _get_language_service().getLanguage(LanguageID(language))
    except Exception as e:
        raise GhidraError(
            f"Unknown language: {language!r}. Use list_targets to see available languages.",
            error_type="InvalidArgument",
        ) from e
    if compiler_spec:
        try:
            lang.getCompilerSpecByID(CompilerSpecID(compiler_spec))
        except Exception as e:
            raise GhidraError(
                f"Unknown compiler spec: {compiler_spec!r} for language {language!r}",
                error_type="InvalidArgument",
            ) from e


def _get_language_service():
    """Get Ghidra's default language service."""

    try:
        from ghidra.app.plugin.core.analysis import AutoAnalysisManager  # noqa: PLC0415

        return AutoAnalysisManager.getLanguageService()
    except Exception:
        from ghidra.program.util import DefaultLanguageService  # noqa: PLC0415

        return DefaultLanguageService.getLanguageService()


def _terminate_handler(signum, frame):
    """SIGTERM — shut down immediately."""
    raise SystemExit(0)


# SIGTERM — hard shutdown
if hasattr(signal, "SIGTERM"):
    signal.signal(signal.SIGTERM, _terminate_handler)
