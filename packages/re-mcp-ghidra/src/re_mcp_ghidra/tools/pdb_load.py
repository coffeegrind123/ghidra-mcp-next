# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Load a PDB into the open program: types, symbols, function signatures.

Follows Ghidra's own "Load PDB File" action (pdb.LoadPdbTask, new parser):
PdbUniversalAnalyzer.doAnalysis applies data types and main symbols and queues
the function-internals and reporting commands on the analysis manager, then the
entry-point and Microsoft demangler analyzers are queued once; draining the
manager runs all of it. Works on an analyzed program too (unlike the analyzer,
which runs only during auto-analysis and skips a program whose PDB is loaded).

doAnalysis needs an active analysis session (DefaultPdbApplicator reads
TransientProgramProperties with ANALYSIS_SESSION scope: "No active analysis
session" otherwise), and headless AutoAnalysisManager.scheduleWorker runs its
callback with no session. So doAnalysis runs from a one-shot Python Analyzer
inside startAnalysis. Not PdbUniversalAnalyzer itself: outside developer mode
it ignores the Control option, so it always applies everything.

Finding the PDB: an explicit path; else the PDB the program names (CodeView
record), beside the binary; else, only when symbol_server is given, Ghidra's
SymbolServerService over that URL with a local store (GHIDRA_MCP_SYMBOL_CACHE,
default ~/.cache/ghidra-mcp-next/symbols). The PDB's GUID and age are checked
against the program; a mismatch is refused unless allow_mismatch.

The whole load is one transaction: one undo step, rolled back on failure.
"""

from __future__ import annotations

import os
import time
from typing import Annotated, Literal

from fastmcp import FastMCP
from pydantic import BaseModel, Field

from re_mcp_ghidra.exceptions import GhidraError
from re_mcp_ghidra.programmable import UNDO_PREFIX
from re_mcp_ghidra.session import analysis_monitor, session, timed_out

SYMBOL_CACHE_ENV = "GHIDRA_MCP_SYMBOL_CACHE"
_DEFAULT_SYMBOL_CACHE = os.path.join("~", ".cache", "ghidra-mcp-next", "symbols")
_STORE_INDEX_LEVEL = 1  # two-tier store layout, as Ghidra creates by default
_MAX_LOG_LINES = 50

Control = Literal["all", "data_types_only", "public_symbols_only"]

# Writes the program (in its own transaction) and may download; not idempotent.
ANNO_LOAD = {
    "readOnlyHint": False,
    "destructiveHint": False,
    "idempotentHint": False,
    "openWorldHint": True,
}


def _symbolserver(name: str):
    """A class from Ghidra's top-level ``pdb`` package, which Python's own pdb shadows."""
    import jpype  # noqa: PLC0415

    return jpype.JClass("pdb.symbolserver." + name)


class PdbIdentity(BaseModel):
    name: str = Field(description="PDB file name.")
    guid: str = Field(description="GUID (or signature for old PDBs).")
    age: int = Field(description="Age.")


class LoadPdbResult(BaseModel):
    pdb: str = Field(description="PDB file loaded.")
    found_by: str = Field(description="path, beside_binary or symbol_server.")
    program_expects: PdbIdentity | None = Field(
        description="The PDB the program names; null when it names none."
    )
    pdb_identity: PdbIdentity = Field(description="The loaded PDB's own name, GUID and age.")
    exact_match: bool = Field(description="GUID and age match the program's.")
    functions_before: int = Field(description="Function count before.")
    functions_after: int = Field(description="Function count after.")
    named_functions_after: int = Field(description="Functions not named FUN_... after.")
    data_types_added: int = Field(description="Data types added to the program.")
    completed: bool = Field(description="False when timeout_s stopped the follow-up analysis.")
    seconds: float = Field(description="Time taken.")
    messages: list[str] = Field(description="Ghidra's PDB messages (first 50 lines).")


def _identity(info) -> PdbIdentity:
    ident = info.getIdentifiers()
    guid = ident.getGuid()
    shown = str(guid) if guid is not None else f"{ident.getSignature():08X}"
    return PdbIdentity(name=str(info.getName()), guid=shown, age=int(ident.getAge()))


def _program_info(program):
    return _symbolserver("SymbolFileInfo").fromProgramInfo(program)


def _beside_binary(program, expected) -> str | None:
    exe = program.getExecutablePath()
    if not exe or expected is None:
        return None
    candidate = os.path.join(os.path.dirname(str(exe)), str(expected.getName()))
    return candidate if os.path.isfile(candidate) else None


def _from_symbol_server(url: str, expected, monitor) -> str:
    from java.io import File  # noqa: PLC0415
    from java.util import List  # noqa: PLC0415

    find_option = _symbolserver("FindOption")
    local_store = _symbolserver("LocalSymbolStore")

    if expected is None:
        raise GhidraError(
            "The program names no PDB (no CodeView debug record): give pdb_path.", "NotFound"
        )
    cache = os.path.expanduser(os.environ.get(SYMBOL_CACHE_ENV) or _DEFAULT_SYMBOL_CACHE)
    root = File(cache)
    if not os.path.isdir(os.path.join(cache, "000admin")):
        os.makedirs(cache, exist_ok=True)
        local_store.create(root, _STORE_INDEX_LEVEL)
    service = _symbolserver("SymbolServerService")(
        local_store(root), List.of(_symbolserver("HttpSymbolServer").createTrusted(url))
    )
    found = service.find(expected, find_option.of(find_option.ONLY_FIRST_RESULT), monitor)
    if found.isEmpty():
        raise GhidraError(
            f"{url} has no {expected.getName()} with GUID/age {expected.getUniqifierString()}.",
            error_type="NotFound",
        )
    return str(service.getSymbolFile(found.get(0), monitor).getAbsolutePath())


def _control(control: str):
    from ghidra.app.util.pdb.pdbapplicator import PdbApplicatorControl  # noqa: PLC0415

    return {
        "all": PdbApplicatorControl.ALL,
        "data_types_only": PdbApplicatorControl.DATA_TYPES_ONLY,
        "public_symbols_only": PdbApplicatorControl.PUBLIC_SYMBOLS_ONLY,
    }[control]


def _schedule_follow_up(program, mgr, control: str) -> None:
    """LoadPdbTask.scheduleAdditionalAnalysis: entry points and demangling, once."""
    from ghidra.app.plugin.core.analysis import MicrosoftDemanglerAnalyzer  # noqa: PLC0415
    from ghidra.app.plugin.core.disassembler import EntryPointAnalyzer  # noqa: PLC0415
    from ghidra.program.model.listing import Program  # noqa: PLC0415

    options = program.getOptions(Program.ANALYSIS_PROPERTIES)
    everything = program.getMemory()
    if control == "all" and options.getBoolean(EntryPointAnalyzer.NAME, False):
        mgr.scheduleOneTimeAnalysis(EntryPointAnalyzer(), everything)
    if control != "data_types_only" and options.getBoolean(MicrosoftDemanglerAnalyzer.NAME, False):
        mgr.scheduleOneTimeAnalysis(MicrosoftDemanglerAnalyzer(), everything)


def _one_shot_loader(pdb_file, reader_options, applicator_options, log, control: str):
    """An Analyzer whose single run applies the PDB; outcome lands in .state."""
    from ghidra.app.plugin.core.analysis import (  # noqa: PLC0415
        AutoAnalysisManager,
        PdbUniversalAnalyzer,
    )
    from ghidra.app.services import AnalysisPriority, Analyzer, AnalyzerType  # noqa: PLC0415
    from jpype import JImplements, JOverride  # noqa: PLC0415

    @JImplements(Analyzer)
    class PdbLoader:
        def __init__(self) -> None:
            self.state: dict = {"ran": False, "ok": False, "error": None}

        @JOverride
        def getName(self):
            return "MCP load_pdb"

        @JOverride
        def getAnalysisType(self):
            return AnalyzerType.BYTE_ANALYZER

        @JOverride
        def getDefaultEnablement(self, program):
            return False

        @JOverride
        def supportsOneTimeAnalysis(self):
            return True

        @JOverride
        def getDescription(self):
            return "Apply a PDB file (load_pdb)"

        @JOverride
        def getPriority(self):
            return AnalysisPriority.FORMAT_ANALYSIS.after()

        @JOverride
        def canAnalyze(self, program):
            return True

        @JOverride
        def added(self, program, address_set, monitor, analysis_log):
            self.state["ran"] = True
            try:
                self.state["ok"] = bool(
                    PdbUniversalAnalyzer.doAnalysis(
                        program, pdb_file, reader_options, applicator_options, log, monitor
                    )
                )
                if self.state["ok"]:
                    mgr = AutoAnalysisManager.getAnalysisManager(program)
                    _schedule_follow_up(program, mgr, control)
            except Exception as e:  # reported by the tool, which rolls back
                self.state["error"] = e
            return self.state["ok"]

        @JOverride
        def removed(self, program, address_set, monitor, analysis_log):
            return False

        @JOverride
        def registerOptions(self, options, program):
            pass

        @JOverride
        def optionsChanged(self, options, program):
            pass

        @JOverride
        def analysisEnded(self, program):
            pass

        @JOverride
        def isPrototype(self):
            return False

    return PdbLoader()


def _named_functions(program) -> int:
    from ghidra.program.model.symbol import SourceType  # noqa: PLC0415

    return sum(
        1
        for f in program.getFunctionManager().getFunctions(True)
        if f.getSymbol().getSource() != SourceType.DEFAULT
    )


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations=ANNO_LOAD, tags={"analysis", "symbols", "types"})
    @session.require_open
    def load_pdb(
        pdb_path: Annotated[
            str,
            Field(
                description=(
                    "The .pdb file; empty looks for the PDB the program names, beside the "
                    "binary, then on symbol_server if given. Example: "
                    '"/work/fw/server.pdb"'
                )
            ),
        ] = "",
        symbol_server: Annotated[
            str,
            Field(
                description=(
                    "Download the matching PDB from this symbol server when it is not "
                    "found locally (network access; off when empty). Cached under "
                    "GHIDRA_MCP_SYMBOL_CACHE. Example: "
                    '"https://msdl.microsoft.com/download/symbols"'
                )
            ),
        ] = "",
        control: Annotated[
            Control,
            Field(
                description=(
                    "all: types, symbols, functions, locals. data_types_only: types. "
                    'public_symbols_only: names from the public symbol stream. Example: "all"'
                )
            ),
        ] = "all",
        allow_mismatch: Annotated[
            bool,
            Field(
                description=(
                    "Load a PDB whose GUID/age differ from the program's (another build: "
                    "addresses may be wrong). Example: false"
                )
            ),
        ] = False,
        timeout_s: Annotated[
            float,
            Field(
                description=(
                    "Stop the follow-up analysis after this many seconds (0: no limit); "
                    "what was applied is kept. Example: 600"
                ),
                ge=0,
            ),
        ] = 0,
    ) -> LoadPdbResult:
        """Load a Windows PDB: apply its types, symbol names and function signatures.

        Use on a PE program after open_database (before or after auto-analysis) when
        you have its .pdb, or to fetch it from a symbol server. The PDB must match the
        program's CodeView GUID and age unless allow_mismatch. One undo step. Returns
        pdb, found_by, program_expects and pdb_identity {name, guid, age},
        exact_match, functions_before/after, named_functions_after,
        data_types_added, completed, seconds and messages.
        """
        from ghidra.app.plugin.core.analysis import AutoAnalysisManager  # noqa: PLC0415
        from ghidra.app.util.bin.format.pdb2.pdbreader import PdbReaderOptions  # noqa: PLC0415
        from ghidra.app.util.importer import MessageLog  # noqa: PLC0415
        from ghidra.app.util.pdb.pdbapplicator import PdbApplicatorOptions  # noqa: PLC0415
        from java.io import File  # noqa: PLC0415

        program = session.program
        start = time.monotonic()
        monitor = analysis_monitor(timeout_s)
        expected = _program_info(program)

        if pdb_path:
            path = os.path.abspath(os.path.expanduser(pdb_path))
            if not os.path.isfile(path):
                raise GhidraError(f"No such file: {path}", error_type="NotFound")
            found_by = "path"
        elif beside := _beside_binary(program, expected):
            path, found_by = beside, "beside_binary"
        elif symbol_server:
            path, found_by = _from_symbol_server(symbol_server, expected, monitor), "symbol_server"
        else:
            wanted = f" ({expected.getName()})" if expected is not None else ""
            raise GhidraError(
                f"No PDB{wanted} beside the binary: give pdb_path, or symbol_server to "
                "download it.",
                error_type="NotFound",
            )

        info = _symbolserver("SymbolFileInfo").fromFile(File(path), monitor)
        if info is None:
            raise GhidraError(f"{path} is not a PDB file Ghidra can read.", "InvalidArgument")
        exact = expected is not None and bool(expected.isExactMatch(info))
        if not exact and not allow_mismatch:
            want = _identity(expected).model_dump() if expected is not None else "none"
            raise GhidraError(
                f"{path} is {_identity(info).model_dump()}, the program expects {want}; "
                "pass allow_mismatch=true to load it anyway.",
                error_type="PdbMismatch",
            )

        fm = program.getFunctionManager()
        functions_before = fm.getFunctionCount()
        types_before = program.getDataTypeManager().getDataTypeCount(True)
        log = MessageLog()
        applicator_options = PdbApplicatorOptions()
        applicator_options.setProcessingControl(_control(control))

        tx = program.startTransaction(UNDO_PREFIX + "load_pdb")
        ok = False
        try:
            mgr = AutoAnalysisManager.getAnalysisManager(program)
            mgr.initializeOptions()
            loader = _one_shot_loader(
                File(path), PdbReaderOptions(), applicator_options, log, control
            )
            mgr.scheduleOneTimeAnalysis(loader, program.getMemory())
            mgr.startAnalysis(monitor, True)
            hit = timed_out(monitor)
            state = loader.state
            if state["error"] is not None or not state["ok"]:
                reason = state["error"] or str(log).strip() or "no reason given"
                if not state["ran"]:
                    reason = "the analysis manager never ran the load"
                raise GhidraError(f"Ghidra could not apply {path}: {reason}", "PdbFailed")
            if hit or monitor.isCancelled():
                mgr.cancelQueuedTasks()
            ok = True
        finally:
            program.endTransaction(tx, ok)

        lines = [line for line in str(log).splitlines() if line.strip()]
        return LoadPdbResult(
            pdb=path,
            found_by=found_by,
            program_expects=_identity(expected) if expected is not None else None,
            pdb_identity=_identity(info),
            exact_match=exact,
            functions_before=functions_before,
            functions_after=fm.getFunctionCount(),
            named_functions_after=_named_functions(program),
            data_types_added=program.getDataTypeManager().getDataTypeCount(True) - types_before,
            completed=not hit,
            seconds=round(time.monotonic() - start, 2),
            messages=lines[:_MAX_LOG_LINES],
        )
