# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Auto-analysis analyzers and the program's other options.

Analyzer settings live in the program's "Analyzers" options, so changes are
saved with the database. Options are named "<analyzer>" (enabled flag) and
"<analyzer>.<option>" (its settings). get_program_options / set_program_option
reach every option group (Decompiler, Disassembler, Program Information, ...);
idea from bethington/ghidra-mcp's get_program_options, implemented from Ghidra's API.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal

from fastmcp import FastMCP
from pydantic import BaseModel, Field

from re_mcp_ghidra.exceptions import GhidraError
from re_mcp_ghidra.helpers import (
    ANNO_MUTATE,
    ANNO_READ_ONLY,
    FilterPattern,
    Limit,
    Offset,
    compile_filter,
    paginate,
)
from re_mcp_ghidra.session import session


class AnalyzerOption(BaseModel):
    name: str = Field(description="Option name, without the analyzer prefix.")
    type: str = Field(description="Ghidra option type, e.g. BOOLEAN_TYPE, INT_TYPE.")
    value: Any = Field(description="Current value.")
    default: Any = Field(description="Default value.")
    description: str = Field(description="What the option does.")


class AnalyzerInfo(BaseModel):
    name: str = Field(description="Analyzer name, as configure_analyzer takes it.")
    enabled: bool = Field(description="Runs during auto-analysis.")
    default_enabled: bool = Field(description="Enabled by default for this program.")
    type: str = Field(description="What triggers it, e.g. FUNCTION_ANALYZER.")
    priority: str = Field(description="Ordering priority.")
    one_time_supported: bool = Field(description="Can run alone via run_auto_analysis.")
    description: str = Field(description="What it does.")
    options: list[AnalyzerOption] = Field(description="Its settings.")
    warnings: list[str] = Field(
        default_factory=list,
        description="Measured problems with running this analyzer on this program.",
    )


class ProgramOption(BaseModel):
    name: str = Field(description="Option name, as set_program_option takes it.")
    type: str = Field(description="Ghidra option type, e.g. BOOLEAN_TYPE, STRING_TYPE.")
    value: Any = Field(description="Current value.")
    default: Any = Field(description="Default value.")
    description: str = Field(description="What the option does.")
    choices: list[str] = Field(
        default_factory=list, description="Accepted values, when the option has a fixed set."
    )


class OptionGroup(BaseModel):
    group: str = Field(description="Group name, as get_program_options takes it.")
    count: int = Field(description="Options in the group.")


class AnalyzerList(BaseModel):
    items: list[AnalyzerInfo] = Field(description="Analyzers, by name.")
    total: int = Field(description="Number listed.")


def manager():
    from ghidra.app.plugin.core.analysis import AutoAnalysisManager  # noqa: PLC0415

    mgr = AutoAnalysisManager.getAnalysisManager(session.program)
    if not list(_options().getOptionNames()):
        mgr.registerAnalyzerOptions()
    return mgr


def _options():
    from ghidra.program.model.listing import Program  # noqa: PLC0415

    return session.program.getOptions(Program.ANALYSIS_PROPERTIES)


def _plain(value: Any, kind: str) -> Any:
    """A Java option value as a JSON value, by its declared option type.

    JPype's boxed Boolean subclasses int, so a type check on the Python value
    would turn false into 0; the option type decides instead.
    """
    if value is None:
        return None
    if kind == "BOOLEAN_TYPE":
        return str(value).lower() in ("true", "1")
    if kind in ("INT_TYPE", "LONG_TYPE"):
        return int(value)
    if kind in ("DOUBLE_TYPE", "FLOAT_TYPE"):
        return float(value)
    return str(value)


# The decompiler's calling-convention model for functions without one; a string
# option whose accepted values are the compiler spec's calling conventions.
DECOMPILER_GROUP = "Decompiler"
EVAL_MODEL = "Prototype Evaluation"

PARAM_ID = "Decompiler Parameter ID"

# Measured on Ghidra 12.2 with stock pyghidra (no ghidra-mcp-next code), stripped
# x86-64 libsqlite3 3.46.1 against its DWARF: the whole-program pass commits every
# argument register (RDI..R9 plus XMM0..7) to 1,378 of 2,765 functions, and the bad
# prototypes spread to callers bottom-up. The same command on one function alone was
# right. Ghidra enables the analyzer by default only for small PE files.
PARAM_ID_ELF_WARNING = (
    "Decompiler Parameter ID over a whole ELF program is known to commit wrong "
    "prototypes: on an x86-64 ELF (Ghidra 12.2) it gave 1,378 of 2,765 functions 14 or "
    "more parameters (every argument register), and call sites with the right argument "
    "count fell from 84% to 37%. Without it, decompile_function infers parameter counts "
    "itself (90% right on the same binary). undo reverts a run."
)


def analyzer_warnings(name: str, program) -> list[str]:
    """Measured problems with running *name* over *program* (design.md "Decompiler Parameter ID")."""
    from ghidra.app.util.opinion import ElfLoader  # noqa: PLC0415

    if name == PARAM_ID and program.getExecutableFormat() == ElfLoader.ELF_NAME:
        return [PARAM_ID_ELF_WARNING]
    return []


def analyzer_info(name: str) -> AnalyzerInfo:
    mgr = manager()
    analyzer = mgr.getAnalyzer(name)
    if analyzer is None:
        raise GhidraError(
            f"No analyzer {name!r}. list_analyzers shows them.", error_type="NotFound"
        )
    opts = _options()
    prefix = name + "."
    sub = []
    for raw in opts.getOptionNames():
        opt = str(raw)
        if not opt.startswith(prefix):
            continue
        kind = str(opts.getType(opt))
        sub.append(
            AnalyzerOption(
                name=opt[len(prefix) :],
                type=kind,
                value=_plain(opts.getObject(opt, None), kind),
                default=_plain(opts.getDefaultValue(opt), kind),
                description=str(opts.getDescription(opt) or ""),
            )
        )
    default = bool(analyzer.getDefaultEnablement(session.program))
    return AnalyzerInfo(
        name=name,
        enabled=bool(opts.getBoolean(name, default)),
        default_enabled=default,
        type=str(analyzer.getAnalysisType()),
        priority=str(analyzer.getPriority()),
        one_time_supported=bool(analyzer.supportsOneTimeAnalysis()),
        description=str(analyzer.getDescription() or ""),
        options=sorted(sub, key=lambda o: o.name),
        warnings=analyzer_warnings(name, session.program),
    )


def analyzer_names() -> list[str]:
    mgr = manager()
    names = []
    for raw in _options().getOptionNames():
        opt = str(raw)
        if "." not in opt and mgr.getAnalyzer(opt) is not None:
            names.append(opt)
    return sorted(names)


def _register_lazy_options(program) -> None:
    """Make the Disassembler group visible.

    Its three options are not registered: the disassembler reads them with a
    default, which adds them in memory only, so after later edits the group drops
    out of getOptionsNames() (measured on 12.2). Ghidra's own accessors read them
    the same way and bring the group back.
    """
    from ghidra.program.disassemble import Disassembler  # noqa: PLC0415

    Disassembler.isMarkBadDisassemblyOptionEnabled(program)
    Disassembler.isMarkUnimplementedPcodeOptionEnabled(program)
    Disassembler.isRestrictToExecuteMemory(program)


def _option_group(group: str):
    _register_lazy_options(session.program)
    names = sorted(str(n) for n in session.program.getOptionsNames())
    if group not in names:
        raise GhidraError(
            f"No option group {group!r} (has: {', '.join(names)}).", error_type="NotFound"
        )
    return session.program.getOptions(group)


def _choices(group: str, name: str, opts) -> list[str]:
    if group == DECOMPILER_GROUP and name == EVAL_MODEL:
        spec = session.program.getCompilerSpec()
        return [str(m.getName()) for m in spec.getCallingConventions()]
    if str(opts.getType(name)) == "ENUM_TYPE":
        current = opts.getObject(name, None)
        if current is not None:
            return [str(c.name()) for c in current.getDeclaringClass().getEnumConstants()]
    return []


def _program_option(group: str, name: str, opts) -> ProgramOption:
    kind = str(opts.getType(name))
    return ProgramOption(
        name=name,
        type=kind,
        value=_plain(opts.getObject(name, None), kind),
        default=_plain(opts.getDefaultValue(name), kind),
        description=str(opts.getDescription(name) or ""),
        choices=_choices(group, name, opts),
    )


def _set_option(opts, full: str, value: Any) -> None:
    kind = str(opts.getType(full))
    try:
        if kind == "BOOLEAN_TYPE":
            opts.setBoolean(full, bool(value))
        elif kind == "INT_TYPE":
            opts.setInt(full, int(value))
        elif kind == "LONG_TYPE":
            opts.setLong(full, int(value))
        elif kind == "DOUBLE_TYPE":
            opts.setDouble(full, float(value))
        elif kind == "FLOAT_TYPE":
            opts.setFloat(full, float(value))
        elif kind == "STRING_TYPE":
            opts.setString(full, str(value))
        elif kind == "ENUM_TYPE":
            current = opts.getObject(full, None)
            opts.setEnum(full, type(current).valueOf(str(value)))
        else:
            raise GhidraError(
                f"Option {full} has type {kind}, which this tool cannot set.",
                error_type="InvalidArgument",
            )
    except GhidraError:
        raise
    except Exception as exc:
        raise GhidraError(
            f"Cannot set {full} to {value!r}: {exc}", error_type="InvalidArgument"
        ) from exc


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"analysis"})
    @session.require_open
    def list_analyzers(filter_pattern: FilterPattern = "") -> AnalyzerList:
        """List the program's auto-analysis analyzers with their settings.

        Use before configure_analyzer, or to pick analyzers for
        run_auto_analysis(analyzers=[...]). Returns {items: [{name, enabled,
        default_enabled, type, priority, one_time_supported, description,
        options: [{name, type, value, default, description}]}], total}.
        """
        filt = compile_filter(filter_pattern)
        items = [analyzer_info(n) for n in analyzer_names() if not filt or filt.search(n)]
        return AnalyzerList(items=items, total=len(items))

    @mcp.tool(annotations=ANNO_MUTATE, tags={"analysis"})
    @session.require_open
    def configure_analyzer(
        name: Annotated[
            str, Field(description='Analyzer name from list_analyzers. Example: "Stack"')
        ],
        enabled: Annotated[
            Literal["unchanged", "on", "off"],
            Field(description='Turn it on or off for auto-analysis. Example: "off"'),
        ] = "unchanged",
        options: Annotated[
            dict[str, Any],
            Field(
                description=(
                    "Settings to change, by option name without the analyzer prefix. "
                    'Example: {"Create Local Variables": false}'
                )
            ),
        ] = {},  # noqa: B006 -- pydantic copies the default; never mutated
    ) -> AnalyzerInfo:
        """Turn an analyzer on or off and change its settings.

        Use to stop a slow or harmful analyzer, or tune one, before
        run_auto_analysis. Saved with the database. Fails with NotFound for an
        unknown analyzer or option. Returns the analyzer's updated record (as
        list_analyzers), with warnings for measured problems (e.g. Decompiler
        Parameter ID on ELF).
        """
        info = analyzer_info(name)
        opts = _options()
        if enabled != "unchanged":
            opts.setBoolean(name, enabled == "on")
        known = {o.name for o in info.options}
        for key, value in options.items():
            if key not in known:
                raise GhidraError(
                    f"{name} has no option {key!r} (has: {', '.join(sorted(known))}).",
                    error_type="NotFound",
                )
            _set_option(opts, f"{name}.{key}", value)
        manager().initializeOptions()
        return analyzer_info(name)

    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"analysis"})
    @session.require_open
    def get_program_options(
        group: Annotated[
            str,
            Field(
                description=(
                    'Option group to list; empty lists only the groups. Example: "Decompiler"'
                )
            ),
        ] = "",
        filter_pattern: FilterPattern = "",
        offset: Offset = 0,
        limit: Limit = 100,
    ) -> dict:
        """List the program's option groups, or the options of one group.

        Use to read settings stored in the program: the decompiler's Prototype
        Evaluation model, disassembler flags, Program Information (compiler,
        executable hashes, creation details). For analyzers list_analyzers is the
        better view. Returns {groups: [{group, count}]} and, for a group, a page
        (items, total, offset, limit, has_more) of {name, type, value, default,
        description, choices}.
        """
        program = session.program
        _register_lazy_options(program)
        groups = [
            OptionGroup(group=str(g), count=len(program.getOptions(g).getOptionNames()))
            for g in sorted(str(n) for n in program.getOptionsNames())
        ]
        out: dict[str, Any] = {"groups": [g.model_dump() for g in groups]}
        if not group:
            return out
        opts = _option_group(group)
        filt = compile_filter(filter_pattern)
        names = sorted(str(n) for n in opts.getOptionNames())
        items = [
            _program_option(group, n, opts).model_dump()
            for n in names
            if not filt or filt.search(n)
        ]
        return {**out, **paginate(items, offset, limit)}

    @mcp.tool(annotations=ANNO_MUTATE, tags={"analysis"})
    @session.require_open
    def set_program_option(
        group: Annotated[
            str, Field(description='Option group from get_program_options. Example: "Decompiler"')
        ],
        name: Annotated[
            str,
            Field(description='Option name within the group. Example: "Prototype Evaluation"'),
        ],
        value: Annotated[
            bool | int | float | str,
            Field(
                description=(
                    "New value, of the option's type; an enum or choice option takes the "
                    'name of one of its choices. Example: "__stdcall"'
                )
            ),
        ],
    ) -> dict:
        """Change one option stored in the program; saved with the database.

        Use for settings no other tool covers, such as the decompiler's Prototype
        Evaluation model (the calling convention assumed for functions without one,
        used by decompile_function from the next call). For analyzers use
        configure_analyzer. Fails with NotFound for an unknown group or option and
        InvalidArgument for a value outside its choices. Returns {group, name, old,
        new}.
        """
        opts = _option_group(group)
        names = {str(n) for n in opts.getOptionNames()}
        if name not in names:
            raise GhidraError(
                f"Group {group!r} has no option {name!r}. get_program_options lists them.",
                error_type="NotFound",
            )
        before = _program_option(group, name, opts)
        if before.choices and str(value) not in before.choices:
            raise GhidraError(
                f"{group}.{name} takes one of {', '.join(before.choices)}; "
                f"got {value!r} (now {before.value!r}).",
                error_type="InvalidArgument",
            )
        _set_option(opts, name, value)
        after = _program_option(group, name, opts)
        return {"group": group, "name": name, "old": before.value, "new": after.value}
