# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Block coverage from drcov logs (DynamoRIO, Frida, Pin and QEMU tracers).

The covered bytes are stored in the program: one AddressSetPropertyMap per label
(``coverage:<label>``), and each label's source in the "Coverage" options, so the
coverage is saved with the program and the read tools need no session state
(they may run on the read lane). Parsing is ``re_mcp_ghidra.drcov``; design.md
"Coverage import" has the base mapping and the measurements.

A block's address is the program's image base plus its offset in the module.
That holds when the program sits at its preferred base (or was rebased with
set_image_base): Ghidra places a PE at ImageBase + RVA and an ELF at image base +
(vaddr - lowest PT_LOAD vaddr), and drcov's module start is the lowest mapped
segment. ``base`` overrides it.
"""

from __future__ import annotations

import json
import os
from typing import Annotated, Literal

from fastmcp import FastMCP
from pydantic import BaseModel, Field

from re_mcp_ghidra import cancel
from re_mcp_ghidra.cancel import job_monitor
from re_mcp_ghidra.drcov import DrcovError, parse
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
    paginate,
    resolve_address,
    resolve_function,
)
from re_mcp_ghidra.session import session

_MAP_PREFIX = "coverage:"
_OPTIONS = "Coverage"
_COLOR_PROPERTY = "Color"
# One Info bookmark per function a label hit, in category "coverage:<label>".
_BOOKMARK_TYPE = "Info"
# Address lists in results stop here; the counts beside them are exact.
_SAMPLE = 50
# ELF lazy-binding stubs: Ghidra's PLT thunk covers only the first jmp, so the
# "push n; jmp PLT0" tail a first call runs is in no function, and is no missed code.
_PLT_BLOCKS = frozenset({".plt", ".plt.sec", ".plt.got", ".iplt"})
# More blocks than this starting inside an instruction means the base is wrong.
_MISALIGNED_WARN = 0.05


class ImportCoverageResult(BaseModel):
    label: str = Field(description="Name the coverage is stored under.")
    module: str = Field(description="Module of the log that was mapped (its path in the log).")
    blocks: int = Field(description="Unique blocks of that module in the log.")
    mapped: int = Field(description="Blocks inside the program's memory.")
    unmapped: int = Field(description="Blocks outside memory (wrong module or base).")
    inside_instruction: int = Field(
        description="Blocks starting inside an instruction, not on one: a wrong base when "
        "more than a few."
    )
    not_disassembled: list[str] = Field(
        description="Starts of executed blocks Ghidra has no instruction at (missed code; "
        "disassemble_at), first 50."
    )
    not_disassembled_count: int = Field(description="Count of such blocks.")
    outside_functions: list[str] = Field(
        description="Starts of executed instructions in no function (create_function), first 50."
    )
    outside_functions_count: int = Field(description="Count of such blocks.")
    plt_stubs: int = Field(
        description="Executed blocks in .plt sections outside a thunk (lazy binding), not "
        "counted as outside_functions."
    )
    functions_hit: int = Field(description="Functions with at least one covered instruction.")
    instructions_hit: int = Field(description="Covered instructions in this label after import.")
    colored: int = Field(description="Code units colored by this call.")
    bookmarked: int = Field(
        default=0, description="Functions bookmarked (category coverage:<label>) by this call."
    )
    other_modules: list[str] = Field(
        description="Module names in the log with blocks, for module= (first 50)."
    )
    warning: str = Field(default="", description="Set when the mapping looks wrong.")


class FunctionCoverage(BaseModel):
    address: str = Field(description="Function entry (hex).")
    name: str = Field(description="Function name.")
    blocks_hit: int = Field(description="Basic blocks with a covered instruction.")
    blocks: int = Field(description="Basic blocks in the function.")
    instructions_hit: int = Field(description="Covered instructions.")
    instructions: int = Field(description="Instructions in the function.")


class CoverageBlock(BaseModel):
    start: str = Field(description="Block start (hex).")
    end: str = Field(description="Block end, exclusive (hex).")
    hit: bool = Field(description="Whether any instruction of the block was covered.")


class OneSidedBranch(BaseModel):
    block: str = Field(description="Start of the covered block that branches (hex).")
    branch: str = Field(description="Its last instruction, 'address: text'.")
    taken: list[str] = Field(description="Successor blocks that ran (hex).")
    not_taken: list[str] = Field(description="Successor blocks that never ran (hex).")


class FunctionCoverageDetail(BaseModel):
    address: str = Field(description="Function entry (hex).")
    name: str = Field(description="Function name.")
    labels: list[str] = Field(description="Coverage labels read.")
    blocks_hit: int = Field(description="Basic blocks with a covered instruction.")
    instructions_hit: int = Field(description="Covered instructions.")
    instructions: int = Field(description="Instructions in the function.")
    blocks: list[CoverageBlock] = Field(description="Every basic block, in address order.")
    one_sided: list[OneSidedBranch] = Field(
        description="Covered branches with a successor that never ran: the untested paths."
    )


class CoverageLabel(BaseModel):
    label: str = Field(description="Coverage label.")
    source: str = Field(description="drcov file it was imported from (last import).")
    module: str = Field(description="Module mapped from the log.")
    imports: int = Field(description="Imports merged into the label.")


class ClearCoverageResult(BaseModel):
    cleared: list[str] = Field(description="Labels removed.")
    uncolored: int = Field(description="Code units whose color was removed.")
    unbookmarked: int = Field(default=0, description="Coverage bookmarks removed.")


def _labels(program) -> dict[str, dict]:
    opts = program.getOptions(_OPTIONS)
    out = {}
    for name in opts.getOptionNames():
        try:
            out[str(name)] = json.loads(str(opts.getString(name, "{}")))
        except ValueError:
            out[str(name)] = {}
    return out


def _covered(program, label: str):
    """The covered AddressSet of *label*, or of every label when it is empty."""
    from ghidra.program.model.address import AddressSet  # noqa: PLC0415

    labels = _labels(program)
    if label and label not in labels:
        known = ", ".join(sorted(labels)) or "none; import_coverage first"
        raise GhidraError(f"No coverage label {label!r} (labels: {known})", error_type="NotFound")
    if not labels:
        raise GhidraError(
            "No coverage in this program; import_coverage loads a drcov log",
            error_type="NotFound",
        )
    chosen = [label] if label else sorted(labels)
    covered = AddressSet()
    for name in chosen:
        pmap = program.getAddressSetPropertyMap(_MAP_PREFIX + name)
        if pmap is not None:
            covered.add(pmap.getAddressSet())
    return covered, chosen


def _count_instructions(listing, view) -> int:
    n = 0
    it = listing.getInstructions(view, True)
    while it.hasNext():
        it.next()
        n += 1
    return n


def _function_row(program, model, func, covered) -> FunctionCoverage:
    listing = program.getListing()
    body = func.getBody()
    blocks = hit = 0
    bit = model.getCodeBlocksContaining(body, job_monitor())
    while bit.hasNext():
        block = bit.next()
        blocks += 1
        if covered.intersects(block):
            hit += 1
    return FunctionCoverage(
        address=format_address(func.getEntryPoint().getOffset()),
        name=func.getName(),
        blocks_hit=hit,
        blocks=blocks,
        instructions_hit=_count_instructions(listing, body.intersect(covered)),
        instructions=_count_instructions(listing, body),
    )


def _bookmark_count(bm, category: str) -> int:
    n = 0
    it = bm.getBookmarksIterator(_BOOKMARK_TYPE)
    while it.hasNext():
        if str(it.next().getCategory()) == category:
            n += 1
    return n


def _rebookmark(program, name: str, covered) -> int:
    """Replace label *name*'s bookmarks: one per function *covered* touches."""
    from ghidra.program.model.block import BasicBlockModel  # noqa: PLC0415

    bm = program.getBookmarkManager()
    category = _MAP_PREFIX + name
    bm.removeBookmarks(_BOOKMARK_TYPE, category, job_monitor())
    model = BasicBlockModel(program)
    n = 0
    # Every function, not getFunctions(covered): that matches entry points only.
    for func in program.getFunctionManager().getFunctions(True):
        cancel.check()
        if func.isThunk() or not covered.intersects(func.getBody()):
            continue
        row = _function_row(program, model, func, covered)
        bm.setBookmark(
            func.getEntryPoint(),
            _BOOKMARK_TYPE,
            category,
            f"{name}: {row.blocks_hit}/{row.blocks} blocks, "
            f"{row.instructions_hit}/{row.instructions} instructions",
        )
        n += 1
    return n


def register(mcp: FastMCP) -> None:
    @mcp.tool(annotations=ANNO_MUTATE, tags={"analysis", "coverage"})
    @session.require_open
    def import_coverage(
        path: Annotated[
            str,
            Field(
                description="drcov log on the server's file system (DynamoRIO drcov, "
                "Lighthouse's Frida or Pin tracers). Example: '/tmp/drcov.ls.12345.0000.proc.log'"
            ),
        ],
        module: Annotated[
            str,
            Field(
                description="Module in the log to map: its file name or full path. Empty "
                "matches the program's name or executable path. Example: 'libcrypto.so.3'"
            ),
        ] = "",
        label: Annotated[
            str,
            Field(
                description="Name to store the coverage under; empty uses the log's file "
                "name. Importing into an existing label adds to it. Example: 'run-a'"
            ),
        ] = "",
        base: Annotated[
            str | None,
            Field(
                description="Address the module's first byte has in this program; null uses "
                "the image base. Example: '0x400000'"
            ),
        ] = None,
        color: Annotated[
            str,
            Field(
                description="Also color covered instructions (RRGGBB, as set_color); empty "
                "colors nothing. Example: '#A0E0A0'"
            ),
        ] = "",
        bookmarks: Annotated[
            bool,
            Field(
                description="Also bookmark each function the label hit (type Info, category "
                "coverage:<label>, its block and instruction counts), replacing the label's "
                "earlier bookmarks; list_bookmarks reads them. Example: true"
            ),
        ] = False,
    ) -> ImportCoverageResult:
        """Import a drcov block-coverage log into the program, in one undo step.

        Use after running the target under DynamoRIO (drrun -t drcov) or a Frida /
        Pin drcov tracer, to see which code ran. Maps the module's blocks onto the
        program, stores them under label (saved with the program), and reports
        blocks Ghidra has no instruction or function for. list_coverage and
        get_coverage read it; clear_coverage removes it. Returns {label, module,
        blocks, mapped, unmapped, inside_instruction, not_disassembled,
        outside_functions, functions_hit, instructions_hit, colored, bookmarked,
        other_modules, warning}.
        """
        program = session.program
        try:
            with open(path, "rb") as f:
                data = f.read()
        except OSError as e:
            raise GhidraError(f"Cannot read {path}: {e}", error_type="NotFound") from e
        try:
            log = parse(data)
        except DrcovError as e:
            raise GhidraError(f"{path}: {e}", error_type="InvalidArguments") from e

        groups = log.module_groups()
        used = {m for m, _, _ in log.blocks}
        with_blocks = sorted(
            {segs[0].name for segs in groups.values() if any(s.id in used for s in segs)}
        )
        if module:
            names = [module]
        else:
            exe = program.getExecutablePath() or ""
            names = [program.getName(), exe, os.path.basename(exe.replace("\\", "/"))]
        segs = log.find_module(names)
        if segs is None:
            raise GhidraError(
                f"No module {names[0]!r} in {path}; pass module= one of: "
                f"{', '.join(with_blocks[:_SAMPLE]) or '(no module has blocks)'}",
                error_type="NotFound",
            )

        start_addr = resolve_address(base) if base is not None else program.getImageBase()
        rgb = None
        if color:
            text = color.removeprefix("#")
            try:
                rgb = int(text, 16) if len(text) == 6 else None
            except ValueError:
                rgb = None
            if rgb is None:
                raise GhidraError(
                    f"color must be 6 hex digits, got {color!r}", error_type="InvalidArguments"
                )

        from ghidra.program.model.address import AddressSet  # noqa: PLC0415

        listing = program.getListing()
        memory = program.getMemory()
        fm = program.getFunctionManager()
        offsets = log.module_offsets(segs)
        covered = AddressSet()
        unmapped = inside = plt = 0
        not_dis: list[int] = []
        outside: list[int] = []
        for off, size in offsets:
            cancel.check()
            try:
                lo = start_addr.addNoWrap(off)
                hi = lo.addNoWrap(max(size, 1) - 1)
            except Exception:
                unmapped += 1
                continue
            if not memory.contains(lo):
                unmapped += 1
                continue
            insn = listing.getInstructionContaining(lo)
            if insn is None:
                not_dis.append(lo.getOffset())
            elif insn.getMinAddress() != lo:
                inside += 1
                continue
            elif fm.getFunctionContaining(lo) is None:
                if str(memory.getBlock(lo).getName()) in _PLT_BLOCKS:
                    plt += 1
                else:
                    outside.append(lo.getOffset())
            covered.add(lo, hi if memory.contains(hi) else lo)

        mapped = len(offsets) - unmapped
        warning = ""
        if offsets and mapped == 0:
            warning = (
                f"No block of {segs[0].name} falls in memory from base "
                f"{format_address(start_addr.getOffset())}: wrong module or base."
            )
        elif mapped and inside / mapped > _MISALIGNED_WARN:
            warning = (
                f"{inside} of {mapped} blocks start inside an instruction: the base "
                f"{format_address(start_addr.getOffset())} is likely wrong (pass base=)."
            )

        name = label or os.path.basename(path)
        colored = bookmarked = 0
        tx = program.startTransaction(f"Import coverage: {name}")
        ok = False
        try:
            pmap = program.getAddressSetPropertyMap(_MAP_PREFIX + name)
            if pmap is None:
                pmap = program.createAddressSetPropertyMap(_MAP_PREFIX + name)
            pmap.add(covered)
            meta = _labels(program).get(name, {})
            meta = {
                "source": path,
                "module": segs[0].path,
                "imports": int(meta.get("imports", 0)) + 1,
            }
            program.getOptions(_OPTIONS).setString(name, json.dumps(meta))
            if rgb is not None:
                cu = listing.getCodeUnits(covered, True)
                while cu.hasNext():
                    cu.next().setProperty(_COLOR_PROPERTY, rgb)
                    colored += 1
            total = pmap.getAddressSet()
            if bookmarks:
                bookmarked = _rebookmark(program, name, total)
            ok = True
        except Exception as e:
            raise GhidraError(f"Import coverage failed: {e}", error_type="UpdateFailed") from e
        finally:
            program.endTransaction(tx, ok)

        hit_funcs = set()
        it = listing.getInstructions(total, True)
        insns = 0
        while it.hasNext():
            ins = it.next()
            insns += 1
            func = fm.getFunctionContaining(ins.getMinAddress())
            if func is not None:
                hit_funcs.add(func.getEntryPoint().getOffset())

        return ImportCoverageResult(
            label=name,
            module=segs[0].path,
            blocks=len(offsets),
            mapped=mapped,
            unmapped=unmapped,
            inside_instruction=inside,
            not_disassembled=[format_address(a) for a in not_dis[:_SAMPLE]],
            not_disassembled_count=len(not_dis),
            outside_functions=[format_address(a) for a in outside[:_SAMPLE]],
            outside_functions_count=len(outside),
            plt_stubs=plt,
            functions_hit=len(hit_funcs),
            instructions_hit=insns,
            colored=colored,
            bookmarked=bookmarked,
            other_modules=[n for n in with_blocks if n != segs[0].name][:_SAMPLE],
            warning=warning,
        )

    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"analysis", "coverage"})
    @session.require_open
    def list_coverage(
        label: Annotated[
            str,
            Field(description="Coverage label to read; empty merges every label. Example: 'run-a'"),
        ] = "",
        state: Annotated[
            Literal["hit", "missed", "partial", "all"],
            Field(
                description="hit: any block ran; missed: none ran; partial: some but not all "
                "blocks ran; all: every function. Example: 'partial'"
            ),
        ] = "hit",
        filter_pattern: FilterPattern = "",
        offset: Offset = 0,
        limit: Limit = 100,
    ) -> dict:
        """List functions with their block and instruction coverage.

        Use after import_coverage to see which functions a run reached, which it
        missed, and which it entered without covering (state='partial', the ones
        worth a closer look with get_coverage). filter_pattern is a regex over the
        name. Returns {items: [{address, name, blocks_hit, blocks, instructions_hit,
        instructions}], total, offset, limit, has_more, labels}.
        """
        from ghidra.program.model.block import BasicBlockModel  # noqa: PLC0415

        program = session.program
        covered, chosen = _covered(program, label)
        pattern = compile_filter(filter_pattern)
        model = BasicBlockModel(program)
        rows = []
        for func in program.getFunctionManager().getFunctions(True):
            cancel.check()
            if func.isExternal() or func.isThunk():
                continue
            if pattern and not pattern.search(func.getName()):
                continue
            touched = covered.intersects(func.getBody())
            if state == "hit" and not touched:
                continue
            if state == "missed":
                if touched:
                    continue
            elif state == "partial" and not touched:
                continue
            row = _function_row(program, model, func, covered)
            if state == "partial" and row.blocks_hit >= row.blocks:
                continue
            rows.append(row.model_dump())
        return {**paginate(rows, offset, limit), "labels": chosen}

    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"analysis", "coverage"})
    @session.require_open
    def get_coverage(
        address: Address,
        label: Annotated[
            str,
            Field(description="Coverage label to read; empty merges every label. Example: 'run-a'"),
        ] = "",
    ) -> FunctionCoverageDetail:
        """Get one function's covered and uncovered blocks, and its one-sided branches.

        Use on a function list_coverage shows as partial: one_sided lists each
        covered conditional branch with a successor that never ran, so the input
        that reaches the untested path is the next thing to find. Returns
        {address, name, labels, blocks_hit, instructions_hit, instructions,
        blocks: [{start, end, hit}], one_sided: [{block, branch, taken, not_taken}]}.
        """
        from ghidra.program.model.block import BasicBlockModel  # noqa: PLC0415

        program = session.program
        func = resolve_function(address)
        covered, chosen = _covered(program, label)
        listing = program.getListing()
        model = BasicBlockModel(program)
        body = func.getBody()
        blocks: list[CoverageBlock] = []
        one_sided: list[OneSidedBranch] = []
        bit = model.getCodeBlocksContaining(body, job_monitor())
        while bit.hasNext():
            block = bit.next()
            hit = bool(covered.intersects(block))
            start = block.getMinAddress()
            blocks.append(
                CoverageBlock(
                    start=format_address(start.getOffset()),
                    end=format_address(block.getMaxAddress().getOffset() + 1),
                    hit=hit,
                )
            )
            if not hit:
                continue
            taken: list[str] = []
            not_taken: list[str] = []
            dit = block.getDestinations(job_monitor())
            while dit.hasNext():
                ref = dit.next()
                if ref.getFlowType().isCall():
                    continue
                dest = ref.getDestinationBlock()
                if dest is None or not body.contains(dest.getMinAddress()):
                    continue
                key = format_address(dest.getMinAddress().getOffset())
                (taken if covered.intersects(dest) else not_taken).append(key)
            if taken and not_taken:
                last = listing.getInstructionContaining(block.getMaxAddress())
                text = (
                    f"{format_address(last.getMinAddress().getOffset())}: {last}"
                    if last is not None
                    else ""
                )
                one_sided.append(
                    OneSidedBranch(
                        block=format_address(start.getOffset()),
                        branch=text,
                        taken=sorted(set(taken)),
                        not_taken=sorted(set(not_taken)),
                    )
                )
        blocks.sort(key=lambda b: int(b.start, 16))
        one_sided.sort(key=lambda b: int(b.block, 16))
        return FunctionCoverageDetail(
            address=format_address(func.getEntryPoint().getOffset()),
            name=func.getName(),
            labels=chosen,
            blocks_hit=sum(1 for b in blocks if b.hit),
            instructions_hit=_count_instructions(listing, body.intersect(covered)),
            instructions=_count_instructions(listing, body),
            blocks=blocks,
            one_sided=one_sided,
        )

    @mcp.tool(annotations=ANNO_READ_ONLY, tags={"analysis", "coverage"})
    @session.require_open
    def list_coverage_labels() -> dict:
        """List the coverage labels stored in the program, with where each came from.

        Returns {items: [{label, source, module, imports}]}: every label, one row
        each (one per import_coverage label, so a handful); empty when nothing was
        imported.
        """
        labels = _labels(session.program)
        return {
            "items": [
                CoverageLabel(
                    label=k,
                    source=str(v.get("source", "")),
                    module=str(v.get("module", "")),
                    imports=int(v.get("imports", 0)),
                ).model_dump()
                for k, v in sorted(labels.items())
            ]
        }

    @mcp.tool(annotations=ANNO_DESTRUCTIVE, tags={"analysis", "coverage"})
    @session.require_open
    def clear_coverage(
        label: Annotated[
            str,
            Field(description="Label to remove; empty removes every label. Example: 'run-a'"),
        ] = "",
        uncolor: Annotated[
            bool,
            Field(
                description="Also remove the color from the code units the label covers. "
                "Example: true"
            ),
        ] = False,
    ) -> ClearCoverageResult:
        """Remove imported coverage (one label or all), in one undo step.

        The labels' bookmarks (import_coverage bookmarks=true) go with them.
        Returns {cleared, uncolored, unbookmarked}.
        """
        program = session.program
        covered, chosen = _covered(program, label)
        listing = program.getListing()
        bm = program.getBookmarkManager()
        uncolored = unbookmarked = 0
        tx = program.startTransaction("Clear coverage")
        ok = False
        try:
            opts = program.getOptions(_OPTIONS)
            for name in chosen:
                program.deleteAddressSetPropertyMap(_MAP_PREFIX + name)
                opts.removeOption(name)
                unbookmarked += _bookmark_count(bm, _MAP_PREFIX + name)
                bm.removeBookmarks(_BOOKMARK_TYPE, _MAP_PREFIX + name, job_monitor())
            if uncolor:
                cu = listing.getCodeUnits(covered, True)
                while cu.hasNext():
                    unit = cu.next()
                    if unit.hasProperty(_COLOR_PROPERTY):
                        unit.removeProperty(_COLOR_PROPERTY)
                        uncolored += 1
            ok = True
        except Exception as e:
            raise GhidraError(f"Clear coverage failed: {e}", error_type="UpdateFailed") from e
        finally:
            program.endTransaction(tx, ok)
        return ClearCoverageResult(cleared=chosen, uncolored=uncolored, unbookmarked=unbookmarked)
