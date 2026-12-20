# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Calls and tail calls through GOT slots (repair_got_flow). Bootstrap-safe.

Code built without a PLT (Rust's default on Linux, C with ``-fno-plt``) calls even
its own functions through a GOT slot: ``call [slot]`` / ``jmp [slot]`` on x86-64,
``adrp; ldr x16, [x16, #off]; blr / br x16`` on AArch64. Ghidra's decompiler
resolves such a computed call's target only after it has followed the flow, so:

- a call to a noreturn function through a slot falls through into whatever
  follows, usually the next function;
- a tail jump through a slot is read as a one-entry switch and the callee's
  code is spliced into the caller.

Either can end in "Bad instruction count exceeded" or in C with another
function's code in it. design.md "GOT calls and tail calls" has the measurements.
This module decides what to do with one site; the Ghidra side reads the sites
and applies the decisions.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class Kind(StrEnum):
    CALL = "call"
    JUMP = "jump"


class Target(StrEnum):
    """What a slot's value points at."""

    FUNCTION = "function"
    NORETURN = "noreturn"  # a function entry, marked noreturn
    CODE_IN_FUNCTION = "code_in_function"  # an instruction start inside another body
    CODE_NO_FUNCTION = "code_no_function"  # an instruction start in no function
    NOT_INSTRUCTION = "not_instruction"  # executable, but no instruction starts there
    NOT_EXECUTABLE = "not_executable"
    ZERO = "zero"  # filled in at load time (an import Ghidra did not resolve)


class Action(StrEnum):
    NORETURN_CALL = "noreturn_call"  # override the call's target: the call stops
    TAIL_CALL = "tail_call"  # flow override CALL_RETURN + override the target
    NEW_FUNCTION = "new_function"  # create a function at the target, then TAIL_CALL
    DONE = "done"  # already repaired
    SKIP = "skip"
    IGNORE = "ignore"  # not a site this tool handles; not reported


@dataclass(frozen=True)
class Site:
    """One computed call or jump, as the Ghidra side read it.

    *slot* is the one memory location the target was loaded from (the
    instruction's own operand on x86-64, the load before it on AArch64), None
    when there is none or more than one. *flows* are the flow references Ghidra
    already has on the instruction. *value* is the slot's content, *target* what
    it points at. For a call with no slot, *value* and *target* describe its
    single flow reference, when it has one.
    """

    kind: Kind
    flows: frozenset[int]
    slot: int | None
    slot_readonly: bool
    value: int | None
    target: Target | None
    tail_override: bool  # a jump already carries flow override CALL_RETURN
    target_override: bool  # an unconditional call-override reference to value exists


# Alignment filler between functions, skipped to reach the next instruction.
PADDING = frozenset({"nop", "int3"})
# Sections whose references to code are function starts: each unwind FDE (and its
# .eh_frame_hdr search-table row) names the first address of one function.
_UNWIND_SECTIONS = frozenset({".eh_frame", ".eh_frame_hdr"})


def unwind_entry(referring_blocks: set[str]) -> bool:
    """Whether code referred to from these memory blocks starts a function.

    On ls the code after a noreturn GOT call, inside the caller's body and
    reached by nothing else, was referred to from .eh_frame / .eh_frame_hdr 229
    times (another function Ghidra had merged in), only from .gcc_except_table 86
    times (a landing pad of the caller), and from nothing 61 times (the ud2 or
    jmp the compiler leaves after the call).
    """
    return bool(_UNWIND_SECTIONS & referring_blocks)


@dataclass(frozen=True)
class Verdict:
    action: Action
    reason: str = ""


def classify(site: Site) -> Verdict:
    """What repair_got_flow does with *site*."""
    if site.kind is Kind.CALL:
        return _call(site)
    return _jump(site)


def _call(site: Site) -> Verdict:
    # Only noreturn targets need anything: the decompiler handles a call through a
    # slot to a function that returns.
    if site.target is not Target.NORETURN or site.value is None:
        return Verdict(Action.IGNORE)
    if site.flows - {site.value}:
        return Verdict(Action.IGNORE)
    if site.slot is not None and not site.slot_readonly:
        return Verdict(Action.SKIP, "slot is writable")
    if site.target_override:
        return Verdict(Action.DONE)
    return Verdict(Action.NORETURN_CALL)


_CODE = frozenset(
    {Target.FUNCTION, Target.NORETURN, Target.CODE_IN_FUNCTION, Target.CODE_NO_FUNCTION}
)


def _jump(site: Site) -> Verdict:
    if site.slot is None or site.value is None or site.target is None:
        return Verdict(Action.IGNORE)
    if not site.slot_readonly:
        # A writable slot holding no code address is a variable, not a GOT entry.
        if site.target in _CODE:
            return Verdict(Action.SKIP, "slot is writable")
        return Verdict(Action.IGNORE)
    # A jump table's or a computed goto's other targets mean it is not a tail call.
    if site.flows - {site.value}:
        return Verdict(Action.SKIP, "the jump has other targets")
    match site.target:
        case Target.FUNCTION | Target.NORETURN:
            if site.tail_override and site.target_override:
                return Verdict(Action.DONE)
            return Verdict(Action.TAIL_CALL)
        case Target.CODE_IN_FUNCTION | Target.CODE_NO_FUNCTION:
            return Verdict(Action.NEW_FUNCTION)
        case Target.NOT_INSTRUCTION:
            return Verdict(Action.SKIP, "target is not an instruction start")
        case Target.NOT_EXECUTABLE:
            return Verdict(Action.SKIP, "target is not executable")
        case Target.ZERO:
            return Verdict(Action.SKIP, "slot is zero in the file")
    return Verdict(Action.IGNORE)
