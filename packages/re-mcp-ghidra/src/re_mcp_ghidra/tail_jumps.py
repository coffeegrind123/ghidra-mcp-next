# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Direct jumps that are tail calls (repair_tail_jumps). Bootstrap-safe.

``jcc f`` and ``jmp f`` to another function are tail calls. Ghidra turns the
unconditional ones it recognises into calls and leaves conditional ones alone (its
shared-return analysis has "Allow Conditional Jumps" off, since it cannot tell a
function from a fragment), so the callee's code is decompiled into the caller. A
jump can also have pulled a whole function into the caller's body.

The unwind table settles most of it: each FDE covers one function, so a jump to the
start of another FDE leaves the function. Except that GCC gives a function's
outlined cold part (``foo.cold``) an FDE of its own, reached by the same kind of
jump. A cold part starts inside its parent's frame, a function with the stack as a
call leaves it, and a tail call jumps with the stack back in that state
(:class:`re_mcp_ghidra.eh_frame.Frames`). A target the stack says nothing against has
to be called, have its address taken, be jumped to from two or more functions, or not
look like the cold part of a function without a frame.
design.md "Direct tail jumps" has the measurements.
"""

from __future__ import annotations

from bisect import bisect_right
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum


class Evidence(StrEnum):
    """What besides an unwind table says a function starts here."""

    CALLED = "called"
    ADDRESS_TAKEN = "address_taken"
    SHARED = "shared"  # jumped to from two or more functions
    STACK = "stack"  # one function jumps to it, with the stack as at a call
    NONE = "none"


class Action(StrEnum):
    TAIL_CALL = "tail_call"
    DONE = "done"
    SKIP = "skip"
    IGNORE = "ignore"  # a jump inside its own function; not reported


@dataclass(frozen=True)
class Jump:
    """A direct jump to *target*, the start of an FDE.

    *own_start* is the start of the FDE covering the jump (None: none does) and
    *function* the entry of the Ghidra function holding it.
    """

    target: int
    own_start: int | None
    function: int
    evidence: Evidence
    framed: bool  # the target's FDE starts inside a frame
    overridden: bool  # carries flow override CALL_RETURN
    other_override: bool  # carries another flow override


@dataclass(frozen=True)
class Verdict:
    action: Action
    reason: str = ""


def covering(starts: Sequence[int], address: int) -> int | None:
    """The last of the sorted *starts* at or before *address*."""
    i = bisect_right(starts, address)
    return starts[i - 1] if i else None


def evidence(
    calls: int, address_taken: bool, jump_owners: set[int], *, stack: bool = False
) -> Evidence:
    """*jump_owners*: starts of the FDEs, other than its own, that jump to it. *stack*: the
    stack is as at a call there and at those jumps, and it does not look like a cold part.
    """
    if calls:
        return Evidence.CALLED
    if address_taken:
        return Evidence.ADDRESS_TAKEN
    if len(jump_owners) >= 2:
        return Evidence.SHARED
    if jump_owners and stack:
        return Evidence.STACK
    return Evidence.NONE


def classify(jump: Jump) -> Verdict:
    """What repair_tail_jumps does with *jump*."""
    # The second test is a cold part jumping back to the start of its function.
    if jump.target in (jump.own_start, jump.function):
        return Verdict(Action.IGNORE)
    if jump.overridden:
        return Verdict(Action.DONE)
    if jump.other_override:
        return Verdict(Action.SKIP, "the jump has another flow override")
    if jump.framed:
        return Verdict(Action.SKIP, "the target starts inside a frame: a cold part")
    if jump.evidence is Evidence.NONE:
        return Verdict(Action.SKIP, "only this function refers to the target: may be its cold part")
    return Verdict(Action.TAIL_CALL)
