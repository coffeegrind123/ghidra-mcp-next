# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""tail_jumps: which direct jumps repair_tail_jumps makes tail calls. No JVM.

The shapes are those measured in Rust coreutils ls (design.md "Direct tail jumps").
"""

from __future__ import annotations

import pytest
from re_mcp_ghidra.tail_jumps import (
    Action,
    Evidence,
    Jump,
    classify,
    covering,
    evidence,
)

HOST = 0x22F0B2
CALLEE = 0x22F4C0


def jump(**kw) -> Jump:
    base = {
        "target": CALLEE,
        "own_start": HOST,
        "function": HOST,
        "evidence": Evidence.CALLED,
        "framed": False,
        "overridden": False,
        "other_override": False,
    }
    base.update(kw)
    return Jump(**base)


@pytest.mark.parametrize("ev", [Evidence.CALLED, Evidence.ADDRESS_TAKEN, Evidence.SHARED])
def test_jump_to_another_function_is_a_tail_call(ev):
    assert classify(jump(evidence=ev)).action is Action.TAIL_CALL


def test_target_only_its_parent_reaches_may_be_a_cold_part():
    v = classify(jump(evidence=Evidence.NONE))
    assert v.action is Action.SKIP
    assert "cold" in v.reason


def test_target_with_the_stack_of_a_call_is_a_function():
    # ls 0x67be95: pop r15; jmp, the only reference to its target.
    assert classify(jump(evidence=Evidence.STACK)).action is Action.TAIL_CALL


@pytest.mark.parametrize("ev", list(Evidence))
def test_target_inside_a_frame_is_a_cold_part_whatever_refers_to_it(ev):
    v = classify(jump(evidence=ev, framed=True))
    assert v.action is Action.SKIP
    assert "cold part" in v.reason


def test_loop_to_the_functions_own_start():
    assert classify(jump(target=HOST)).action is Action.IGNORE


def test_cold_part_jumping_back_to_its_functions_start():
    # The jump lies in the cold part's FDE, but Ghidra's function is the parent.
    assert classify(jump(target=HOST, own_start=0x401000)).action is Action.IGNORE


def test_jump_in_code_merged_into_the_wrong_function():
    # A merged function's loop to its own start: not a tail call of the host.
    assert classify(jump(own_start=CALLEE)).action is Action.IGNORE


def test_second_run():
    assert classify(jump(overridden=True)).action is Action.DONE


def test_another_flow_override_is_kept():
    assert classify(jump(other_override=True)).action is Action.SKIP


def test_jump_no_unwind_entry_covers():
    assert classify(jump(own_start=None)).action is Action.TAIL_CALL


@pytest.mark.parametrize(
    ("calls", "taken", "owners", "want"),
    [
        (1, False, set(), Evidence.CALLED),
        (2, True, {HOST}, Evidence.CALLED),
        (0, True, {HOST}, Evidence.ADDRESS_TAKEN),
        (0, False, {HOST, 0x401000}, Evidence.SHARED),
        (0, False, {HOST}, Evidence.NONE),
        (0, False, set(), Evidence.NONE),
    ],
)
def test_evidence(calls, taken, owners, want):
    assert evidence(calls, taken, owners) is want


def test_stack_evidence_needs_a_jump_and_yields_to_the_others():
    assert evidence(0, False, {HOST}, stack=True) is Evidence.STACK
    assert evidence(0, False, set(), stack=True) is Evidence.NONE
    assert evidence(1, False, {HOST}, stack=True) is Evidence.CALLED
    assert evidence(0, False, {HOST, 0x401000}, stack=True) is Evidence.SHARED


def test_covering():
    starts = [0x10, 0x20, 0x30]
    assert covering(starts, 0x0F) is None
    assert covering(starts, 0x10) == 0x10
    assert covering(starts, 0x2F) == 0x20
    assert covering(starts, 0x99) == 0x30
    assert covering([], 0x10) is None
