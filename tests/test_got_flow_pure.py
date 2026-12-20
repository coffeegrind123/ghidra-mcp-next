# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""got_flow: what repair_got_flow does with one call or jump through a slot. No JVM.

The sites are the shapes measured in Rust coreutils ls and the gotflow fixture
(design.md "GOT calls and tail calls").
"""

from __future__ import annotations

import pytest
from re_mcp_ghidra.got_flow import Action, Kind, Site, Target, classify, unwind_entry

SLOT = 0xC2E2B8
VALUE = 0x345DD7


def site(kind=Kind.JUMP, target=Target.FUNCTION, **kw) -> Site:
    base = {
        "kind": kind,
        "flows": frozenset(),
        "slot": SLOT,
        "slot_readonly": True,
        "value": VALUE,
        "target": target,
        "tail_override": False,
        "target_override": False,
    }
    base.update(kw)
    return Site(**base)


# --- calls -----------------------------------------------------------------


def test_call_to_noreturn_is_overridden():
    v = classify(site(Kind.CALL, Target.NORETURN, flows=frozenset({VALUE})))
    assert v.action is Action.NORETURN_CALL


def test_call_that_returns_is_left_alone():
    assert classify(site(Kind.CALL, Target.FUNCTION)).action is Action.IGNORE


def test_call_without_slot_uses_its_one_flow():
    # `call rax` whose single computed-call reference Ghidra resolved.
    v = classify(site(Kind.CALL, Target.NORETURN, slot=None, slot_readonly=False))
    assert v.action is Action.NORETURN_CALL


def test_call_already_overridden_is_done():
    v = classify(site(Kind.CALL, Target.NORETURN, target_override=True))
    assert v.action is Action.DONE


def test_call_through_writable_slot_is_skipped():
    v = classify(site(Kind.CALL, Target.NORETURN, slot_readonly=False))
    assert v.action is Action.SKIP
    assert "writable" in v.reason


def test_call_with_another_flow_target_is_left_alone():
    v = classify(site(Kind.CALL, Target.NORETURN, flows=frozenset({VALUE, 0x401000})))
    assert v.action is Action.IGNORE


# --- jumps -----------------------------------------------------------------


@pytest.mark.parametrize("target", [Target.FUNCTION, Target.NORETURN])
def test_jump_to_function_is_a_tail_call(target):
    # Ghidra's own COMPUTED_JUMP reference to the slot's value (3,281 on ls).
    v = classify(site(target=target, flows=frozenset({VALUE})))
    assert v.action is Action.TAIL_CALL


def test_jump_already_converted_is_done():
    v = classify(site(tail_override=True, target_override=True))
    assert v.action is Action.DONE


def test_jump_half_converted_is_finished():
    assert classify(site(tail_override=True)).action is Action.TAIL_CALL


@pytest.mark.parametrize("target", [Target.CODE_IN_FUNCTION, Target.CODE_NO_FUNCTION])
def test_jump_to_code_makes_a_function(target):
    assert classify(site(target=target)).action is Action.NEW_FUNCTION


def test_jump_table_is_not_a_tail_call():
    v = classify(site(flows=frozenset({VALUE, VALUE + 0x20})))
    assert v.action is Action.SKIP
    assert "other targets" in v.reason


def test_jump_without_slot_is_ignored():
    # `jmp rax` after a computed address: a switch, not a slot.
    assert classify(site(slot=None, value=None, target=None)).action is Action.IGNORE


def test_jump_through_writable_slot_is_skipped():
    v = classify(site(slot_readonly=False))
    assert v.action is Action.SKIP
    assert "writable" in v.reason


def test_writable_slot_without_code_is_ignored():
    # A variable read from writable data (ls: values like 0x6A000001A0249C8A).
    assert classify(site(slot_readonly=False, target=Target.NOT_EXECUTABLE)).action is (
        Action.IGNORE
    )


@pytest.mark.parametrize(
    ("target", "word"),
    [
        (Target.NOT_INSTRUCTION, "instruction"),
        (Target.NOT_EXECUTABLE, "executable"),
        (Target.ZERO, "zero"),
    ],
)
def test_jump_to_no_code_is_skipped(target, word):
    v = classify(site(target=target, value=0 if target is Target.ZERO else VALUE))
    assert v.action is Action.SKIP
    assert word in v.reason


# --- code after a noreturn call ----------------------------------------------


@pytest.mark.parametrize(
    ("blocks", "entry"),
    [
        ({".eh_frame", ".eh_frame_hdr"}, True),  # an FDE starts there: another function
        ({".eh_frame", ".eh_frame_hdr", ".text"}, True),
        ({".gcc_except_table"}, False),  # a landing pad of the caller
        (set(), False),  # the ud2 / jmp left after the call
    ],
)
def test_unwind_entry(blocks, entry):
    assert unwind_entry(blocks) is entry
