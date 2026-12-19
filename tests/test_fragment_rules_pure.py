# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""fragment_rules: fatal traps, AArch64 register roles, fragment reasons. No JVM."""

from __future__ import annotations

import pytest
from re_mcp_ghidra import fragment_rules as fr


@pytest.mark.parametrize(
    ("processor", "mnemonic", "imm", "fatal"),
    [
        ("AARCH64", "brk", 0x1, True),  # Apple's __builtin_trap
        ("AARCH64", "brk", 0x3E8, True),  # GCC's __builtin_trap
        ("AARCH64", "brk", 0xC471, True),  # pointer-auth failure
        ("AARCH64", "BRK", 0x1, True),
        ("AARCH64", "brk", 0xF000, False),  # __builtin_debugtrap resumes
        ("AARCH64", "udf", 0x0, True),
        ("AARCH64", "hlt", 0x0, False),
        ("x86", "UD2", None, True),
        ("x86", "ud1", None, True),
        ("x86", "INT3", None, False),
        ("x86", "HLT", None, False),
        ("ARM", "udf", 0xFE, True),
        ("ARM", "bkpt", 0x0, False),
        ("MIPS", "break", 0x0, False),
    ],
)
def test_is_fatal_trap(processor, mnemonic, imm, fatal):
    assert fr.is_fatal_trap(processor, mnemonic, imm) is fatal


@pytest.mark.parametrize(
    ("name", "role"),
    [
        ("x0", "argument"),
        ("w7", "argument"),
        ("x8", "argument"),
        ("x9", "temporary"),
        ("w15", "temporary"),
        ("x16", "other"),
        ("x17", "other"),
        ("x18", "other"),
        ("x19", "callee_saved"),
        ("W28", "callee_saved"),
        ("x29", "other"),
        ("x30", "other"),
        ("sp", "other"),
        ("xzr", "other"),
        ("q8", "other"),
    ],
)
def test_aarch64_register_class(name, role):
    assert fr.aarch64_register_class(name) == role


def test_gpr_number_joins_w_and_x():
    assert fr.gpr_number("w19") == fr.gpr_number("x19") == 19
    assert fr.gpr_number("sp") is None


def test_fragment_reasons_reads_and_clobbers():
    # mov x0, x19 ; ldr w1, [x20] ; mov x21, x0 ; b target
    assert fr.fragment_reasons(["x19", "w20", "x0"], ["x21", "x0"]) == [
        "reads x19",
        "reads x20",
        "clobbers x21",
    ]


def test_fragment_reasons_abi_clean():
    # Argument setup and the indirect-result register only: the calling convention.
    assert fr.fragment_reasons(["x0", "x1", "x8"], ["x0", "x2", "x16"]) == []


def test_fragment_reasons_sorted_and_deduplicated():
    assert fr.fragment_reasons(["x22", "w9", "x22", "x19"], []) == [
        "reads x9",
        "reads x19",
        "reads x22",
    ]


def test_outlined_name():
    assert fr.OUTLINED_NAME.search("_OUTLINED_FUNCTION_12")
    assert fr.OUTLINED_NAME.search("OUTLINED_FUNCTION_0")
    assert not fr.OUTLINED_NAME.search("outline_text")
