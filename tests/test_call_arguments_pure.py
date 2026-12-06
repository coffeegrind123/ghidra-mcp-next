# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Splitting a decompiled call's argument text (get_call_arguments, no JVM)."""

from __future__ import annotations

from re_mcp_ghidra.tools.call_arguments import _is_number, _split_call_args


def test_string_and_expression():
    toks = ["(", '"TZ"', ",", " ", "x", " ", "+", " ", "1", ")", ";"]
    assert _split_call_args(toks) == ['"TZ"', "x + 1"]


def test_no_arguments():
    assert _split_call_args(["(", ")", ";"]) == []


def test_nested_call_commas_stay_in_the_argument():
    toks = ["(", "f", "(", "a", ",", "b", ")", ",", "c", "[", "1", ",", "2", "]", ")"]
    assert _split_call_args(toks) == ["f(a,b)", "c[1,2]"]


def test_empty_last_argument_is_kept():
    assert _split_call_args(["(", "a", ",", ")"]) == ["a", ""]


def test_leading_space_before_paren():
    assert _split_call_args([" ", "(", "2", ")"]) == ["2"]


def test_no_paren_or_unclosed():
    assert _split_call_args(["x", "(", ")"]) is None
    assert _split_call_args(["(", "a", ","]) is None


def test_numeric_literals_are_numbers():
    for text in ("2", "0xb", "-1", "0x100000", "10U", "0xffffffffUL", "0x10L"):
        assert _is_number(text), text
    for text in ('"TZ"', "&DAT_00104000", "s_COLORTERM_0011bdb1", "x + 1", "", None):
        assert not _is_number(text), text
