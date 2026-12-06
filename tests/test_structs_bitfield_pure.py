# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Reading "type:bits" member types for add_struct_member (no JVM)."""

from __future__ import annotations

from re_mcp_ghidra.tools.structs import _split_bitfield


def test_bitfield_types():
    assert _split_bitfield("uint:4") == ("uint", 4)
    assert _split_bitfield("unsigned int : 12") == ("unsigned int", 12)
    assert _split_bitfield("/my.h/flags_e:3") == ("/my.h/flags_e", 3)


def test_plain_types_are_not_bitfields():
    for text in ("uint", "char[16]", "char *", "std::string", "ns::T", ":4", "uint:", "uint:x"):
        assert _split_bitfield(text) is None, text
