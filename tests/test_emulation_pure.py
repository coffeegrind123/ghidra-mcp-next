# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""emulate_function's memory presets: the bytes each form writes. No JVM."""

from __future__ import annotations

import pytest
from re_mcp_ghidra.exceptions import GhidraError
from re_mcp_ghidra.tools.emulation import MemoryPreset, _preset_bytes


def _bytes(pointer: int = 8, big: bool = False, **preset) -> bytes:
    return _preset_bytes(MemoryPreset(address="g", **preset), 0, pointer, big)


def test_hex_and_text():
    assert _bytes(hex="01 02 0a") == b"\x01\x02\x0a"
    assert _bytes(text="ab") == b"ab\0"


def test_value_width_and_byte_order():
    assert _bytes(value=0x1234, size=4) == b"\x34\x12\0\0"
    assert _bytes(value=0x1234, size=4, big=True) == b"\0\0\x12\x34"
    # Default width is the pointer size; negative values wrap.
    assert _bytes(value=-1) == b"\xff" * 8
    assert _bytes(pointer=4, value=7) == b"\x07\0\0\0"


@pytest.mark.parametrize(
    "preset",
    [
        {},
        {"hex": "00", "text": "a"},
        {"hex": "00", "value": 1},
        {"hex": "zz"},
        {"hex": ""},
        {"value": 1, "size": 3},
        {"hex": "00", "size": 4},
    ],
)
def test_refusals(preset):
    with pytest.raises(GhidraError) as e:
        _bytes(**preset)
    assert e.value.error_type == "InvalidArgument"
