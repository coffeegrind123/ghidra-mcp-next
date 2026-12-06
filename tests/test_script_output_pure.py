# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""execute's result shrinking and error hints (re_mcp_ghidra.script_output), without Ghidra."""

from __future__ import annotations

import json

import pytest
from re_mcp_ghidra.script_output import MAX_CUTS, hint, shrink


def _size(value) -> int:
    return len(json.dumps(value, default=str))


def test_small_result_is_untouched():
    data = {"a": [1, 2, 3], "b": "x"}
    assert shrink(data, 1000) == (data, [])


def test_long_list_keeps_its_head_and_stays_json():
    data = {"items": [{"name": f"FUN_{i:08x}", "size": i} for i in range(20_000)]}
    out, cuts = shrink(data, 50_000)
    assert _size(out) <= 50_000
    assert isinstance(out["items"], list) and out["items"][0] == data["items"][0]
    assert cuts == [{"path": "$.items", "kind": "list", "kept": len(out["items"]), "total": 20_000}]
    # As much as fits: not cut to a sliver.
    assert len(out["items"]) > 20_000 * 50_000 / _size(data) / 2


def test_long_strings_are_cut_in_place():
    data = [{"c": "x" * 100_000}, {"c": "short"}]
    out, cuts = shrink(data, 10_000)
    assert _size(out) <= 10_000
    assert out[1] == {"c": "short"}
    assert out[0]["c"].startswith("xxx") and "[+" in out[0]["c"]
    assert cuts[0]["path"] == "$[0].c" and cuts[0]["kind"] == "string"
    assert cuts[0]["total"] == 100_000


def test_wide_dict_keeps_its_first_keys():
    data = {f"k{i}": i for i in range(50_000)}
    out, cuts = shrink(data, 5_000)
    assert _size(out) <= 5_000
    assert out["k0"] == 0
    assert cuts == [{"path": "$", "kind": "dict", "kept": len(out), "total": 50_000}]


def test_many_cuts_are_summarised():
    data = [["y" * 5_000] for _ in range(200)]
    out, cuts = shrink(data, 20_000)
    assert _size(out) <= 20_000
    assert len(cuts) <= MAX_CUTS + 1
    assert cuts[-1]["kind"] == "more"


def test_a_value_that_cannot_shrink_falls_back_to_text():
    # 300 levels of nesting cannot fit 200 chars however small each level is cut.
    data: list = []
    for _ in range(300):
        data = [data]
    out, cuts = shrink(data, 200)
    assert isinstance(out, str) and len(out) <= 300
    assert cuts[0]["kind"] == "text"


class _Thing:
    def getFunctionManager(self):
        return None

    def getListing(self):
        return None


def _raise(code: str, env: dict | None = None):
    try:
        eval(code, env or {})
    except Exception as exc:
        return exc
    pytest.fail("no exception")


def test_attribute_typo_suggests_the_closest_names():
    thing = _Thing()
    exc = _raise("thing.getFunctionManger()", {"thing": thing})
    assert "getFunctionManager" in hint(exc, {})


def test_name_typo_suggests_a_script_global():
    env = {"currentProgram": object(), "toAddr": print}
    exc = _raise("currentProgam", env)
    assert "currentProgram" in hint(exc, env)


def test_none_attribute_says_the_lookup_found_nothing():
    exc = _raise("None.getName()")
    text = hint(exc, {})
    assert "None" in text and "found nothing" in text


def test_unrelated_error_has_no_hint():
    exc = _raise("1 / 0")
    assert hint(exc, {}) == ""
