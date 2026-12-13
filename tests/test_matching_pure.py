# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""The unique-hash matching rule (no JVM)."""

from __future__ import annotations

import math

from re_mcp_ghidra.matching import (
    classify_changes,
    match_fuzzy,
    match_md_index,
    match_mnemonics,
    match_unique,
    md_index,
    propagate,
    reassign,
    similarity,
    unmatched,
)


def _h(address: str, value: str | None, name: str = "", default: bool = True) -> dict:
    return {
        "address": address,
        "name": name or f"FUN_{address[2:]}",
        "is_default_name": default,
        "hash": value,
    }


def test_unique_on_both_sides_matches():
    matches, ambiguous, too_small = match_unique(
        [_h("0x10", "aa", "parse", False)], [_h("0x20", "aa")]
    )
    assert [(m["source"]["address"], m["target"]["address"]) for m in matches] == [("0x10", "0x20")]
    assert (ambiguous, too_small) == (0, 0)


def test_repeated_hash_on_either_side_is_ambiguous():
    src = [_h("0x10", "aa"), _h("0x11", "aa"), _h("0x12", "bb")]
    tgt = [_h("0x20", "aa"), _h("0x21", "bb"), _h("0x22", "bb")]
    matches, ambiguous, _ = match_unique(src, tgt)
    assert matches == []
    assert ambiguous == 2


def test_too_small_and_unmatched_are_ignored():
    matches, ambiguous, too_small = match_unique(
        [_h("0x10", None), _h("0x11", "cc")], [_h("0x20", "dd")]
    )
    assert matches == []
    assert (ambiguous, too_small) == (0, 1)


def _sig(address: str, **over) -> dict:
    base = {
        "address": address,
        "name": f"FUN_{address[2:]}",
        "is_default_name": True,
        "instructions": 40,
        "blocks": 6,
        "edges": 7,
        "calls": 2,
        "callees": ["name:malloc", "name:memcpy"],
        "strings": ["bad header"],
        "constants": [16, 255],
        "block_hashes": ["a", "b", "c", "d", "e", "f"],
    }
    return {**base, **over}


def test_identical_signatures_score_one():
    assert similarity(_sig("0x1"), _sig("0x2")) == 1.0


def test_changed_constant_still_scores_high():
    changed = _sig("0x2", constants=[16, 254], block_hashes=["a", "b", "c", "d", "e", "x"])
    assert 0.8 < similarity(_sig("0x1"), changed) < 1.0


def test_unrelated_function_scores_low():
    other = _sig(
        "0x2",
        instructions=200,
        blocks=30,
        edges=45,
        calls=9,
        callees=["name:printf"],
        strings=["usage"],
        constants=[1000],
        block_hashes=["q", "r"],
    )
    assert similarity(_sig("0x1"), other) < 0.4


def test_fuzzy_is_one_to_one_and_skips_close_calls():
    src = [_sig("0x10", name="parse", is_default_name=False)]
    twin_a = _sig("0x20")
    twin_b = _sig("0x21")
    assert match_fuzzy(src, [twin_a, twin_b], threshold=0.75) == []  # tie: left unmatched
    near = _sig("0x30", constants=[16, 254], block_hashes=["a", "b", "c", "d", "e", "x"])
    far = _sig("0x31", callees=["name:free"], strings=[], constants=[], block_hashes=["z"])
    matches = match_fuzzy(src, [near, far], threshold=0.75)
    assert [(m["source"]["address"], m["target"]["address"]) for m in matches] == [("0x10", "0x30")]
    assert matches[0]["second_best"] < matches[0]["score"]


def test_fuzzy_counts_a_rival_just_under_the_threshold():
    # sqlite3_errcode / sqlite3_extended_errcode: the best pair cleared the threshold,
    # the right one scored just under it and so was never counted as a rival.
    src = [_sig("0x10")]
    best = _sig("0x20", constants=[16, 254], block_hashes=["a", "b", "c", "d", "e", "x"])
    rival = {**best, "address": "0x21", "instructions": 42}
    top, under = similarity(src[0], best), similarity(src[0], rival)
    assert 0 < top - under < 0.05
    threshold = (top + under) / 2
    assert match_fuzzy(src, [best, rival], threshold) == []
    alone = match_fuzzy(src, [best, rival], threshold, rivals_from=threshold)
    assert [m["target"]["address"] for m in alone] == ["0x20"]


def _pair(src: str, dst: str, method: str = "exact", score: float | None = None) -> dict:
    m = {"source": {"address": src, "name": src}, "target": {"address": dst, "name": dst}}
    m["method"] = method
    if score is not None:
        m["score"] = score
    return m


def test_classify_changes_kinds_and_order():
    matches = [
        _pair("0x10", "0x20"),  # identical
        _pair("0x11", "0x21"),  # same code, swapped call target
        _pair("0x12", "0x22", "fuzzy", 0.8),  # changed code and grew
        _pair("0x13", "0x23"),  # same hash, bytes differ (relocation)
    ]
    a_call = [{"address": "0x90", "name": "a", "identity": "name:a"}]
    b_call = [{"address": "0x91", "name": "b", "identity": "name:b"}]
    same = {"size": 10, "callees": a_call, "body": "x"}
    src = {"0x10": same, "0x11": same, "0x12": same, "0x13": same}
    dst = {
        "0x20": same,
        "0x21": {**same, "callees": b_call},
        "0x22": {**same, "size": 14},
        "0x23": {**same, "body": "y"},
    }
    changed, identical = classify_changes(matches, src, dst)
    assert identical == 1
    assert [c["target"]["address"] for c in changed] == ["0x22", "0x21", "0x23"]
    assert changed[0]["change_types"] == ["code", "size"] and changed[0]["size_delta"] == 4
    assert changed[0]["similarity"] == 0.8
    assert changed[1]["change_types"] == ["callees"]
    assert changed[1]["callees_added"] == ["b"] and changed[1]["callees_removed"] == ["a"]
    assert changed[2]["change_types"] == ["bytes"]


def test_unreadable_body_counts_as_changed_and_digests_are_optional():
    a = {"size": 4, "callees": []}
    changed, identical = classify_changes(
        [_pair("0x1", "0x2")], {"0x1": {**a, "body": None}}, {"0x2": {**a, "body": None}}
    )
    assert identical == 0 and changed[0]["change_types"] == ["bytes"]
    changed, identical = classify_changes([_pair("0x1", "0x2")], {"0x1": a}, {"0x2": a})
    assert identical == 1 and changed == []


def test_unmatched_counts_small_functions():
    items = [
        {"address": "0x1", "name": "a"},
        {"address": "0x2", "name": "b", "too_small": True},
        {"address": "0x3", "name": "c"},
    ]
    out = unmatched(items, {"0x1"})
    assert out["total"] == 2 and out["too_small"] == 1
    assert [i["name"] for i in out["items"]] == ["b", "c"]


def test_callees_compare_through_the_match_not_their_names():
    # The callee was renamed in the source only (and its code changed, so its
    # hash-based identity differs too); it is still the matched pair 0x30 -> 0x40.
    matches = [_pair("0x10", "0x20"), _pair("0x30", "0x40", "fuzzy", 0.9)]
    src = {
        "0x10": {
            "size": 8,
            "callees": [{"address": "0x30", "name": "parse", "identity": "name:parse"}],
        },
        "0x30": {"size": 8, "callees": []},
    }
    dst = {
        "0x20": {
            "size": 8,
            "callees": [{"address": "0x40", "name": "FUN_00000040", "identity": "fid:ab12"}],
        },
        "0x40": {"size": 8, "callees": []},
    }
    changed, identical = classify_changes(matches, src, dst)
    assert identical == 1
    assert [c["target"]["address"] for c in changed] == ["0x40"]


def _pairs(found: list[dict]) -> list[tuple[str, str]]:
    return sorted((m["source"]["address"], m["target"]["address"]) for m in found)


def _seeded(src, tgt, s_graph, t_graph):
    seeds, _, _ = match_unique(src, tgt)
    return seeds, propagate(seeds, src, tgt, s_graph, t_graph)


def test_callgraph_pairs_neighbours_whose_hash_repeats_elsewhere():
    # "dup" occurs twice on each side, so match_unique leaves it; each copy is the
    # only "dup" called by a uniquely matched parent.
    src = [_h("0x10", "p1"), _h("0x11", "p2"), _h("0x12", "dup"), _h("0x13", "dup")]
    tgt = [_h("0x20", "p1"), _h("0x21", "p2"), _h("0x22", "dup"), _h("0x23", "dup")]
    seeds, found = _seeded(
        src,
        tgt,
        {"0x10": ["0x13"], "0x11": ["0x12"]},
        {"0x20": ["0x22"], "0x21": ["0x23"]},
    )
    assert len(seeds) == 2
    assert _pairs(found) == [("0x12", "0x23"), ("0x13", "0x22")]
    assert {m["method"] for m in found} == {"callgraph"}


def test_callgraph_follows_callers_and_chains():
    # leaf (unique) -> its caller "mid" (ambiguous) -> mid's caller "top" (ambiguous).
    src = [_h("0x10", "leaf"), _h("0x11", "mid"), _h("0x12", "mid"), _h("0x13", "top")]
    src += [_h("0x14", "top")]
    tgt = [_h("0x20", "leaf"), _h("0x21", "mid"), _h("0x22", "mid"), _h("0x23", "top")]
    tgt += [_h("0x24", "top")]
    _, found = _seeded(
        src,
        tgt,
        {"0x12": ["0x10"], "0x14": ["0x12"]},
        {"0x21": ["0x20"], "0x23": ["0x21"]},
    )
    # The other mid and top pair last: the only ones left of balanced groups.
    assert _pairs(found) == [
        ("0x11", "0x22"),
        ("0x12", "0x21"),
        ("0x13", "0x24"),
        ("0x14", "0x23"),
    ]


def test_callgraph_leaves_a_neighbourhood_tie_alone():
    # The matched parent calls two functions with the same hash on each side.
    src = [_h("0x10", "p"), _h("0x11", "dup"), _h("0x12", "dup")]
    tgt = [_h("0x20", "p"), _h("0x21", "dup"), _h("0x22", "dup")]
    _, found = _seeded(src, tgt, {"0x10": ["0x11", "0x12"]}, {"0x20": ["0x21", "0x22"]})
    assert found == []


def test_callgraph_unbalanced_group_keeps_its_last_member_unpaired():
    # Three source copies, two target copies: after context pairs one, 2 vs 1 is left.
    src = [_h("0x10", "p"), _h("0x11", "dup"), _h("0x12", "dup"), _h("0x13", "dup")]
    tgt = [_h("0x20", "p"), _h("0x21", "dup"), _h("0x22", "dup")]
    _, found = _seeded(src, tgt, {"0x10": ["0x11"]}, {"0x20": ["0x22"]})
    assert _pairs(found) == [("0x11", "0x22")]


def test_callgraph_ignores_unhashed_and_matched_functions():
    src = [_h("0x10", "p"), _h("0x11", None), _h("0x12", "q")]
    tgt = [_h("0x20", "p"), _h("0x21", None), _h("0x22", "q")]
    seeds, found = _seeded(src, tgt, {"0x10": ["0x11", "0x12"]}, {"0x20": ["0x21", "0x22"]})
    assert _pairs(seeds) == [("0x10", "0x20"), ("0x12", "0x22")]
    assert found == []


def _neighbour_sig(address: str, blocks: list[str]) -> dict:
    return {
        "address": address,
        "name": f"FUN_{address[2:]}",
        "is_default_name": True,
        "instructions": 40,
        "blocks": 4,
        "edges": 4,
        "calls": 0,
        "callees": [],
        "strings": [],
        "constants": [],
        "block_hashes": blocks,
    }


def _changed_child(parents: int, child_blocks: list[str]):
    """A child whose hash changed, called by `parents` uniquely matched parents."""
    src = [_h(f"0x1{i}", f"p{i}") for i in range(parents)] + [_h("0x30", "old")]
    tgt = [_h(f"0x2{i}", f"p{i}") for i in range(parents)] + [_h("0x40", "new")]
    s_graph = {f"0x1{i}": ["0x30"] for i in range(parents)}
    t_graph = {f"0x2{i}": ["0x40"] for i in range(parents)}
    seeds, _, _ = match_unique(src, tgt)
    sigs = ([_neighbour_sig("0x30", ["a", "b", "c", "d"])], [_neighbour_sig("0x40", child_blocks)])
    return propagate(seeds, src, tgt, s_graph, t_graph, sigs, 0.75)


def test_neighbour_similarity_pairs_a_changed_callee():
    found = _changed_child(1, ["a", "b", "c", "x"])  # score 0.85: over threshold
    assert _pairs(found) == [("0x30", "0x40")]
    assert found[0]["method"] == "callgraph" and found[0]["score"] >= 0.75


def test_low_neighbour_score_needs_two_agreeing_neighbours():
    # Score 0.55: under the global threshold, over NEIGHBOUR_THRESHOLD.
    assert _changed_child(1, ["a", "x", "y", "z"]) == []
    assert _pairs(_changed_child(2, ["a", "x", "y", "z"])) == [("0x30", "0x40")]


def test_no_signatures_no_similarity():
    src = [_h("0x10", "p"), _h("0x30", "old")]
    tgt = [_h("0x20", "p"), _h("0x40", "new")]
    seeds, _, _ = match_unique(src, tgt)
    assert propagate(seeds, src, tgt, {"0x10": ["0x30"]}, {"0x20": ["0x40"]}) == []


def test_split_function_pairs_with_its_wrapper_not_the_moved_body():
    # 3.40 -> 3.46 style refactor: old's body moved into a new "inner"; old's name
    # became a small wrapper that calls it. Callers still call the wrapper, so the
    # source's callers reach inner only through it: old pairs with the wrapper.
    src = [_h("0x10", "p0"), _h("0x11", "p1"), _h("0x12", "c0"), _h("0x13", "c1")]
    src += [_h("0x30", "old")]
    tgt = [_h("0x20", "p0"), _h("0x21", "p1"), _h("0x22", "c0"), _h("0x23", "c1")]
    tgt += [_h("0x40", "inner"), _h("0x41", "wrap")]
    s_graph = {"0x10": ["0x30"], "0x11": ["0x30"], "0x30": ["0x12", "0x13"]}
    t_graph = {"0x20": ["0x41"], "0x21": ["0x41"], "0x41": ["0x40"], "0x40": ["0x22", "0x23"]}
    seeds, _, _ = match_unique(src, tgt)
    wrapper = {**_neighbour_sig("0x41", ["w"]), "instructions": 5, "blocks": 1, "edges": 0}
    sigs = (
        [_neighbour_sig("0x30", ["a", "b", "c", "d"])],
        [_neighbour_sig("0x40", ["a", "x", "y", "z"]), wrapper],
    )
    found = propagate(seeds, src, tgt, s_graph, t_graph, sigs, 0.75)
    assert _pairs(found) == [("0x30", "0x41")]
    assert found[0]["method"] == "callgraph"


def test_a_grown_caller_is_not_taken_for_a_wrapper():
    # Same shape, but the function in between is larger than old: a caller that
    # grew (inlined more), not a wrapper left behind. The similar pair stands.
    src = [_h("0x10", "p0"), _h("0x11", "p1"), _h("0x12", "c0"), _h("0x13", "c1")]
    src += [_h("0x30", "old")]
    tgt = [_h("0x20", "p0"), _h("0x21", "p1"), _h("0x22", "c0"), _h("0x23", "c1")]
    tgt += [_h("0x40", "inner"), _h("0x41", "big")]
    s_graph = {"0x10": ["0x30"], "0x11": ["0x30"], "0x30": ["0x12", "0x13"]}
    t_graph = {"0x20": ["0x41"], "0x21": ["0x41"], "0x41": ["0x40"], "0x40": ["0x22", "0x23"]}
    seeds, _, _ = match_unique(src, tgt)
    big = {**_neighbour_sig("0x41", ["w"]), "instructions": 400}
    sigs = (
        [_neighbour_sig("0x30", ["a", "b", "c", "d"])],
        [_neighbour_sig("0x40", ["a", "x", "y", "z"]), big],
    )
    found = propagate(seeds, src, tgt, s_graph, t_graph, sigs, 0.75)
    assert _pairs(found) == [("0x30", "0x40")]


def test_md_index_follows_bindiff():
    # Diamond 0 -> 1, 2 -> 3. BFS levels 0, 1, 1, 2; edge (in_s, out_s, in_t, out_t,
    # lvl_s, lvl_t) weighted by sqrt(2, 3, 5, 7, 11, 13), each edge adds 1/sum.
    w = [math.sqrt(p) for p in (2, 3, 5, 7, 11, 13)]

    def edge(*x):
        return 1 / sum(a * b for a, b in zip(w, x, strict=True))

    expected = sum(sorted([edge(0, 2, 1, 1, 0, 1)] * 2 + [edge(1, 1, 2, 0, 1, 2)] * 2))
    assert md_index([[1, 2], [3], [3], []]) == expected
    assert md_index([[]]) is None  # no edges: no structure to compare


def test_md_index_ignores_block_order_but_not_shape():
    assert md_index([[1, 2], [3], [3], []]) == md_index([[2, 1], [3], [3], []])
    assert md_index([[1, 2], [3], [3], []]) != md_index([[1], [2], [3], []])


def _md_sig(address: str, md: float | None, instructions: int = 40) -> dict:
    return {**_neighbour_sig(address, ["x"]), "md_index": md, "instructions": instructions}


def test_md_index_pairs_unique_values_only():
    src = [_md_sig("0x10", 1.5), _md_sig("0x11", 2.5), _md_sig("0x12", 2.5)]
    src += [_md_sig("0x13", 3.5, instructions=5), _md_sig("0x14", None)]
    tgt = [_md_sig("0x20", 1.5), _md_sig("0x21", 2.5), _md_sig("0x22", 2.5)]
    tgt += [_md_sig("0x23", 3.5, instructions=5), _md_sig("0x24", None)]
    found = match_md_index(src, tgt)
    # 2.5 repeats, 3.5 is too small to trust, None has no edges.
    assert _pairs(found) == [("0x10", "0x20")]
    assert found[0]["method"] == "md_index" and "score" in found[0]


def test_callgraph_pairs_a_neighbour_by_md_index():
    # The child scores 0.4 with one matched neighbour, which similarity alone
    # refuses (support rule), but kept its control-flow shape.
    src = [_h("0x10", "p"), _h("0x30", "old")]
    tgt = [_h("0x20", "p"), _h("0x40", "new")]
    seeds, _, _ = match_unique(src, tgt)
    sigs = (
        [{**_neighbour_sig("0x30", ["a", "b", "c", "d"]), "md_index": 0.42}],
        [{**_neighbour_sig("0x40", ["w", "x", "y", "z"]), "md_index": 0.42}],
    )
    found = propagate(seeds, src, tgt, {"0x10": ["0x30"]}, {"0x20": ["0x40"]}, sigs, 0.75)
    assert _pairs(found) == [("0x30", "0x40")]
    assert found[0]["method"] == "callgraph" and found[0]["score"] < 0.75
    no_shape = (
        [{**sigs[0][0], "md_index": 0.42}],
        [{**sigs[1][0], "md_index": 0.5}],
    )
    assert propagate(seeds, src, tgt, {"0x10": ["0x30"]}, {"0x20": ["0x40"]}, no_shape, 0.75) == []


def test_classify_changes_counts_every_non_hash_pair_as_changed_code():
    # Pairs made by similarity or shape, whatever their method, changed code;
    # a call-graph pair made by a unique hash did not.
    matches = [
        _pair("0x10", "0x20", "callgraph", 0.6),
        _pair("0x11", "0x21", "md_index", 0.4),
        {**_pair("0x12", "0x22", "callgraph"), "hash": "aa"},
    ]
    same = {"size": 10, "callees": []}
    src = dict.fromkeys(("0x10", "0x11", "0x12"), same)
    dst = dict.fromkeys(("0x20", "0x21", "0x22"), same)
    changed, identical = classify_changes(matches, src, dst)
    assert identical == 1
    assert [(c["target"]["address"], c["similarity"]) for c in changed] == [
        ("0x21", 0.4),
        ("0x20", 0.6),
    ]
    assert all(c["change_types"] == ["code"] for c in changed)


def test_mnemonics_pair_a_reordered_function_by_its_instruction_multiset():
    # BinDiff's prime signature: the same instructions in another order or with
    # other operands. Unique keys only, and small functions are left alone.
    def sig(address, key, instructions=40):
        return {
            **_neighbour_sig(address, ["x"]),
            "mnemonic_hash": key,
            "instructions": instructions,
        }

    src = [sig("0x10", "k1"), sig("0x11", "k2"), sig("0x12", "k2"), sig("0x13", "k3", 5)]
    tgt = [sig("0x20", "k1"), sig("0x21", "k2"), sig("0x22", "k2"), sig("0x23", "k3", 5)]
    found = match_mnemonics(src, tgt)
    assert _pairs(found) == [("0x10", "0x20")]
    assert found[0]["method"] == "mnemonics" and "score" in found[0]


def _sized(address: str, value: str | None, code_units: int) -> dict:
    return {**_h(address, value), "code_units": code_units}


def _moved_entry(entry_units: int, direct: bool = False) -> list[dict]:
    """old's callers p0, p1 now call a new entry; the old bytes live on in body."""
    src = [_sized("0x10", "p0", 50), _sized("0x11", "p1", 50), _sized("0x30", "old", 18)]
    tgt = [_sized("0x20", "p0", 50), _sized("0x21", "p1", 50), _sized("0x40", "old", 18)]
    tgt += [_sized("0x41", "entry", entry_units)]
    s_graph = {"0x10": ["0x30"], "0x11": ["0x30"]}
    t_graph = {"0x20": ["0x41"], "0x21": ["0x41", "0x40"] if direct else ["0x41"]}
    t_graph["0x41"] = ["0x40"]
    seeds, _, _ = match_unique(src, tgt)
    assert ("0x30", "0x40") in _pairs(seeds)
    return reassign(seeds, src, tgt, s_graph, t_graph)


def test_reassign_moves_a_name_to_the_entry_its_callers_now_call():
    # sqlite3VdbeAddOp4Int in 3.46: an inlined fast path in front of the old body,
    # which kept the old bytes (so the hash paired it) under a new name.
    found = _moved_entry(25)
    moved = [m for m in found if m["source"]["address"] == "0x30"]
    assert [(m["target"]["address"], m["method"], m["score"]) for m in moved] == [
        ("0x41", "callgraph", 0.0)
    ]
    assert len(found) == 3 and "hash" not in moved[0]


def test_reassign_keeps_a_pair_any_caller_still_calls():
    found = _moved_entry(25, direct=True)
    assert ("0x30", "0x40") in _pairs(found)


def test_reassign_ignores_an_entry_far_larger_than_the_function():
    # A caller that inlined the whole function is not its entry point.
    assert ("0x30", "0x40") in _pairs(_moved_entry(400))


def _pointer_called(entry_units: int) -> list[dict]:
    """old, called only through a pointer, split: entry keeps c0, c1 and calls body."""
    src = [_sized(f"0x1{i}", f"c{i}", 10) for i in range(3)] + [_sized("0x30", "old", 100)]
    tgt = [_sized(f"0x2{i}", f"c{i}", 10) for i in range(3)]
    tgt += [_sized("0x40", "body", 60), _sized("0x41", "entry", entry_units)]
    s_graph = {"0x30": ["0x10", "0x11", "0x12"]}
    t_graph = {"0x41": ["0x40", "0x20", "0x21"], "0x40": ["0x22"]}
    seeds, _, _ = match_unique(src, tgt)
    seeds.append(_pair("0x30", "0x40", "callgraph", 0.36))
    return reassign(seeds, src, tgt, s_graph, t_graph)


def test_reassign_moves_a_pointer_called_function_by_the_callees_it_lost():
    # rtreecheck in 3.46: the callees its body pair lacks are called by the entry.
    assert ("0x30", "0x41") in _pairs(_pointer_called(40))


def test_reassign_by_callees_needs_an_entry_no_larger_than_the_function():
    assert ("0x30", "0x40") in _pairs(_pointer_called(120))
