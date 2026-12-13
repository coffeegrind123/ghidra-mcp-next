# SPDX-FileCopyrightText: © 2026 ghidra-mcp-next contributors
#
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Cross-database function matching and documentation propagation (supervisor side).

Bootstrap-safe: no JVM here.  Each database lives in its own worker, so these
tools call the workers' get_function_hashes / get_function_documentation /
apply_function_documentation and the internal _export_types / _import_types,
and do the matching in Python.

Matching follows Function ID's uniqueness rule: a hash links two functions only
when it occurs exactly once in each database.  Hashes that occur more than once
on either side are reported as ambiguous, because a wrong name copied onto a
function is worse than none; the call graph (propagate) pairs one only when its
matched callers and callees single it out.
"""

from __future__ import annotations

import os
import shutil
import tempfile
from collections import Counter, defaultdict
from typing import TYPE_CHECKING, Annotated, Literal

from pydantic import Field

if TYPE_CHECKING:
    from fastmcp import FastMCP
    from re_mcp.worker_provider import WorkerPoolProvider

HASH_PAGE = 5000
DOC_EXPORT_CHUNK = 100  # ops per read-only _batch; the batch limit is 100
DEFAULT_MAX_FUNCTIONS = 2000
FIELDS = ("name", "prototype", "plate", "comments", "labels", "locals", "tags", "no_return")

Algorithm = Annotated[
    Literal[
        "fid_specific",
        "fid_full",
        "exact_instructions",
        "exact_bytes",
        "exact_mnemonics",
        "fuzzy",
        "vt",
        "bsim",
    ],
    Field(
        description=(
            "How to match. fid_specific (default) keeps operand constants: fewest false "
            "matches. fid_full masks constants, so it also matches code relinked at other "
            "addresses. exact_bytes requires identical bytes. For changed functions use "
            "bsim: identical code and identical symbol names as seeds, then BSim "
            "decompiler similarity (pairs under confidence 10 dropped); it finds 2-4x what "
            "fuzzy finds at about 1% more wrong pairs, and is the only similarity method "
            "that works across compilers. vt: the same seeds, then matches through "
            "matched callers, callees and data. vt and bsim open a Version Tracking "
            "session on the target, which clears its undo history; when that history "
            "must survive, use fuzzy: exact fid_specific matches first, then the rest by "
            "instruction-byte similarity (same compiler only; review the scores). "
            'Example: "bsim"'
        )
    ),
]
Threshold = Annotated[
    float,
    Field(
        ge=0.3,
        le=1.0,
        description="fuzzy: lowest similarity score (0-1) accepted. Example: 0.75",
    ),
]
SIG_PAGE = 2000
# A fuzzy pair is kept only if it beats the next-best candidate for either side
# by this much; close calls are left unmatched rather than guessed.
FUZZY_MARGIN = 0.05
DEFAULT_THRESHOLD = 0.75
MAX_DIFF_OPS = 500
SourceDb = Annotated[
    str, Field(description='Database to copy from (the documented one). Example: "app_v1"')
]
TargetDb = Annotated[str, Field(description='Database to copy to. Example: "app_v2"')]
SessionName = Annotated[
    str,
    Field(
        description=(
            "Name for the Version Tracking session on the target; an open session of "
            'that name and source is reused. Example: "v1_to_v2"'
        )
    ),
]
SaveSource = Annotated[
    bool,
    Field(
        description=(
            "Save the source first if it has unsaved changes (VT reads its saved "
            "state); false refuses instead. A Ghidra Server source that is not "
            "checked out is read at its server version and cannot be saved. "
            "Example: true"
        )
    ),
]


async def _call(pool: WorkerPoolProvider, database: str, tool: str, params: dict) -> dict:
    from re_mcp.worker_provider import parse_result, require_success  # noqa: PLC0415

    worker = pool.resolve_worker(database)
    result = await pool.proxy_to_worker(worker, tool, params)
    data = parse_result(result)
    require_success(result, data, f"{tool} failed on {database}")
    return data


async def _hashes(pool, database: str, algorithm: str, names: str) -> list[dict]:
    items: list[dict] = []
    offset = 0
    while True:
        page = await _call(
            pool,
            database,
            "get_function_hashes",
            {"algorithm": algorithm, "names": names, "offset": offset, "limit": HASH_PAGE},
        )
        items.extend(page["items"])
        if not page.get("has_more"):
            return items
        offset += HASH_PAGE


def match_unique(source: list[dict], target: list[dict]) -> tuple[list[dict], int, int]:
    """Pair functions whose hash occurs exactly once on each side.

    Returns (matches, ambiguous_hashes, too_small).
    """
    src: dict[str, list[dict]] = defaultdict(list)
    tgt: dict[str, list[dict]] = defaultdict(list)
    too_small = 0
    for item in source:
        if item["hash"] is None:
            too_small += 1
        else:
            src[item["hash"]].append(item)
    for item in target:
        if item["hash"] is not None:
            tgt[item["hash"]].append(item)

    matches, ambiguous = [], 0
    for value, s_items in src.items():
        t_items = tgt.get(value)
        if not t_items:
            continue
        if len(s_items) != 1 or len(t_items) != 1:
            ambiguous += 1
            continue
        s, t = s_items[0], t_items[0]
        matches.append(
            {
                "source": {"address": s["address"], "name": s["name"]},
                "target": {
                    "address": t["address"],
                    "name": t["name"],
                    "is_default_name": t["is_default_name"],
                },
                "hash": value,
            }
        )
    matches.sort(key=lambda m: m["target"]["address"])
    return matches, ambiguous, too_small


# BinDiff's MD index (graph_util.h CalculateMdIndex): each CFG edge contributes
# 1 / sum(sqrt(w) * x) over (in, out degree of its source, in, out degree of its
# target, BFS level of source, of target), weights the primes below; summed in
# sorted order so the float is the same however the blocks are listed.
MD_WEIGHTS = (2.0, 3.0, 5.0, 7.0, 11.0, 13.0)
# Smallest function paired by MD index or mnemonics alone across the whole
# program; among a matched pair's neighbours any size is. Measured
# (matching-measurements.md "MD index"): MD index globally libsqlite3 +47 right /
# 1 wrong, liblzma +28 / 0 and +23 / 0.
MD_MIN_INSTRUCTIONS = 10
# Lowest similarity a pair made by MD index keeps: an equal shape with nothing
# else in common is a coincidence of small graphs.
MD_MIN_SCORE = 0.25


def md_index(succ: list[list[int]]) -> float | None:
    """BinDiff's MD index of a control-flow graph given as successor lists."""
    n = len(succ)
    edges = [(u, v) for u in range(n) for v in succ[u]]
    if not edges:
        return None
    ins, outs = [0] * n, [0] * n
    for u, v in edges:
        outs[u] += 1
        ins[v] += 1
    # Levels: breadth first from every block nothing jumps to.
    level = {v: 0 for v in range(n) if ins[v] == 0}
    queue = list(level)
    for u in queue:
        for v in succ[u]:
            if v not in level:
                level[v] = level[u] + 1
                queue.append(v)
    weights = [w**0.5 for w in MD_WEIGHTS]
    parts = []
    for u, v in edges:
        x = (ins[u], outs[u], ins[v], outs[v], level.get(u, 0), level.get(v, 0))
        parts.append(1.0 / sum(w * f for w, f in zip(weights, x, strict=True)))
    return sum(sorted(parts))


def _unique_md(sigs: list[dict], field: str = "md_index") -> dict:
    counts: dict = defaultdict(int)
    for x in sigs:
        if x.get(field) is not None:
            counts[x[field]] += 1
    return {x[field]: x for x in sigs if counts.get(x.get(field), 0) == 1}


def _md_pair(s_sig: dict, t_sig: dict, method: str) -> dict:
    return {
        "source": {"address": s_sig["address"], "name": s_sig["name"]},
        "target": {
            "address": t_sig["address"],
            "name": t_sig["name"],
            "is_default_name": t_sig["is_default_name"],
        },
        "score": similarity(s_sig, t_sig),
        "method": method,
    }


def match_md_index(source: list[dict], target: list[dict]) -> list[dict]:
    """Pairs whose control-flow graphs have an MD index unique on each side.

    BinDiff's flow-graph MD-index matcher: the shape of the graph (degrees and
    depth of every edge), blind to the instructions, so it survives register,
    constant and instruction-selection changes that sink a similarity score.
    """
    return _match_key(source, target, "md_index", "md_index")


def match_mnemonics(source: list[dict], target: list[dict]) -> list[dict]:
    """Pairs whose multiset of instruction mnemonics is unique on each side.

    BinDiff's prime signature (a product of one prime per mnemonic), kept as a
    hash of the sorted counts: the same instructions reordered or with other
    operands and addresses.
    """
    return _match_key(source, target, "mnemonic_hash", "mnemonics")


def _match_key(source: list[dict], target: list[dict], field: str, method: str) -> list[dict]:
    s_key = _unique_md([x for x in source if x["instructions"] >= MD_MIN_INSTRUCTIONS], field)
    t_key = _unique_md([x for x in target if x["instructions"] >= MD_MIN_INSTRUCTIONS], field)
    pairs = [_md_pair(s_key[k], t_key[k], method) for k in sorted(s_key.keys() & t_key.keys())]
    return [p for p in pairs if p["score"] >= MD_MIN_SCORE]


# Neighbourhood similarity (fuzzy + callgraph): the lowest score accepted among a
# matched pair's neighbours, and how many matched neighbours must agree on a pair
# scoring under the global threshold. Measured (matching-measurements.md "Call-graph
# propagation"): libsqlite3 3.40->3.46 precision 0.994 at recall 0.847 (fuzzy alone
# 0.998 / 0.437); without the support rule 0.984; liblzma's first wrong pair at 0.331.
# With the split-function rule (propagate's docstring) 0.9965 / 0.850.
NEIGHBOUR_THRESHOLD = 0.35
MIN_SUPPORT = 2


def _callers(callees: dict[str, list[str]]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = defaultdict(list)
    for caller, targets in callees.items():
        for target in targets:
            out[target].append(caller)
    return out


def propagate(
    matches: list[dict],
    source: list[dict],
    target: list[dict],
    source_callees: dict[str, list[str]],
    target_callees: dict[str, list[str]],
    signatures: tuple[list[dict], list[dict]] | None = None,
    threshold: float = 1.0,
) -> list[dict]:
    """New pairs found through the call graph of the pairs already made.

    BinDiff's propagation (differ.cc reruns its matchers on the unmatched
    neighbours of each matched pair), with Function ID's uniqueness rule kept
    local: for a matched pair, its unmatched callees (and, separately, callers)
    whose hash occurs exactly once among that pair's neighbours on each side are
    paired. Repeated until nothing new matches, then the globally ambiguous hash
    groups are refined: members whose matched callers and callees map onto each
    other, and the last member on each side once the rest are paired. Every new
    pair is queued in turn, so one seed can unlock a whole subtree.

    With signatures (algorithm fuzzy), the neighbours no hash pairs are then
    scored as match_fuzzy does, among that pair's neighbours only: a changed
    function competes with a few candidates there, not with the whole program,
    so NEIGHBOUR_THRESHOLD is lower than the global one. A pair scoring under
    threshold also needs MIN_SUPPORT matched callers or callees that map onto
    each other.

    A function split in two keeps its name on a small wrapper and moves its body
    into a new inner function, which then scores best. When more of the source
    function's mapped callers reach that candidate through one unmatched caller of
    it than call it directly, and that caller is no larger than the source
    function, the source pairs with that caller (the wrapper) instead:

        source:  p0, p1 -> old -> c0, c1
        target:  p0, p1 -> wrap -> inner -> c0, c1      old pairs with wrap
    """
    s_items = {i["address"]: i for i in source if i["hash"] is not None}
    t_items = {i["address"]: i for i in target if i["hash"] is not None}
    s_sigs = {x["address"]: x for x in signatures[0]} if signatures else {}
    t_sigs = {x["address"]: x for x in signatures[1]} if signatures else {}
    s_names = {**s_sigs, **s_items}
    t_names = {**t_sigs, **t_items}
    s_to_t = {m["source"]["address"]: m["target"]["address"] for m in matches}
    t_to_s = {t: s for s, t in s_to_t.items()}
    s_graph = (source_callees, _callers(source_callees))
    t_graph = (target_callees, _callers(target_callees))
    new: list[dict] = []
    queue: list[tuple[str, str]] = sorted(s_to_t.items(), reverse=True)

    def pair(s: str, t: str, how: str, score: float | None = None) -> None:
        s_to_t[s], t_to_s[t] = t, s
        queue.append((s, t))
        si, ti = s_names[s], t_names[t]
        found = {
            "source": {"address": s, "name": si["name"]},
            "target": {
                "address": t,
                "name": ti["name"],
                "is_default_name": ti["is_default_name"],
            },
            "method": how,
        }
        if score is None:
            found["hash"] = si["hash"]
        else:
            found["score"] = score
        new.append(found)

    def unique_by_hash(addresses, items, done) -> dict[str, str]:
        groups: dict[str, list[str]] = defaultdict(list)
        for a in addresses:
            if a in items and a not in done:
                groups[items[a]["hash"]].append(a)
        return {h: g[0] for h, g in groups.items() if len(g) == 1}

    def neighbours(s: str, t: str) -> None:
        for s_rel, t_rel in zip(s_graph, t_graph, strict=True):
            s_side = unique_by_hash(set(s_rel.get(s, ())), s_items, s_to_t)
            t_side = unique_by_hash(set(t_rel.get(t, ())), t_items, t_to_s)
            for h in sorted(s_side.keys() & t_side.keys()):
                if s_side[h] not in s_to_t and t_side[h] not in t_to_s:
                    pair(s_side[h], t_side[h], "callgraph")
            if not s_sigs:
                continue
            s_open = [
                s_sigs[a] for a in sorted(set(s_rel.get(s, ()))) if a in s_sigs and a not in s_to_t
            ]
            t_open = [
                t_sigs[a] for a in sorted(set(t_rel.get(t, ()))) if a in t_sigs and a not in t_to_s
            ]
            if s_open and t_open:
                s_md, t_md = _unique_md(s_open), _unique_md(t_open)
                for k in sorted(s_md.keys() & t_md.keys()):
                    score = similarity(s_md[k], t_md[k])
                    if score >= MD_MIN_SCORE:
                        pair(s_md[k]["address"], t_md[k]["address"], "callgraph", score)
                s_open = [x for x in s_open if x["address"] not in s_to_t]
                t_open = [x for x in t_open if x["address"] not in t_to_s]
            if s_open and t_open:
                for m in match_fuzzy(
                    s_open, t_open, NEIGHBOUR_THRESHOLD, rivals_from=NEIGHBOUR_THRESHOLD
                ):
                    a, b = m["source"]["address"], m["target"]["address"]
                    w = wrapper(a, b) if m["score"] < threshold else None
                    if w is not None:
                        if w in t_names:
                            # A wrapper too short for a signature scores 0: next to
                            # the body it lost, there is nothing left to compare.
                            score = similarity(s_sigs[a], t_sigs[w]) if w in t_sigs else 0.0
                            pair(a, w, "callgraph", score)
                        continue
                    if (
                        m["score"] < threshold
                        and len(context(a, s_graph, s_to_t) & context(b, t_graph, None))
                        < MIN_SUPPORT
                    ):
                        continue
                    pair(a, b, "callgraph", m["score"])

    def size(a: str, sigs: dict, items: dict) -> int:
        if a in sigs:
            return sigs[a]["instructions"]
        return items[a].get("code_units", 0) if a in items else 0

    def wrapper(a: str, b: str) -> str | None:
        """b's unmatched caller that a's mapped callers reach b through, if a wrapper."""
        mine = {s_to_t[n] for n in s_graph[1].get(a, ()) if n in s_to_t}
        b_callers = set(t_graph[1].get(b, ()))
        direct = len(mine & b_callers)
        best, via = None, direct
        for w in sorted(b_callers):
            if w == b or w in t_to_s:
                continue
            reach = len(mine & set(t_graph[1].get(w, ())))
            if reach > via:
                best, via = w, reach
        if best is None or size(best, t_sigs, t_items) > size(a, s_sigs, s_items):
            return None
        return best

    def context(a: str, graph, to_other: dict[str, str] | None) -> frozenset:
        keys = set()
        for rel, edges in zip(("callee", "caller"), graph, strict=True):
            for n in edges.get(a, ()):
                mapped = to_other.get(n) if to_other is not None else (n if n in t_to_s else None)
                if mapped is not None:
                    keys.add((rel, mapped))
        return frozenset(keys)

    def refine() -> bool:
        s_groups: dict[str, list[str]] = defaultdict(list)
        t_groups: dict[str, list[str]] = defaultdict(list)
        for a, i in s_items.items():
            s_groups[i["hash"]].append(a)
        for a, i in t_items.items():
            t_groups[i["hash"]].append(a)
        found = False
        for h in sorted(s_groups.keys() & t_groups.keys()):
            ss, ts = s_groups[h], t_groups[h]
            if len(ss) == 1 and len(ts) == 1:
                continue  # unique: match_unique's, or deliberately left alone
            s_open = [a for a in ss if a not in s_to_t]
            t_open = [a for a in ts if a not in t_to_s]
            if not s_open or not t_open:
                continue
            if len(s_open) == 1 and len(t_open) == 1:
                if len(s_open) < len(ss) and len(ss) == len(ts):
                    pair(s_open[0], t_open[0], "callgraph")
                    found = True
                continue
            s_keys = defaultdict(list)
            t_keys = defaultdict(list)
            for a in s_open:
                s_keys[context(a, s_graph, s_to_t)].append(a)
            for a in t_open:
                t_keys[context(a, t_graph, None)].append(a)
            for key in s_keys.keys() & t_keys.keys():
                if key and len(s_keys[key]) == 1 and len(t_keys[key]) == 1:
                    pair(s_keys[key][0], t_keys[key][0], "callgraph")
                    found = True
        return found

    while True:
        while queue:
            neighbours(*queue.pop())
        if not refine():
            return new


def reassign(
    matches: list[dict],
    source: list[dict],
    target: list[dict],
    source_callees: dict[str, list[str]],
    target_callees: dict[str, list[str]],
    signatures: tuple[list[dict], list[dict]] | None = None,
) -> list[dict]:
    """matches with each pair whose name moved to another function re-pointed there.

    A function split or turned into a dispatcher keeps its name on the entry
    point its callers call, while the old body (even byte for byte) lives on
    under a new name and is what the hash or similarity pairs with:

        source:  p0, p1 -> old             (pair old -> body, made by hash)
        target:  p0, p1 -> entry -> body   (or entry dispatches to body)

    When MIN_SUPPORT or more of the source function's callers are matched, none
    of their counterparts calls its target, and more than half of them call one
    unmatched function at most twice its size (an entry with an inlined fast
    path grows; a caller that inlined the whole function grows far more), the
    pair moves there. A function with no matched caller (called through a
    pointer) moves to an unmatched caller of its target that calls more than
    half (and MIN_SUPPORT or more) of the matched callees its target lacks, if
    that caller is no larger than the source function. Moved pairs get method
    "callgraph" and their similarity, 0.0 when either side has no signature.
    """
    s_items = {i["address"]: i for i in source}
    t_items = {i["address"]: i for i in target}
    s_sigs = {x["address"]: x for x in signatures[0]} if signatures else {}
    t_sigs = {x["address"]: x for x in signatures[1]} if signatures else {}
    s_callers, t_callers = _callers(source_callees), _callers(target_callees)
    s_to_t = {m["source"]["address"]: m["target"]["address"] for m in matches}
    t_to_s = {t: s for s, t in s_to_t.items()}

    def best(counts: dict[str, int]) -> tuple[int, str | None]:
        ranked = sorted(((k, w) for w, k in counts.items()), reverse=True)
        if not ranked or (len(ranked) > 1 and ranked[1][0] == ranked[0][0]):
            return 0, None
        return ranked[0]

    def size(a: str, items: dict) -> int:
        return items[a].get("code_units", 0) if a in items else 0

    def entry(a: str, b: str) -> str | None:
        def free(w: str) -> bool:
            return w != b and w not in t_to_s and w in t_items

        mine = {s_to_t[c] for c in set(s_callers.get(a, ())) if c in s_to_t and c != a}
        if mine:
            if len(mine) < MIN_SUPPORT or mine & set(t_callers.get(b, ())):
                return None
            votes = Counter(w for c in mine for w in set(target_callees.get(c, ())) if free(w))
            k, w = best(votes)
            if 2 * k <= len(mine) or size(w, t_items) > 2 * size(a, s_items):
                return None
            return w
        lost = {s_to_t[c] for c in set(source_callees.get(a, ())) if c in s_to_t}
        lost -= set(target_callees.get(b, ()))
        votes = {
            w: len(lost & set(target_callees.get(w, ())))
            for w in set(t_callers.get(b, ()))
            if free(w)
        }
        k, w = best(votes)
        if k < MIN_SUPPORT or 2 * k <= len(lost):
            return None
        return w if size(w, t_items) <= size(a, s_items) else None

    out = []
    for m in sorted(matches, key=lambda m: m["source"]["address"]):
        a, b = m["source"]["address"], m["target"]["address"]
        w = entry(a, b)
        if w is None:
            out.append(m)
            continue
        del t_to_s[b]
        s_to_t[a], t_to_s[w] = w, a
        ti = t_items[w]
        out.append(
            {
                "source": m["source"],
                "target": {
                    "address": w,
                    "name": ti["name"],
                    "is_default_name": ti["is_default_name"],
                },
                "method": "callgraph",
                "score": similarity(s_sigs[a], t_sigs[w]) if a in s_sigs and w in t_sigs else 0.0,
            }
        )
    return out


def _ratio(a: float, b: float) -> float:
    return 1.0 if a == b else 1.0 - abs(a - b) / max(a, b)


def _jaccard(a: list, b: list) -> float | None:
    sa, sb = set(a), set(b)
    if not sa and not sb:
        return None
    return len(sa & sb) / len(sa | sb)


def _multiset_overlap(a: list, b: list) -> float:
    if not a and not b:
        return 1.0
    from collections import Counter  # noqa: PLC0415

    ca, cb = Counter(a), Counter(b)
    return sum((ca & cb).values()) / max(len(a), len(b))


def similarity(a: dict, b: dict) -> float:
    """0-1 similarity of two function signatures (export_function_signatures).

    Shape counts (25%), callee/string/constant sets (45%, over the sets either
    side has) and address-free block hashes (30%). With no sets on either side
    the set share moves to the other two, so leaf functions can still match.
    """
    numeric = (
        0.35 * _ratio(a["instructions"], b["instructions"])
        + 0.25 * _ratio(a["blocks"], b["blocks"])
        + 0.20 * _ratio(a["edges"], b["edges"])
        + 0.20 * _ratio(a["calls"], b["calls"])
    )
    parts = [
        (0.5, _jaccard(a["callees"], b["callees"])),
        (0.3, _jaccard(a["strings"], b["strings"])),
        (0.2, _jaccard(a["constants"], b["constants"])),
    ]
    present = [(w, v) for w, v in parts if v is not None]
    structural = _multiset_overlap(a["block_hashes"], b["block_hashes"])
    if not present:
        return round(0.4 * numeric + 0.6 * structural, 4)
    sets = sum(w * v for w, v in present) / sum(w for w, _ in present)
    return round(0.25 * numeric + 0.45 * sets + 0.30 * structural, 4)


def match_fuzzy(
    source: list[dict],
    target: list[dict],
    threshold: float,
    margin: float = FUZZY_MARGIN,
    rivals_from: float | None = None,
) -> list[dict]:
    """One-to-one fuzzy matches, best score first, each clearly ahead of its rivals.

    A rival is any candidate scoring at least rivals_from (default threshold -
    margin): one just under the threshold still makes the best pair ambiguous.
    """
    floor = threshold - margin if rivals_from is None else rivals_from
    target_sorted = sorted(target, key=lambda t: t["instructions"])
    sizes = [t["instructions"] for t in target_sorted]
    import bisect  # noqa: PLC0415

    scored: list[tuple[float, int, int]] = []
    best_for: dict[tuple[str, int], list[float]] = defaultdict(list)
    for si, s_sig in enumerate(source):
        n = s_sig["instructions"]
        lo = bisect.bisect_left(sizes, n / 2)
        hi = bisect.bisect_right(sizes, n * 2)
        for ti in range(lo, hi):
            score = similarity(s_sig, target_sorted[ti])
            if score >= floor:
                best_for[("s", si)].append(score)
                best_for[("t", ti)].append(score)
            if score >= threshold:
                scored.append((score, si, ti))

    def runner_up(key: tuple[str, int]) -> float:
        values = sorted(best_for[key], reverse=True)
        return values[1] if len(values) > 1 else 0.0

    taken_s, taken_t, out = set(), set(), []
    for score, si, ti in sorted(scored, reverse=True):
        if si in taken_s or ti in taken_t:
            continue
        second = max(runner_up(("s", si)), runner_up(("t", ti)))
        if score - second < margin and second > 0:
            continue
        taken_s.add(si)
        taken_t.add(ti)
        s_sig, t_sig = source[si], target_sorted[ti]
        out.append(
            {
                "source": {"address": s_sig["address"], "name": s_sig["name"]},
                "target": {
                    "address": t_sig["address"],
                    "name": t_sig["name"],
                    "is_default_name": t_sig["is_default_name"],
                },
                "score": score,
                "second_best": second,
                "method": "fuzzy",
            }
        )
    return out


async def _signatures(pool, database: str, names: str) -> list[dict]:
    items: list[dict] = []
    offset = 0
    while True:
        page = await _call(
            pool,
            database,
            "export_function_signatures",
            {"names": names, "offset": offset, "limit": SIG_PAGE},
        )
        items.extend(page["items"])
        if not page.get("has_more"):
            return items
        offset += SIG_PAGE


async def find_matches(
    pool,
    source_db: str,
    target_db: str,
    algorithm: str,
    source_names: str,
    target_names: str,
    threshold: float,
    callgraph: bool = True,
) -> dict:
    """Exact (unique-hash) matches, plus fuzzy ones for algorithm="fuzzy"."""
    if algorithm in VT_ALGORITHMS:
        return await _vt_find_matches(
            pool, source_db, target_db, algorithm, source_names, target_names
        )
    exact_algo = "fid_specific" if algorithm == "fuzzy" else algorithm
    source = await _hashes(pool, source_db, exact_algo, source_names)
    target = await _hashes(pool, target_db, exact_algo, target_names)
    matches, ambiguous, too_small = match_unique(source, target)
    for m in matches:
        m["method"] = "exact"
    fuzzy_count = md_count = mnemonic_count = 0
    s_sigs: list[dict] = []
    t_sigs: list[dict] = []
    if algorithm == "fuzzy":
        done_s = {m["source"]["address"] for m in matches}
        done_t = {m["target"]["address"] for m in matches}
        s_sigs = [
            x
            for x in await _signatures(pool, source_db, source_names)
            if x["address"] not in done_s
        ]
        t_sigs = [
            x
            for x in await _signatures(pool, target_db, target_names)
            if x["address"] not in done_t
        ]
        fuzzy = match_fuzzy(s_sigs, t_sigs, threshold)
        fuzzy_count = len(fuzzy)
        matches = matches + fuzzy
        done_s |= {m["source"]["address"] for m in fuzzy}
        done_t |= {m["target"]["address"] for m in fuzzy}
        by_shape = match_md_index(
            [x for x in s_sigs if x["address"] not in done_s],
            [x for x in t_sigs if x["address"] not in done_t],
        )
        done_s |= {m["source"]["address"] for m in by_shape}
        done_t |= {m["target"]["address"] for m in by_shape}
        by_mnemonics = match_mnemonics(
            [x for x in s_sigs if x["address"] not in done_s],
            [x for x in t_sigs if x["address"] not in done_t],
        )
        md_count, mnemonic_count = len(by_shape), len(by_mnemonics)
        matches = matches + by_shape + by_mnemonics
    propagated = 0
    if callgraph:
        s_graph = (await _call(pool, source_db, "_call_graph", {}))["callees"]
        t_graph = (await _call(pool, target_db, "_call_graph", {}))["callees"]
        sigs = (s_sigs, t_sigs) if algorithm == "fuzzy" else None
        propagated = propagate(matches, source, target, s_graph, t_graph, sigs, threshold)
        matches = reassign(matches + propagated, source, target, s_graph, t_graph, sigs)
        by_method = Counter(m["method"] for m in matches)
        fuzzy_count, md_count = by_method["fuzzy"], by_method["md_index"]
        mnemonic_count, propagated = by_method["mnemonics"], by_method["callgraph"]
    matches = sorted(matches, key=lambda m: m["target"]["address"])
    return {
        "matches": matches,
        "ambiguous": ambiguous,
        "too_small": too_small,
        "source_hashed": len(source),
        "target_hashed": len(target),
        "fuzzy": fuzzy_count,
        "md_index": md_count,
        "mnemonics": mnemonic_count,
        "callgraph": propagated,
        "source_items": source,
        "target_items": target,
    }


VT_ALGORITHMS = ("vt", "bsim")
# BSim pairs below this confidence are dropped (accepted exact seeds are kept).
# Measured on two liblzma build pairs with debug-symbol truth: every pair under
# 10 was wrong (11 of 11), and none above it was lost (context/matching-measurements.md).
# 10 is also BSim's own default seed threshold.
BSIM_MIN_CONFIDENCE = 10.0
MATCH_SESSION = "match_functions"


def _names_ok(is_default: bool, names: str) -> bool:
    return names == "all" or (names == "named") != is_default


async def vt_prepare(
    pool, source_db: str, target_db: str, session_name: str, save_source: bool, replace: bool
) -> dict:
    """Open VT session *session_name* in the target worker, the source read from disk.

    The target worker reads the source's SAVED state from its project, so a
    source with unsaved changes is saved first (save_source) or refused.
    """
    from re_mcp_ghidra.exceptions import GhidraError  # noqa: PLC0415

    if source_db == target_db:
        raise GhidraError("Source and target are the same database.", error_type="InvalidArguments")
    info = await _call(pool, source_db, "_vt_source_info", {})
    if info["changed"]:
        if not info.get("can_save", True):
            raise GhidraError(
                f"{source_db} has unsaved changes but is read-only (a Ghidra Server file "
                "that is not checked out?), and Version Tracking reads its saved state. "
                "checkout_file and save, or undo the changes to track the server version.",
                error_type="UnsavedSource",
            )
        if not save_source:
            raise GhidraError(
                f"{source_db} has unsaved changes, and Version Tracking reads its saved "
                "state. Save it (save_database) or pass save_source=true.",
                error_type="UnsavedSource",
            )
        await _call(pool, source_db, "save_database", {"comment": "before version tracking"})
    return await _call(
        pool,
        target_db,
        "_vt_open",
        {
            "source_project": info["project"],
            "source_program": info["program"],
            "session_name": session_name,
            "replace": replace,
            "source_url": info.get("server_url"),
            "source_version": info.get("version"),
        },
    )


async def _vt_find_matches(
    pool, source_db: str, target_db: str, algorithm: str, source_names: str, target_names: str
) -> dict:
    await vt_prepare(pool, source_db, target_db, MATCH_SESSION, True, True)
    found = await _call(
        pool, target_db, "_vt_match", {"session_name": MATCH_SESSION, "algorithm": algorithm}
    )
    kept = [
        p
        for p in found["pairs"]
        if algorithm != "bsim"
        or p["status"] == "accepted"
        or p["confidence"] >= BSIM_MIN_CONFIDENCE
    ]
    matches = [
        {
            "source": {"address": p["source"], "name": p["source_name"]},
            "target": {
                "address": p["destination"],
                "name": p["destination_name"],
                "is_default_name": p["destination_is_default_name"],
            },
            "method": algorithm,
            "correlators": p["correlators"],
            "score": round(p["similarity"], 4),
            "confidence": round(p["confidence"], 4),
        }
        for p in kept
        if _names_ok(p["source_is_default_name"], source_names)
        and _names_ok(p["destination_is_default_name"], target_names)
    ]
    return {
        "matches": matches,
        "ambiguous": 0,
        "too_small": 0,
        "source_hashed": 0,
        "target_hashed": 0,
        "fuzzy": 0,
        "session": MATCH_SESSION,
        "runs": found["runs"],
        "low_confidence_dropped": len(found["pairs"]) - len(kept),
    }


FACTS_PAGE = 2000
UNMATCHED_SHOWN = 50


async def _facts(pool, database: str, addresses: list[str], body_bytes: bool) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for i in range(0, len(addresses), FACTS_PAGE):
        page = await _call(
            pool,
            database,
            "_function_facts",
            {"addresses": addresses[i : i + FACTS_PAGE], "body_bytes": body_bytes},
        )
        out.update({f["address"]: f for f in page["items"]})
    return out


def classify_changes(
    matches: list[dict], src_facts: dict[str, dict], dst_facts: dict[str, dict]
) -> tuple[list[dict], int]:
    """Changed pairs, most changed first, and the number of identical pairs.

    A pair changed when it was not paired by hash ("code"), its callees
    differ ("callees": catches a swapped call target with otherwise identical
    code), its body size differs ("size"), or, when body digests were taken,
    its bytes differ ("bytes": address-dependent, so noisy on relinked
    images; an unreadable body counts as differing). A callee that is itself
    matched compares as its pair, so renaming it on one side (or changing its
    code) does not make its callers look changed; others compare by name, or
    by Function ID hash when unnamed.
    """
    to_target = {m["source"]["address"]: m["target"]["address"] for m in matches}
    matched_targets = set(to_target.values())

    def keyed(callees: list[dict], side: str) -> dict[str, str]:
        out = {}
        for c in callees:
            if side == "source" and c["address"] in to_target:
                key = "pair:" + to_target[c["address"]]
            elif side == "target" and c["address"] in matched_targets:
                key = "pair:" + c["address"]
            else:
                key = c["identity"]
            out[key] = c["name"]
        return out

    changed, identical = [], 0
    for m in matches:
        a = src_facts.get(m["source"]["address"], {})
        b = dst_facts.get(m["target"]["address"], {})
        kinds = []
        same_code = m.get("method") == "exact" or "hash" in m
        if not same_code:
            kinds.append("code")
        ka, kb = keyed(a.get("callees", []), "source"), keyed(b.get("callees", []), "target")
        added = sorted(kb[k] for k in kb.keys() - ka.keys())
        removed = sorted(ka[k] for k in ka.keys() - kb.keys())
        if added or removed:
            kinds.append("callees")
        size_delta = b.get("size", 0) - a.get("size", 0)
        if size_delta:
            kinds.append("size")
        if "body" in a and "body" in b and (a["body"] is None or a["body"] != b["body"]):
            kinds.append("bytes")
        if not kinds:
            identical += 1
            continue
        changed.append(
            {
                "source": m["source"],
                "target": m["target"],
                "similarity": 1.0 if same_code else m.get("score", 0.0),
                "change_types": kinds,
                "size_delta": size_delta,
                "callees_added": added,
                "callees_removed": removed,
            }
        )
    changed.sort(
        key=lambda c: (
            c["similarity"],
            -len(c["change_types"]),
            -(len(c["callees_added"]) + len(c["callees_removed"])),
            -abs(c["size_delta"]),
            c["target"]["address"],
        )
    )
    return changed, identical


def unmatched(items: list[dict], matched: set[str]) -> dict:
    rest = [i for i in items if i["address"] not in matched]
    return {
        "total": len(rest),
        "too_small": sum(1 for i in rest if i.get("too_small")),
        "items": [{"address": i["address"], "name": i["name"]} for i in rest[:UNMATCHED_SHOWN]],
    }


def register_matching_tools(mcp: FastMCP, pool: WorkerPoolProvider) -> None:
    @mcp.tool(annotations={"title": "Match Functions", "readOnlyHint": True})
    async def match_functions(
        source_database: SourceDb,
        target_database: TargetDb,
        algorithm: Algorithm = "fid_specific",
        source_names: Annotated[
            Literal["all", "named", "unnamed"],
            Field(description='Which source functions to match. Example: "named"'),
        ] = "named",
        target_names: Annotated[
            Literal["all", "named", "unnamed"],
            Field(description='Which target functions to match. Example: "unnamed"'),
        ] = "all",
        threshold: Threshold = DEFAULT_THRESHOLD,
        callgraph: Annotated[
            bool,
            Field(
                description="Also pair the neighbours of matched pairs by call graph "
                "(not vt/bsim, which do their own). Example: true"
            ),
        ] = True,
        offset: Annotated[int, Field(ge=0, description="Skip this many matches. Example: 0")] = 0,
        limit: Annotated[
            int, Field(ge=1, le=5000, description="Most matches to return. Example: 200")
        ] = 200,
    ) -> dict:
        """Find the same functions in two open databases (e.g. two builds).

        Read-only. Use before propagate_documentation to see what would match.
        A hash counts only when it occurs exactly once in each database
        (repeats are counted in ambiguous). fuzzy adds one-to-one similarity
        matches, each at least threshold and clearly ahead of its next-best,
        then pairs whose control-flow shape (BinDiff's MD index, method
        "md_index") or mnemonic counts (method "mnemonics") are unique on each
        side. callgraph then pairs the callers and callees of matched pairs
        (method "callgraph"): by a hash unique among them, and with fuzzy by
        shape and similarity among them (a function split into a wrapper and a
        new body pairs with the wrapper); on a large library this doubled
        fuzzy's recall. Last, a pair whose source callers all moved to a new
        entry point (a split or a dispatcher) moves there, method "callgraph".
        Returns {algorithm, matched, fuzzy, md_index, mnemonics, callgraph,
        matches: [{source: {address, name}, target:
        {address, name, is_default_name}, method, hash | score, second_best |
        correlators}] (one page, by target address), has_more, ambiguous,
        source_too_small, source_hashed, target_hashed}.
        """
        found = await find_matches(
            pool,
            source_database,
            target_database,
            algorithm,
            source_names,
            target_names,
            threshold,
            callgraph,
        )
        matches = found["matches"]
        return {
            "algorithm": algorithm,
            "matched": len(matches),
            "fuzzy": found["fuzzy"],
            "md_index": found.get("md_index", 0),
            "mnemonics": found.get("mnemonics", 0),
            "callgraph": found.get("callgraph", 0),
            "matches": matches[offset : offset + limit],
            "has_more": offset + limit < len(matches),
            "ambiguous": found["ambiguous"],
            "source_too_small": found["too_small"],
            "source_hashed": found["source_hashed"],
            "target_hashed": found["target_hashed"],
            **{k: found[k] for k in ("session", "low_confidence_dropped") if k in found},
        }

    @mcp.tool(annotations={"title": "Propagate Documentation"})
    async def propagate_documentation(
        source_database: SourceDb,
        target_database: TargetDb,
        algorithm: Algorithm = "fid_specific",
        fields: Annotated[
            list[
                Literal[
                    "name",
                    "prototype",
                    "plate",
                    "comments",
                    "labels",
                    "locals",
                    "tags",
                    "no_return",
                ]
            ],
            Field(
                description=(
                    "What to copy. comments and labels need bodies of identical layout. "
                    'Example: ["name", "prototype", "plate"]'
                )
            ),
        ] = list(FIELDS),  # noqa: B006 -- pydantic copies the default; never mutated
        overwrite: Annotated[
            Literal["default_only", "always"],
            Field(
                description=(
                    "default_only (default): fill in only what the target still has as "
                    "analysis defaults; always: replace the target's own work too. "
                    'Example: "default_only"'
                )
            ),
        ] = "default_only",
        dry_run: Annotated[
            bool,
            Field(description="Apply, report, then roll everything back. Example: true"),
        ] = False,
        max_functions: Annotated[
            int,
            Field(ge=1, le=20000, description="Most matches to apply. Example: 2000"),
        ] = DEFAULT_MAX_FUNCTIONS,
        threshold: Threshold = DEFAULT_THRESHOLD,
    ) -> dict:
        """Copy names, prototypes and comments to the matching functions of another database.

        Use when a new build or a related binary contains functions you already
        documented. Matches named source functions as match_functions does (by
        unique hash, or also by similarity with algorithm="bsim"), copies the data
        types their prototypes and locals use, then applies everything to the target as ONE change: one undo step
        "MCP: propagate from <source>"; any error rolls all of it back. Save the
        target afterwards. Returns {matched, applied: {field: count}, skipped:
        [{address, field, reason}], types_added, ambiguous, dry_run, undo_name,
        revision}.
        """
        found = await find_matches(
            pool, source_database, target_database, algorithm, "named", "all", threshold
        )
        matches, ambiguous = found["matches"][:max_functions], found["ambiguous"]
        if not matches:
            return {
                "matched": 0,
                "applied": {},
                "skipped": [],
                "types_added": [],
                "ambiguous": ambiguous,
                "dry_run": dry_run,
                "undo_name": None,
                "revision": None,
            }

        docs: list[dict] = []
        for start in range(0, len(matches), DOC_EXPORT_CHUNK):
            chunk = matches[start : start + DOC_EXPORT_CHUNK]
            ops = [
                {
                    "tool": "get_function_documentation",
                    "params": {"address": m["source"]["address"]},
                }
                for m in chunk
            ]
            out = await _call(pool, source_database, "_batch", {"ops": ops, "dry_run": True})
            docs.extend(out["results"])

        paths = sorted({p for d in docs for p in d.get("types_used", [])})
        workdir = tempfile.mkdtemp(prefix="ghidra-mcp-types-")
        archive = os.path.join(workdir, "types.gdt")
        try:
            await _call(
                pool, source_database, "_export_types", {"paths": paths, "archive": archive}
            )
            entries = [
                {"address": m["target"]["address"], "documentation": d}
                for m, d in zip(matches, docs, strict=True)
            ]
            result = await _call(
                pool,
                target_database,
                "_batch",
                {
                    "ops": [
                        {"tool": "_import_types", "params": {"archive": archive}},
                        {
                            "tool": "apply_function_documentation",
                            "params": {
                                "entries": entries,
                                "fields": fields,
                                "overwrite": overwrite,
                            },
                        },
                    ],
                    "label": f"propagate from {source_database}",
                    "dry_run": dry_run,
                },
            )
        finally:
            shutil.rmtree(workdir, ignore_errors=True)

        imported, report = result["results"]
        return {
            "matched": len(matches),
            "fuzzy": found["fuzzy"],
            "applied": report["applied"],
            "skipped": report["skipped"],
            "types_added": imported["added"],
            "ambiguous": ambiguous,
            "dry_run": dry_run,
            "undo_name": result.get("undo_name"),
            "revision": result.get("revision"),
        }

    @mcp.tool(annotations={"title": "Diff Strings", "readOnlyHint": True})
    async def diff_strings(
        source_database: Annotated[str, Field(description='The older build. Example: "app_v1"')],
        target_database: Annotated[str, Field(description='The newer build. Example: "app_v2"')],
        what: Annotated[
            Literal["strings", "data"],
            Field(
                description=(
                    "strings: defined string values; data: other defined data as "
                    'type=value (pointers by target name). Example: "strings"'
                )
            ),
        ] = "strings",
        limit: Annotated[
            int, Field(ge=1, le=5000, description="Most values per side. Example: 200")
        ] = 200,
    ) -> dict:
        """List strings (or defined data) added or removed between two builds.

        Use with diff_programs to spot new URLs, commands, error messages,
        keys or protocol constants. Values are compared as a multiset,
        ignoring addresses. Returns {what, source_total, target_total, added:
        [{value, count}], removed: [{value, count}], added_total,
        removed_total}; added and removed each hold at most limit values.
        """
        from collections import Counter  # noqa: PLC0415

        a = Counter(
            (await _call(pool, source_database, "_defined_values", {"what": what}))["values"]
        )
        b = Counter(
            (await _call(pool, target_database, "_defined_values", {"what": what}))["values"]
        )
        added = sorted((b - a).items())
        removed = sorted((a - b).items())
        return {
            "what": what,
            "source_total": sum(a.values()),
            "target_total": sum(b.values()),
            "added": [{"value": v, "count": n} for v, n in added[:limit]],
            "removed": [{"value": v, "count": n} for v, n in removed[:limit]],
            "added_total": len(added),
            "removed_total": len(removed),
        }

    @mcp.tool(annotations={"title": "Diff Programs", "readOnlyHint": True})
    async def diff_programs(
        source_database: Annotated[str, Field(description='The older build. Example: "app_v1"')],
        target_database: Annotated[str, Field(description='The newer build. Example: "app_v2"')],
        include_body_bytes: Annotated[
            bool,
            Field(
                description=(
                    "Also flag pairs whose raw bytes differ (address-dependent: noisy "
                    "when the image was relinked). Example: false"
                )
            ),
        ] = False,
        threshold: Threshold = DEFAULT_THRESHOLD,
        offset: Annotated[int, Field(ge=0, description="Skip this many changes. Example: 0")] = 0,
        limit: Annotated[
            int, Field(ge=1, le=5000, description="Most changes to return. Example: 100")
        ] = 100,
    ) -> dict:
        """Summarise what changed between two builds, function by function.

        Use to triage a patch or a new version: matches every function
        (match_functions with algorithm fuzzy), then flags each pair whose
        code (hash), callees, size or optionally bytes differ; diff_functions_across
        shows one pair in detail. Changes are ranked least similar first.
        Unmatched functions are new, removed, too small to hash or ambiguous;
        they are listed, not guessed. Returns {matched: {identical, changed},
        changes: [{source, target, similarity, change_types, size_delta,
        callees_added, callees_removed}] (one page), has_more, source_unmatched,
        target_unmatched: {total, too_small, items}, analysis_warning}.
        """
        found = await find_matches(
            pool, source_database, target_database, "fuzzy", "all", "all", threshold
        )
        matches = found["matches"]
        src = await _facts(
            pool, source_database, [m["source"]["address"] for m in matches], include_body_bytes
        )
        dst = await _facts(
            pool, target_database, [m["target"]["address"] for m in matches], include_body_bytes
        )
        changed, identical = classify_changes(matches, src, dst)
        warning = None
        for name, items in (
            (source_database, found["source_items"]),
            (target_database, found["target_items"]),
        ):
            tiny = sum(1 for i in items if i.get("size", 0) <= 1)
            if not items or tiny * 2 > len(items):
                warning = (
                    f"{name}: most functions have bodies of 1 byte or none; run "
                    "auto-analysis (wait_for_analysis) before diffing."
                )
        return {
            "matched": {"identical": identical, "changed": len(changed)},
            "changes": changed[offset : offset + limit],
            "has_more": offset + limit < len(changed),
            "source_unmatched": unmatched(
                found["source_items"], {m["source"]["address"] for m in matches}
            ),
            "target_unmatched": unmatched(
                found["target_items"], {m["target"]["address"] for m in matches}
            ),
            "analysis_warning": warning,
        }

    @mcp.tool(annotations={"title": "Diff Functions Across Databases", "readOnlyHint": True})
    async def diff_functions_across(
        database_a: Annotated[str, Field(description='First database. Example: "app_v1"')],
        address_a: Annotated[
            str, Field(description='Function in database_a. Example: "parse_packet"')
        ],
        database_b: Annotated[str, Field(description='Second database. Example: "app_v2"')],
        address_b: Annotated[str, Field(description='Function in database_b. Example: "0x401230"')],
        level: Annotated[
            Literal["instructions", "decompiled"],
            Field(
                description=(
                    "instructions: normalised instruction lines; decompiled: C lines, "
                    'decompiler artifacts separated. Example: "decompiled"'
                )
            ),
        ] = "instructions",
        include_artifacts: Annotated[
            bool,
            Field(
                description=(
                    "decompiled only: also show hunks that differ only by renumbered "
                    "variables or string labels. Example: false"
                )
            ),
        ] = False,
    ) -> dict:
        """Diff a function in one database against one in another.

        Use after match_functions to see what changed between builds (a fuzzy
        match, or a patched copy); diff_functions compares two functions within
        one database. instructions: branch targets become instruction indexes
        and calls become callee names, so moved code compares equal.
        decompiled: C lines with load addresses masked; hunks that only
        renumber auto variables or move string labels go to suppressed.
        Returns {a, b, level, similarity, a_instructions, b_instructions, ops
        (instructions), hunks and suppressed (decompiled), truncated}.
        """
        import difflib  # noqa: PLC0415

        if level == "decompiled":
            from re_mcp_ghidra.cdiff import diff_c  # noqa: PLC0415

            a = await _call(pool, database_a, "_decompiled_lines", {"address": address_a})
            b = await _call(pool, database_b, "_decompiled_lines", {"address": address_b})
            d = diff_c(a["lines"], b["lines"], include_artifacts)
            return {
                "a": {"database": database_a, "address": a["address"], "name": a["name"]},
                "b": {"database": database_b, "address": b["address"], "name": b["name"]},
                "level": level,
                "similarity": d["similarity"],
                "a_instructions": d["a_lines"],
                "b_instructions": d["b_lines"],
                "ops": [],
                "hunks": d["hunks"],
                "suppressed": d["suppressed"],
                "truncated": d["truncated"],
            }

        a = await _call(pool, database_a, "_normalized_instructions", {"address": address_a})
        b = await _call(pool, database_b, "_normalized_instructions", {"address": address_b})
        la, lb = a["lines"], b["lines"]
        matcher = difflib.SequenceMatcher(a=la, b=lb, autojunk=False)
        ops = [
            {
                "kind": tag,
                "a": la[i1:i2] if tag != "equal" else [f"... {i2 - i1} equal"],
                "b": lb[j1:j2] if tag != "equal" else [],
            }
            for tag, i1, i2, j1, j2 in matcher.get_opcodes()
        ]
        return {
            "a": {"database": database_a, "address": a["address"], "name": a["name"]},
            "b": {"database": database_b, "address": b["address"], "name": b["name"]},
            "level": level,
            "similarity": round(matcher.ratio(), 4),
            "a_instructions": len(la),
            "b_instructions": len(lb),
            "ops": ops[:MAX_DIFF_OPS],
            "truncated": len(ops) > MAX_DIFF_OPS,
        }

    @mcp.tool(annotations={"title": "Version Track"})
    async def version_track(
        source_database: SourceDb,
        target_database: TargetDb,
        correlators: Annotated[
            list[
                Literal[
                    "exact_bytes",
                    "exact_instructions",
                    "exact_mnemonics",
                    "symbol_name",
                    "similar_symbol_name",
                    "duplicate_symbol_name",
                    "exact_data",
                    "similar_data",
                    "duplicate_data",
                    "duplicate_function",
                    "function_reference",
                    "data_reference",
                    "combined_reference",
                    "bsim",
                ]
            ],
            Field(
                min_length=1,
                description=(
                    "Ghidra correlators to run, in order. Reference correlators only find "
                    "matches next to ACCEPTED ones: accept first (apply_version_tracking), "
                    "then version_track_correlate. bsim decompiles both programs (slow). "
                    'Example: ["exact_bytes", "exact_instructions", "symbol_name"]'
                ),
            ),
        ] = ["exact_bytes", "exact_instructions", "symbol_name", "duplicate_function"],  # noqa: B006 -- pydantic copies the default
        session_name: SessionName = "default",
        save_source: SaveSource = True,
        limit: Annotated[
            int, Field(ge=1, le=5000, description="Best-view matches to return. Example: 100")
        ] = 100,
    ) -> dict:
        """Open a Ghidra Version Tracking session between two databases and correlate.

        Use to port work from one build to another with Ghidra's own matching
        and markup rules. The session lives in the TARGET database's worker
        (the source is read from its saved project, or from the Ghidra Server
        when it is a versioned file not checked out) until close_version_track
        or the target closes. Opening it clears the target's undo history
        (Ghidra joins the two undo stacks). Continue on the target with
        version_track_matches, apply_version_tracking, version_track_correlate.
        Returns {session, runs: [{correlator, matches, seconds}], matches:
        {items (best view), total, has_more}, undo_history_cleared, warnings}.
        """
        opened = await vt_prepare(
            pool, source_database, target_database, session_name, save_source, False
        )
        runs = await _call(
            pool,
            target_database,
            "version_track_correlate",
            {"session_name": session_name, "correlators": correlators},
        )
        matches = await _call(
            pool,
            target_database,
            "version_track_matches",
            {"session_name": session_name, "limit": limit},
        )
        return {
            "session": session_name,
            "reused": opened["reused"],
            "runs": runs["runs"],
            "matches": matches,
            "undo_history_cleared": opened["undo_history_cleared"],
            "warnings": opened.get("warnings", []),
        }

    @mcp.tool(annotations={"title": "Auto Version Track"})
    async def auto_version_track(
        source_database: SourceDb,
        target_database: TargetDb,
        session_name: SessionName = "auto",
        save_source: SaveSource = True,
        options: Annotated[
            dict[str, bool | int | float] | None,
            Field(
                description=(
                    "Ghidra Auto Version Tracking options by name; unset ones keep "
                    "Ghidra's defaults (all correlators, implied matches, min votes 2, "
                    "max conflicts 0, function min length 10). "
                    'Example: {"Run Duplicate Function Correlator": false}'
                )
            ),
        ] = None,
        timeout_s: Annotated[
            int,
            Field(
                ge=1,
                le=3600,
                description="Give up (and keep nothing) after this many seconds. Example: 600",
            ),
        ] = 600,
    ) -> dict:
        """Run Ghidra's Auto Version Tracking: correlate, accept and apply markup in one go.

        Use to carry names, signatures and comments from a documented build to
        a new one without reviewing pairs. Ghidra accepts only well-supported
        matches and applies their markup to the TARGET as one undo step (which
        also reverts the session's statuses). Opening the session clears the
        target's undo history. Save the target afterwards. Returns {session,
        status, accepted, associations: {status: count}, seconds,
        undo_history_cleared}.
        """
        opened = await vt_prepare(
            pool, source_database, target_database, session_name, save_source, False
        )
        result = await _call(
            pool,
            target_database,
            "_vt_auto",
            {"session_name": session_name, "options": options or {}, "timeout_s": timeout_s},
        )
        return {
            "session": session_name,
            **result,
            "undo_history_cleared": opened["undo_history_cleared"],
            "warnings": opened.get("warnings", []),
        }
