# Function matching: precision and recall (spec §3.5)

Measured 2026-11-23 on Ghidra 12.0.3 / JDK 21, through the MCP server
(`match_functions`, `auto_version_track`). Harness: a client script that opens
both builds, names every source function from its `-dbgsym` symbol table (a
documented source), leaves the target as shipped (exported names only), runs one
method, and scores the pairs.

- Truth: a pair is correct when both addresses carry the same debug-symbol name,
  and that name occurs exactly once in each build.
- Scored: source functions of at least 10 instructions whose name is unique in
  both builds. Recall = correct / scored; precision = correct / scored pairs
  returned.
- Corpus: Debian `liblzma5` + `liblzma5-dbgsym` (downloaded, nothing compiled):
  5.4.1-1+deb12u1 -> 5.8.1-1+deb13u2 (large gap: three minor versions, a
  compiler change), and 5.8.1-1+deb13u2 -> 5.8.4-1 (close pair).
- Seconds are the matching call only, on a shared, memory-pressed machine;
  compare them within a row set, not across runs.

## 5.4.1 -> 5.8.1 (267 scored functions)

| Method | Pairs | Correct | Wrong | Precision | Recall | Seconds |
|---|---|---|---|---|---|---|
| fid_specific | 7 | 7 | 0 | 1.000 | 0.026 | 48.2 (incl. warm-up) |
| fuzzy | 73 | 72 | 1 | 0.986 | 0.270 | 5.4 |
| vt | 11 | 11 | 0 | 1.000 | 0.041 | 1.5 |
| bsim (no cut) | 240 | 235 | 5 | 0.979 | 0.880 | 17.5 |
| auto_version_track | 91 | 91 | 0 | 1.000 | 0.341 | 3.4 |

## 5.8.1 -> 5.8.4 (296 scored functions)

| Method | Pairs | Correct | Wrong | Precision | Recall | Seconds |
|---|---|---|---|---|---|---|
| fid_specific | 43 | 43 | 0 | 1.000 | 0.145 | 2.6 |
| fuzzy | 65 | 65 | 0 | 1.000 | 0.220 | 11.5 |
| vt | 69 | 69 | 0 | 1.000 | 0.233 | 1.6 |
| bsim (no cut) | 251 | 242 | 9 | 0.964 | 0.818 | 18.6 |
| auto_version_track | 132 | 130 | 2 | 0.985 | 0.439 | 7.5 |

## BSim by confidence

| Cut | 5.4->5.8 precision / recall | 5.8.1->5.8.4 precision / recall |
|---|---|---|
| none | 0.979 / 0.880 | 0.964 / 0.818 |
| >= 10 | 0.987 / 0.880 | 0.988 / 0.818 |
| >= 15 | 0.996 / 0.843 | 0.985 / 0.662 |
| >= 60 | 0.992 / 0.479 | 1.000 / 0.382 |

All 11 BSim pairs under confidence 10 were wrong; no correct pair was under 10.
The wrong pairs left at >= 10 are mostly identical-body functions
(`block_decoder_end` / `lzip_decoder_end`, `index_stream_end` /
`index_tree_node_end`: same code, so no matcher can tell them apart by body)
plus `lzma_crc32` and `get_progress`.

## Ghidra 12.2 (measured 2026-11-29)

Same corpus, harness and truth, on Ghidra 12.2 / JDK 25 after the VT import-space fix
(5564399). The harness now skips `EXTERNAL:` pairs, which `auto_version_track` returns
since that fix (imports are never scored functions). Nothing else ran during the runs.

| Method | 5.4.1->5.8.1 P / R (177 scored) | 5.8.1->5.8.4 P / R (184 scored) |
|---|---|---|
| fid_specific | 1.000 / 0.034 | 1.000 / 0.109 |
| fuzzy | 1.000 / 0.316 | 1.000 / 0.212 |
| vt | 1.000 / 0.576 | 1.000 / 0.647 |
| bsim (confidence >= 10) | 1.000 / 0.961 | 1.000 / 0.929 |
| auto_version_track | 1.000 / 0.497 | 1.000 / 0.560 |

**Not comparable with the 12.0.3 tables above: the scored set is smaller.** Ghidra
12.2's own auto-analysis creates far fewer functions on this library. Stock
`analyzeHeadless` and this server agree on each version (5.4.1 build):

| | getFunctionCount | non-external | debug-truth functions with no function |
|---|---|---|---|
| 12.0.3 (stock and ours) | 521 | 487 | 0 |
| 12.2 (stock and ours) | 379 | 345 | 135 of the 348 unique ones |

127 of the 135 are `LOCAL` (static) functions that 12.2 did disassemble but did not
make functions: no function contains them, and their only references are DATA /
INDIRECTION (function-pointer tables). The others are `.cold` parts. The analyzer
sets differ only by three analyzers new in 12.2 (`Disassemble`, `Source Language
Support`, `Variadic Function Signature Override`); the 12.2 change history has no
entry that names this, the nearest being GP-7084 (OperandReferenceAnalyzer) and
GP-7090 (Address Table Analyzer). The functions
dropped are the ones that were hardest to match (the old wrong BSim pairs were
identical-body static functions), so the perfect precision above is partly a smaller,
easier set.

### Cause (bisected 2026-11-29)

Stock `analyzeHeadless` on the same liblzma: 12.0.3 521, **12.1.4 521**, 12.2 379, so the
change is in 12.2. Neither changed default explains it (12.2 with `Source Language Support`
off: 379; with `Variadic Function Signature Override` off: 379). On 12.1.4, turning off
single analyzers moves the count by at most 6, except `GCC Exception Handlers`: 398.

Source diff (Base-src.zip 12.1.4 vs 12.2), `FrameDescriptionEntry`: 12.1.4 ran
`CreateFunctionCmd(pcBeginAddr)` for every FDE; 12.2 only schedules disassembly there
unless a function exists ("pcBeginAddr is not necessarily a function start, but it is
code"; aimed at `.cold` parts). Deliberate, and there is no option to undo it. Static
functions reached only through pointer tables lost their only creator, and their callees
went with them. Of the 142 entries 12.1.4 has and 12.2 lacks, all are disassembled on
12.2 and 139 carry an INDIRECTION reference from `.eh_frame_hdr`.

Restore measured on 12.2 (post-script): for each `.eh_frame_hdr` target that is an
instruction and inside **no** function, `CreateFunctionCmd`, then `analyzeChanges`. 707
targets: 354 not code (FDE records), 218 already inside a function, 135 created. Result
514 functions (12.1.4: 521), none 12.1.4 lacks. The 7 still missing: 4 `.cold` parts 12.2
keeps inside their parent (12.1.4 split them off, three named `default`) and 3 jump-only
blocks inside `lzma_index_hash_decode` and one restored function (one a switch case).
These are the parts 12.2's change was meant to stop splitting off. Scripts:
`context/measure/fde/` (git-excluded; `RestoreFdeFunctions.java` is the restore,
`run.sh` drives `analyzeHeadless`, corpus as in the handoff).

Consequence for the defaults: on 12.2's own function set, bsim beats fuzzy on recall
at equal precision on both pairs, which passes the spec's adoption rule; on 12.0.3's
larger set it failed the close pair. Decide only after scoring on a common set (score
12.0.3's results restricted to 12.2's 177/184, or re-run 12.0.3 with this harness).

## Decisions

- **fuzzy stays the default fuzzy engine.** The spec's rule was "adopt bsim if
  it beats fuzzy on recall at >= equal precision". Recall: bsim 3-4x higher on
  both pairs. Precision at the >= 10 cut: 0.987 vs 0.986 on the large gap
  (passes), 0.988 vs 1.000 on the close pair (fails).
- **`algorithm="bsim"` drops pairs under confidence 10** (`BSIM_MIN_CONFIDENCE`
  in `matching.py`), keeping accepted exact seeds. Re-measured with the cut in
  the server: 238 pairs, 3 wrong, 0.987 / 0.880 (large gap); 245 pairs, 3 wrong,
  0.988 / 0.818 (close pair). Precision up, recall unchanged.
- `vt` (exact seeds, then `combined_reference`) was only as good as its seeds:
  4% recall across the large gap, where few functions are byte-identical.
  **Seeding also from `symbol_name`** (identical names: the exported functions)
  fixed that. Re-measured, vt / bsim precision / recall:

  | Pair | vt before | vt after | bsim before | bsim after |
  |---|---|---|---|---|
  | 5.4.1 -> 5.8.1 | 1.000 / 0.041 | 1.000 / 0.390 | 0.987 / 0.880 | 0.988 / 0.899 |
  | 5.8.1 -> 5.8.4 | 1.000 / 0.233 | 1.000 / 0.493 | 0.988 / 0.818 | 0.996 / 0.831 |

  Imports were among those name pairs but were never accepted: their EXTERNAL
  addresses were written as bare offsets and read back as RAM (fixed in 5564399).
  Accepted as seeds, vt rose again: **1.000 / 0.461** (large gap) and
  **1.000 / 0.527** (close pair); bsim unchanged (0.988 / 0.899, 0.996 / 0.831).

  vt now beats fuzzy on both pairs (precision 1.000 vs 0.986 / 1.000; recall
  1.7x and 2.4x). It is not made the default: it opens a VT session on the
  target, which clears the target's undo history, and two library pairs are a
  small sample. bsim still misses the precision rule on the close pair (0.996 vs
  1.000).
- `auto_version_track` is the most precise way to carry names automatically, but
  it applies markup on its own judgement (2 wrong of 132 on the close pair).

Not measured yet: a cross-compiler pair (gcc vs clang, CI-built only), and a
larger library (thousands of functions) for BSim's runtime.
