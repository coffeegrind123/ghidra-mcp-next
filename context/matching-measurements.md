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
(dc7ba74). The harness now skips `EXTERNAL:` pairs, which `auto_version_track` returns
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

## Common set, 12.0.3 vs 12.2 with the FDE restore (2026-11-29)

Same corpus, truth and harness on both versions (12.2 with `restore_fde_functions`,
096acfd). `measure.py` now also writes `<method>_names.json` (scored / correct / wrong
names), and `score_common.py` scores runs on the names every run scored. With the restore,
12.2 scores the same sets as 12.0.3 again (267 and 296; the far-pair common set is 266),
so the 177/184 tables above are superseded. Precision / recall on the common set:

| Method | far 12.0.3 | far 12.2 | close 12.0.3 | close 12.2 |
|---|---|---|---|---|
| fid_specific | 1.000 / 0.026 | 1.000 / 0.026 | 1.000 / 0.145 | 1.000 / 0.145 |
| fuzzy | 0.986 / 0.271 | 0.987 / 0.282 | 1.000 / 0.220 | 1.000 / 0.216 |
| vt | 1.000 / 0.462 | 1.000 / 0.444 | 1.000 / 0.527 | 1.000 / 0.517 |
| bsim (confidence >= 10) | 0.988 / 0.902 | 0.992 / 0.902 | 0.996 / 0.831 | 1.000 / 0.831 |
| auto_version_track | 1.000 / 0.342 | 1.000 / 0.342 | 0.985 / 0.439 | 0.985 / 0.446 |

Wrong pairs: bsim's on both versions include the identical-body pair `lzip_decoder_end`
/ `block_decoder_end` (confidence 12.4; no body-based matcher can tell them apart). Its
real mistakes: 12.0.3 `stream_decoder_mt_get_progress` (far, confidence 57) and
`get_progress` (close, 50); 12.2 a `.cold` part (far, 15.4, outside the common set).
fuzzy's one: `lzma_crc32` (far, both versions).

Against the adoption rule (bsim recall higher at precision >= fuzzy's): passes on both
pairs on 12.2 and on the far pair on 12.0.3; fails the close pair on 12.0.3 by one pair
(0.996 vs 1.000) while recalling 3.8x as many functions.

## Cross-compiler pair and a large library (Ghidra 12.2, 2026-11-29)

Downloaded builds only, nothing compiled.

- **gcc -> clang:** liblzma 5.8.4, Debian (GCC 16.2.0) -> OpenMandriva Cooker
  `lib64lzma5-5.8.4-8-omv2690` (clang 23.1.2) with its `-debuginfo` RPM (build IDs
  match). OpenMandriva's library carries `.gnu_debugdata` (MiniDebugInfo: an
  xz-compressed symtab with 230 LOCAL function names), which Ghidra's ELF loader reads: the
  first run matched everything by name (1.000 / 1.000 for vt, bsim, auto_version_track) and
  was discarded. The target was rerun with that section removed (`objcopy
  --remove-section .gnu_debugdata`, build ID unchanged); `measure.py` now refuses a target
  with `.symtab` or `.gnu_debugdata`. RPM 4.20 payloads (stripped cpio, `07070X`) need the
  RPM header to extract; the extractor used was a throwaway script.
- **Large library:** sqlite 3.40.1-2+deb12u2 -> 3.46.1-7+deb13u2 (Debian, both GCC;
  2682 / 2812 debug functions, 2031 scored).

| Method | gcc -> clang P / R (256) | s | sqlite P / R (2031) | s |
|---|---|---|---|---|
| fid_specific | - / 0.000 | 2.0 | 0.993 / 0.071 | 6.8 |
| fuzzy | - / 0.000 | 9.3 | 0.998 / 0.437 | 110.2 |
| vt | 0.979 / 0.371 | 2.3 | 0.996 / 0.795 | 22.0 |
| bsim (confidence >= 10) | 0.961 / 0.570 | 17.0 | 0.993 / 0.941 | 61.4 |
| auto_version_track | 1.000 / 0.336 | 3.3 | 1.000 / 0.656 | 39.0 |

- Across compilers fuzzy finds nothing (one match in total, not a scored function): its
  similarity is over the instruction bytes, which the compiler rewrites. bsim's 6 wrong
  pairs are near-twins (`lzma_mf_bt4_find` / `bt3_find`, `hc_find_func` /
  `bt_find_func`, `lzma_mf_bt4_skip`, `lzma_lzip_decoder_init`).
- sqlite: bsim recalls 2.15x what fuzzy does and is faster at this size (61 s vs 110 s:
  fuzzy's scoring grows with the number of unmatched functions). Its 14 wrong pairs
  include 4 fts3/fts5 `xCreate` / `xConnect` methods at score 1.0 (identical bodies); the
  rest range from confidence 16 to 572, so no confidence cut helps (cut 12: recall 0.39,
  precision 0.988). fuzzy's 2 wrong: `sqlite3_errcode`, `sqlite3VdbeAddOp4Int`.
- The `match_functions` description's "slow; finds about 3x what fuzzy finds" is wrong
  at this size: bsim is the faster of the two from a few thousand functions.

Rule check over all six measurements (bsim recall higher at precision >= fuzzy's): passes
liblzma far (both versions) and close (12.2); fails liblzma close on 12.0.3 by one pair
and sqlite (0.993 vs 0.998); across compilers fuzzy returns nothing to compare.

## Call-graph propagation (Ghidra 12.2, 2026-12-12)

From the awesome-list survey (BinDiff `differ.cc` reruns its matchers on the
unmatched neighbours of matched pairs; ours had propagation only in vt / bsim, which
clear the target's undo history). `matching.propagate`, on by default
(`callgraph=true`) for every non-VT algorithm:

1. For each matched pair, its unmatched callees (then callers) whose hash is unique
   among that pair's neighbours on each side are paired. New pairs are queued.
2. Globally ambiguous hash groups are refined: members whose matched callers and
   callees map onto each other, and the last member on each side of a balanced group.
3. fuzzy only: the neighbours no hash pairs are scored by `similarity` among that
   pair's neighbours (match_fuzzy, margin 0.05), cut at NEIGHBOUR_THRESHOLD 0.35. A pair
   under the global threshold (0.75) also needs 2 matched neighbours that agree.

Same harness, corpus and truth as above (12.2, FDE restore). Precision / recall:

| fuzzy | callgraph off | steps 1-2 only | final |
|---|---|---|---|
| liblzma 5.4.1 -> 5.8.1 (267) | 0.987 / 0.281 | 0.987 / 0.285 | 0.994 / 0.663 |
| liblzma 5.8.1 -> 5.8.4 (296) | 1.000 / 0.216 | 1.000 / 0.216 | 1.000 / 0.466 |
| libsqlite3 3.40.1 -> 3.46.1 (2031) | 0.998 / 0.437 | - | 0.994 / 0.847 (0.9965 / 0.850 with the split rule) |

- fid_specific (propagate_documentation's default) is unchanged by callgraph: liblzma
  0.026 / 0.145 recall at precision 1.0, libsqlite3 0.993 / 0.071, the same pairs.
- Steps 1-2 alone change almost nothing: a function that changed between builds also
  changed its hash, so its neighbourhood rarely holds an identical-hash twin that was
  not unique globally. The gain is step 3.
- The cut, from runs without the support rule. On liblzma every neighbourhood pair was
  correct down to 0.35 (far 0.813 / close 0.655 recall); the first wrong one scored
  0.331. On libsqlite3, right/wrong by score: >= 0.35 938/10, >= 0.5 755/6, >= 0.6
  526/3, so no cut alone is clean. The support rule at 0.35: 833 right, 9 wrong (no
  support rule: 0.984 precision). The 9 left are btree / fts5 / rtree helpers
  (`sqlite3BtreeBeginTrans`, `sqlite3WalFindFrame`, `fts5RollbackMethod`, ...), four
  of them at 0.58-0.61.
- Split functions (2026-12-13). 8 of those 9 wrong targets were functions new in 3.46:
  the old function kept its name on a small wrapper and moved its body into a new
  inner one (`sqlite3BtreeBeginTrans` -> `btreeBeginTrans`, `sqlite3IndexAffinityStr`
  -> `computeIndexAffStr`, ...), and the inner one scored best. Signal: the source
  function's mapped callers reach the candidate through one unmatched caller of it
  more often than they call it directly. Of the pairs where that held, every wrong
  one had the true counterpart as that caller and was no larger than the source
  function; the two right ones had a 1597-instruction caller that grew. Rule (under
  the global threshold, checked before the support rule): such a caller no larger
  than the source function takes the pair instead. libsqlite3 0.994 / 0.847 -> 0.9965 /
  0.850 (wrong 11 -> 6, 6 wrapper pairs, all right); liblzma both pairs unchanged
  (0.994 / 0.663, 1.000 / 0.466: the rule never fires). Measured by replaying
  `propagate` offline on its dumped inputs against the debug truth, then confirmed
  end to end with the harness. Left: `fts5RollbackMethod` / `fts5RollbackToMethod`
  (a chain shifted by one), `sqlite3WalFindFrame` (callers call both wrapper and
  body), `rtreecheck`, plus one global fuzzy and one exact pair.
- Against the others on libsqlite3: bsim 0.993 / 0.941, vt 0.996 / 0.795 (both clear
  the target's undo history). fuzzy + callgraph is at bsim's precision and keeps the
  history. Propagation adds no measurable time: 59 s against 104 s for fuzzy alone in
  the same session (global scoring runs first either way; timings on this shared
  machine are noisy).

## MD index (Ghidra 12.2, 2026-12-13)

From the awesome-list MAYBE "BinDiff call-sequence, MD-index, address-sequence and
prime-signature matching". Each was measured on top of the final fuzzy + callgraph
pairing (with the split-function rule), offline: per-function call-site order,
mnemonic counts and CFG dumped from the harness projects, every matcher run alone
both globally and among matched pairs' unmatched neighbours (BinDiff runs them both
ways), pairs keyed unique on each side, scored against the debug truth (>= 10
instructions, as the harness). Added right / wrong:

| Matcher | libsqlite3 | liblzma far | liblzma close |
|---|---|---|---|
| prime signature, global | 1 / 0 | 0 / 0 | 16 / 0 |
| prime signature, neighbours | 1 / 0 | 0 / 0 | 16 / 0 |
| MD index, global | 47 / 1 | 28 / 0 | 23 / 0 |
| MD index, neighbours | 61 / 1 | 27 / 0 | 27 / 0 |
| call sequence, neighbours | 82 / 29 | 11 / 1 | 36 / 0 |
| address sequence, neighbours | 143 / 115 | 64 / 0 | 106 / 8 |

- MD index is BinDiff's (`graph_util.h` CalculateMdIndex): per CFG edge 1 / sum of
  sqrt(2, 3, 5, 7, 11, 13) times (in, out degree of source, of target, BFS level of
  source, of target), summed in sorted order. The bottom-up variant adds nothing
  (same pairs, one wrong fewer globally on libsqlite3). A first version with my own
  formula gave the same counts.
- Call and address sequence pair by position, which shifts as soon as one call or
  one function is added: too many wrong pairs on libsqlite3. SKIP both.
- Prime signature (the multiset of mnemonics) after MD index: libsqlite3 +0,
  liblzma far +0, close +8 right / 0 wrong. PORTED as `match_mnemonics` (method
  `mnemonics`, after MD index, same size and score floors), keyed by a hash of the
  sorted mnemonic counts rather than a 64-bit prime product, which can collide.
- MD index PORTED: `match_md_index` after global fuzzy (method `md_index`, >= 10
  instructions), and among neighbours in `propagate` before similarity. Pairs carry
  their similarity `score`. Wrong MD pairs were small graphs with a coincident shape
  and nothing else in common (similarity 0.14-0.22; right ones mostly above 0.3), so
  pairs under MD_MIN_SCORE 0.25 are dropped. Floor sweep (integrated, cascade
  included; right / wrong): 0.0 sq 1808 / 11, 0.2 1809 / 8, 0.25 1810 / 7, 0.3
  1810 / 7 with close losing 5 more right ones.
- `classify_changes` (diff_programs) flagged "code" only for method `fuzzy`, so
  callgraph pairs made by similarity (since the call-graph port) counted as same code
  with similarity 1.0. Now every pair not made by hash is "code" with its score.

End to end (harness, 12.2), fuzzy + callgraph, precision / recall:

| | before | with MD index | and mnemonics |
|---|---|---|---|
| liblzma 5.4.1 -> 5.8.1 (267) | 0.994 / 0.663 | 0.995 / 0.790 | 0.995 / 0.790 |
| liblzma 5.8.1 -> 5.8.4 (296) | 1.000 / 0.466 | 1.000 / 0.635 | 1.000 / 0.662 |
| libsqlite3 3.40.1 -> 3.46.1 (2031) | 0.9965 / 0.850 | 0.9961 / 0.889 | 0.9961 / 0.889 |

On libsqlite3 that is above bsim's precision (0.993) at 0.889 recall (bsim 0.941),
keeping the target's undo history. Wrong pairs left: 5 callgraph, 1 fuzzy, 1 exact.

Across compilers neither helps nor hurts: liblzma 5.8.5 Debian (GCC 16.2.0) ->
OpenMandriva Cooker `lib64lzma5-5.8.5-2-omv2690` (clang 23.1.7, `-debuginfo` RPM,
build IDs match, `.gnu_debugdata` removed with objcopy): fuzzy with both steps 1.000 /
0.004 (1 fuzzy pair of 253 scored), no `md_index` or `mnemonics` pair. The 5.8.4 OMV
build of the earlier cross-compiler row is gone from Cooker, hence 5.8.5 on both sides.
The RPM 4.20 payload (zstd, stripped cpio `07070X`: an 8-hex file index into the
header's file list, padded to 4 before and after the data) was extracted with a
throwaway script.

## Decisions

- **2026-11-29: bsim is the recommended engine for changed functions; fid_specific stays
  the default.** On the six measurements above bsim recalls 2-4x what fuzzy does (and is
  the only similarity method across compilers) at precision 0.5 points lower at most; the
  adoption rule failed only on liblzma close on 12.0.3 (one pair) and sqlite, and the user
  accepted bsim on the evidence. Not the default: `propagate_documentation` renames on its
  own, where exact hashes are the only method near 1.0 everywhere, and bsim clears the
  target's undo history. fuzzy stays for when that history must survive. The
  `match_functions` description and the ghidra-re skill say so; the old "slow" claim is
  gone (bsim is faster than fuzzy at about 2000 functions).

Earlier (superseded where they conflict):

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
  addresses were written as bare offsets and read back as RAM (fixed in dc7ba74).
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

## Moved names and sub-threshold rivals (Ghidra 12.2, 2026-12-13)

The 7 wrong pairs left on libsqlite3 after MD index, and liblzma far's 1, traced
offline against the debug truth (tools in the 2026-12-13 work folder: `why.py`
prints each wrong pair's real target, where the right one went and both call
neighbourhoods; `full.py` replays global fuzzy, MD index and `propagate` from the
dumps; `vote.py` prototyped the reassignment).

- `sqlite3_errcode` <-> `sqlite3_extended_errcode`: global fuzzy paired errcode
  with extended_errcode at 0.786; the right one scored 0.738. `match_fuzzy`
  recorded rivals only at or above the threshold (0.75), so the margin never saw
  it. Rivals now count from threshold - margin: the pair is left to the call graph,
  which pairs both correctly (caller `openDatabase`). Applied to the neighbourhood
  pass too (rivals from 0.30) it refused 3 right pairs (the `sqlite3Attach` /
  `sqlite3Detach` twins, `fts5ExprPhraseFree.part.0`) and fixed nothing, so there
  rivals still start at NEIGHBOUR_THRESHOLD.
- Names that moved to a new entry point, `reassign` after `propagate`:
  `sqlite3VdbeAddOp4Int` (exact: its old bytes live on as `addOp4IntSlow`; the
  name is on a new 25-unit wrapper with an inlined fast path, larger than the
  18-unit original) and liblzma's `lzma_crc32` (fuzzy to `lzma_crc32_generic`;
  the name is now a 10-byte dispatch stub). In both, none of the source's 32 / 9
  mapped callers call the paired target and all call one unmatched function.
  Caller vote alone (majority, some callers still calling b) fired 4 more times,
  all on right pairs moving to a shared helper (`sqlite3CorruptError`,
  `sqlite3VdbeAddOp2`, ...); requiring no direct caller left only the 2 right
  moves, at MIN_SUPPORT 2 or 3 and at any majority. Capped at twice the source's
  size, for the grown 1597-instruction caller the wrapper rule met.
- `rtreecheck` (called only through a function pointer): split into a 62-unit
  entry and `rtreeCheckTable`. The callees its pair lacked
  (`sqlite3_context_db_handle`, `sqlite3_free`, `sqlite3_result_error`) are called
  by the entry. Rule only for functions with no matched caller: with one matched
  caller allowed it moved `fts5MultiIterNew` wrongly. One case: thin evidence,
  no wrong move on any of the three pairs.
- Left (3): `fts5RollbackMethod` / `fts5RollbackToMethod` both inlined the same
  body; in 3.46 one still does and the other calls the new `.isra` copy, so shape,
  callees and callers are symmetric (only `fts5InitVtab`'s call to the copy breaks
  it). `sqlite3WalFindFrame`'s name moved to a stub with no calls in or out and no
  signature, while its body and every caller went to `walFindFrame`.

Offline, right / wrong: libsqlite3 1810 / 7 -> 1814 / 3, liblzma far 213 / 1 ->
214 / 0, close 214 / 0 unchanged. End to end (harness, 12.2), fuzzy + callgraph:

| | before | now |
|---|---|---|
| liblzma 5.4.1 -> 5.8.1 (267) | 0.995 / 0.790 | 1.000 / 0.794 |
| liblzma 5.8.1 -> 5.8.4 (296) | 1.000 / 0.662 | 1.000 / 0.662 |
| libsqlite3 3.40.1 -> 3.46.1 (2031) | 0.9961 / 0.889 | 0.9983 / 0.891 |
| liblzma 5.8.5 gcc -> clang (253) | 1.000 / 0.004 | 1.000 / 0.004 |
