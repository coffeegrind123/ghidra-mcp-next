# Survey of other Ghidra MCP projects

What we took from each project, what we might take, and what we left. One section per
repo: the commit read, then PORT (wanted, missing), MAYBE (with the measurement that
decides it) and SKIP items. Ported items name the commit that landed them.

## bethington/ghidra-mcp

Read at 8dbbb1f677166fe483d605f925d60da080e448f2 (7.1.0, 2026-11-20). Full spec:
`context/handoff-bethington-spec.md` (local only). **Done.**

Ported (every one with live tests against real Ghidra):

| What | Commit |
|---|---|
| parse_c_source / parse_type_declaration kept only the last declared type (bug found by comparison; CParser storing mode) | e1d932f |
| Documentation propagation: get_function_hashes (FID, VT hashers), get/apply_function_documentation, match_functions, propagate_documentation (.gdt type transfer, one undo step) | f0bcbfc |
| Direct write calls get their own transaction (found while porting) | 1adeae5 |
| set_variable_storage, set_flow_override, clear_flow_and_repair, create_label, delete_label | 46470be |
| list_analyzers, configure_analyzer, run_auto_analysis(analyzers=[...]) | 8badfef |
| Data type categories, rename, clone (copy), consolidate (replaceDataType), find_data_type_uses | 6a30ce2 |
| Ghidra Server users, repository permissions (merged ACL), server-side checkout listing, terminate by id | 285dc03 |
| get_function_metrics (dominator loops), analyze_call_graph, find_code_gaps, get_function_pcode, analyze_dataflow, diff_functions | 91998c4 |
| Equates, function tags, set_function_class / list_class_members, wildcard search_bytes | 5cf8e7a |
| Fuzzy matching (export_function_signatures, one-to-one with margin), diff_functions_across | 4cb6a65 |

Measured and skipped:
- Thunk no-return chain walk: on Ghidra 12.0.3, `setNoReturn` on a thunk sets it on the
  thunked function and both read the same, so the walk is unnecessary.
- Plate comments survive `set_function_prototype` (measured earlier); upstream's
  ordering rule does not apply.

Still MAYBE (decide by demand): analyze_data_region, list_data_by_xrefs, BSim as the
fuzzy engine, rule-driven API/IOC scans, program options, resize_struct, .gzf export,
list_shadowed_globals, partition_program. SKIP: ~28 tools (covered, stubs, broken, GUI,
debugger, emulation).

Upstream flaws not to copy: CALL_EXT hash collisions and offset-based jump targets in
the function hash, name-based callee matching in fuzzy match, many-to-one bulk matches,
partial commits in merge, the stub find_dead_code, substring malware heuristics.

## cyberkaida/reverse-engineering-assistant (ReVa)

Read at 4bfae31a758639cab4d80704bc8884b508beacac (2026-11-17). Full spec:
`context/handoff-reva-spec.md` (local only). **In progress.**

Ported:

| What | Commit |
|---|---|
| Import addresses lost their EXTERNAL space; get_xrefs_to on an import found nothing (bug found by comparison) | b50f76c |
| Failed Python GhidraScripts committed their changes on 12.0/12.1 (bug found by comparison) | 399e07c |
| decompile_function line numbers, per-line addresses, paging | e3ba0fb |
| find_constant_uses (all operand objects), search_comments, find_function_candidates | 345c655 |
| run_ghidra_script time limit with rollback, file-backed capped output | d2feb48 |
| Not-found errors list close names; "code but no function" hint | b71a870 |
| set_decompiler_comment(line=) places comments by decompiled line | ea039c0 |
| get_call_graph direction/depth/cycle markers/truncation; find_common_callers (counts imports) | 89d28fd |
| analyze_dataflow typed, located stops (parameter/slot, global, load, call_result, store, call_arg, return); operand constants no longer origins; find_variable_accesses; ReVa dataflow fixture | eafc50e, d7e614e |
| Namespace-qualified names resolve ("Dog::vtable") | 0fe18a0 |
| analyze_vtable, find_vtables_containing, find_vtable_callers (adjacent-table merge fixed, pure-virtual gap kept, typed/offset_only confidence); ReVa C++ fixture | 61dd391 |
| diff_functions / diff_functions_across level="decompiled" with artifact classes (var-renumber, string-label) | bc1d5b2 |
| Signature export pages overlapped (found while reading the matcher for diff_programs) | a3a524d |
| diff_programs (code/callees/size/bytes change types, unmatched listed, analysis warning) | 3b8ccac |
| diff_strings (strings, or defined data as type=value, multiset across builds) | a9a7f70 |
| diff_programs: callees compared through the match (rename/edit of a callee no longer flags its callers; found by CI) | 50315d3 |
| list_names source/type/external/default-name filters; list_functions tag/untagged/default names; get_function thunk_target | 6ca5f77 |
| set_bookmark type; list_bookmarks type/category/regex/range filters and categories | 9d659f8 |
| find_import_references (direct, thunk, IAT/GOT pointer); list_imports original_name and ordinal | 1917602 |

MAYBE items measured (12.2, 2026-11-30):

- Names spelled like hex (§11.3): `get_function("dead")` resolved to 0xDEAD although a
  function `dead` existed, and docs/architecture.md claimed symbols came first. Such words
  now resolve to the symbol when there is one; `0x` forces the number. Ported.
- Delete a used type (§5): silent (data typed with the struct became `undefined`; a
  `ProbeS *` return type became `undefined`). delete_structure / delete_enum /
  delete_data_type refuse with TypeInUse and the uses unless `force`. Ported.
- Decompiled context on xrefs (§9): libcrypto, 54-62 refs from 44-55 functions, 1.9-7.5 s
  with `context_lines=2` (parallel decompiles) vs 0.02 s plain. Ported as opt-in
  `get_xrefs_to(context_lines=)`.
- `list_strings(include_referencing_functions)` (§8): SKIP. find_code_by_string takes the
  same regex and returns every matching string with its referencing functions in one call.
- VT correlators (§4): done (89e4fdc). thunk_target (§8): done (6ca5f77). change-processor
  (§10): SKIP, open_database takes language.

Left: inter-procedural dataflow, `get_comments` over a range, per-line asm, post-write
decompilation diff, container import, `list_common_constants` (demand only).

## cellebrite-labs/ghidra-rpc

Read at fa3866243dcfcbc876baa7b13ae0deac2c443cd8 (0.3.0). Full spec:
`context/handoff-ghidra-rpc-spec.md` (local only). README says MIT; no LICENSE file.
**In progress.**

Ported:

| What | Commit |
|---|---|
| get_xrefs_to follows thunks (with the address-space fix) | b50f76c |
| Ghidra 12.2 removed DataTypeManager.remove(dt, monitor); CI now tests 12.2 | ff45bce |
| One shared decompiler per program with the program's options (~14x faster) | 44d238c |
| search_decompiled with resume cursor and revision-keyed cache | 83065f2 |
| Context registers, relocations, set_function_thunk | 345c655 |
| decompile timeout_s | e3ba0fb |
| Decompiler variable edits by storage, verified read-back, edit_decompiler_variables (atomic); EditDisplaced for the measured silent neighbour deletion | 1af139e |
| set_function_prototype applies the calling convention, varargs and noreturn (ApplyFunctionSignatureCmd, name kept) and accepts `__thiscall` (taken out before CParser, set after) | 2b29476 |
| Analysis deadline: open_database analysis_timeout_s, run_auto_analysis / reanalyze_range timeout_s, GHIDRA_MCP_ANALYSIS_TIMEOUT_S; a stopped run keeps partial results and is not marked analyzed (pyghidra.analyze marks it either way) | d6892e1 |

Found while testing 12.2 (not from either repo): Ghidra 12.2 clients reject a Ghidra
Server's self-issued certificate; GHIDRA_MCP_SERVER_CACERTS / _TRUST_LOOPBACK (bf97d1c).

| Version Tracking inside the destination worker (source read-only from its saved project): version_track, version_track_correlate, version_track_matches (one-to-one best view), apply_version_tracking, auto_version_track, close_version_track; match_functions algorithm vt / bsim (BSim pairs under confidence 10 dropped). Measured facts in design.md "Version Tracking"; numbers in matching-measurements.md (fuzzy stays the default) | 89e4fdc |

Found while measuring 12.2 (not from either repo): 12.2 stopped creating functions at FDE
starts; `restore_fde_functions` brings them back (83353cb). The §3.5 numbers now include a
gcc/clang pair and a large library; bsim is the recommended engine for changed code
(a8426cc, `matching-measurements.md`).

MAYBE items measured (12.2):

- `list_names` space/underscore: Ghidra refuses spaces in symbol names
  (`InvalidInputException`), and labels made from string content (DEX `strings::`) are
  stored underscored, so a filter with a space matched nothing. A space in the filter now
  also matches `_`. ELF/PE `s_` labels are dynamic and never listed by `list_names`.
- Processor-context read-back after commit: not reproduced (set, commit, `getValue` in a
  later transaction gives the value); now a live test on every CI version.
- ParallelDecompiler: 6.9x on 5000 functions, identical C; ported for
  `decompile_functions` and `search_decompiled` (design.md "Parallel decompiles").

Found while measuring: an all-digit address with a leading zero (Ghidra's own
`str(Address)` form, `00104330`) was read as decimal and silently hit another address;
it is now hex.

Left: cross-database xrefs, list_vtable, read_pointers, decompiled-mode diff (demand
only).
