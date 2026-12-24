# ghidra-mcp-next design

Fork of jtsylve/re-mcp, Ghidra only. Goal: a headless Ghidra MCP server an agent can
*program against*: a small fixed tool list, the full API discoverable on demand, and
writes that are atomic, guarded and replay-safe.

## Measured Ghidra behaviour this design rests on

Probed on Ghidra 12.0.3 / JDK 21 / pyghidra 3.1.0 (`scratchpad probe`, 2026-11-22):

| Fact | Consequence |
|---|---|
| `GhidraProject.openProgram/importProgram` keep a "Batch Processing" transaction open on the program for its whole life. | Every transaction we start is nested inside it: an abort is deferred, `undo()` throws "Can not undo while transaction is open", and `save` fails ("Unable to lock due to active transaction", upstream #55). **Never open programs through `GhidraProject`.** |
| Opening with `pyghidra.open_project` + `program_loader()` + `consume_program` leaves no transaction held. | Use these. |
| Outer `endTransaction(id, False)` rolls back everything, including nested transactions that were committed. | A batch is one outer transaction; tool functions keep their own (nested) transactions unchanged. |
| A nested `endTransaction(id, False)` poisons the outer one: the outer commit returns `False` and nothing is kept. | Batch must treat "outer commit returned False" as a failure, and report it. |
| A committed outer transaction is one undo step named by its description; `undo()` removes it. | Undo step name = `MCP: <label>`. |
| `getModificationNumber()` increases on every transaction, **including aborted ones**. | `revision` = modification number. Every result (success or failure) returns the current `revision`, so an agent never holds a stale one after a rollback. |

## Tool surface

Listed (always visible, ≤ 25): lifecycle (`open_database`, `close_database`,
`list_databases`, `wait_for_analysis`, `save_database`, `list_targets`), the core
read loop (`decompile_function`, `list_functions`, `get_xrefs_to`, ... the pinned set),
and the meta tools:

| Tool | Role |
|---|---|
| `search_tools` | Regex search over every hidden tool (name, description, tags). |
| `get_schema` | Signatures and parameter docs for named tools. |
| `call` | Call one hidden tool. |
| `batch` | Ordered ops, ONE transaction, `$N` references, guards. Below. |
| `execute` | Python against the Ghidra API and the tool functions. Below. |

Everything else (~130 tools) is reached through `search_tools` + `call`/`batch`/`execute`.

## `batch`

Runs **inside the worker**, as one main-thread job, so no other request can interleave
with it and every op shares one `Program` transaction.

```
batch(database, ops=[{tool, params}], label="", if_revision=None,
      operation_id=None, dry_run=False) -> {results, revision, undo_name}
```

- ≤ 100 ops (`maxItems`).
- `"$N.path"` in any param string is replaced by the value at `path` in op N's result
  (`$0.address`, `$2.items.0.name`). A whole-string reference keeps the JSON type;
  `"${N.path}"` interpolates inside a longer string. `$$` escapes a literal `$`.
- Opens `MCP: <label>` (default: the op tool names), runs ops in order, commits.
  First failing op → abort → **nothing changed**; error carries `op_index`, `tool`,
  `error_type`, message and the current `revision`.
- `if_revision`: refuse with `target_changed` if the modification number differs.
- `operation_id`: results of the last 256 successful writes are kept per worker; a
  repeat returns the stored result with `replayed: true` and does not run again.
- `dry_run`: run everything, then abort. Validates a plan and returns what it would do.
- Lifecycle tools and meta tools are rejected inside a batch (`invalid_op`).

## `execute`

Also inside the worker, on the main thread.

```
execute(database, code, read_only=False, label="", timeout_s=30, if_revision=None,
        operation_id=None) -> {result, stdout, revision, truncated, cuts}
```

- Python 3 (CPython via pyghidra/JPype, not Jython). The body is a function body:
  `return` gives the result (JSON-serialisable; Java objects are `str()`-ed).
- Globals: `program` (also `currentProgram`), `flat` (FlatProgramAPI), `monitor`,
  `toAddr` (an int goes to `toAddr(long)`: JPype matched `toAddr(int)` first and
  raised OverflowError from 2**31 up, measured on 12.2 with `toAddr(0x140000000)`),
  `decompile(func_or_addr) -> str`, `tools.<name>(**params)` (every tool,
  returning the same dict the MCP tool returns), `last_result` (the previous successful
  execute's whole result on this database, before any cut; kept in `Session.scratch`,
  safe because `_execute` is a write tool and never runs on the read lane), and the
  `ghidra`/`java` packages.
- Same transaction model as `batch`: one undo step, exception → rollback.
  `read_only=True` always aborts, so a read-only script cannot change the program.
- `timeout_s` (≤ 600) and cancel stop the script at its next Python line
  (`re_mcp_ghidra.script_guard`); a single long Java call can overrun the deadline.
  The script runs untraced: a timer or the cancel switches on `sys.monitoring` LINE
  events, whose callback raises in the script's frames only. The always-on
  `sys.settrace` hook it replaced made a pure-Python loop 13.2x slower (measured,
  repo-survey.md "Tier 2"); with the guard the same loop runs at 1.02x of unguarded
  code and a JPype loop at 0.98x, and a busy or sleeping loop with `timeout_s=2` stops
  at 2.01 s (12.2, `probes/probe_guard.py`). If another tool holds both free monitoring ids (3, 4),
  the trace hook is the fallback.
- stdout is capped at 64 KiB as text. A result over 256 KiB is cut by structure
  (`re_mcp_ghidra.script_output.shrink`), so it stays valid JSON of the same shape:
  strings over 1 KiB first, then the entries of every list and dict (first ones kept),
  then strings down to 32 chars; `cuts` lists each cut by JSON path (10 at most, then a
  count). Only a value that still does not fit (deep nesting) is cut as text. The old
  cut as text left the agent a broken JSON string and nothing to recover the rest.
- Errors carry a fix when one is known (`script_output.hint`): closest names for a
  misspelt attribute (from `dir()` of the object) or global, and "a lookup found nothing"
  for an attribute read on None.
- Off with `GHIDRA_MCP_DISABLE_EXECUTE=1`.

Upstream's `execute` (RestrictedPython in the supervisor that can only chain
`invoke`) is replaced: it cannot touch the Ghidra API, which is what the agent needs.

## Projects

- `open_database(file_path=...)` imports a binary into `<dir>/ghidra_projects/<name>`
  (upstream behaviour, now via `program_loader`).
- `open_database(project="/path/X.gpr", program="/folder/prog")` opens a program
  inside an **existing** project, no import.
- `list_project_files(project=...)` lists a project's folders/programs (supervisor-side
  read via a worker-less helper is not possible without a JVM; it runs in a worker).
- Project paths Ghidra refuses (measured 2026-11-29; `re_mcp_ghidra.project_paths`).
  From 12.1, `GhidraURL.checkValidProjectPath` runs `NamingUtilities.checkName` on
  every element of the project location (12.0.3 has no such loop), and
  `ProjectLocator` runs it on the project name: an element starting with `.` or with a
  character outside letters, digits and `.-=@ _()[]~+` raises
  `IllegalArgumentException`. That broke binaries under `.tmp/`, names like `.hidden`
  or `a,b#1`, and the default `GHIDRA_MCP_SHARED_PROJECTS` (`~/.local/share/...`) for
  every Ghidra Server user. Fix: a refused directory is handed to Ghidra as a symlink
  `$GHIDRA_MCP_PROJECT_LINKS_DIR/<sha256(realpath)[:16]>` (default
  `<tmp>/ghidra-mcp-next-<uid>/links`, 0700, owner-checked, stale links replaced with
  an atomic rename); the files stay in the real directory, so reopening and `.gpr`
  paths keep working. Measured on 12.2: import, save and reopen through the link all
  work, and `getExecutablePath` still names the real binary. A refused name becomes
  `<sanitized>-<sha256(name)[:8]>` with a warning on the open. What is refused is
  decided by constructing a `ProjectLocator` and catching the error, so the rule
  follows the loaded Ghidra version. VT source projects and `_vt_source_info` (which
  reports the real path) use the same mapping.

## Project lock: one worker per project

Measured on 12.2 (2026-12-01): a Ghidra project is locked by the process that opens it.
A second process gets `LockException: Unable to lock project!`, so with one worker per
database two programs of one project could not be open at once (the second failed as
`ProjectLocked`, and the message blamed the Ghidra GUI). `DefaultProjectData(locator,
False, False)` opens without the lock but read-only: a save from it fails with
`ReadOnlyException: File is read-only`.

| Piece | How |
|---|---|
| Routing | `Backend.host_key(file_path, **kwargs)` names the project a database will lock: the `.gpr` without its extension, `<dir>/ghidra_projects/<name>` for a raw binary (name rule copied from NamingUtilities, no JVM), `server:<repository key>` for a Ghidra Server URL. Databases with one key share a `Host` (one process, one MCP client) in `WorkerPoolProvider`; the process stops when its last database closes. |
| Ordering | A per-key `asyncio.Lock` is held from spawn through the worker's `open_database`, and while a host is torn down, so two opens never start two processes for one project. A failed open on a reused host leaves the host running. |
| Request routing | Every call to a worker carries `_meta["re_mcp/database"]` (the database id). `call_ghidra` reads it and runs the job inside `session.scope(id)`; the module-level `session` forwards to the current request's `Session`. A call made on the main thread (inside `batch`/`execute`) keeps the job's session. |
| Shared project | `session._shared_project(key, opener)` reference-counts the `Project`; the last session to close closes it. `force_new` is refused (`ProjectInUse`) while another database uses the project. |
| Per-program state | Module globals were shared by every program in a worker, and caches keyed by the modification number answered for the wrong program (two programs reach the same revision: measured, `search_decompiled` on `/b` returned `/a`'s cached text and no hits). `Session.scratch(name, factory)` now holds them: decompiled-search cache, C++ call index, live VT sessions, operation_id replay. |
| Analysis | One main thread per worker: a database's auto-analysis blocks the project's other databases. Their calls are refused with the analyzing database's id (`analyzing_sibling`) instead of queueing behind it. |
| Cancel | No signal: `Worker._signal_cancel` calls the worker's async `_cancel` for its own database, so a job of another database in the process is never touched (see "Cancelling a call"). |

## Ghidra Server

Programs opened from a shared (server-backed) project support `checkout`, `checkin`,
`undo_checkout`, `get_version_history`. Auth: `GHIDRA_MCP_SERVER_USER` /
`GHIDRA_MCP_SERVER_PASSWORD` via Ghidra's headless client authenticator.

## Worker signals and startup

Measured 2026-11-29 on Ghidra 12.2 / JDK 25 (`tests/live/test_worker_signals_live.py`).

- `bootstrap()` passes `-Djava.awt.headless=true`. pyghidra's `HeadlessPyGhidraLauncher`
  does not; Ghidra sets the property at runtime (it reads `true` afterwards), but too
  late: with `DISPLAY` naming a dead X server, `PyGhidraProjectManager.<init>` threw
  `java.awt.AWTError: Can't connect to X11 window server`, failing every open. Seen
  after a Docker restart left `DISPLAY=:99` without its Xvfb.
  `tests/live/test_headless_live.py` (fails without the flag).

- The supervisor stops a worker with SIGTERM, then SIGKILL after 0.5 s (`_kill_pid`),
  also while the worker is still starting (a client that disconnects during
  `open_database`).
- Without `-Xrs` the JVM installs its own SIGTERM handler at start, and Python's handler
  only replaces it once `re_mcp_ghidra.session` is imported. In that window SIGTERM made
  the JVM exit on its own thread while the main thread was inside JPype: SIGSEGV
  (`python+0x1259c44`, `JPClass::invokeStatic`) and an `hs_err_pid*.log` in the worker's
  cwd. 3/10 early disconnects crashed, with or without the catalog cache. The worker now
  starts the JVM with `-Xrs`, so SIGTERM keeps its default action until `session` installs
  the save-and-exit handler. Side effect: SIGQUIT kills the worker instead of printing a
  thread dump (which went to stdout, the MCP channel, and lost the worker anyway); use
  `GHIDRA_MCP_STALL_DUMP_S` for stacks.
- SIGTERM to a ready worker whose stdin is still open used to abort after the save:
  `Fatal Python error: _enter_buffered_busy: could not acquire lock for <stdin>` (the
  daemon MCP thread is blocked reading stdin), exit -6. `main()` now runs the atexit
  handlers itself and `os._exit(0)` when the MCP thread is still alive after the join.
- The shutdown save runs **before** that join. The join used to come first, and with stdin
  open it always took its 5 s timeout, so the supervisor's SIGKILL (0.5 s after SIGTERM in
  `_kill_pid`) landed before the save and the edits were lost
  (`test_supervisor_kill_saves_open_database`). A job that SIGTERM interrupted has already
  ended its transaction aborted, so nothing half-applied is saved. Measured on 12.2: the
  save takes 0.03 s for `true`, and the first save of a fully analyzed bash (2747
  functions) takes 0.17 s, well inside the 0.5 s.
- The catalog cache (`re_mcp.catalog_cache`) means a start that only lists tools spawns no
  worker; the first worker is the one `open_database` starts.

## Analysis deadline

Read in source 2026-11-29 (pyghidra in `/opt/mcp/ghidra-mcp-next`, Ghidra 12.2
`AutoAnalysisManager`, `TimeoutTaskMonitor`; the same API is in 12.0.3 by `javap`).

- Analysis had no deadline. Every path ran `pyghidra.analyze(program)` with
  `TaskMonitor.DUMMY`, and the supervisor's `wait_for_analysis` awaits the background
  task with no limit.
- `pyghidra.analyze` calls `GhidraProgramUtilities.markProgramAnalyzed` after
  `startAnalysis` returns, **cancelled or not**. Passing it a timing-out monitor would
  mark a half-analyzed program as analyzed, and the VT tools (which refuse unanalyzed
  programs) would then run correlators on it.
- On a cancelled monitor `AutoAnalysisManager.getNextTask` calls `cancelQueuedTasks`
  and the loop ends after the running task. Analyzers poll the monitor, so one long
  task can overrun the deadline; it is a stop request, not a kill.
- `TimeoutTaskMonitor.timeoutIn(ms, MILLISECONDS)` wraps a cancellable adapter
  (`DUMMY` is replaced); `didTimeout()` says whether the timer fired. `finished()` only
  drops the callback; the timer still fires later, so `didTimeout()` is read
  immediately after `startAnalysis` returns.

Design:

- `session.analyze(program, timeout_s=0)` does pyghidra's steps itself (transaction,
  bundle host reference, `initializeOptions`, `reAnalyzeAll(None)`,
  `startAnalysis(monitor, True)`) and returns `{completed, timed_out, seconds}`. On a
  timeout it calls `cancelQueuedTasks()`, commits the transaction (the partial results
  stay, as when analysis is cancelled in the GUI) and does **not** mark the program
  analyzed. Only a completed run marks it.
- Deadline: the argument when > 0, else `GHIDRA_MCP_ANALYSIS_TIMEOUT_S`, else none.
  Default none: a default deadline would stop large binaries for everyone.
- Surface: `open_database(analysis_timeout_s)` (passed by the supervisor to the
  worker's `wait_for_analysis(timeout_s)`), `run_auto_analysis(timeout_s)` (also the
  selected-analyzer path, which never touches the Analyzed flag) and
  `reanalyze_range(timeout_s)`. Their results gain `completed`.
- A timeout is not an error: the program is open and usable, only less analyzed. The
  supervisor's `wait_for_analysis` result gains `analyzed` (from `get_database_info`)
  and a warning naming the deadline and saying `run_auto_analysis` continues it.
- `tests/live/test_analysis_deadline_live.py`; `tests/test_analysis_deadline_pure.py`
  for the deadline resolution.

## Functions at unwind-table starts (Ghidra 12.2)

Bisected 2026-11-29 (`context/matching-measurements.md`, "Cause"): 12.2's
`FrameDescriptionEntry` no longer runs `CreateFunctionCmd` at each FDE start, only
disassembly, because a start can be a `.cold` part of another function. Static functions
reached only through pointer tables lost their only creator (liblzma 521 -> 379).

`session.analyze`, after a full analysis that did not hit its deadline, calls
`restore_fde_functions`: every reference from `.eh_frame` / `.eh_frame_hdr` /
`__eh_frame` to an instruction that **no function contains** gets `CreateFunctionCmd`,
then analysis runs again; up to 5 rounds while it creates any. A start inside a function
is left alone (the `.cold` case 12.2 meant to fix). Older Ghidra creates these itself,
so nothing is created there. On by default; `GHIDRA_MCP_RESTORE_FDE_FUNCTIONS=0` turns it
off. `wait_for_analysis` reports `restored_functions`. Not on the selected-analyzer path.
`tests/live/test_fde_functions_live.py` (system libz: 4 orphans on 12.2 before).

Checked 2026-12-08 against debug symbols (Debian libsqlite3-0 3.46.1-7+deb13u2,
12.2): plain pyghidra analysis 2,187 functions (1,784 of 10+ instructions), our server
2,765 (2,233). All 578 extra are real function starts in the dbgsym (449 of 10+
instructions); one is a `.cold` part. Plain finds none the server lacks. This is the
2,233 vs 1,784 `export_function_signatures` gap noted 2026-12-07: the server is right.

## Parallel decompiles

`decompile_functions` and `search_decompiled` decompile through
`parallel_decompile.decompile_many`: Ghidra's `ParallelDecompiler` with a JPype
`QCallback`, one `DecompInterface` per pool thread (made by `session.new_decompiler()`,
the shared interface's options), disposed when the call ends. Measured on 12.2,
libcrypto 3 (5000 functions): 116.8 s on the shared interface, 17.1 s in parallel
(10 threads), the same C for every function (per-function digests equal). The ten
decompiler processes peaked at 305 MiB together. Starting them per call is cheap:
40 functions took 0.39 s cold in parallel against 1.08 s on the warm shared
interface, so no pool is kept between calls (idle processes would cost memory in
every worker). Under 8 functions the shared interface is used.

- Pool threads are Java threads calling into Python. The main thread is blocked in
  `decompileFunctions` meanwhile, so no tool code runs alongside; the callbacks only
  decompile and record results. Worked inside the worker's transaction on 12.2.
- Pool size: Ghidra's shared "Parallel Decompiler" pool, CPUs + 1 capped at 10
  (`SystemUtilities.getDefaultThreadPoolSize`). `GHIDRA_MCP_DECOMPILER_THREADS=<n>`
  sets it; `1` keeps everything on the shared interface.
- `search_decompiled` prefetches 40 candidates at a time into its revision-keyed
  cache, then scans them in address order as before, so `max_hits` / `max_seconds`
  overrun by at most one chunk (kept in the cache for the next call). Failures are
  cached too (as `None`) until the program changes.

## Deleting used types

`DataTypeManager.remove` rewrites every use to `undefined` without a word (measured
12.2: a struct-typed data item became `undefined`; a function returning `ProbeS *`
returned `undefined`, not even a pointer). `type_uses.find_uses` scans the database
(no decompiling) for anything that reaches the type through pointers, arrays and
typedefs: defined data, return types, parameters, stored locals, composite members,
function definitions, typedefs. delete_structure / delete_enum / delete_data_type refuse
with `TypeInUse` (first 20 uses plus the total) unless `force`, and report
`replaced_uses`.

## Address strings

`0x...` hex; zero-padded digits hex (Ghidra's own `str(Address)` form, read as decimal
before f490d64, which silently hit another address); other digits decimal; a word that
is valid hex and a symbol name (`dead`) resolves to the symbol first.

## Program export

Measured on 12.2 (source identical in 12.0.3 and 12.1.4), sample /bin/true (PIE, 67
relocations). `OriginalFileExporter` writes the file's modified bytes, then puts the
original bytes back over every APPLIED / APPLIED_OTHER relocation that is file-backed:
the unpatched export is byte-identical to the input, and a patch over a relocated byte
is dropped without a message. patch_bytes / patch_instruction now warn when they
overlap an applied relocation (`relocation_warnings`), and export_program has
`relocations="keep"` (FileBytes' modified stream as is, loader values included).
It only writes the first FileBytes (warning when there are more).

`GzfExporter` refuses while any transaction is open ("Unable to lock due to active
transaction"), so export_program is in NOT_IN_TRANSACTION. Exporters signal most
failures through `getMessageLog()` with `false`, not by raising; Intel HEX on a 64-bit
space leaves a 0-byte file. XML and SARIF write `<stem>.bytes` beside the target.
Everything is exported into a temp directory beside the target and moved into place
after success; existing files need `overwrite`. The original format copies the source
binary's permission bits. `getOptions` needs a DomainObjectService (NPE with null);
export_program keeps each exporter's defaults.

## Loading a PDB

`PdbUniversalAnalyzer.doAnalysis` (what the GUI's Load PDB runs) throws "No active
analysis session" outside `startAnalysis`: DefaultPdbApplicator reads
TransientProgramProperties with ANALYSIS_SESSION scope, and headless
`AutoAnalysisManager.scheduleWorker` runs its callback at once, with no session. The
analyzer itself ignores the Control option outside developer mode. So load_pdb
schedules a one-shot Python `Analyzer` (JImplements) whose `added` calls doAnalysis
with our applicator options, then queues the entry-point and demangler analyzers as
LoadPdbTask does, and drains the manager in one transaction (one undo step). Measured
on 12.0.3 and 12.2 with tests/live/fixtures/pdb (lld-link build, CI only): 1.5 s, 0 -> 3
named functions, 12 types; a PDB of another build is refused by GUID/age. A symbol
server is used only when named, through Ghidra's SymbolServerService with a
LocalSymbolStore under GHIDRA_MCP_SYMBOL_CACHE; the test serves the store over local
HTTP. `pdb.*` classes go through `jpype.JClass`: Python's own `pdb` module shadows the
Java package.

## Import options

`ProgramLoader.Builder.addLoaderArg` matches `Option.getArg()` (`-loader-baseAddr`) and
only logs "Skipping unsupported" for anything else: measured on 12.2, "Base Address"
and a misspelling were both accepted and a raw blob still loaded at 0.
`import_options.resolve` chooses the load spec as ProgramLoader does
(LcsHintLoadSpecChooser with a language, else first preferred), passes that loader
explicitly, matches names by display name or argument (with or without `-loader-`),
parses each value with the option's own parser (addresses need the language) and
refuses unknown names, unsettable options (no arg) and bad values with the loader's
option list. A reopen with loader options is refused (they only apply to an import).

## Parsing into a category

`CParser(dtm, True, ...)` stores into the root, so redefining a struct that lives in
`/net` made a second `/conn_t` and left every use on the old one, silently. With
`category`, the parser does not store; the declared types get the category and are
resolved with REPLACE, which keeps the existing type's id (uses follow) and moves the
types they reference along. Both modes warn about same-named types in other
categories and about containers that now clip a grown member (Ghidra grows an embedded
member of a non-packed structure only over undefined bytes, both via resolve and
replaceDataType).

## Decompile cache

`_SharedDecompiler.decompileFunction` keeps the last 64 completed results for the
program's modification number. Measured on 12.2: every change bumps it (rename, type
add and edit, comment; inside an open transaction too; a rollback moves it on), and a
decompile does not. A repeat of a large /bin/ls function cost 0.2-2 s each time; a hit
is free. Failed or timed-out results are not cached.

## Program options

get_program_options / set_program_option read and write any option group stored in the
program. Measured on 12.2 (Disassembler accessors checked on 12.0.3 too):

- The Disassembler group's three options are not registered. The disassembler reads
  them with a default (`Disassembler.isMarkBadDisassemblyOptionEnabled` and two
  siblings), which adds them in memory as "Unregistered Option". Right after analysis
  the group is listed; after a few edits it is gone from `getOptionsNames()` and a set
  by name found nothing. Both tools call those three accessors first.
- Prototype Evaluation is a STRING option whose accepted values are the compiler spec's
  calling conventions. Ghidra takes any string, so set_program_option refuses a value
  outside them.
- An option write bumps the modification number. The shared decompiler kept the
  options it started with (`getProtoEvalModel()` stayed `__stdcall` after a set to
  `MSABI`). `_SharedDecompiler` now compares the program's Decompiler option values on
  each revision change and calls `setOptions`, which re-sends them to the running
  process.

## Pure reads keep the revision

Measured on 12.2 through the project API: with no transaction open every database
write throws NoTransactionException (program options are the exception: they write and
bump the revision). An empty transaction that is aborted bumps the modification number
(4 to 5); an empty one that is committed does not. `batch(dry_run)` and
`execute(read_only)` used to abort, so every pure read moved the revision on: the
decompile cache (keyed by it) emptied, and the next decompile of a 7 KB /bin/ls
function cost 1.25 s instead of 0.006 s. `_transaction` now commits a transaction that
changed nothing, and still aborts one that changed something.

## Code creation

`CreateFunctionCmd` never disassembles: on undefined bytes its body is the entry byte
(`CreateFunctionCmd.getFunctionBody`). A 104-byte /bin/ls function rebuilt with
`disassemble_at` + `create_function` came back 2 bytes long; a follow-flow
`DisassembleCommand(entry, null, true)` first rebuilt it whole (203/203 on another).
create_function now disassembles following the flow when the entry has no instruction;
`disassemble_at(flow="follow")` does the same without a function.

That command also follows calls. On libjvm.so (30 MB, JDK 25) opened without
auto-analysis, one create_function disassembled 1,979,490 bytes in 11 s for a
1,148-byte function. create_function now bounds the command by the body
`PseudoDisassembler.followSubFlows` finds (branches and fall-through, not calls; it
needs a non-null `PseudoFlowProcessor`): the stripped copy gives 1,148 bytes in
0.17 s, the same body. Live test: a caller and its callee cleared, then
create_function on the caller leaves the callee undefined. `disassemble_at(flow=
"follow")` keeps following calls, as Ghidra's Disassemble does.

Targeted work without analysis (ioma8/ghidra-decompile-skill's method) needs nothing
new: `open_database(run_auto_analysis=false)` on libjvm.so took 33-58 s (import), the
loader made 53,194 functions from symbols, and decompile_function took 0.03-0.66 s
each with no instruction yet in the listing.

## Names with a namespace path

`Symbol.setName("net::parse")` stores the whole string as one name in the current
namespace (12.2). rename_function and rename_symbol parse it with `SymbolPath`, create
the missing namespaces (`NamespaceUtils.createNamespaceHierarchy`) and call
`setNameAndNamespace`, as Ghidra's rename dialog does. A bare name keeps the namespace.

## Assembler spelling

Ghidra's assembler is case-sensitive, and the case is the language's (12.2): x86 takes
`NOP` and `MOV RAX,qword ptr [RBX]` but not `nop` or `QWORD PTR`; ARM, AArch64 and MIPS
take only lower case. ARM32 also refuses a space after a comma inside brackets
(`[r1, #4]`; `[r1,#4]` works; decimal immediates are fine). The assemble tools try the
line as given, then respelled (registers in the language's spelling, mnemonic in the
case most register names use, x86 size words lower case), then without spaces after
commas, and report `assembled_as`. `push`/`pop` are not in Ghidra's ARM grammar
(`stmdb sp!,{r4,lr}` is): aliases are not translated.

A patch shorter than what it overwrites (NOP over a 5-byte CALL) left 4 undecodable
bytes and the decompiler stopped with "Control flow encountered bad instruction data".
patch_instruction pads to the end of the cut instruction with NOPs (`pad="none"` keeps
the old behaviour and warns).

## Analysis log

`AutoAnalysisManager` clears its MessageLog at the end of every `startAnalysis`, right
after calling its listeners, so read afterwards it is always empty. Analyzer failures
went only to application.log: on Debian dbgsym DWARF (dwz partial units) the DWARF
analyzer fails with "Unsupported unitType 3, DW_UT_partial" and run_auto_analysis
reported completed with no warning. `analysis_log(mgr)` reads it from an
`AutoAnalysisManagerListener`; the lines reach run_auto_analysis (`messages`) and the
supervisor's wait_for_analysis (`warnings`, "Analysis log: ..."). /bin/ls logs nothing.

## Source lines

The DWARF analyzer and PDB loads fill `SourceFileManager`. With Debian libsqlite3's
(non-dwz) DWARF merged into the stripped library, 105 files mapped and 19 of 20
sampled function addresses had entries that include addr2line's file and line. Ghidra
12.2 cannot read dwz DWARF at all (libcurl's: 804 partial units), so most distro debug
packages give no lines. The PDB fixture maps pdbfix.c.

## Decompiled line addresses

`decompile_function(line_numbers=true)` gives each line `addresses`, every
instruction start its tokens carry (min and max address; goto label tokens are left
out because they carry the target, except on the label's own line "LAB_00104f53:"),
and `address`, the lowest of them. Measured on
12.2 and 12.0.3 (`probe_lineaddr.py`, stripped libsqlite3, 600 functions): 41-44% of
lines with an address span several instructions, and the first token's address,
which this used to report, was the lowest on only 3% of those: usually the
statement's last instruction (the store).

`set_decompiler_comment(line=)` still writes at the first token's address
(`comment_anchors`). The decompiler prints a PRE comment before the first statement
at or after the first p-code op at its address (`CommentSorter::findPosition`).
Measured (`probe_linecomment.py`, 150 multi-instruction lines): directly above its
line 138 times at the first token's address, 113 at the lowest, 136 at the root
op's; single-instruction lines 132 of 150 on all three. Most misses are the second
line of a wrapped condition, which no comment can sit above.

`pyghidra.open_program` (GhidraProject) holds a batch transaction open, so a probe's
aborted nested transaction keeps its edits: the comments piled up until the probe
removed each one explicitly.

## Read lane

A short read used to queue behind any long call on its worker: `get_function` sent
1 s into a 24.2 s `decompile_functions` (libsqlite3, 12.2) waited 23.2 s. Measured
before building (`probe_readpar.py`, `probe_lane.py`, repo-survey.md "Read lane"): a
pool of Python reader threads is slower than one (GIL handoff on JPype calls: 0.08x
at 8 threads, on 12.0.3 too), but one reader beside a long call answers in
milliseconds and, at a client's pace, does not slow the long call (0.81-1.02x).

`lane.py` adds that one thread. Routing (`choose_lane`, in `call_ghidra`): a tool
marked lane-eligible at registration (read-only and not in `MAIN_ONLY`) goes to the
lane only while the main thread is busy and the running main job and every queued
main job are reads or another database's. Ordering: a main-thread write first waits
(`ReadLane.wait_idle`) for the lane's unfinished jobs of its database, which were all
sent before it. Jobs are registered as pending before they are queued: routing reads
the pending list, and a job that started before it was registered would have stayed
there. Per thread: `session.scope` (a thread-local key), `cancel` (running jobs by
thread ident; a cancel reaches both), the decompiler (a second `_SharedDecompiler` for
the lane). `parallel_decompile`'s pool callbacks bind the caller's session first: they
run on Java threads that have no scope. Not routed: `execute` and `batch` (writes,
even read_only execute, which opens a transaction), and `MAIN_ONLY`.

With the lane, the same `get_function` answered at once beside a 27.8 s
`decompile_functions` (`probe_wait.py`, 12.2).

## Job visibility

Measured 2026-12-05 (12.2, `probe_jobs.py`): two clients through `proxy` on one
daemon and one database, client A running a long `execute`. Client B's queued
`execute` and `call(list_functions)` waited 27 s and 57 s and then succeeded, so
nothing times out: the proxy's 300 s httpx read timeout never fires because
sse_starlette sends an SSE ping every 15 s (control: the timeout patched to 5 s lost a
`wait_for_analysis` answer and the client hung; at 20 s nothing was lost). But B got
no progress for the whole wait, and `list_databases` showed nothing about A's job.
Only batch, execute, save/close_database and import_directory sent heartbeats, so a
client whose request timeout resets on progress gave up on any other long or
queued call.

`re_mcp.jobs`: the supervisor tags every routed call with an id
(`re_mcp/call` in `_meta`, `proxy_to_worker`), and the worker's `cancel.Job` keeps
it with the tool name and times. The worker's `_jobs` tool returns
`cancel.snapshot`: the job running on each thread (main, lane) and each thread's
queue in order; it is async, so the MCP thread answers it while the main thread is
busy, like `_cancel`. `RoutingTool.run` (every routed call, `call`, and the worker
side of batch/execute) sends progress every 5 s when the client gave a progress
token, with a message from that snapshot: "queued 1st on the main thread, behind
execute on 'true' (running 41 s)". batch/execute's own heartbeat is gone: two
senders on one token would repeat progress values. `list_jobs` queries each worker
process once (programs of a project share one) and marks the caller's calls
(`mine`); other clients' session ids are never shown.

Found on the way: a queued job whose future was cancelled (a client's cancel, or a
cancel by database) never ran, so it stayed in `cancel._pending`, and
`lane.choose_lane` kept seeing a write ahead of every read of its database: those
reads never used the lane again. `cancel.discard` takes it out when its future is
cancelled.

Daemon start: the daemon writes its state file as soon as its imports are done (before
any JVM or catalog work). On a loaded host (load 7-11, venv on the 9p mount) that took
22.8-24.5 s, all of it `import re_mcp.supervisor` (24-25 s alone; fastmcp 11 s of it),
so the proxy's fixed 15 s failed every cold start while the daemon came up anyway. The
proxy now waits while the spawned process lives, logs progress every 15 s, fails at
once if it exits, and gives up only after 120 s (`_DAEMON_STARTUP_TIMEOUT`) for a
daemon that is alive but never ready.

## Language upgrade on open

`consume_program` upgrades a program saved by an older Ghidra in memory: x86 is
language 4.6 in 12.0.3 and 4.9 in 12.1.4 and 12.2. Measured on 12.2 with stripped
libsqlite3 (4,279 functions, `probe_upgrade.py`): 8.2 s, `isChanged()` right after
the open; a killed open repeats it (9.7 s); after one save a reopen takes 2.0 s and
is unchanged. Before the save, `DomainFile.getMetadata()` still says
"Language ID: x86:LE:64:default (4.6)" and "Created With Ghidra Version: 12.0.3".
`Session.open` adds a warning when the program is changed right after the open,
naming both language versions; a fresh import is saved before it is opened, so it
never warns. The live test opens a 12.0.3 project of ReVa's test_dataflow_x86_64
(`tests/live/fixtures/upgrade`, path fields set to /fixture/...); the 12.0.3 job is
the control.

## Peripheral memory blocks

Measured on 12.2 (`context/measure/probes/probe_memblk.py`, x86-64, a function adding
two words of a 256 MB block at 0x40000000). With the decompiler respecting read-only
flags (Ghidra's default; DecompInterface without options does not, so a control is
needed), a zero-filled R-- block decompiled to `return 0;`. RW-, uninitialized, and
volatile blocks keep the loads; volatile keeps every read as written (x86's
`add eax,[m]` shows up as three reads). Creation (<5 ms) and project size (0.72 MB
zero-filled vs 0.64 MB uninitialized) do not depend on the choice. create_memory_block
takes `contents` ("zero" default, "uninitialized") and `volatile`, and warns on a
read-only zero-filled block; set_memory_block_permissions takes `volatile`;
list_memory_blocks reports it. Live: `test_memory_blocks_live.py`.

## Closing with unsaved changes

Reproduced on 12.2: rename, delete the project's `.rep`, close_database returned
`{"status": "closed"}` and the rename was gone. Three layers: the worker's
`session.close` raised CloseFailed but released the program in `finally`; the
supervisor's `_shutdown_worker` never read the worker's result (a tool error is a
result, not an exception) and logged transport failures at DEBUG; and the close's
save ran under a 60 s deadline. Now close_database, when it will stop the worker, saves
first through save_database (heartbeat, no deadline) and refuses to close if that
fails, leaving the database open with its changes; the worker keeps a program whose
save failed; `_shutdown_worker` reads the result, returns `saved`/`error` and logs
failures at ERROR (shutdown and disconnect have no caller to tell).

## Decompiler Parameter ID

pyghidra-mcp turns this analyzer on for programs with more than 1,000 functions. Ghidra
enables it by default only for PE files under MEDIUM_SIZE_PROGRAM. We measured it on
stripped Debian libsqlite3 3.46.1 (x86-64 ELF, Ghidra 12.2), scoring against the
dbgsym's DWARF prototypes over 2,703 functions:

| | off (default) | on |
|---|---|---|
| analysis time | 64.7 s | 109.9 s |
| decompiler-shown parameter count exact | 90.5% | 44.1% (1,420 over) |
| call sites with the right argument count | 84.5% | 37.1% |

With it on, 1,206 functions get exactly 14 parameters, XMM0..7 then RDI..R9 (e.g.
`renameParseCleanup`, one pointer in RDI). Stock pyghidra with none of our code
reproduces the same histogram and the same signature. `DecompilerParameterIdCmd` on that
one function after normal analysis is right (1 parameter). Over every function it is
wrong, and "Commit Data Types" off (the HighParamID path) gives the identical
histogram. The pass is bottom-up over the call graph, so one all-register callee makes
every caller that does not set those registers take them as inputs. No upstream issue
matches (searched 2026-12-01).

So we never enable it. list_analyzers / configure_analyzer report a warning on ELF
programs, and run_auto_analysis reports it when the analyzer ran (one-shot, or enabled
in full analysis). undo reverts a run.

## Cancelling a call

Measured 2026-12-01: the supervisor sent SIGUSR1 to a worker whenever a call to it ended in
a BaseException (a client cancel cancels the supervisor's handler task, which raises
CancelledError inside `Worker.dispatch()`). The worker had no handler, so SIGUSR1's default
action terminated it and its unsaved edits were lost (`kill -USR1`: worker gone in 3 s).
An earlier note here said a cancel did not reach that path; the control run of
`tests/live/test_cancel_live.py` (cancel request disabled: the next call waited behind the
still-running job) shows it does. The MCP client SDK sends no `notifications/cancelled`
when its own request is cancelled, so the worker never learned of it any other way.

| Piece | How |
|---|---|
| Supervisor | `_signal_cancel` fires `_cancel` (an async worker tool, so it runs on the MCP thread while the main thread is busy) with the database id in `_meta`. `call_on_host` does the same for import_directory, under its own job id. |
| Worker jobs | `call_ghidra` makes each call a `cancel.Job` tagged with its database. A cancel drops the database's queued jobs (future cancelled before it starts) and cancels every monitor its running job registered; jobs of other databases are untouched. |
| Monitors | `cancel.job_monitor()` (a cancellable TaskMonitorAdapter registered with the job) replaces `TaskMonitor.DUMMY` in decompiles, parallel decompiles, CFG and call-graph walks, byte search, hashing, Function ID, constant propagation, structure inference, export and signature apply; the analysis deadline and script time limit wrap it (`TimeoutTaskMonitor.timeoutIn(.., delegate)`, on 12.0.3 and 12.2). Saves, checkout/checkin, FlatProgramAPI and VT internals keep DUMMY. |
| Python | `check()` at safe points (search_decompiled per function, import per file, link pass per program); execute's and Python scripts' guard (`script_guard`, monitoring switched on by the cancel) raises Cancelled at the script's next line, only inside the user's code, never in our transaction bookkeeping. execute's `monitor` is the job monitor. |
| Outcome | A cancelled job fails through its own error path (`error_type: Cancelled`) and its transaction rolls back. Auto-analysis keeps what it found and is not marked analyzed, as with its deadline and with Cancel in the GUI (`status: analysis_cancelled`). |
| SIGUSR1 | Now handled: a C-level handler's wakeup fd is read by a thread that cancels the running job (Python handlers run only between bytecodes on the main thread, which is in Java during long work). A stray signal never kills a worker. |

## Library linking (import_directory)

Measured on 12.2 (2026-12-01; xz and its liblzma.so.5 copied into one directory):

| Fact | Consequence |
|---|---|
| The ELF loader links a library at import only if it is already in the project ("Link Existing Project Libraries", default on): library first, linked; program first, not. | Linking is a pass over the whole project after all imports, and every import_directory run repeats it, so files added later link too. |
| "Load Libraries From Disk" searches `.`, `/bin`, `/lib`, `/usr/lib`, ... (`LibrarySearchPathManager`) and imported the host's `libc.so.6` beside the program. | Never used: only files under the directory are imported, and links point only at them. libc stays `unresolved` unless it is in the tree. |
| Ghidra stores no SONAME; a program is named after its file, while trees install `liblzma.so.5 -> liblzma.so.5.4.5`. | Each imported program records the names it answers to (symlink names in the tree, DT_SONAME read with `ElfHeader`, same API on 12.0.3) in the Program Information option `ghidra-mcp-next Library Names`. `DomainFile.getMetadata()` returns it without opening the program, so the name index costs no program opens. |
| A loader that accepts only raw bytes (`BinaryLoader`) takes any file. | Such files are skipped ("no loader recognises it") unless `language` is given; archives and empty files are skipped by name and size. |
| An export with only an ordinal (`.def` `NONAME`) gets a default `EXT_<addr>` label and no `Ordinal_N`; a named export gets both its name and `Ordinal_N` (12.0.3 and 12.2, `tests/live/fixtures/pelink`). | resolve_import falls back to the PE export directory, parsed from the loaded image (`PortableExecutable` over `MemoryByteProvider`, `processDataDirectories`), for names and ordinals no symbol answers to. |
| PE import names are upper case (`PELIB.DLL`) while files are not; ELF names are case-sensitive. | PE programs match case-insensitively. Several candidates narrow to the one in the program's own folder; still several is `ambiguous`, none is `unresolved`. |

The link pass opens one program at a time. A program another database of the project
has open is linked in memory and left unsaved (`unsaved`), since that database may hold
unsaved work. import_directory runs in the project's worker (`call_on_host`): the live
one when any database of the project is open (so it never meets the lock), else a
worker started for the call. resolve_import reads the library's saved state, or its
live program when it is open in the same worker (and names that database).

## Call-site arguments (get_call_arguments)

Measured on 12.2 (2026-12-06, `context/measure/probes/probe_callargs.py`):

| Binary | Call in high p-code | Argument varnodes |
|---|---|---|
| ELF PLT (`ls`, getenv) | `CALL (ram, <stub entry>)` | string: `COPY (const, <addr>)`, the C text `"TZ"` |
| PE IAT (`peapp.exe`, pe_add) | `CALL (ram, <IAT slot>)`: the slot, not the import | `(const, 2)`, `(const, 3)` |
| Mach-O stub (`test_dataflow`, printf) | `CALL (ram, <stub entry>)` | string constant; `r` is a variable |
| The stub itself | `CALLIND CAST((ram, <slot>))` | skipped: references from a stub are its own jump |
| ELF, no PLT (`gotcall`, getenv) | `call [slot]`: `CALL (ram, <slot>)`, site = the call | string |
| ELF, no PLT (`gotcall`, strtol) | `mov rax,[slot]` ... `call rax`; analysis also puts a reference to strtol's stub on the call | string, 0, 16 |

An import's function has `getFunctionThunkAddresses(True)` = every stub (the ELF
`EXTERNAL` block's and the PLT entry). Sites are `imports_exports.use_sites`, the
discovery find_import_references uses: references to the entry and the stubs, plus the
code readers of a non-executable slot holding them. A call matches when its target,
read through COPY/CAST, is one of those addresses or slots, or a LOAD of a slot. The
site is the call op at the reference's address; for a slot read (`mov rax,[slot]`)
the call can come later, so the first unclaimed matching call after it is taken.
When that later call is a site of its own (the analysis reference above), the read is
dropped before paging and the call is reported via pointer: one call, one site.
Pages are cut before decompiling, so a page costs one decompile per distinct caller
(cached per revision). A constant or `PTRSUB(0, c)` is a value; a value at defined
string data, or a quoted C text with a symbol there, is a string; at another symbol,
an address. The text of each argument is cut from the decompiled tokens after the
`ClangFuncNameToken` whose `getPcodeOp()` is the call.

## Switch overrides (set_switch_override)

Read from Ghidra's source and measured on 12.2 and 12.0.3 (2026-12-06, `ls`, a
5-target switch overridden with 3): the decompiler reads an override from labels in
the namespace `<function>::override::jmp_<jump address>`: `switch` at the jump,
`case_<i>` at each target, in case order, plus `format_<fmt>` (12.1+, the case
display format). `JumpTable(addr, dests, true[, format]).writeOverride(func)` writes
them (the constructor gained `format` in 12.1); Ghidra's `SwitchOverride.java` also
adds COMPUTED_JUMP references and calls `CreateFunctionCmd.fixupFunctionBody`, and so
do we. We replace the jump's COMPUTED_JUMP references rather than add to them, so the
references, get_switch_info and the override agree; the decompiler printed 3 cases
after, 5 before. Clearing (`targets=[]`) deletes the references, the `switch` and
`case_` labels and the namespace once empty; a `format_` label is kept, and on 12.1+
an override keeps the format it had.

## Relative jump tables (recover_jump_tables)

Follows the coverage finding above (116 executed ls blocks behind unresolved tables).
Measured on 12.2 (2026-12-19) on the same analysed ls (Rust coreutils, 23,574
functions; work folder `ghidra-mcp-next-work/2026-12-19/cov/m/`). Shape and length
rules are pure (`re_mcp_ghidra.jump_tables`, `tests/test_jump_tables_pure.py`); the
Ghidra side is in `tools/switches.py`, next to set_switch_override, whose writes it
shares (`_replace_targets`).

- Scale: ls has 1,598 `JMP reg`; 940 have the relative-table shape (`LEA t,[T]`,
  `MOVSXD x,[t+i*4]`, `ADD x,t` or `ADD t,x`, `JMP`), 546 of them with no
  COMPUTED_JUMP reference at all. Ghidra's own Decompiler Switch Analysis had run
  (273 `switchD_` namespaces): no reference often only means the analyzer did not
  write any, while decompile_function recovers the switch itself (0x20ec7c:
  `switch(uVar20 - 1)`, 4 cases, 0 references). An override there changes the
  decompiler's output (`switch(uVar20)`), so `override="auto"` decompiles each
  affected function first and overrides only jumps it does not recover, plus every
  jump of a function that fails; references and code are written for all.
- Shape from operands and p-code, not mnemonic text: each instruction becomes the
  registers it writes (p-code outputs, folded to the 64-bit register), whether it
  sets flags (CF/ZF/SF/OF/PF/AF outputs), a constant it writes (a RIP-relative LEA
  is `COPY const` in x86-64 SLEIGH), and its LOAD address as base + index*scale +
  disp. The path to the jump is walked back through instructions with exactly one
  predecessor (a fallthrough with no jump into it, or one jump), at most 64, and
  stops where paths merge. Other instructions sit between the four (`MOV
  [RSP+0x60],RDX` at 0x1fb3c2) and the LEA is often hoisted before a merge (197 of
  the 940): then constant propagation (SymbolicPropogator over the function) gives
  the base register's value at the load.
- Length rules, checked against the decompiler where it recovers the table (its
  case labels; `getCases()` also lists the default, `getLoadTables()` is empty):
  `bound` (`CMP i,N` + JA/JAE falling into the table, JBE/JB jumping into it, with
  zero-extending moves and copies of the index between) agreed 343 of 344, the one
  longer table having a value the decompiler pruned. `mask` (`AND i,2^k-1`) is only a
  cap: 14 tables under `AND 7` hold 6 entries (a Rust pointer tag; entry 6 lands
  inside the next function's LEA). `enum_fold` (`CMP s,N; CMOVNZ i,s`, Rust's niche)
  gives N. `next_reference` (up to the next address something refers to as data;
  at most 256 for a byte index, else 1024) agreed 35 times; in 33 more the decompiler
  was the one wrong (its extra cases point at the table in .rodata: 0x22d775 reads 14
  entries of an 8-entry table), in 4 it may be right (overlapping tables) and ours
  shorter. Two kinds of reference must be skipped for it: flow references (Ghidra's
  own bad switch guesses jump into tables, 0x26bb5f) and reads by an indexed
  MOVSXD (constant propagation records the element a known index loads, 0x646b28):
  both stopped a real table after one entry.
- Entries: exact rules (bound, enum_fold) take the table whole or not at all; the
  others stop at the first bad entry. Bad: outside initialized executable memory,
  more than 1 MiB from the jump, inside another function's body, inside an existing
  instruction, defined data, or not decodable. At another function's entry is bad
  for guessed lengths only: 2 of 5,163 bounded-table targets were functions Ghidra
  had made at case labels (`caseD_4`). Targets are disassembled one at a time in
  table order, since an entry past the end of a guessed table can decode until an
  earlier target's flow covers it (0x27dc57: entry 42 inside the next switch's LEA);
  a guessed table is cut there (56 tables). A guessed table that would drop a good
  target the jump already had is short and left alone (10).
- Real-size run (whole program, override=auto, verify, the drcov label; one undo
  step, 261 s): 1,854 register jumps scanned in 4 rounds (new code holds more
  tables), 570 not tables, 249 already complete, 1,017 applied (230 bound, 41 mask,
  2 enum_fold, 744 next_reference), 18 skipped with reasons, 701 overrides, 6,613
  targets made code. 280 functions failed to decompile before; 257 decompile after;
  23 still fail with "Bad instruction count exceeded". Coverage: executed blocks no
  flow reaches, 45 before, 0 after; executed ranges with undisassembled bytes, 50
  before, 3 after (measured one revision earlier, before the next-reference and
  dropped-target fixes).
- Saved for real (2026-12-20, a copy of the project, 282 s, same counts as the
  rolled-back run): saved, closed and reopened, a re-import of the drcov log reports
  not_disassembled_count 0 (116 before). A second run on the reopened program finds
  1,260 tables complete and applies 4: three `mask` tables where Ghidra's analysis
  had 7 references for 6 entries (the first run skipped them as "would drop", since
  the bogus 7th target only lay inside another function once other bodies had
  grown) and one new table in code the first run made. A guessed table cut back to
  the references it already has counts as complete (it was reported as applied).
- The fixture (`tests/live/fixtures/jumptab`, clang 22) showed one more overshoot:
  `mixed` has an unbounded 6-entry table right before a bounded switch's table,
  whose LEA runs only after the first switch's cases, so it is not code (and has no
  reference) while the first length is guessed; the guess read 8, and entries 6-7
  were real code of the same function. Disassembly creates no data references, so
  after the targets are made code a guessed length is measured again, also
  stopping at the lowest constant (a LEA) that the function's code or the new code
  writes inside the table. A second run must see the same, hence the whole body.
  Whole ls with it (2026-12-20, saved copy, 203 s): 1,019 applied, 16 skipped, 679
  overrides, 6,619 targets made code, 259 of 279 failing functions decompile (20
  still fail), executed-unreached 0, re-import not_disassembled_count 0; a second
  run applies 4 (as above). Clang 22 also turned the fixture's first version (every
  case `put("...")`) into relative lookup tables of string offsets and one call, no
  indirect jump at all: each case now calls its own function.

## GOT calls and tail calls (repair_got_flow)

Measured on 12.2 (2026-12-20) on ls (Rust coreutils) after recover_jump_tables (work
folder `ghidra-mcp-next-work/2026-12-19/jt2/`, a fresh copy per run under
`2026-12-20/gf*/`). The rules are pure (`re_mcp_ghidra.got_flow`,
`tests/test_got_flow_pure.py`); the Ghidra side is `tools/got_flow.py`. Fixture:
`tests/live/fixtures/gotflow` (clang 22, `-fno-plt`, two translation units: clang uses
the GOT only for functions another unit defines).

- The 20 functions recover_jump_tables left failing ("Bad instruction count
  exceeded", decompiler `FlowInfo::countBadData`) had clean references; the
  decompiler's flow left the body two ways. (1) `CALL [slot]` to a noreturn function
  (12 of 20; Rust's slice-index panic, 495 callers, and panic, 512): the decompiler
  resolves a CALLIND's target only after flow, so marking the callee noreturn alone
  changes nothing and the flow falls into the next function. (2) `JMP [slot]` tail
  calls (8 of 20): read as one-entry switches, the callee's code spliced in.
- Fix per site: a noreturn call gets a `CALL_OVERRIDE_UNCONDITIONAL` reference to the
  slot's value, made primary (the decompiler then prints "Subroutine does not
  return"); a tail jump gets flow override `CALL_RETURN` plus the same reference.
  `FlowOverride` has no CALL_TERMINATOR. A jump qualifies when it has one data
  reference (its slot; `INDIRECTION` counts as flow and indirect, so it is excluded
  from the flows), the slot is initialized, not executable and not writable (`.got`
  under RELRO is read-only in Ghidra), its value is a function entry, and its other
  flow references point only at that value (3,281 of the 4,125 carried Ghidra's own
  COMPUTED_JUMP to it). AArch64 `adrp; ldr xN; br/blr xN`: the slot comes from the
  load that last wrote the branch register, up to 4 instructions back (the fixture
  has one instruction between). Writable slots holding no code address are
  variables and ignored; one holding code is reported skipped (1 on ls), as is a
  zero slot (1, an unresolved import).
- Noreturn: find_trap_functions' fixpoint, seeded also from the callers of
  functions already noreturn (`_trap_functions(from_noreturn=True)`). Ghidra does
  not carry noreturn through GOT calls: Rust's allocation-failure path ends in
  `jmp [slot of abort]` through six GOT-called functions, one of them
  (`raw_vec::handle_error`) with 492 callers. Traps alone found 60, with the seeds 94;
  calls overridden 4,440 -> 5,208; functions decompiling code outside their body
  after the repair 803 -> 319.
- Slot targets inside another body (488 distinct; Ghidra followed the tail jump's
  COMPUTED_JUMP and grew the caller over the callee) or in none get a function
  (`CreateFunctionCmd`), then the host's body is fixed up. Tail jumps are converted
  before, so the fixup no longer follows them.
- Stored switch overrides are kept per function and the decompiler receives all of
  them: one for a jump the function no longer reaches kills the decompiler process
  ("Decompiler process died", not a decompile error; 0x34354a, whose override for
  0x345deb had been written while 0x345dd7's code was in its body). Variants on that
  function: CALL_RETURN alone died, override reference alone decompiled (but kept the
  splice), stack purge 0 or NewFunctionStackAnalysisCmd on the callee died, clearing
  the stale override fixed it. So every host whose body changed has the overrides
  for jumps now outside it moved to the function holding them (62 on ls).
- The same death after a noreturn call: 0x62aada decompiled before the repair and
  died after, because the code after its noreturn call (0x62ab22, another function
  Ghidra had merged in through the fallthrough) held a switch override. Where the
  code after an overridden noreturn call lies in the caller's body and nothing but
  the fallthrough flows to it (376 on ls), its references decide: from
  `.eh_frame` / `.eh_frame_hdr` (an unwind FDE starts there) 229, a function; only
  from `.gcc_except_table` 86, a landing pad of the caller; none 61, the `ud2` or
  `jmp` left after the call. A function is created for the 229 only.
  `fixupFunctionBody` keeps landing pads (3,000 functions sampled, none changed), and
  the listing fallthrough after an overridden call is left as is.
- Whole ls (one undo step, verify, 328 s): 94 marked noreturn, 5,208 calls
  overridden, 4,125 tail calls, 722 functions created (493 slot targets, 229 unwind
  starts), 62 overrides moved, 2 skipped. Of the changed functions, 93 failed before
  and all decompile; 1,344 decompiled code outside their body, 56 after. Whole
  program: failing 74 -> 4 (the 4 fail the same way before and after: 0x302b65,
  0x3020cf, 0x33de0a with overlapping instructions at other jump targets, 0x6c963c
  "no pcode"), code outside the body 3,172 -> 321 of 23,272 -> 23,994 functions;
  19 of the original 20 decompile (0x302b65 is a two-target jump without an override,
  not a GOT site; `verify` writes such overrides only in functions the repair
  changed). A second run changes nothing (9,333 sites already done, 53 s).
- Not done: the listing fallthrough after an overridden noreturn call stays (the
  decompiler and body fixups do not need it cleared).

### Arguments of repaired AArch64 calls

Measured 2026-12-24 on 12.2. `adrp x8; ldr x8,[x8,#slot]; blr x8` with a target override
is a CALL to the decompiler: nothing consumes x8 any more, so it counts as an argument
(`gf_index_fail(PTR_gf_index_fail, param_3)`; x8 passes the address of a returned struct,
tail calls load into the next free of x0-x7), and a register that only passes through is
left out. Scored on Lua 5.4.7 (`-fno-plt`, clang 22 and gcc 15, exported internals;
fixtures.yml job arm64noplt) against its DWARF: argument count per call.

| gcc 15 build, 520 repaired calls | repaired right | other calls that changed |
|---|---|---|
| override alone | 225 | |
| Decompiler Parameter ID per callee | 289 | 419 broken, 200 fixed |
| callee prototypes read first, committed together | 242 | 144 broken, 124 fixed |
| call-site prototype from the call's own arguments less the target | 359 | 1 broken, 132 fixed (all) |
| call-site prototype from the callee's own parameters | 505 | 7 broken, 281 fixed (all) |

- Why nothing on the callee works: a committed prototype makes the function's parameters
  locked inputs, and they then count as arguments to every call inside it. Parameter ID on
  top commits a variadic callee (its prologue saves x0-x7) with 8 parameters, and every
  function decompiled after it inherits them.
- The decompiler's own count, read before anything is committed, is right for 681 of 721
  functions. `call_prototypes.measure` writes it at the call. A callee with all eight
  registers is variadic: there the call's own count less the target is used.
- The override needs `setNoReturn` for a noreturn callee: without it the flow runs on into
  the next function (total calls went up by a quarter).
- A call-site prototype outranks the callee's. So ours are remembered (property map, call
  address -> override label; the label holds a hash of the prototype, and neither a comment
  nor a name survives) and dropped when set_function_prototype types the callee, or by the
  next run when anything else did.
- clang build: 295 of 321 right. uutils has 221 such sites, all PLT stubs through x17, and
  shows no extra argument.
- Marking the slot constant instead lets the decompiler resolve the CALLIND, with the right
  arguments, but after the flow: no noreturn, and `(*(code *)PTR_f)(...)`.

### Functions on data

0x6c963c in ls ("No pcode could be generated") is the string "library/std/src/thread/local.rs"
in .rodata. `LEA RDI,[location]; CALL [panic]` ends a function; constant propagation, not
knowing that the call does not return, went on into the next one, whose `MOV RAX,RDI; CALL
[RAX]` then "called" the location's first field. Ghidra made two such functions (0x6c7066 too)
in the first analysis, before any of our tools. repair_got_flow removes a function in
initialized non-executable memory, automatically named, with no instruction at its entry,
that only guessed COMPUTED_CALLs lead to, and those references. ls: failing 1 -> 0.

## Direct tail jumps (repair_tail_jumps)

Measured on 12.2 (2026-12-21) on ls after recover_jump_tables and repair_got_flow
(work folder `ghidra-mcp-next-work/2026-12-21/`, `run/c1.py` the census). The rules are
pure (`re_mcp_ghidra.tail_jumps`, `tests/test_tail_jumps_pure.py`); the Ghidra side is
`tools/tail_jumps.py`, on repair_got_flow's helpers. Fixture: `tests/live/fixtures/tailjump`
(clang -Os for the folded tail calls, gcc -O2 for a hot/cold split).

- The 321 functions still decompiling code outside their body, by the edge that leaves
  it: 192 only a `jcc` straight to another function's entry, about 60 a computed jump
  whose table the decompiler reads too far (next section), the rest mostly jumps to a
  function merged into another body, or false entries inside hand-written assembly.
- Ghidra turns `jmp f` into a call (1,320 on ls carry CALL_RETURN) and leaves `jcc f`:
  its shared-return analysis has "Allow Conditional Jumps" off. Flow override
  CALL_RETURN on the `jcc` is all the decompiler needs (`if (c) { f(); return; }`): on
  the 198 functions with such a jump to a function entry, spliced 198 -> 4, none failing.
- What separates a function from a fragment, over the 220 such jumps: 195 go to an
  unwind entry start (`.eh_frame_hdr`), 194 of those also really called (a CALL
  instruction, not a jump Ghidra overrode); 25 have neither, all false entries inside
  one assembly function (0x6a802e, 0x6a6a33, 0x6abfd6, 0x6bfa00). So an unwind start is
  required.
- An unwind start alone is not enough: GCC gives `foo.cold` its own entry, reached by a
  `jcc` from foo. Nothing else refers to a cold part, so the target must also be
  called, have its address taken (a data reference from anywhere but `.eh_frame*` and
  `.gcc_except_table`), or be jumped to from two or more unwind entries. 51 jumps on ls
  have none of these and are skipped with that reason. A jump to the start of its own
  function (a loop, or a cold part jumping back) is ignored.
- 140 unwind starts had no function, every one inside another function's body; the 89
  with evidence get one (58 called, 21 address taken, 10 shared).
- Whole ls (one undo step, verify, 28 s): 278 tail calls (215 conditional), 89 functions
  created, 0 overrides moved; the changed functions: spliced 240 -> 4, none failing
  before or after. A second run changes nothing (7.6 s).
- Both tools together (this one, then recover_jump_tables, 75 s), whole program: spliced
  321 -> 37, failing the same 4. The 37: false entries in assembly, 11 tables
  recover_jump_tables skips with a reason, and skipped jumps whose target another
  function's body holds (0x271860 -> 0x271540). The FDE's first CFA instructions settle
  the last kind: "Cold parts and stack states" below.
- A callee without a prototype prints no arguments at the new call
  (`FUN_0022f4c0()`): registers that only pass through do not count as arguments to the
  decompiler. Decompiler Parameter ID on the callee gives
  `FUN_0022f4c0(param_1,param_2)`.
- ELF only: without `.eh_frame` references the tool says so and changes nothing.

### Tables the decompiler reads past the end of

The decompiler ignores a jump's references and measures an unbounded table itself, so a
table whose references are right can still decompile wrong: 0x23337a has 4 targets and
decompiled 8 cases, 3 in other functions; `AND 7` tables read 8 entries of 6.
recover_jump_tables counted such tables complete and stopped there. With override=auto
it now also decompiles the functions holding complete tables and writes the measured
targets as an override where the decompiler

- has a case that is not one of them and cannot be one (`_bad_target`: data, or in
  another function). `getCases()` lists the default last with no entry in
  `getLabelValues()`, so it is left out: a default that tail-jumps to another function
  looked like an over-read (4 `bound` tables on ls, `mixed` in the jumptab fixture);
- reaches the jump and gives up on it (a CALLIND at its address). No p-code there means
  it does not reach the jump, and an override for such a jump kills the decompiler
  process (section above). None on ls; the fixture gets there with override="never".

On ls 49 overrides (34 next_reference, 15 mask); a second run writes none. It costs one
decompile of each function with a complete table (75 s for the whole run).

### Tables ended by the unwind entry

Measured on 12.2 (2026-12-23) on ls after all three repairs (`2026-12-21/tj2`). The 11
tables still skipped had been put down to overlapping tables (LLVM suffix sharing). There
is none: they are adjacent, and each ends where its targets leave the jump's FDE. Of 1,284
matched tables none, whatever rule gave its length, crosses its jump's FDE, and for 696
the FDE gives the very same length. So `eh_frame` (pure, reads `.eh_frame` itself; same
FDE count as readelf on ls, bash and libc) ends a guessed or masked table. `bound` and
`enum_fold` still take all or nothing. Without `.eh_frame` nothing changes.

What had shortened or blocked tables, each planted in `test_jump_tables_live.py`:

- A reference constant propagation derived from a register (`LEA R12,[RDI + 0x50]` "into"
  0x800d03) ended a table. Only an address the instruction itself holds counts now, and
  every matched table's start.
- `MOVZX EDX,R15B; CMP R15B,3; JA`: the compare is on the register the index was copied
  from. It was missed and an older `CMP R15,0x100` taken (0x331100: 256 for 4).
- Targets from a neighbour's table counted as "a target it already has", and one that hit
  the jump itself (0x346ec2) looked like a merge, so the table was not even matched. A
  computed jump from another FDE, or from the jump itself, counts for nothing; when the
  word after the last entry leads out of the FDE the length is proven and no old target
  can veto it.
- Junk code: a wrong target once disassembled stays, overlaps a real case and makes
  DisassembleCommand do nothing. It is cleared when it is in the FDE, nothing refers to
  it, and no matched jump is in it.
- False functions at a case (0x33de1d, 0x346d12): removed when inside the FDE but not at
  its start, automatically named, and never called, address-taken or jumped to directly
  from another FDE.

Two orders matter. Clearing before the length is known destroyed real code: entries past
the end are offsets from the wrong base and lead into the middle of live instructions (a
first version cleared 0x3a8e55-0x3a8e66, another table's jump). So targets are made code
one at a time and the end is measured again after each. And overrides are decided after
all tables are done: decided before, 0x302d47 stopped decompiling until a second run, and
a needless one costs the real case values (an override numbers cases by entry).

A cut at a conflict used to count as complete when it left the references as they were:
at least 12 tables were silently short (0x3a9b03: 6 of 18). Such a table is now an item
with the reason.

Whole ls (one undo step, verify, 57 s): 40 tables applied (4 bound, 1 mask, 35
next_reference), 36 overrides, 141 targets made code, 31 junk runs cleared in 22 tables,
2 false functions removed, no byte that was code before left undefined. Failing functions
4 -> 1: 0x3020cf, 0x302b65 and 0x33de0a decompile (so does 0x3925fb, which failed between
rounds, before its overrides), 0x6c963c is "No pcode" still. A second run changes nothing. The new code held 3 GOT
tail calls, so repair_got_flow runs again after it; then spliced 37 -> 29. The one table
skipped, 0x69241b, is in code reached only through a table of absolute pointers in
.data.rel.ro (`JMP RAX` at 0x691e0b, loaded by a MOV), which is another shape.

A GCC table with a case in `foo.cold` leaves the entry too: next section.

### Cold parts and stack states

Measured 2026-12-24 (GNU objdump/readelf and 12.2). `eh_frame.Frames` runs the call frame
instructions of each FDE, so the stack state (CFA and saved registers) is known at every
address; 327,658 row starts of ls, libc, libstdc++ and python3.11 agree with
`readelf --debug-dump=frames-interp`. ls takes 1.2 s.

- Direct jumps to the start of another FDE, by the CFA at the jump and at the target: in
  ls, libc, libstdc++, libtsan and a part of node (GCC 8, 10, 12; LLVM) the two always
  agree. Every target that is also called has the CFA of a call (rsp+8). Of 412 cold
  parts known by symbol 407 have their parent's frame; the 5 others have a parent
  without one.
- So `framed` (the entry starts with another CFA than most entries do) proves a cold part.
  For a parent without a frame only alignment is left: where most entries are 16-byte
  aligned, an unaligned one is suspect (`maybe_cold`; 4 of those 5, and one real function
  in node). In ls 13 % are aligned (opt-level s), so there it says nothing.
- repair_tail_jumps: a framed target is never a tail call, even with two functions
  jumping to it. A target nothing else speaks for is one (evidence `stack`) when it and
  the jumps to it have the stack of a call and it is not `maybe_cold`. ls: 47 more tail
  calls and 44 functions; 4 jumps skipped instead of 51, all four framed.
- recover_jump_tables: a target in another entry is a case when one of the two entries is
  `maybe_cold` and the state at the target equals that at the jump, saved registers
  included (`one_function`). libc has 14 bounded tables with such cases. fnmatch's two
  unbounded ones come out exactly: 13 entries (0x1eb070), and 5 (0x1e8328), where the
  next word leads to state rsp+288 from a jump at rsp+400. Of 20 words after the end of
  a bounded libc table none passes.
- Ghidra makes functions of cold parts (from symbols, or 12.2 from the unwind table).
  `_false_function` removes one that holds a case, `foo.cold` by name also when foo has
  no frame and the cold part happens to be aligned. `_overrun` handles a body that ran
  into the cold part from another function (libc: past a call to abort): the entry is
  cut out of it.
- Limit: a guessed table of a function without a frame, stripped, whose cold part happens
  to be 16-byte aligned, still ends at its first cold case; the reason names the entry.

Correction: the bounded libc tables were not lost before (the plan said so). Ghidra had
made no functions of those cold parts, and exact lengths do not look at the entry. The old
code lost 0x1eb070, and guessed tables in fixture coldswitch.

GCC's `-fipa-ra` (default) is why coldswitch is built twice: it lets the functions keep
values in registers their callees are known not to touch, so they have no frame at all.

### Computed goto

0x691e0b in ls (0x69241b is in its code) is not a table of absolute pointers, as earlier
handoffs say. It is direct threading: `MOV RAX,[RBX]; JMP RAX` 94 times in one regex
matcher, RBX pointing into a program whose instructions hold handler addresses. Nothing at
the jump names a table. The labels are in the static array the program is prepared from:
of ls's relocated pointers 17,043 lead to the start of an FDE and 85 into the middle of
one, all into this function; rustup and bash have none.

- Rule `labels`: a jump through a pointer loaded without an index goes to every data
  pointer into its own FDE at the same stack state. The state keeps a virtual tail call
  out (its frame is popped). Exact: all labels or none. Without RELATIVE relocations
  (not PIC) every aligned data word is looked at; that branch has no sample yet.
- The function's body grows from 982 to 22,293 bytes, and 0x69241b is recovered.
- One override per function. With one on each of the 94 jumps (84 labels each) the
  function, which decompiled before, times out after 240 s. With one the C is a switch
  over all handlers, each ending in an indirect call for the next dispatch.

### AArch64 tables

Measured 2026-12-24 on uutils coreutils 0.13 (rustc 1.89, LLVM 20), Debian glibc 2.36,
libstdc++, bash and python3.11 (GCC 12). Rules: `jump_tables_a64`, fixtures jumptab (clang
and gcc), steptab and threaded, all `_arm64`.

- Entries are 1, 2 or 4 bytes and count from a code address of their own, right after the
  jump or near it. LLVM: `ADR b; LDRB/LDRH x,[t,i]; ADD b,b,x,LSL #2`, unsigned. GCC:
  `ADD x,b,x,SXTB/SXTH #2`, signed. 4-byte entries come from LDRSW, unscaled.
- Two thirds of uutils' tables have no bounds check. The next address the code forms gave
  the known length for 43 of 48 bounded ones, 1-2 too long for 5 (padding); GCC's 8-byte
  alignment makes that common. Padding is zeros, which lead to the base: a case already
  in LLVM's code, dropped for GCC (`padding`).
- "Stop at the first bad entry" is weak: a byte times 4 nearly always leads into the same
  function. So the next address matters, and it is read from the bytes of all code
  (`addresses`; 0.7 s for uutils), since ADRP and ADD hold it in two halves, Ghidra puts no
  reference on many, and the next table's own code may not be disassembled yet.
- vfprintf's tables are two-level (`LDRB class,[t1,c]; LDRSW off,[t2,class,LSL #2]`), with
  the base in a register set far away or on the stack: rule `classes`, largest class + 1.
  Constant propagation follows the stack slot.
- `LDR x,[t,i,LSL #3]; BR x` is a computed goto with an index: the run of label pointers
  that starts at t. Without PIE no relocation marks the pointers (steptab).
- lld and GNU ld can put .rodata into the segment of .text; Ghidra then calls the block
  executable. A block without unwind entries is not code (`_holds_code`).
- glibc's memset reads entries relative to themselves; Ghidra resolves that one.
- GNU as refuses a table entry between .text.unlikely and .text on AArch64, so GCC tables
  have no cold cases there.

| | uutils | glibc |
|---|---|---|
| table jumps, unresolved before | 71 of 150 | 17 of 68 |
| applied / skipped | 97 / 0 | 19 / 0 |
| failing functions with tables | 15 -> 0 | 0 |
| code | +152,204 bytes, none lost | +4,612 bytes, none lost |

Second runs change nothing; every known length matches. x86-64 ls gives the same
references, bodies and overrides as c6e46bd.

python3.11 (not PIE, the first real sample of the search without relocations): its
interpreter loop has 248 dispatch jumps to 183 handlers.

- Without relocations every aligned data word is a candidate, and a program header field
  (0x400198, value 0x4ac6d4) led into the loop. Labels are all or none, so 243 jumps were
  skipped. A label table is a run of pointers: a word without another beside it is dropped
  (`in_runs`).
- With all jumps done the function has 45,384 flow edges, and the next run ended in
  OutOfMemoryError. Asking constant propagation for the table's base is what the finished
  function does not need; it is skipped above 10,000 edges (`_MAX_PROPAGATED_EDGES`; ls's
  computed goto has 7,896), after which the run took 50 s, 416 complete, nothing changed.
- When the base stays unknown and the function has several label tables, the jump is no
  match: the union of them would be wrong.
- From a fresh analysis (Ghidra's Decompiler Switch Analysis off, see below): 416 applied
  (326 labels, 90 bound), 0 skipped, all 41 known lengths match, 1,612 targets made code,
  none lost; a second run changes nothing. The loop (0x4a92a0) grows from 2,560 to 61,956
  bytes. The decompiler does not finish it in 400 s, before or after.
- Memory: Ghidra's Decompiler Switch Analysis decompiles the pieces of that loop side by
  side, 3.4 GB per process within a minute, one process per core. Turn the analyzer off
  first on such a program (`configure_analyzer`, "off"); recover_jump_tables does its work.
  GHIDRA_MCP_DECOMPILER_THREADS caps our own decompiles, not the analyzer's.

### Both, on whole programs

| | before | after |
|---|---|---|
| ls: failing functions | 1 (0x6c963c) | 1 (the same) |
| ls: spliced functions / foreign blocks | 29 / 912 | 15 / 86 |
| libc after all three tools: failing | 2 | 2 (the same) |
| libc after all three tools: spliced | 76 / 2,204 | 62 / 2,088 |

"Before" is ea7661e. No byte that was code is lost, second runs change nothing. The two
failing in libc (0x26e880, 0x26e8a0, the `_chk` entries of a memmove) decompiled before
repair_tail_jumps: "Bad partial clone", in the old code as well.

Correction: not because memmove was split at its address-taken entries. Without those
functions they fail just the same. It is the `JB __chk_fail` made a tail call. A conditional
CALL_RETURN to a noreturn function makes the decompiler (`Funcdata::stageJumpTable`) lose
the BRANCHIND of any table it has to recover in that function; a switch override does not
help, and with a callee that returns there is no trouble. Reproduced on two ls functions by
marking their callees noreturn, and on fixture jumptab_arm64. The table can lie outside the
body (__memmove_chk falls into memmove), so repair_tail_jumps decompiles the callers of such
jumps (43 in libc, none in ls) and leaves the jump alone where it is to blame. libc: failing
2 -> 0.

## Bitfields (add_struct_member "base:bits")

Measured on 12.2 (2026-12-06, an `execute` probe on `peapp.exe`, uint members):

| Call | Result |
|---|---|
| `addBitField` x2 on a non-packed structure | each bitfield in its own byte (offsets 1, 2), bit 0 |
| the same on a packed structure | both in one unit at offset 4, bits 0 and 4 |
| `addBitField` on a union | offset 0 |
| `insertBitFieldAt` into undefined bytes | placed exactly, nothing moves |
| `insertBitFieldAt` into free bits of another bitfield's unit | shares the byte (bits 0-3 and 4-6) |
| `insertBitFieldAt` where the bits clash | inserted, every later member pushed down (8 -> 12 bytes) |
| a defined non-bitfield member at the offset | inserted before it, it moves down |
| base `float`, or 12 bits in a 1-byte unit | `InvalidDataTypeException` / `IllegalArgumentException` |

A component's `getOffset()` is the first byte its bits use (length 1 for 4 bits), not
the unit's offset given to `insertBitFieldAt`; `BitFieldDataType.getBitOffset()` is
counted from there. add_struct_member keeps its "nothing else moves" rule for
bitfields by comparing every defined member's (name, offset, type) before and after,
and rolling back with a refusal naming what would move: that holds for either byte
order without modelling Ghidra's bit numbering. get_structure reports `bit_offset`
and `bit_size` for bitfield members (null otherwise).

## Data values (read_data_value)

A defined Data item is walked through `getComponent(i)`; each leaf is `Data.getValue()`
read with its applied type (Scalar signed or unsigned as the type says, Address,
String, boxed Java numbers). `hasStringValue()` is checked first, so `char[16]` and
`string-utf8` read as one string, not as elements. Enums add
`getDefaultValueRepresentation()` (the constant's name, or flags joined); pointers add
the target's symbol and, when the target is string data, the string. Measured on
`/bin/true` (12.2): `_DYNAMIC` reads as `Elf64_Dyn` elements whose `d_tag` names
`DT_NEEDED`, `DT_INIT`, ...; `__DT_INIT_ARRAY` as a pointer to `_INIT_0`. An address
inside an item must be where one of its members starts (the innermost such member is
read); between members is refused with the containing item named. Depth and elements
per level are capped (default 4 and 64) and each cut says how much was left out.

## Type archives (export_data_types, import_data_types)

Measured on 12.2 (2026-12-06, `execute` probes on `/bin/true`, plus Ghidra's source):

- `FileDataTypeManager.createFileArchive` refuses an existing file
  (`DuplicateFileException`); export deletes it first only with `overwrite`. Resolving a
  type into the archive brings every type it uses (`/ELF/Elf64_Dyn` brought
  `Elf64_DynTag` and `qword`).
- **`KEEP_HANDLER` does not keep.** A differing local type at the same path counts as
  equivalent under it (`StructureDB.isEquivalent`: USE_EXISTING means equivalent), and
  `resolveDataTypeWithSource` then calls `replaceEquivalentLocalWithSourceDataType`,
  which overwrites the local type with the archive's. Measured: a local `{int x}`
  became the archive's `{char y}`. `DEFAULT_HANDLER` adds `<name>.conflict` and leaves
  the local type; `REPLACE_HANDLER` overwrites.
- `resolve` prefers an identical `<name>.conflict` sibling: once one exists,
  `REPLACE_HANDLER` settles on it and the type at the path stays as it was.

So import never uses KEEP_HANDLER. Before resolving, every chosen type and every type it
uses is compared with the program's (`isEquivalent`, no handler). keep: differing chosen
types are skipped, the rest resolve with DEFAULT_HANDLER, so a differing type they use
comes in as `.conflict`. rename: DEFAULT_HANDLER. replace: each differing local type is
overwritten with `replaceWith` first, then REPLACE_HANDLER; it is reported replaced only
if it is identical afterwards. Documentation transfer (`_import_types`, used by
propagate_documentation) used KEEP_HANDLER and overwrote a target's own type that a
transferred type used (`test_target_type_at_the_same_path_is_kept`); it now runs the
keep rules above.

## Namespaces (rename_symbol "::name", delete_namespace)

Measured on 12.2 (2026-12-07, probes on the `gotcall` fixture):

- `SymbolPath` strips a leading `Global::` (`Global::x` has no parent, name `x`) but
  keeps a leading `::` as part of the first element (`::a::b` -> parent `::a`;
  `::x` -> name `::x`, no parent). `set_symbol_name` used to call `setName` with the whole
  string whenever there was no parent, so `::x` and `Global::x` became literal names
  in the current namespace (`B::::foo`, `B::Global::foo`). It now strips a leading `::`
  and moves a rooted name with no parent to the global namespace.
- Moving a symbol out leaves its namespace behind: after `A::Inner::foo` became
  `B::foo`, `A::Inner` stayed with 0 children and `A` with only `Inner`.
- Deleting a namespace symbol deletes everything in it, recursively: a function
  (function count 26 -> 25), a label and a nested class all went with it.

So `delete_namespace` refuses by default when anything other than empty namespaces is
inside, naming up to 10 blockers; `contents="move_to_parent"` moves the direct children
(nested namespaces keep their contents) up one level first, and a name clash fails the
whole call. `empty_parents` then removes ancestors left with no children. The global
namespace, libraries, external namespaces and function namespaces are refused.
jaenster's `force=true` deletes the contents instead; not ported, since that deletes
functions.

## capa (find_capabilities, mark_capabilities)

Measured 2026-12-07 (flare-capa 10.0.0, capa-rules v10.0.0, 12.2 / JDK 25, libsqlite3,
4100 functions):

- capa's Ghidra extractor reads the program from a module-global context
  (`capa.features.extractors.ghidra.context.set_context(program, flat, monitor)`), so it
  runs on the program the worker already has open; no second import or analysis.
- On a program our server analyzed, it matched every rule vivisect matched (13, lib rules
  included) plus `link function at runtime on Linux` and `authenticate HMAC`. capa's
  own `-b ghidra` (its import, its `pyghidra.analyze`) missed 4 of vivisect's: the
  extractor resolves the same `getpid` PLT call to `api(getpid)` on our analysis.
- capa's extractor misses every import called through a GOT slot (`call [slot]`, ELF
  without a PLT): `dereference_ptr` reads the slot, gets a pointer into Ghidra's
  EXTERNAL block, which is RAM space, refuses to follow RAM pointers and looks the slot
  address up in an import map keyed by the pointer value. gotcall's `call [0x103fb8]`
  (-> 0x105000 = getenv) gave no `api` feature; libsqlite3 has 70 such calls
  (`call [unlink@GOT]` at 0xac69c). Our extractor subclass adds the `api` features for
  a CALL/J* whose memory operand holds a pointer to a known import. libsqlite3: 24 rules
  instead of 15, none lost; the 9 added (delete file, read file, get current user,
  change/check file permission, create/delete directory, map memory) all come from these
  calls, which vivisect misses as well.
- Matching is pure Python per function: 85 s for the whole program (rules load 0.1 s
  from capa's cache). So the whole-program result is cached in `Session.scratch` by
  (modification number, rules path, hash of every rule's text); filters (namespace,
  regex, function, lib rules) apply to the cache. A one-function request with nothing
  cached runs capa on that function alone (`FunctionFilter`) and is not cached.
- capa lists every function before matching, then calls `is_library_function` once per
  function: the wrapper there calls `cancel.check()`, so a cancel stops the run between
  functions.
- `find_capabilities` is in `lane.MAIN_ONLY` (the scratch cache, and capa's global
  context, which two threads would overwrite).
- `mark_capabilities` writes one Info bookmark per address: Ghidra keeps one bookmark
  per (address, type, category), so rules sharing an address are joined with their
  ATT&CK ids rather than overwriting each other.
- flare-capa is the optional extra `re-mcp-ghidra[capa]`, imported only inside the
  tools; on py3.13 every dependency installs from wheels. Rules are never bundled: the
  `rules_path` parameter or `GHIDRA_MCP_CAPA_RULES`, refused with the release URL when
  neither is set.

## Crypto constants (find_crypto_constants)

Measured 2026-12-07 (12.2 / JDK 25). Debian 13 libraries, stripped, with their dbgsym
packages as truth: libcrypto 3.5.10 (6.5 MB), libmbedcrypto 3.6.6, zlib 1.3.1.

- Tables come from their definitions (`re_mcp_ghidra.crypto_tables`), not from an
  implementation or a signature list. `self_check()` pins each one to its standard's
  first values. 82 variants: byte orders, 64-bit values as 32-bit halves, and AES
  T-tables in all four rotations.
- Real layouts defeat contiguous matching. OpenSSL's perlasm repeats every 16-byte row
  of K256/K512 for AVX2, and stores each AES T-table word twice (`.long w,w`). A
  contiguous match found only 16-32 bytes of K256 and none of Te/Td. So every 16-byte
  window of every variant is indexed and looked up at each byte position. Hits of one
  variant within 2x its length of each other form one copy. A copy is reported when it
  covers min(length, 64) distinct table bytes. Word-doubled T-tables are their own
  variants, because their windows never occur in the plain table.
- That threshold is what rejects the near misses seen: SHA-1's first 16 bytes
  (`0123456789abcdeffedcba9876543210`) also open mbedtls's camellia test vectors (3
  places), and the u32 run 1, 2, 3, 4 opens zlib's `base_dist` and arrays in
  libcrypto.
- Recall against the dbgsym symbols, for algorithms the set covers: every table in the
  file was found. libcrypto 20 copies: AES Te/Td/S-box/inverse/rcon, two K256,
  K512, Blowfish P and 4 S-boxes, SHA-224/256/384/512 initial values, Camellia Sigma,
  ChaCha, Keccak `iotas`. mbedtls 8 copies; zlib 3: `crc_table` and inflate's
  `lbase`/`dbase`. 0 copies outside a real table.
- Not in the file, so out of reach: mbedtls `FT0-3`/`RT0-3`/`FSb`/`RSb` are in
  `.bss`, built at run time (no `MBEDTLS_AES_ROM_TABLES`). Not covered: DES SP tables,
  SM4, CAST, Camellia S-boxes, ARIA S2, zlib's braid CRC tables. Each is
  implementation-shaped rather than a standard's table, and capa covers DES from code.
- Against capa (rules v10.0.0, through `find_capabilities`):
  - mbedtls: capa matched AES (AES-NI, table building), DES, RC4 and HMAC, and none of
    SHA-256, SHA-512, ChaCha, Camellia or ARIA. This tool finds those tables, and their
    readers are the right functions (`mbedtls_internal_sha256_process`,
    `mbedtls_chacha20_setkey`, `mbedtls_camellia_setkey_enc`, `mbedtls_aria_*`).
  - libcrypto: capa took 258 s for 16,570 functions and missed SHA-512, Keccak and
    Camellia.

  The two complement each other: tables here, code shapes there.
- Speed: the window loop is Python, about 1 s per 6.5 MB (libcrypto: 1.6 s in the tool,
  references included). Blocks are read in 64 MiB chunks with 16 KiB of overlap; a
  table at a chunk boundary is found whole by the first chunk, and the tail the next
  chunk finds is dropped as an overlapping smaller match. `cancel.check` runs every
  1 Mi positions.
- Read-only and stateless (the table index is a process-wide `functools.cache`), so it
  may run on the read lane.

## Image base search (find_image_base)

Measured 2026-12-07 (12.2). Eight release images with known load addresses: the UF2 or
Intel HEX records carry them (CircuitPython 9.2.1 for SAMD21 0x2000, SAMD51 0x4000,
nRF52840 0x26000, STM32F405 0x08000000, RP2040 0x10000000, i.MX RT 0x6000c000;
MicroPython 1.29 for STM32 0x08020000), and the OpenWrt 23.05.5 ath79 initramfs kernel
(big-endian MIPS, 22 MB after LZMA, 0x80060000 from the TP-Link header).

- rbasefind's idea: for the right base B, many 32-bit words v satisfy v - B = offset
  of a string start (a printable run of 10+ with a NUL before and after). Pointers and
  string offsets are bucketed by value mod the alignment, so only pairs that can give
  an aligned base vote. Without numpy that is what makes it fast enough in Python.
- Accuracy: 8/8 at rank 1 with the right byte order. The wrong order's best has 8-20
  votes, against 97-788, so `auto` tries both and keeps the stronger. Margins over the
  runner-up were 2.5x-9.6x.
- Bases off the alignment: every image cut by 0x200 (the base moves by 0x200) came
  out wrong at alignment 0x1000, with a weak margin (60 vs 49, 234 vs 196). At 0x100
  all 8 were right (0.1-0.9 s; MIPS 12 s with 1000 strings). At 4 they were right too,
  but took 7-84 s, and 1423 s for MIPS. The default is 0x100.
- Speed: cost is pointers x strings / alignment. With an even sample of 500 strings,
  firmware takes 0.15-0.8 s and the 22 MB kernel 8 s (live: 0.36 s and 7.8 s).
  Sampling down to 250 strings kept every answer right. The string regex checks the
  NUL after the match: with the NUL in the pattern it backtracked over every
  printable run (5.9 s vs 0.2 s on 22 MB).
- Confidence rule: at least 10 votes and twice the runner-up's. On full and shifted
  images, 16/16 were right and confident. Partial dumps (the first 256 KiB, where
  firmware has few strings): 1 right, 7 not confident, none confidently wrong. 1 MiB
  of random bytes: not confident.
- Read-only and stateless; reads one block (the largest initialized one by default),
  at most 512 MiB. Candidates carry the delta for `set_image_base`.

## JNI natives (find_jni_natives, apply_jni_natives)

Measured 2026-12-07 (12.2). Prebuilt Android libraries from Maven Central, truth
from each project's source at the same tag: Conscrypt 2.5.3 (`sNativeCryptoMethods`,
288), SQLCipher 4.6.1 (SQLiteConnection 30, SQLiteDebug 1, SQLiteGlobal 1), Yoga
1.19.0 (`YGJNIVanilla` 92), fbjni 0.6.0 (3), and AndroidX sqlite-bundled 2.5.0 as a
control that exports `Java_*` instead.

- `list_exports`: 0 natives in every RegisterNatives library (only `JNI_OnLoad`);
  20 in the control.
- Scan: strings that parse as method descriptors (JVMS 4.3.3, NUL on both sides),
  then pointer-sized words whose middle one is such a string, the one before a Java
  identifier, the one after code (a function or an instruction). Found 288 (arm64),
  288 (armv7), 32, 92, 3, every name the source registers and nothing else, in
  0.01-0.4 s. fbjni's `makeNativeMethod` descriptors are compile-time constants, so
  its arrays are static too.
- Blocks are not filtered by permission. lld puts `.rodata` in the R+X segment and
  Ghidra marks such blocks executable, so a scan of non-executable blocks found no
  descriptor at all. The arrays live in `.data.rel.ro`; Ghidra has applied the
  RELATIVE relocations, so the scan reads real pointers.
- Arrays split where code refers to an entry: SQLiteConnection's 30 and
  SQLiteDebug's 1 are adjacent and read as one array of 31 by stride alone.
- Class per array: class-name strings ('a/b/C' or 'La/b/C;') used by the functions
  that refer to the array. 6 of 9 arrays have exactly one. The two SQLCipher
  registrations also look up other classes (3 and 2 candidates). The candidate whose
  instruction is nearest one referring to the array was right for both, because
  registration loads the class and the array together. 8 of 9 resolve. fbjni's
  `NativeRunnable` registers through a template with no class string. `classes`
  overrides per array.
- ARM32 position-independent code builds an array's address as `ldr Rd, [literal]`
  then `add Rd, pc`. Ghidra resolves that when the value goes to a direct call
  (Conscrypt's `jniRegisterNativeMethods`), but not when it goes only to an indirect
  one, which is how `(*env)->RegisterNatives` is called. The Thumb fixture then had
  no code reference to either array: both read as one, with no class. When a run of
  entries starts with no reference from code, the scan resolves the idiom itself
  (literal + the add's address + 4 in Thumb, + 8 in ARM). Walking every instruction
  costs 6 s on armv7 Conscrypt, hence the gate. Only references from instructions
  count: the Thumb array start was also referenced from data, which had hidden it.
- armv7 Conscrypt: 39 of the 288 targets had no function (only Thumb instructions,
  reached through the array alone). `apply_jni_natives` creates them. Thumb function
  pointers have bit 0 set; the scan clears it.
- Apply: `Java_<class>_<method>` mangled as the JNI spec says (`_1`, `_2`, `_3`,
  `_0xxxx`; the long `__<args>` form when a name repeats in a class). The prototype
  comes from the descriptor: `JNIEnv *env, jobject this_or_class`, then the arguments
  in JNI types, which are created in `/jni` when absent. `JNIEnv` points to
  `JNINativeInterface_`, whose 235 slots are named in the specification's order, so
  decompiled code reads `(*env)->FindClass(...)`. Only names that are DEFAULT or
  ANALYSIS are replaced.
- Two bugs found by decompiling after apply:
  - On 64-bit targets every decompile failed ("Field IsVirtualThread does not fit
    in structure JNINativeInterface_"): a PointerDataType built without the
    program's manager is 4 bytes. Every type is now built against the program's
    manager with its pointer size.
  - A function definition without a calling convention made the decompiler warn
    "Unknown calling convention"; the compiler spec's default is set.

  After the fixes: 120 decompiles across the three largest libraries, 0 failures,
  0 warnings, and 47 already show `(*env)->` calls.

### Libraries linked by name (`exports=true`, 2026-12-08)

A library that exports `Java_*` functions registers nothing, so the scan finds no
array and nothing was typed (the Tier 3 survey's MobileRE item). `apply_jni_natives`
now also:

- gives every exported `Java_*` function `(JNIEnv *env, jobject this_or_class, ...)`.
  `parse_java_symbol` (pure, `jni_natives.py`) undoes the spec's mangling (`_1`, `_2`,
  `_3`, `_0xxxx`; another `_` separates, and `__` starts an overload's arguments). A
  long name gives every argument type; a short one keeps the parameters analysis found
  after the first two. The return type is never in the name, so it is kept. Thunks,
  functions the RegisterNatives pass typed, and USER_DEFINED or IMPORTED prototypes are
  skipped.
- types `JNI_OnLoad` / `JNI_OnUnload` (and the `_<lib>` forms) `(JavaVM *vm, void
  *reserved)`, with a new `JavaVM` typedef to the 8-slot `JNIInvokeInterface_`.
- types the local GetEnv / AttachCurrentThread fill as `JNIEnv *`: in the decompiler's
  p-code, a CALLIND whose target is LOADed from PTRSUB(base, slot offset) where the base
  is a `JNIInvokeInterface_` (under typedefs and pointers: the base's type is the
  typedef `JavaVM`, whose own name does not match, which first found nothing), and whose
  second argument is PTRSUB(stack pointer, offset). Without it every JNI call in
  `JNI_OnLoad` stayed raw.

JNA 5.17.0 `libjnidispatch.so` (69 `Java_*` exports, 15 in long form), every `Java_*`
function plus the two entry points decompiled before and after apply, counting raw
table calls `(code **)(*` and calls naming a slot `->Name(`:

| Build | Raw before | Raw after | Named after | Typed | Apply |
|---|---|---|---|---|---|
| arm64-v8a (aar) | 215 | 0 | 205 | 67 + 2 entry points + 2 env locals | 1.6 s |
| linux-x86-64 | 213 | 0 | 202 | 69 + 2 + 2 | 1.6 s |

The 2 arm64 exports left untyped are thunks: identical code folded into one body
(`isProtected`, `getLastError` both `return 0`). Typing a thunk would type its target.
Spot-checked slots: offset 0x30 reads `FindClass` (6), 0xa8 `NewGlobalRef` (21).

`fixtures/jninatives` declares `typedef struct JavaVM_ *JavaVM` with `JavaVM *vm`, one
indirection more than jni.h (`(*vm)->functions->GetEnv`), so its env local is not found
there; `fixtures/jniexports` has jni.h's layout (exports, both forms, an escaped `_1`,
GetEnv and AttachCurrentThread). Harness: `context/measure/jniexports/measure.py`.

## Function inside another body (create_function split_from)

Measured 2026-12-08 on zlib 1.2.13 arm64 (a Tier 3 MAYBE; MobileRE said it succeeds,
our skill said "fails: skip"): create_function at a basic block in the middle of
`adler32_z` succeeds and cuts the parent from 1,476 to 1,400 bytes, the new function
76 bytes, with nothing in the result to say so. The result now names the function the
address was inside (`split_from`) and its size afterwards. Live test: a mid-function
block of the sample, then undo.

## Hidden dynamic symbols (open_database warning)

Ghidra's ELF loader reads dynamic symbols through the `.dynsym` section header. With
that header's size cut from 128 entries to 3 in a copy of zlib arm64 (what hardened
Android libraries do; the dynamic hash table still covers all 128): 4 entry points
instead of 93, 60 named functions instead of 164. `elf_dynsym` (pure) compares the
section's count with DT_HASH's nchain or DT_GNU_HASH's last chain, from the file's
bytes; open_database warns with the fix (sh_size in a copy). Unit tests: the four
committed ELF fixtures (ELF32/64, both hash kinds) are clean, and each forged to one
entry is caught with the right count. libjvm.so: clean.

## Files inside containers (list_container_files, open_database member)

Measured on 12.2 (2026-12-13; samples in repo-survey.md's status of that date).
Ghidra reads zips, APKs, fat Mach-Os, dyld shared caches, tar, cpio and firmware
images as file systems (`FileSystemService`); a file inside one has an FSRL
(`file:///w/a.whl|zip:///x.so|universalbinary:///AARCH64-64-cpu0x0`) that
`ProgramLoader.builder().source(FSRL)` imports like a path: a DriverKit dylib from
its dyld cache (2.9 s, 5,609 symbols, file type "Extracted DYLD Component"), a zip
member, a slice of a fat .so inside a zip.

- A member path is one absolute path per container level joined by `|`
  (`member_paths`, pure): `/macos/libfat.dylib|/AARCH64-64-cpu0x0`. The FS type per
  level is probed (`containers.resolve`), so callers never spell FSRL protocols.
  list_container_files prints ready member strings; `inside` lists a member that is
  a container itself.
- A member is imported into the container's own project, at a program path made
  from all its elements (`/macos/libfat.dylib/AARCH64-64-cpu0x0`), so the members
  of one container share a project and a worker (host_key ignores member). Its dedup
  key is `<container>|<member>`; the database id is the last element's stem.
- force_new with member deletes only that program (`DomainFile.delete`), never the
  project; the project-wide force_new still refuses while any database uses it.
- Reopen compares the member's own SHA-256 (read through the FS) with the stored
  one; the hidden-.dynsym check reads the member's bytes too (an APK's native libs).
- The Mach-O loader reads a fat file itself, offering one load spec per slice, and
  takes the first preferred (x86_64 before arm64) without a word; `language` picks
  another. A fresh import of a file starting with FAT_MAGIC (shared with Java
  class files, which the probe rejects) warns with the slices and a member for one
  of another kind (`member_paths.other_slices`, from Ghidra's slice names
  `<processor>-<bits>-cpu0x<subtype>`).
- A container opened whole that no loader takes (a zip: "No load spec found") fails
  with the container's type and list_container_files in the error.
- Size is -1 where the container records none (dyld cache members).

## Trap-only functions and outlined fragments (find/mark_trap_functions, find_outlined_functions, inline_outlined_functions)

Measured on 12.2 (2026-12-13) on the macOS 12.6 DriverKit dyld caches (arm64e,
13,564 functions; x86_64, 15,714) and `tests/live/fixtures/frags`; numbers and the
work-folder scripts in repo-survey.md's status of that date. Rules in
`fragment_rules` (pure), walks in `tools/fragments.py`.

- Ghidra lifts AArch64 `brk` and x86 `ud2` as COMPUTED_JUMP with no fallthrough
  and never marks a function whose paths all end in one noreturn: 37 of 586 such
  functions were marked in the arm64e cache, 2 of 794 in the x86_64 one (`.cold.N`
  split paths, assert and crash stubs). Its callers decompile on past the crash
  path: `uVar1 = die_chain(); return uVar1;` in the fixture. Marking them cut the
  callers' `in_` / `unaff_` / `extraout_` variables 363 -> 89 (arm64e) and 127 -> 2
  (x86_64), and their lines by about 40%, over 80 sampled callers each.
- Fatal traps: `brk` except `#0xf000` (`__builtin_debugtrap` resumes), `udf`,
  `ud0` / `ud1` / `ud2`. `int3`, `hlt` and ARM `bkpt` do not count. Apple's and
  clang 22's Linux `__builtin_trap` are `brk #0x1`; pointer-auth failure is
  `brk #0xc470`-`#0xc473`.
- The walk follows paths from the entry, not every instruction of the body: a
  scan of the body counted 62 functions ending in `braa x1, x16` (an authenticated
  tail call through a register) as trap-only. A computed jump without known
  targets, a fallthrough out of the body, `ret` and a tail branch to a returning
  function all end the walk as "returns". Ghidra types `b <function>`
  CALL_TERMINATOR, so a call is checked before the terminal test.
- Fixpoint: callers of found functions are walked again with the found ones
  counted noreturn (47 more in the arm64e cache; die_chain in the fixture).
- Marking sets the flag only; the callers' listing keeps the fallthrough after the
  call until analysis runs again. The decompiler honours the flag at once.
- Outlined fragments (LLVM's machine outliner, `-Oz` / `-moutline`): named
  `OUTLINED_FUNCTION_N`, or on AArch64 a function that is not exported, is reached
  only by `bl`, has at most 16 instructions, and reads a temporary (x9-x15) or
  callee-saved (x19-x28) register before writing it, or writes a callee-saved one,
  without saving it to the stack first (a store of an unwritten register through sp
  is a save). x8 is an argument (the indirect result); x16 / x17 (veneers), x18 and
  x29 (a backtrace reads it) do not count. arm64e cache: 52 flagged, all
  `OUTLINED_FUNCTION` (precision 1.000, recall 52 / 119: the rest follow the
  calling convention, crash stubs and argument setup before a tail call). The
  cache's fragments never save LR; clang 22's do (`str x30, [sp, #-16]!` and a
  `bl` inside, the fixture's `OUTLINED_FUNCTION_0`), so neither an LR save nor a
  call excludes a function (dropping both added no function in the cache).
- Inline marking: 55 fragments over 60 sampled callers, artifacts 109 -> 43. The
  decompiler inlines a function containing any CALL or BRANCH p-code by its "hard"
  model at most once per caller (`FlowInfo::inlineSubFunction`), and AArch64 `csel`
  lifts with a CBRANCH, so later sites in the same caller stay calls ("Could not
  inline here"). A `bl` into an inlined noreturn body stays a BRANCH op to its
  address; the C shows it inlined.
- The find tools keep no cache (lane-eligible); the mark tools re-run detection and
  report requested addresses it does not flag in not_detected.

## Coverage import (import_coverage, list_coverage, get_coverage, list_coverage_labels, clear_coverage)

From the awesome-list survey's drcov MAYBE. Measured on 12.2 (2026-12-19) with real
DynamoRIO 11.3 logs of `tests/live/fixtures/cov` (fixtures.yml job `cov`: a PIE and a
non-PIE x86-64 executable and their shared library, `drrun -t drcov`, one log with
`-dump_text`). Parser `re_mcp_ghidra.drcov` (pure), tools in `tools/coverage.py`.

- Format, read from DynamoRIO's `ext/drcovlib` (drcovlib.c, modules.c) and checked
  against Lighthouse's parser (`plugins/lighthouse/reader/parsers/drcov.py`), which
  agrees block for block on its own Windows testcase (file version 2, 2,792 blocks, 11
  modules) and on all four fixture logs. DynamoRIO 11.3 writes file version 3, module
  table version 5 (`id, containing_id, start, end, entry, offset, preferred_base, path`;
  Windows adds `checksum, timestamp`), one row per mapped segment, and prints `offset`
  without `0x`. A v3 block start is relative to its segment, so the module offset is
  `segment.start - first_segment.start + start`; v2 starts are module-relative.
  Columns are read by the `Columns:` line, not by table version; a path keeps its
  commas; `(custom fields)` sit before the path.
- Mapping: program image base + module offset. Ghidra places an ELF at image base +
  (vaddr - lowest PT_LOAD vaddr) (PIE at 0x100000, non-PIE at 0x400000) and a PE at
  ImageBase + RVA, and drcov's first segment is the lowest mapped one, so every block of
  the three binaries landed on an instruction start (29 / 29, 26 / 26, 17 / 17). `base=`
  overrides it. A wrong base shows: from 0x7000 nothing maps (warning), from one byte
  off most blocks start inside an instruction (warning above 5%).
- Executed blocks in no function are reported (`outside_functions`, for
  create_function), except in `.plt*`: Ghidra's PLT thunk covers only the first
  `jmp`, so the lazy-binding tail (`push n; jmp PLT0`) a first call runs is in no
  function (2-3 per run here) and is counted as `plt_stubs`. Blocks with no instruction
  at all are `not_disassembled` (for disassemble_at).
- Storage: one AddressSetPropertyMap per label (`coverage:<label>`) plus a JSON entry
  in the program's "Coverage" options (source, module, import count), since the
  property-map API cannot list names. Both are saved with the program (the labels
  survived close and reopen), so the read tools keep no session state and may run on
  the read lane. Import and clear are each one undo step; importing into a label
  unions. `color` writes the code units' "Color" property, as set_color does.
  `bookmarks=true` puts one Info bookmark at each function the label hit (thunks
  skipped, as list_coverage does), category `coverage:<label>`, text
  `<label>: <blocks hit>/<blocks> blocks, <insns hit>/<insns> instructions` of the
  label's total after the import; a later import into the label replaces them, and
  clear_coverage removes the category with the label. Every function is checked:
  `getFunctions(set)` matches entry points only, so a function the run entered past
  its entry would be missed.
- Real-size run (12.2, 1.5 GB heap; work folder `ghidra-mcp-next-work/2026-12-19/cov/`,
  `measure.py`): one drcov log of `ls -la /usr/bin` on the runner (Rust coreutils
  `ls`, 11.8 MB, 23,574 functions; its glibc 2.39 `libc.so.6`, 3,750). libc: 2,071 / 2,071
  blocks on instruction starts, 261 functions hit, import 0.3 s, list_coverage 0.9 s
  (state=all over 3,647 functions 5.9 s). ls: 7,106 / 7,106, 1,165 hit, import 0.8 s,
  list_coverage 2.3 s (all, 22,600 functions, 18.2 s). 116 executed ls blocks had no
  instruction in Ghidra; objdump shows real `.text` code there.
- The 116 (measured 2026-12-19, same program): not wrongly-noreturn callees, as first
  guessed. None follows a call. They are 17 runs of undefined bytes in 12 functions,
  each after a `JMP` or `JMP reg`, with no reference and no stored pointer to them:
  switch cases Ghidra never reached. Ten computed jumps are LLVM relative tables
  (`LEA t,[T]; MOVSXD x,[t+i*4]; ADD x,t; JMP x`), most indexed by a Rust enum byte
  with no bounds check (`CMP AL,9; CMOVNZ` maps the niche value to case 0), which the
  decompiler cannot bound. Three more jumps were resolved to one or two targets only
  ("Too many branches"). A function with such a jump fails to decompile whole (5 of
  12: "Bad instruction count exceeded", the decompiler's flow running into another
  function's mid-instruction), so even its bounded switches (`CMP ECX,0x55; JA`, 86
  cases) go unresolved. disassemble_at on all 116 makes them code (16 s) but grows no
  function body. Reading each table (length from a preceding `CMP`/`JA` bound, else up
  to the next referenced address; 9 entries for the first, right by the `CMP AL,9`),
  disassembling its targets and set_switch_override (dry run): 4 of the 5 failing
  functions decompile with their switches and 50 of the 116 blocks land in functions;
  executed blocks were targets of every table (3, 3, 4, 5, 1, 2, 1, 1, 1, 1 entries
  of 9, 9, 5, 95, 4, 7, 4, 4, 4, 4). The next-reference length overshot the one
  bounded table (95 for 86): the bound has to come first.
- Frida flavor (2026-12-19): a real log from Lighthouse's `frida-drcov.py` (commit
  bba8d91) on `cov_pie a`, recorded in CI by `tests/live/fixtures/cov/frida_cov.py`:
  file version 2, one row per module at its load address, 327 blocks; every block of
  cov_pie and libcovlib.so lands on an instruction start. Three things about the
  tracer, measured: it needs Frida 16.1 (16.7 serializes a Module without the `id`
  and `end` the script adds: KeyError; 17 drops the `*Sync` and `{onMatch}` APIs); it
  only attaches to a running process, and in a process spawned suspended
  `Process.enumerateThreads()` is empty, so the wrapper runs its thread loop from a
  hook on `main` (`__libc_start_main` had already run where spawn stops); and the
  hooked function's entry block is missing, since Interceptor runs its first
  instructions from a relocated copy.
- get_coverage's `one_sided`: a covered basic block with a non-call successor inside
  the function that ran and one that never did. On `main` of `cov_pie a`: the three
  conditional jumps of the argument checks, each with its untaken side.


## Documentation ranking (score_documentation ties)

In a stripped binary every function scores the same (45: no name, prototype, plate or
parameter names), so the order was address order. Measured with debug-symbol truth
(a function with source lines in the program's own tree is its own):

| Binary (Debian, stripped, static) | Own / all | Address: own in top 50 | Calls made: own in top 50 |
|---|---|---|---|
| busybox-static 1.37.0-6+b9 | 1,967 / 3,986 | 0 | 39 |
| ldconfig (glibc 2.36) | 33 / 1,448 | 33 (link order put its own code first) | 11 |

Other orders tried, own in top 50 (busybox / ldconfig): size 8 / 2, callers 26 / 0,
strings referenced 31 / 9, calls + strings 38 / 9, (calls + strings) / (1 + callers)
47 / 6. Calls made is the steadiest; ties now sort by it, then address. Through the
tool, busybox: 39 of the top 50 its own. Harness: `context/measure/tier3/crt_*.py`.

## Run-to-run analysis noise (re-measured 2026-12-08)

The change-impact measurement (repo-survey.md, C64 `change_impact`) saw two
auto-analyses of one libsqlite3 disagree in the same 25 functions (switch labels,
`code_r0x` vs `LAB_` targets, one parameter type) on a 4,178-function program. Not
reproduced on Debian libsqlite3-0 3.46.1-7+deb13u2 stripped (12.2, the server with
FDE restoration): two fresh analyses agree on all 2,765 functions in instructions,
labels, references, signatures and decompiled C. Harness:
`context/measure/findings/noise.py` (execute writes its dump to a file: a result that
size is cut by execute's truncation, which first showed 226 then 463 functions).

## Tier 3 MAYBEs measured and dropped (2026-12-08)

- `loader_options={"Image Base": "0"}` on a `.so` works as is (zlib arm64: base 0,
  same 93 entry points and 232 functions): a skill line, no code.
- AArch64 `adrp`/`add` string references Ghidra misses: of strings with no xref,
  0 / 151 (zlib arm64) and 1 / 420 (JNA libjnidispatch arm64) are computed by an
  adrp/add pair; the same scan finds 31 and 268 of the referenced ones (control).
  Not measured on an obfuscated library (no sample).
- Untyped string-pointer tables (runs of 3+ pointers to string starts): every real
  one in zlib (both) and libjnidispatch is typed already; one false run in `.dynamic`.
- Globals read at several widths: 3 / 74 (zlib x86-64) and 1 / 216 (libjnidispatch),
  byte tables read by SIMD and one word read as 4 and 8: no hidden structs.
- Data type diff between builds (re-architect): DWARF types of Debian libsqlite3
  3.40.1 and 3.46.1 (dbgsym, imported as programs): 436 and 449 structs/unions, 430 in
  both; 60 of those changed, 34 in size (JsonEachCursor 96 -> 264), and in 35 a field
  both have moved offset. So a struct carried to a new build by
  propagate_documentation can be stale. A diff tool needs types on both sides, which
  a stripped target does not have; the skill now says to re-check carried structs
  with infer_structure on a function that uses them.
- Attack-surface ranking (biniamf): not measurable here, as it needs a corpus labelled
  with the functions that held CVEs, and in a static binary the sinks themselves are
  unnamed. The skill's triage from sinks (get_call_arguments per sink) is what a
  ranking would automate. SKIPPED.

## Function emulation (emulate_function)

Ported 2026-12-08 from the Tier 3 survey's MAYBE (Und3rf10w's `emulate_function.py`
stops at the first call and sets up no stack; pmbureau's Unicorn harness is PE only).
The decision was "a tool only if the `execute` recipe is long". Written in `execute`
with Ghidra's `EmulatorHelper`, a recipe that runs zlib 1.2.13's `crc32` / `adler32`
(Debian, x86-64 and arm64) came to about 50 lines and took four tries, each a trap:

- `getFunctions` yields the PLT stub first; it shares the name and jumps through an
  unfilled GOT slot (PC 0).
- `getPotentialInputRegisterStorage` on AArch64 starts with `x8`, the indirect-result
  register, then `q0..q7`: argument 0 went to x8. `getStorageLocations(program,
  types, false)` gives the real order.
- AArch64's calling convention has no return-address storage (`getReturnAddress()` is
  null); the return address goes in `x30`.
- `readRegister` returns a `java.math.BigInteger`, which Python's `int()` refuses.

The tool: integer arguments, or buffers (`hex` / `text`, `size`) placed at emulator-only
addresses and read back after the run; pointer-sized argument types (an 8-byte type on
ARMv7 takes a register pair and pushed the third argument to the stack); calls into
thunks, imports or unmapped memory return 0 at once and are listed; internal calls
are followed; `max_steps`. It stops *before* the outermost return rather than running
it into a sentinel: on ARMv7 Thumb, `bx lr` to the sentinel faulted inside the
emulator ("emulator is not STOPPED", state FAULT, with the Thumb bit set or not).
Call depth decides which return is outermost; a return with a delay slot runs (its
slot can set the result), ending at the sentinel. Read-only: the emulator has its own
memory state.

Measured through the tool (12.2): crc32_z, adler32_z and compressBound on both zlib
builds return what Python's zlib computes (0xA177CD94, 0x579007FA, 0x3F5) in 5-172
steps, no stubbed calls. Live test (`test_emulate_live.py`): gotcall's `main` follows
two internal calls, stubs `getenv` and `strtol` (GOT slots) and returns 1; cryptotab's
`use_sbox(1)` reads the program's S-box (0x7C); the ARMv7 Thumb JNI fixture's
`scale(I)J` returns 42 for 14. Harness: `context/measure/emulate/`.

### Stack arguments, memory presets, written memory (2026-12-12)

From the awesome-list survey's PORT 1 (reagent checks rebuilt functions with a Unicorn
harness that passes stack arguments, presets globals and diffs memory written).

- **Stack arguments**: `getStorageLocations` gives each argument's stack offset,
  counted from the stack pointer at entry (x86's pushed return address at 0). The
  arguments sit above it and the stack below them is 16-byte aligned. Refused only
  for negative offsets or more than 0x1000 bytes.
- **`memory` presets** (`hex` / `text` / `value`+`size`) are written after the
  program's bytes and before tracking starts, at any address the reserved emulator
  ranges leave free, mapped or not. A pointer can be passed as a plain value and
  its target preset.
- **`memory_written`**: `EmulatorHelper.enableMemoryWriteTracking` after setup,
  minus the stack range and the buffer arguments, in memory spaces only. Each
  range is named by its label, or label+0xN inside data or a function.

Fixed in the same pass, each found by these measurements:

- **Tail calls**: Ghidra marks a tail jump to a function as a terminal call. A
  followed one pushes no frame, so depth must not grow. A stubbed one returns past
  its caller's frame, so depth must drop. Before the fix, zcalloc's `jmp malloc`
  left depth one too high. The outermost `ret` then ran into the sentinel, which is
  harmless on x86 and the fault the stop-before-return exists for on Thumb.
- **PLT stubs of the program's own functions** (a shared library calling its own
  export; i386 PIC zlib's `adler32` calls `adler32_z@plt`) were stubbed. They are
  now followed to the thunked function, as the loader would.
- **PE imports**: `call [IAT]` jumps to the unbound slot's contents (a name RVA),
  so `getFunctionAt(pc)` found nothing: no name, no purge. The callee now comes
  from the instruction's reference (one hop through pointer data, never through an
  instruction).
- **stdcall purge**: a stubbed callee pops `getStackPurgeSize()` bytes when Ghidra
  knows it (known Win32 APIs: Sleep 4, CreateFileA 28). Unknown imports
  (ApiSetQueryApiSetPresence, DbgPrint) report Integer.MAX_VALUE and pop nothing.
  On stack-return targets, the stop before the outermost return checks that [sp]
  holds the sentinel, and `error` warns when it does not.

Measured (12.2):

- Debian zlib 1.2.13 amd64 `deflateInit2_`: `stream_size` 112 as the 8th
  (stack) argument returns Z_MEM_ERROR (-4) with malloc stubbed, and 111 returns
  Z_VERSION_ERROR (-6). With `strm` passed as the value 0x30000000 and preset
  there, `memory_written` shows its writes (msg at +0x30, zalloc/zfree/opaque at
  +0x40).
- i386 `crc32_z` (all on the stack): 0xA177CD94. i386 `adler32`: 0x579007FA
  through the PLT.
- SysWOW64 findstr.exe and version.dll: of the 41 functions that call a stdcall
  import, run with four zero arguments, 38 end balanced (25 without the purge).
  The rest: one calls ApiSetQueryApiSetPresence (unknown purge, flagged), and two
  stop on `Unimplemented CALLOTHER pcodeop`, LOCK (x86 `lock` prefix) and swi
  (`int 0x29`).
- **LOCK** (fixed 2026-12-12, next section): EmulatorHelper runs CALLOTHER
  LOCK/UNLOCK only through a registered `BreakCallBack`, a Java class JPype cannot
  subclass, so atomic code stopped with an error.

Fixture `emucall` (CI-built, x86-64 ELF and i386 PE DLL), test
`test_emulate_stack_live.py`.

### Function emulation on PcodeEmulator (2026-12-12)

EmulatorHelper, DefaultEmulator and the `Emulator` interface are
`@Deprecated(since = "12.1", forRemoval = true)`; Ghidra points at `PcodeEmulator`.
`emulate_function` now runs on it through `re_mcp_ghidra/emulator.py`
(`ProgramEmulator`), which keeps the tool's loop unchanged (step, read/write
registers and memory, set the PC).

- **No PcodeEmulationCallbacks.** JPype 1.5.2 fails on an interface's default
  methods (`NoSuchMethodException ... emulatorCreated()void/invokeSpecial`: it looks
  the method up without its argument), so a Python callbacks object must define all
  22, and the emulator calls them per op. crc32_z over 2 KiB (8016 instructions):
  EmulatorHelper 0.40 s, PcodeEmulator alone 0.6-1.05 s, with Python callbacks 3.4-3.8 s
  (about 900k calls: dataWritten 232k, beforeStepOp/afterStepOp 200k each).
- **Program bytes** are copied in up front (`getLoadedAndInitializedAddressSet`, libz
  0.03 s). Unset bytes read as zero, as before. Decoding where nothing was loaded or
  written is refused (PcodeEmulator would decode zeros: x86 `add [rax],al` forever).
- **Written memory**: registers and temporaries live in the thread's local state, the
  shared state holds memory only. A Python `PcodeStateCallbacks` (4 methods) set on
  the shared piece's `cb` field by reflection (protected final in
  AbstractLongOffsetPcodeExecutorStatePiece, same in 12.0.3 and 12.2) sees each memory
  write: 14 calls for that run. A snapshot diff instead was tried and rejected: it
  reported `counter` 100 -> 104 as one byte written, not four.
- **LOCK/UNLOCK**: 12.2's x86 userop library (X86PcodeUseropLibraryFactory) defines
  them as no-ops. 12.0.3 has none: `stepInstruction` throws, but the thread keeps the
  frame with its index already past the failed op, so `finishInstruction()` resumes
  after it and nothing runs twice (lock cmpxchg / xadd / inc measured on both).
  Other missing userops (swi, cpuid) still stop the run, now as "Unimplemented
  userop NAME at PC".
- **Speed through the tool** (Debian libz 1.2.13, 12.2, warm second call): the small
  zlib calls are unchanged (0.02-0.04 s); crc32_z over 16 KiB (63,248 steps) 1.86 s
  before, 3.7-4.0 s now; adler32_z (58,506 steps) 1.54 s before, 2.8-3.3 s now. The cost
  is PcodeEmulator's `stepInstruction`, not the tool's checks: caching the
  "code is here" test per page changed nothing. All values match zlib.
- AdaptedEmulator (PcodeEmulator behind the old Emulator interface, swappable into
  EmulatorHelper by reflection) was not used: deprecated for removal with it, and on
  12.0.3 it lacks the x86 library too.

Test: `test_emulate_stack_live.py::test_lock_prefix` patches xor_out's counter update
to `lock xadd` (x86-64 and i386): returns the old counter (100), counter written as
68000000. Failed before on both; emulate live tests 16/16 on 12.2 and 12.0.3.

## Function ID and a BSim corpus (apply_function_id; corpus SKIPPED)

Measured 2026-12-07 (12.2). Debian amd64 libsqlite3-0 3.34.1-3, 3.40.1-2+deb12u2,
3.46.1-7+deb13u2 and 3.54.1-2 with their `-dbgsym` packages. Corpus builds carry every
dbgsym FUNC name; the target, 3.46.1, stays as shipped. Scored: target functions
analysis left unnamed, at least 10 instructions, truth name unique in the target and
present in a corpus build (678 for 3.40 alone, 764 for 3.34 + 3.40 + 3.54). Harness:
`context/measure/bsimcorpus/` (local only).

| Method | Corpus | Correct | Wrong | Recall | Seconds |
|---|---|---|---|---|---|
| FID, user .fidb from the named builds (analyzer thresholds 14.6 / 30) | 3.40 | 166 | 0 | 0.245 | build 10, apply 5 |
| FID, same | 3 versions | 191 | 2 | 0.250 | build 23, apply 3 |
| BSim H2 (`medium_nosize`), rank-1 nearest, similarity >= 0.7 | 3.40 | 533 | 2 | 0.786 | insert 22, target signatures 23, query 0.8 |
| BSim H2, same | 3 versions | 657 | 11 | 0.860 | insert 69, signatures 23, query 1.9 |
| `match_functions(algorithm="bsim")` from the named build | 3.40 | 654 | 3 | 0.968 (of 676) | 40 |
| `match_functions(bsim)` from 3.40, then 3.54, then 3.34, first name wins | 3 versions | 756 | 3 | 0.990 | 40 + 39 + 32 |

- Pairwise BSim, which the server already has, names more than a corpus query of the
  same builds and with fewer wrong names: it seeds from exact matches and follows
  the call graph, where a corpus query only ranks each function's own vector. A
  corpus is faster per target only after it is built (25 s against about 40 s per
  source build), so it pays when many targets share a corpus. The transcript survey
  (repo-survey.md, findings store) found no program carried across sessions, so the
  corpus is SKIPPED. Reopen it if analysis of unknown statically linked libraries,
  across many targets, becomes a real workload.
- `apply_function_id` was broken on every version: on 12.2 the
  `openFidQueryService(Language, boolean)` overload is gone (now `FidProgramID`), so
  the call failed as NotAvailable; on 12.0.3 it ran `FidService.processProgram`,
  which only searches, and renamed nothing. It now applies the way FidAnalyzer does
  (`ApplyFidEntriesCommand`, the service's default thresholds; 6 arguments on 12.1+,
  5 on 12.0) and returns `functions_named`. Live test: `test_function_id_live.py`.
- With no user database, a gcc x86-64 program gets different answers by version.
  12.0.3 and 12.1.4 run the MSVC databases on it (none of the probes named). 12.2's
  `canProcess(FidProgramID)` also matches the compiler and refuses: NotAvailable.
  Measured on CI. A local run first passed the other way, because measurement
  scripts had left user databases registered.
- `addUserFidFile` is stored in Ghidra's preferences (`FID.USER.ADDED`), so it
  outlives the JVM. The live test detaches its database again.
- A FID file attached while empty is never offered for any language: build it,
  then `removeUserFile` and `addUserFidFile` again (the first apply after building in
  the same JVM returned false).
- `createNewLibraryFromPrograms` takes a `FidFilter` on 12.1+ (null gives an NPE)
  and a `LanguageID` on 12.0. It skips default-named functions (3.40: 1,913 of 3,370
  added).

## Similar functions (find_similar_functions)

Measured 2026-12-07 (12.2). Debian libsqlite3 3.46.1 amd64 as shipped, truth names
from its dbgsym. 1,779 functions of at least 10 instructions with a unique truth
name. "Similar" means the same source family, with the groups fixed in
`context/measure/similar/groups.py` before measuring. Code families are functions
written to one pattern: `*Step`, `*Final/Value/Inverse`, vtab `*Filter/Next/Eof/
Column/Rowid` and `*Connect/Create/BestIndex/...`, `sqlite3VdbeMem*`, and
`sqlite3_(value|column|result|bind)_*`. Module families are fts3, fts5, json,
rtree, btree, pager, wal, unix VFS, expr and where. Each family member with more
than 10 relatives is a query. Chance level is a family's share of the pool, about
0.02 for code families and 0.05 for module families.

| Scorer | Code p@1 | Code p@10 | Module p@1 | Module p@10 | Per query |
|---|---|---|---|---|---|
| fuzzy (`matching.similarity` over `export_function_signatures`) | 0.316 | 0.189 | 0.414 | 0.234 | 21-33 ms |
| BSim self-query (H2, `medium_nosize`, QueryNearest max 11) | 0.283 | 0.157 | 0.335 | 0.162 | DB 36 s, all 2.5 s |
| mnemonic histogram, cosine | 0.211 | 0.137 | 0.192 | 0.120 | 7-9 ms |
| instruction count only | 0.013 | 0.084 | 0.019 | 0.041 | 1 ms |

- BSim's LSH returned under 10 neighbours for many functions (mean 8.1, none for
  95 of 1,784), which lowers its p@10. p@1 is the fairer comparison, and fuzzy still
  leads there.
- Ported as `find_similar_functions`, with the fuzzy scorer. Features are cached per
  program revision in `Session.scratch`, so the tool is `lane.MAIN_ONLY`. A rename
  changes callee identities, so any change empties the cache. The first call on
  libsqlite3 (about 3,600 functions) took 28 s; later calls took 0.1-0.2 s.
  Example: `sqlite3_column_int` ranks `sqlite3_column_bytes`, `_bytes16` and `_type`
  first (0.76).
- match_functions still refuses a database against itself. Within one program the
  pairing is one-to-one and would remove the very siblings this tool ranks.

## Entropy map (SKIPPED)

Measured 2026-12-07 (12.2). Samples: upstream UPX 5.3.1 (static release build) packing
a copy of Debian's /bin/bash (1,265,648 -> 533,760 bytes), and the OpenWrt 23.05.5
ath79 Archer C7 v2 squashfs factory image (16,252,928 bytes, sha256 3b39ec6d...).

- UPX: three existing calls show it. `list_strings(filter_pattern="(?i)upx")` gives
  the "$Info: This file is packed with the UPX executable packer" banner,
  `list_functions` counts 3 functions, and `list_memory_blocks` shows a 1.3 MB RW
  segment that is all zero and a 533 KB R-X one. Scanning the payload with
  `read_bytes` (4,096 bytes a call) would take about 130 calls. One `execute` gave
  4 KiB-window entropy of every initialized block, 1.8 MB, in 0.06 s:

  ```python
  import math, collections
  out = []
  for b in program.getMemory().getBlocks():
      if not b.isInitialized():
          continue
      n = int(b.getSize()); buf = bytearray(n); b.getBytes(b.getStart(), buf)
      win = []
      for i in range(0, n, 4096):
          c = collections.Counter(buf[i:i + 4096]); m = sum(c.values())
          win.append(round(-sum(v / m * math.log2(v / m) for v in c.values()), 1))
      out.append([b.getName(), str(b.getStart()), n, win])
  return out
  ```
- Firmware: 64 KiB windows read 8.0 bits/byte for the first 6.3 MB, then 0.0 (0xFF
  padding). Entropy finds "compressed up to here", but the kernel (LZMA) and the
  rootfs (squashfs, xz) look the same. The boundary comes from a magic search: "hsqs"
  is at file offset 0x23AF40 (searched in the file; `search_bytes` does the same on
  a raw import, not run here).
- Verdict: an entropy tool would save writing that one execute call. It would not
  find anything the existing tools miss, so SKIP.

## Offline API-hash resolution (SKIPPED)

Measured 2026-12-07. Sample: `tests/live/fixtures/apihash/apihash.exe`, a freestanding
PE with no import table. It finds kernel32 through the PEB and resolves six exports
by name hash: four by ROR13-add, two by FNV-1a 32. One of them, RtlMoveMemory, is not
in Ghidra's Windows type archive. On a Windows host it prints "hi" and exits 0.

- A fresh agent got only the Ghidra MCP tools: no source, no hints, no network. It
  named all six (6/6 against truth.json, no wrong names) in 4 calls: open,
  wait, and 2 `execute`. It rebuilt both hash functions from the disassembly, checked
  them against published test values, guessed candidate names from each call's
  arguments, and confirmed each name by an exact hash match.
- Ghidra's `windows_vs12_64.gdt` holds 23,009 function definitions, an offline name
  list `execute` can hash (3.7 s to read). It lacks wininet (`InternetOpenA`), ntdll
  `Nt*` and `RtlMoveMemory`.
- Limit of the measurement: this fixture calls every API with arguments that give
  it away. A sample that hides its use would need a name list, and the archive covers
  only part of the space. A dedicated tool would add only that list and the loop;
  `execute` with the archive already has both.
- Verdict: SKIP. Reopen it if a real sample resists `execute` (names missing from the
  archive, or a hash that needs a module-name seed).

## Supervisor signals

Measured on 12.2 with a real process group and stdin open (what Ctrl-C does in a
terminal; workers run in their own session and get nothing): the handler called
`loop.stop()`, asyncio then cancelled every task together, the worker clients closed
before the lifespan's shutdown_all ("Client is not connected"), the edit was lost, and
the process never exited (the stdio reader is an anyio thread blocked in read(), and
the main task waits for it). Cancelling the main task instead saved the edit only
incidentally (the worker saves on stdin EOF) and still hung. Now the first signal runs
shutdown_all directly (close_database with save on every worker, 60 s bound) and exits
with `os._exit(128 + signal)`, as the worker does; a second signal exits at once. The
daemon passes `lifespan=None` and keeps uvicorn's handling.
tests/live/test_supervisor_signals_live.py covers SIGINT and SIGTERM.

## Scripts

`run_ghidra_script(path, args)` runs any GhidraScript (Java or Python) on the open
program via `pyghidra.ghidra_script`'s mechanism, inside a transaction like `execute`.

## Naming

Tool, module, model and field names use Ghidra's terms (memory block, data type,
program tree, prototype, decompiler tokens, function ranges). The rename list lives in
`context/renames.md` with the reason for each.

## Grading

`/mcp-audit` with the code-mode profile; target grade A. Exceptions go in
`.mcpgraderc.json` with reasons.

## Local checkpoints (add_to_version_control, restore_version)

Measured 2026-12-07 on 12.2, a copy of the analyzed libsqlite3 project (25 MB `.rep`,
8 files), pyghidra project API, no Ghidra Server:

- ByteLand's checkpoints copy `project.gpr` + `project.rep/` aside and swap them back
  (stopping the session). The copy costs 0.24 s on ext4, 0.61 s on the 9p mount.
- A non-shared project has its own version control: `canAddToRepository()` is true,
  `addToVersionControl` works with the program open (v1, kept checked out), `checkin`
  0.21 s after a 0.21 s save, `undoCheckout(false)` 0.01 s (reverted a rename to the
  last check-in), `checkout` 0.05 s, an older version opens read-only in 0.03 s. Two
  versions took the `.rep` from 25 to 50 MB.
- Rolling back further: `delete(v)` refuses a middle version ("Only the oldest or
  latest version may be deleted") and the latest while checked out
  (FileInUseException); after `undoCheckout`, deleting the latest takes 0.05 s, and a
  checkout then gives the earlier version's content.

So checkpoints are this project's local versioning, not a directory copy: history,
comments and the existing check-in/history tools come with it. `add_to_version_control`
adds the open program (refused in a server-bound project: `add_to_repository`);
`restore_version(n)` undoes the checkout, deletes versions latest..n+1 and checks out
again, local projects only, since server versions are everyone's. Both re-open the
program (`session.reopen`) and are in `NOT_IN_TRANSACTION`.

## Version Tracking (Ghidra VT)

Measured on Ghidra 12.0.3 and 12.2 (probes p1-p3, 2026-11-23):

| Fact | Consequence |
|---|---|
| VT needs both programs in one JVM; a second process cannot `open_project` a locked project, but `DefaultProjectData(locator, False, False)` + `getReadOnlyDomainObject` can, and sees only the SAVED state. | The session lives in the DESTINATION worker; the supervisor saves the source first (`save_source`) or refuses (`UnsavedSource`). |
| `VTSessionDB(...)` joins the destination's transaction manager (`addSynchronizedDomainObject`). Joining and leaving clear the destination's undo history. | `_vt_open` and `close_version_track` are `NOT_IN_TRANSACTION`; results report `undo_history_cleared`; descriptions say so. |
| While joined, a destination transaction IS a VT transaction: one undo step covers markup and association status; `undo` reverts both. A rollback reverts both. | Correlate, accept/apply and auto-VT are ordinary atomic write tools (batchable, `dry_run` works). |
| Shared undo names read `"<file>: <description>"`, one line per object changed; a VT-only step has no program line. | `programmable.step_name` strips it, for `undo`/`redo` and batch's `undo_name`. |
| A session stores source and destination as file IDs of ONE project; reopening a saved session whose source is in another project fails ("Source program is missing"). | Sessions are in memory, per worker lifetime, released (VT first) before the program closes or reopens (`session.attach`). |
| Reference correlators find nothing until matches are ACCEPTED. | `match_functions(algorithm="vt"/"bsim")` accepts the one-to-one exact matches as seeds (VT status only, no markup), then runs `combined_reference` / `bsim`. |
| Ghidra caches markup items per association and clears them only when the association record disappears. After a rollback or undo the record survives, so items still read ADDED and a later apply copied nothing. | `_markup_items` clears that private cache (reflection on `markupManager`) before each read. Test: dry_run, then apply. |
| AutoVersionTrackingTask runs fine inside our open transaction (one undo step); unset VTOptions take the AutoVersionTrackingScript defaults. | `auto_version_track` = open + `_vt_auto`. |
| `/bin/true`: BSim correlator ~8.5 s (decompiles every function of both programs); exact correlators < 0.5 s. | `timeout_s` on correlate/auto (TimeoutTaskMonitor); a timeout keeps nothing. |

| Ghidra 12.2 bug: `AcceptedStatusCache.isBlocked` reloads an invalidated cache under the session's read lock, and the reload's `add()` takes the write lock: a read-to-write upgrade `ReentrantReadWriteLock` never grants. Any NEW association after an undo or rollback (a correlator's new match, a manual match) hangs forever without checking the monitor. 12.0/12.1 use a plain reentrant lock. Found by a CI stack dump; reproduced locally. | `_settle_accepted_cache` reloads the cache with no lock held before correlate, accept and auto VT. Test: undo, then a manual match. |
| Imports are functions in the EXTERNAL space; `symbol_name` pairs them. | VT addresses outside the default space are written and read as `SPACE:offset`; `match_functions` returns only in-memory functions. |

Diagnosing a hung worker: `jcmd` asks the JVM to print its threads on STDOUT, which in a
worker is the MCP channel, so the worker is lost. Use `GHIDRA_MCP_STALL_DUMP_S` instead
(Python and Java stacks, with lock owners, to the worker's stderr log).

A source from a Ghidra Server (shared) project, measured on 12.0.3 (2026-11-28,
`tests/live/test_ghidra_server_live.py` `vt_*`):

| Fact | Consequence |
|---|---|
| Checked out: the local project holds the checkout; the lock-free read sees its saved state. | Works as for a local project; `save_source` saves the checkout. |
| Not checked out: the file has no local content, and the lock-free `DefaultProjectData` has no repository connection, so `getFile` returns null (was a misleading `NotFound`). | `_vt_source_info` returns `server_url` + `version`; the destination worker opens `URL(server_url).openConnection()` (`GhidraURLWrappedContent`, a transient project connected to the repository) and reads that version with `getReadOnlyDomainObject`. Released after the source. |
| The open program's `getDomainFile()` is a `DomainFileProxy`: `isVersioned()` false, but `getVersion()` is the version open and `getSharedProjectURL` works. | Versioned/checked-out state comes from `session.domain_file` (the project's file); the version from the proxy. |
| A not-checked-out program can be edited in memory but never saved. | VT refuses it with `UnsavedSource` (checkout and save, or undo) instead of a failed save. |
