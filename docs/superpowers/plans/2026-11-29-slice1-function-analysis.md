# Slice 1 (2026-11-29): import → auto-analyze → functions

**Goal (functionality first).** On Windows and Linux, `import_elf` on a checked-in x86-64 ELF
fixture runs auto-analysis and the program ends up with **functions** (entry point, call targets,
thunks) whose **bodies** and **call references** match what stock Ghidra produces for the same
binary. Today there is no function storage, no function creation, no block model and no analysis
driver on the import path (survey 2026-11-29; see "Starting point").

**Process.** Opus planned; each task below is sized for one Sonnet subagent in its own worktree.
Opus reviews each diff against the Java source, runs the full suite, merges into `main`, pushes.
Tasks may change public APIs of DONE types if they fix every call site in the same branch
(AGENTS.md "Rustify, don't work around"). No `todo!()`/`unimplemented!()`/placeholder bodies in
new code: if a Java method can't be done yet, leave it out of the Rust API and say so in the
task report.

## Starting point (verified on main @ 78323a63)

- `ghidra_ui_model::program_import::import_elf` → `ElfLoader::load` → `Disassembler::disassemble_program`
  from external entry points into `ListingStore` (arena, `InstructionId`). No analysis manager call.
- Store world on `ProgramDB` (each `Arc<RwLock<_>>`): `ListingStore`, `ReferenceStore` (memory refs
  only; implements the `ReferenceManager` trait — **the bridging precedent to follow**),
  `SymbolManagerDB` (address index), `EquateStore`. See OWNERSHIP_MIGRATION.md "The program store".
- `FunctionManagerDb`, `CreateFunctionCmd`, `SimpleBlockModel`, `ListingDB` are trait cut-points
  with `unimplemented!` test doubles even though the manifest says DONE — do not trust manifest
  status for these. `FollowFlow`, `AbstractAnalyzer`, `EntryPointAnalyzer`, `FunctionAnalyzer`
  ("Subroutine References"), `CreateThunkAnalyzer` are TODO.
- `AutoAnalysisManager` core (scheduler arena, task lists, `start_analysis`) exists, unused.

## Wave A — independent, run in parallel (disjoint files)

### A1 · `FunctionStore` on `ProgramDB` (arena)
Java: `program/database/function/FunctionManagerDB.java`, `FunctionDB.java` (SoftwareModeling).
- New `ghidra-rs/src/program/database/function/function_store.rs`: `FunctionId` (Copy, slotmap or
  monotonic key like `InstructionId`), `FunctionRecord { entry, body: AddressSet, thunk_target:
  Option<FunctionId>, flags (no_return, inline, …), calling_convention: Option<String>, symbol }`.
- Ports `FunctionManagerDB.createFunction / createThunkFunction / removeFunction /
  getFunctionAt / getFunctionContaining / getFunctions(iter, forward/back) / getFunctionCount /
  setBody` rules: entry must be in body, body may not overlap another function's body (same
  error text as Java), a function symbol of `SymbolType::Function` created/renamed in
  `SymbolManagerDB` (default name `FUN_<addr>`; thunks per Java), removal clears it.
- `ProgramDB` owns `Arc<RwLock<FunctionStore>>` + `get_function_store()`, mirroring `ReferenceStore`.
- Bridge to the trait world only where it can be complete (as `ReferenceStore` → `ReferenceManager`);
  otherwise expose the store API and list the gap in the report.
- Tests: create/overlap/thunk/remove/iteration order/symbol naming, against Java behaviour.

### A2 · `SimpleBlockModel` + `FollowFlow` over the store
Java: `program/model/block/SimpleBlockModel.java`, `FollowFlow.java`, `BasicBlockModel.java`.
- Concrete implementations reading `ListingStore` (instruction flows/fallthrough) and
  `ReferenceStore` (flow references), replacing the `unimplemented!` cut-point
  (`SimpleBlockModel`'s trait doubles). `FollowFlow::get_flow_address_set` with Java's
  flow-type filters (follow/stop on calls, computed, conditional, pointers).
- Tests on hand-assembled instruction sequences in a `ProgramDB` (existing test helpers in
  `program/disassemble/disassembler_listing_tests.rs` show how), incl. calls, jumps, loops,
  fallthrough into another block.

### A3 · Fixtures + dist lookup, so end-to-end tests run on Windows
- `ghidra-rs/tests/fixtures/elf/`: small C sources (`hello.c`: main + 3 helpers incl. a recursive
  one, a static function called through a pointer, a call to `exit`) + `build.sh` (WSL/Linux gcc,
  `-O0` and `-O2`, x86-64, non-PIE and PIE) + the built binaries checked in (they're ours, tiny).
- One `pub fn ghidra_dist() -> Option<PathBuf>` (env `GHIDRA_RS_GHIDRA_DIST`, else the newest
  `tools/ghidra-dist/ghidra_*_PUBLIC`), replacing the six hardcoded `ghidra_12.1.2_PUBLIC` paths
  (ghidra-rs, ghidra-ui-model, ghidra-qt tests). Note: this machine has 12.2 installed.
- Port the `/bin/ls` end-to-end tests to also run on the fixtures (keep `/bin/ls` variants).
- An explicit, loud skip message when the dist is missing (not a silent `return`).

### A4 · Analysis driver on the import path
Java: `AbstractAnalyzer.java`, `AutoAnalysisManager.java` (Base), `AnalysisOptions`.
- Port `AbstractAnalyzer` (enum/struct shape per SHAPES.tsv), connect `AutoAnalysisManager` to
  the stores so code-defined / function-defined changes schedule analyzers by priority, and add
  `import_elf(..., analyze: bool)` (or an `analyze(&ProgramDB)` step after load) that runs it to
  completion. Exercise with `GccExceptionAnalyzer` + a test analyzer. No analyzer porting here.

## Wave B — needs A1 + A2

### B1 · Concrete `CreateFunctionCmd` + `CreateThunkFunctionCmd`
Java: `app/cmd/function/CreateFunctionCmd.java` (733 lines), `CreateThunkFunctionCmd.java`.
- Body from `FollowFlow` (`getFunctionBody`, `fixupFunctionBody`), thunk detection, writes
  `FunctionStore`. Replace the trait cut-point with a struct command.

### B2 · Disassembler completeness for bodies
Java: `Disassembler.java` (no-return calls, `checkForIndirectCallFlow`), `NoReturnFunctionAnalyzer`.
- Stop fall-through after calls to no-return functions (`exit`, `abort` per the cspec/
  `noReturnFunctionConstraints` data), so bodies don't run past them.

## Wave C — needs A4 + B1

### C1 · Core analyzers
`EntryPointAnalyzer` ("Disassemble Entry Points"), `FunctionAnalyzer` ("Subroutine References" —
functions at call targets), `ExternalEntryFunctionAnalyzer`, `CreateThunkAnalyzer`. Registered
with the driver; run by default on import.

### C2 · Parity check against stock Ghidra
Headless-export functions (entry, name, body ranges) and call xrefs for each fixture from the
installed dist (needs a JDK 21 — ask the user before downloading one) into
`tests/fixtures/elf/*.golden.tsv`; a test compares ours to it and reports diffs.

## Done when
Full suite green on Windows; `import_elf(fixture, analyze=true)` produces the golden function list;
manifest rows flipped for every class ported with tests; plan updated with what's left.

## Outcome (2026-11-30)

All tasks A1–A5, B1–B2, C1–C2 merged into `main`; full suite green on Windows.

**Parity against stock Ghidra 12.2** (`ghidra-ui-model` `default_analysis_matches_stock_ghidra_on_unstripped_o0`,
goldens from `scripts/fixtures/gen_golden.sh`): on `funcs-O0` and `funcs-O0-pie` every non-external
function matches exactly — entry, name, thunk target, no-return, body. `parity_report_against_stock_ghidra`
(`--nocapture`) prints the rest. Remaining gaps, in priority order for slice 2:

1. **External functions.** Ghidra makes each import-linkage slot a thunk of an EXTERNAL function, and
   creates one for weak imports such as `__gmon_start__`. `FunctionStore` has no external functions
   (ExternalManager / external locations unported). Affects every binary.
2. **Inferred no-return** (`FindNoReturnFunctionsAnalyzer`): on `funcs-O2`, Ghidra infers `die` never
   returns; we don't, so `main`'s body runs 7 bytes past the call.
3. **Stripped binaries**: 13 of 16 code functions missing — Ghidra reaches `main` through the pointer
   passed to `__libc_start_main` and finds the rest via constant propagation / operand references /
   function-start patterns. Needs `SymbolicPropogator` + `VarnodeContext` (concrete), the
   OperandReference / ScalarOperand / ConstantPropagation analyzers, and the byte-pattern
   FunctionStartAnalyzer.
4. Smaller: `PseudoDisassembler.isValidSubroutine` (we disassemble every undefined label in
   executable memory), analysis bookmarks, `FunctionManager` trait bridge over `FunctionStore`
   (needs parameters/stack frames), ELF overlay sections, PE loader.
