# Slice 2 (2026-11-30): external functions, inferred no-return, toward stripped binaries

**Goal (functionality first).** After `import_elf` + default analysis on the checked-in fixtures:
1. every import is an EXTERNAL function in library `<EXTERNAL>` with Ghidra's `external:N` ids, the
   EXTERNAL-block slots and PLT stubs are thunks chaining to it, and `__gmon_start__` resolves the
   same way — so the parity test drops its `!thunk_to_external` filter;
2. `FindNoReturnFunctionsAnalyzer` infers `die` no-return on `funcs-O2`, `main`'s body ends at the
   call, and `funcs-O2` parity is asserted;
3. stretch: the concrete constant-propagation engine (`VarnodeContext` + `SymbolicPropogator`) that
   stripped-binary discovery needs.

**Process.** Same as slice 1: Opus planned, each task is one Sonnet subagent in its own worktree;
Opus reviews against Java, runs the full suite, merges into `main`, pushes. Public APIs of DONE
types may change if every call site is fixed in the same branch. No `todo!`/`unimplemented!`/
placeholder bodies and no `TODO` comments: leave an unported Java method out and report it.

## Starting point (main @ 0efc5dd1, surveyed 2026-11-30)

- EXTERNAL memory block + one-byte functions at its slots exist (`elf_program_builder/symbols.rs`
  354-435, `ProgramDB::create_one_byte_function`). The thunk step (`symbols.rs:585`),
  `process_imports` (`:934`) and `create_external_function_linkage` (`elf_program_builder.rs:1466`)
  only log "phase2 unavailable".
- `ExternalManager`/`ExternalLocation`/`ExternalManagerDB`/`LibraryDB` are traits with mock-only
  impls; `Program::get_external_manager` is `None`; ProgramDB's address factory has no external space.
- `FunctionStore` rejects non-memory entries; `rows_from_store` hardcodes `thunk_to_external: false`.
- `CreateThunkFunctionCmd::get_thunked_addr` already returns the GOT pointer (EXTERNAL-block addr);
  `resolve_referenced_function` refuses external targets; no `getThunkedExternalFunctionAddress`.
- `ListingStore` can set a flow override only at instruction creation. `ClearCmd`,
  `ClearFlowAndRepairCmd`, a concrete `MultEntSubModel`, and a ProgramDB bookmark store are absent.
  Analyzers cannot reach `AutoAnalysisManager.getProtectedLocations()` (seam stub).
- P-code emission exists (`SleighInstructionPrototype::build_pcode`); `VarnodeContext` is a seam
  placeholder and `SymbolicPropogator` a trait (Java 2,159 + 3,047 lines).

## Wave A — parallel, disjoint files (A1, A2, D1 start together; A3 follows A2)

### A1 · `ExternalStore` + external functions
Java: `ExternalManagerDB.addExtFunction/addExtLocation/setExternalPath/getExternalLocations`,
`ExternalLocationDB`, `LibraryDB`, `FunctionManagerDB.createExternalFunction`,
`SymbolManagerDB.getNextExternalSymbolAddress`.
- `program/database/external/external_store.rs`: `LibraryId`, `ExtLocId` (Copy), libraries
  `{name, path}` (`<EXTERNAL>` = `Library.UNKNOWN`, lazily created), locations `{library, label,
  original_imported_name, mem_addr, source, function, ext_addr: u32}`; `ext_addr` handed out in
  creation order (golden `external:N`). Index `(library, label)`.
- `FunctionRecord.external: Option<ExtLocId>`; `FunctionStore::create_external_function` (no body,
  not in the memory range index, not yielded by memory iteration), `is_external`,
  `external_functions()`; thunk + `has_no_return` work through it unchanged.
- `ProgramDB`: owns `Arc<RwLock<ExternalStore>>`; `add_ext_function(library, name, source) ->
  (ExtLocId, FunctionId)` (Java reuse rules: same name in same library returns the existing one),
  `set_external_path`, `is_external_block_address(addr)` (block named `EXTERNAL`).
- Tests vs Java behaviour (reuse, id order, thunk to external, no-return through a thunk chain).

### A2 · `ListingStore::set_flow_override` + `BookmarkStore` + concrete `MultEntSubModel`
Three small independent pieces the no-return repair path needs.
- Java `InstructionDB.setFlowOverride`: update the record, re-type the instruction's flow refs
  (keep primary) via `RefTypeFactory`; same value is a no-op. Tests: CALL→CALL_RETURN drops the
  fallthrough and the ref becomes CALL_TERMINATOR; reversal restores it.
- Java `BookmarkDBManager` core: `BookmarkStore` (arena + Copy id, `Arc<RwLock<_>>` on ProgramDB):
  set/get/remove by address/type/category, iteration, `removeBookmarks(set, type, category)`.
- Java `MultEntSubModel`: concrete over ProgramDB stores, following slice-1 `SimpleBlockModel`.

### A3 · `ClearCmd` + `ClearFlowAndRepairCmd` (after A2 merges)
Java: `ClearCmd`, `app/plugin/core/clear/ClearFlowAndRepairCmd.java`. Concrete over ProgramDB;
re-disassembly via the existing `Disassembler`; bookmarks via A2's store; repair via
`MultEntSubModel` + `CreateFunctionCmd.fixupFunctionBody`. Tests: bad-fallthrough flow cleared,
protected set respected, 12-instruction fallthrough limit, function bodies repaired.

## Wave B — after A

- **B1 · ELF loader externals** (needs A1): `symbols.rs` thunk step → `add_ext_function(UNKNOWN,
  name)` + `set_thunked_function` + DEFAULT-source symbol; `process_imports` →
  `set_external_path`; `create_external_function_linkage`.
- **B2 · thunk/function cmd external resolution** (needs A1): port
  `CreateThunkFunctionCmd.getThunkedExternalFunctionAddress`, recursive thunk at an EXTERNAL-block
  target with one-address body, `CreateFunctionCmd.resolveThunk` calling it first.
- **B3 · `FindNoReturnFunctionsAnalyzer`** (needs A2, A3): full port, priority 302, options,
  protected locations threaded from the manager (no seam call), bookmarks, repair via A3.

## Wave C — parity
- **C1**: `rows_from_store` emits `thunk_to_external` + external id; remove the filter; assert
  `funcs-O0`, `funcs-O0-pie`, `funcs-O2` parity (all functions incl. externals).

## Wave D — stretch: constant propagation
- **D1** concrete `VarnodeContext` (`program/util`), **D2** concrete `SymbolicPropogator`,
  **D3** `ConstantPropagationAnalyzer` + `ConstantPropagationContextEvaluator`. Each split further if
  the agent reports it does not fit.

## Wave E — stripped-binary function discovery (added 2026-11-30, work through 07:00 EST)
- **E1** concrete `PseudoDisassembler` + `PseudoDisassemblerContext` (replaces the trait cut-point).
- **E2** byte-pattern search: `AlignRule`, `GenericByteSequencePattern`, `PatternPairSet`,
  `MemoryBytePatternSearcher`, `Patterns`; vendor `Processors/x86/data/patterns/*.xml`.
- **E3** (after E1+E2) `FunctionStartAnalyzer` family (BytePatterns), registered by default.
- **E4** (after E1, D3) `OperandReferenceAnalyzer` + `ScalarOperandAnalyzer`/`ElfScalarOperandAnalyzer`.
- Then: calls-golden parity assertion (`*.ghidra-calls.tsv`), and `funcs-O0-stripped` /
  `funcs-O2` parity pinned like the unstripped one.

## Progress (2026-12-01 01:10 EST, main @ 9bce0d21)

Merged: A1 A2 A3 B1 B2 B3 D1 D2 D3 E1 E2 E3 E4 F1 F2 G1 (+ calls parity, PE fixtures/goldens).
- **Unstripped ELF (`funcs-O0`, `funcs-O0-pie`, `funcs-O2`): exact parity with stock Ghidra 12.2** —
  every function (entry, name, thunk target incl. `external:N`, no-return, body) and every call/jump
  reference (`default_analysis_matches_stock_ghidra_on_unstripped_builds`,
  `default_analysis_calls_match_stock_ghidra_on_unstripped_builds`).
- **Stripped ELF**: 13 → 3 missing functions (`_INIT_0`/`_FINI_0`/0x4010e0 from `.init_array`/
  `.fini_array`, H1) + one body (FUN_00401263 runs past `exit`, H1 investigating); calls 1 → 44/46.
- Windows: `.cargo/config.toml` embeds an asInvoker manifest (UAC prompts); `scripts/test_windows.sh`.
- Running: H1 (ELF init/fini arrays), G2 (`PeLoader` + `import_pe` + PE parity), I1 (program
  register context store on ProgramDB, wired into Disassembler/PseudoDisassembler/VarnodeContext).
- Known debt: `ProgramDB::shared_handle()` (analyzers that need `Arc<ProgramDB>`); analyzers run
  one-time follow-ups inline because they can't reach the AutoAnalysisManager; switch tables need
  offset references in ReferenceStore; FunctionRecord lacks call-fixup/signature/stack data.

## Outcome (2026-12-01 ~06:00 EST)

Merged and pushed (beyond the 01:10 list): H1, G2, I1, J1, K1, L1, M1, N1, P1, R1. Parity against stock
Ghidra 12.2 (pinned tests in `ghidra-ui-model/src/program_import.rs`; goldens via
`scripts/fixtures/gen_golden.sh`, now also `*.ghidra-{frames,signatures,data}.tsv`):

| Fixture | Functions | Calls | Frames | Signatures | Data |
|---|---|---|---|---|---|
| x86-64 ELF -O0 / -O2 / PIE / stripped | exact | exact | exact but `_init` cc | exact but `_init` `__stdcall` | ~43/199 (ELF markup); pinned gaps |
| AArch64 ELF -O0 / -O2 | exact | exact | — | archive sigs exact | — |
| ARM (A32; "thumb" fixtures are A32) -O2 | exact but 1 DWARF name | exact | — | — | — |
| ARM -O0 (448 fns) | names/no-return (DWARF), 32 jump-table bodies | jump tables | — | — | — |
| x86-64 PE -O0 / -O2 (532 fns) | 532/532; only switch-table bodies differ | jump tables | — | — | — |

Remaining gaps and what they need:
- **Decompiler** (native in Java): switch/jump-table recovery (`DecompilerSwitchAnalyzer`), the
  "Call Convention ID" analyzer (`_init`'s `__stdcall`), PE "Decompiler Parameter ID" signatures.
- **DWARF** (Q1 in flight): names, no-return, signatures from debug info.
- **Defined data**: `.eh_frame`/`.eh_frame_hdr` (R2 in flight); OTHER-space overlay blocks for
  `.strtab`/`.shstrtab`/`.comment`/`.symtab` (memory-map overlay creation is a seam).
- **Real Thumb fixture**: zig ignores `-mthumb` for glibc targets; `thumb-linux-musleabihf` works
  but is a 1.5 MB static binary.
- **Performance**: release import+analysis of the 532-function PE 16.3 s → 7.0 s (N1). Stack and
  constant propagation dominate (~1.4–1.8 s each). N2 (`perf/s2-n2-decode-cache`, NOT merged) got
  ~20% via a thread-local parser-context cache — a workaround for `SleighParserContext` not being
  `Sync`; the right fix is making the parser context shareable, left for review.
- **Debt**: `ProgramDB::shared_handle()`; analyzers can't reach the AutoAnalysisManager (one-time
  follow-ups run inline); ELF extensions dispatched ad hoc (S1 in flight); `read_only_database.rs`
  is a read-only reader of Ghidra's DB format, not a port of the DB classes (6 DB rows back to TODO).

## Final (2026-12-01 07:00 EST, main after Q1 merge)

Also merged after the ~06:00 outcome: **S1** (ElfExtension registry), **R2** (GCC exception-handler
parsing/markup — `.eh_frame` data gap closed), **Q1** (DWARF analyzer + function/type import). Now:
- x86-64 ELF `-g` builds: functions and calls exact; signatures/frames exact but the decompiler-only
  `__stdcall` (pinned). ARM `-O2`: exact. ARM `-O0`: 47 name diffs (was 399), jump-table bodies.
- Defined data (x86-64 ELF): only the OTHER-space overlay rows remain (overlay blocks unsupported).
- Full suite: 35,943 lib + 220 ui-model + 10 doctests green.

Review items: R2 guards FDE function creation (existing instruction, not `.plt*`) where Java calls
`CreateFunctionCmd` unconditionally — matches the goldens but unexplained. Q1: the DWARF program
and its container hold each other in `Arc`s, so an indexed program leaks. N2 branch not merged.
Next slice candidates: overlay memory blocks; analyzer↔manager scheduling (remove
`ProgramDB::shared_handle`, inline one-time follow-ups); a shareable `SleighParserContext` (perf);
true Thumb fixture (musl static); the decompiler (switch recovery, parameter/convention ID).
