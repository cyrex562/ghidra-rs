# Slice 19 (2026-12-10 08:24 – 16:24 EST): DWARF namespaces and the Thumb `q0` residue

**Goal.**
- After slice 18:
  - every x86 fixture, the Mach-O builds and the AArch64 `shapes` and `features` builds print every function as
    stock 12.2 does;
  - `funcs-thumb-O0` matches 417 of 440;
  - AArch64 `classes` matches 173 / 210 (O0) and 24 / 53 (O2).
- A2 found the largest `classes` cause: DWARF functions are created in the global namespace, so the demangler's
  placeholder class stands in for the DWARF structure (`void * this`, `string asStack_30 [24]`).
- T2 left about 19 Thumb functions where stock keeps one 10-byte `in_q0` and ours splits it into `in_s0..`.

**Reference source.** The 12.2 release source is the reference, not `orig_src`.
- C++: `tools/ghidra-dist/ghidra_12.2_PUBLIC/Ghidra/Features/Decompiler/src/decompile/cpp/`
- Java: the dist's `*-src.zip`

**Process.** The same as in slices 1–18:
- Opus plans and reviews.
- One Sonnet subagent per task works in its own worktree on `port/s19-<id>-<slug>`.
- At most 2 concurrent builds (71 GB free; a worktree's `target/` is about 30 GB). Check `df` first.
- Each brief states the base commit (ec4d48eb1 plus this plan's commit).
- Agents commit as they go and stop starting new work at 14:24. Then they rebase onto the current main, keep the
  worktree free of untracked files, and run the full suite once.
- Agents read the time with `powershell -NoProfile -Command Get-Date`. No agent kills processes by image name; kill
  by PID only.
- Pins are only ever tightened. A timing test that fails under load is reported, not changed.
- Each cause is confirmed against stock (a stock headless run, its dumps, or the 12.2 source) before it is fixed.
- Each task reports a cause it finds in shared decompiler code (`ghidra-rs/src/decompiler/`, `decomp_interface.rs`)
  to the coordinator before fixing it.

## Starting point (main @ ec4d48eb1)

See slice 18's "Final" table.

## Round 1 (parallel)

- **N1 · DWARF functions in their namespace.**
  - Port `NamespacePath.getNamespace(Program)` and the namespaced function and label creation in
    `DWARFFunction.syncWithExistingGhidraFunction` (and what they need from the DWARF function importer), so a
    method is created in its class namespace as stock does.
  - Measure AArch64 `classes` analysis and C before and after. Tighten the pins in `classes_fixture.rs` and
    `decompiler_c_output.rs` to the new numbers, and check that every other ELF fixture's pins still hold.
  - Fix what this exposes in the same area, with unit tests. See `docs/decompiler-shapes.md` `## A2`.
- **Q1 · Thumb `f80` in `q0:10`.**
  - About 19 functions of `funcs-thumb-O0` where stock keeps one 10-byte `in_q0` and ours splits it into
    `in_s0..in_s2`. See `docs/decompiler-shapes.md` `## T2`.
  - Pick the smallest such function, dump stock's p-code and high-level varnodes for it, diff them against ours,
    and find where the split starts (heritage refinement and join handling are the likely places). Q1 owns the
    shared-decompiler cause.
  - Fix it with unit tests, raise the `THUMB_O0` floors, then work through the other Thumb leftovers (the extra
    "Unknown calling convention" warning on four `__aeabi_fix*ti`, local types in `36468_sinx` and
    `45620_expFinalize`).

## Progress

| task | merge | result |
|---|---|---|
| Q1 | aef8a4b3d | `funcs-thumb-O0` C 417 → **435** / 440 exact. Cause, confirmed by a stock headless dump (`add_f80` parameter storage `q0:10`, not custom): the Java client merges joined parameter pieces with `ParameterPieces.mergeSequence` (12.2, line 151), which counts a merged range as a register when `Language.getRegister(addr, size)` finds one, any size up to the register's, so `s0:4,s1:4,s2:2` is stored as `q0:10`; the C++ `JoinRecord::mergeSequence` wants an exact register size and kept three pieces, which `processJoins` split into `in_s0..in_s2`. Fix: `JoinRecord::merge_sequence_as_client`, `FuncProto::merge_joins_as_client`, called from `apply_facts_to_proto`. Pins: Thumb O0 floors 417 → 435, four names added to `THUMB_LIBRARY_MUST_MATCH`. Left: the extra "Unknown calling convention" warning on four `__aeabi_fix*ti` (ours sends no convention; guessed cause the first `DYNAMIC_STORAGE_ALL_PARAMS` step of `DWARFFunction.updateFunctionSignature`, unconfirmed), and `45620_expFinalize` (the DWARF global `exp2_tab` is not imported with its type). Suite 39,588 passed, 0 failed. |
| S1 | 0fbacd920 | Docs only. The premise was stale: AArch64 `classes` has no missing COMPUTED_JUMP references (`call_diff` (0, 0) at O0 and O2 since A1; all 214 O0 rows in 8 functions match, and our C recovers the `parseType` switch). The "about 140 missing" came from the coordinator's summary of A1, not from a measurement. S1 continued as S2. |
| N1 | cd620d2fd | DWARF functions in their DWARF namespace, from the 12.2 Java, each with a test: `NamespacePath.getNamespace` and the namespaced label / function path of `DWARFFunction.syncWithExistingGhidraFunction`; `DemangledObject.isAlreadyDemangled` tests the parent id (a namespaced DWARF function was demangled again, `std::__1` becoming a class); `CreateFunctionCmd.fixupFunctionBody` makes a thunk only while the signature source is DEFAULT; `DecompilerParallelConventionAnalysisCmd` counts the hidden `__return_storage_ptr__` as `getParameterCount` does, so `std::string` returners are not made `__thiscall` (via a decompiler helper `stored_return_is_hidden`, because `PrototypeModel::get_storage_locations` needs objects `ProgramDB` does not provide over stored signatures); the DWARF original-name / original-prototype / alternate-signature plate comments. `classes-aarch64` O0 / O2: C 173 → **192** / 210 and 24 → **39** / 53; frame diffs 0; signature diffs 295 → 62 and 144 → 1; function diffs 0. Pins tightened, 9 must-match names added. Left: `.conflict1` typedef names (26 of the 62), `intptr_t` as `long`, the `__return_storage_ptr__` in `prototype_string`, DWARF global variables (the largest data and C bucket), `tpidr_el0`, a pointer cast in the core. Suite 39,597 passed, 0 failed. |
| S2 | b2e1f1657 | Thunk flags: the same `fixupFunctionBody` cause as N1 (found independently with a backtrace at `CreateThunkFunctionCmd.apply`); S2 dropped its copy when rebasing, and `function_diff` is (0, 0, 0) at O0 and O2. `tpidr_el0`: the pspec `<volatile>` ranges (`register:0x1000-0x2fff` on AArch64) and per-register `volatile` attributes were decoded into `Architecture::volatile_ranges` but never entered in the decompiler's database; C++ `decodeVolatile` / `decodeRegisterData` call `setPropertyRange(Varnode::volatil, …)`, and the volatile read prints as the bare register. Fix `Architecture::fill_in_volatile`, test `volatile_registers_are_entered_into_the_property_database`. `classes-aarch64` C 192 → **194** / 210 and 39 → **41** / 53; no count dropped in any fixture. Left: 16 / 12 C differences not triaged (libc++ demangler internals, `terminate` / `unexpected` handlers). Suite 39,598 passed, 0 failed. |
| C2 | 468e8d01a | `.conflict` type names, from the 12.2 Java: `DWARFImporter.performImport` imports every type DIE in DIE order (`importAllDataTypes`), which we did not, so an unreferenced `value_type` (the `bool` one) never claimed `.conflict`; `DataTypeManagerDB.resolve` with the DWARF conflict handler reuses an equivalent type under `name`, `name.conflict`, `name.conflict1`, … or renames the new one (`getUnusedConflictName`), in the new `named_type_conflict.rs`; `getNameWithoutConflict`. 11 unit tests and one over the real `classes-aarch64-O0` DWARF. `classes-aarch64` O0 signature diffs 62 → **25**. Left: `intptr_t` printed as `long` (10), the `__return_storage_ptr__` auto-parameter in prototype strings (13), a `void` return on six `to_string` / `to_wstring` (6); structures, enums and function definitions are still first-definition-wins (their stubs are named before their bodies); the `conflictQueue` pass. Suite 39,611 passed, 0 failed. |

## Round 2

- **S1 · AArch64 `classes`: switch tables.** About 140 COMPUTED_JUMP references are missing in large libc++
  functions (`docs/decompiler-shapes.md` `## A1`). Find why our switch recovery (decompiler jump-table analysis and
  the analyzer that turns it into references) misses them, fix it with unit tests, and tighten the `classes` pins.
  N1 changes the same pins, so the one merged second re-measures after rebasing.
- **S2 · AArch64: thunk flags and `tpidr_el0`** (S1's replacement, same worktree). Thunk flags: the same
  `fixupFunctionBody` cause N1 fixed in parallel; S2 drops its copy when rebasing. `tpidr_el0`: the pspec
  `<volatile>` ranges and per-register `volatile` attributes are decoded but never entered in the decompiler's
  database (`Architecture::decodeVolatile`, `setPropertyRange(Varnode::volatil, …)`).
- **C2 · `.conflict` type names** (started 12:45, cutoff 15:00). Stock names a second, different, same-named type
  `value_type.conflict1` (`DataTypeManagerDB`, the DWARF conflict handler); 26 of the 62 `classes-aarch64` O0
  signature differences.

## Final

| fixture | slice start | slice end |
|---|---|---|
| `funcs-thumb-O0` C (of 440) | 417 | **435** (Q1) |
| `classes-aarch64` O0 / O2 C (of 210 / 53) | 173 / 24 | **194 / 41** (N1 192 / 39, S2 194 / 41) |
| `classes-aarch64` O0 / O2 analysis: function, frame diffs | 2 + 22 / 1 + 8 | **0 / 0** |
| `classes-aarch64` O0 / O2 analysis: signature diffs | 295 / 144 | **25 / 1** (N1 62 / 1, C2 25) |
| `classes-aarch64` calls | (0, 0) | (0, 0); S1 found nothing missing |
| x86, Mach-O, AArch64 `funcs` / `shapes` / `features`, Thumb O2 | as slice 18 | unchanged (all pins held) |

Every merge was the exact tree a green full suite ran on: Q1 39,588, N1 39,597, S2 39,598, C2 39,611 passed, 0
failed (the 13 ignores are the existing ones). S1 was docs only.

### Review items
- **G1 · MinGW PE goldens (still your decision).** Unchanged from slices 16–18.
- **S1 · a task from a stale note.** "About 140 missing COMPUTED_JUMP references" came from my summary of A1, not
  from the pins (`call_diff` was (0, 0) since A1). S1 measured first and found nothing; it cost about 15 minutes.
  Leftover lists in plans should be checked against the pins before they become tasks.
- **N1 / S2 · duplicated thunk fix.** Both found `fixupFunctionBody`'s missing DEFAULT-signature test in parallel;
  S2 dropped its copy. Briefs assign areas by directory, and both met this cause from different directions.
- **N1 · decompiler route for the hidden return.** Java counts `__return_storage_ptr__` from
  `PrototypeModel.getStorageLocations`; ours asks the decompiler (`stored_return_is_hidden`), because the ported
  model needs objects `ProgramDB` does not build over stored signatures. Documented in `## N1`.
- **N1 · must-match names** are the functions that match now, not a before/after diff (no baseline list existed).
- **C2 · first-definition-wins** stays for structures, enums and function definitions; only typedefs and base-type
  typedefs go through `resolve`.
- **Thumb leftovers:** the "Unknown calling convention" warning on four `__aeabi_fix*ti` has only a guessed cause
  (the first `DYNAMIC_STORAGE_ALL_PARAMS` step of `DWARFFunction.updateFunctionSignature`).
- **Session pause.** Slice 18 ended at 01:20; this slice began at 08:24 when you resumed.
- **Timing tests under load:** not seen failing this slice. No agent killed processes by image name, and no
  scratch test reached a suite run.

### Next slice
- **DWARF global variables** (`outputGlobal`): the largest `classes-aarch64` data bucket (91 missing, 15 extra, 472
  differing rows at O0) and several C differences (`__cxa_unexpected_handler`, `_vptr_exception`); also Thumb
  `45620_expFinalize` (`exp2_tab`).
- The `__return_storage_ptr__` auto-parameter in `FunctionStore::prototype_string` (13 signature rows) and
  `intptr_t` vs `long` (10).
- Triage of the 16 / 12 `classes-aarch64` C differences left.
- The `__aeabi_fix*ti` convention warning (`DWARFFunction.updateFunctionSignature`'s first step).
- `.conflict` names for structures, enums and function definitions; the `conflictQueue` pass.
