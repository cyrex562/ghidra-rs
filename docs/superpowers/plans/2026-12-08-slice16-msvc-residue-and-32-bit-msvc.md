# Slice 16 (2026-12-08 16:00 – 2026-12-09 00:00 EST): the MSVC C++ residue, 32-bit MSVC fixtures, the MinGW PE residue

**Goal.**
- After slice 15:
  - Function ID and the RTTI analyzer run during auto-analysis;
  - every 64-bit MSVC C build prints all of its functions exactly as stock does;
  - `classes-msvc-O2` is exact everywhere.
- What is left on MSVC:
  - `classes-msvc-O0` has 14 signature rows and 22 of 254 C files that differ. Their cause is not traced: neither
    Function ID nor RTTI explains them.
  - Every MSVC fixture is x64. The x86 path is not measured on real input: the 32-bit RTTI layout (absolute
    pointers, no image-base offsets), the `vs*_x86.fidbf` databases, `__thiscall`, and 32-bit PE import.
- The MinGW PE fixtures still have a few functions per build that do not print as stock's. Slice 14 only classed the
  `classes` PE rest as P1 (stock nondeterministic); the `funcs`, `shapes` and `features` PE rests are not triaged.
- This slice traces and fixes the `classes-msvc-O0` residue, adds x86 MSVC fixtures and triages them, and triages and
  fixes the MinGW PE residue.

**Reference source.** The 12.2 release source is the reference, not `orig_src`.
- C++: `tools/ghidra-dist/ghidra_12.2_PUBLIC/Ghidra/Features/Decompiler/src/decompile/cpp/`
- Java: the dist's `*-src.zip`

**Process.** The same as in slices 1–15:
- Opus plans and reviews.
- One Sonnet subagent per task works in its own worktree on `port/s16-<id>-<slug>`.
- At most 3 concurrent builds. Check `df` before a third: a worktree's `target/` is about 30 GB.
- Each brief states the base commit.
- Agents stop starting new work at 22:00, rebase onto the current main, and run the full suite once.
- No agent kills processes by image name, because other worktrees run the same test executables. Kill by PID only.
- Pins are only ever tightened. A timing test that fails under load is reported, not changed.

## Starting point (main @ ca0e6cb5b)

See slice 15's "Final" table (`2026-12-08-slice15-function-id-and-an-msvc-cpp-fixture.md`).

## Round 1 (parallel)

- **T1 · the `classes-msvc-O0` residue.**
  - Trace the 14 differing signature rows and the 22 C files that do not print as stock's to their causes, by
    stock runs with analyzers switched off and by diffing our analysis state against stock's.
  - Fix the causes in the analysis or the decompiler with unit tests; tighten the pins.
  - Record the causes in `docs/decompiler-shapes.md`.
- **W1 · x86 MSVC fixtures.**
  - Build `features.c`, `funcs.c` and `classes.cpp` with the x86 `cl` (same flags as the x64 builds) into
    `*-msvc32-O0/O2.exe`, with stock goldens and pinned tests in the existing fixture tests.
  - Fix import and analysis failures (crashes, missing functions) with unit tests. Triage the rest by cause.
- **G1 · the MinGW PE residue.**
  - For `funcs`, `shapes` and `features` PE (O0 and O2), class each function that does not print as stock's: P1
    (stock varies between runs; run stock at least three times) or a cause on our side.
  - Fix the causes on our side with unit tests; tighten the pins.

## Round 2 (planned)

- Whatever Round 1's triage shows is the largest remaining gap.
- The anonymous function-definition type for demangled function pointers (`DemangledDataType` to DONE).

## Progress

| task | merge | effect |
|---|---|---|
| T1 | 63c664021 | `classes-msvc-O0` exact in every analysis and 254 / 254 C (signatures 14 → 0, C 232 → 254); all four x64 MSVC fixtures are now exact. Both causes on our side, none P1: the Microsoft demangler's `__int8`–`__uint64`, `__int128`, `__uint128`, `__float128` typedefs were never registered in the program, so by-value signatures using them were not applied and pointers to them became incomplete structs (now registered; `int8_t`–`uint64_t` are decompiler built-ins); a recovered prototype committed back with a bare class name resolved to an incomplete struct where stock sends the complete one-byte empty class (`resolve_type` / `has_no_storage`). Suite 39,273 passed. |
| G1 | 4f7cb2cf6 | No cause on our side: all 56 functions of the six MinGW PE builds whose C differs from the golden vary in stock itself (seven stock runs per image; ours equals one of them every time). 55 are a Windows x64 argument slot whose two entries (`XMM0_Qa`, `RCX`) tie, broken in `ParamTrial::operator<` by `ParamEntry` pointer comparison (heap order); 1 (`shapes-O2` `140015970`) is a caller of such a function (inferred, not traced). Our tie-break keeps the specification's order, pinned by a unit test. The six PE C tests now also assert every differing function is in that build's P1 set. Floors not raised (a single stock run moves them by up to 10). Suite 39,274 passed on the tree rebased onto T1 by the coordinator (doc conflict only). |
| W1 | e6024078b | Six x86 MSVC fixtures (`features`, `funcs`, `classes` at /Od and /O2) with stock goldens; stock is deterministic on them (three regenerations byte-identical). Before → after: `funcs` O0/O2 frames (0,0,41)/(0,0,38) → exact, C 41/41 and 39/39; `features` O0/O2 frames (0,0,96)/(0,0,86) → (0,0,1) each, signatures exact, C 96/96 and 86/87; `classes` O0 functions (23,0,3) → exact, signatures (23,0,118) → (0,0,1), C 254/257; `classes` O2 all exact except calls (2,0), C 99/100. Fixed: `X86FunctionPurgeAnalyzer` + `FunctionPurgeAnalysisCmd`; `__thiscall` auto `this`; stack storage for applied 32-bit signatures; dynamically sized 32-bit RTTI pointers; `PEExceptionAnalyzer` with the six EH models and six `CreateEH*BackgroundCmd`s (15 rows DONE); `Unwind@00403580` label cleaning; x87 `float10` return kept in ST0. Left (causes read off diffs, not confirmed by stock with analyzers off): 16-byte `float10` local slots, Function ID parameter types on x86, two COMPUTED_CALL references, one local declaration order. Java EH tests not ported. Suite 39,316 passed on the tree rebased onto G1. |
| D2 | bcde88339 | `DemangledDataType` and `DataTypeNamingUtil` DONE (12.2 Java). A demangled function pointer, reference or indirect type is now a pointer to an anonymous function definition in `/Demangler/!_anon_funcs_` named by its mangled signature (`_func_<ret>_<params>`), recorded for `resolve_into_program`; before it was a bare pointer. Also: enum size from the declared type (char/short/long/int), Java's `findDataType` namespace-category rule, the function type's own pointer/`__ptr64`/reference flags (three getters read the wrong field), `FuncDefN` names from a process-wide counter as Java's static `ID`. No fixture pin moved. Left: the program type store has no categories, so a namespaced non-pointer, non-composite type from an earlier resolve is recreated rather than found. Suite 39,335 passed on the tree rebased onto W1 by the coordinator (manifest merged automatically). |

## Final

| fixture | slice start | slice end |
|---|---|---|
| `classes` MSVC x64 O0 analysis vs stock | exact but 14 signature rows | **exact** |
| `classes` MSVC x64 O0 / O2 C (of 254 / 92) | 232 / 92 | **254 / 92 (all)** |
| `features` / `funcs` MSVC x64 C | all | all (unchanged) |
| `features` MSVC x86 O0 / O2 C (of 96 / 87) | not built | **96 / 86**; one frame row each |
| `funcs` MSVC x86 O0 / O2 C (of 41 / 39) | not built | **41 / 39 (all)**; analysis exact |
| `classes` MSVC x86 O0 / O2 C (of 257 / 100) | not built | **254 / 99**; O0 one signature row, O2 two call rows |
| MinGW PE (`funcs`, `shapes`, `features` O0 / O2) differing functions | 56, untriaged | 56, all stock's own variation (P1), guarded |
| other fixtures (ELF, MinGW PE `classes`) | as slice 15 | unchanged |

Every merge was the exact tree a green full suite ran on: T1 39,273, G1 rebased onto T1 39,274, W1 rebased onto G1
39,316, D2 rebased onto W1 39,335 passed, 0 failed.

### Review items
- **G1 · MinGW PE goldens (your decision).** The 56 differing functions vary in stock itself: a Windows x64 argument
  slot tie broken by `ParamEntry` pointer order. G1 recommends *not* regenerating the goldens from a chosen stock run,
  because one stock run moves the exact counts by up to 10. Nothing was changed; the C tests now assert every
  differing function is in that build's P1 set.
- **W1 · causes not confirmed.** The four remaining x86 causes (16-byte `float10` local slots, Function ID parameter
  types on x86, two COMPUTED_CALL references, one local declaration order) were read off the diffs, not confirmed by
  stock runs with single analyzers off as the brief asked. Java's EH tests (`EH32CreateCmdTest`, `EH64CreateCmdTest`,
  `EHModelTest`) are not ported; the EH code is tested on hand-built 32-bit programs. W1 set `core.longpaths=true` in
  its own worktree's git config (some golden file names exceed the Windows path limit); a fresh clone on Windows needs
  the same.
- **D2:** the type store keyed by name only (no categories) is the blocker for Java's full `findDataType`. It also
  reported no `--nocapture` floor measurement; no pin moved.
- **Timing tests under load** (`rows_stay_fast_over_a_million_rows`, `bypass_settles_immediately_without_waiting_for_a_window`):
  not seen failing this slice; still unchanged and still worth a human look.
- No agent killed processes by image name this slice.

### Next slice
- The four x86 MSVC causes, confirmed first by stock runs with single analyzers off: `float10` local slot size,
  Function ID applying matched parameter types (`FID_conflict_` functions), computed-call references, local order.
- Categories in the program's data type store, so `findDataType` and the `/Demangler/...` types resolve as in Java.
- `GnuDemanglerTest` / `GnuDemanglerParserTest` ports.
