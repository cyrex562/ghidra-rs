# Slice 13 (2026-12-07 06:30 – 14:30 EST): the `classes` PE residue, the `features` buckets, review debt

**Goal.**
- After slice 12, `classes` PE prints 1427 of 1467 (O0) and 1285 of 1322 (O2) functions as stock does; the
  typedef, byte-load and data causes are closed.
- `features` (G7) has four portable buckets (F1–F4); F5 is stock's own run-to-run variation (P1).
- Slices 11 and 12 left fixes with no unit test of their own, and DSA signing has no test after the rsa 0.10 move.
- This slice:
  - triages and closes the largest portable causes in `classes` PE;
  - closes F1–F4;
  - pays the unit-test debt and the ELF O2 `405078` data row.

**Reference source.** The 12.2 release source is the reference, not `orig_src`.
- C++: `tools/ghidra-dist/ghidra_12.2_PUBLIC/Ghidra/Features/Decompiler/src/decompile/cpp/`
- Java: the dist's `*-src.zip`

**Process.** The same as in slices 1–12: Opus plans and reviews; one Sonnet subagent per task works in its
own worktree on `port/s13-<id>-<slug>`; at most 4 concurrent builds. Each brief states the base commit.
Agents stop starting new work at 12:30, rebase onto the current main, and run the full suite once.
No agent kills processes by image name (other worktrees run the same test executables); kill by PID only.

## Starting point (main @ c22e31947)

See the "Final" table of `2026-12-06-slice12-pe-typing-and-a-fourth-fixture.md`. Since then: zip 9, pyo3 0.29,
lru 0.16, rsa 0.10 (all Dependabot alerts fixed); full suite 39,002 passed.

## Round 1 (parallel)

- **Q1 · `classes` PE C residue.**
  - Triage the 40 (O0) / 37 (O2) differing C functions by the cause of the first differing line.
  - Separate stock's run-to-run variation (P1: RCX/XMM0 Parameter ID) from portable causes, by evidence (stock's
    own goldens across runs, or the same function's O0/O2 pair), not by assumption.
  - Fix the largest portable buckets, per the 12.2 source.
- **F1 · reference-sized data cells.**
  - `features` F1: `static int grid[4][5]` in `.bss` stays `undefined1[80]` (stock: `undefined4` cells at the
    referenced offsets); the `-O2.exe` `.rdata` pair at `140034970`/`140034978` is split by a 4-byte reference
    where stock keeps two `undefined8`.
  - Find which analysis creates those cells in stock and what decides their size; port it.
- **F2 · `longjmp`: no-return through the IAT, its prototype, and the jump-table warning.**
  - F2: `call [__imp_longjmp]` gets `COMPUTED_CALL`, stock `COMPUTED_CALL_TERMINATOR`
    (`NoReturnFunctionAnalyzer`, TODO in the manifest).
  - F3: `longjmp`'s parameter prints `jmp_buf *`, stock `_JBTYPE *`.
  - F4: `apply_small` (PE O2 `140001910`) lacks `/* WARNING (jumptable): Sanity check requires truncation of
    jumptable */`.
- **R1 · review debt.**
  - Unit tests for fixes that only the fixtures pin: Y3's `getAddressTable` one-operand primary-reference rule,
    S2's `ActionDeadCode` jump-table consume, X1's `incomplete_named` pointee-by-name.
  - A DSA signing test (sign and verify) after the rsa 0.10 / dsa 0.7 migration.
  - ELF O2 `405078`: the `__cxa_rethrow` GOT `pointer` that our ClearFlowAndRepair clears and stock keeps.

## Progress

| task | merge | effect |
|---|---|---|
| Q1 | d2cc71d54 | Triage of the 40 / 37: about 30 / 28 P1 (CRT ghost parameters, RCX/XMM0, `uint`/`undefined4`; evidence: stock's signature and C goldens disagree on the same function), 1 / 1 P1 recursion cast, 4 / 4 import thunks (fixed), 4 portable not found (`&DAT` pointer compare ×2/×2, `PEXCEPTION_ROUTINE` name prefix, an `ABS` merge at O2). Fix: a reference to an import slot with no `Function` answers with a shell callee named by the label (`DecompileCallback.getExternalRef` → `HighFunctionShellSymbol`), so `ActionDeindirect` prints `X()` not `(*X_exref)()`. Classes PE C 1427 → 1431 (O0), 1285 → 1289 (O2); signatures unchanged (all P1). Unit test `an_external_reference_without_a_function_is_a_shell_named_by_its_label`. |
| F2 | 8771ca346 | F2: measured in stock headless (analyzers toggled): the terminator comes from "Call-Fixup Installer", not "Non-Returning Functions - Known"; the archive's `longjmp` is `noreturn` and `ApplyFunctionSignatureCmd` sets it on the external. Ported `CallFixupChangeAnalyzer` (function-modifiers trigger), external functions in its set, and `setStackPurgeSize`'s `PURGE_CHANGED` as a modifier change (what re-runs it after constant propagation made the call reference; inferred from Java and the result, not instrumented). F3: `settleCDataType` looks through typedefs (`jmp_buf` → array → `_JBTYPE *`). F4: warnings of the jump-table recovery clone move to the function (C++ shares one comment database). Features PE: references exact (was (1,1) each), O2 body exact, signature rows 7 → 6 / 15 → 14, C 540 → 541 (O0), 536 → 538 (O2). Others unchanged. Rebased onto Q1 by the coordinator; suite 39,008 passed on that tree. |
| R1 | 0d552f669 | Unit tests for Y3 (`getAddressTable` primary-reference rule), S2 (`ActionDeadCode` switch-variable consume) and X1 (`incomplete_named` union reuse), each shown to fail with its fix reverted. DSA was broken, not just untested: `read_der_integer` kept DER's sign-padding zero, so a 1024-bit `p` became 1088-bit and dsa 0.7 refused the key; fixed, with sign/verify tests. ELF O2 `405078`: `GccExceptionAnalyzer.disassembleIfNeeded` calls `setProtectedLocation` for call sites and landing pads, which stops `ClearFlowAndRepairCmd` before the PLT stub; ported. Classes data ELF O2 (1,0,0) → (0,0,0). Rebased onto F2 by the coordinator; suite 39,017 passed on that tree. |
| F1 | c90db7758 | The doc's "largest referenced size wins" guess was wrong. Stock also loads `grid` as `undefined1[80]` (`ElfProgramBuilder.allocateUndefinedSymbolData`); `ConstantPropagationContextEvaluator.createData` replaces any `Undefined.isUndefined` data, which includes an array of undefined elements, and our `is_undefined_type` missed arrays, so the first access never replaced it. Features ELF O2 data (2,0,1) → exact, C 57 → 59 of 59. PE O2 `.rdata` pair not fixed: last access wins in Java, and stock's two-thread `HashSet` flow order puts the 8-byte reader last at O2 but not at O0 (our address order matches O0); not reproducible from the source. F1's own run had 5 `pdb_error_reader_thread` failures (sleep-based tests); the coordinator's run on the rebased tree passed 39,018 with 0 failed. |

## Final

| fixture | slice start | slice end |
|---|---|---|
| `funcs` ELF (all builds) | all | all |
| `funcs` PE O0 / O2 (of 503) | 496 / 497 | 496 / 497 |
| `shapes` ELF O0 / O2 (of 43) | 43 / 43 | 43 / 43 |
| `shapes` PE O0 / O2 (of 532) | 525 / 517 | 525 / 517 |
| `classes` ELF O0 / O2 C | 183 of 183 / 33 of 33 | 183 of 183 / 33 of 33 |
| `classes` PE O0 / O2 C (of 1467 / 1322) | 1427 / 1285 | **1431 / 1289** |
| `classes` PE signatures (missing, extra, differ) O0 / O2 | (0,0,28) / (0,0,24) | (0,0,28) / (0,0,24) (all P1) |
| `classes` data (missing, extra, differ) ELF O0 / O2 / PE O0 / PE O2 | (0,0,0) / (1,0,0) / (0,0,0) / (0,0,1) | (0,0,0) / **(0,0,0)** / (0,0,0) / (0,0,1) |
| `features` ELF O0 / O2 C (of 59) | 59 / 57 | 59 / **59** |
| `features` PE O0 / O2 C (of 550) | 540 / 536 | **541 / 538** |
| `features` PE references O0 / O2 | (1,1) / (1,1) | **exact / exact** |

Every merge was the exact tree a green full suite ran on. F2, R1 and F1 were rebased by the coordinator onto the
main they merged into (conflicts only in `docs/decompiler-shapes.md` and the `features` pins) and re-run there:
39,008 / 39,017 / 39,018 passed, 0 failed. The `PdbErrorReaderThread` fix (below) merged after its own run.

### Review items
- **Q1:** the P1 classification rests on stock's signature and C goldens disagreeing about the same function; the
  three portable causes (`&DAT` cast, `PEXCEPTION_ROUTINE` name, `ABS` merge) were not found.
- **F2:** `setStackPurgeSize`'s `PURGE_CHANGED` as the re-trigger of `CallFixupChangeAnalyzer` is inferred from the
  Java and the result, not instrumented in stock.
- **F1:** the PE O2 `.rdata` pair depends on stock's thread order (last access wins); left as stock variation.
- **R1:** DSA signing was broken since the rsa 0.10 move (DER sign padding), not only untested; now tested.
- **Flaky tests:** `PdbErrorReaderThread`'s seven tests slept 50 ms instead of joining; five failed under load in
  F1's run. The reader now keeps its `JoinHandle` and `join()` waits for the input (Java `Thread.join`).
- No agent killed processes by image name this slice.

### Next slice
- `classes` PE: the three portable causes Q1 found but did not fix.
- Breadth: every PE fixture is MinGW-built; an MSVC-built fixture, and the Microsoft demangler (138 TODO rows)
  that MSVC C++ names need.
