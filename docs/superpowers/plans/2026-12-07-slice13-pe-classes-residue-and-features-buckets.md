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
