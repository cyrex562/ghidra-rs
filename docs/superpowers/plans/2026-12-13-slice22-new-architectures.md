# Slice 22 (2026-12-13 22:25 – 2026-12-14 06:25 EST): new architectures end to end

**Goal.**
- After slice 21, every C fixture matches stock 12.2 except `parseEncoding` (classes-aarch64) and the MinGW PE
  functions where stock itself varies (guarded). The x86-64, AArch64 and Thumb corpora are exhausted as a source of
  new work.
- This slice widens "import a real ELF -> analyze -> decompile, matching Ghidra" to two architectures the port has
  never been measured on: **RISC-V 64** and **MIPS32** (delay slots, `gp`, PIC `t9` calls). Each gets fixtures,
  stock goldens and pinned measurements first; then the largest causes are fixed.
- In parallel, `parseEncoding` gets the stock-side per-pass trace E1 asked for.

**Reference source.** The 12.2 release source is the reference, not `orig_src`.
- C++: `tools/ghidra-dist/ghidra_12.2_PUBLIC/Ghidra/Features/Decompiler/src/decompile/cpp/`
- Java: the dist's `*-src.zip`

**Process.** As slice 21, with these changes:
- 526 GB free: three agents in parallel, each in its own worktree.
- Fixtures are built with the local zig 0.17.0 (`zig cc -target ...`, as `ghidra-rs/tests/fixtures/elf/build.sh`
  does for AArch64 and Thumb); goldens with `scripts/fixtures/gen_golden.sh` and `gen_decompiler_golden.sh` against
  the local 12.2 dist, each agent with its own `GHIDRA_HOME_DIR`. No downloads.
- R and M both touch `build.sh`, the fixture README, `program_import.rs` and `decompiler_c_output.rs`: each adds its
  own section at the end; whichever merges second rebases.
- The coordinator enforces deadlines: an agent still working 30 minutes after its full-suite start time is asked to
  stop and report.
- Files change only through Edit/Write. A denied action stops the agent; it is resumed only with the user's approval.
- No measurement switches (env vars) in source. Scratch output goes to `%TEMP%`.
- Merged worktrees are removed right after the merge; `clean_worktrees.ps1` sweeps at the end.

## Round 1 (started 22:30)

- **R · RISC-V 64.** Build `funcs-riscv64-O0/-O2` and `shapes-riscv64-O0/-O2` (`zig cc -target riscv64-linux-gnu`,
  `-g0`). Generate all stock goldens. Add import / analysis / C tests in the existing patterns with the measured
  counts as floors and pins. Then fix the largest causes on our side, in order of how many functions each moves.
  Full suite by 03:30.
- **M · MIPS32.** The same for `funcs-mips-O0/-O2` and `shapes-mips-O0/-O2` (a 32-bit little-endian MIPS linux
  target zig supports). Full suite by 03:30.
- **P · `parseEncoding` stock trace.** Build the 12.2 decompiler's `decomp_dbg` from the dist's C++ source with
  `zig c++` and `TYPEPROP_DEBUG` (or equivalent instrumentation of the symbol type per `ActionInferTypes` pass), run
  it on stock's own `parseEncoding` input, and compare against E1's table (`docs/decompiler-shapes.md`, "E1"). Find
  the differing input; fix it if it is small and in the decompiler. If the stock build cannot be made to work by
  01:30, report what was tried. Full suite (only if code changed) by 03:30.

## Extension (2026-12-14 08:22 – 16:22 EST)

All three Round 1 agents stopped on permission denials (shell rewrites in place of Edit) and were resumed with the
user's approval at 06:18 ("yes to all three") and 08:21 for R ("yes, then continue working for the next 8 hours").
The user extended the slice to 16:22. New suite deadlines: M and P 09:30, R 11:00.

Round 1 findings so far:
- R: with the RISC-V language mapping, ELF extension and relocations, all four fixtures match stock on functions,
  calls, frames and signatures. The one shared-core change is `DefaultAddressFactory` parity: with more than one
  physical space every space shows its name, so default labels are `FUN_ram_...`. Data rows left: 2 extra pointers,
  2 string-length or presence differences.
- M: `shapes-mips-O0` analysis never converges. Decompiler Switch Analysis re-decompiles the same 33 switch
  functions every round, and the whole memory set is handed back to the MIPS constant analyzer. Shared core, not
  changed in M; documented, and the fixture is kept out of the gated tests.

Round 2 is planned once Round 1 merges: the MIPS non-converging analysis loop (shared analysis-manager and switch
core, now in scope), the MIPS `jalr t9` COMPUTED_CALL leftovers, and the RISC-V data rows.

## Round 2 (started 11:55)

- **L · shapes-mips-O0 analysis does not converge.** Decompiler Switch Analysis re-decompiles the same 33 switch
  functions each round, and the full memory set is handed back to the MIPS constant analyzer between rounds. Find out
  what re-queues the work (the switch-analysis results not applied as references, a context write counting as a
  change, or the analysis manager re-adding the set) by comparing against the 12.2 Java
  `DecompilerSwitchAnalyzer`/`AutoAnalysisManager`/`MipsAddressAnalyzer`. Shared core is in scope. Fix it, gate
  shapes-mips-O0 with measured floors, full suite by 15:00.
- **J · MIPS call leftovers.** The `jalr t9` calls with no `COMPUTED_CALL` (funcs-mips-O0 0x2087c, -O2 0x20704), the
  no-return thunk calls that should be `COMPUTED_CALL_TERMINATOR`, and the strings at 0x103a8 / 0x104b4. Raise the
  pins it moves. Full suite by 15:00.
- **V · RISC-V leftovers (started 14:05).** The extra 8-byte pointer laid over a double constant in both shapes
  builds (`ram:01005280` -O0, `ram:01004b30` -O2), which also drives 3 of the 5 inexact C functions; the
  string-length and missing-string rows; and `gp = &__global_pointer$;` printed in funcs-O0 `main` where stock does
  not. Full suite by 15:45.

## Progress

| task | merge | result |
|---|---|---|
| P | 78ea0741c | `parseEncoding` matches stock at O0 and O2. E1's "type loop" diagnosis was wrong: stock alternates the symbol the same way. The divergence was `ActionSetCasts` iterating a snapshot of each block's ops, so the `PTRSUB(vn,0)` that `castOutput` inserts after a `testStructOffset0` hit was never visited and got no cast. It now walks the live list as C++ does. classes-aarch64 C (210,209,209) -> (210,210,210), (53,52,52) -> (53,53,53). Stock trace from a `zig c++` build of the 12.2 decompiler, swapped into a copy of the dist. Suite 39,641 passed, 0 failed, 13 ignored. |
| M | 8e0161313 | MIPS32 (`mipsel-linux-gnueabihf`) end to end. `MIPS_ElfExtension` (GOT, RegInfo, `_mips_gp*`) and `MipsAddressAnalyzer` (t9 = entry, gp, `_gp_N`) ported in part; manifest rows stay TODO, omissions in `docs/decompiler-shapes.md`. C funcs-O0 4 -> 7/8, funcs-O2 5 -> 8/8, shapes-O2 27 -> 41/41. shapes-O0 not gated (analysis does not converge). Suite 39,655 passed, 0 failed, 13 ignored (an earlier run had 2 timer tests fail under load from a concurrent suite). |
| R | 3cbbfb5ed | RISC-V 64 (`riscv64-linux-gnu`) end to end. Machine 243 -> `RISCV:LE:64:default`, `RiscvElfExtension`, RELATIVE/32/64/JUMP_SLOT relocations, `gp = __global_pointer$` from `RISCVAddressAnalyzer`. `DefaultAddressFactory` parity: with more than one physical space (sleigh OTHER excluded) every space shows its name, so default labels are `FUN_ram_...`. Analysis exact on functions, calls, frames and signatures for all four builds. C funcs-O0 13/14, funcs-O2 14/14, shapes-O0 45/47, shapes-O2 42/45. Suite 39,664 passed, 0 failed, 13 ignored. |
| L | 938bafa40 (docs only) | Diagnosis, not fixed. Not a scheduler loop: the switch rounds converge in about a minute. Call Convention ID's decompile of `__udivei4` (0x31a50) never ends, and the in-process decompile timeout only checks after return. Inside it, `pushptr`/`ptrarith` build `PTRSUB(sp, c)` and `ptrsubundo` undoes it, because the stack array symbol starts 4 bytes lower and grows 4 bytes each pass (8180 -> 8212), so `isOffsetValid` sees offset 4. The rules match 12.2 C++; the suspect is `ScopeLocal` range merging and array growth (`varmap.cc`, `restructure`). shapes-mips-O0 still not gated. |
| J | a17620793 | MIPS call and string leftovers. (1) `ConstantPropagationAnalyzer::added` skipped entries an earlier flow had reached; `die`'s flow fell through its no-return `jalr t9` into `main` before Call-Fixup sets the override, and laid wrong t9/gp state over it. Every entry is now flowed. (2) `findOpIndexForRef` on a `PseudoInstruction` ignored references, so `jalr t9` got a second mnemonic reference and kept COMPUTED_CALL instead of COMPUTED_CALL_TERMINATOR. (3) `get_next` had no listing, so the delay-slot retry in `makeReference` gave up. funcs-mips-O0/O2 now match stock in calls, data, frames and signatures; C funcs-O0 7 -> 8/8. Suite 39,666 passed, 0 failed, 13 ignored. |
| V | not merged | Stopped on a denied heredoc append (surfaced to the user, no answer before slice end). Uncommitted in its worktree: the symbol index masks offsets to 48 bits, so the double `0x3fd0000000000000` aliased the `$d` symbol at 0 and became a pointer; and `RISCVAddressAnalyzer` flows unrestricted (`flowConstants(start, null, ...)`). Together these make all four RISC-V data goldens exact, but C funcs-O2 14 -> 12 and shapes-O0 45 -> 44 regress. |

## Final

| fixture family | start of slice | end of slice |
|---|---|---|
| classes-aarch64 C | (210,209,209), (53,52,52) | (210,210,210), (53,53,53) |
| RISC-V 64 (new) | does not import | functions/calls/frames/signatures exact on all four; C 13/14, 14/14, 45/47, 42/45 |
| MIPS32 (new) | does not import | funcs-O0/O2 exact in analysis, C 8/8 and 8/8; shapes-O2 C 41/41; shapes-O0 not gated |

Merged: P, M, R, L (docs), J. Suite at the last merge: 39,666 passed, 0 failed, 13 ignored.

**Review items.**
- Every Round 1 agent and V stopped at least once on a shell rewrite instead of Edit. The user approved resuming each time
  but V's approval did not arrive before the slice ended. Briefs already say Edit-only; agents still reach for heredocs
  when appending to large test files.
- An earlier M run had two timer tests fail when two full suites ran at once. They passed on rerun. Running two
  `-j 4` suites concurrently is enough to break them.
- The first attempt to start V was refused by the harness while it set up the worktree, leaving an empty locked
  worktree `agent-ab07611707b84b24e`.

**Worktrees kept by the slice-end sweep** (the merged P, M, R and J worktrees were removed):
- `agent-a1155e0da3fe75e56` (V): uncommitted changes. Keep it until V's approval question is answered.
- `agent-a8a64af92cfa6b121` (L): still locked by the harness. Its docs commit is on main and its branch is merged,
  so the next sweep removes it once the lock is released.
- `agent-ab07611707b84b24e`: the empty worktree left by the refused V start, locked.

**Left over, in priority order.**
1. **Java's skip of already-reached entries.** J (MIPS) removed the skip ("Java flows every entry"); V (RISC-V) traced stock
   output that only makes sense if Java *does* skip (`main` gets no `gp` because `die`'s flow reached it first). Read
   12.2 `AbstractConstantPropagationAnalyzer.runParallelAddressAnalysis` and settle it before building on either.
2. **V's branch** `port/s22-v-riscv-leftovers` (uncommitted in its worktree): the 48-bit symbol-key fix is
   independent and ready; the unrestricted-flow change waits on item 1. Drop the `HashSet` order emulation.
3. **shapes-mips-O0 decompiler loop** (L): `ScopeLocal` range merging grows the stack array 4 bytes per pass; compare
   `varmap.cc`/`restructure` with 12.2. Separately, the in-process decompile timeout cannot stop a decompile that
   never returns.
4. shapes-mips-O2: the `.debug_pubnames` pointer row and two frames (0x21d94, 0x21e98).
5. RISC-V C: the remaining inexact functions after items 1–2.
