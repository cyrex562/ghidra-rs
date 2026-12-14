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

## Progress

| task | merge | result |
|---|---|---|
