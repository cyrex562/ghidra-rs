# Slice 23 (2026-12-14 21:42 – 2026-12-15 05:42 EST): entry skip, the MIPS decompile loop, big-endian PowerPC

**Goal.**
- Settle slice 22's open question about the constant analyzer, then land V's RISC-V fixes on top of the answer.
- Fix the `shapes-mips-O0` decompiler loop so the last MIPS fixture is gated.
- Widen "import a real ELF -> analyze -> decompile, matching Ghidra" to the first **big-endian** target, PowerPC 32.
  Every fixture so far is little-endian, so this is the cheapest way to find endianness gaps in shared code.

**Settled before dispatch (coordinator, from the 12.2 `Base-src.zip`).** `ConstantPropagationAnalyzer.added` calls
`AbstractAnalyzer.runParallelAddressAnalysis(program, locations, null, maxThreadCount, monitor)`. Its callback skips
a location only if it is already in `analyzedSet`, the union of the flows that have *finished*; a flow adds its result
to `analyzedSet` only when it returns. `locations` is a `HashSet<Address>`, and "Max Threads" defaults to 2, so two
flows run at once. So Java does skip already-reached entries (V was right that the skip exists), but a flow still
in progress does not cause a skip (which is why removing the skip fixed J's MIPS case). The reached set is then
deleted from the set handed to `analyzeSet`.

**Reference source.** The 12.2 release source: C++ under the dist's `Ghidra/Features/Decompiler/src/decompile/cpp/`,
Java in the dist's `*-src.zip`.

**Process.** As slice 22, with these changes:
- 509 GB free: three agents, each in its own worktree.
- Standing approval (user, 2026-12-14): if an agent's shell file write is denied, it redoes the same change with
  Edit/Write without asking, and says so in its report. Any other denial stops the agent and goes to the user.
- The coordinator enforces deadlines: an agent still working 30 minutes after its full-suite deadline is asked to
  stop and report. Two `-j 4` suites at once break timer tests, so agents announce a suite start and the
  coordinator staggers them.
- Merged worktrees are removed right after the merge; `clean_worktrees.ps1` sweeps at the end.

## Round 1 (started 21:55)

- **V · entry skip and RISC-V leftovers** (resumed in its slice 22 worktree). Rebase onto main (J changed the same
  analyzer). Commit the 48-bit symbol-key fix with tests on its own. Then make `added` follow the settled Java
  semantics above, with a deterministic model of "finished before this entry was taken" that keeps every MIPS
  measurement J reached and is checked against the RISC-V goldens. Drop the `HashSet` order emulation unless the
  goldens require it, and if they do, say which. Then the RISC-V unrestricted flow. Every C floor must hold or
  rise. Full suite by 03:30.
- **S · shapes-mips-O0 decompile loop.** L's diagnosis: in the Call Convention ID decompile of `__udivei4` (0x31a50)
  `pushptr`/`ptrarith` and `ptrsubundo` alternate because the stack array symbol starts 4 bytes lower and grows 4
  bytes each pass. Compare `ScopeLocal` range merging and `restructure` (`varmap.cc`) with ours, fix it, gate
  shapes-mips-O0 with measured floors. Full suite by 03:30.
- **W · PowerPC 32 big-endian.** Build `funcs-ppc-O0/-O2` and `shapes-ppc-O0/-O2` with zig (`powerpc-linux-*`,
  `-g0`), generate stock goldens, add import / analysis / C tests with the measured counts as floors and pins, then
  fix the largest causes in order of functions moved. Shared-core (endianness) fixes come first. Full suite by
  04:00.

## Outage and reset window (2026-12-15 19:50 – 2026-12-16 03:50 EST)

All three agents stopped on an API outage (the network could not reach the API server) partway through Round 1. Their
worktrees kept the work: V had committed the 48-bit symbol-key fix and the RISC-V pins (6ebfc2aaa, de5b818b8); S and
W had uncommitted changes. The coordinator resumed all three at 19:50 with the slice window reset to eight working
hours. New suite deadlines: V and S 01:30, W 02:00, hard stops 30 minutes later.

## Round 1b (started 20:05)

- **X · shapes-mips-O2 analysis leftovers** (slice 22 left-over item 4): the `.debug_pubnames` pointer row and the
  frames of 0x21d94 and 0x21e98. Fix at the cause, tighten the pins. Full suite by 01:30.

## Progress

| task | merge | result |
|---|---|---|
| V | 217be7413 | The symbol index keys addresses with 48 bits of offset, so the pointer value `0x3fd0000000000000` (a `double`) aliased the `$d` symbol at 0 and `checkForPointer` typed it as a pointer. `symbol_ids_at` now finds no symbol for an offset beyond 48 bits. RISC-V C shapes-O0 45 -> 47/47, shapes-O2 42 -> 44/45; data exact on all four but one string. Suite 39,667 passed, 0 failed, 13 ignored. **Not merged:** the settled skip semantics with the unrestricted RISC-V flow (branch `port/s22-v-riscv-unrestricted`, not rebased). It makes all four data goldens exact and shapes-O2 C 45/45, but takes funcs-O2 C 14 -> 12 or 13. Stock's funcs-O0 `main` is skipped when the earlier flow finished 11 entries before it, while in funcs-O2 a gap of 9 does not skip. Both depend on the timing of 2 real threads, and no deterministic model fits both short of tuning a window to two data points. |
