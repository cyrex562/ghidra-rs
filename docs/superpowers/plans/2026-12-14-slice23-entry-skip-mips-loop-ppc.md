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
| S | e0bad28e5 | The shapes-mips-O0 loop is stock's own. An instrumented `zig c++` build of the 12.2 decompiler shows the same 7000+ `restructureVarnode` passes and the same alias offsets on `__udivei4`; stock ends it because Java kills the decompiler process at the 60 s analyzer timeout. `varmap`/`ScopeLocal`/`LoadGuard`/`ActionRestructureVarnode` match the C++ line for line. The gap was that our in-process decompile checked its timeout only after returning: `ActionControl` now carries a deadline checked before every action and rule, and `decompile_function_at` sets it. shapes-mips-O0 gated: C (501, 429, 429) with 8 must-match functions; analysis pinned (signature diffs 2..=3, since they depend on how far the 60 s decompiles get). S's own suite had 1 timer flake; the coordinator's rerun on 326e0bb0c: 39,672 passed, 0 failed, 13 ignored. |
| W + X | c373014f8 | **W, PowerPC 32 big-endian** (`powerpc-linux-musleabihf`, static, hard-float). Stock imports `EM_PPC` as `PowerPC:BE:32:e500` (first preferred load spec out of a `HashSet`). Shared fixes: the `truncate_space` size was written signed and the C++ decoder reads it unsigned, so every e500 decompile failed; parameters wider than the model's `pointermax` print as pointers; model-assigned stack parameters of dynamic-storage functions are placed in the frame. Functions, calls and frames exact on all four builds; C 740/780, 771/811, 40/56, 88/104; data exact but one O0 row. **X, shapes-mips-O2 leftovers** (cherry-picked onto W; its duplicate stack-parameter helper dropped for W's): `checkForPointer` reads the program's default pointer size, not the target space's (the 64-bit OTHER overlay holding `.debug_pubnames`), and the listing sizes unsized pointers the same way; a stack store in a `bal` delay slot is found through the next instruction. shapes-mips-O2 analysis now exact; the pointer-size fix also made the PPC `.debug_pubnames`/`.debug_pubtypes` rows match, and shapes-mips-O0 frames went 137 -> 38. Suite on the combined tip 06ecd7f6c: 39,682 passed, 0 failed, 13 ignored. |

## Final

| fixture family | start of slice | end of slice |
|---|---|---|
| RISC-V 64 | C 13/14, 14/14, 45/47, 42/45; shapes data 2 rows off each | C 13/14, 14/14, 47/47, 44/45; data exact but one O2 string |
| MIPS32 shapes-O0 | not gated (decompile never ends) | gated: C 429/501, analysis pinned (frames 38 diffs) |
| MIPS32 shapes-O2 | C 41/41, analysis 1 data row and 2 frames off | C 41/41, analysis exact |
| PowerPC 32 BE (new) | does not import | functions, calls, frames exact on all four; C 740/780, 771/811, 40/56, 88/104 |

Merged: V, S, W + X. Suite at the last merge: 39,682 passed, 0 failed, 13 ignored.

**Review items.**
- An API outage stopped all three Round 1 agents for most of the original window; the coordinator reset the window and
  resumed them (see above). No work was lost.
- The standing approval worked: V redid one denied Python write with Edit and said so. W and X wrote files with
  Python scripts that were not denied (auto mode now allows shell edits).
- Two suites overlapped once (X's and the coordinator's rerun of S); both were green.
- S's two shapes-mips-O0 tests take about 27 minutes each in a debug build, which lengthens the full suite. Its
  signature pin accepts 2..=3 because the result depends on how far a 60 s decompile gets under load: a test that
  partly measures machine speed, accepted while stock itself depends on a timeout.
- W's helper uses the default calling-convention model where X's used the function's own convention; W's was kept.
  Nothing in the fixtures distinguishes them yet.

**Worktrees kept by the slice-end sweep** (V, S, W removed by the script; X removed by hand with the script's steps,
because its commit reached main as a cherry-pick the script cannot see as merged):
- `agent-a8a64af92cfa6b121` (L, slice 22): still locked by the harness; its branch is merged.
- `agent-ab07611707b84b24e`: the empty worktree from slice 22's refused V start, locked.

**Left over, in priority order.**
1. **RISC-V entry skip.** Stock's skip of already-reached entries depends on the timing of 2 analysis threads
   (V row). `port/s22-v-riscv-unrestricted` holds the attempt. Leave the affected functions pinned unless a
   timing-free reading of the Java turns up.
2. **PowerPC C leftovers:** `FILE`/`mbstate_t` `.conflict` types (stock keeps a declaration-only `FILE` plus the full
   structure; about 25 O0 and 4 O2 functions, 6 signature rows each), 128-bit / `f128` / complex returns printing
   `void` where stock prints `u128 *` (10 signature rows, about 15 functions), qsort function-pointer types. Re-measure
   the PPC C floors on main first: they were not re-measured after X's fixes.
3. **shapes-mips-O0:** `local_30` vs `uStack_30` stack naming (frames and C), 7 extra switch-target call rows.
4. RISC-V shapes-O2 string at `010005b0` and `log_value`.
