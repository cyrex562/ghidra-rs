# Slice 12 (2026-12-06 08:15 – 16:15 EST): PE typing residue, data rows, a fourth fixture

**Goal.**
- After slice 11, every ELF fixture prints C identical to stock Ghidra 12.2, `classes` included.
- PE is the residue:
  - `funcs` 496 / 497 of 503;
  - `shapes` 525 / 517 of 532;
  - `classes` 1398 / 1256 of 1467 / 1322.
- This slice:
  - closes the PE typing causes slice 11 traced;
  - closes the data rows;
  - widens coverage with a fourth original program.

**Reference source.** The 12.2 release source is the reference, not `orig_src`.
- C++: `tools/ghidra-dist/ghidra_12.2_PUBLIC/Ghidra/Features/Decompiler/src/decompile/cpp/`
- Java: the dist's `*-src.zip`

**Process.** The same as in slices 1–11: Opus plans and reviews; one Sonnet subagent per task works in its
own worktree on `port/s12-<id>-<slug>`; at most 4 concurrent builds. Each brief states the base commit.
Agents stop starting new work at 14:15, rebase onto the current main, and run the full suite once.
No agent kills processes by image name (other worktrees run the same test executables).

## Starting point (main @ 3eafbe382)

See the "Final" table of `2026-12-05-slice11-cpp-bodies-and-pe-externals.md`.

## Round 1 (parallel)

- **Y1 · the one-byte load typed as a 1-byte pointer.**
  - Stock prints `*(char *)p == 'n'`; ours prints `*p == (undefined1 *)0x6e`.
  - Affected: `14003ae30`, `140041e40`, `14003c760` (`classes` PE O0) and their O2 counterparts.
  - S2 traced it to the first `ActionInferTypes` `write_back`.
- **Y2 · typedef names in Parameter ID signatures.**
  - `LPCRITICAL_SECTION`, `PSRWLOCK`, …, in the 45 / 41 differing `classes` PE signature rows, and whatever of
    `funcs` / `shapes` PE shares the cause.
  - Candidate: `get_typedef`'s "existing type" error swallowed by `.unwrap_or(base)`.
- **Y3 · data rows.**
  - `classes` ELF (0,0,18) / (1,0,17).
  - PE (0,0,2) / (0,0,5): the `pointer` cells, which are an analyzer-order question.
- **G7 · a fourth fixture.**
  - An original C program exercising what the first three do not:
    - floating point and SSE;
    - unions, bitfields;
    - varargs;
    - structures passed and returned by value;
    - a dense switch, recursion;
    - `setjmp`/`longjmp`, function-pointer tables, 2-D arrays, `static` locals.
  - Built as ELF x86-64 O0/O2 with gcc (WSL) and PE O0/O2 with `zig cc -target x86_64-windows-gnu`.
  - Stock goldens, pinned tests, a triage by cause. Measurement only.

## Progress

| task | merge | effect |
|---|---|---|
| G7 | 100f690c4 | `features.c` (59 functions: float/SSE, by-value structs, dense and sparse switches, `setjmp`/`longjmp`, `va_list`, function-pointer tables, 2-D arrays, static locals), ELF and PE at O0/O2, stock goldens, pinned. C exact: ELF 59 / 57 of 59, PE 540 / 536 of 550. ELF O0 analysis all exact. Buckets F1–F5 in `docs/decompiler-shapes.md` "G7": F1 `.bss` cells typed by reference (`grid`), F2 `longjmp` via IAT not a call terminator, F3 `_JBTYPE *` vs `jmp_buf *`, F4 missing jump-table truncation warning, F5 MinGW XMM0/RCX Parameter ID (stock nondeterminism, as G6 C7 / G5 P1). |
| Y1 | 675afdcfb | Not in type propagation: `signature_type_of` (recovered prototype commit) built a pointer's target and an array's element with size 1, so a callee's `T **` parameter told the decompiler it pointed to a one-byte pointer, which reached the byte load (`*p == (undefined1 *)0x6e`). Targets now take the pointer's size, elements `size / count`; unit test `nested_pointers_keep_the_pointer_size`. Classes PE C 1398 → 1405 of 1467 (O0), 1256 → 1263 of 1322 (O2); funcs, shapes and features unchanged. |
| Y3 | 642f70bde | Three causes, each per the 12.2 Java: `DemangledAddressTable.isUndefinedInRange` tests `instanceof Pointer`, so a vtable's offset pointer typedef does not count as a pointer (10 + 9 ELF cells); `CreateStringCmd`'s `CLEAR_SINGLE_DATA` clears the unit and retries (`ListingStore::create_data_clearing_single`; 8 typeinfo names); `getAddressTable` treats a one-operand computed call or jump with a primary reference as a single address (`Instruction.getAddress(0)`), leaving the cell to `checkForPointer` (PE `pointer` cells). Classes data ELF (0,0,18) / (1,0,17) → (0,0,0) / (1,0,0); PE (0,0,2) / (0,0,5) → (0,0,0) / (0,0,1). Left: PE O2 `140070600` (constant-propagator thread order, as shapes `140033600`), ELF O2 `405078` (`__cxa_rethrow` GOT `pointer` cleared by ClearFlowAndRepair; stock keeps it). |
