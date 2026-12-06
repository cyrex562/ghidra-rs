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
| Y2 | 521a5d12b | Not `get_typedef`'s swallowed error (none occurs): `type_display_name` printed a typedef of a pointer or array as `<target> *`, because `TypeFactory::get_typedef` clones the target under the typedef's name; it now prints the name (`LPCRITICAL_SECTION`, `PSRWLOCK`, `PEXCEPTION_RECORD`, …). A caller's `resolve_type` now resolves a bare name the signature-named types define as a typedef (else the whole callee prototype was dropped, `FUN_140008150`). Unit test `a_typedef_of_a_pointer_is_named_by_the_typedef`. Classes PE signatures (0,0,45) / (0,0,41) → (0,0,28) / (0,0,24): the rest are stock's own run-to-run variation (P1). C 1405 → 1427 of 1467 (O0), 1263 → 1285 of 1322 (O2). funcs, shapes, features unchanged. |

## Final

| fixture | slice start | slice end |
|---|---|---|
| `funcs` ELF (all builds) | all | all |
| `funcs` PE O0 / O2 (of 503) | 496 / 497 | 496 / 497 |
| `shapes` ELF O0 / O2 (of 43) | 43 / 43 | 43 / 43 |
| `shapes` PE O0 / O2 (of 532) | 525 / 517 | 525 / 517 |
| `classes` ELF O0 / O2 C | 183 of 183 / 33 of 33 | 183 of 183 / 33 of 33 |
| `classes` PE O0 / O2 C | 1398 of 1467 / 1256 of 1322 | **1427 / 1285** |
| `classes` PE signatures (missing, extra, differ) O0 / O2 | (0,0,45) / (0,0,41) | **(0,0,28) / (0,0,24)** |
| `classes` data (missing, extra, differ) ELF O0 / O2 / PE O0 / PE O2 | (0,0,18) / (1,0,17) / (0,0,2) / (0,0,5) | **(0,0,0) / (1,0,0) / (0,0,0) / (0,0,1)** |
| `features` ELF O0 / O2 C (of 59, new) | — | 59 / 57 |
| `features` PE O0 / O2 C (of 550, new) | — | 540 / 536 |

Every merge was the exact tree its agent's green full suite ran on (each branch was based on the main it merged
into). Last: Y2 on 53421a4b5, 0 failed (run at `-j 2`; `-j 4` hit two link failures in that worktree).

### Review items
- **G7:** the classes the F1–F5 buckets name are partly inferred ("presumably"), not traced. The fixture build needs
  `TOOLS_DIR` in `/c/...` form (a `C:/...` path puts a colon in PATH).
- **Y1:** 11 O2 MUST_MATCH names were added without checking which were already exact before; the 4 other O0 gains
  are unidentified.
- **Y2:** `type_display_name` has no Java counterpart. F3 (`_JBTYPE *` vs `jmp_buf *`) is not this cause; untraced.
- **Y3:** the `getAddressTable` change has no unit test of its own (the fixtures pin it). `CreateStringCmd`'s default
  `CLEAR_SINGLE_DATA` now clears and retries for every caller, as in Java. A stale test exe held a binary open
  (LNK1104) after an agent restart; killed by PID.
- No agent killed processes by image name this slice.

### Next slice
- `classes` PE: triage the 40 / 37 C functions still differing now that the typedef, byte-load and data causes are
  closed; separate stock's P1 variation from portable causes.
- `features`: F1 (`.bss` cells typed `int` by reference), F2 (`longjmp` through the IAT as a call terminator,
  presumably `NoReturnFunctionAnalyzer`), F3 (`_JBTYPE *`), F4 (the jump-table truncation warning).
- ELF O2 `405078`: the `__cxa_rethrow` GOT `pointer` ClearFlowAndRepair clears and stock keeps.
- Breadth: a larger real-world binary, or a second architecture beyond the small AArch64/Thumb fixtures; the
  Microsoft demangler (the only path to typed `DemangledVariable`/`DemangledDataType`, K2).
- The 6 dependabot alerts on `main` (1 critical, 2 high) are unexamined.
