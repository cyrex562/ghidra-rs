# Slice 8 (2026-12-03 14:10 – 22:10 EST): a broader fixture, archive types, PE residuals

**Goal.** Slice 7 left every ELF fixture identical to stock Ghidra 12.2 and PE at 486/487 of 503. But
`funcs.c` has seven user functions, so those numbers say little about general C. This slice:
- adds a second, richer original test program, with stock goldens for every pinned analysis;
- reads named types from the data-type archives, which covers the PE Windows API types;
- ports the next part of the release-Java diff;
- closes the small PE and thumb residuals.

**Reference source.** The 12.2 release source is the reference, not `orig_src` (user decision 2026-12-03).
- C++: `tools/ghidra-dist/ghidra_12.2_PUBLIC/Ghidra/Features/Decompiler/src/decompile/cpp/`
- Java: the dist's `*-src.zip`

**Process.**
- Unchanged from slices 1–7: Opus plans and reviews; one Sonnet subagent per task, in its own worktree, on
  `port/s8-<id>-<slug>`; at most 4 concurrent builds.
- Each brief states the base commit.
- Agents stop starting new work at 20:00 and run the full suite once.

## Starting point (main @ 7baa43e92)

| Fixture | Identical to stock C |
|---|---|
| ELF x86-64 O0 / O2 | 14/14 each |
| ELF x86-64 O0-g | 14/14 |
| ELF AArch64 O0 / O2 | 11/11 each |
| ELF thumb user functions | 7/7 |
| PE O0 / O2 | 486 / 487 of 503 |

Datatests 575/575. Full suite 38,813 passed.

## Round 1 (parallel)

- **G5 · a broader fixture.**
  - An original `shapes.c`: structs, unions, arrays, strings, floating point, bitfields, varargs, nested
    loops and switches, function-pointer tables, a linked list, `goto`, 64-bit arithmetic, globals.
  - Builds: ELF x86-64 O0/O2 (gcc, WSL) and PE x86-64 O0/O2, built the same way as `funcs-O*.exe`.
  - Stock goldens for functions, calls, data, frames, signatures and C.
  - Tests pinned at the measured counts, plus a triage of the differences by cause.
- **A1 · data-type archive types.**
  - `DataTypeArchiveReader` reads only function definitions today. Add typedefs, pointers, structures,
    unions and enums, so that applied signatures carry `FILE *`, `LPCRITICAL_SECTION` and `DWORD *`.
  - The PE C bucket for this is 6 functions.
- **J2 · release Java, round 2.**
  - Port the behaviour differences J1 left in loaders and binary formats, and in the program model and
    database (`RELEASE_JAVA_DIFF.tsv`, `docs/release-java-sync.md`).
- **R3 · small PE and thumb residuals.**
  - The `ImageBaseOffset32` typedef cast (`ZEXT48` against `(ulonglong)(uint)`).
  - `char *` against `longlong` in `140028b80`.
  - The enum "Some values do not have unique names" warning comment.
  - The thumb `sincosl` `(f64)` cast.

## Progress

(updated as tasks merge)
