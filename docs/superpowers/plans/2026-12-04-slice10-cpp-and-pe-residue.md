# Slice 10 (2026-12-04 07:40 – 15:40 EST): a C++ fixture, the PE residue, manifest truth

**Goal.**
- Every ELF fixture already prints C identical to stock Ghidra 12.2. PE is at 494/495 of 503 (`funcs`) and
  523/515 of 532 (`shapes`).
- This slice:
  - widens the end-to-end coverage to C++ (vtables, RTTI, constructors, exceptions, templates, demangled names);
  - closes the PE residue that slice 9 traced;
  - brings `PORT_MANIFEST.tsv` back in line with the code.

**Reference source.** The 12.2 release source is the reference, not `orig_src`.
- C++: `tools/ghidra-dist/ghidra_12.2_PUBLIC/Ghidra/Features/Decompiler/src/decompile/cpp/`
- Java: the dist's `*-src.zip`

**Process.** The same as in slices 1–9: Opus plans and reviews; one Sonnet subagent per task works in its
own worktree on `port/s10-<id>-<slug>`; at most 4 concurrent builds. Each brief states the base commit.
Agents stop starting new work at 13:40 and run the full suite once.

## Starting point (main @ 6a9bcaa7f)

| fixture | functions whose C is identical to stock |
|---|---|
| `funcs` ELF (x86-64 O0/O2/O0-g, AArch64, thumb) | all |
| `funcs` PE O0 / O2 | 494 / 495 of 503 |
| `shapes` ELF O0 / O2 | 43 / 43 of 43 |
| `shapes` PE O0 / O2 | 523 / 515 of 532 |

Datatests 575/575. Parameter ID 568/571. Full suite 38,866 passed.

## Round 1 (parallel)

- **G6 · a C++ fixture.**
  - An original `classes.cpp` covering:
    - single and multiple inheritance with virtual methods and pure virtuals;
    - constructors and destructors;
    - a template;
    - an exception thrown and caught;
    - operator overloading, namespaces, a lambda, and `new`/`delete`.
  - Builds:
    - ELF x86-64 O0/O2 with g++ (WSL);
    - PE x86-64 O0/O2 with `zig c++ -target x86_64-windows-gnu`.
  - Stock goldens for functions, calls, data, frames, signatures and C.
  - Tests pinned at the measured counts, plus a triage of the differences by cause.
- **P5 · PE header types.**
  - Put the PE loader's header structures (`IMAGE_SECTION_HEADER`, …) and the startup code's types (`NT_TIB`)
    into the program's type store, as stock has them.
  - Functions this covers: `140001d60` and `__tmainCRTStartup` (both `funcs` and `shapes` builds), plus
    `140028df0`/`140028c10`'s `ZEXT48` cast and `140028b80`'s `char *`.
- **P1 · Parameter ID parameter types.**
  - Rows this covers: 3 signature rows in `funcs` PE, and 10 and 5 in `shapes` PE.
  - Also the `in_XMM0_Qa`/`in_RCX` locals, but only where a portable cause exists (P4's findings stand).
- **M1 · manifest truth and review debt.**
  - Audit the ~273 TODO manifest rows that have Rust against the DONE definition, and flip the ones that
    qualify.
  - Fix `callee_at`'s swallowed `apply_facts` errors.
  - Port `AddressTableAnalyzer`'s `scheduleOneTimeAnalysis` and `codeDefined`, or record why they cannot be
    ported yet.

## Progress

| task | merge | effect |
|---|---|---|
