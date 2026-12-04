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
| P1 | eb2260e95 | Findings only. All 18 differing Parameter ID rows are stock nondeterminism: `ParamTrial::operator<` compares `ParamEntry` node addresses (fspec.cc), and stock's own two runs disagree on 33 of 2100 functions. A test pins 8 cases where stock's signature and C goldens disagree. |
| P5 | 1a1576e92 | Created data resolves its named types into the program's type store (`DataUtilities.createData`); the decompiler describes program types by name; the TEB `Self` cell is constant (`markDataAsConstant`). PE funcs 494/495 → 496/497, shapes PE 523/515 → 525/517. |
| G6 | b2b9420c4 | `classes.cpp`: an original C++ program (inheritance, virtuals, ctors/dtors, a template, exceptions, operators, a lambda), built as ELF and PE at O0/O2, with stock goldens. Triage C1–C7 in `docs/decompiler-shapes.md` "G6". |
| M1 | 37d6bce90 | `MANIFEST_AUDIT.tsv` + `scripts/manifest_audit.py`: 37 rows TODO → DONE, 22 DONE → TODO (`unimplemented!` paths). `callee_at` reports `apply_facts` errors. `AddressTableAnalyzer` one-time analysis and `codeDefined`. Together with G6 this exposed a `makeTable` bug (fixed by E2). |
| E2 | 245a078e8 | `R_X86_64_64` component-offset pointers, pointer-typedefs as pointer data, `makeTable` over existing pointers and external entries, FDEs schedule disassembly as in the 12.2 release (no `.cold` functions). Classes PE data (46,0,7)/(50,0,10) → (0,0,2)/(0,0,5). |
| D1 | 5d564f381 | GNU demangler ported (analyzer, native process running the dist's `demangler_gnu_v2_41`, parser, `Demangled*` `applyTo`, `DemanglerCmd`), `__thiscall`/class namespaces in calling-convention analysis. Classes ELF O0 functions 193 → 0 differing, O2 all exact; C classes-O0 7 → 75 of 183, classes-O2 7 → 16 of 33. Six `Demangled*` rows stay TODO as partial. |
