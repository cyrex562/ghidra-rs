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

| task | merge | effect |
|---|---|---|
| G5 | cd9cc6f33 | `shapes.c`: an original 36-function program, built as ELF x86-64 and PE x86-64 at O0/O2, with stock goldens for functions, calls, data, frames, signatures and C. Functions, calls and frames match stock exactly. ELF C: 39 of 43 at each optimisation level. PE C: 514 and 502 of 532. The triage is in `docs/decompiler-shapes.md` "G5". |
| R3 | c88cb7e6c | Pointer typedefs with unsupported settings are sent as typedefs of `undefined<n>` (`encodeTypeDef`): `ImageBaseOffset32` now prints `(ulonglong)(uint)`. Enums keep the first name of a duplicate value and add the warning comment. PE 486/487 → 489/490. |
| J2 | 192efe262 | Release Java round 2: NE flags, Mach-O and COFF archive hardening, a.out symbol addresses, `PointerDataType.getAddressValue`. `RELEASE_JAVA_SYNC.tsv` adds a `sync` column to the diff. No pin moved. |
| A1 | 8caf8658a | The archive reader reads typedefs, structures, unions and enums reached from function definitions. `ApplyFunctionDataTypesCmd::with_named_types` and the decompiler descriptions are ported, but **not yet wired into `ApplyDataArchiveAnalyzer`**: wiring cost 1 function at each PE build (`fflush((FILE *)0)` regressed; the `LPCRITICAL_SECTION`/`DWORD` prototypes are still not built). |

## Final

| fixture | slice start | slice end |
|---|---|---|
| ELF x86-64 O0 / O2 / O0-g | 14/14 each | 14/14 each |
| ELF AArch64 O0 / O2 | 11/11 each | 11/11 each |
| ELF thumb user functions | 7/7 | 7/7 |
| PE `funcs` O0 / O2 | 486 / 487 of 503 | **489 / 490** |
| ELF `shapes` O0 / O2 (new) | — | 39 / 39 of 43 |
| PE `shapes` O0 / O2 (new) | — | 517 / 505 of 532 (514/502 at G5, raised by R3) |

Datatests 575/575. Final full suite (main with G5, R3, J2, A1): 38,829 passed, 0 failed.

### Review items
- A1's archive-type code is merged with no production caller. It has unit tests, and the remaining work to
  wire it in is listed in `docs/decompiler-shapes.md` "A1".
- The J2 and A1 merge commits have short messages. Their detail is in `docs/release-java-sync.md` and
  `docs/decompiler-shapes.md`.
- A1's full suite once failed 4 `default_transaction_coalescer` tests. The same tests passed in J2's run and
  in main's runs. They may be flaky under load; this has not been investigated.

### Next slice
- **Wire A1:** find out why the `LPCRITICAL_SECTION`/`DWORD` external prototypes are not built, and why a
  complete `FILE` struct changes how the null constant is typed. Then enable the archive types in the
  analyzer. This covers W1 and P1 of G5, `140028b80`'s `char *`, and `calloc`.
- **G5's ELF buckets, one family (how a callee's prototype is used at the call site):**
  - S1: `size_t` from `strlen`
  - S2: the `malloc` result cast
  - S4: locals named after the callee's parameters
  - S3: global pointer-array indexing `(&op_table)[i]`, which goes with the data rows typed `undefined *`
- **G5's PE buckets:**
  - N1: `switchD_`/`caseD_` names at O2
  - S5: string labels `s_…` against `STR_…`
- **Carried over:** the thumb `sincosl` cast (`get_base_type` in `dwarf_data_type_manager.rs`), the
  `RCX`/`XMM0` residue, and the `ExternalSymbolResolver` port.
