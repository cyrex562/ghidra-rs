# Slice 9 (2026-12-03 22:00 – 2026-12-04 06:00 EST): call-site types, data typing, names

**Goal.** Close the buckets that slice 8's `shapes` fixture found (`docs/decompiler-shapes.md` "G5"), and
put the archive types from A1 to work.

**Reference source.** The 12.2 release source is the reference, not `orig_src`.

**Process.** The same as in slices 1–8. Each brief states the base commit. Agents stop starting new work
at 04:00 and run the full suite once.

## Starting point (main @ 90ac77da9)

| fixture | functions whose C is identical to stock |
|---|---|
| `funcs` ELF (all builds) | all |
| `funcs` PE O0 / O2 | 489 / 490 of 503 |
| `shapes` ELF O0 / O2 | 39 / 39 of 43 |
| `shapes` PE O0 / O2 | 517 / 505 of 532 |

Datatests 575/575; full suite 38,829 passed.

## Round 1 (parallel)

- **W1 · archive types wired in.** Find why the external prototypes for `LPCRITICAL_SECTION` and `DWORD` are not
  built, and why a complete `FILE` struct changes how the null constant is typed. Then enable
  `with_named_types` in `ApplyDataArchiveAnalyzer` for both ELF (`generic_clib`) and PE (`windows_vs12`). This
  covers G5's call-site family S1, S2 and S4 (`size_t` from `strlen`, the `malloc` cast, locals named after the
  callee's parameters), as well as W1 and P1, the `char *` parameter of `140028b80`, and `calloc`.
- **D3 · data typing of pointer tables.** Stock types the cells of `names[]` and `op_table[]` as 8-byte
  `undefined *` and prints `(&op_table)[i]`; it also differs on `pointer` against `pointer64`, on string
  lengths and on the `undefined8` cell. This is the data analysis together with the decompiler's indexing
  (S3).
- **N2 · names.**
  - `switchD_<addr>::caseD_<n>` function names at PE O2. This is the analysis first (stock names those
    functions); the C header follows.
  - S5: string labels `s_…` against `STR_…`, together with the ELF -O2 string rows.
- **X3 · loader and DWARF.**
  - Port `ExternalSymbolResolver` from the release. It is a TODO row with only a `seam_stubs.rs` placeholder.
  - Fix the thumb `sincosl` `(f64)` cast: `get_base_type` in `format/dwarf/dwarf_data_type_manager.rs`.

## Progress

| task | merge | effect |
|---|---|---|
| N2 | 9fa825994 | **Switch-case functions:** a label in a namespace renames and moves the default function at its address (`tryUpdatingDefaultFunction`), so `switchD_…::caseD_<n>` functions are named as in stock. **String labels:** taken from the data's bytes (`s_<chars>`). Shapes PE O2: 505 → 509. |
| X3 | d14b4413c | **`ExternalSymbolResolver` and its analyzer:** ported from the release, replacing the seam stub. They are inert until programs have a project domain file. **DWARF:** fixed-size floats are `float2`…`float16`, so the thumb `sincosl` output is now exactly stock's. |
| W1 | f13648fec | **Archive named types:** wired into the analysis for ELF and PE. **External functions:** external locations become functions, import slots resolve to their function, and named parameters are name-locked. **Results:** PE funcs 489/490 → 494/495; Parameter ID 544 → 568 of 571; shapes ELF 39 → 41/42; shapes PE 517/505 → 523/515 (with N2). |
| D3 | 112eb5de5 | **Data typing:** `AddressTableAnalyzer` ported, with `undefined *` table cells and unsized load-table pointers. **ELF:** `addProgramProperties`. **Returns:** bare primitives accepted in `PrimitiveExtractor`, so scalar returns get register storage. **Results:** shapes data rows exact on ELF O0/O2 and PE O0; funcs.exe defined data exact; `dispatch` prints `(&op_table)[i]`. |

## Final

| fixture | slice start | slice end |
|---|---|---|
| `funcs` ELF (x86-64, -g, AArch64, thumb) | all | all (thumb `sincosl` now exact too) |
| `funcs` PE O0 / O2 (of 503) | 489 / 490 | **494 / 495** |
| `shapes` ELF O0 / O2 (of 43) | 39 / 39 | **43 / 43** |
| `shapes` PE O0 / O2 (of 532) | 517 / 505 | **523 / 515** |
| Parameter ID signatures (`funcs` PE, of 571) | 544 | 568 |
| `shapes` defined data | 7–9 differing rows per build | exact on ELF O0/O2 and PE O0; 3 rows on PE O2 |

Datatests 575/575. Final full suite: 38,866 passed, 0 failed.

### Review items
- **X3's manifest rows:** `ExternalSymbolResolver*` is DONE in the manifest, but it never runs on the import
  path, because `ProgramDB` has no domain file or project.
- **D3's analyzer:** `AddressTableAnalyzer` deviates from the release in two places:
  - it has no `scheduleOneTimeAnalysis`;
  - it has no `mgr.codeDefined`.
- **D3's rewritten test:** D3 rewrote a `PrimitiveExtractor` test that had asserted the wrong behaviour for a bare
  `int`.
- **W1's swallowed errors:** `callee_at` swallows `apply_facts` errors. W1 recorded this as a trap; it is not
  fixed.

### Next slice
- PE: `140001d60` and `__tmainCRTStartup` need the PE loader's header structs (`IMAGE_SECTION_HEADER`, `NT_TIB`)
  in the program's type store.
- Parameter ID parameter types (P1): 3 signature rows in `funcs`, and 10 and 5 in `shapes` PE.
- `table_lookup` (shapes ELF).
- `140033600`: depends on the order threads propagate in.
- A project / domain-file pipeline, so that `ExternalSymbolResolver` runs.
