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

(updated as tasks merge)
