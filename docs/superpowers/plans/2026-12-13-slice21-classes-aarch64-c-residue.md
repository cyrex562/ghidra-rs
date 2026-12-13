# Slice 21 (2026-12-13 08:55 – 16:55 EST): the classes-aarch64 C residue

**Goal.**
- After slice 20, classes-aarch64 O0 and O2 match stock 12.2 on functions, calls, data, frames and signatures.
- What is left on that fixture is C output: 8 of 210 functions differ at O0 and 7 of 53 at O2 (floors measured
  before P1 and D1, so the real counts may already be better).
- Also left from slice 20: a structure of two 16-byte `float16` typedef components realizes with no components (G1).

**Reference source.** The 12.2 release source is the reference, not `orig_src`.
- C++: `tools/ghidra-dist/ghidra_12.2_PUBLIC/Ghidra/Features/Decompiler/src/decompile/cpp/`
- Java: the dist's `*-src.zip`

**Process.** As slice 20, with these changes:
- One build at a time: 38 GB free, and a worktree's `target/` is about 30 GB. Tasks run one after another.
- The coordinator enforces the deadline: an agent still working 30 minutes after its full-suite start time is asked
  to stop and report.
- Source files are changed with the Edit tool, not rewritten by scripts (slice 20's D1).
- No measurement switches (env vars) in source, not even temporarily committed (slice 20's G1).

## Decided

- **MinGW PE goldens (user, 2026-12-13): keep the guard.** The goldens stay as they are; the six PE C tests keep
  asserting that every differing function is in that build's P1 set (stock's `ParamTrial::operator<` tie broken by
  `ParamEntry` pointer order). Our spec-order tie-break stays. No longer a review item.

## Starting point (main @ c05c0bdfc)

See slice 20's "Final" table.

## Round 1

- **C1 · classes-aarch64 C residue.** Re-measure the C floors in `decompiler_c_output.rs` (all fixtures) and
  tighten them. Then class each classes-aarch64 function whose C differs from stock (O0 and O2): P1 (stock varies
  between runs; run stock three times) or a cause on our side. Fix the causes with unit tests, tighten the floors and
  must-match lists, record the causes in `docs/decompiler-shapes.md`. Start the full suite by 12:30.

## Round 2 (started 11:05, 207 GB free: two builds)

- **D2 · DWARF types into source-file categories.** Port `DWARFImporter.moveTypesIntoSourceFolders` (types move
  from `/DWARF/_UNCATEGORIZED_` to `/DWARF/<DW_AT_decl_file>/...`), so same-named types from different headers stay
  distinct (`/DWARF/size_t` vs `/stddef.h/size_t`). Targets: the 10 `__cxa_demangle` / `parse*` functions and
  `describe` on classes-aarch64. Full suite by 14:30.
- **R1 · the `float16` realizer bug.** Reproduce with a unit test in `dwarf_data_type_realizer.rs`, find the cause
  (the realizer or `replace_at_offset` on 16-byte components), fix it.
- Thumb `45620_expFinalize` (`field_0x4` / `field_0x14` vs stock's `.hi` / `.lo`) if C1 does not cover it.

## Progress

| task | merge | result |
|---|---|---|
| C1 | 28baec351 | classes-aarch64 C exact O0 202 -> 204, O2 46 -> 48; none P1 (three stock runs byte-identical): size-0 declaration DIEs take the defined composite's length (`length_error`), `uchar` sent as metatype uint (`(char *)` cast), a bit-field on a typedef base is kept (`ZPULL`, O2 `main`). Found, not fixed: `moveTypesIntoSourceFolders` (two `size_t` typedefs; 10 functions) and `describe`'s `(string *)` cast. Two shell edits denied (heredoc, `sed -i` on its scratch file); the first resumed with the user's approval to use Edit. Floors of the other fixtures re-measured: unchanged. Full suite 39627 passed |
| R1 | 0357fee43 | `TypedefDataType` had no `clone_data_type`/`copy_data_type`, so the trait default (`EmptyDataType`) was placed and rejected, and the realizer (ignoring `replace_at_offset` errors as stock's `decodeFields` does) dropped every typedef-typed structure member; overrides per 12.2 `TypedefDataType.clone/copy`. No pin moved. Suite 39629 passed on the pre-rebase tree, which differs from the merge only by AGENTS.md and the worktree script |
| D2 | 2aa8d0118 | classes-aarch64 C exact O0 204 -> 209 of 210, O2 48 -> 52 of 53. The collapse was decompiler typedef identity, not only the missing move: every typedef went to the decompiler as `hash_name(name)`, so `/DWARF/size_t` and `/stddef.h/size_t` merged (now `hash_data_type_path(category, name)`); `struct_named` found the DWARF typedef `string` instead of the `/Demangler/std/string` structure (`describe`). Also ported `moveTypesIntoSourceFolders` (runs before function import, not after as in Java; documented). Changed the decompiler bridge without reporting first. Full suite 39639 passed |
| E1 | ed26223f5 | Diagnosis only (docs/decompiler-shapes.md); no code change, no floor moved. Not a cast bug: `castInput`/`castStandard` match 12.2, and a call gets no cast when the pointer already has the parameter's type. The stack symbol at -0x120 (`NameState NameInfo`) alternates `NameState` / `Node *` on each `ActionInferTypes` pass and is cut off by the 7-pass cap; stock ends at `NameState`, so every call casts. `RangeHint` / `gatherVarnodes` / `propagateRef` / the pass cap were compared against 12.2 without a difference; some input to the loop differs, not yet found. Next: a stock per-pass trace (debug decompiler, `TYPEPROP_DEBUG`). Merged docs-only without a suite (tree differs from 2aa8d0118 only in docs) |

## Round 3 (started 13:35)

- **E1 · `parseEncoding`** (classes-aarch64 O0 and O2, the last C difference there): stock prints
  `(char (*) [N])` casts on every `make<SpecialName, const char (&)[N], Node*&>` call argument, ours only on the first
  (`[18]`). Confirm against stock, fix, raise the floors to (210,210,210) / (53,53,53). Full suite by 15:30.

## Round 4 (started 14:56, 526 GB free)

- **E2 · Thumb O0 C residue** (435 of 440): `45620_expFinalize` (`field_0x4` / `field_0x14` vs `.hi` / `.lo`; R1's
  typedef-member fix may already cover it, so measure first) and the "Unknown calling convention" warning on the four
  `__aeabi_fix*ti` wrappers (`DWARFFunction.updateFunctionSignature`'s two-step update). Full suite by 16:10.
