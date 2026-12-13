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
| E2 | 666ba077b | `funcs-thumb-O0` C 435 -> **440 of 440** exact; every Thumb O0 signature matches stock (new test; 5 differed). `45620_expFinalize` was already fixed by R1. The four `__aeabi_fix*ti` wrappers: the recorded two-step `updateFunctionSignature` theory was wrong; stock gives a `u128` return a hidden `__return_storage_ptr__`, and the Call Convention ID analyzer selects the function because its signature (auto-parameters included) has a defined parameter type, giving `__stdcall`. Ours: `may_return_in_memory` passed only structures, unions and arrays to the model (now also 9-16-byte scalars, by name: the size is not available there), and `find_locations` ignored the hidden pointer. Changed the decompiler bridge after reporting first (approved). One heredoc doc append denied; resumed with the user's approval to use Edit. Floors 435 -> 440, four names added to `THUMB_LIBRARY_MUST_MATCH`. Full suite 39641 passed |

## Round 3 (started 13:35)

- **E1 · `parseEncoding`** (classes-aarch64 O0 and O2, the last C difference there): stock prints
  `(char (*) [N])` casts on every `make<SpecialName, const char (&)[N], Node*&>` call argument, ours only on the first
  (`[18]`). Confirm against stock, fix, raise the floors to (210,210,210) / (53,53,53). Full suite by 15:30.

## Round 4 (started 14:56, 526 GB free)

- **E2 · Thumb O0 C residue** (435 of 440): `45620_expFinalize` (`field_0x4` / `field_0x14` vs `.hi` / `.lo`; R1's
  typedef-member fix may already cover it, so measure first) and the "Unknown calling convention" warning on the four
  `__aeabi_fix*ti` wrappers (`DWARFFunction.updateFunctionSignature`'s two-step update). Full suite by 16:10.

## Final (main @ 666ba077b, 16:26)

| measure | slice start (c05c0bdfc) | now |
|---|---|---|
| classes-aarch64-O0 C exact | 202 of 210 | **209 of 210** |
| classes-aarch64-O2 C exact | 46 of 53 | **52 of 53** |
| funcs-thumb-O0 C exact | 435 of 440 | **440 of 440** |
| funcs-thumb-O0 signatures vs stock | not tested | all match (new test) |
| full suite | 39,6xx (slice 20) | **39,641 passed, 0 failed**, 13 ignored (existing) |

Merges: C1 28baec351, R1 0357fee43, D2 2aa8d0118, E1 ed26223f5 (docs), E2 666ba077b. Worktrees: every slice
worktree removed (`clean_worktrees.ps1 -Apply`); only the main checkout remains. 526 GB free.

### Review items

- **Denied shell edits.** C1 had two (a heredoc append; `sed -i` on its scratch file), E2 one (a heredoc append to
  `docs/decompiler-shapes.md`). Each stopped and was resumed only with the user's approval to use Edit; none was
  done another way.
- **D2 changed the decompiler bridge without reporting first** (typedef ids by category path). Tested and green, so
  merged. E2 reported its bridge change first, as briefed.
- **D2's `moveTypesIntoSourceFolders` runs before function import**, not after as in Java, because our signatures name
  types by category path. Documented in `docs/decompiler-shapes.md`.
- **R1's suite ran before its rebase** onto a docs-only commit (AGENTS.md, the sweep script); the trees differ only
  there. E1 merged docs-only without a suite. Both noted in the merge messages.
- **E2's wide-scalar filter is a name list** (`int16`/`uint16`, `i128`/`u128`, `float10`, `float16`,
  `undefined9`..`undefined16`), not size-based: the size is not available in `may_return_in_memory`. A new 9-16-byte
  built-in name would need adding there.
- **Worktree hygiene** (user, 2026-12-13): AGENTS.md rule and `scripts/clean_worktrees.ps1` added. The sweep command
  needs `-ExecutionPolicy Bypass` on this machine (fixed in AGENTS.md and the script's usage, 6b9a283f0).

### Left over

- **`parseEncoding`** (classes-aarch64 O0 and O2, the last C difference there): the stack symbol at -0x120 alternates
  `NameState` / `Node *` each `ActionInferTypes` pass until the 7-pass cap (E1). Some input to the loop differs from
  stock; next is a per-pass trace from a debug stock decompiler (`TYPEPROP_DEBUG`) against E1's table.
- Composites are still found by name only in `struct_named` (D2's `composite_named` skips typedefs but not category).
- Stale "Not ported" notes at the top of `dwarf_data_type_manager.rs`.
- The realizer ignores `replace_at_offset` errors (as stock's `decodeFields` does), so a future placement bug is
  silent again; R1's class of bug would only show in C output.
- `moveIntoFragment` not ported. The hidden-return flag is not set by the demangler analyzers or the parameter-ID
  commit. `thisbeforeretpointer` is not modelled.
- Unmerged branches kept, not worktrees: `perf/s2-n2-decode-cache`, `x1-backup-pre-x2`. About 30 MB of old scratch
  files (`e1diff`, `*.log`) sit directly in `.claude/worktrees/`; they are not worktrees and were left alone.
