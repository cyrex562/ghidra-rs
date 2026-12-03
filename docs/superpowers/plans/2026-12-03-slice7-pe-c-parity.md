# Slice 7 (2026-12-03 07:10 – 15:10 EST): PE C parity, and the release Java

**Goal.** Close the largest buckets of C-output differences against stock Ghidra 12.2 on the PE
fixtures (262/261 of 503 identical at the start), and bring the ported Java up to the 12.2 release
where it differs from `orig_src`.

**Reference source.** `orig_src` is a pre-12.2 snapshot. The 12.2 release source is the reference
(user decision 2026-12-03: keep reading it, don't update `orig_src`): C++ at
`tools/ghidra-dist/ghidra_12.2_PUBLIC/Ghidra/Features/Decompiler/src/decompile/cpp/`, Java in the
dist's `*-src.zip`.

**Process.** As in slices 1–6: Opus plans and reviews; one Sonnet subagent per task in its own
worktree on `port/s7-<id>-<slug>`; review, merge into `main`, full suite, push. At most 4 concurrent
agent builds. Every brief states the base commit, and the agent checks `git log -1` before starting
(slice 6 lost work to worktrees cut from older commits).

## Starting point (main @ cf5a6e863)

Stock-C identical: ELF x86-64 O0/O2 14/14, O0-g 13/14, AArch64 11/11 and 10/11, thumb users 5/7,
PE O0/O2 262/261 of 503. Datatests 575/575. G3's PE buckets (at 219): variable naming/merging 191,
register return values / SSE constant folding 81, `SUB`/`CONCAT` piece extraction 73,
prototype/return type 71, stack array layout / SSE spills 47, parameter reuse 24, `_DAT_`/`_UNK_`
names 11.

## Round 1 (parallel)

- **V2 · PE variable naming and merging** (HighVariable merge, `Merge`, `ActionNameVars`,
  `ActionMergeRequired`/`ActionMergeAdjacent`/`ActionMergeCopy`/`ActionMergeType`).
- **R2 · PE return values and SSE constants** (`return in_RAX`, 16-byte constant folding,
  `ActionReturnRecovery`/output trials).
- **X2 · PE piece extraction** (`SUB`/`CONCAT`, `RulePieceStructure`, `SplitVarnode`, precision).
- **J1 · release Java** — diff the release `*-src.zip` against `orig_src` for every ported (DONE)
  class in analysis, loaders and the decompiler Java side; port behaviour differences.

## Round 2 (candidates)

- PE prototype/return types and stack array layout; AArch64 O2 / thumb read-only constant folding,
  thumb `sincosl`; program-side data-type store (`_func_int_int *`); `decodeFlowOverride`.

## Progress

(updated as tasks merge)

| task | merge | effect |
|---|---|---|
| R2 | a50b974e2 | Committed Parameter ID signatures keep the decompiler's recovered storage (custom storage, `HighFunctionDBUtil.commitParamsToDatabase`). All 81 "register return / SSE" diffs and most `SUB`/`CONCAT` ones were this. PE 262/261 → 443/443; Parameter ID 492 → 544. |
| J1 | fe3b77f81 | `scripts/release_java_diff.py` + `RELEASE_JAVA_DIFF.tsv` (308 of 5167 DONE classes differ from the release); ported ELF externals/`.cold`/segment permissions, shared-return rules, constant propagation and `SymbolicPropogator` fixes, switch-analyzer evaluator, PE page-aligned sections, DWARF table bases. Triage in `docs/release-java-sync.md`. No pin moved. |
| — | (test fix) | `local_property_file` scratch dirs start empty (reused process id met a stale dir). |
| X2 | 87d6c47fc | Unnamed base types named as `PcodeDataTypeManager` does, undefined data sent as `DataType.DEFAULT`, `UNK_`/`DAT_` dynamic names, `GHIDRA_RS_C_ONLY` triage filter. PE 443 → 465. |
| V2 | 25c7babd8 | Locked parameters/stack locals isolated from merging (`merge="false"`), switch labels refreshed after `ActionSwitchNorm`. With X2: PE **482/482**. Duplicate `dynamic_name_at` (X2 and V2) resolved to one. |

| P4 | abd676305 | Findings only. The `RCX`/`XMM0` choice for a lone parameter in 7 PE functions follows no ordering stock is consistent with: flipping the same-group trial order fixes those 7 and breaks 11, and stock's own signature and C disagree for two of them. Recorded as a residue. |
| S7-E1 | 9982316d8 | ELF goldens regenerated with the window's `DecompileOptions` (now the same as the PE ones; closes slice 6's review item), `PT_GNU_RELRO` read-only (`adjustReadOnlyMemoryRegions`), program-side named type store (typedefs, function definitions), `DWARFForm` LEB128 sizes. AArch64 O2 10 → 11/11, thumb 5 → 7/7, O0-g 13 → 14/14; the thumb DWARF name gap 47 → 0. |
| T2 | 3a70748fd | Rangemap record list in `rangemap::insert`'s splice order, equal sub-range keys newest first; unknown program type names as pointees are incomplete structs (`encodePointer`). PE 482 → 486 (O0) / 487 (O2). |

## Final (2026-12-03)

| fixture | slice start | slice end |
|---|---|---|
| ELF x86-64 O0 / O2 | 14/14, 14/14 | 14/14, 14/14 |
| ELF x86-64 O0-g (DWARF) | 13/14 | **14/14** |
| ELF AArch64 O0 / O2 | 11/11, 10/11 | 11/11, **11/11** |
| ELF thumb O0 (user functions) | 5/7 | **7/7** |
| PE O0 / O2 | 262 / 261 of 503 | **486 / 487** of 503 |
| PE Parameter ID signatures | 492 | 544 |

Datatests 575/575 throughout. Final full suite: 38,813 passed, 0 failed.

### Review items
- T2 orders equal sub-range keys in the rangemap newest-first. That is inferred from four stock functions, not
  from the library stock was built with. The unit test `range_map_equal_keys_follow_multiset_insertion` was
  changed to expect that order.
- E1's RELRO port does not split a block that extends past the range (the memory map has no `split`); such a block
  stays writable and is logged. Named code types carry no prototype yet. The type store is keyed by name only.
- R2 decides "custom storage" at prototype-build time, not at commit time, because the commit has no
  architecture. Joined (multi-register) storage is not committed.
- J1's PE zero-`VirtualSize` case uses the aligned raw size, where the release Java recurses until the stack
  overflows.
- The manifest lags the crate. `AutoAnalysisManager`, `PeLoader` and `ElfProgramBuilder` have Rust but are TODO
  rows; J1's `--rust-src` option lists 273 such rows.

### Left for a next slice
- **PE, 17/16 functions:**
  - The `RCX`/`XMM0` residue: 7 functions, possibly not portable (see P4).
  - Windows API types: `FILE *`, `LPCRITICAL_SECTION`, `DWORD *`, `calloc`. These need a data-type archive
    (`windows_vs12_64.gdt`) on the program side.
  - The `ImageBaseOffset32` typedef cast (`ZEXT48` against `(ulonglong)(uint)`).
  - `char *` against `longlong` in `140028b80`.
  - The enum-name warning header comment.
- **ELF:** the thumb `sincosl` `(f64)` cast.
- **Release Java:** the 308 differing classes not ported yet (`RELEASE_JAVA_DIFF.tsv`, `docs/release-java-sync.md`).
  `MingwRelocationAnalyzer`; `HighFunctionDBUtil`/`HighSymbol.resolveStorage` once their types are ported.

Remaining PE (21 of 503): 10/16-byte prototype types (`undefined1 (*)[10]`, `unkbyte10`), `RCX`/`XMM0`
input choice, Windows API program types (`FILE *`, `LPCRITICAL_SECTION`, `IMAGE_SECTION_HEADER`),
declaration order of same-address registers (`14001a2f0`, `14001a7d0`).
