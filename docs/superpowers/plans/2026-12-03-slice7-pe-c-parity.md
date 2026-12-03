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

Round 2 started: E1 (ELF AArch64 O2 / thumb residuals), P4 (PE `RCX`/`XMM0` single-parameter choice;
its switch-label half was already done by V2).

Remaining PE (21 of 503): 10/16-byte prototype types (`undefined1 (*)[10]`, `unkbyte10`), `RCX`/`XMM0`
input choice, Windows API program types (`FILE *`, `LPCRITICAL_SECTION`, `IMAGE_SECTION_HEADER`),
declaration order of same-address registers (`14001a2f0`, `14001a7d0`).
