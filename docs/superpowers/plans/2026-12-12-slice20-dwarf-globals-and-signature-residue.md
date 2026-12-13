# Slice 20 (2026-12-12 10:01 – 18:01 EST): DWARF global variables and the signature residue

**Goal.**
- After slice 19:
  - every x86 fixture, the Mach-O builds, AArch64 `funcs` / `shapes` / `features` and Thumb O2 print every
    function as stock 12.2 does;
  - `funcs-thumb-O0` matches 435 of 440;
  - AArch64 `classes` matches 194 / 210 (O0) and 41 / 53 (O2), with 25 / 1 signature differences.
- The largest `classes` bucket left is DWARF global variables: not imported, so 91 missing, 15 extra and 472
  differing data rows at O0, and C differences such as `__cxa_unexpected_handler` and `_vptr_exception`.
- The 25 signature rows are `intptr_t` printed as `long` (10), the `__return_storage_ptr__` auto-parameter missing
  from prototype strings (13), and a `void` return on six `to_string` / `to_wstring`.

**Reference source.** The 12.2 release source is the reference, not `orig_src`.
- C++: `tools/ghidra-dist/ghidra_12.2_PUBLIC/Ghidra/Features/Decompiler/src/decompile/cpp/`
- Java: the dist's `*-src.zip`

**Process.** The same as in slices 1–19:
- Opus plans and reviews.
- One Sonnet subagent per task works in its own worktree on `port/s20-<id>-<slug>`.
- At most 2 concurrent builds (63 GB free; a worktree's `target/` is about 30 GB). Check `df` first.
- Each brief states the base commit (8ec7f4ef4 plus this plan's commit).
- Agents commit as they go and stop starting new work at 16:00. Then they rebase onto the current main, re-measure
  the pins, keep the worktree free of untracked files, and run the full suite once.
- Agents read the time with `powershell -NoProfile -Command Get-Date`. No agent kills processes by image name; kill
  by PID only.
- Pins are only ever tightened. A timing test that fails under load is reported, not changed.
- Each cause is confirmed against stock (a stock headless run, its dumps, or the 12.2 source) before it is fixed.
- Each task reports a cause it finds outside its named area to the coordinator before fixing it (slice 19's N1 and
  S2 fixed the same thunk cause in parallel).
- Before a leftover becomes a task it is checked against the pins (slice 19's S1 started from a stale note).

## Starting point (main @ 8ec7f4ef4)

See slice 19's "Final" table.

## Round 1 (parallel)

- **G1 · DWARF global variables.**
  - Port the DWARF importer's global-variable path (`DWARFFunctionImporter` / `DWARFVariable` handling of
    `DW_TAG_variable` at file and namespace scope, `outputGlobal`: data with its type, its symbol in the DWARF
    namespace) as the 12.2 Java does.
  - Measure `classes-aarch64` data rows and C, and Thumb `45620_expFinalize` (`exp2_tab`), before and after; tighten
    the pins. Every other fixture's pins must hold (DWARF globals exist in the x86 ELF fixtures too).
  - Area: the DWARF variable / global import path and the data it creates.
- **P1 · Signature residue on `classes-aarch64`.**
  - The `__return_storage_ptr__` auto-parameter in prototype strings (`FunctionStore::prototype_string`; Java
    `FunctionDB.getPrototypeString` / `getSignature` include auto-parameters).
  - `intptr_t` / `uintptr_t` printed as `long`: find where the typedef is lost (DWARF typedef import, the
    signature, or the comparison).
  - The `void` return on six `to_string` / `to_wstring` of float, double and long double.
  - Tighten `signature_diff`. Area: function signatures and prototype strings; tell the coordinator before changing
    DWARF type import, which G1 is near.

## Progress

| task | merge | result |
|---|---|---|
| P1 | f41abc3f1 | classes-aarch64 signature diffs O0 25 -> 0, O2 1 -> 0: base DIE re-cached as the builtin when a same-named typedef (intptr_t, uintptr_t, intN_t, wchar_t) converts; `__return_storage_ptr__` first auto-parameter in the prototype string; STORAGE-mode hidden return committed `void`; full suite 39614 passed |
| G1 | d0609fabd | DWARF global variables imported (outputGlobal, readGlobalVariable, data type realizer, ptr_to_member offset typedefs): classes-aarch64 data diffs O0 91/15/472 -> 1/0/0, O2 24/18/378 -> 1/0/1; features/shapes aarch64-O0 0/0/2 -> 0/0/1; C exact O0 194 -> 202, O2 41 -> 46; full suite 39620 passed |
| D1 | 87ae323cd | ELF header DATA/IMPORTED references (phdr `p_vaddr`, shdr `sh_addr`, `e_entry`, `e_phoff`, `e_shoff`) as `ElfProgramBuilder` adds them, so the operand-reference analyzer makes the segment-start `pointer` and the first `.debug_str` string: classes-aarch64 data diffs O0 1/0/0 -> 0/0/0, O2 1/0/1 -> 0/0/0; features/shapes aarch64-O0 0/0/1 -> 0/0/0; full suite 39624 passed |

## Round 2 (started 14:10)

One worktree (disk: 46 GB free, one build fits).

- **D1: data residue on the AArch64 fixtures.** The data rows G1 left, all already pinned:
  `pointer` (stock) vs `undefined *` (ours) at classes-aarch64-O2 `0105c230`, features-aarch64-O0
  `01023330` and shapes-aarch64-O0 `010220a0` (present with the global import off, so not G1);
  and the `string` stock defines at `.debug_str::00000000` (classes O0 and O2) that we do not.
  Find each cause in the 12.2 source, fix it in the area it belongs to, tighten the pins. Start
  the full suite by 16:00; if a cause is not found by then, report the findings and change nothing.

  First run (14:10) found the cause but stopped: the permission classifier blocked its Python
  heredoc rewrite of `markup.rs`/`symbols.rs`. Surfaced to the user, who approved a rerun with the
  Edit tool ("Yes, run D1", 14:20); the rerun merged at 01:27 on 2026-12-13, past the window.

## Final

| | start (main @ 8ec7f4ef4) | end (main @ 87ae323cd) |
|---|---|---|
| classes-aarch64-O0 signature_diff | (0,0,25) | (0,0,0) |
| classes-aarch64-O2 signature_diff | (0,0,1) | (0,0,0) |
| classes-aarch64-O0 data_diff | (91,15,472) | (0,0,0) |
| classes-aarch64-O2 data_diff | (24,18,378) | (0,0,0) |
| features/shapes aarch64-O0 data_diff | (0,0,2) | (0,0,0) |
| classes C exact (O0 / O2) | 194 / 41 | 202 / 46 |
| full suite | 39611 passed | 39624 passed |

classes-aarch64 O0 and O2 now match stock on functions, calls, data, frames and signatures; what
is left there is C output (8 of 210 at O0, 7 of 53 at O2).

### Review items

- MinGW PE goldens: still the user's decision (carried from slice 19).
- G1 handed back unfinished claiming it was told to deliver; resumed. It also carried a `G1_OFF`
  env switch that was removed before merge. Agents should not add measurement switches to source.
- D1's first run reported the wrong time (15:00 at 14:15) and its blocked edit was surfaced to the
  user, not retried another way. Its worktree was auto-cleaned; nothing was lost.
- D1's rerun ran far past its 16:45 deadline (merged 01:27). Deadlines need to be enforced by the
  coordinator, not only stated in the brief.
- N1's decompiler route for the hidden return (slice 19) and P1's per-signature decompiler
  architecture for the hidden-return probe: correct, could be cached if import time matters.
- C2's first-definition-wins for structures, enums and function definitions (slice 19).
- The guessed cause for the `__aeabi_fix*ti` warning (slice 19).

### Left over / next slice

- Realizer bug: a structure of two 16-byte `float16` typedef components realizes with no
  components (G1 found it, dropped the speculative test uncommitted). Needs its own task with a test.
- C output residue on classes-aarch64 (8 at O0, 7 at O2) and Thumb `45620_expFinalize`
  (`field_0x4`/`field_0x14` vs stock `.hi`/`.lo`).
- `moveIntoFragment` not ported.
- Hidden-return flag not set by the demangler analyzers or parameter-ID commit;
  `thisbeforeretpointer` (Windows x86) not modelled.
- C floors in `decompiler_c_output.rs` were not re-measured after P1 and D1; re-measure and tighten.
