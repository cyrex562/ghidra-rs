# Slice 3 (2026-12-01, 08:30–16:30 EST): overlays, Mach-O, PE parity, decompiler groundwork

**Goal (functionality first).**
1. ELF defined data matches stock Ghidra 12.2 exactly: overlay address spaces + the OTHER-space
   overlay blocks Java's `ElfProgramBuilder` lays non-alloc sections in (section headers,
   `.symtab`, `.strtab`, `.shstrtab`, `.comment`), so `defined_data_matches_stock_ghidra_but_for_the_pinned_gaps`
   drops its overlay rows.
2. A third executable format: `MachoLoader` + `MachoProgramBuilder` import zig-built x86-64 and
   AArch64 Mach-O fixtures, and default analysis matches stock Ghidra on functions and calls
   (pinned differences only where Java needs an unported piece).
3. PE parity beyond the function list: calls, defined data and frames pinned against the
   committed goldens.
4. A decompiler port roadmap (the remaining parity gaps — switch tables, Call Convention ID,
   Decompiler Parameter ID — all need it), and its first tasks if time allows.

**Process.** As in slices 1–2: Opus plans and reviews, each task is one Sonnet subagent in its own
worktree on `port/s3-<id>-<slug>`; Opus reviews against Java, merges into `main`, runs the full
suite (`bash scripts/test_windows.sh --workspace --exclude ghidra-qt -j 8 --no-fail-fast`), pushes.
At most 3 concurrent building agents (RAM). Public APIs of DONE types may change if every call
site is fixed in the same branch. No `todo!`/`unimplemented!`/placeholder bodies, no `TODO`
comments: leave an unported Java method out and report it.

## Starting point (main @ 921023a1)

- `MemoryMapDB::reject_overlay` refuses every overlay request ("requires
  ProgramDB.createOverlaySpace, which is not ported"); `OverlayAddressSpace` exists in
  `program/model/address/overlay_address_space.rs`, plus `overlay_space_db_adapter.rs` and
  `overlay_region_supplier.rs` under `program/database/`.
- Mach-O format parsing is ported (135 DONE); `MachoLoader`, `MachoProgramBuilder`, relocation
  handlers, `MachoFunctionStartsAnalyzer` and `MachoAnalyzer` are TODO.
- PE: functions pinned (`pe_default_analysis_matches_stock_ghidra_but_for_switches_and_flow_after_no_return_calls`);
  calls/data/frames goldens committed in `ghidra-rs/tests/fixtures/pe/` but only reported.
- Decompiler: Java side 29/207 DONE; the C++ core (238 files under
  `orig_src/Ghidra/Features/Decompiler/src/decompile/cpp`) is unported apart from the SLEIGH
  compiler pieces in `ghidra-rs/src/decompiler/`.

## Wave 1 (parallel, disjoint)

- **O1 · Overlay address spaces + ELF OTHER overlays** — `ProgramDB.createOverlaySpace`,
  overlay blocks in `MemoryMapDB`, overlay addresses through the listing/data stores and the
  parity row printer (`<space>::<offset>`); ELF non-alloc sections and markup as Java lays them.
- **M1 · Mach-O loader** — `MachoLoader`, `MachoProgramBuilder` (segments/sections, symbols,
  exports, indirect symbols/stubs → externals and thunks, chained fixups/relocations as far as
  the fixtures need), X86_64/AARCH64 relocation handlers, `import_macho` in
  `ghidra-ui-model/src/program_import.rs`, zig fixtures + goldens, parity tests.
- **P1 · PE calls/data/frames parity** — pin calls, defined data and frames against the
  committed goldens; fix the non-decompiler gaps found.
- **D0 · Decompiler roadmap** (read-only planner) — dependency-ordered task list from the C++
  core to jump-table recovery (`DecompilerSwitchAnalyzer`), Rust shape decisions, sizes.

## Progress

(updated as tasks merge)

- D0 roadmap → `2026-12-01-decompiler-roadmap.md` (~30 runs to switch parity).
- D1 merged (f2db3d13): `decompiler/core` address/space/AddrSpaceManager, 95 tests.
- O1 merged (33b91160): overlay spaces (`ProgramAddressFactoryDB`), overlay blocks, ELF OTHER
  overlays + `.comment` markup → x86-64 ELF defined data **exact** on all four builds.
  Not ported: overlay persistence/rename, block delete.
- D2 merged (8d6c2043): pcoderaw, OpBehavior (C++ semantics; differential test vs the Java port),
  float.cc, multiprecision, crc32, PartMap, ContextDatabase/ContextInternal, LoadImage.
- M1 merged (e4c5106b): MachoLoader/MachoProgramBuilder, x86-64/AArch64 Mach-O relocation
  handlers, MachoFunctionStartsAnalyzer; zig fixtures `tests/fixtures/macho/` + goldens.
  Functions/calls exact on x86_64-O2, arm64-O0/-O2; x86_64-O0 exact but the `_classify` switch.
- Running: P1 (PE calls/data/frames), D3a (types), D4 (DecompilerProgram seam), M2 (Mach-O markup).
