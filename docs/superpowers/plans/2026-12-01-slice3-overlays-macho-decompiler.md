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
- D3a merged (9156d4f5): decompiler datatypes core (`TypeFactory` arena + interning, codec).
- P1 merged (2059bcc7): PE calls/data/frames pinned. PEx64 unwind info, TEB analyzer, unsized
  `pointer`, IBO32 alignment. PE data missing 771→180 (O0); remaining = switch tables, CodeView,
  RIP-relative refs in undecoded switch cases; frames differ only by decompiler results.
- D5 merged (531b4fbe): IR ids, `Varnode`, `VarnodeBank`, `Cover`.
- D4 merged (6d63aa04): `DecompilerProgram` seam, `Architecture`, `ProgramDbDecompilerProgram`;
  seam p-code == sleigh p-code on every `.text` instruction of PE -O0 and ARM -O0.
- D6a merged (6f640f2a): `PcodeOp`, `PcodeOpBank` (intrusive op chains), `IrGraph` primitives.
- D3b merged (7a08541b): composite types, pointer-rel, bitfields, getSubType, CastStrategy.
- M2 merged (cd7a5866): Mach-O load-command markup, lazy pointers, `RelocationStore` +
  relocation bookmarks, namespaces; block-split fix. **Mach-O data exact** but the x86 -O0
  switch-table dwords.
- D7 merged (3cfd42fd): `FlowBlock`/`BlockArena`/`BlockBasic`, dominators, loops, `FuncGraph`.
- S1 merged: "ASCII Strings" analyzer (+ NGram model from the dist), `ProgramDB::get_register`,
  `AddressRange::intersects` 64-bit fix. PE `string` gap closed; ELF still exact; Mach-O exact.
- D11a merged (25277c0f): symbol `Database` (scope/symbol/entry arenas, `RangeMap`).
- D8 merged (4af34489): `ProtoModel`/`ParamList`/`ParamEntry`, all of modelrules (so D9 is
  done), `ParamActive`; cspec prototypes decoded into `Architecture`.
- D22 merged (4ba51695): `CircleRange` (all 117 testcirclerange cases), `ValueSetSolver`.
- D23 merged (8cb5a652): memstate, `Emulate`, `EmulatePcodeOp`, `EmulateFunction` + `LoadTable`
  (from jumptable.cc), `EmulateSnippet`.
- D11b merged (2f9961a1): `ScopeBacking::Program` (ScopeGhidra, explicit lazy-fill step,
  holes, namespaces), six symbol queries on `DecompilerProgram` over ProgramDB, `HighBank`
  (HighVariable core). Merge fix: the D8 test double got the six methods.

## Final (16:35 EST)

main = the D11b merge + fix, full suite green (36,899 lib, 229 + 2 + 8 ui-model, 10 doctests).

| | functions | calls | data | frames |
|---|---|---|---|---|
| x86-64 ELF ×4 | exact | exact | **exact** (overlays) | exact but `_init` `__stdcall` |
| Mach-O x86_64/arm64 ×4 (new) | exact but 1 switch | exact but 1 switch | **exact** but its table | — |
| PE ×2 | switch bodies only | switch refs only | strings closed; switch tables, CodeView, 5 unexplained | decompiler-only |

Decompiler: roadmap D1–D8 (D9 folded into D8), D11a/b, D22, D23 done (~35k lines of Rust,
~700 tests). Critical path next: D10 (FuncProto/FuncCallSpecs) → D12 (ScopeLocal, varmap) →
D13/D14 (Funcdata) → D15 (flow) → D16 (heritage) → D17/D18 (actions) → D19–D21 (rules) → D24
(jumptable) → D25 (switch analyzer).

For review:
- D5 keeps a possible upstream C++ bug in `Cover::intersect(PcodeOpSet)` (setIndex not refreshed).
- D11a tie order in `RangeMap` (newest first) may make `find_external_ref` miss an ExternRef that
  shares an address with a function symbol (D11b flagged; C++ multiset order unverified).
- D11b reported `Architecture::from_program` failing on the x86-64 gcc cspec on its pre-D8 base;
  D8's cspec decoding (tested on that cspec) replaced the failing path — not re-verified through
  D11b's ELF test, which still decodes spaces itself.
- `PackedDecode::read_space` lacks the join-space code (pre-existing `TODO(port)` in
  `program/model/pcode/packed.rs`): ARM_v45/AArch64-ilp32/golang cspec join `<pentry>`s won't decode.
- M2 changed Mach-O section blocks to include alignment padding (Java's split quirk) — derived from
  Java + goldens, not from a stock block dump.
- ELF loader does not record relocations in the new `RelocationStore` (PE, a.out, Mach-O do).
- Process notes: the disk filled twice (worktree `target/`s, ~15–25 GB each) — clear each
  worktree's target as soon as it merges; a full disk looks like a rustc crash
  (STATUS_STACK_BUFFER_OVERRUN). RAM: 4 concurrent agent builds + a suite is the limit.
