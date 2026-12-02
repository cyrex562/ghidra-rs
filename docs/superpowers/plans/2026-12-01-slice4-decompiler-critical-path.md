# Slice 4 (2026-12-01 18:00 – 2026-12-02 06:30 EST, extended by the user): decompiler critical path

**Goal.** Advance the decompiler roadmap (`2026-12-01-decompiler-roadmap.md`) toward
per-function decompilation state (`Funcdata`), and close two functionality gaps flagged at the
end of slice 3.

**Process.** As in slices 1–3: Opus plans and reviews; each task is one Sonnet subagent in its
own worktree on `port/s4-<id>-<slug>`; Opus reviews against the C++/Java source, merges into
`main`, runs the full suite (`bash scripts/test_windows.sh --workspace --exclude ghidra-qt -j 6
--no-fail-fast`), pushes. At most 4 concurrent agent builds. Clear each worktree's `target/`
as soon as its branch merges (disk). Shape decisions for C++ types go in
`docs/decompiler-shapes.md` before the code. No `todo!`/`unimplemented!`/placeholder bodies, no
`TODO` comments: leave an unported method out and report it.

## Starting point (main @ d18239e1)

Decompiler core done: D1–D8 (+D9), D11a/b, D22, D23 (~63k lines in `decompiler/core`).
Not done: D6b (TypeOp), D10 (FuncProto/FuncCallSpecs/ProtoStore), D12 (ScopeLocal/varmap,
override, dynamic hash), D13–D21, D24, D25.

## Wave 1 (parallel, disjoint)

- **D10 · fspec II** — `ProtoParameter`/`ParameterBasic`/`ParameterSymbol`, `ProtoStore`
  (`ProtoStoreInternal`, `ProtoStoreSymbol`), `FuncProto`, `FuncCallSpecs` data and the parts
  that do not need `Funcdata` (`fspec.cc` second half). → `core/fspec/`.
- **D6b · TypeOp** — `typeop.hh/.cc`: one struct keyed by `OpCode` (shape like `OpBehavior`),
  `getOutputToken`/`getInputLocal`/`getInputCast`/`propagateType`, `opflags`, printing names.
  → `core/ir/` or `core/typeop.rs`.
- **D12 · varmap / override / dynamic** — `ScopeLocal` (as a `ScopeBacking` variant per the
  D11a shape), `MapState`/`RangeHint`/`AliasChecker` minus Funcdata-dependent bodies,
  `Override`, `DynamicHash`. → `core/database/`, `core/ir/`.
- **R1 · relocations + join space** — the ELF loader records relocations in `RelocationStore`
  as Java's `ElfRelocationContext` does; `PackedDecode::read_space` gains the join-space path
  (pre-existing `TODO(port)` in `program/model/pcode/packed.rs`) so ARM_v45 / AArch64-ilp32 /
  golang cspecs decode.

## Wave 2

- **D13 · Funcdata I** — `funcdata.cc` + `funcdata_varnode.cc` (after D10, D12).
- then D14 (`funcdata_op.cc`, `funcdata_block.cc`), D17 (action framework) as time allows.

## Progress

(updated as tasks merge)

- R1 merged (3334bdd4): ELF loader records relocations in `RelocationStore` (x86-64/AArch64/ARM;
  statuses + "Relocation" bookmarks as Java); `PackedDecode` join space → `VARIABLE_SPACE`,
  ARM_v45 cspec join `<pentry>` decodes. Not ported: other machines' ELF handlers, ET_REL,
  some per-machine reloc types (recorded UNSUPPORTED), spacebase special space.
- D6b merged: `TypeOp` table (one struct + match on `OpCode`), type tokens/casts/propagation for
  every opcode, IR half of cast.cc; `TypeOpContext` generic bound for what Funcdata will answer.
  Left out: `push` (C output).
- D12 merged (9f0477c6): `ScopeBacking::Local`, RangeHint/MapState/AliasChecker, Override,
  DynamicHash (C++ `uniqueHash(PcodeOp*)` clears `oplist` before scanning → always 0; kept for
  parity with the C++ decompiler, Java differs). Left for D13: annotateRawStackPtr, apply
  name/type recommendations, protooverride (FuncProto now exists), applyForceGoto & co.
- D10 merged (04640f08): ProtoParameter (view enums), ProtoStore enum, FuncProto, FuncCallSpecs
  (`CallSpecId`), fspec-space print/encode, testfuncproto.cc ported. Left for D13/D14: the
  Funcdata-dependent FuncCallSpecs methods (buildParam, deindirect, lateRestriction, …).
- DX merged (63b8c37e): `LoadImageXml`, `XmlTestProgram` (DecompilerProgram over datatest
  images + our sleigh), datatest parsing + `stringmatch`; all 84 datatests parse, 76 build an
  Architecture (MIPS ×6 blocked on a `CompilerSpec::encode` bug → F1; 2 name languages/cspecs
  absent from the 12.2 dist).
- Wave 2 started: D13 (Funcdata I), D15a (pcodeinject + userop), F1 (MIPS cspec encode,
  RangeMap tie order), P2 (PE data gaps).
- P2 merged: `PdbInfoDotNet` + CodeView markup, "Data Reference" analyzer
  (`DataOperandReferenceAnalyzer`). PE data: CodeView, extra -O2 string, 2 pointer rows and the
  constant ref closed. Still pinned: 2 size mismatches (inferred: switch-case accesses), one
  string 28 vs 29 bytes (cause unknown), switch tables.
- F1 merged: `DatatypeMatchFilter::restore_xml` restores its nested filter (MIPS cspecs; all 267
  installed cspecs but JVM/Dalvik encode); `RangeMap` equal-key order follows C++ multiset
  hinted/unhinted insert.
- D15a merged (+ fix for the DX `ModelSpaces` refactor): `PcodeInjectLibrary`/`InjectPayload`
  enum, `UserOpManage`/`UserPcodeOp` enum, cspec/pspec fixups decoded into `Architecture`,
  `DecompilerProgram::inject_pcode` (ProgramDB: template expansion over the Java-side
  `ConstructTpl`). Left: call-mechanism payloads from `<prototype>`, `<volatile>` from ProgramDB,
  SegmentOp::unify (Funcdata).
- DY merged (df6f28fe): expression.cc, union resolution (`UnionResolutionCache`,
  `UnionContext`/`BitFieldContext`, `ScoreUnionFields`, the type resolve virtuals).
- D13 merged (f903ddc9): `Funcdata` owns `FuncGraph`, `HighBank`, call-spec arena, `FuncProto`,
  local scope id, `Override`, union cache; `FuncEnv`/`FuncEnvMut` single context parameter;
  `FuncOpContext` implements TypeOp/Union/BitField contexts. funcdata.cc + funcdata_varnode.cc
  less flow/heritage/jumptable/merge-dependent methods; D10/D12 leftovers done.
- Slice extended by the user to 06:30 EST.
- L1 merged (72200f5d): call-mechanism payloads from `<prototype>`, pspec `<volatile>` and
  `<register_data>` (SleighLanguage keeps `PspecDecompilerData`), `LanedRegister`,
  `Architecture::resolve_constant` (segmented resolver).
- C1 merged: `Emit` trait (NoMarkup/Markup/PrettyPrint), `CommentDatabase`/`CommentSorter`,
  `StringManager` (load-image backed; Java `GhidraStringManager` not ported),
  `DecompilerProgram::function_comments`.
- D14 merged (5d251935): op edits/rewrites, block removal/split/splice, CloneBlockOps,
  do_live_inject, replace_volatile, unify_segment_op. Left: jumptable/heritage-dependent paths.
- D17 merged (29092653): Action/Group/RestartGroup/Pool, `Rule` (dyn), `ActionDatabase` with a
  constructor registry, universal action as data (134+5+21 rule slots), default groups,
  cancellation + catch_unwind.
- C2 merged: structured block kinds, CollapseStructure/TraceDAG/LoopBody, block-tree codec.
  Left: the 7 block Actions, ConditionalJoin, emit.
- D15b merged: `FlowInfo`, `Funcdata::follow_flow`/`truncated_flow`, call specs, fixup/callother/
  call-mechanism injection; unrecovered BRANCHIND → CALLIND + halt as C++. Datatests: x86-64
  150/150 functions flow; ARM/MIPS need XmlTestProgram injection (F2). ELF funcs-O0: blocks/edges
  equal the instruction CFG. Left: inlining, jumptable paths (D24).
- D19a/D19b merged (f1fe6df8): 84 rules registered (batch a 42, batch b 42).
- F2 merged: pseudo-instructions carry the program (no panic on undisassembled calls);
  shared inject expansion, `XmlTestProgram::inject_pcode` → datatest flow 180/180 functions.
- D16 merged: heritage (SSA) — all of heritage.cc; SSA well-formed on all 150 x86-64 datatest
  functions after flow. Merge fix: one `abort_spacebase_relative` (D16 + D19b both ported it).
  Not ported: PreferSplitManager (no `<prefersplit>` decoding; records always empty).
- Test fix: store tests start from a fresh temp dir (stale pid-named dirs broke 7 tests).
- D19c (19 rules incl. RulePtrArith/AddTreeState, RuleDivOpt), D19d (27 rules, end of
  ruleaction.cc) merged; D20 merged (TransformManager, SubvariableFlow, SplitFlow, SubfloatFlow,
  LaneDivide, SplitDatatype). Full suite 37,965 lib green.
- D19e merged: the 12 subflow rules; one `LanedRegister`; split rules register proto-partial
  roots on Funcdata.
- D18 merged (331bbdfa): core actions (start/stop, heritage, deadcode, stack-ptr flow,
  func link, default params, branch actions, …) + `run_root` driver with
  `derive_action_allow_missing`. **The decompiler runs end to end**: jumptable and decompile
  roots complete on all 150 x86-64 datatest functions and the 14 ELF funcs-O0 functions.
  Left: param/return recovery (D18b), type/merge/naming/structure actions (D18d), small ones (D18c).
- DM merged: `Merge` (required/adjacent/speculative merges, copy trims, covers); covers verify on
  all 150 x86-64 datatest functions. Merge fix: one `register/take_proto_partial_roots`.
- D24a merged: jump tables (JumpModel enum, JumpBasic/Basic2/Override/Assisted, JumpTable,
  recovery during flow, encode/decode); a hand-written x86-64 switch recovers end to end.
  C++ switch datatests: 0/6 with stand-in actions — D24b reruns them with D18's real actions.
  Merge fixes: one `<funcptr>` decode; ui-model `FlowCx::jump_root`.
- D18c merged: RuleEarlyRemoval/SelectCse/IndirectCollapse (batch f), ActionRestrictLocal,
  Segmentize, LaneDivide (now live: Funcdata gets the arch's laned registers),
  DynamicMapping/DynamicSymbols, ConstantPtr, ConditionalConst, ConditionalExecution (D21).
  The standard database now registers rule batches a–f; both roots still complete 150/150.
- D18b merged: parameter/return recovery — the FuncCallSpecs trial/commit methods and
  ActionActiveParam/ActiveReturn/ReturnRecovery/ParamDouble/PrototypeTypes/InputPrototype/
  UnjustifiedParams/LikelyTrash/Deindirect/PrototypeWarnings. **First Decompiler Parameter ID
  evidence**: new golden `tests/fixtures/elf/funcs-O0.ghidra-decompiler.tsv` (stock 12.2
  decompiler signatures, `scripts/fixtures/gen_decompiler_golden.sh`); ELF funcs-O0 matches on
  param count + return on 13/14 (only `_init`, whose signature Ghidra locks from analysis);
  PE funcs-O0.exe vs its ANALYSIS signatures: param count 109/120, return 120/120. Storage
  size differs (RDI vs EDI:4) until the input-narrowing paths run. Left: ActionReturnSplit
  (structured blocks), the SplitVarnode branch of ActionParamDouble (double.cc). D13 bug fixed:
  `check_call_double_use` on a RETURN.
- D18d merged: ActionInferTypes, SetCasts, marking/naming, all merge actions, structuring
  (BlockStructure/FinalStructure/ReturnSplit/NodeJoin/PreferComplement/StructureTransform),
  ConditionalJoin. Decompile root: all 150 x86-64 datatest functions collapse to one structured
  block with verified covers; ELF functions get Ghidra-style variable names/types. Merge fix:
  one ActionDynamicSymbols (D18c + D18d).
- D24b merged: **switch recovery works.** ActionSwitchNorm, RuleSwitchSingle, the jumptable root
  run during flow (multistage tables via restart), `readonlypropagate`. C++ switch datatests 6/6.
  Real binaries, recovered case destinations vs stock Ghidra's COMPUTED_JUMP goldens: PE O0 35/35,
  PE O2 34/34, ELF thumb-O0 33/33, Mach-O x86_64-O0 `_classify` 1/1 — every recovered table exact.

## Final (06:00 EST)

main = the D24b merge, full suite green (38,165 lib, 231 + 2 + 2 + 8 + 6 ui-model, 10 doctests).

Decompiler roadmap status: D1–D24 all ported (D9 in D8, D21 in D18c), plus DX (datatest harness),
DY (expressions/unions), DM (merge), C1 (emit/comments/strings), C2 (structured blocks). The
decompiler runs end to end (flow → heritage → rules → param recovery → types → merge →
structuring) on real ELF/PE/ARM/Mach-O code; switch tables and parameter counts match stock
Ghidra on the fixtures.

Next (slice 5):
1. **D25 — wire the decompiler into analysis**: `DecompilerSwitchAnalyzer` (switch tables during
   auto-analysis → closes the pinned PE/ARM/Mach-O switch gaps in `program_import.rs`),
   Decompiler Parameter ID / Call Convention ID analyzers (signatures goldens).
2. C output: PrintLanguage/PrintC over C1's Emit + C2's structure → datatest `stringmatch` C output.
3. Remaining pieces: double.cc (SplitVarnode/RuleDouble*), bitfield/string rules, RuleTransformCpool
   (constant pool), RuleOrPredicate, PreferSplitManager, inlining, input-size narrowing (RDI vs
   EDI:4), Architecture options as real fields (readonlypropagate front-end, infer_pointers,
   max_implied_ref, alias_block_level, TypeOpTable owned by Architecture).

For review:
- Kept C++ quirks: DynamicHash `uniqueHash(PcodeOp*)` always 0; RuleAndCommute's logical `&&`;
  RuleSignForm2 returns 0 after a change; others listed per section in `docs/decompiler-shapes.md`.
- Deviations from C++ (UB/null derefs → errors) are listed per section in the shapes doc.
- Several merge-time duplicates were collapsed (abort_spacebase_relative, proto-partial roots,
  funcptr_align decode, ActionDynamicSymbols) — each kept the more complete/faithful copy.
- Store tests now start from a fresh temp dir (stale pid-named dirs had broken 7 tests).
- Process: the paging file ran out once under 4 agent builds + a suite (os error 1455); -j 4
  suites while agents build.
