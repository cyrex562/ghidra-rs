# Decompiler port roadmap (C++ core → `ghidra-rs/src/decompiler/core/`)

Produced 2026-12-01 (slice 3, task D0) from a survey of
`orig_src/Ghidra/Features/Decompiler/src/decompile/cpp` (238 files). First target: switch/jump-table
recovery as `DecompilerSwitchAnalyzer` uses it; then Parameter ID / Call Convention ID; then C output.

## Findings

- `ghidra-rs/src/decompiler/` today is the Java port of `ghidra.pcodeCPort` (the SLEIGH *compiler*,
  ~36k lines, `Arc<dyn AddrSpace>` spaces). Not the decompiler, and its address layer is the wrong
  shape for the decompiler hot path. Reusable: `decompiler::opcodes::OpCode` (matches C++ `opcodes.hh`).
- `DecompilerSwitchAnalyzer` runs the "decompile" style, but most tables are resolved inside flow:
  `Funcdata::stageJumpTable` (`funcdata_block.cc:509`) clones a truncated function and runs the
  "jumptable" action group. Milestone 1 = flow + heritage + the jumptable group.
- The jumptable group (`coreaction.cc:5584`) includes the "analysis" pool (116 rules/actions), so
  most of `ruleaction.cc` (11k lines) is needed.
- Reusable Rust: `program/model/pcode/{decoder,encoder,packed,ids}`, `pcode/opbehavior/*`,
  `pcode/floatformat`, `program/model/lang/{prototype_model,param_list_standard,inject_payload_*,protorules}`,
  `program/model/pcode/jump_table.rs`, `parity.rs`.
- C++ files are not in SHAPES.tsv / PORT_MANIFEST: shape decisions are recorded by hand in
  `docs/decompiler-shapes.md`.
- Portable C++ tests: `unittests/` (circlerange, funcproto, paramstore, types, multiprec, floatemu,
  marshal) and 84 `datatests/*.xml`; switch ones: switchind, switchmulti, switchloop, switchhide,
  switchreturn, ifswitch.

## Architecture

1. **Location:** `ghidra-rs/src/decompiler/core/`, beside the pcodeCPort modules. Reuse only `OpCode`.
2. **Data-access seam:** `trait DecompilerProgram: Sync` (`core/arch/program.rs`) replaces the
   `ArchitectureGhidra` callback protocol: `load_fill`, `is_readonly`; `instruction_pcode(addr)` over
   our `SleighInstructionPrototype` (reuse our sleigh — do not port `sleigh.cc`); `tracked_registers`,
   `context_value`; symbols/functions/labels/externals/namespaces (lazy caching
   `ScopeBacking::Program`); `data_type`; `pcode_inject` (PE `_chkstk` callfixups); cpool, strings,
   comments, user-op and register names; `compiler_spec_xml`/`processor_spec_xml` (encode the Java
   model as Java does, decode with fspec/modelrules). Impls: `ProgramDbDecompilerProgram`, and
   `XmlTestProgram` (ports `loadimage_xml`/`xml_arch`/`testfunction`) to run datatests without a
   ProgramDB. One `Architecture` per worker thread (rayon) replaces process pools.
3. **Address:** `SpaceId(u8)`, `Address{space, offset}` Copy; `SpaceManager{spaces: Vec<AddrSpace>}`,
   `SpaceKind` enum. Convert to `program::model::address::Address` only at the seam.
4. **IR (convention 4 GRAPH):** `Funcdata` owns `SlotMap`s of `Varnode`, `PcodeOp`, `FlowBlock`;
   VarnodeBank sorted indexes as `BTreeSet<(key, VarnodeId)>`; PcodeOpBank `BTreeMap<SeqNum, OpId>` +
   alive/dead/per-opcode lists; intrusive prev/next op lists per block; inputs
   `SmallVec<[VarnodeId;3]>`; descendants `SmallVec<OpId>`; `u32` flag consts. Transforms take
   `(&mut Funcdata, ids)`; collect ids before mutating.
5. **Datatype:** `TypeFactory{types: SlotMap<TypeId, Datatype>}` + intern map; `Datatype` = common
   fields + `DatatypeKind` enum.
6. **Actions/Rules:** `trait Rule` + `RuleBase` (P5, `dyn` justified, keeps rule batches in separate
   files); `struct Action{base, kind: ActionKind::{Group, RestartGroup, Pool(Vec<Box<dyn Rule>>), Leaf(Box<dyn ActionLeaf>)}}`;
   `ActionDatabase` builds group trees by filter instead of `clone()`.
7. **TypeOp/OpBehavior:** closed set → struct keyed by `OpCode` + `match`; folding delegates to
   `pcode::opbehavior` after a differential test against C++ semantics.

## Tasks (dependency order; ∥ = can run alongside siblings)

Project rule overrides the planner here: where a task would "stub" something not yet ported
(e.g. `stageJumpTable` in D14, LaneDivide `transform` in D21), leave the call path out and report it.

| id | content (≈ C++ lines) | after |
|---|---|---|
| D1 | address, space, translate (SpaceManager/JoinRecord) (4.6k) | — |
| D2 | pcoderaw, opbehavior adapter, float, multiprecision, crc32, globalcontext, loadimage trait (3.2k) | D1 |
| D3a | type.cc core: base/pointer/array/enum/code/spacebase, TypeFactory (3.5k) | ∥ D2 |
| D3b | composite types, partials, pointer-rel, getSubType, cast (3.3k) | D3a |
| D4 | `DecompilerProgram` seam, `Architecture`, ProgramDB impl, sleigh→RawOp, cspec/pspec ingest (3k) | D1, D2 |
| D5 | varnode, cover (3.3k) | D1, D3a |
| D6a/b | op + opbank; typeop (5k) | ∥ D5 |
| D7 | blocks core: FlowBlock/BlockGraph/BlockBasic, dominators, loops (2.5k) | D5, D6 |
| D8 | fspec I: ParamEntry/ParamList/ProtoModel decode (3.5k) | D3b |
| D9 | modelrules (2.3k) | ∥ D8 |
| D10 | fspec II: FuncProto, FuncCallSpecs, ParamActive (4k) | D8 |
| D11a/b | database/Scope; ScopeBacking::Program + HighVariable (5.9k) | D3b |
| D12 | varmap, override, dynamic (3k) | D11 |
| D13 | funcdata.cc + funcdata_varnode.cc (4.3k) | D5–D7, D10, D11 |
| D14 | funcdata_op.cc + funcdata_block.cc (2.7k) | D13 |
| D15 | flow, pcodeinject, userop subset (2.6k) | D14, D4 |
| D16 | heritage (3.2k) | D15 |
| D17 | action framework, ActionDatabase (1.5k) | ∥ D16 |
| D18 | base coreaction subset (3.5k) | D16, D17 |
| D19a–d | analysis rules in 4 disjoint batches (+ expression.cc) (≈2.3k each) | D17 |
| D20 | subflow (4.6k) | ∥ D19 |
| D21 | condexe + small actions (2.5k) | ∥ D19 |
| D22 | rangeutil (3k) | ∥ from D13 |
| D23 | emulateutil subset (1.5k) | ∥ D22 |
| D24 | jumptable.cc/.hh, stageJumpTable/recoverJumpTable (3.5k) | D18–D23 |
| D25 | driver + Java `DecompilerSwitchAnalysisCmd`/`DecompilerSwitchAnalyzer`/`SwitchAnalysisDecompileConfigurer` | D24 |

Switch parity becomes testable after D25 (PE funcs-O0/-O2, ARM funcs-thumb-O0/-O2), partial evidence
from D15 (switch-free bodies) and D24 (switch datatests). Optional `ghidra-switches.tsv` golden.
Total ≈ 75–85k C++ lines, ~30 runs; critical path ≈ 12 serial runs
(D1→D3a/b→D5→D7→D13→D14→D15→D16→D18→D24→D25).

Later: P-series (paramid, protorecovery, merge, double → signatures goldens); C-series (structuring,
printc, … → datatest C output).

## Risks

1. Unique-space collisions: our sleigh's unique offsets must stay below the decompiler's base (D4 asserts).
2. Flow-only table mode misses multistage tables: compare with goldens, add "decompile" actions as needed.
3. Constant-folding drift between Java opbehavior and C++ masking: D2 differential test.
4. Scope caching vs noreturn/callfixups corrupting flow on PE.
5. Borrow pressure in rules: collect ids first, generational ids catch use-after-destroy.
6. `ruleaction.cc` fidelity: port rules faithfully; normalisation decides table recovery.
7. No shape tooling for C++: freeze IR/Address/Type/Action/Rule APIs in D1–D7.
8. Timeouts: cooperative cancellation in the Action loop + `catch_unwind` per function.
