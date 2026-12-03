//! Tests of the structuring algorithm (`CollapseStructure`, `LoopBody`, `TraceDAG`).
//!
//! `unittests/` has no test of `blockaction.cc`, so these are hand-built control-flow graphs whose
//! expected structure was worked out from the C++ rules. Each test names the rule it exercises.
//! A graph is a list of edges between basic blocks `B0..Bn`; the *order* in which the out edges of a
//! block are added matters, as the first is the false branch and the second the true branch.
//! The structure is shown as a string: `B3` is the copy of basic block 3, `Ls(..)` a list, `If(c,t)`
//! or `If(c,t,e)`, `IfGoto(c->B4)`, `Goto(x->B4)`, `While(c,body)`, `DoWhile(x)`, `Inf(x)`,
//! `Switch(sw;cases..)`, `Cond(op)(a,b)`.

use std::collections::HashMap;

use crate::decompiler::core::address::Address;
use crate::decompiler::core::ir::block_struct::StructureEdits;
use crate::decompiler::core::ir::{block_flags as bf, BlockId, BlockKind, FuncGraph, OpId, SwitchJump};
use crate::decompiler::core::space::SpaceId;
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::opcodes::op_code::OpCode;

use super::{CollapseStructure, FloatingEdge, LoopBody, TraceDAG};

const RAM: SpaceId = SpaceId(2);
const UNIQ: SpaceId = SpaceId(4);

/// A control-flow graph of basic blocks, structured and copied, ready to collapse.
struct S {
    fg: FuncGraph,
    /// The basic blocks, in the order they were created.
    b: Vec<BlockId>,
    /// The graph that is collapsed.
    sg: BlockId,
}

fn setup(n: usize, edges: &[(usize, usize)]) -> S {
    let mut fg = FuncGraph::new(UNIQ, 0x1000);
    let g = fg.bblocks();
    let b: Vec<BlockId> = (0..n).map(|_| fg.blocks.new_block_basic(g).unwrap()).collect();
    for &(x, y) in edges {
        fg.blocks.add_edge(g, b[x], b[y]).unwrap();
    }
    let mut roots = Vec::new();
    fg.blocks.structure_loops(g, &mut roots).unwrap();
    fg.blocks.calc_forward_dominator(g, &roots).unwrap();
    let sg = fg.blocks.alloc(BlockKind::Graph(Vec::new()));
    fg.blocks.build_copy(sg, g).unwrap();
    S { fg, b, sg }
}

impl S {
    /// The position in `b` of the basic block a copy block mirrors.
    fn orig(&self, copy: BlockId) -> usize {
        let basic = self.fg.blocks.sub_block(copy, 0).expect("a copy block");
        self.b.iter().position(|&x| x == basic).expect("a known basic block")
    }

    /// The copy block of basic block `i`.
    fn copy_of(&self, i: usize) -> BlockId {
        self.fg.blocks[self.b[i]].copy_map().expect("basic block has a copy")
    }

    /// The target of an unstructured edge, as the number of its first basic block.
    fn leaf(&self, bl: BlockId) -> usize {
        self.orig(self.fg.blocks.get_front_leaf(bl).unwrap())
    }

    fn shape(&self, bl: BlockId) -> String {
        let a = &self.fg.blocks;
        let kids: Vec<String> = a.components(bl).iter().map(|&c| self.shape(c)).collect();
        match a[bl].kind() {
            BlockKind::Copy(_) => format!("B{}", self.orig(bl)),
            BlockKind::Plain | BlockKind::Basic(_) => "?".to_string(),
            BlockKind::Graph(_) => format!("Graph({})", kids.join(",")),
            BlockKind::List(_) => format!("Ls({})", kids.join(",")),
            BlockKind::Goto { data, .. } => format!("Goto({}->B{})", kids[0], self.leaf(data.target)),
            BlockKind::MultiGoto { data, .. } => {
                let t: Vec<String> = data.gotoedges.iter().map(|&t| format!("B{}", self.leaf(t))).collect();
                format!("Multi({}->[{}])", kids[0], t.join(","))
            }
            BlockKind::Condition { data, .. } => {
                format!("Cond({})({})", data.opc.name().unwrap(), kids.join(","))
            }
            BlockKind::If { list, data } => match data.gototarget {
                Some(t) if list.len() == 1 => format!("IfGoto({}->B{})", kids[0], self.leaf(t)),
                _ => format!("If({})", kids.join(",")),
            },
            BlockKind::IfNoExit(_) => format!("IfNoExit({})", kids.join(",")),
            BlockKind::WhileDo { .. } => {
                let ov = if a.has_overflow_syntax(bl) { "!" } else { "" };
                format!("While{ov}({})", kids.join(","))
            }
            BlockKind::DoWhile(_) => format!("DoWhile({})", kids.join(",")),
            BlockKind::InfLoop(_) => format!("Inf({})", kids.join(",")),
            BlockKind::Switch { .. } => {
                format!("Switch({};{})", kids[0], kids[1..].join(","))
            }
        }
    }

    /// Collapse the whole graph and return the one remaining structure.
    fn collapse(&mut self) -> String {
        let mut cs = CollapseStructure::new(self.sg, 2);
        cs.collapse_all(&mut self.fg).unwrap();
        self.finish()
    }

    /// The structure of every remaining block (each is isolated), joined by `|`: a graph with one
    /// root collapses to one block.
    fn finish(&self) -> String {
        let roots = self.fg.blocks.components(self.sg);
        for &root in roots {
            assert_eq!(self.fg.blocks[root].size_in() + self.fg.blocks[root].size_out(), 0);
        }
        roots.iter().map(|&r| self.shape(r)).collect::<Vec<_>>().join(" | ")
    }

    /// Append an op to basic block `i`.
    fn put(&mut self, i: usize, code: OpCode, nin: usize, pc: u64) {
        let op = self.fg.ir.new_op(nin, Address::new(RAM, pc));
        self.fg.ir.op_set_opcode(op, code);
        self.fg.op_insert(op, self.b[i], None).unwrap();
    }
}

// ---------------------------------------------------------------------------------------------
// The rules, one structure at a time
// ---------------------------------------------------------------------------------------------

/// `ruleBlockProperIf`: the clause is the true branch and falls into the other branch.
#[test]
fn proper_if() {
    let mut s = setup(3, &[(0, 2), (0, 1), (1, 2)]);
    assert_eq!(s.collapse(), "Ls(If(B0,B1),B2)");
}

/// `ruleBlockProperIf` with the clause as the false branch: the condition is negated so the clause
/// is the true branch, which counts as a data-flow change (a basic block rewrites its branch).
#[test]
fn proper_if_negates_a_false_clause() {
    let mut s = setup(3, &[(0, 1), (0, 2), (1, 2)]);
    let mut cs = CollapseStructure::new(s.sg, 2);
    cs.collapse_all(&mut s.fg).unwrap();
    assert_eq!(s.finish(), "Ls(If(B0,B1),B2)");
    assert_eq!(cs.change_count(), 1);
}

/// `ruleBlockIfElse`: both clauses have the condition as only input and exit to the same block;
/// the components are condition, true clause, false clause.
#[test]
fn if_else() {
    let mut s = setup(4, &[(0, 1), (0, 2), (1, 3), (2, 3)]);
    assert_eq!(s.collapse(), "Ls(If(B0,B2,B1),B3)");
}

/// `ruleBlockIfNoExit`, applied only when nothing else applies: the clause has no way out and
/// neither has the other branch, so both go into one if with two bodies (`BlockIfNoExit`).
#[test]
fn if_no_exit() {
    let mut s = setup(3, &[(0, 1), (0, 2)]);
    let mut cs = CollapseStructure::new(s.sg, 2);
    cs.collapse_all(&mut s.fg).unwrap();
    // B1 is the false branch and has no exit, so it is made the true branch of the if
    assert_eq!(s.finish(), "IfNoExit(B0,B1,B2)");
    assert_eq!(cs.change_count(), 1);
}

/// `ruleBlockIfNoExit` when the other branch is a chain that ends without an exit too: `ruleBlockCat` has
/// joined it first, so it is the second body.
#[test]
fn if_no_exit_with_a_chain_as_second_body() {
    let mut s = setup(4, &[(0, 1), (0, 2), (2, 3)]);
    let mut cs = CollapseStructure::new(s.sg, 2);
    cs.collapse_all(&mut s.fg).unwrap();
    assert_eq!(s.finish(), "IfNoExit(B0,B1,Ls(B2,B3))");
    assert_eq!(cs.change_count(), 1);
}

/// `ruleBlockCat`: a straight chain of blocks becomes one list.
#[test]
fn cat_chain() {
    let mut s = setup(4, &[(0, 1), (1, 2), (2, 3)]);
    assert_eq!(s.collapse(), "Ls(B0,B1,B2,B3)");
}

/// `ruleBlockWhileDo`: the clause loops back to the condition, which is not complex.
#[test]
fn while_loop() {
    let mut s = setup(4, &[(0, 1), (1, 3), (1, 2), (2, 1)]);
    assert_eq!(s.collapse(), "Ls(B0,While(B1,B2),B3)");
}

/// `ruleBlockWhileDo` when the condition block is too complex to print in the `while`: the
/// overflow syntax is used and the clause must be the *false* branch of the condition.
#[test]
fn while_loop_with_a_complex_condition_uses_overflow_syntax() {
    let mut s = setup(4, &[(0, 1), (1, 3), (1, 2), (2, 1)]);
    // two statements and the branch make three: too complex
    s.put(1, OpCode::CpuiStore, 3, 0x10);
    s.put(1, OpCode::CpuiStore, 3, 0x14);
    s.put(1, OpCode::CpuiCbranch, 2, 0x18);
    let mut cs = CollapseStructure::new(s.sg, 2);
    cs.collapse_all(&mut s.fg).unwrap();
    assert_eq!(s.finish(), "Ls(B0,While!(B1,B2),B3)");
    assert_eq!(cs.change_count(), 1, "the condition was negated to make the clause the false branch");
}

/// `ruleBlockDoWhile`: the block loops back to itself on the true branch.
#[test]
fn do_while_loop() {
    let mut s = setup(3, &[(0, 1), (1, 2), (1, 1)]);
    let mut cs = CollapseStructure::new(s.sg, 2);
    cs.collapse_all(&mut s.fg).unwrap();
    assert_eq!(s.finish(), "Ls(B0,DoWhile(B1),B2)");
    assert_eq!(cs.change_count(), 0);
}

/// `ruleBlockDoWhile` with the self loop on the false branch: the condition is negated.
#[test]
fn do_while_loop_negates_a_false_loop() {
    let mut s = setup(3, &[(0, 1), (1, 1), (1, 2)]);
    let mut cs = CollapseStructure::new(s.sg, 2);
    cs.collapse_all(&mut s.fg).unwrap();
    assert_eq!(s.finish(), "Ls(B0,DoWhile(B1),B2)");
    assert_eq!(cs.change_count(), 1);
}

/// `ruleBlockInfLoop`: a block that only falls into itself.
#[test]
fn infinite_loop() {
    let mut s = setup(2, &[(0, 1), (1, 1)]);
    assert_eq!(s.collapse(), "Ls(B0,Inf(B1))");
}

/// A `while` nested in a `while`, each found by `ruleBlockWhileDo`, the inner one first. Also the
/// loop bodies: the inner loop is deeper, comes first, and its exit is the block after it, which
/// is inside the outer loop (`LoopBody::findExit` with a containing loop).
#[test]
fn nested_loops() {
    let mut s = setup(6, &[(0, 1), (1, 5), (1, 2), (2, 4), (2, 3), (3, 2), (4, 1)]);
    let mut cs = CollapseStructure::new(s.sg, 2);
    cs.collapse_all(&mut s.fg).unwrap();
    assert_eq!(s.finish(), "Ls(B0,While(B1,Ls(While(B2,B3),B4)),B5)");

    let loops: Vec<&LoopBody> = cs.loop_bodies().collect();
    assert_eq!(loops.len(), 2);
    let head = |l: &LoopBody| s.orig(l.head().unwrap());
    assert_eq!((head(loops[0]), head(loops[1])), (2, 1), "deepest loop first");
    assert_eq!((loops[0].depth(), loops[1].depth()), (1, 0));
    assert_eq!(loops[0].exit_block().map(|e| s.orig(e)), Some(4), "exit inside the containing loop");
    assert_eq!(loops[1].exit_block().map(|e| s.orig(e)), Some(5));
    let tails: Vec<usize> = loops[0].tails().iter().map(|&t| s.orig(t)).collect();
    assert_eq!(tails, vec![3]);
    assert!(loops[0].immediate_container().is_some());
    assert!(loops[1].immediate_container().is_none());
}

/// A `break` out of a loop: no rule applies at first, so `selectGoto` takes the first likely
/// edge of the innermost loop (the exit edge of the head), which becomes an if-goto
/// (`ruleBlockGoto`), and the rest collapses into a do-while. `scopeBreak` then turns the goto to
/// the loop exit into a `break`.
#[test]
fn break_out_of_a_loop_becomes_an_if_goto() {
    let mut s = setup(4, &[(0, 1), (1, 3), (1, 2), (2, 1), (2, 3)]);
    let mut cs = CollapseStructure::new(s.sg, 2);
    cs.collapse_all(&mut s.fg).unwrap();
    assert_eq!(s.finish(), "Ls(B0,DoWhile(Ls(IfGoto(B1->B3),B2)),B3)");
    assert_eq!(cs.change_count(), 2, "two negations: the if-goto's condition and the do-while's");

    let root = s.fg.blocks.graph_block(s.sg, 0);
    let ifgoto = find_kind(&s, root, |k| matches!(k, BlockKind::If { .. })).unwrap();
    assert_eq!(s.fg.blocks.if_goto_type(ifgoto), Some(bf::GOTO_GOTO));
    s.fg.blocks.scope_break(root, -1, -1);
    assert_eq!(s.fg.blocks.if_goto_type(ifgoto), Some(bf::BREAK_GOTO));
}

fn find_kind(s: &S, bl: BlockId, pred: impl Fn(&BlockKind) -> bool + Copy) -> Option<BlockId> {
    if pred(s.fg.blocks[bl].kind()) {
        return Some(bl);
    }
    s.fg.blocks.components(bl).iter().find_map(|&c| find_kind(s, c, pred))
}

/// `ruleBlockGoto`: an irreducible loop (two ways into the cycle B1-B2) gets an edge marked
/// irreducible by the loop analysis; that edge is an unstructured goto at once.
#[test]
fn irreducible_graph_needs_a_goto() {
    let mut s = setup(3, &[(0, 1), (0, 2), (1, 2), (2, 1)]);
    let shape = s.collapse();
    // the loop analysis made the edge B0 -> B2 the irreducible one: B0 becomes an if-goto, and
    // the cycle B1 <-> B2, now entered only through B1, collapses to an infinite loop
    assert_eq!(shape, "Ls(IfGoto(B0->B2),Inf(Ls(B1,B2)))");
    // `markUnstructured` labels the first leaf of the target as the destination of an
    // unstructured branch
    let root = root_of(&s);
    s.fg.blocks.mark_unstructured(root);
    assert!(s.fg.blocks[s.copy_of(2)].is_unstructured_target());
    assert!(!s.fg.blocks[s.copy_of(1)].is_unstructured_target());
}

/// `ruleBlockSwitch`: the cases only have the switch as input and all flow to the exit block.
#[test]
fn switch_with_an_exit() {
    let mut s = setup(5, &[(0, 1), (0, 2), (0, 3), (1, 4), (2, 4), (3, 4)]);
    assert_eq!(s.collapse(), "Ls(Switch(B0;B1,B2,B3),B4)");
}

/// `ruleCaseFallthru` then `ruleBlockSwitch`: case B1 falls into case B2, so its edge becomes a
/// goto, which the switch records as a chained case.
#[test]
fn switch_case_that_falls_through() {
    let mut s = setup(5, &[(0, 1), (0, 2), (0, 3), (1, 2), (2, 4), (3, 4)]);
    assert_eq!(s.collapse(), "Ls(Switch(B0;Goto(B1->B2),B2,B3),B4)");
    let sw = find_kind(&s, s.fg.blocks.graph_block(s.sg, 0), |k| matches!(k, BlockKind::Switch { .. })).unwrap();
    let data = s.fg.blocks.switch_data(sw).unwrap();
    assert_eq!(data.caseblocks.len(), 3);
    assert_eq!(data.caseblocks[0].chain, Some(1), "the goto case chains to the next case");
    assert_eq!(data.caseblocks[1].chain, None);
    assert!(data.caseblocks.iter().all(|c| c.gototype == 0));
    // the cases that are not gotos and have one exit flow to the switch exit
    assert_eq!(s.fg.blocks.is_case_exit(sw, 1), true);
}

/// `ruleBlockOr`, applied first by `collapseConditions`: `if (a || b) { B2 }`.
#[test]
fn or_condition() {
    let mut s = setup(4, &[(0, 1), (0, 2), (1, 3), (1, 2), (2, 3)]);
    assert_eq!(s.collapse(), "Ls(If(Cond(INT_OR)(B0,B1),B2),B3)");
}

/// `ruleBlockOr` finds an AND by duality: both conditions are negated and joined as an OR, and the
/// if then negates the whole condition again, which turns the operator into `BOOL_AND`. (C++ builds
/// the condition with `INT_OR`/`INT_AND` but negates to `BOOL_AND`/`BOOL_OR`: see the C2 notes.)
#[test]
fn and_condition_is_a_negated_or() {
    let mut s = setup(4, &[(0, 3), (0, 1), (1, 3), (1, 2), (2, 3)]);
    let mut cs = CollapseStructure::new(s.sg, 2);
    cs.collapse_all(&mut s.fg).unwrap();
    assert_eq!(s.finish(), "Ls(If(Cond(BOOL_AND)(B0,B1),B2),B3)");
    let root = s.fg.blocks.graph_block(s.sg, 0);
    let cond = find_kind(&s, root, |k| matches!(k, BlockKind::Condition { .. })).unwrap();
    assert_eq!(s.fg.blocks.condition_opcode(cond), Some(OpCode::CpuiBoolAnd));
}

/// `ruleBlockGoto` on a multi-way block: an unstructured edge out of a switch makes a multi-goto
/// block and the switch structure still forms around it (`newBlockMultiGoto`, `grabCaseBasic`).
#[test]
fn switch_with_an_unstructured_edge_is_a_multi_goto() {
    let mut s = setup(5, &[(0, 1), (0, 2), (0, 3), (1, 4), (2, 4), (3, 4)]);
    // B0 -> B3 is unstructured
    let (c0, ) = (s.copy_of(0),);
    s.fg.blocks.set_goto_branch(c0, 2).unwrap();
    // B3 lost its only in-edge to the goto, so it is a separate root (it still flows to B4, which
    // `clipExtraRoots` turns into a goto); the switch keeps it as a goto case
    assert_eq!(s.collapse(), "Goto(B3->B4) | Ls(Switch(Multi(B0->[B3]);B1,B2),B4)");
    let sw = s
        .fg
        .blocks
        .components(s.sg)
        .iter()
        .find_map(|&r| find_kind(&s, r, |k| matches!(k, BlockKind::Switch { .. })))
        .unwrap();
    // the goto edge is a case of the switch with the goto type
    let types: Vec<u32> = (0..s.fg.blocks.num_case_blocks(sw)).map(|i| s.fg.blocks.case_goto_type(sw, i)).collect();
    assert_eq!(types, vec![0, 0, bf::GOTO_GOTO]);
}

// ---------------------------------------------------------------------------------------------
// Switch labels (needs a jump table)
// ---------------------------------------------------------------------------------------------

/// The jump table supplied for the `BRANCHIND` op gives the switch its labels, in printing order
/// (`BlockSwitch::finalizePrinting`): the chain root takes the first label and the case it falls
/// into the same one with greater depth.
#[test]
fn switch_labels_come_from_the_jump_table() {
    let mut s = setup(5, &[(0, 1), (0, 2), (0, 3), (1, 2), (2, 4), (3, 4)]);
    s.put(0, OpCode::CpuiBranchind, 1, 0x20);
    let indirect = s.fg.blocks.last_op_of(s.b[0]).unwrap();
    // table entries: 0 -> B1 (label 7), 1 -> B2 (label 3), 2 -> B3 (label 5)
    let jump = SwitchJump {
        block_of_index: vec![s.b[1], s.b[2], s.b[3]],
        labels: vec![7, 3, 5],
        display_format: 0,
        indirect_op: Some(indirect),
    };
    let tables: HashMap<_, _> = [(indirect, jump)].into_iter().collect();
    let mut cs = CollapseStructure::new(s.sg, 2).with_jump_tables(tables);
    cs.collapse_all(&mut s.fg).unwrap();
    assert_eq!(s.finish(), "Ls(Switch(B0;Goto(B1->B2),B2,B3),B4)");
    let sw = find_kind(&s, s.fg.blocks.graph_block(s.sg, 0), |k| matches!(k, BlockKind::Switch { .. })).unwrap();
    assert_eq!(s.fg.blocks.num_case_labels(sw, 0), 1);
    assert_eq!(s.fg.blocks.case_label(sw, 0, 0), Some(7));
    assert_eq!(s.fg.blocks.case_label(sw, 1, 0), Some(3));
    assert_eq!(s.fg.blocks.switch_display_format(sw), 0);

    // finalizePrinting orders the cases: B3 (5), then the chain root B1 (7), then the case it
    // falls into, which takes the root's label with depth 1 (not its own label 3)
    s.fg.finalize_printing(root_of(&s), &mut NoEdits(arch_spaces()));
    let order: Vec<(usize, u64, i32)> = s
        .fg
        .blocks
        .switch_data(sw)
        .unwrap()
        .caseblocks
        .iter()
        .map(|c| (s.leaf(c.block), c.label, c.depth))
        .collect();
    assert_eq!(order, vec![(3, 5, 0), (1, 7, 0), (2, 7, 1)]);
}

fn root_of(s: &S) -> BlockId {
    s.fg.blocks.graph_block(s.sg, 0)
}

fn arch_spaces() -> AddrSpaceManager {
    AddrSpaceManager::new()
}

/// A [`StructureEdits`] that does nothing: for the parts of the structure code that never call it.
struct NoEdits(AddrSpaceManager);

impl StructureEdits for NoEdits {
    fn analyze_for_loops(&self) -> bool {
        false
    }
    fn spaces(&self) -> &AddrSpaceManager {
        &self.0
    }
    fn op_flip_in_place_test(&mut self, _: &FuncGraph, _: OpId, _: &mut Vec<OpId>, _: bool) -> i32 {
        2
    }
    fn op_flip_in_place_execute(&mut self, _: &mut FuncGraph, _: &[OpId]) {}
    fn op_normalize_flip(&mut self, _: &mut FuncGraph, _: OpId) {}
    fn move_respecting_cover(&mut self, _: &mut FuncGraph, _: OpId, _: OpId) -> bool {
        false
    }
}

// ---------------------------------------------------------------------------------------------
// TraceDAG
// ---------------------------------------------------------------------------------------------

/// `TraceDAG`: B0 -> {B1, B2}, B1 -> {B2, B3}, B2 -> B3 is a DAG that cannot be structured. Both B2
/// and B3 are reached by two edges. Tracing opens B0 and B1, gets stuck, and scores the three
/// stuck traces: the edge B1 -> B3 goes to a terminal block (no way out), which makes it the
/// likeliest unstructured edge (`BadEdgeScore::compareFinal`: terminal before distance and depth).
/// With it removed everything merges.
#[test]
fn trace_dag_chooses_the_edge_to_the_terminal_block() {
    let mut s = setup(4, &[(0, 1), (0, 2), (1, 2), (1, 3), (2, 3)]);
    let mut likely: Vec<FloatingEdge> = Vec::new();
    let root = s.fg.blocks.graph_block(s.sg, 0);
    {
        let mut tracer = TraceDAG::new(&mut likely);
        tracer.add_root(root);
        tracer.initialize();
        tracer.push_branches(&mut s.fg.blocks).unwrap();
    }
    let edges: Vec<(usize, usize)> = likely.iter().map(|e| (s.orig(e.top()), s.orig(e.bottom()))).collect();
    assert_eq!(edges, vec![(1, 3)]);
    // the trace restores the visit counts it used
    for &c in s.fg.blocks.components(s.sg) {
        assert_eq!(s.fg.blocks[c].visit_count(), 0);
    }
}

/// `TraceDAG` on a graph that structures cleanly finds nothing to cut.
#[test]
fn trace_dag_finds_no_goto_in_a_diamond() {
    let mut s = setup(4, &[(0, 1), (0, 2), (1, 3), (2, 3)]);
    let mut likely: Vec<FloatingEdge> = Vec::new();
    let root = s.fg.blocks.graph_block(s.sg, 0);
    let mut tracer = TraceDAG::new(&mut likely);
    tracer.add_root(root);
    tracer.initialize();
    tracer.push_branches(&mut s.fg.blocks).unwrap();
    assert!(likely.is_empty());
}

/// `TraceDAG` bounded to a loop body: the loop-exit edges are skipped (`isLoopDAGOut`) and the
/// trace goes from the head to the finish block (the tail).
#[test]
fn trace_dag_inside_a_loop_stops_at_the_tail() {
    let mut s = setup(4, &[(0, 1), (1, 3), (1, 2), (2, 1), (2, 3)]);
    let head = s.copy_of(1);
    let tail = s.copy_of(2);
    // mark the exits of the loop (B1 -> B3, B2 -> B3) as the structuring algorithm does
    let (e1, e2) = (s.fg.blocks[head].out_index_of(s.copy_of(3)).unwrap(), s.fg.blocks[tail].out_index_of(s.copy_of(3)).unwrap());
    s.fg.blocks.set_loop_exit(head, e1);
    s.fg.blocks.set_loop_exit(tail, e2);
    let mut likely: Vec<FloatingEdge> = Vec::new();
    let mut tracer = TraceDAG::new(&mut likely);
    tracer.add_root(head);
    tracer.set_finish_block(tail);
    tracer.initialize();
    tracer.push_branches(&mut s.fg.blocks).unwrap();
    assert!(likely.is_empty(), "the loop body is a straight path once the exits are ignored");
}

// ---------------------------------------------------------------------------------------------
// LoopBody and FloatingEdge
// ---------------------------------------------------------------------------------------------

/// `FloatingEdge::getCurrentEdge` follows an edge through the collapse hierarchy and gives up when
/// its end points are inside the same block.
#[test]
fn floating_edge_follows_collapsing() {
    let mut s = setup(3, &[(0, 1), (1, 2)]);
    let (c0, c1, c2) = (s.copy_of(0), s.copy_of(1), s.copy_of(2));
    let mut e01 = FloatingEdge::new(c0, c1);
    let mut e12 = FloatingEdge::new(c1, c2);
    assert_eq!(e01.get_current_edge(&s.fg.blocks, s.sg), Some((c0, 0)));
    // collapse B0 and B1 into a list
    let list = s.fg.blocks.new_block_list(s.sg, &[c0, c1]).unwrap();
    assert_eq!(e01.get_current_edge(&s.fg.blocks, s.sg), None, "both ends are now in the list");
    assert_eq!(e12.get_current_edge(&s.fg.blocks, s.sg), Some((list, 0)));
    assert_eq!((e12.top(), e12.bottom()), (list, c2));
}

/// `LoopBody` with two tails: the loop has one head, `orderTails` puts the tail with an edge to the
/// exit first, and `mergeIdenticalHeads` merged the second back edge into the first loop.
#[test]
fn loop_with_two_tails_is_merged_and_ordered() {
    // B1 is the head; B2 and B3 both loop back; only B3 can leave (to B4)
    let mut s = setup(5, &[(0, 1), (1, 2), (1, 3), (2, 1), (3, 1), (3, 4)]);
    let mut cs = CollapseStructure::new(s.sg, 2);
    cs.collapse_all(&mut s.fg).unwrap();
    let loops: Vec<&LoopBody> = cs.loop_bodies().collect();
    assert_eq!(loops.len(), 1, "one loop with a shared head");
    assert_eq!(s.orig(loops[0].head().unwrap()), 1);
    let mut tails: Vec<usize> = loops[0].tails().iter().map(|&t| s.orig(t)).collect();
    assert_eq!(tails[0], 3, "the tail with the exit edge is preferred");
    tails.sort_unstable();
    assert_eq!(tails, vec![2, 3]);
    assert_eq!(loops[0].exit_block().map(|e| s.orig(e)), Some(4));
}

/// The graph can always be finished: every block collapses even with several roots (a block
/// nothing flows into, besides the entry) — `clipExtraRoots` marks the edges crossing between the
/// disjoint parts as unstructured.
#[test]
fn an_extra_root_is_clipped_with_gotos() {
    // B0 -> B1; B2 (a second root) -> B1
    let mut s = setup(3, &[(0, 1), (2, 1)]);
    let shape = s.collapse();
    assert!(shape.contains("Goto"), "{shape}");
}
