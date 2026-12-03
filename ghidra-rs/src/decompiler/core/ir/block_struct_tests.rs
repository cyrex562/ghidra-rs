//! Tests of the structured block kinds (`block.cc`: `BlockGoto`, `BlockList`, `BlockCondition`,
//! `BlockIf`, ... and the `newBlock*` factories), their virtual methods, and the marshalling of
//! block trees.
//!
//! `unittests/` has no block test, so the graphs are built by hand and the expected values were
//! worked out from the C++.

use crate::decompiler::core::address::Address;
use crate::decompiler::core::space::{space_flags as sfl, AddrSpace, SpaceId};
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::opcodes::op_code::OpCode;
use crate::program::model::pcode::packed::{PackedDecode, PackedEncode};

use super::block_struct::StructureEdits;
use super::*;

const RAM: SpaceId = SpaceId(2);
const REG: SpaceId = SpaceId(3);
const UNIQ: SpaceId = SpaceId(4);
const IOP: SpaceId = SpaceId(5);

fn arch() -> AddrSpaceManager {
    let mut m = AddrSpaceManager::new();
    m.insert_space(AddrSpace::constant()).unwrap();
    m.insert_space(AddrSpace::other()).unwrap();
    m.insert_space(AddrSpace::processor("ram", false, 8, 1, RAM, sfl::HAS_PHYSICAL, 1, 1)).unwrap();
    m.insert_space(AddrSpace::processor("register", false, 4, 1, REG, sfl::HAS_PHYSICAL, 0, 0))
        .unwrap();
    m.insert_space(AddrSpace::unique(UNIQ, false, 0)).unwrap();
    m.insert_space(AddrSpace::iop(IOP)).unwrap();
    m.set_default_code_space(RAM).unwrap();
    m.set_default_data_space(RAM).unwrap();
    m
}

/// A function graph with `n` basic blocks in `bblocks`, joined by `edges` (the first out edge of a
/// block is its false branch), structured, and mirrored by copy blocks in the graph `sg`.
struct F {
    f: FuncGraph,
    b: Vec<BlockId>,
    sg: BlockId,
}

fn func(n: usize, edges: &[(usize, usize)]) -> F {
    let mut f = FuncGraph::new(UNIQ, 0x1000);
    let g = f.bblocks();
    let b: Vec<BlockId> = (0..n).map(|_| f.blocks.new_block_basic(g).unwrap()).collect();
    for &(x, y) in edges {
        f.blocks.add_edge(g, b[x], b[y]).unwrap();
    }
    let mut roots = Vec::new();
    f.blocks.structure_loops(g, &mut roots).unwrap();
    f.blocks.calc_forward_dominator(g, &roots).unwrap();
    let sg = f.blocks.alloc(BlockKind::Graph(Vec::new()));
    f.blocks.build_copy(sg, g).unwrap();
    F { f, b, sg }
}

impl F {
    fn copy(&self, i: usize) -> BlockId {
        self.f.blocks[self.b[i]].copy_map().unwrap()
    }
    fn put(&mut self, i: usize, code: OpCode, nin: usize, pc: u64) -> OpId {
        let op = self.f.ir.new_op(nin, Address::new(RAM, pc));
        self.f.ir.op_set_opcode(op, code);
        self.f.op_insert(op, self.b[i], None).unwrap();
        op
    }
    fn outs(&self, bl: BlockId) -> Vec<BlockId> {
        self.f.blocks[bl].out_edges().iter().map(|e| e.point).collect()
    }
}

/// A [`StructureEdits`] whose `opFlipInPlaceTest` always succeeds and records what it was asked.
struct Edits {
    spaces: AddrSpaceManager,
    result: i32,
    tested: Vec<OpId>,
    executed: Vec<OpId>,
    normalized: Vec<OpId>,
}

impl Edits {
    fn new(result: i32) -> Edits {
        Edits { spaces: arch(), result, tested: Vec::new(), executed: Vec::new(), normalized: Vec::new() }
    }
}

impl StructureEdits for Edits {
    fn analyze_for_loops(&self) -> bool {
        false
    }
    fn spaces(&self) -> &AddrSpaceManager {
        &self.spaces
    }
    fn op_flip_in_place_test(&mut self, _: &FuncGraph, cbranch: OpId, fliplist: &mut Vec<OpId>, _: bool) -> i32 {
        self.tested.push(cbranch);
        if self.result == 0 {
            fliplist.push(cbranch);
        }
        self.result
    }
    fn op_flip_in_place_execute(&mut self, _: &mut FuncGraph, fliplist: &[OpId]) {
        self.executed.extend_from_slice(fliplist);
    }
    fn op_normalize_flip(&mut self, _: &mut FuncGraph, cbranch: OpId) {
        self.normalized.push(cbranch);
    }
    fn move_respecting_cover(&mut self, _: &mut FuncGraph, _: OpId, _: OpId) -> bool {
        false
    }
}

// ---------------------------------------------------------------------------------------------
// The kinds as graphs
// ---------------------------------------------------------------------------------------------

/// Every structured kind is a `BlockGraph`: it has a component list, the components name it as
/// their parent, and `getType` tells the kind.
#[test]
fn every_structured_kind_holds_components() {
    let mut a = BlockArena::new();
    let g = a.alloc(BlockKind::Graph(Vec::new()));
    let kinds = [
        (BlockKind::List(Vec::new()), BlockType::List),
        (BlockKind::DoWhile(Vec::new()), BlockType::DoWhile),
        (BlockKind::InfLoop(Vec::new()), BlockType::InfLoop),
        (BlockKind::WhileDo { list: Vec::new(), data: WhileDoData::default() }, BlockType::WhileDo),
        (BlockKind::Switch { list: Vec::new(), data: Box::default() }, BlockType::Switch),
        (BlockKind::MultiGoto { list: Vec::new(), data: MultiGotoData::default() }, BlockType::MultiGoto),
        (
            BlockKind::Condition { list: Vec::new(), data: ConditionData { opc: OpCode::CpuiBoolAnd } },
            BlockType::Condition,
        ),
        (BlockKind::If { list: Vec::new(), data: IfData { gototype: 1, gototarget: None } }, BlockType::If),
    ];
    for (kind, ty) in kinds {
        let k = a.alloc(kind);
        let c = a.alloc(BlockKind::Plain);
        a.add_block(k, c).unwrap();
        a.add_block(g, k).unwrap();
        assert_eq!(a[k].block_type(), ty);
        assert_eq!(a.components(k), &[c]);
        assert_eq!(a[c].parent(), Some(k));
        assert_eq!(a.sub_block(k, 0), Some(c));
    }
    // freeing the root frees every level
    a.clear(g);
    assert_eq!(a.len(), 1);
}

/// `newBlockGoto`: the block's only out edge is the goto; it is not an edge of the new block.
#[test]
fn goto_block_takes_its_edge_out_of_the_graph() {
    let mut x = func(3, &[(0, 1), (1, 2)]);
    let (c0, c1, c2) = (x.copy(0), x.copy(1), x.copy(2));
    let gb = x.f.blocks.new_block_goto(x.sg, c1).unwrap();
    assert_eq!(x.f.blocks.goto_target(gb), Some(c2));
    assert_eq!(x.f.blocks.goto_type(gb), Some(bf::GOTO_GOTO));
    assert_eq!(x.f.blocks.components(gb), &[c1]);
    assert_eq!(x.f.blocks[gb].size_out(), 0, "the goto edge was removed");
    assert_eq!(x.f.blocks[c2].size_in(), 0);
    assert_eq!(x.f.blocks[c0].out_block(0), gb, "edges into the block now enter the goto block");
    assert_eq!(x.f.blocks.get_exit_leaf(gb), Some(c1));
    // nextFlowAfter: flow goes to the target of the goto
    assert_eq!(x.f.blocks.next_flow_after(gb, c1), Some(c2));
    // a goto to the loop exit becomes a break
    let target_index = x.f.blocks[c2].index();
    x.f.blocks.scope_break(gb, -1, target_index);
    assert_eq!(x.f.blocks.goto_type(gb), Some(bf::BREAK_GOTO));
}

/// `newBlockIfGoto` needs the true branch to be the unstructured edge and removes only that one.
#[test]
fn if_goto_block() {
    let mut x = func(3, &[(0, 1), (0, 2), (1, 2)]);
    let (c0, c1, c2) = (x.copy(0), x.copy(1), x.copy(2));
    assert!(x.f.blocks.new_block_if_goto(x.sg, c0).is_err(), "true branch must be a goto");
    x.f.blocks.set_goto_branch(c0, 1).unwrap();
    let ib = x.f.blocks.new_block_if_goto(x.sg, c0).unwrap();
    assert_eq!(x.f.blocks.if_goto_target(ib), Some(c2));
    assert_eq!(x.f.blocks.components(ib).len(), 1);
    assert_eq!(x.outs(ib), vec![c1], "only the fall-through edge is left");
    assert_eq!(x.f.blocks.get_exit_leaf(ib), Some(c0), "an if-goto has an exit leaf");
    assert_eq!(x.f.blocks.last_op_of(ib), None);
    // flow does not know where it goes from the condition, and not at all from the goto
    assert_eq!(x.f.blocks.next_flow_after(ib, c0), None);
}

/// `newBlockIf`, `newBlockIfElse`: component order and the one out edge.
#[test]
fn if_and_if_else_blocks() {
    let mut x = func(4, &[(0, 1), (0, 2), (1, 3), (2, 3)]);
    let (c0, c1, c2, c3) = (x.copy(0), x.copy(1), x.copy(2), x.copy(3));
    let ib = x.f.blocks.new_block_if_else(x.sg, c0, c1, c2).unwrap();
    assert_eq!(x.f.blocks.components(ib), &[c0, c1, c2]);
    assert_eq!(x.outs(ib), vec![c3]);
    assert_eq!(x.f.blocks.get_exit_leaf(ib), None, "an if/else has no unique exit leaf");
    // flow after the condition is unknown, after a clause it is what follows the whole if
    assert_eq!(x.f.blocks.next_flow_after(ib, c0), None);
    let list = x.f.blocks.new_block_list(x.sg, &[ib, c3]).unwrap();
    assert_eq!(x.f.blocks.next_flow_after(ib, c1), Some(c3), "the parent list knows what follows");
    assert_eq!(x.f.blocks.next_flow_after(list, ib), Some(c3));
}

/// A switch: `nextFlowAfter` for case blocks that fall through, `markUnstructured`, and the
/// case accessors.
#[test]
fn switch_block_and_its_cases() {
    let mut x = func(5, &[(0, 1), (0, 2), (0, 3), (1, 4), (2, 4), (3, 4)]);
    x.put(0, OpCode::CpuiBranchind, 1, 0x30);
    let cs: Vec<BlockId> = (0..4).map(|i| x.copy(i)).collect();
    let c4 = x.copy(4);
    let sw = x.f.blocks.new_block_switch(x.sg, &cs, true, None).unwrap();
    assert_eq!(x.f.blocks.num_case_blocks(sw), 3);
    for i in 0..3 {
        assert_eq!(x.f.blocks.case_block(sw, i), Some(cs[i + 1]));
        assert!(x.f.blocks.is_case_exit(sw, i), "each case has a single exit");
        assert!(!x.f.blocks.is_default_case(sw, i));
    }
    let outs: Vec<usize> = x.f.blocks.switch_data(sw).unwrap().caseblocks.iter().map(|c| c.outindex).collect();
    assert_eq!(outs, vec![0, 1, 2], "the out index of the switch that leads to each case");
    assert!(!x.f.blocks[sw].is_switch_out(), "the new block is not a switch out");
    assert_eq!(x.outs(sw), vec![c4]);
    assert_eq!(x.f.blocks.num_case_labels(sw, 0), 0, "no jump table, no labels");
    // case blocks that are not gotos are not a fall-through; the switch block itself knows nothing
    assert_eq!(x.f.blocks.next_flow_after(sw, cs[0]), None);
    assert_eq!(x.f.blocks.next_flow_after(sw, cs[1]), None);
}

/// A switch needs a copy block as the leaf of its first component.
#[test]
fn switch_needs_a_copy_leaf() {
    let mut x = func(2, &[(0, 1)]);
    let plain = x.f.blocks.alloc(BlockKind::Plain);
    assert!(x.f.blocks.new_block_switch(x.sg, &[plain], false, None).is_err());
}

// ---------------------------------------------------------------------------------------------
// negateCondition, getSplitPoint, lastOp
// ---------------------------------------------------------------------------------------------

/// A list negates its last block, a condition both of its blocks (and its operator), and the
/// edges flip only at the top of the hierarchy.
#[test]
fn negating_lists_and_conditions() {
    // B0 -> {B1, B2}; B1 -> {B3, B2}; B2 -> B3: an OR condition of B0 and B1, with branch ops
    let mut x = func(4, &[(0, 1), (0, 2), (1, 3), (1, 2), (2, 3)]);
    let br0 = x.put(0, OpCode::CpuiCbranch, 2, 0x10);
    let br1 = x.put(1, OpCode::CpuiCbranch, 2, 0x14);
    let (c0, c1) = (x.copy(0), x.copy(1));
    let cond = x.f.blocks.new_block_condition(x.sg, c0, c1).unwrap();
    assert_eq!(x.f.blocks.condition_opcode(cond), Some(OpCode::CpuiIntOr), "b2 is the false out of b1");
    assert_eq!(x.f.blocks.components(cond), &[c0, c1]);
    // the C++ conditions with CPUI_INT_OR but tests CPUI_BOOL_AND: see the C2 notes
    assert_eq!(x.f.blocks.last_op_of(cond), Some(br1), "a condition's last op is its second block's");
    assert_eq!(x.f.blocks.get_split_point(cond), Some(cond));
    assert!(!x.f.blocks.is_complex(cond, &x.f.ir, 2), "as complex as its first component");
    let out_before = x.outs(cond);
    assert_eq!(out_before.len(), 2);

    let changed = x.f.blocks.negate_condition(cond, true, &mut x.f.ir.obank);
    assert!(changed, "both blocks flip their branch ops");
    assert!(x.f.ir.obank[br0].is_boolean_flip() && x.f.ir.obank[br1].is_boolean_flip());
    assert_eq!(x.f.blocks.condition_opcode(cond), Some(OpCode::CpuiBoolAnd));
    assert_eq!(x.outs(cond), vec![out_before[1], out_before[0]], "edges swap at the top");
    // negating again goes the other way (BOOL_AND -> BOOL_OR)
    x.f.blocks.negate_condition(cond, false, &mut x.f.ir.obank);
    assert_eq!(x.f.blocks.condition_opcode(cond), Some(OpCode::CpuiBoolOr));
    assert_eq!(x.outs(cond), vec![out_before[1], out_before[0]], "not the top: edges stay");
    // nextFlowAfter of a condition is unknown
    assert_eq!(x.f.blocks.next_flow_after(cond, c0), None);
}

/// `BlockList` answers for its last block.
#[test]
fn list_answers_for_its_last_block() {
    // B0 -> B1 -> {B2, B3}: the list [B0,B1] ends in a condition
    let mut y = func(4, &[(0, 1), (1, 2), (1, 3)]);
    let br = y.put(1, OpCode::CpuiCbranch, 2, 0x10);
    let first = y.put(0, OpCode::CpuiCopy, 1, 0x0c);
    let (c0, c1) = (y.copy(0), y.copy(1));
    let (out0, out1) = (y.copy(2), y.copy(3));
    let list = y.f.blocks.new_block_list(y.sg, &[c0, c1]).unwrap();
    assert_eq!(y.f.blocks.last_op_of(list), Some(br));
    assert_eq!(y.f.blocks.first_op_of(list), Some(first));
    assert_eq!(y.f.blocks.get_split_point(list), Some(y.b[1]));
    assert_eq!(y.f.blocks.get_exit_leaf(list), Some(c1));
    assert_eq!(y.outs(list), vec![out0, out1], "the condition (false edge first) is preserved");
    let changed = y.f.blocks.negate_condition(list, true, &mut y.f.ir.obank);
    assert!(changed);
    assert!(y.f.ir.obank[br].is_boolean_flip());
    assert_eq!(y.outs(list), vec![out1, out0]);
    // a list whose last block does not branch has no split point
    let mut z = func(2, &[(0, 1)]);
    let (z0, z1) = (z.copy(0), z.copy(1));
    let l1 = z.f.blocks.new_block_list(z.sg, &[z0, z1]).unwrap();
    assert_eq!(z.f.blocks.get_split_point(l1), None);
}

// ---------------------------------------------------------------------------------------------
// flipInPlaceTest / preferComplement / finalTransform
// ---------------------------------------------------------------------------------------------

/// `BlockBasic::flipInPlaceTest` asks about the `CBRANCH`, with a scratch list if the branch is
/// already flipped; blocks without a `CBRANCH` cannot be flipped.
#[test]
fn flip_in_place_test_of_a_basic_block() {
    let mut x = func(3, &[(0, 1), (0, 2)]);
    let br = x.put(0, OpCode::CpuiCbranch, 2, 0x10);
    x.put(1, OpCode::CpuiCopy, 1, 0x20);
    let mut e = Edits::new(0);
    let mut list = Vec::new();
    assert_eq!(x.f.flip_in_place_test(x.b[0], &mut list, true, &mut e), 0);
    assert_eq!(list, vec![br]);
    assert_eq!(e.tested, vec![br]);
    list.clear();
    assert_eq!(x.f.flip_in_place_test(x.b[1], &mut list, true, &mut e), 2, "no CBRANCH");
    assert_eq!(x.f.flip_in_place_test(x.b[2], &mut list, true, &mut e), 2, "no ops");
    // a branch that is already flipped must not change any op: the list stays empty
    x.f.ir.obank[br].flip_flag(op_flags::BOOLEAN_FLIP);
    let mut list = Vec::new();
    assert_eq!(x.f.flip_in_place_test(x.b[0], &mut list, true, &mut e), 0);
    assert!(list.is_empty());
    // copy and plain blocks do not normalize
    assert_eq!(x.f.flip_in_place_test(x.copy(0), &mut list, true, &mut e), 2);
}

/// `BlockCondition::flipInPlaceTest` needs both split points to pass and answers the first
/// result; `flipInPlaceExecute` flips the operator and both branches.
#[test]
fn flip_in_place_of_a_condition() {
    let mut x = func(4, &[(0, 1), (0, 2), (1, 3), (1, 2), (2, 3)]);
    let br0 = x.put(0, OpCode::CpuiCbranch, 2, 0x10);
    let br1 = x.put(1, OpCode::CpuiCbranch, 2, 0x14);
    let cond = x.f.blocks.new_block_condition(x.sg, x.copy(0), x.copy(1)).unwrap();
    let mut e = Edits::new(0);
    let mut list = Vec::new();
    assert_eq!(x.f.flip_in_place_test(cond, &mut list, true, &mut e), 0);
    assert_eq!(list, vec![br0, br1]);
    let mut e2 = Edits::new(1);
    assert_eq!(x.f.flip_in_place_test(cond, &mut Vec::new(), true, &mut e2), 1, "the first result");
    let mut e3 = Edits::new(2);
    assert_eq!(x.f.flip_in_place_test(cond, &mut Vec::new(), true, &mut e3), 2);
    assert_eq!(e3.tested.len(), 1, "stops at the first failure");

    let outs = x.outs(cond);
    x.f.blocks.flip_in_place_execute(cond, &mut x.f.ir.obank);
    assert_eq!(x.f.blocks.condition_opcode(cond), Some(OpCode::CpuiBoolAnd));
    assert!(x.f.ir.obank[br0].is_fallthru_true() && x.f.ir.obank[br1].is_fallthru_true());
    assert!(!x.f.ir.obank[br0].is_boolean_flip(), "flipped in place, not by negating");
    assert_eq!(x.f.blocks[x.b[0]].false_out(), x.b[2], "the basic blocks swapped their edges");
    // the condition block itself keeps its edges (C++ only flips the split points)
    assert_eq!(x.outs(cond), outs);
}

/// `BlockIf::preferComplement`: an if/else whose condition can flip in place swaps its clauses.
#[test]
fn prefer_complement_swaps_the_clauses() {
    let mut x = func(4, &[(0, 1), (0, 2), (1, 3), (2, 3)]);
    let br = x.put(0, OpCode::CpuiCbranch, 2, 0x10);
    let (c0, c1, c2) = (x.copy(0), x.copy(1), x.copy(2));
    let ib = x.f.blocks.new_block_if_else(x.sg, c0, c1, c2).unwrap();

    let mut no = Edits::new(2);
    assert!(!x.f.prefer_complement(ib, true, &mut no), "the condition does not flip");
    assert_eq!(x.f.blocks.components(ib), &[c0, c1, c2]);

    let mut yes = Edits::new(0);
    assert!(x.f.prefer_complement(ib, true, &mut yes));
    assert_eq!(x.f.blocks.components(ib), &[c0, c2, c1]);
    assert_eq!(yes.executed, vec![br], "the ops of the condition were flipped");
    assert!(x.f.ir.obank[br].is_fallthru_true());
    // the basic block's edges were swapped (the copy block is not touched, as in C++)
    assert_eq!(x.f.blocks[x.b[0]].false_out(), x.b[2]);

    // not an if/else
    let mut y = func(3, &[(0, 1), (0, 2), (1, 2)]);
    let ib2 = y.f.blocks.new_block_if(y.sg, y.copy(0), y.copy(1)).unwrap();
    assert!(!y.f.prefer_complement(ib2, true, &mut Edits::new(0)));
}

/// `newBlockIfNoExit`: three components, no out edges, and the counts `preferComplement` reads.
#[test]
fn if_no_exit_block() {
    let mut x = func(3, &[(0, 1), (0, 2)]);
    x.put(0, OpCode::CpuiCbranch, 2, 0x10);
    x.put(1, OpCode::CpuiReturn, 0, 0x20);
    let ret2 = x.put(2, OpCode::CpuiReturn, 0, 0x30);
    let (c0, c1, c2) = (x.copy(0), x.copy(1), x.copy(2));
    let ib = x.f.blocks.new_block_if_no_exit(x.sg, c0, c1, c2).unwrap();
    assert_eq!(x.f.blocks.components(ib), &[c0, c1, c2]);
    assert_eq!(x.f.blocks[ib].block_type(), BlockType::IfNoExit);
    assert_eq!(BlockType::IfNoExit.name(), "ifelse");
    assert_eq!(x.f.blocks[ib].size_out(), 0, "neither body has an exit");
    assert_eq!(x.f.blocks[ib].basic_count(), 3);
    assert_eq!(x.f.blocks[ib].structure_depth(), 1);
    assert_eq!(x.f.blocks[c1].basic_count(), 1);
    assert_eq!(x.f.blocks[c1].structure_depth(), 0);
    assert_eq!(x.f.blocks.last_op_of(ib), Some(ret2), "the last op is that of the second body");
}

/// `BlockIfNoExit::preferComplement`: the body with the deeper structure, then the one with more
/// basic blocks, then the one with the lesser halt, is printed first; equal bodies flip only for
/// free.
#[test]
fn prefer_complement_orders_the_bodies_of_an_if_no_exit() {
    // equal bodies: flipped only when the condition flips in place without new ops
    let mut x = func(3, &[(0, 1), (0, 2)]);
    let br = x.put(0, OpCode::CpuiCbranch, 2, 0x10);
    x.put(1, OpCode::CpuiReturn, 0, 0x20);
    x.put(2, OpCode::CpuiReturn, 0, 0x30);
    let (c0, c1, c2) = (x.copy(0), x.copy(1), x.copy(2));
    let ib = x.f.blocks.new_block_if_no_exit(x.sg, c0, c1, c2).unwrap();
    assert!(!x.f.prefer_complement(ib, true, &mut Edits::new(1)), "needs a BOOL_NEGATE");
    assert!(!x.f.prefer_complement(ib, true, &mut Edits::new(2)), "does not flip");
    let mut yes = Edits::new(0);
    assert!(x.f.prefer_complement(ib, true, &mut yes));
    assert_eq!(x.f.blocks.components(ib), &[c0, c2, c1]);
    assert_eq!(yes.executed, vec![br]);

    // a body that halts goes first: the halting second body is flipped to the front, however
    // costly the flip, the halting first body stays
    let mut h = func(3, &[(0, 1), (0, 2)]);
    h.put(0, OpCode::CpuiCbranch, 2, 0x10);
    h.put(1, OpCode::CpuiReturn, 0, 0x20);
    let halt = h.put(2, OpCode::CpuiReturn, 0, 0x30);
    h.f.ir.op_mark_halt(halt, op_flags::NORETURN).unwrap();
    let (c0, c1, c2) = (h.copy(0), h.copy(1), h.copy(2));
    let ib = h.f.blocks.new_block_if_no_exit(h.sg, c0, c1, c2).unwrap();
    assert!(!h.f.prefer_complement(ib, true, &mut Edits::new(2)), "does not flip");
    assert!(h.f.prefer_complement(ib, true, &mut Edits::new(1)), "the halt goes first");
    assert_eq!(h.f.blocks.components(ib), &[c0, c2, c1]);
    assert!(!h.f.prefer_complement(ib, true, &mut Edits::new(0)), "and stays first");
    assert_eq!(h.f.blocks.components(ib), &[c0, c2, c1]);
}

/// A body of two basic blocks goes before a body of one.
#[test]
fn prefer_complement_puts_the_bigger_body_of_an_if_no_exit_first() {
    let mut x = func(4, &[(0, 1), (0, 2), (2, 3)]);
    x.put(0, OpCode::CpuiCbranch, 2, 0x10);
    x.put(1, OpCode::CpuiReturn, 0, 0x20);
    x.put(3, OpCode::CpuiReturn, 0, 0x30);
    let (c0, c1, c2, c3) = (x.copy(0), x.copy(1), x.copy(2), x.copy(3));
    let list = x.f.blocks.new_block_list(x.sg, &[c2, c3]).unwrap();
    assert_eq!(x.f.blocks[list].basic_count(), 2);
    assert_eq!(x.f.blocks[list].structure_depth(), 1);
    let ib = x.f.blocks.new_block_if_no_exit(x.sg, c0, c1, list).unwrap();
    assert!(!x.f.prefer_complement(ib, true, &mut Edits::new(0)), "the small body is first already");
    assert_eq!(x.f.blocks.components(ib), &[c0, c1, list]);

    let mut y = func(4, &[(0, 2), (0, 1), (2, 3)]);
    y.put(0, OpCode::CpuiCbranch, 2, 0x10);
    y.put(1, OpCode::CpuiReturn, 0, 0x20);
    y.put(3, OpCode::CpuiReturn, 0, 0x30);
    let (c0, c1, c2, c3) = (y.copy(0), y.copy(1), y.copy(2), y.copy(3));
    let list = y.f.blocks.new_block_list(y.sg, &[c2, c3]).unwrap();
    let ib = y.f.blocks.new_block_if_no_exit(y.sg, c0, list, c1).unwrap();
    // the bigger body is first: flipped to second even at the cost of a BOOL_NEGATE
    assert!(y.f.prefer_complement(ib, true, &mut Edits::new(1)), "the bigger body first: diff > 0 flips");
    assert_eq!(y.f.blocks.components(ib), &[c0, c1, list]);
}

/// `finalTransform` recurses once, normalizing flipped branches of basic blocks only.
#[test]
fn final_transform_normalizes_flipped_branches_once() {
    let mut x = func(4, &[(0, 1), (0, 2), (1, 3), (2, 3)]);
    let br = x.put(0, OpCode::CpuiCbranch, 2, 0x10);
    x.f.ir.obank[br].flip_flag(op_flags::BOOLEAN_FLIP);
    let ib = x.f.blocks.new_block_if_else(x.sg, x.copy(0), x.copy(1), x.copy(2)).unwrap();
    let mut e = Edits::new(0);
    x.f.final_transform(ib, true, &mut e);
    assert_eq!(e.normalized, vec![br]);
    assert!(x.f.blocks[ib].has_final_transform());
    x.f.final_transform(ib, true, &mut e);
    assert_eq!(e.normalized.len(), 1, "already done");
}

// ---------------------------------------------------------------------------------------------
// Labels, flags
// ---------------------------------------------------------------------------------------------

/// `markLabelBumpUp`: loops steal the label of their first block even when not asked, but keep
/// the mark only if they were.
#[test]
fn loops_bump_labels_up() {
    let mut x = func(3, &[(0, 1), (1, 1), (1, 2)]);
    let (c0, c1, c2) = (x.copy(0), x.copy(1), x.copy(2));
    let dw = x.f.blocks.new_block_do_while(x.sg, c1).unwrap();
    let list = x.f.blocks.new_block_list(x.sg, &[c0, dw, c2]).unwrap();
    x.f.blocks.mark_label_bump_up(list, false);
    assert!(!x.f.blocks[list].is_label_bump_up());
    assert!(!x.f.blocks[c0].is_label_bump_up());
    assert!(!x.f.blocks[dw].is_label_bump_up(), "the loop itself keeps no mark");
    assert!(x.f.blocks[c1].is_label_bump_up(), "but it stole its body's label");
    assert!(!x.f.blocks[c2].is_label_bump_up());
    x.f.blocks.mark_label_bump_up(list, true);
    assert!(x.f.blocks[list].is_label_bump_up() && x.f.blocks[c0].is_label_bump_up());
}

/// `scopeBreak` through a while-do and an infinite loop: the loop exit is the block after the loop.
#[test]
fn scope_break_opens_a_loop_scope() {
    // B0 -> B1 -> {B3 (exit), B2}; B2 -> B1; with a goto from the loop body to the exit B3
    let mut x = func(4, &[(0, 1), (1, 3), (1, 2), (2, 1), (2, 3)]);
    let (c0, c1, c2, c3) = (x.copy(0), x.copy(1), x.copy(2), x.copy(3));
    x.f.blocks.set_goto_branch(c2, 1).unwrap(); // B2 -> B3 is unstructured
    let gb = x.f.blocks.new_block_if_goto(x.sg, c2).unwrap();
    let wd = x.f.blocks.new_block_while_do(x.sg, c1, gb).unwrap();
    let list = x.f.blocks.new_block_list(x.sg, &[c0, wd, c3]).unwrap();
    x.f.blocks.scope_break(list, -1, -1);
    assert_eq!(x.f.blocks.if_goto_type(gb), Some(bf::BREAK_GOTO), "the goto leaves the loop: break");
}

/// `isDecision`-style queries are unchanged by the structured kinds, and `markUnstructured` marks
/// the front leaf of an if-goto target.
#[test]
fn mark_unstructured_marks_the_goto_target() {
    let mut x = func(3, &[(0, 1), (0, 2), (1, 2)]);
    let (c0, c1, c2) = (x.copy(0), x.copy(1), x.copy(2));
    x.f.blocks.set_goto_branch(c0, 1).unwrap();
    let ib = x.f.blocks.new_block_if_goto(x.sg, c0).unwrap();
    let list = x.f.blocks.new_block_list(x.sg, &[ib, c1, c2]).unwrap();
    x.f.blocks.mark_unstructured(list);
    assert!(x.f.blocks[c2].is_unstructured_target());
    assert!(!x.f.blocks[c1].is_unstructured_target());
}

// ---------------------------------------------------------------------------------------------
// Printing
// ---------------------------------------------------------------------------------------------

fn text(f: impl FnOnce(&mut String) -> CoreResult<()>) -> String {
    let mut s = String::new();
    f(&mut s).unwrap();
    s
}

use crate::decompiler::core::error::CoreResult;

/// `printHeader`: kind, index and (for basic blocks) the address range; `printTree` indents one
/// level per nesting and prints a copy block as its original.
#[test]
fn headers_and_trees_describe_the_structure() {
    let mgr = arch();
    let mut x = func(3, &[(0, 1), (0, 2), (1, 2)]);
    x.f.blocks.set_initial_range(x.b[0], Address::new(RAM, 0x100), Address::new(RAM, 0x103)).unwrap();
    assert_eq!(text(|s| x.f.blocks.print_header(x.b[0], &mgr, s)), "Basic Block 0 0x00000100-0x00000103");
    assert_eq!(text(|s| x.f.blocks.print_header(x.b[1], &mgr, s)), "Basic Block 1");
    assert_eq!(x.f.blocks.short_header(x.b[0], &mgr), "Block_0:0x00000100");
    assert_eq!(x.f.blocks.short_header(x.b[1], &mgr), "Block_1");
    assert_eq!(text(|s| x.f.blocks.print_header(x.copy(0), &mgr, s)), "Basic(copy) block 0");
    let (c0, c1, c2) = (x.copy(0), x.copy(1), x.copy(2));
    let ib = x.f.blocks.new_block_if(x.sg, c0, c1).unwrap();
    let list = x.f.blocks.new_block_list(x.sg, &[ib, c2]).unwrap();
    assert_eq!(text(|s| x.f.blocks.print_header(ib, &mgr, s)), "If block 0");
    assert_eq!(text(|s| x.f.blocks.print_header(list, &mgr, s)), "List block 0");
    let tree = text(|s| x.f.blocks.print_tree(list, 0, &mgr, s));
    assert_eq!(tree, "List block 0\n  If block 0\n    Basic Block 0 0x00000100-0x00000103\n    Basic Block 1\n  Basic Block 2\n");
}

// ---------------------------------------------------------------------------------------------
// Marshalling
// ---------------------------------------------------------------------------------------------

fn roundtrip(a: &BlockArena, root: BlockId, mgr: &AddrSpaceManager) -> (BlockArena, BlockId) {
    let mut enc = PackedEncode::new(Vec::<u8>::new());
    a.encode(root, &mut enc, mgr).unwrap();
    let dec = PackedDecode::new(mgr.marshal_factory_with_stack(), enc.into_inner());
    let mut b = BlockArena::new();
    let g = b.alloc(BlockKind::Graph(Vec::new()));
    b.decode(g, &dec).unwrap();
    (b, g)
}

/// A tree of graph, plain and copy blocks survives `encode` then `decode`: components, indexes
/// and edges (with their reverse indexes; the labels are not saved).
#[test]
fn block_tree_round_trips() {
    let mgr = arch();
    let mut a = BlockArena::new();
    let top = a.alloc(BlockKind::Graph(Vec::new()));
    let sub = a.alloc(BlockKind::Graph(Vec::new()));
    let p: Vec<BlockId> = (0..4).map(|_| a.alloc(BlockKind::Plain)).collect();
    let c = a.alloc(BlockKind::Copy(p[0]));
    // top: [p0, sub, c]; sub: [p2, p3]
    a.add_block(top, p[0]).unwrap();
    a.add_block(top, sub).unwrap();
    a.add_block(top, c).unwrap();
    a.add_block(sub, p[2]).unwrap();
    a.add_block(sub, p[3]).unwrap();
    for (i, &b) in [p[0], sub, c].iter().enumerate() {
        a[b].set_index(i as i32);
    }
    // a graph's index is the minimum of its components' (as `addBlock` keeps it)
    a[p[2]].set_index(1);
    a[p[3]].set_index(2);
    a.add_edge(top, p[0], sub).unwrap();
    a.add_edge(top, p[0], c).unwrap();
    a.add_edge(top, sub, c).unwrap();
    a.add_edge(sub, p[2], p[3]).unwrap();
    a.add_edge(sub, p[3], p[2]).unwrap();

    let (b, g) = roundtrip(&a, top, &mgr);
    assert_eq!(b.graph_size(g), 3);
    let comps = b.components(g).to_vec();
    let types: Vec<BlockType> = comps.iter().map(|&x| b[x].block_type()).collect();
    assert_eq!(types, vec![BlockType::Plain, BlockType::Graph, BlockType::Copy]);
    assert_eq!(comps.iter().map(|&x| b[x].index()).collect::<Vec<_>>(), vec![0, 1, 2]);
    let inner = b.components(comps[1]).to_vec();
    assert_eq!(inner.len(), 2);
    // edges: p0 -> {sub, c}; sub -> c; the inner graph has p2 <-> p3
    let outs = |bl: BlockId| -> Vec<(i32, usize)> {
        b[bl].out_edges().iter().map(|e| (b[e.point].index(), e.reverse_index)).collect()
    };
    assert_eq!(outs(comps[0]), vec![(1, 0), (2, 0)]);
    assert_eq!(outs(comps[1]), vec![(2, 1)]);
    assert_eq!(outs(inner[0]), vec![(2, 0)]);
    assert_eq!(outs(inner[1]), vec![(1, 0)]);
    for &bl in &comps {
        b.check_edges(bl).unwrap();
    }
    assert!(b.is_consistent(g));
}

/// Structured kinds and basic blocks encode with their kind name but decode as plain blocks (the
/// `BlockMap` only knows graph and copy), and the bodies the decoder does not understand (the
/// address ranges of a basic block) are skipped.
#[test]
fn structured_kinds_encode_but_decode_as_plain() {
    let mgr = arch();
    let mut x = func(3, &[(0, 1), (0, 2), (1, 2)]);
    x.f.blocks.set_initial_range(x.b[0], Address::new(RAM, 0x100), Address::new(RAM, 0x103)).unwrap();
    let (c0, c1, c2) = (x.copy(0), x.copy(1), x.copy(2));
    let ib = x.f.blocks.new_block_if(x.sg, c0, c1).unwrap();
    let list = x.f.blocks.new_block_list(x.sg, &[ib, c2]).unwrap();
    let (b, g) = roundtrip(&x.f.blocks, list, &mgr);
    // the list decodes as a graph block holding [if, copy]; the if holds [copy, copy]
    assert_eq!(b.graph_size(g), 2);
    let kids = b.components(g).to_vec();
    assert_eq!(b[kids[0]].block_type(), BlockType::Plain, "an if block decodes as a plain block");
    assert_eq!(b[kids[1]].block_type(), BlockType::Copy);
    // the edges between the two survive
    assert_eq!(b[kids[0]].size_out(), 1);
    assert_eq!(b[kids[0]].out_block(0), kids[1]);

    // basic blocks inside a graph: plain after decode, their ranges skipped
    let mut enc = PackedEncode::new(Vec::<u8>::new());
    x.f.blocks.encode(x.f.bblocks(), &mut enc, &mgr).unwrap();
    let dec = PackedDecode::new(mgr.marshal_factory_with_stack(), enc.into_inner());
    let mut y = BlockArena::new();
    let g2 = y.alloc(BlockKind::Graph(Vec::new()));
    y.decode(g2, &dec).unwrap();
    assert_eq!(y.graph_size(g2), 3);
    assert!(y.components(g2).iter().all(|&c| y[c].block_type() == BlockType::Plain));
}

/// A goto block writes its component and then a `<target>` naming the front leaf of the target,
/// its depth below the target block, and the branch type.
#[test]
fn goto_targets_are_encoded() {
    let mgr = arch();
    let mut x = func(3, &[(0, 1), (1, 2)]);
    let (c1, c2) = (x.copy(1), x.copy(2));
    let gb = x.f.blocks.new_block_goto(x.sg, c1).unwrap();
    let mut enc = PackedEncode::new(Vec::<u8>::new());
    x.f.blocks.encode(gb, &mut enc, &mgr).unwrap();
    let dec = PackedDecode::new(mgr.marshal_factory_with_stack(), enc.into_inner());
    let blk = dec.open_element_with_id(ELEM_BLOCK).unwrap();
    assert_eq!(dec.read_signed_integer_with_id(ATTRIB_INDEX).unwrap(), i64::from(x.f.blocks[gb].index()));
    assert_eq!(dec.peek_element().unwrap(), ELEM_BHEAD.id);
    let bh = dec.open_element().unwrap();
    assert_eq!(dec.read_string_with_id(ATTRIB_TYPE).unwrap(), "copy");
    dec.close_element(bh).unwrap();
    let child = dec.open_element_with_id(ELEM_BLOCK).unwrap();
    dec.close_element_skipping(child).unwrap();
    assert_eq!(dec.peek_element().unwrap(), ELEM_TARGET.id);
    let t = dec.open_element().unwrap();
    assert_eq!(dec.read_signed_integer_with_id(ATTRIB_INDEX).unwrap(), i64::from(x.f.blocks[c2].index()));
    assert_eq!(dec.read_signed_integer_with_id(ATTRIB_DEPTH).unwrap(), 0, "the target is a leaf");
    assert_eq!(dec.read_unsigned_integer_with_id(ATTRIB_TYPE).unwrap(), u64::from(bf::GOTO_GOTO));
    dec.close_element(t).unwrap();
    dec.close_element_skipping(blk).unwrap(); // the edges into the block follow
}

use super::block_flags as bf;
use super::op_flags::op_flags;
use crate::program::model::pcode::decoder::Decoder;
use crate::program::model::pcode::ids::{ATTRIB_DEPTH, ATTRIB_INDEX, ATTRIB_TYPE, ELEM_BHEAD, ELEM_BLOCK, ELEM_TARGET};
