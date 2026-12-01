//! Tests of the flow-block arena (`block.cc`) and the op-to-block primitives of `funcdata_op.cc`.
//!
//! `unittests/` has no block test, so these are hand-built control-flow graphs whose expected
//! results (dominators, edge labels, orders) were worked out by hand from the C++ algorithms.

use crate::decompiler::core::address::Address;
use crate::decompiler::core::space::{space_flags as sfl, AddrSpace, SpaceId};
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::core::types::{CoreTypeSet, Metatype, TypeEnvironment, TypeFactory, TypeId};
use crate::decompiler::opcodes::op_code::OpCode;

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

fn ram(o: u64) -> Address {
    Address::new(RAM, o)
}
fn reg(o: u64) -> Address {
    Address::new(REG, o)
}

// ---------------------------------------------------------------------------------------------
// Pure graph fixtures
// ---------------------------------------------------------------------------------------------

/// An arena with one graph `g` of `n` plain blocks and the given edges (in order).
struct G {
    a: BlockArena,
    g: BlockId,
    b: Vec<BlockId>,
}

fn graph(n: usize, edges: &[(usize, usize)]) -> G {
    let mut a = BlockArena::new();
    let g = a.alloc(BlockKind::Graph(Vec::new()));
    let b: Vec<BlockId> = (0..n).map(|_| a.new_block(g).unwrap()).collect();
    for &(x, y) in edges {
        a.add_edge(g, b[x], b[y]).unwrap();
    }
    G { a, g, b }
}

impl G {
    fn ok(&self) {
        for &bl in self.a.components(self.g) {
            self.a.check_edges(bl).unwrap();
        }
        assert!(self.a.is_consistent(self.g));
    }
    fn idx(&self, i: usize) -> i32 {
        self.a[self.b[i]].index()
    }
    fn outs(&self, i: usize) -> Vec<usize> {
        self.a[self.b[i]]
            .out_edges()
            .iter()
            .map(|e| self.b.iter().position(|&x| x == e.point).unwrap())
            .collect()
    }
    fn ins(&self, i: usize) -> Vec<usize> {
        self.a[self.b[i]]
            .in_edges()
            .iter()
            .map(|e| self.b.iter().position(|&x| x == e.point).unwrap())
            .collect()
    }
    /// Label of the first edge from block `x` to block `y`, as seen from `x`.
    fn label(&self, x: usize, y: usize) -> u32 {
        let k = self.a[self.b[x]].out_index_of(self.b[y]).unwrap();
        self.a[self.b[x]].out_edges()[k].label
    }
    fn idom(&self, i: usize) -> Option<usize> {
        self.a[self.b[i]].immed_dom().map(|d| self.b.iter().position(|&x| x == d).unwrap())
    }
    /// Structure loops and compute dominators.
    fn analyze(&mut self) -> Vec<BlockId> {
        let mut roots = Vec::new();
        self.a.structure_loops(self.g, &mut roots).unwrap();
        self.a.calc_forward_dominator(self.g, &roots).unwrap();
        roots
    }
    /// Is the graph acyclic once the loop edges are removed?
    fn dag_without_loop_edges(&self) -> bool {
        let n = self.b.len();
        let mut state = vec![0u8; n]; // 0 new, 1 on path, 2 done
        fn dfs(g: &G, x: usize, state: &mut Vec<u8>) -> bool {
            state[x] = 1;
            let blk = &g.a[g.b[x]];
            for (k, e) in blk.out_edges().iter().enumerate() {
                if blk.is_loop_out(k) {
                    continue;
                }
                let y = g.b.iter().position(|&b| b == e.point).unwrap();
                if state[y] == 1 || (state[y] == 0 && !dfs(g, y, state)) {
                    return false;
                }
            }
            state[x] = 2;
            true
        }
        (0..n).all(|x| state[x] != 0 || dfs(self, x, &mut state))
    }
}

// ---------------------------------------------------------------------------------------------
// Flags
// ---------------------------------------------------------------------------------------------

#[test]
fn flag_values_match_block_hh() {
    assert_eq!(block_flags::GOTO_GOTO, 1);
    assert_eq!(block_flags::SWITCH_OUT, 0x10);
    assert_eq!(block_flags::MARK, 0x80);
    assert_eq!(block_flags::ENTRY_POINT, 0x200);
    assert_eq!(block_flags::FLIP_PATH, 0x10000);
    assert_eq!(block_flags::DELAYED_DONOTHING, 0x80000);
    assert_eq!(block_flags::FINAL_TRANSFORM, 0x100000);
    assert_eq!(edge_flags::GOTO_EDGE, 1);
    assert_eq!(edge_flags::LOOP_EDGE, 2);
    assert_eq!(edge_flags::IRREDUCIBLE, 8);
    assert_eq!(edge_flags::BACK_EDGE, 0x80);
    assert_eq!(edge_flags::LOOP_EXIT_EDGE, 0x100);
    assert_eq!(edge_flags::IMMED_COPY, 0x200);
    assert_eq!(BlockType::from_name("graph"), BlockType::Graph);
    assert_eq!(BlockType::from_name("basic"), BlockType::Plain, "only graph and copy decode");
    assert_eq!(BlockType::If.name(), "properif");
    assert_eq!(BlockType::List.name(), "list");
}

// ---------------------------------------------------------------------------------------------
// Edge editing
// ---------------------------------------------------------------------------------------------

#[test]
fn add_in_edge_records_both_halves() {
    let g = graph(3, &[(0, 1), (0, 2), (1, 2)]);
    g.ok();
    assert_eq!(g.outs(0), vec![1, 2]);
    assert_eq!(g.ins(2), vec![0, 1]);
    // the edge 1->2 is in[1] of block 2 and out[0] of block 1
    let e = g.a[g.b[2]].in_edges()[1];
    assert_eq!((e.point, e.reverse_index), (g.b[1], 0));
    let e = g.a[g.b[0]].out_edges()[1];
    assert_eq!((e.point, e.reverse_index), (g.b[2], 0));
}

#[test]
fn remove_edges_correct_reverse_indices() {
    let mut g = graph(4, &[(0, 1), (0, 2), (1, 2), (2, 3), (0, 3)]);
    g.a.remove_out_edge(g.b[0], 1); // 0 -> 2
    g.ok();
    assert_eq!(g.outs(0), vec![1, 3]);
    assert_eq!(g.ins(2), vec![1]);
    g.a.remove_in_edge(g.b[3], 0); // 2 -> 3
    g.ok();
    assert_eq!(g.ins(3), vec![0]);
    assert!(g.outs(2).is_empty());
    g.a.remove_edge(g.g, g.b[0], g.b[3]).unwrap();
    g.ok();
    assert!(g.ins(3).is_empty());
    assert!(g.a.remove_edge(g.g, g.b[0], g.b[3]).is_err(), "no such edge");
}

#[test]
fn replace_edges_keep_slot_and_label() {
    let mut g = graph(4, &[(0, 1), (0, 2), (1, 3), (2, 3)]);
    g.a.set_out_edge_flag(g.b[0], 1, edge_flags::GOTO_EDGE);
    assert_eq!(g.a[g.b[2]].in_edges()[0].label, edge_flags::GOTO_EDGE, "both halves labelled");
    // move 0 -> 2 to 0 -> 3: same out slot, label carried
    g.a.replace_out_edge(g.b[0], 1, g.b[3]);
    g.ok();
    assert_eq!(g.outs(0), vec![1, 3]);
    assert_eq!(g.ins(3), vec![1, 2, 0]);
    assert_eq!(g.label(0, 3), edge_flags::GOTO_EDGE);
    assert!(g.ins(2).is_empty());
    // move the in edge 1 -> 3 so that it comes from 2 instead
    g.a.replace_in_edge(g.b[3], 0, g.b[2]);
    g.ok();
    assert_eq!(g.ins(3), vec![2, 2, 0]);
    assert_eq!(g.outs(1), Vec::<usize>::new());
    g.a.clear_out_edge_flag(g.b[0], 1, edge_flags::GOTO_EDGE);
    assert_eq!(g.label(0, 3), 0);
    assert_eq!(g.a[g.b[3]].in_edges()[2].label, 0);
}

#[test]
fn replace_edges_thru_bypasses_a_block() {
    let mut g = graph(4, &[(0, 1), (0, 3), (1, 2), (2, 3)]);
    // bypass block 1: in 0 -> out 2, keeping the position in 0's out list
    g.a.replace_edges_thru(g.b[1], 0, 0);
    g.ok();
    assert_eq!(g.outs(0), vec![2, 3]);
    assert_eq!(g.ins(2), vec![0]);
    assert!(g.ins(1).is_empty() && g.outs(1).is_empty());
}

#[test]
fn swap_edges_toggles_flip_path() {
    let mut g = graph(3, &[(0, 1), (0, 2), (1, 2)]);
    assert!(!g.a[g.b[0]].flip_path());
    g.a.swap_edges(g.b[0]);
    g.ok();
    assert_eq!(g.outs(0), vec![2, 1]);
    assert!(g.a[g.b[0]].flip_path());
    assert_eq!(g.a[g.b[0]].false_out(), g.b[2]);
    assert_eq!(g.a[g.b[0]].true_out(), g.b[1]);
    g.a.swap_edges(g.b[0]);
    assert!(!g.a[g.b[0]].flip_path());
    g.ok();
}

#[test]
fn self_loops_survive_edge_edits() {
    let mut g = graph(3, &[(0, 1), (1, 1), (1, 2)]);
    g.ok();
    assert_eq!(g.outs(1), vec![1, 2]);
    assert_eq!(g.ins(1), vec![0, 1]);
    g.a.swap_edges(g.b[1]);
    g.ok();
    assert_eq!(g.outs(1), vec![2, 1]);
    g.a.remove_in_edge(g.b[1], 1); // the self loop
    g.ok();
    assert_eq!(g.outs(1), vec![2]);
    assert_eq!(g.ins(1), vec![0]);
}

#[test]
fn dedup_merges_duplicate_edges() {
    let mut g = graph(3, &[(0, 1), (0, 2), (0, 1)]);
    g.a.set_out_edge_flag(g.b[0], 2, edge_flags::GOTO_EDGE);
    g.a.dedup(g.b[0]);
    g.a.dedup(g.b[1]);
    g.ok();
    assert_eq!(g.outs(0), vec![1, 2]);
    assert_eq!(g.ins(1), vec![0]);
    assert_eq!(g.label(0, 1), edge_flags::GOTO_EDGE, "labels of the duplicates are OR-ed");
}

#[test]
fn goto_and_default_switch_marks() {
    let mut g = graph(3, &[(0, 1), (0, 2)]);
    g.a.set_goto_branch(g.b[0], 1).unwrap();
    assert!(g.a[g.b[0]].is_goto_out(1) && g.a[g.b[2]].is_goto_in(0));
    assert!(g.a[g.b[0]].has_interior_goto() && g.a[g.b[2]].is_interior_goto_target());
    assert!(g.a.set_goto_branch(g.b[0], 5).is_err());
    g.a.set_default_switch(g.b[0], 0);
    g.a.set_default_switch(g.b[0], 1);
    assert!(!g.a[g.b[0]].is_default_branch(0) && g.a[g.b[0]].is_default_branch(1));
    g.a.set_loop_exit(g.b[0], 0);
    assert!(!g.a[g.b[0]].is_loop_dag_out(0) && g.a[g.b[0]].is_decision_out(0));
    g.a.clear_loop_exit(g.b[0], 0);
    assert!(g.a[g.b[0]].is_loop_dag_out(0));
    g.a.set_back_edge(g.b[0], 0);
    assert!(g.a[g.b[0]].is_back_edge_out(0) && g.a[g.b[1]].is_back_edge_in(0));
    assert!(!g.a[g.b[0]].is_decision_out(0));
}

// ---------------------------------------------------------------------------------------------
// BlockGraph editing
// ---------------------------------------------------------------------------------------------

#[test]
fn add_block_tracks_parent_and_minimum_index() {
    let mut a = BlockArena::new();
    let g = a.alloc(BlockKind::Graph(Vec::new()));
    let x = a.alloc(BlockKind::Plain);
    let y = a.alloc(BlockKind::Plain);
    a[x].set_index(7);
    a[y].set_index(3);
    a.add_block(g, x).unwrap();
    assert_eq!(a[g].index(), 7);
    a.add_block(g, y).unwrap();
    assert_eq!(a[g].index(), 3);
    assert_eq!((a[x].parent(), a[y].parent()), (Some(g), Some(g)));
    assert_eq!(a.components(g), &[x, y]);
    assert!(a.add_block(x, y).is_err(), "a plain block has no components");
    // edges between blocks of different graphs are refused
    let g2 = a.alloc(BlockKind::Graph(Vec::new()));
    let z = a.new_block(g2).unwrap();
    assert!(a.add_edge(g, x, z).is_err());
}

#[test]
fn remove_block_removes_its_edges_and_frees_it() {
    let mut g = graph(4, &[(0, 1), (1, 2), (0, 2), (2, 3), (2, 2)]);
    g.a.remove_block(g.g, g.b[2]).unwrap();
    g.ok();
    assert!(g.a.get(g.b[2]).is_none());
    assert_eq!(g.a.components(g.g), &[g.b[0], g.b[1], g.b[3]]);
    assert_eq!(g.outs(0), vec![1]);
    assert!(g.outs(1).is_empty() && g.ins(3).is_empty());
}

#[test]
fn splice_block_merges_a_chain() {
    // 0 -> 1 -> {2, 3}: splicing 0 absorbs 1
    let mut g = graph(4, &[(0, 1), (1, 2), (1, 3)]);
    g.a[g.b[0]].set_flag(block_flags::ENTRY_POINT | block_flags::MARK);
    g.a[g.b[1]].set_flag(block_flags::SWITCH_OUT | block_flags::UNSTRUCTURED_TARG);
    g.a.splice_block(g.g, g.b[0]).unwrap();
    g.ok();
    assert_eq!(g.outs(0), vec![2, 3]);
    assert_eq!(g.ins(2), vec![0]);
    assert!(g.a.get(g.b[1]).is_none());
    assert_eq!(
        g.a[g.b[0]].flags(),
        block_flags::ENTRY_POINT | block_flags::SWITCH_OUT,
        "keeps unstructured_targ/entry_point of the first and switch_out of the second"
    );
    // refuses a block with two outputs, and one whose output has two inputs
    assert!(g.a.splice_block(g.g, g.b[0]).is_err());
    let mut h = graph(3, &[(0, 2), (1, 2)]);
    assert!(h.a.splice_block(h.g, h.b[0]).is_err());
}

#[test]
fn move_and_switch_edges() {
    let mut g = graph(4, &[(0, 1), (0, 2), (1, 3)]);
    // 3's in edge from 1 now comes from 2
    g.a.move_out_edge(g.g, g.b[1], 0, g.b[2]).unwrap();
    g.ok();
    assert!(g.outs(1).is_empty());
    assert_eq!(g.outs(2), vec![3]);
    assert_eq!(g.ins(3), vec![2]);
    // 0 -> 1 is redirected to 0 -> 3, same slot
    g.a.switch_edge(g.b[0], g.b[1], g.b[3]);
    g.ok();
    assert_eq!(g.outs(0), vec![3, 2]);
    assert_eq!(g.ins(3), vec![2, 0]);
}

#[test]
fn remove_from_flow_redirects_inputs_to_the_output() {
    let mut g = graph(4, &[(0, 1), (3, 1), (1, 2)]);
    g.a.remove_from_flow(g.g, g.b[1]).unwrap();
    g.ok();
    assert_eq!(g.outs(0), vec![2]);
    assert_eq!(g.outs(3), vec![2]);
    assert_eq!(g.ins(2), vec![0, 3]);
    assert!(g.ins(1).is_empty() && g.outs(1).is_empty());
    assert!(g.a.components(g.g).contains(&g.b[1]), "the block itself stays");
    // two outputs and an input is illegal
    let mut h = graph(4, &[(0, 1), (1, 2), (1, 3)]);
    assert!(h.a.remove_from_flow(h.g, h.b[1]).is_err());
}

#[test]
fn remove_from_flow_split_remaps_edges() {
    // blocks: 0,1 -> 2 -> 3,4
    let mut g = graph(5, &[(0, 2), (1, 2), (2, 3), (2, 4)]);
    g.a.remove_from_flow_split(g.g, g.b[2], false).unwrap();
    g.ok();
    assert_eq!((g.outs(0), g.outs(1)), (vec![3], vec![4]));
    let mut h = graph(5, &[(0, 2), (1, 2), (2, 3), (2, 4)]);
    h.a.remove_from_flow_split(h.g, h.b[2], true).unwrap();
    h.ok();
    assert_eq!((h.outs(0), h.outs(1)), (vec![4], vec![3]));
}

#[test]
fn set_and_get_start_block() {
    let mut g = graph(3, &[]);
    assert!(g.a.get_start_block(g.g).is_err());
    g.a.set_start_block(g.g, g.b[2]).unwrap();
    assert_eq!(g.a.components(g.g), &[g.b[2], g.b[0], g.b[1]]);
    assert_eq!(g.a.get_start_block(g.g).unwrap(), g.b[2]);
    assert!(g.a[g.b[2]].is_entry_point());
    g.a.set_start_block(g.g, g.b[2]).unwrap(); // already the start
    g.a.set_start_block(g.g, g.b[1]).unwrap();
    assert_eq!(g.a.components(g.g), &[g.b[1], g.b[2], g.b[0]]);
    assert!(!g.a[g.b[2]].is_entry_point() && g.a[g.b[1]].is_entry_point());
}

#[test]
fn force_false_edge_and_output_num() {
    let mut g = graph(3, &[(0, 1), (0, 2)]);
    g.a.force_false_edge(g.b[0], g.b[2]).unwrap();
    assert_eq!(g.outs(0), vec![2, 1]);
    g.a.force_false_edge(g.b[0], g.b[2]).unwrap(); // already there
    assert_eq!(g.outs(0), vec![2, 1]);
    assert!(g.a.force_false_edge(g.b[0], g.b[0]).is_err(), "no such edge");
    assert!(g.a.force_false_edge(g.b[1], g.b[0]).is_err(), "not binary");
    g.a.force_output_num(g.b[2], 2).unwrap();
    g.ok();
    assert_eq!(g.outs(2), vec![2, 2]);
    assert!(g.label(2, 2) & edge_flags::LOOP_EDGE != 0 && g.label(2, 2) & edge_flags::BACK_EDGE != 0);
    assert!(g.a.force_output_num(g.b[2], 1).is_err());
}

#[test]
fn identify_internal_collapses_components_into_a_graph() {
    // 0 -> 1 -> 2 -> 3, 0 -> 3, 2 -> 1 (a loop inside the collapsed set)
    let mut g = graph(4, &[(0, 1), (1, 2), (2, 3), (0, 3), (2, 1)]);
    let ident = g.a.alloc(BlockKind::Graph(Vec::new()));
    g.a.identify_internal(g.g, ident, &[g.b[1], g.b[2]]).unwrap();
    g.a.add_block(g.g, ident).unwrap();
    g.ok();
    assert_eq!(g.a.components(ident), &[g.b[1], g.b[2]]);
    assert_eq!(g.a[g.b[1]].parent(), Some(ident));
    assert_eq!(g.a.components(g.g), &[g.b[0], g.b[3], ident]);
    // ident inherits the edge from 0 and the edge to 3; the internal edges stay between components
    assert_eq!(g.a[g.b[0]].out_edges().iter().map(|e| e.point).collect::<Vec<_>>(), vec![ident, g.b[3]]);
    assert_eq!(g.a[ident].in_edges().iter().map(|e| e.point).collect::<Vec<_>>(), vec![g.b[0]]);
    assert_eq!(g.a[ident].out_edges().iter().map(|e| e.point).collect::<Vec<_>>(), vec![g.b[3]]);
    assert_eq!(g.a[g.b[1]].in_edges().iter().map(|e| e.point).collect::<Vec<_>>(), vec![g.b[2]]);
    // a node that is not a component is refused
    let other = g.a.alloc(BlockKind::Graph(Vec::new()));
    assert!(g.a.identify_internal(g.g, other, &[ident, g.b[1]]).is_err());
}

#[test]
fn identify_internal_deduplicates_edges_to_the_outside() {
    // both 1 and 2 flow to 3; collapsing {1,2} leaves one edge ident -> 3
    let mut g = graph(4, &[(0, 1), (0, 2), (1, 3), (2, 3)]);
    let ident = g.a.alloc(BlockKind::Graph(Vec::new()));
    g.a.identify_internal(g.g, ident, &[g.b[1], g.b[2]]).unwrap();
    g.a.add_block(g.g, ident).unwrap();
    g.ok();
    assert_eq!(g.a[ident].size_out(), 1);
    assert_eq!(g.a[ident].size_in(), 1);
    assert_eq!(g.a[g.b[3]].size_in(), 1);
}

#[test]
fn hierarchy_queries() {
    let mut g = graph(2, &[(0, 1)]);
    let inner = g.a.alloc(BlockKind::Graph(Vec::new()));
    g.a.identify_internal(g.g, inner, &[g.b[1]]).unwrap();
    g.a.add_block(g.g, inner).unwrap();
    assert_eq!(g.a.calc_depth(inner, g.b[1]), 1);
    assert_eq!(g.a.calc_depth(g.g, g.b[1]), 2);
    assert_eq!(g.a.calc_depth(g.b[0], g.b[1]), -1);
    assert_eq!(g.a.get_front_leaf(g.g), None, "descends through basic blocks to nothing");
    let outer = g.a.alloc(BlockKind::Graph(Vec::new()));
    let c = g.a.new_block_copy(outer, g.b[0]).unwrap();
    assert_eq!(g.a.get_front_leaf(outer), Some(c), "a copy block is a leaf");
    assert_eq!(g.a.get_exit_leaf(c), Some(c));
    assert_eq!(g.a.get_exit_leaf(outer), None);
    assert_eq!(g.a.sub_block(c, 0), Some(g.b[0]));
    assert_eq!(g.a[c].block_type(), BlockType::Copy);
    assert_eq!(g.a[outer].block_type(), BlockType::Graph);
    assert_eq!(g.a[g.b[0]].block_type(), BlockType::Plain);
}

#[test]
fn next_flow_after_walks_components_then_the_parent() {
    let mut a = BlockArena::new();
    let top = a.alloc(BlockKind::Graph(Vec::new()));
    let sub = a.alloc(BlockKind::Graph(Vec::new()));
    let base: Vec<BlockId> = (0..4).map(|_| a.alloc(BlockKind::Plain)).collect();
    let copies: Vec<BlockId> = base.iter().map(|&b| a.alloc(BlockKind::Copy(b))).collect();
    a.add_block(top, copies[0]).unwrap();
    a.add_block(top, sub).unwrap();
    a.add_block(top, copies[3]).unwrap();
    a.add_block(sub, copies[1]).unwrap();
    a.add_block(sub, copies[2]).unwrap();
    assert_eq!(a.next_flow_after(top, copies[0]), Some(copies[1]), "front leaf of the next component");
    assert_eq!(a.next_flow_after(sub, copies[1]), Some(copies[2]));
    assert_eq!(a.next_flow_after(sub, copies[2]), Some(copies[3]), "continues after the parent");
    assert_eq!(a.next_flow_after(top, copies[3]), None);
}

#[test]
fn mark_label_bump_up_and_scope_break_recurse() {
    let mut a = BlockArena::new();
    let top = a.alloc(BlockKind::Graph(Vec::new()));
    let sub = a.alloc(BlockKind::Graph(Vec::new()));
    let x = a.alloc(BlockKind::Plain);
    let y = a.alloc(BlockKind::Plain);
    a.add_block(top, sub).unwrap();
    a.add_block(top, y).unwrap();
    a.add_block(sub, x).unwrap();
    a.mark_label_bump_up(top, true);
    assert!(a[top].is_label_bump_up() && a[sub].is_label_bump_up() && a[x].is_label_bump_up());
    assert!(!a[y].is_label_bump_up(), "only the first component gets the mark");
    a.mark_unstructured(top);
    a.scope_break(top, -1, -1);
}

// ---------------------------------------------------------------------------------------------
// Spanning tree, loops, dominators
// ---------------------------------------------------------------------------------------------

#[test]
fn diamond_dominators_and_reverse_post_order() {
    // Added out of order so that the sort has work to do: 0 entry, 1 merge, 2 and 3 branches.
    let mut g = graph(4, &[(0, 2), (0, 3), (2, 1), (3, 1)]);
    let roots = g.analyze();
    assert_eq!(roots, vec![g.b[0]]);
    g.ok();
    // RPO: entry first, merge last; indexes are positions
    let list = g.a.components(g.g).to_vec();
    assert_eq!(list[0], g.b[0]);
    assert_eq!(list[3], g.b[1]);
    for (i, &b) in list.iter().enumerate() {
        assert_eq!(g.a[b].index(), i as i32);
    }
    assert_eq!(g.idom(0), None);
    assert_eq!(g.idom(2), Some(0));
    assert_eq!(g.idom(3), Some(0));
    assert_eq!(g.idom(1), Some(0), "the merge point is dominated by the branch, not a side");
    // no loop edges, one tree edge per non-root block
    let tree = (0..4)
        .flat_map(|x| g.outs(x).into_iter().map(move |y| (x, y)))
        .filter(|&(x, y)| g.label(x, y) & edge_flags::TREE_EDGE != 0)
        .count();
    assert_eq!(tree, 3);
    assert!(!g.a[g.b[1]].has_loop_in() && !g.a[g.b[0]].has_loop_out());
    // dominance queries
    assert!(g.a.dominates(g.b[0], g.b[1]) && g.a.dominates(g.b[1], g.b[1]));
    assert!(!g.a.dominates(g.b[2], g.b[1]) && !g.a.dominates(g.b[1], g.b[0]));
    assert_eq!(g.a.find_common_block(g.b[2], g.b[3]), Some(g.b[0]));
    assert_eq!(g.a.find_common_block(g.b[2], g.b[2]), Some(g.b[2]));
    assert_eq!(g.a.find_common_block(g.b[0], g.b[1]), Some(g.b[0]));
    assert_eq!(g.a.find_common_block_of(&[g.b[2], g.b[3], g.b[1]]), g.b[0]);
    assert_eq!(g.a.find_common_block_of(&[g.b[2]]), g.b[2]);
    // marks are left clean
    assert!(list.iter().all(|&b| !g.a[b].is_mark()));
    // restrictedByConditional: the merge is reachable around either side
    assert!(g.a.restricted_by_conditional(g.b[2], g.b[0]), "single in edge");
    assert!(!g.a.restricted_by_conditional(g.b[1], g.b[0]));
}

#[test]
fn dominator_tree_depth_and_subtree() {
    // 0 -> 1 -> 2 -> 3, 1 -> 4, 4 -> 3
    let mut g = graph(5, &[(0, 1), (1, 2), (2, 3), (1, 4), (4, 3)]);
    g.analyze();
    assert_eq!(g.idom(3), Some(1));
    let (depth, max) = g.a.build_dom_depth(g.g);
    assert_eq!(max, 3, "0, 1, then 2/3/4 below 1");
    assert_eq!(depth[g.idx(0) as usize], 1);
    assert_eq!(depth[g.idx(1) as usize], 2);
    assert_eq!(depth[g.idx(3) as usize], 3);
    assert_eq!(*depth.last().unwrap(), 0);
    let child = g.a.build_dom_tree(g.g);
    assert_eq!(child.len(), 6);
    let kids: Vec<usize> = child[g.idx(1) as usize]
        .iter()
        .map(|c| g.b.iter().position(|b| b == c).unwrap())
        .collect();
    let mut sorted = kids.clone();
    sorted.sort();
    assert_eq!(sorted, vec![2, 3, 4]);
    assert_eq!(child[5], vec![g.b[0]], "the root has no dominator");
    let sub = g.a.build_dom_sub_tree(g.g, g.b[1]);
    assert_eq!(sub.len(), 4, "1 and everything it dominates");
    assert_eq!(sub[0], g.b[1]);
    assert!(!sub.contains(&g.b[0]));
}

#[test]
fn nested_loops_get_back_edges() {
    // 0 -> 1 -> 2 -> 3 -> 4 -> 5; 3 -> 2 (inner back edge); 4 -> 1 (outer back edge)
    let mut g = graph(6, &[(0, 1), (1, 2), (2, 3), (3, 2), (3, 4), (4, 1), (4, 5)]);
    g.analyze();
    g.ok();
    let back = edge_flags::BACK_EDGE | edge_flags::LOOP_EDGE;
    assert_eq!(g.label(3, 2) & back, back);
    assert_eq!(g.label(4, 1) & back, back);
    for &(x, y) in &[(0, 1), (1, 2), (2, 3), (3, 4), (4, 5)] {
        assert_eq!(g.label(x, y) & edge_flags::TREE_EDGE, edge_flags::TREE_EDGE, "{x}->{y}");
        assert_eq!(g.label(x, y) & edge_flags::LOOP_EDGE, 0);
    }
    assert!(g.a[g.b[2]].has_loop_in() && g.a[g.b[1]].has_loop_in());
    assert!(g.a[g.b[3]].has_loop_out() && g.a[g.b[4]].has_loop_out());
    assert!(!g.a[g.b[5]].has_loop_in());
    assert!(g.dag_without_loop_edges());
    // number of descendants in the spanning tree
    assert_eq!(g.a[g.b[0]].num_descendants(), 6);
    assert_eq!(g.a[g.b[2]].num_descendants(), 4);
    assert_eq!(g.a[g.b[5]].num_descendants(), 1);
    // header dominates body
    assert_eq!(g.idom(2), Some(1));
    assert_eq!(g.idom(4), Some(3));
    assert!(g.a.dominates(g.b[1], g.b[4]));
    assert!(g.a.dominates(g.b[2], g.b[3]));
    // an edge out of the loop is reachable in the DAG and not a loop edge
    assert!(g.a[g.b[4]].is_loop_out(g.a[g.b[4]].out_index_of(g.b[1]).unwrap()));
    assert!(!g.a[g.b[4]].is_loop_out(g.a[g.b[4]].out_index_of(g.b[5]).unwrap()));
}

#[test]
fn self_loop_is_a_back_edge() {
    let mut g = graph(2, &[(0, 1), (1, 1)]);
    g.analyze();
    assert_eq!(g.label(1, 1) & edge_flags::BACK_EDGE, edge_flags::BACK_EDGE);
    assert!(g.a[g.b[1]].has_loop_in() && g.a[g.b[1]].has_loop_out());
    assert_eq!(g.idom(1), Some(0));
}

#[test]
fn forward_and_cross_edges_are_labelled() {
    // 0 -> 1 -> 3, 0 -> 2 -> 3, 0 -> 3 (forward), 1 -> 2 (cross or forward depending on DFS)
    let mut g = graph(4, &[(0, 1), (0, 2), (0, 3), (1, 3), (2, 3)]);
    g.analyze();
    let f = |x, y| g.label(x, y);
    // DFS from 0 takes 1 first, then 3 through 1; so 0->3 is forward and 2->3 is cross
    assert_eq!(f(0, 1) & edge_flags::TREE_EDGE, edge_flags::TREE_EDGE);
    assert_eq!(f(1, 3) & edge_flags::TREE_EDGE, edge_flags::TREE_EDGE);
    assert_eq!(f(0, 2) & edge_flags::TREE_EDGE, edge_flags::TREE_EDGE);
    assert_eq!(f(0, 3) & edge_flags::FORWARD_EDGE, edge_flags::FORWARD_EDGE);
    assert_eq!(f(2, 3) & edge_flags::CROSS_EDGE, edge_flags::CROSS_EDGE);
    assert!(g.dag_without_loop_edges());
    assert_eq!(g.idom(3), Some(0));
}

#[test]
fn irreducible_graph_is_made_loop_free() {
    // The classic irreducible region: 0 -> 1, 0 -> 2, 1 <-> 2
    let mut g = graph(3, &[(0, 1), (0, 2), (1, 2), (2, 1)]);
    g.analyze();
    g.ok();
    let irreducible: Vec<(usize, usize)> = (0..3)
        .flat_map(|x| g.outs(x).into_iter().map(move |y| (x, y)))
        .filter(|&(x, y)| g.label(x, y) & edge_flags::IRREDUCIBLE != 0)
        .collect();
    assert_eq!(irreducible.len(), 1, "exactly one edge must go to make the graph reducible");
    assert!(g.dag_without_loop_edges(), "the remaining loop edges break every cycle");
    assert!(g.a[g.b[0]].is_irreducible_out(0) || g.a[g.b[0]].is_irreducible_out(1));
}

#[test]
fn irreducible_graph_entered_at_the_other_node() {
    // Same region, but 0 reaches the second loop node first: 0 -> 2 -> 1 -> 2, then 0 -> 1
    let mut g = graph(3, &[(0, 2), (0, 1), (1, 2), (2, 1)]);
    g.analyze();
    g.ok();
    let irreducible: Vec<(usize, usize)> = (0..3)
        .flat_map(|x| g.outs(x).into_iter().map(move |y| (x, y)))
        .filter(|&(x, y)| g.label(x, y) & edge_flags::IRREDUCIBLE != 0)
        .collect();
    assert_eq!(irreducible.len(), 1);
    assert!(g.dag_without_loop_edges());
    let list = g.a.components(g.g).to_vec();
    assert_eq!(list[0], g.b[0]);
    for (i, &b) in list.iter().enumerate() {
        assert_eq!(g.a[b].index(), i as i32);
    }
}

#[test]
fn unreachable_cycle_becomes_an_extra_root() {
    // 0 -> 1 reachable; 2 <-> 3 is a cycle nobody enters
    let mut g = graph(4, &[(0, 1), (2, 3), (3, 2)]);
    let roots = g.analyze();
    g.ok();
    assert_eq!(roots, vec![g.b[0], g.b[2]], "the entry stays first in the root list");
    assert_eq!(g.a.components(g.g), &[g.b[0], g.b[1], g.b[2], g.b[3]]);
    for i in 0..4 {
        assert_eq!(g.idx(i), i as i32);
    }
    assert!(g.dag_without_loop_edges());
    assert_eq!(g.label(3, 2) & edge_flags::BACK_EDGE, edge_flags::BACK_EDGE);
    // with two roots a virtual root is used and removed again
    let blocks_before = g.a.len();
    g.a.calc_forward_dominator(g.g, &roots).unwrap();
    assert_eq!(g.a.len(), blocks_before, "the virtual root is gone");
    g.ok();
}

#[test]
fn multiple_roots_dominators_follow_the_c_algorithm() {
    // list order [A, D, B, C] in reverse post order: A -> D, B <-> C (B is the second root)
    let mut g = graph(4, &[(0, 1), (2, 3), (3, 2)]);
    g.analyze();
    assert_eq!(g.idom(0), None);
    assert_eq!(g.idom(1), Some(0));
    assert_eq!(g.idom(2), None, "a root has no dominator once the virtual root is cut");
    assert_eq!(g.idom(3), Some(2));
}

#[test]
fn no_root_takes_the_first_block() {
    // a pure cycle: nothing has zero in edges
    let mut g = graph(3, &[(0, 1), (1, 2), (2, 0)]);
    let roots = g.analyze();
    assert_eq!(roots, vec![g.b[0]]);
    assert_eq!(g.label(2, 0) & edge_flags::BACK_EDGE, edge_flags::BACK_EDGE);
    assert_eq!(g.idom(0), None);
    assert_eq!(g.idom(2), Some(1));
}

#[test]
fn calc_loop_marks_a_cycle_breaking_set_of_edges() {
    let mut g = graph(4, &[(0, 1), (1, 2), (2, 3), (3, 1), (2, 1)]);
    g.a.calc_loop(g.g);
    assert!(g.dag_without_loop_edges());
    assert!(g.a.components(g.g).iter().all(|&b| g.a[b].flags() == 0), "marks cleaned up");
}

#[test]
fn collect_reachable_and_unreachable() {
    let mut g = graph(5, &[(0, 1), (1, 2), (3, 4)]);
    let mut r = g.a.collect_reachable(g.g, g.b[0], false);
    r.sort();
    let mut want = vec![g.b[0], g.b[1], g.b[2]];
    want.sort();
    assert_eq!(r, want);
    let un = g.a.collect_reachable(g.g, g.b[0], true);
    assert_eq!(un, vec![g.b[3], g.b[4]]);
    assert!(g.a.components(g.g).iter().all(|&b| !g.a[b].is_mark()));
}

#[test]
fn find_condition_finds_the_deciding_block() {
    // 0 -> {1, 2}; 1 -> 3; 2 -> 3
    let g = graph(4, &[(0, 1), (0, 2), (1, 3), (2, 3)]);
    let (cond, slot) = g.a.find_condition(g.b[3], 0, g.b[3], 1).unwrap();
    assert_eq!(cond, g.b[0]);
    assert_eq!(slot, 0, "edge 0 of block 3 comes from block 1, the first out edge of 0");
    // the same edge twice has no single conditional with a unique path
    let g2 = graph(3, &[(0, 1), (1, 2), (0, 2)]);
    assert_eq!(g2.a.find_condition(g2.b[2], 0, g2.b[2], 1).map(|(c, _)| c), Some(g2.b[0]));
}

#[test]
fn is_jump_target_compares_with_the_previous_index() {
    let mut g = graph(3, &[(0, 1), (1, 2)]);
    g.analyze();
    assert!(!g.a.is_jump_target(g.b[0]), "no in edges");
    assert!(!g.a.is_jump_target(g.b[1]) && !g.a.is_jump_target(g.b[2]), "pure fall-through");
    g.a.add_edge(g.g, g.b[0], g.b[2]).unwrap();
    assert!(g.a.is_jump_target(g.b[2]), "an edge from index 0 skips index 1");
}

// ---------------------------------------------------------------------------------------------
// Copies
// ---------------------------------------------------------------------------------------------

#[test]
fn build_copy_mirrors_the_graph() {
    let mut g = graph(4, &[(0, 1), (0, 2), (1, 3), (2, 3), (3, 1)]);
    g.analyze();
    g.a[g.b[1]].set_flag(block_flags::SWITCH_OUT);
    let c = g.a.alloc(BlockKind::Graph(Vec::new()));
    g.a.build_copy(c, g.g).unwrap();
    let copies = g.a.components(c).to_vec();
    assert_eq!(copies.len(), 4);
    for (i, &orig) in g.a.components(g.g).to_vec().iter().enumerate() {
        let cp = copies[i];
        assert_eq!(g.a[orig].copy_map(), Some(cp));
        assert_eq!(g.a[cp].block_type(), BlockType::Copy);
        assert_eq!(g.a[cp].index(), g.a[orig].index());
        assert_eq!(g.a[cp].parent(), Some(c));
        assert_eq!(g.a[cp].size_in(), g.a[orig].size_in());
        assert_eq!(g.a[cp].size_out(), g.a[orig].size_out());
        assert_eq!(g.a.sub_block(cp, 0), Some(orig));
        // every edge points at a copy
        for e in g.a[cp].in_edges().iter().chain(g.a[cp].out_edges()) {
            assert_eq!(g.a[e.point].parent(), Some(c));
        }
        // dominators are mapped too
        let d = g.a[orig].immed_dom().map(|d| g.a[d].copy_map().unwrap());
        assert_eq!(g.a[cp].immed_dom(), d);
        assert!(g.a[cp].flags() & g.a[orig].flags() == g.a[orig].flags());
    }
    for &cp in &copies {
        g.a.check_edges(cp).unwrap();
    }
    assert!(g.a.is_consistent(c));
    // front-leaf descent works from a structured block built over copies
    assert_eq!(g.a.get_front_leaf(copies[0]), Some(copies[0]));
}

#[test]
fn copy_of_a_wide_switch_is_marked_switch_out() {
    let mut g = graph(5, &[(0, 1), (0, 2), (0, 3), (0, 4)]);
    let c = g.a.alloc(BlockKind::Graph(Vec::new()));
    g.a.build_copy(c, g.g).unwrap();
    assert!(g.a[g.a.components(c)[0]].is_switch_out());
    assert!(!g.a[g.a.components(c)[1]].is_switch_out());
}

#[test]
fn clear_frees_nested_components() {
    let mut g = graph(3, &[(0, 1), (1, 2)]);
    let inner = g.a.alloc(BlockKind::Graph(Vec::new()));
    g.a.identify_internal(g.g, inner, &[g.b[1], g.b[2]]).unwrap();
    g.a.add_block(g.g, inner).unwrap();
    g.a[g.g].set_flag(block_flags::FINAL_TRANSFORM);
    g.a.clear(g.g);
    assert!(g.a.get(inner).is_none() && g.a.get(g.b[1]).is_none() && g.a.get(g.b[0]).is_none());
    assert!(g.a.components(g.g).is_empty());
    assert_eq!(g.a[g.g].flags(), 0);
    assert_eq!(g.a.len(), 1, "only the graph block itself is left");
}

// ---------------------------------------------------------------------------------------------
// Function fixture: ops and blocks
// ---------------------------------------------------------------------------------------------

struct Fx {
    mgr: AddrSpaceManager,
    tf: TypeFactory,
    int4: TypeId,
    f: FuncGraph,
}

fn fx() -> Fx {
    let mgr = arch();
    let env = TypeEnvironment {
        big_endian: false,
        default_size: 8,
        default_data_addr_size: 8,
        stack_pointer_size: Some(8),
        far_pointer: None,
        max_basetype_size: 10,
    };
    let mut tf = TypeFactory::new(env);
    tf.setup_sizes();
    tf.setup_core_types(CoreTypeSet::Sleigh).unwrap();
    let int4 = tf.get_base(4, Metatype::Int).unwrap();
    Fx { mgr, tf, int4, f: FuncGraph::new(UNIQ, 0x1000) }
}

impl Fx {
    fn block(&mut self) -> BlockId {
        let g = self.f.bblocks();
        self.f.blocks.new_block_basic(g).unwrap()
    }
    fn edge(&mut self, a: BlockId, b: BlockId) {
        let g = self.f.bblocks();
        self.f.blocks.add_edge(g, a, b).unwrap();
    }
    /// Structure the graph so that block indexes are positions.
    fn structure(&mut self) {
        let g = self.f.bblocks();
        let mut roots = Vec::new();
        self.f.blocks.structure_loops(g, &mut roots).unwrap();
        self.f.blocks.calc_forward_dominator(g, &roots).unwrap();
    }
    fn op(&mut self, code: OpCode, pc: u64, nin: usize) -> OpId {
        let op = self.f.ir.new_op(nin, ram(pc));
        self.f.ir.op_set_opcode(op, code);
        op
    }
    /// A new op appended to `blk`.
    fn put(&mut self, code: OpCode, pc: u64, nin: usize, blk: BlockId) -> OpId {
        let op = self.op(code, pc, nin);
        self.f.op_insert(op, blk, None).unwrap();
        op
    }
    fn vn(&mut self, size: i32, addr: Address) -> VarnodeId {
        self.f.ir.vbank.create(size, addr, self.int4, &self.mgr)
    }
    fn input(&mut self, size: i32, addr: Address) -> VarnodeId {
        let v = self.vn(size, addr);
        let IrGraph { vbank, obank } = &mut self.f.ir;
        vbank.set_input(v, &mut obank.view_mut(NoBlocks)).unwrap()
    }
    fn set_in(&mut self, op: OpId, vn: VarnodeId, slot: usize) {
        self.f.ir.op_set_input(op, vn, slot, &mut self.tf, &self.mgr).unwrap();
    }
    fn set_out(&mut self, op: OpId, size: i32, addr: Address) -> VarnodeId {
        let v = self.vn(size, addr);
        self.f.ir.op_set_output(op, v, &self.mgr).unwrap()
    }
    fn ops(&self, blk: BlockId) -> Vec<OpId> {
        self.f.blocks.iter_ops(blk, &self.f.ir.obank).collect()
    }
    /// Orders strictly increase along the block and every op names the block as its parent.
    fn check_block(&self, blk: BlockId) {
        let ops = self.ops(blk);
        let mut last = 0u32;
        for (i, &o) in ops.iter().enumerate() {
            let op = &self.f.ir.obank[o];
            assert_eq!(op.parent(), Some(blk));
            if i > 0 {
                assert!(op.order() > last, "order {} after {}", op.order(), last);
            }
            last = op.order();
        }
        assert_eq!(self.f.blocks.op_list(blk).len(), ops.len());
        let rev: Vec<OpId> = self.f.ir.obank.chain_iter(&self.f.blocks.op_list(blk), Chain::Basic).rev().collect();
        let mut fwd = ops.clone();
        fwd.reverse();
        assert_eq!(rev, fwd);
    }
}

// ---------------------------------------------------------------------------------------------
// Op insertion and removal
// ---------------------------------------------------------------------------------------------

#[test]
fn op_insert_sets_parent_alive_and_order() {
    let mut x = fx();
    let b = x.block();
    let a = x.put(OpCode::CpuiCopy, 0x10, 1, b);
    let c = x.put(OpCode::CpuiCopy, 0x14, 1, b);
    let m = x.op(OpCode::CpuiCopy, 0x12, 1);
    assert!(x.f.ir.obank[m].is_dead());
    x.f.op_insert(m, b, Some(c)).unwrap();
    assert!(!x.f.ir.obank[m].is_dead());
    assert_eq!(x.ops(b), vec![a, m, c]);
    x.check_block(b);
    let (oa, om, oc) = (x.f.ir.obank[a].order(), x.f.ir.obank[m].order(), x.f.ir.obank[c].order());
    assert_eq!(om, oc / 2 + oa / 2, "midway between its neighbours");
    assert_eq!(oa, 2 / 2 + 0x100_0002 / 2, "first op: between the minimum 2 and 2 + 0x1000000");
    // inserting an op that is alive is refused
    assert!(x.f.op_insert(m, b, None).is_err());
    assert_eq!(x.f.ir.obank.num_alive(), 3);
    x.f.ir.verify_integrity().unwrap();
}

#[test]
fn inserting_a_branchind_marks_the_block_as_a_switch() {
    let mut x = fx();
    let b = x.block();
    x.put(OpCode::CpuiCopy, 0x10, 1, b);
    assert!(!x.f.blocks[b].is_switch_out());
    x.put(OpCode::CpuiCbranch, 0x14, 2, b);
    assert!(!x.f.blocks[b].is_switch_out(), "only BRANCHIND");
    let b2 = x.block();
    x.put(OpCode::CpuiBranchind, 0x20, 1, b2);
    assert!(x.f.blocks[b2].is_switch_out());
}

#[test]
fn order_is_respaced_when_there_is_no_room() {
    let mut x = fx();
    let b = x.block();
    let first = x.put(OpCode::CpuiCopy, 0x10, 1, b);
    // Keep inserting at the front: the gap between 2 and the first order halves every time.
    for i in 0..40u64 {
        let front = x.f.blocks.op_list(b).first().unwrap();
        let op = x.op(OpCode::CpuiCopy, 0x100 + i, 1);
        x.f.op_insert(op, b, Some(front)).unwrap();
        x.check_block(b);
    }
    assert_eq!(x.ops(b).len(), 41);
    assert_eq!(x.f.blocks.op_list(b).last(), Some(first));
    // orders were spread over the whole range at least once
    let last_order = x.f.ir.obank[first].order();
    assert!(last_order > 0x1000_0000);
}

#[test]
fn append_at_the_very_end_of_the_order_range_does_not_wrap() {
    let mut x = fx();
    let b = x.block();
    let a = x.put(OpCode::CpuiCopy, 0x10, 1, b);
    x.f.ir.obank[a].set_order(u32::MAX - 5);
    let c = x.put(OpCode::CpuiCopy, 0x14, 1, b);
    x.check_block(b);
    assert!(x.f.ir.obank[c].order() > x.f.ir.obank[a].order());
}

#[test]
fn set_order_spreads_evenly() {
    let mut x = fx();
    let b = x.block();
    let ops: Vec<OpId> = (0..4).map(|i| x.put(OpCode::CpuiCopy, 0x10 + i, 1, b)).collect();
    x.f.blocks.set_order(b, &mut x.f.ir.obank).unwrap();
    let step = u32::MAX / 4 - 1;
    for (i, &o) in ops.iter().enumerate() {
        assert_eq!(x.f.ir.obank[o].order(), step * (i as u32 + 1));
    }
}

#[test]
fn op_uninsert_returns_the_op_to_the_dead_list() {
    let mut x = fx();
    let b = x.block();
    let a = x.put(OpCode::CpuiCopy, 0x10, 1, b);
    let c = x.put(OpCode::CpuiCopy, 0x14, 1, b);
    let d = x.put(OpCode::CpuiCopy, 0x18, 1, b);
    x.f.op_uninsert(c).unwrap();
    assert_eq!(x.ops(b), vec![a, d]);
    assert!(x.f.ir.obank[c].is_dead());
    assert_eq!(x.f.ir.obank[c].parent(), None);
    x.check_block(b);
    assert_eq!(x.f.ir.obank.num_dead(), 1);
    assert!(x.f.op_uninsert(c).is_err(), "no longer in a block");
    // reinsert
    x.f.op_insert(c, b, Some(d)).unwrap();
    assert_eq!(x.ops(b), vec![a, c, d]);
    x.check_block(b);
}

#[test]
fn op_unlink_detaches_varnodes_and_block() {
    let mut x = fx();
    let b = x.block();
    let input = x.input(4, reg(0));
    let op = x.put(OpCode::CpuiCopy, 0x10, 1, b);
    x.set_in(op, input, 0);
    let out = x.set_out(op, 4, reg(8));
    x.f.ir.verify_integrity().unwrap();
    x.f.op_unlink(op, &x.mgr).unwrap();
    assert!(x.f.ir.obank[op].is_dead());
    assert_eq!(x.f.ir.obank[op].parent(), None);
    assert!(x.f.ir.obank[op].output().is_none());
    assert!(x.f.ir.obank[op].input(0).is_none());
    assert!(x.f.ir.vbank[input].has_no_descend());
    assert!(x.f.ir.vbank[out].def().is_none());
    assert!(x.ops(b).is_empty());
    x.f.ir.verify_integrity().unwrap();
    // unlinking an op that is already out of a block is fine
    x.f.op_unlink(op, &x.mgr).unwrap();
}

#[test]
fn op_destroy_removes_varnodes_and_block_link() {
    let mut x = fx();
    let b = x.block();
    let input = x.input(4, reg(0));
    let op = x.put(OpCode::CpuiCopy, 0x10, 1, b);
    x.set_in(op, input, 0);
    let out = x.set_out(op, 4, reg(8));
    x.f.op_destroy(op, &x.mgr).unwrap();
    assert!(x.f.ir.vbank.get(out).is_none());
    assert!(x.f.ir.obank[op].is_dead());
    assert!(x.ops(b).is_empty());
    assert!(x.f.ir.vbank[input].has_no_descend());
    x.f.ir.verify_integrity().unwrap();
}

#[test]
fn insert_before_stays_ahead_of_indirects() {
    let mut x = fx();
    let b = x.block();
    let ind1 = x.put(OpCode::CpuiIndirect, 0x10, 2, b);
    let ind2 = x.put(OpCode::CpuiIndirect, 0x10, 2, b);
    let call = x.put(OpCode::CpuiCall, 0x10, 1, b);
    let copy = x.op(OpCode::CpuiCopy, 0x10, 1);
    x.f.op_insert_before(copy, call).unwrap();
    assert_eq!(x.ops(b), vec![copy, ind1, ind2, call], "before the INDIRECTs of the call");
    // an INDIRECT goes immediately before the op
    let ind3 = x.op(OpCode::CpuiIndirect, 0x10, 2);
    x.f.op_insert_before(ind3, call).unwrap();
    assert_eq!(x.ops(b), vec![copy, ind1, ind2, ind3, call]);
    x.check_block(b);
}

#[test]
fn insert_after_stays_behind_multiequals() {
    let mut x = fx();
    let b = x.block();
    let m1 = x.put(OpCode::CpuiMultiequal, 0x10, 2, b);
    let m2 = x.put(OpCode::CpuiMultiequal, 0x10, 2, b);
    let add = x.put(OpCode::CpuiIntAdd, 0x10, 2, b);
    let copy = x.op(OpCode::CpuiCopy, 0x10, 1);
    x.f.op_insert_after(copy, m1).unwrap();
    assert_eq!(x.ops(b), vec![m1, m2, copy, add], "after all the MULTIEQUALs");
    // a MULTIEQUAL really goes right after
    let m3 = x.op(OpCode::CpuiMultiequal, 0x10, 2);
    x.f.op_insert_after(m3, m1).unwrap();
    assert_eq!(x.ops(b), vec![m1, m3, m2, copy, add]);
    x.check_block(b);
}

#[test]
fn insert_after_an_indirect_goes_after_the_op_it_belongs_to() {
    let mut x = fx();
    let b = x.block();
    let store = x.put(OpCode::CpuiStore, 0x10, 3, b);
    let ind = x.put(OpCode::CpuiIndirect, 0x10, 2, b);
    let next = x.put(OpCode::CpuiCopy, 0x14, 1, b);
    // INDIRECT's input 1 is the iop of the store
    let iop = x.f.ir.new_varnode_iop(store, &mut x.tf, &x.mgr).unwrap();
    x.set_in(ind, iop, 1);
    let copy = x.op(OpCode::CpuiCopy, 0x18, 1);
    x.f.op_insert_after(copy, ind).unwrap();
    // the store is not dead, so the new op is inserted after the store, ahead of its INDIRECT
    assert_eq!(x.ops(b), vec![store, copy, ind, next]);
}

#[test]
fn insert_begin_and_end_respect_markers_and_branches() {
    let mut x = fx();
    let b = x.block();
    let m = x.put(OpCode::CpuiMultiequal, 0x10, 2, b);
    let add = x.put(OpCode::CpuiIntAdd, 0x14, 2, b);
    let br = x.put(OpCode::CpuiCbranch, 0x18, 2, b);
    let c1 = x.op(OpCode::CpuiCopy, 0x1c, 1);
    x.f.op_insert_begin(c1, b).unwrap();
    assert_eq!(x.ops(b), vec![m, c1, add, br], "after the MULTIEQUAL");
    let m2 = x.op(OpCode::CpuiMultiequal, 0x1c, 2);
    x.f.op_insert_begin(m2, b).unwrap();
    assert_eq!(x.ops(b)[0], m2, "a MULTIEQUAL goes first");
    let c2 = x.op(OpCode::CpuiCopy, 0x20, 1);
    x.f.op_insert_end(c2, b).unwrap();
    let o = x.ops(b);
    assert_eq!(o[o.len() - 1], br, "the branch stays last");
    assert_eq!(o[o.len() - 2], c2);
    // no branch: really at the end
    let b2 = x.block();
    x.put(OpCode::CpuiCopy, 0x30, 1, b2);
    let c3 = x.op(OpCode::CpuiCopy, 0x34, 1);
    x.f.op_insert_end(c3, b2).unwrap();
    assert_eq!(x.ops(b2)[1], c3);
    // empty block
    let b3 = x.block();
    let c4 = x.op(OpCode::CpuiCopy, 0x38, 1);
    x.f.op_insert_end(c4, b3).unwrap();
    assert_eq!(x.ops(b3), vec![c4]);
    x.check_block(b);
    x.check_block(b2);
}

// ---------------------------------------------------------------------------------------------
// Basic block queries
// ---------------------------------------------------------------------------------------------

#[test]
fn address_ranges_of_a_basic_block() {
    let mut x = fx();
    let b = x.block();
    assert!(x.f.blocks.get_start(b).is_invalid() && x.f.blocks.get_stop(b).is_invalid());
    x.f.blocks.set_initial_range(b, ram(0x100), ram(0x10f)).unwrap();
    assert_eq!(x.f.blocks.get_start(b), ram(0x100));
    assert_eq!(x.f.blocks.get_stop(b), ram(0x10f));
    assert!(x.f.blocks.contains_addr(b, ram(0x10f)) && !x.f.blocks.contains_addr(b, ram(0x110)));
    // the entry is the start of the single range
    assert_eq!(x.f.blocks.entry_addr(b, &x.f.ir.obank), ram(0x100));
    let b2 = x.block();
    x.f.blocks.copy_range(b2, b).unwrap();
    x.f.blocks.set_initial_range(b, ram(0x200), ram(0x20f)).unwrap();
    x.f.blocks.merge_range(b2, b).unwrap();
    assert_eq!(x.f.blocks[b2].as_basic().unwrap().cover().num_ranges(), 2);
    assert_eq!(x.f.blocks.get_stop(b2), ram(0x20f));
    // with several ranges the entry is the range of the first op
    assert!(x.f.blocks.entry_addr(b2, &x.f.ir.obank).is_invalid(), "empty");
    x.put(OpCode::CpuiCopy, 0x204, 1, b2);
    assert_eq!(x.f.blocks.entry_addr(b2, &x.f.ir.obank), ram(0x200));
    // an op outside every range gives its own address
    let b3 = x.block();
    x.f.blocks.copy_range(b3, b2).unwrap();
    x.put(OpCode::CpuiCopy, 0x900, 1, b3);
    assert_eq!(x.f.blocks.entry_addr(b3, &x.f.ir.obank), ram(0x900));
    // other kinds have no addresses
    let g = x.f.bblocks();
    assert!(x.f.blocks.get_start(g).is_invalid());
    assert!(x.f.blocks.set_initial_range(g, ram(0), ram(1)).is_err());
}

#[test]
fn has_only_markers_and_is_do_nothing() {
    let mut x = fx();
    let (p, b, q) = (x.block(), x.block(), x.block());
    x.edge(p, b);
    x.edge(b, q);
    x.put(OpCode::CpuiMultiequal, 0x10, 2, b);
    x.put(OpCode::CpuiIndirect, 0x10, 2, b);
    x.put(OpCode::CpuiBranch, 0x14, 1, b);
    assert!(x.f.blocks.has_only_markers(b, &x.f.ir.obank));
    assert!(x.f.blocks.is_do_nothing(b, &x.f.ir.obank));
    assert!(!x.f.blocks.is_do_nothing(p, &x.f.ir.obank), "no in edges");
    assert!(!x.f.blocks.is_do_nothing(q, &x.f.ir.obank), "no out edge");
    // a real op ends it
    let c = x.put(OpCode::CpuiCopy, 0x18, 1, b);
    assert!(!x.f.blocks.has_only_markers(b, &x.f.ir.obank));
    assert!(!x.f.blocks.is_do_nothing(b, &x.f.ir.obank));
    x.f.op_uninsert(c).unwrap();
    assert!(x.f.blocks.is_do_nothing(b, &x.f.ir.obank));
    // an indirect jump is never removed
    let (p2, b2, q2) = (x.block(), x.block(), x.block());
    x.edge(p2, b2);
    x.edge(b2, q2);
    x.put(OpCode::CpuiBranchind, 0x30, 1, b2);
    assert!(x.f.blocks.has_only_markers(b2, &x.f.ir.obank));
    assert!(!x.f.blocks.is_do_nothing(b2, &x.f.ir.obank));
}

#[test]
fn a_switch_target_that_merges_flow_is_not_do_nothing() {
    let mut x = fx();
    let (sw, t, other, join) = (x.block(), x.block(), x.block(), x.block());
    x.edge(sw, t);
    x.edge(sw, other);
    x.edge(t, join);
    x.edge(other, join);
    x.put(OpCode::CpuiBranch, 0x10, 1, t);
    x.put(OpCode::CpuiBranchind, 0x20, 1, sw);
    assert!(x.f.blocks[sw].is_switch_out());
    assert!(!x.f.blocks.is_do_nothing(t, &x.f.ir.obank), "its edge may carry a unique value");
    // without the merge it can go
    let (sw2, t2, other2, join2) = (x.block(), x.block(), x.block(), x.block());
    x.edge(sw2, t2);
    x.edge(sw2, other2);
    x.edge(t2, join2);
    x.put(OpCode::CpuiBranchind, 0x40, 1, sw2);
    assert!(x.f.blocks.is_do_nothing(t2, &x.f.ir.obank));
}

#[test]
fn is_complex_counts_statements() {
    let mut x = fx();
    let (b, s1, s2) = (x.block(), x.block(), x.block());
    x.edge(b, s1);
    x.edge(b, s2);
    let i = x.input(4, reg(0));
    let c1 = x.put(OpCode::CpuiCopy, 0x10, 1, b);
    x.set_in(c1, i, 0);
    let _o1 = x.set_out(c1, 4, reg(8)); // no descendants: a statement
    x.put(OpCode::CpuiCbranch, 0x14, 2, b);
    // the branch counts one (two out edges), the copy one: two statements, not complex
    assert!(!x.f.blocks.is_complex(b, &x.f.ir, 2));
    let c2 = x.put(OpCode::CpuiCopy, 0x18, 1, b);
    x.set_in(c2, i, 0);
    let _o2 = x.set_out(c2, 4, reg(16));
    assert!(x.f.blocks.is_complex(b, &x.f.ir, 2), "three statements");
    // markers and flow breaks do not count; an implied value used once inside does not either
    let (c, d) = (x.block(), x.block());
    x.edge(c, d);
    x.put(OpCode::CpuiMultiequal, 0x30, 2, c);
    let t = x.put(OpCode::CpuiCopy, 0x34, 1, c);
    x.set_in(t, i, 0);
    let tv = x.set_out(t, 4, ram(0x1000));
    let _ = tv;
    let used = x.put(OpCode::CpuiCopy, 0x38, 1, c);
    let tv2 = x.f.ir.obank[t].output().unwrap();
    x.set_in(used, tv2, 0);
    let _uo = x.set_out(used, 4, reg(24));
    x.put(OpCode::CpuiBranch, 0x3c, 1, c);
    // t is read once in the block (not a statement); `used` has no reader (statement): one
    assert!(!x.f.blocks.is_complex(c, &x.f.ir, 1));
    // a block graph is always complex
    let g = x.f.bblocks();
    assert!(x.f.blocks.is_complex(g, &x.f.ir, 1));
}

#[test]
fn no_intervening_statement_checks_uses_outside() {
    let mut x = fx();
    let (b, o) = (x.block(), x.block());
    x.edge(b, o);
    let i = x.input(4, reg(0));
    let t = x.put(OpCode::CpuiIntAdd, 0x10, 2, b);
    x.set_in(t, i, 0);
    let k = x.f.ir.new_constant(4, 1, &mut x.tf, &x.mgr).unwrap();
    x.set_in(t, k, 1);
    let tv = x.f.ir.vbank.create_unique(4, x.int4, &x.mgr);
    let tv = x.f.ir.op_set_output(t, tv, &x.mgr).unwrap();
    let cp = x.put(OpCode::CpuiCopy, 0x14, 1, b);
    x.set_in(cp, tv, 0);
    let cv = x.f.ir.vbank.create_unique(4, x.int4, &x.mgr);
    x.f.ir.op_set_output(cp, cv, &x.mgr).unwrap();
    x.put(OpCode::CpuiBranch, 0x18, 1, b);
    assert!(x.f.blocks.no_intervening_statement(b, &x.f.ir), "values stay in the block");
    // a read of the sum from another block is a statement
    let u = x.put(OpCode::CpuiCopy, 0x40, 1, o);
    x.set_in(u, tv, 0);
    assert!(!x.f.blocks.no_intervening_statement(b, &x.f.ir));
    // calls and stores are statements
    let b2 = x.block();
    x.put(OpCode::CpuiStore, 0x50, 3, b2);
    assert!(!x.f.blocks.no_intervening_statement(b2, &x.f.ir));
    let b3 = x.block();
    x.put(OpCode::CpuiCall, 0x60, 1, b3);
    assert!(!x.f.blocks.no_intervening_statement(b3, &x.f.ir));
    let b4 = x.block();
    x.put(OpCode::CpuiMultiequal, 0x70, 2, b4);
    x.put(OpCode::CpuiBranch, 0x74, 1, b4);
    assert!(x.f.blocks.no_intervening_statement(b4, &x.f.ir));
}

#[test]
fn find_multiequal_and_earliest_use() {
    let mut x = fx();
    let (b, o) = (x.block(), x.block());
    x.edge(o, b);
    let v1 = x.input(4, reg(0));
    let v2 = x.input(4, reg(8));
    let m = x.put(OpCode::CpuiMultiequal, 0x10, 2, b);
    x.set_in(m, v1, 0);
    x.set_in(m, v2, 1);
    assert_eq!(x.f.blocks.find_multiequal(b, &[v1, v2], &x.f.ir), Some(m));
    assert_eq!(x.f.blocks.find_multiequal(b, &[v1, v1], &x.f.ir), None, "inputs differ");
    assert_eq!(x.f.blocks.find_multiequal(o, &[v1, v2], &x.f.ir), None, "other block");
    // earliest use: v1 is read by two ops of b
    let r1 = x.put(OpCode::CpuiCopy, 0x20, 1, b);
    x.set_in(r1, v1, 0);
    let r2 = x.op(OpCode::CpuiCopy, 0x24, 1);
    x.f.op_insert_begin(r2, b).unwrap(); // after the MULTIEQUAL but before r1
    x.set_in(r2, v1, 0);
    assert_eq!(x.f.blocks.earliest_use(b, v1, &x.f.ir), Some(m), "the MULTIEQUAL is first");
    assert_eq!(x.f.blocks.earliest_use(b, v2, &x.f.ir), Some(m));
    x.set_in(m, v2, 0); // the MULTIEQUAL no longer reads v1
    assert_eq!(x.f.blocks.earliest_use(b, v1, &x.f.ir), Some(r2));
    // read from another block only
    assert_eq!(x.f.blocks.earliest_use(o, v1, &x.f.ir), None);
}

#[test]
fn lift_verify_unroll_checks_matching_definitions() {
    let mut x = fx();
    let b = x.block();
    let base1 = x.input(4, reg(0));
    let base2 = x.input(4, reg(8));
    let mut defs = Vec::new();
    for (i, base) in [base1, base2].into_iter().enumerate() {
        let add = x.put(OpCode::CpuiIntAdd, 0x10 + 4 * i as u64, 2, b);
        x.set_in(add, base, 0);
        let k = x.f.ir.new_constant(4, 7, &mut x.tf, &x.mgr).unwrap();
        x.set_in(add, k, 1);
        defs.push(x.set_out(add, 4, reg(0x20 + 8 * i as u64)));
    }
    let mut arr = defs.clone();
    assert!(BlockArena::lift_verify_unroll(&mut arr, 0, &x.f.ir));
    assert_eq!(arr, vec![base1, base2], "replaced by the input in the slot");
    // a different constant fails
    let sub = x.put(OpCode::CpuiIntAdd, 0x30, 2, b);
    x.set_in(sub, base1, 0);
    let k = x.f.ir.new_constant(4, 9, &mut x.tf, &x.mgr).unwrap();
    x.set_in(sub, k, 1);
    let sv = x.set_out(sub, 4, reg(0x40));
    let mut arr = vec![defs[0], sv];
    assert!(!BlockArena::lift_verify_unroll(&mut arr, 0, &x.f.ir));
    // a different op-code fails
    let cp = x.put(OpCode::CpuiCopy, 0x34, 1, b);
    x.set_in(cp, base1, 0);
    let cv = x.set_out(cp, 4, reg(0x48));
    let mut arr = vec![defs[0], cv];
    assert!(!BlockArena::lift_verify_unroll(&mut arr, 0, &x.f.ir));
    // an input is not written
    let mut arr = vec![base1, defs[0]];
    assert!(!BlockArena::lift_verify_unroll(&mut arr, 0, &x.f.ir));
}

#[test]
fn unblocked_multi_detects_hidden_copies() {
    // P -> X -> Y and P -> Y: removing X leaves two edges P -> Y into Y's MULTIEQUAL
    let build = |same: bool| {
        let mut x = fx();
        let (p, bx, y) = (x.block(), x.block(), x.block());
        x.edge(p, bx);
        x.edge(p, y);
        x.edge(bx, y);
        let vp = x.input(4, reg(0));
        let vx = if same { vp } else { x.input(4, reg(8)) };
        let m = x.put(OpCode::CpuiMultiequal, 0x10, 2, y);
        x.set_in(m, vp, 0); // from P
        x.set_in(m, vx, 1); // from X
        (x, bx, y)
    };
    let (x, bx, _) = build(true);
    assert!(x.f.blocks.unblocked_multi(bx, 0, &x.f.ir), "both edges carry the same value");
    let (x, bx, _) = build(false);
    assert!(!x.f.blocks.unblocked_multi(bx, 0, &x.f.ir), "different values: X does something");
    // a block whose predecessors do not also reach the exit is trivially fine
    let mut x = fx();
    let (p, bx, y) = (x.block(), x.block(), x.block());
    x.edge(p, bx);
    x.edge(bx, y);
    assert!(x.f.blocks.unblocked_multi(bx, 0, &x.f.ir));
}

#[test]
fn unblocked_multi_looks_through_a_multiequal_in_the_block() {
    // X holds MULTIEQUAL(a, b) from (P, Q); Y's MULTIEQUAL(v, xv) from (P, X): vnremove = xv's
    // definition is a MULTIEQUAL in X, so it is replaced by its input from P.
    let mut x = fx();
    let (p, q, bx, y) = (x.block(), x.block(), x.block(), x.block());
    x.edge(p, bx);
    x.edge(q, bx);
    x.edge(p, y);
    x.edge(bx, y);
    let a = x.input(4, reg(0));
    let b = x.input(4, reg(8));
    let mx = x.put(OpCode::CpuiMultiequal, 0x10, 2, bx);
    x.set_in(mx, a, 0);
    x.set_in(mx, b, 1);
    let xv = x.set_out(mx, 4, reg(0x10));
    let my = x.put(OpCode::CpuiMultiequal, 0x20, 2, y);
    x.set_in(my, a, 0); // from P: the same value that X's MULTIEQUAL takes from P
    x.set_in(my, xv, 1);
    assert!(x.f.blocks.unblocked_multi(bx, 0, &x.f.ir));
    // with a different value on the P edge it is blocked
    let c = x.input(4, reg(0x18));
    x.f.ir.op_set_input(my, c, 0, &mut x.tf, &x.mgr).unwrap();
    assert!(!x.f.blocks.unblocked_multi(bx, 0, &x.f.ir));
}

// ---------------------------------------------------------------------------------------------
// negateCondition and flow
// ---------------------------------------------------------------------------------------------

#[test]
fn negate_condition_flips_the_branch_and_the_edges() {
    let mut x = fx();
    let (b, t, f) = (x.block(), x.block(), x.block());
    x.edge(b, f);
    x.edge(b, t);
    let br = x.put(OpCode::CpuiCbranch, 0x10, 2, b);
    assert!(!x.f.ir.obank[br].is_boolean_flip() && !x.f.ir.obank[br].is_fallthru_true());
    let changed = x.f.blocks.negate_condition(b, true, &mut x.f.ir.obank);
    assert!(changed, "a basic block changes data-flow");
    assert!(x.f.ir.obank[br].is_boolean_flip() && x.f.ir.obank[br].is_fallthru_true());
    assert_eq!(x.f.blocks[b].false_out(), t);
    assert_eq!(x.f.blocks.next_in_flow(b, &x.f.ir.obank), Some(f), "fallthru_true picks the second");
    assert_eq!(x.f.blocks.get_split_point(b), Some(b));
    assert_eq!(x.f.blocks.get_split_point(t), None);
    x.f.blocks.check_edges(b).unwrap();
    // plain blocks only swap at the top or bottom of the hierarchy
    let mut g = graph(3, &[(0, 1), (0, 2)]);
    let mut bank = PcodeOpBank::new();
    assert!(!g.a.negate_condition(g.b[0], false, &mut bank));
    assert_eq!(g.outs(0), vec![1, 2]);
    assert!(!g.a.negate_condition(g.b[0], true, &mut bank));
    assert_eq!(g.outs(0), vec![2, 1]);
    // flip in place leaves the flip flag unset and toggles fallthru
    x.f.blocks.flip_in_place_execute(b, &mut x.f.ir.obank);
    assert!(!x.f.ir.obank[br].is_boolean_flip() && !x.f.ir.obank[br].is_fallthru_true());
    assert_eq!(x.f.blocks[b].false_out(), f);
}

#[test]
fn next_in_flow_and_copy_negation() {
    let mut x = fx();
    let (a, b, c) = (x.block(), x.block(), x.block());
    x.edge(a, b);
    assert_eq!(x.f.blocks.next_in_flow(a, &x.f.ir.obank), Some(b));
    assert_eq!(x.f.blocks.next_in_flow(b, &x.f.ir.obank), None);
    x.edge(a, c);
    assert_eq!(x.f.blocks.next_in_flow(a, &x.f.ir.obank), None, "no CBRANCH");
    let br = x.put(OpCode::CpuiCbranch, 0x10, 2, a);
    assert_eq!(x.f.blocks.next_in_flow(a, &x.f.ir.obank), Some(b));
    // a copy negates its original (top) and then itself according to `toporbottom`
    let cg = x.f.blocks.alloc(BlockKind::Graph(Vec::new()));
    let g = x.f.bblocks();
    x.f.blocks.build_copy(cg, g).unwrap();
    let ca = x.f.blocks[a].copy_map().unwrap();
    assert_eq!(x.f.blocks.last_op_of(ca), Some(br), "a copy answers for its original");
    assert_eq!(x.f.blocks.first_op_of(ca), Some(br));
    let before = x.f.blocks[ca].false_out();
    assert!(x.f.blocks.negate_condition(ca, true, &mut x.f.ir.obank));
    assert!(x.f.ir.obank[br].is_boolean_flip());
    assert_ne!(x.f.blocks[ca].false_out(), before, "the copy's own edges flip too");
    assert_eq!(x.f.blocks[a].false_out(), c, "and so do the original's");
}

#[test]
fn compare_final_order_puts_entry_first_and_returns_last() {
    let mut x = fx();
    let (e, r, n1, n2) = (x.block(), x.block(), x.block(), x.block());
    x.put(OpCode::CpuiReturn, 0x10, 1, r);
    x.put(OpCode::CpuiCopy, 0x20, 1, n1);
    for (i, b) in [e, r, n1, n2].into_iter().enumerate() {
        x.f.blocks[b].set_index(i as i32);
    }
    let ob = &x.f.ir.obank;
    assert!(x.f.blocks.compare_final_order(e, r, ob) && !x.f.blocks.compare_final_order(r, e, ob));
    assert!(!x.f.blocks.compare_final_order(r, n1, ob), "returns last");
    assert!(x.f.blocks.compare_final_order(n1, r, ob));
    assert!(!x.f.blocks.compare_final_order(r, n2, ob));
    assert!(x.f.blocks.compare_final_order(n2, r, ob));
    assert!(x.f.blocks.compare_final_order(n1, n2, ob), "otherwise by index");
    // orderBlocks agrees
    let g = x.f.bblocks();
    x.f.blocks.order_blocks(g, &x.f.ir.obank);
    assert_eq!(x.f.blocks.components(g), &[e, n1, n2, r]);
}

// ---------------------------------------------------------------------------------------------
// Immediate copies
// ---------------------------------------------------------------------------------------------

#[test]
fn copy_immed_marks_the_edge_and_the_op() {
    let mut x = fx();
    let (a, b, c, d) = (x.block(), x.block(), x.block(), x.block());
    x.edge(a, b);
    x.edge(a, c);
    x.edge(b, d);
    x.edge(c, d);
    let m = x.put(OpCode::CpuiMultiequal, 0x40, 2, d);
    assert!(!x.f.has_copy_immed(m, 0) && !x.f.has_copy_immed(m, 1));
    assert!(x.f.blocks.has_no_immediate_copy(b, 0, &x.f.ir.obank));
    x.f.set_copy_immed(m, 1); // from c
    assert!(x.f.has_copy_immed(m, 1));
    assert!(!x.f.has_copy_immed(m, 0), "only the slot that was marked");
    assert!(x.f.blocks[c].has_immed_copy_edge(0));
    assert!(!x.f.blocks[b].has_immed_copy_edge(0));
    assert!(x.f.blocks.has_no_immediate_copy(b, 0, &x.f.ir.obank));
    assert!(!x.f.blocks.has_no_immediate_copy(c, 0, &x.f.ir.obank));
    // the label is on both halves of the edge
    assert!(x.f.blocks[d].in_edges()[1].label & edge_flags::IMMED_COPY != 0);
    x.f.blocks.check_edges(d).unwrap();
}

// ---------------------------------------------------------------------------------------------
// Covers through a real block graph
// ---------------------------------------------------------------------------------------------

fn cb(start: CoverPoint, stop: CoverPoint) -> CoverBlock {
    let mut c = CoverBlock::new();
    c.set_begin(start);
    c.set_end(stop);
    c
}

#[test]
fn parent_index_follows_block_indexes() {
    let mut x = fx();
    let (a, b, c, d) = (x.block(), x.block(), x.block(), x.block());
    x.edge(a, b);
    x.edge(a, c);
    x.edge(b, d);
    x.edge(c, d);
    x.structure();
    let g = x.f.bblocks();
    let list = x.f.blocks.components(g).to_vec();
    assert_eq!(list[0], a);
    assert_eq!(list[3], d);
    let ops: Vec<OpId> = [a, b, c, d]
        .iter()
        .enumerate()
        .map(|(i, &bl)| x.put(OpCode::CpuiCopy, 0x10 * (i as u64 + 1), 1, bl))
        .collect();
    let view = x.f.view();
    for (i, &bl) in [a, b, c, d].iter().enumerate() {
        assert_eq!(view.parent_index(ops[i]), x.f.blocks[bl].index());
        assert_eq!(list[x.f.blocks[bl].index() as usize], bl, "index is the position");
    }
    // BlockView over the same graph
    assert_eq!(view.num_in(3), 2);
    let mut preds = vec![view.in_index(3, 0), view.in_index(3, 1)];
    preds.sort();
    assert_eq!(preds, vec![1, 2]);
    assert_eq!(view.num_in(0), 0);
    // an op outside any block reads as -1
    let dead = x.op(OpCode::CpuiCopy, 0x99, 1);
    assert_eq!(x.f.view().parent_index(dead), -1);
}

#[test]
fn cover_across_a_diamond_with_multiequal() {
    let mut x = fx();
    let (a, b, c, d) = (x.block(), x.block(), x.block(), x.block());
    x.edge(a, b); // d's in slot 0 comes from b
    x.edge(a, c);
    x.edge(b, d);
    x.edge(c, d);
    x.structure();
    let def = x.put(OpCode::CpuiCopy, 0x10, 1, a);
    x.put(OpCode::CpuiCbranch, 0x14, 2, a);
    let src = x.input(4, reg(0x40));
    x.set_in(def, src, 0);
    let v = x.set_out(def, 4, reg(0));
    let other = x.input(4, reg(8));
    let phi = x.put(OpCode::CpuiMultiequal, 0x40, 2, d);
    // slot 0 is the edge from b (first in edge of d), slot 1 from c
    let pred0 = x.f.blocks[d].in_block(0);
    assert_eq!(pred0, b);
    x.set_in(phi, v, 0);
    x.set_in(phi, other, 1);
    let mut cover = Cover::new();
    cover.rebuild(v, &x.f.ir.vbank, &x.f.view());
    let ia = x.f.blocks[a].index();
    let ib = x.f.blocks[b].index();
    let ic = x.f.blocks[c].index();
    let id = x.f.blocks[d].index();
    let mut all = CoverBlock::new();
    all.set_all();
    assert_eq!(cover.cover_block(ia), cb(CoverPoint::Op(def), CoverPoint::End));
    assert_eq!(cover.cover_block(ib), all, "the branch the value flows through");
    assert!(cover.cover_block(ic).is_empty(), "the other branch is not covered");
    assert_eq!(cover.cover_block(id), cb(CoverPoint::Begin, CoverPoint::Op(phi)));
    // the same cover, with the second input
    let mut cover2 = Cover::new();
    cover2.rebuild(other, &x.f.ir.vbank, &x.f.view());
    assert_eq!(cover2.cover_block(ic), all);
    assert!(cover2.cover_block(ib).is_empty());
}

#[test]
fn cover_around_a_loop_uses_real_back_edges() {
    // a -> h -> body -> h; h -> exit. A value defined in a and read in body covers h as well.
    let mut x = fx();
    let (a, h, body, exit) = (x.block(), x.block(), x.block(), x.block());
    x.edge(a, h);
    x.edge(h, body);
    x.edge(body, h);
    x.edge(h, exit);
    x.structure();
    assert!(x.f.blocks[h].has_loop_in());
    let def = x.put(OpCode::CpuiCopy, 0x10, 1, a);
    let src = x.input(4, reg(0x40));
    x.set_in(def, src, 0);
    let v = x.set_out(def, 4, reg(0));
    x.put(OpCode::CpuiCbranch, 0x20, 2, h);
    let rd = x.put(OpCode::CpuiCopy, 0x30, 1, body);
    x.set_in(rd, v, 0);
    let mut cover = Cover::new();
    cover.rebuild(v, &x.f.ir.vbank, &x.f.view());
    let mut all = CoverBlock::new();
    all.set_all();
    assert_eq!(cover.cover_block(x.f.blocks[h].index()), all);
    assert_eq!(cover.cover_block(x.f.blocks[a].index()), cb(CoverPoint::Op(def), CoverPoint::End));
    assert!(cover.cover_block(x.f.blocks[exit].index()).is_empty());
    assert_eq!(
        cover.cover_block(x.f.blocks[body].index()),
        all,
        "live around the back edge, so the read block is covered to its end"
    );
}

#[test]
fn compare_order_through_the_arena_dominators() {
    let mut x = fx();
    let (a, b, c) = (x.block(), x.block(), x.block());
    x.edge(a, b);
    x.edge(a, c);
    x.structure();
    let oa = x.put(OpCode::CpuiCopy, 0x10, 1, a);
    let oa2 = x.put(OpCode::CpuiCopy, 0x14, 1, a);
    let ob = x.put(OpCode::CpuiCopy, 0x20, 1, b);
    let oc = x.put(OpCode::CpuiCopy, 0x30, 1, c);
    let blocks = &x.f.blocks;
    let bank = &x.f.ir.obank;
    assert_eq!(bank.compare_order(oa, oa2, blocks), -1);
    assert_eq!(bank.compare_order(oa2, oa, blocks), 1);
    assert_eq!(bank.compare_order(oa, ob, blocks), -1, "a dominates b");
    assert_eq!(bank.compare_order(ob, oa, blocks), 1);
    assert_eq!(bank.compare_order(ob, oc, blocks), 0, "siblings have no order");
    // nextOp continues into the first out block when the block ends
    assert_eq!(x.f.ir.obank.next_op(oa2, &x.f.blocks), Some(ob));
    assert_eq!(x.f.ir.obank.next_op(oa, &x.f.blocks), Some(oa2));
    let tail = x.block();
    x.edge(c, tail);
    assert_eq!(x.f.ir.obank.next_op(oc, &x.f.blocks), None, "the next block is empty");
}
