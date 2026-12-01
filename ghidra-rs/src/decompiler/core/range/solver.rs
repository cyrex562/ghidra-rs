//! [`ValueSetSolver`]: value-set analysis over a function's SSA graph (`ValueSetSolver` in
//! `rangeutil.hh/.cc`).
//!
//! # What changed from the C++
//!
//! * **No marks, no `Varnode::temp`.** C++ marks every varnode in the system, stores a
//!   `ValueSet *` in `Varnode::temp`, marks the read ops, and marks blocks while collecting
//!   split points. Here `vn_index: HashMap<VarnodeId, usize>` is both the membership test
//!   (`isMark`) and the varnode-to-set map (`getValueSet`); read ops and blocks use local
//!   `HashSet`s. The solver therefore only *reads* the graph: [`establish_value_sets`] takes
//!   `&FuncGraph` and [`solve`] takes `&IrGraph`.
//! * **Indexes, not pointers.** The sets live in `value_nodes: Vec<ValueSet>`; the iteration
//!   order `next` chain, partition heads and the root list are indexes. The simulated root node
//!   of the ordering is appended to the vector for the duration of
//!   `establishTopologicalOrder` and removed again.
//! * A set whose defining op has an input outside the system (an annotation input: the C++
//!   dereferences a null `ValueSet *`) is set to the full range instead.
//!
//! [`establish_value_sets`]: ValueSetSolver::establish_value_sets
//! [`solve`]: ValueSetSolver::solve

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::decompiler::core::address::{calc_mask, SeqNum};
use crate::decompiler::core::ir::{BlockId, FuncGraph, IrGraph, OpId, VarnodeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::circle_range::CircleRange;
use super::value_set::{Partition, ValueSet, ValueSetRead, Widener};

/// Cursor over the out-bound edges of one node of the value-set graph (`ValueSetEdge`): the
/// value sets of the outputs of the ops reading the node's varnode, or the root list for the
/// simulated root.
#[derive(Clone, Copy, Debug)]
struct Edge {
    vn: Option<VarnodeId>,
    pos: usize,
}

/// Determines a [`ValueSet`] for each varnode in a data-flow system (`ValueSetSolver`).
///
/// The caller names the *sinks*, the varnodes whose ranges it wants, via
/// [`establish_value_sets`](Self::establish_value_sets); that builds the system of varnodes that
/// flow into them. [`solve`](Self::solve) then iterates from minimal sets, pushing them forward
/// through the ops until they are stable (or the iteration budget runs out), with a [`Widener`]
/// to speed convergence. Results are read with [`value_set_of`](Self::value_set_of) and
/// [`value_set_read`](Self::value_set_read).
#[derive(Debug, Default)]
pub struct ValueSetSolver {
    value_nodes: Vec<ValueSet>,
    vn_index: HashMap<VarnodeId, usize>,
    read_nodes: BTreeMap<SeqNum, ValueSetRead>,
    order_partition: Partition,
    record_storage: Vec<Partition>,
    root_nodes: Vec<usize>,
    node_stack: Vec<usize>,
    /// Read ops marked for the equation-generation stage (the op `mark` flag in C++).
    marked_reads: HashSet<OpId>,
    depth_first_index: i32,
    num_iterations: i32,
    max_iterations: i32,
}

impl ValueSetSolver {
    /// An empty solver.
    pub fn new() -> ValueSetSolver {
        ValueSetSolver::default()
    }

    /// The number of individual value set iterations performed by [`solve`](Self::solve)
    /// (`getNumIterations`).
    pub const fn num_iterations(&self) -> i32 {
        self.num_iterations
    }

    /// Every value set in the system, in creation order (`beginValueSets`..`endValueSets`).
    pub fn value_sets(&self) -> &[ValueSet] {
        &self.value_nodes
    }

    /// The value set attached to `vn`, if it is in the system (`Varnode::getValueSet`).
    pub fn value_set_of(&self, vn: VarnodeId) -> Option<&ValueSet> {
        self.vn_index.get(&vn).map(|&i| &self.value_nodes[i])
    }

    /// All the read value sets, ordered by the `SeqNum` of the reading op
    /// (`beginValueSetReads`..`endValueSetReads`).
    pub fn value_set_reads(&self) -> &BTreeMap<SeqNum, ValueSetRead> {
        &self.read_nodes
    }

    /// The read value set for the op with sequence number `seq` (`getValueSetRead`).
    pub fn value_set_read(&self, seq: &SeqNum) -> Option<&ValueSetRead> {
        self.read_nodes.get(seq)
    }

    fn new_value_set(&mut self, ir: &IrGraph, vn: VarnodeId, t_code: i32) {
        let idx = self.value_nodes.len();
        self.value_nodes.push(ValueSet::for_varnode(ir, vn, t_code));
        self.vn_index.insert(vn, idx);
    }

    fn in_system(&self, vn: VarnodeId) -> bool {
        self.vn_index.contains_key(&vn)
    }

    /// Index of the set of input `slot` of `op`.
    fn in_set(&self, ir: &IrGraph, op: OpId, slot: usize) -> Option<usize> {
        let vn = ir.obank[op].input(slot)?;
        self.vn_index.get(&vn).copied()
    }

    // ---- topological ordering -------------------------------------------------------------

    fn edge_new(&self, node: usize) -> Edge {
        Edge { vn: self.value_nodes[node].vn, pos: 0 }
    }

    /// The next successor node of an edge cursor (`ValueSetEdge::getNext`).
    fn edge_next(&self, ir: &IrGraph, edge: &mut Edge) -> Option<usize> {
        match edge.vn {
            None => {
                let res = self.root_nodes.get(edge.pos).copied();
                if res.is_some() {
                    edge.pos += 1;
                }
                res
            }
            Some(vn) => {
                let descend = ir.vbank[vn].descend();
                while edge.pos < descend.len() {
                    let op = descend[edge.pos];
                    edge.pos += 1;
                    if let Some(out_vn) = ir.obank[op].output() {
                        if let Some(&idx) = self.vn_index.get(&out_vn) {
                            return Some(idx);
                        }
                    }
                }
                None
            }
        }
    }

    fn partition_prepend_node(&mut self, vertex: usize, part: &mut Partition) {
        self.value_nodes[vertex].next = part.start_node; // Attach new vertex to beginning of list
        part.start_node = Some(vertex); // Change the first value set to be the new vertex
        if part.stop_node.is_none() {
            part.stop_node = Some(vertex);
        }
    }

    fn partition_prepend_part(&mut self, head: &Partition, part: &mut Partition) {
        if let Some(stop) = head.stop_node {
            self.value_nodes[stop].next = part.start_node;
        }
        part.start_node = head.start_node;
        if part.stop_node.is_none() {
            part.stop_node = head.stop_node;
        }
    }

    /// Save a partition to permanent storage and mark its starting node (`partitionSurround`).
    fn partition_surround(&mut self, part: &Partition) {
        self.record_storage.push(*part);
        if let Some(start) = part.start_node {
            self.value_nodes[start].part_head = Some(self.record_storage.len() - 1);
        }
    }

    /// Generate the partition whose head is `vertex` (`component`).
    fn component(&mut self, ir: &IrGraph, vertex: usize, part: &mut Partition) {
        let mut edge = self.edge_new(vertex);
        while let Some(succ) = self.edge_next(ir, &mut edge) {
            if self.value_nodes[succ].count == 0 {
                self.visit(ir, succ, part);
            }
        }
        self.partition_prepend_node(vertex, part);
        self.partition_surround(part);
    }

    /// Recursively walk the data-flow graph finding partitions, returning the head index of the
    /// current partition (`visit`).
    fn visit(&mut self, ir: &IrGraph, vertex: usize, part: &mut Partition) -> i32 {
        self.node_stack.push(vertex);
        self.depth_first_index += 1;
        self.value_nodes[vertex].count = self.depth_first_index;
        let mut head = self.depth_first_index;
        let mut is_loop = false;
        let mut edge = self.edge_new(vertex);
        while let Some(succ) = self.edge_next(ir, &mut edge) {
            let min = if self.value_nodes[succ].count == 0 {
                self.visit(ir, succ, part)
            } else {
                self.value_nodes[succ].count
            };
            if min <= head {
                head = min;
                is_loop = true;
            }
        }
        if head == self.value_nodes[vertex].count {
            self.value_nodes[vertex].count = 0x7fff_ffff; // Set to "infinity"
            let mut element = self.node_stack.pop().unwrap_or(vertex);
            if is_loop {
                while element != vertex {
                    self.value_nodes[element].count = 0;
                    element = self.node_stack.pop().unwrap_or(vertex);
                }
                let mut comp_part = Partition::default(); // empty partition
                self.component(ir, vertex, &mut comp_part);
                self.partition_prepend_part(&comp_part, part);
            } else {
                self.partition_prepend_node(vertex, part);
            }
        }
        head
    }

    /// Find the order in which to iterate the value sets (`establishTopologicalOrder`).
    ///
    /// Based on Bourdoncle, "Efficient chaotic iteration strategies with widenings": the nodes
    /// are ordered and grouped into nested [`Partition`] components; iteration loops through the
    /// components recursively until a fixed point.
    fn establish_topological_order(&mut self, ir: &IrGraph) {
        for node in &mut self.value_nodes {
            node.count = 0;
            node.next = None;
            node.part_head = None;
        }
        let root = self.value_nodes.len();
        self.value_nodes.push(ValueSet::root());
        self.depth_first_index = 0;
        let mut order = Partition::default();
        self.visit(ir, root, &mut order);
        order.start_node = order.start_node.and_then(|s| self.value_nodes[s].next); // Remove simulated root
        self.value_nodes.pop();
        self.order_partition = order;
    }

    // ---- constraints ----------------------------------------------------------------------

    fn add_equation_to(
        &mut self,
        vn: Option<VarnodeId>,
        ir: &IrGraph,
        op: OpId,
        slot: usize,
        type_code: i32,
        range: CircleRange,
    ) {
        match vn {
            Some(vn) => {
                if let Some(&idx) = self.vn_index.get(&vn) {
                    self.value_nodes[idx].add_equation(slot, type_code, range);
                }
            }
            None => {
                // Special read site
                if let Some(read) = self.read_nodes.get_mut(&ir.obank[op].seq_num()) {
                    read.add_equation(slot, type_code, range);
                }
            }
        }
    }

    /// Attach the equation "only `true` values reach input `slot` of `op`" to the output `vn` of
    /// `op`, or to the read site if `vn` is `None` (`generateTrueEquation`).
    fn generate_true_equation(
        &mut self,
        ir: &IrGraph,
        vn: Option<VarnodeId>,
        op: OpId,
        slot: usize,
        type_code: i32,
        range: &CircleRange,
    ) {
        self.add_equation_to(vn, ir, op, slot, type_code, *range);
    }

    /// As [`generate_true_equation`](Self::generate_true_equation) but with the complement of
    /// `range`: only `false` values reach the input (`generateFalseEquation`).
    fn generate_false_equation(
        &mut self,
        ir: &IrGraph,
        vn: Option<VarnodeId>,
        op: OpId,
        slot: usize,
        type_code: i32,
        range: &CircleRange,
    ) {
        let mut false_range = *range;
        false_range.invert();
        self.add_equation_to(vn, ir, op, slot, type_code, false_range);
    }

    /// Look for ops reading `vn` in a block dominated by the condition of `cbranch`, and attach
    /// the constraint (or its complement) as an equation (`applyConstraints`).
    fn apply_constraints(
        &mut self,
        fg: &FuncGraph,
        vn: VarnodeId,
        type_code: i32,
        range: &CircleRange,
        cbranch: OpId,
    ) {
        let ir = &fg.ir;
        let arena = &fg.blocks;
        let Some(split_point) = ir.obank[cbranch].parent() else {
            return;
        };
        let (true_block, false_block) = if ir.obank[cbranch].is_boolean_flip() {
            (arena[split_point].false_out(), arena[split_point].true_out())
        } else {
            (arena[split_point].true_out(), arena[split_point].false_out())
        };
        // Check if the only path to trueBlock or falseBlock is via a splitPoint out-edge
        // induced by the condition
        let true_is_restricted = arena.restricted_by_conditional(true_block, split_point);
        let false_is_restricted = arena.restricted_by_conditional(false_block, split_point);

        if ir.vbank[vn].is_written() {
            if let Some(&idx) = self.vn_index.get(&vn) {
                if self.value_nodes[idx].op_code == OpCode::CpuiMultiequal {
                    self.value_nodes[idx].add_landmark(type_code, *range); // Leave landmark for widening
                }
            }
        }
        for &op in ir.vbank[vn].descend() {
            let mut out_vn = None;
            if !self.marked_reads.contains(&op) {
                // If this is not a special read site, make sure there is a varnode in the system
                out_vn = ir.obank[op].output();
                match out_vn {
                    None => continue,
                    Some(o) if !self.in_system(o) => continue,
                    _ => {}
                }
            }
            let Some(mut cur_block) = ir.obank[op].parent() else {
                continue;
            };
            let Some(slot) = ir.obank[op].get_slot(vn) else {
                continue;
            };
            if ir.obank[op].code() == OpCode::CpuiMultiequal {
                if cur_block == true_block {
                    // If it's possible that both the true and false edges can reach trueBlock
                    // then the only input we can restrict is a MULTIEQUAL input along the
                    // exact true edge
                    if true_is_restricted || arena[true_block].in_block(slot) == split_point {
                        self.generate_true_equation(ir, out_vn, op, slot, type_code, range);
                    }
                    continue;
                } else if cur_block == false_block {
                    if false_is_restricted || arena[false_block].in_block(slot) == split_point {
                        self.generate_false_equation(ir, out_vn, op, slot, type_code, range);
                    }
                    continue;
                } else {
                    cur_block = arena[cur_block].in_block(slot); // MULTIEQUAL input is really only from one in-block
                }
            }
            let mut cur = Some(cur_block);
            while let Some(bl) = cur {
                if bl == true_block {
                    if true_is_restricted {
                        self.generate_true_equation(ir, out_vn, op, slot, type_code, range);
                    }
                    break;
                } else if bl == false_block {
                    if false_is_restricted {
                        self.generate_false_equation(ir, out_vn, op, slot, type_code, range);
                    }
                    break;
                } else if bl == split_point {
                    break;
                }
                cur = arena[bl].immed_dom();
            }
        }
    }

    /// Given a lifting path from `start_vn` to `end_vn` in the system, lift `lift` to a
    /// constraint on `end_vn` and then onto the varnodes it is derived from, applying it at the
    /// reads of each (`constraintsFromPath`).
    fn constraints_from_path(
        &mut self,
        fg: &FuncGraph,
        type_code: i32,
        lift: &mut CircleRange,
        start_vn: VarnodeId,
        end_vn: VarnodeId,
        cbranch: OpId,
    ) {
        let ir = &fg.ir;
        let mut start = start_vn;
        while start != end_vn {
            let Some(def) = ir.vbank[start].def() else {
                return;
            };
            match lift.pull_back(ir, def, false) {
                Some(pb) => start = pb.vn,
                None => return, // Couldn't pull all the way back to our value set
            }
        }
        let mut end = end_vn;
        loop {
            self.apply_constraints(fg, end, type_code, lift, cbranch);
            if !ir.vbank[end].is_written() {
                break;
            }
            let Some(op) = ir.vbank[end].def() else {
                break;
            };
            if ir.obank[op].is_call() || ir.obank[op].is_marker() {
                break;
            }
            match lift.pull_back(ir, op, false) {
                Some(pb) => end = pb.vn,
                None => break,
            }
            if !self.in_system(end) {
                break;
            }
        }
    }

    /// Lift the values for which `cbranch` is taken to any varnode in the system and label the
    /// reads of it with the constraint (`constraintsFromCBranch`).
    fn constraints_from_cbranch(&mut self, fg: &FuncGraph, cbranch: OpId) {
        let ir = &fg.ir;
        let Some(start_vn) = ir.obank[cbranch].input(1) else {
            return;
        };
        let mut vn = start_vn; // Varnode deciding the condition
        while !self.in_system(vn) {
            if !ir.vbank[vn].is_written() {
                break;
            }
            let Some(op) = ir.vbank[vn].def() else {
                break;
            };
            let pcode = &ir.obank[op];
            if pcode.is_call() || pcode.is_marker() {
                break;
            }
            let num = pcode.num_input();
            if num == 0 || num > 2 {
                break;
            }
            let Some(in0) = pcode.input(0) else {
                return;
            };
            vn = in0;
            if num == 2 {
                let Some(in1) = pcode.input(1) else {
                    return;
                };
                if ir.vbank[vn].is_constant() {
                    vn = in1;
                } else if !ir.vbank[in1].is_constant() {
                    // Both inputs are non-constant
                    self.generate_relative_constraint(fg, op, cbranch);
                    return;
                }
                // vn is non-constant, other input is constant
            }
        }
        if self.in_system(vn) {
            let mut lift = CircleRange::from_bool(true);
            self.constraints_from_path(fg, 0, &mut lift, start_vn, vn, cbranch);
        }
    }

    /// Generate the constraints of a whole data-flow system: any limited set of values of a
    /// varnode, due to a branch condition, that applies at a particular read of it
    /// (`generateConstraints`).
    fn generate_constraints(&mut self, fg: &FuncGraph, worklist: &[VarnodeId], reads: &[OpId]) {
        let ir = &fg.ir;
        let arena = &fg.blocks;
        let mut block_list: Vec<BlockId> = Vec::new();
        let mut marked: HashSet<BlockId> = HashSet::new();
        // Collect all blocks that contain a system op (input) or dominate a container
        for &vn in worklist {
            let Some(op) = ir.vbank[vn].def() else {
                continue;
            };
            let Some(bl) = ir.obank[op].parent() else {
                continue;
            };
            if ir.obank[op].code() == OpCode::CpuiMultiequal {
                for j in 0..arena[bl].size_in() {
                    let mut cur = Some(arena[bl].in_block(j));
                    while let Some(c) = cur {
                        if !marked.insert(c) {
                            break;
                        }
                        block_list.push(c);
                        cur = arena[c].immed_dom();
                    }
                }
            } else {
                let mut cur = Some(bl);
                while let Some(c) = cur {
                    if !marked.insert(c) {
                        break;
                    }
                    block_list.push(c);
                    cur = arena[c].immed_dom();
                }
            }
        }
        for &op in reads {
            let mut cur = ir.obank[op].parent();
            while let Some(c) = cur {
                if !marked.insert(c) {
                    break;
                }
                block_list.push(c);
                cur = arena[c].immed_dom();
            }
        }

        let mut final_marked: HashSet<BlockId> = HashSet::new();
        // Now go through input blocks to the previously calculated blocks
        for &bl in &block_list {
            for j in 0..arena[bl].size_in() {
                let split_point = arena[bl].in_block(j);
                if final_marked.contains(&split_point) {
                    continue;
                }
                if arena[split_point].size_out() != 2 {
                    continue;
                }
                if let Some(last_op) = arena.last_op_of(split_point) {
                    if ir.obank[last_op].code() == OpCode::CpuiCbranch {
                        final_marked.insert(split_point);
                        self.constraints_from_cbranch(fg, last_op); // Try to generate constraints from this splitPoint
                    }
                }
            }
        }
    }

    /// Is `vn` produced by a straight-line sequence of `COPY`s and `INT_ADD`s of constants from
    /// the base register marked relative for this system? Returns the register's type code and
    /// the additive value (`checkRelativeConstant`).
    fn check_relative_constant(&self, ir: &IrGraph, mut vn: VarnodeId) -> Option<(i32, u64)> {
        let mut value = 0u64;
        loop {
            if let Some(&idx) = self.vn_index.get(&vn) {
                let type_code = self.value_nodes[idx].type_code;
                if type_code != 0 {
                    return Some((type_code, value));
                }
            }
            if !ir.vbank[vn].is_written() {
                return None;
            }
            let op = &ir.obank[ir.vbank[vn].def()?];
            match op.code() {
                OpCode::CpuiCopy | OpCode::CpuiIndirect => vn = op.input(0)?,
                OpCode::CpuiIntAdd | OpCode::CpuiPtrsub => {
                    let const_vn = op.input(1)?;
                    if !ir.vbank[const_vn].is_constant() {
                        return None;
                    }
                    value = value.wrapping_add(ir.vbank[const_vn].offset())
                        & calc_mask(ir.vbank[const_vn].size());
                    vn = op.input(0)?;
                }
                _ => return None,
            }
        }
    }

    /// If the comparison `comp_op` feeding `cbranch` is a constraint relative to the base
    /// register of this system, generate a relative equation (`generateRelativeConstraint`).
    fn generate_relative_constraint(&mut self, fg: &FuncGraph, comp_op: OpId, cbranch: OpId) {
        let ir = &fg.ir;
        let comp = &ir.obank[comp_op];
        let mut opc = match comp.code() {
            OpCode::CpuiIntLess => OpCode::CpuiIntSless, // Treat unsigned pointer comparisons as signed relative to the base register
            OpCode::CpuiIntLessequal => OpCode::CpuiIntSlessequal,
            c @ (OpCode::CpuiIntSless
            | OpCode::CpuiIntSlessequal
            | OpCode::CpuiIntEqual
            | OpCode::CpuiIntNotequal) => c,
            _ => return,
        };
        let (Some(in_vn0), Some(in_vn1)) = (comp.input(0), comp.input(1)) else {
            return;
        };
        let mut lift = CircleRange::from_bool(true);
        let type_code;
        let vn;
        if let Some((tc, value)) = self.check_relative_constant(ir, in_vn0) {
            type_code = tc;
            vn = in_vn1;
            if !lift.pull_back_binary(opc, value, 1, ir.vbank[vn].size(), 1) {
                return;
            }
        } else if let Some((tc, value)) = self.check_relative_constant(ir, in_vn1) {
            type_code = tc;
            vn = in_vn0;
            if !lift.pull_back_binary(opc, value, 0, ir.vbank[vn].size(), 1) {
                return;
            }
        } else {
            return; // Neither side looks like a relative constant
        }

        let mut end_vn = vn;
        while !self.in_system(end_vn) {
            if !ir.vbank[end_vn].is_written() {
                return;
            }
            let Some(def) = ir.vbank[end_vn].def() else {
                return;
            };
            let op = &ir.obank[def];
            opc = op.code();
            if opc == OpCode::CpuiCopy || opc == OpCode::CpuiPtrsub {
                let Some(i) = op.input(0) else {
                    return;
                };
                end_vn = i;
            } else if opc == OpCode::CpuiIntAdd {
                // Can pull-back through INT_ADD if second param is constant
                match op.input(1) {
                    Some(c) if ir.vbank[c].is_constant() => {}
                    _ => return,
                }
                let Some(i) = op.input(0) else {
                    return;
                };
                end_vn = i;
            } else {
                return;
            }
        }
        self.constraints_from_path(fg, type_code, &mut lift, vn, end_vn, cbranch);
    }

    // ---- building the system ----------------------------------------------------------------

    /// Build the value sets of a data-flow system (`establishValueSets`).
    ///
    /// * `sinks`: the varnodes whose ranges are wanted; everything that flows into them joins
    ///   the system.
    /// * `reads`: add-on ops at which the input value set (narrowed by control flow) is wanted;
    ///   see [`value_set_reads`](Self::value_set_reads).
    /// * `stack_reg`: if given, the stack pointer, whose sets are tracked as offsets (type code
    ///   1) relative to it.
    /// * `indirect_as_copy`: treat `INDIRECT` as `COPY` instead of an unknown value.
    ///
    /// The block graph must have its immediate dominators computed.
    pub fn establish_value_sets(
        &mut self,
        fg: &FuncGraph,
        sinks: &[VarnodeId],
        reads: &[OpId],
        stack_reg: Option<VarnodeId>,
        indirect_as_copy: bool,
    ) {
        let ir = &fg.ir;
        let mut worklist: Vec<VarnodeId> = Vec::new();
        let mut work_pos = 0usize;
        if let Some(sr) = stack_reg {
            self.new_value_set(ir, sr, 1); // Establish stack pointer as special
            worklist.push(sr);
            work_pos += 1;
            self.root_nodes.push(self.value_nodes.len() - 1);
        }
        for &vn in sinks {
            self.new_value_set(ir, vn, 0);
            worklist.push(vn);
        }
        while work_pos < worklist.len() {
            let vn = worklist[work_pos];
            work_pos += 1;
            let Some(&vn_idx) = self.vn_index.get(&vn) else {
                continue;
            };
            let v = &ir.vbank[vn];
            if !v.is_written() {
                if v.is_constant() {
                    // Constant inputs to binary ops should not be treated as root nodes as they
                    // get picked up during iteration by the other input, except in the case of
                    // a PTRSUB from a spacebase constant.
                    let lone_unary =
                        v.lone_descend().is_some_and(|op| ir.obank[op].num_input() == 1);
                    if v.is_spacebase() || lone_unary {
                        self.root_nodes.push(vn_idx);
                    }
                } else {
                    self.root_nodes.push(vn_idx);
                }
                continue;
            }
            let Some(def) = v.def() else {
                continue;
            };
            let op = &ir.obank[def];
            // Distinguish ops where we can never predict an integer range
            match op.code() {
                OpCode::CpuiIndirect => {
                    if indirect_as_copy || op.is_indirect_store() {
                        if let Some(in_vn) = op.input(0) {
                            if !self.in_system(in_vn) {
                                self.new_value_set(ir, in_vn, 0);
                                worklist.push(in_vn);
                            }
                        }
                    } else {
                        self.value_nodes[vn_idx].set_full();
                        self.root_nodes.push(vn_idx);
                    }
                }
                OpCode::CpuiCall
                | OpCode::CpuiCallind
                | OpCode::CpuiCallother
                | OpCode::CpuiLoad
                | OpCode::CpuiNew
                | OpCode::CpuiSegmentop
                | OpCode::CpuiCpoolref
                | OpCode::CpuiFloatAdd
                | OpCode::CpuiFloatDiv
                | OpCode::CpuiFloatMult
                | OpCode::CpuiFloatSub
                | OpCode::CpuiFloatNeg
                | OpCode::CpuiFloatAbs
                | OpCode::CpuiFloatSqrt
                | OpCode::CpuiFloatInt2float
                | OpCode::CpuiFloatFloat2float
                | OpCode::CpuiFloatTrunc
                | OpCode::CpuiFloatCeil
                | OpCode::CpuiFloatFloor
                | OpCode::CpuiFloatRound => {
                    self.value_nodes[vn_idx].set_full();
                    self.root_nodes.push(vn_idx);
                }
                _ => {
                    for i in 0..op.num_input() {
                        let Some(in_vn) = op.input(i) else {
                            continue;
                        };
                        if self.in_system(in_vn) || ir.vbank[in_vn].is_annotation() {
                            continue;
                        }
                        self.new_value_set(ir, in_vn, 0);
                        worklist.push(in_vn);
                    }
                }
            }
        }
        for &op in reads {
            let pcode = &ir.obank[op];
            for slot in 0..pcode.num_input() {
                if let Some(vn) = pcode.input(slot) {
                    if self.in_system(vn) {
                        self.read_nodes.insert(pcode.seq_num(), ValueSetRead::new(op, slot));
                        self.marked_reads.insert(op); // Mark read ops for equation generation stage
                        break; // Only 1 read allowed
                    }
                }
            }
        }
        self.generate_constraints(fg, &worklist, reads);
        self.marked_reads.clear(); // Clear marks on read ops

        self.establish_topological_order(ir);
    }

    // ---- iteration --------------------------------------------------------------------------

    /// Examine the sets feeding set `idx` and decide whether it is relative. `true` if the
    /// combination is indeterminate (`computeTypeCode`).
    fn compute_type_code(&mut self, ir: &IrGraph, idx: usize) -> bool {
        let node = &self.value_nodes[idx];
        let Some(op) = node.vn.and_then(|v| ir.vbank[v].def()) else {
            return false;
        };
        let mut rel_count = 0;
        let mut last_type_code = 0;
        for i in 0..node.num_params {
            if let Some(s) = self.in_set(ir, op, i) {
                let tc = self.value_nodes[s].type_code;
                if tc != 0 {
                    rel_count += 1;
                    last_type_code = tc;
                }
            }
        }
        let op_code = node.op_code;
        let result = if rel_count == 0 {
            Some(0)
        } else {
            // Only certain operations can propagate a relative value set
            match op_code {
                OpCode::CpuiPtrsub
                | OpCode::CpuiPtradd
                | OpCode::CpuiIntAdd
                | OpCode::CpuiIntSub => {
                    if rel_count == 1 {
                        Some(last_type_code)
                    } else {
                        None
                    }
                }
                OpCode::CpuiCast
                | OpCode::CpuiCopy
                | OpCode::CpuiIndirect
                | OpCode::CpuiMultiequal => Some(last_type_code),
                _ => None,
            }
        };
        match result {
            Some(tc) => {
                self.value_nodes[idx].type_code = tc;
                false
            }
            None => true,
        }
    }

    /// Regenerate set `idx` by pushing the sets of the inputs of its defining op forward through
    /// the op. `true` if the set changed (`ValueSet::iterate`).
    fn iterate<W: Widener + ?Sized>(&mut self, ir: &IrGraph, idx: usize, widener: &W) -> bool {
        let Some(vn) = self.value_nodes[idx].vn else {
            return false;
        };
        if !ir.vbank[vn].is_written() {
            return false;
        }
        if widener.check_freeze(&self.value_nodes[idx]) {
            return false;
        }
        if self.value_nodes[idx].count == 0 && self.compute_type_code(ir, idx) {
            self.value_nodes[idx].set_full();
            return true;
        }
        self.value_nodes[idx].count += 1; // Count this iteration
        let Some(op) = ir.vbank[vn].def() else {
            return false;
        };
        let op_code = self.value_nodes[idx].op_code;
        let num_params = self.value_nodes[idx].num_params;
        let out_size = self.value_nodes[idx].vn_size;
        let mut res = CircleRange::default();
        let mut eq_pos = 0usize;
        let (left_stable, right_stable);

        if op_code == OpCode::CpuiMultiequal {
            for i in 0..num_params {
                let Some(s) = self.in_set(ir, op, i) else {
                    self.value_nodes[idx].set_full();
                    return true;
                };
                let in_range = self.value_nodes[s].range;
                let node = &self.value_nodes[idx];
                let ok = if node.does_equation_apply(eq_pos, i) {
                    let mut range_copy = in_range;
                    if !range_copy.intersect(&node.equations[eq_pos].range) {
                        range_copy = node.equations[eq_pos].range;
                    }
                    eq_pos += 1; // Equation was used
                    res.circle_union(&range_copy)
                } else {
                    res.circle_union(&in_range)
                };
                if !ok && res.minimal_container(&in_range, ValueSet::MAX_STEP) {
                    break; // Could not get clean union, force it
                }
            }
            let prev = self.value_nodes[idx].range;
            if !res.circle_union(&prev) {
                // Union with the previous iteration's set
                res.minimal_container(&prev, ValueSet::MAX_STEP);
            }
            let node = &self.value_nodes[idx];
            if !prev.is_empty() && !res.is_empty() {
                left_stable = prev.get_min() == res.get_min();
                right_stable = prev.get_end() == res.get_end();
            } else {
                left_stable = node.left_is_stable;
                right_stable = node.right_is_stable;
            }
        } else if num_params == 1 {
            let Some(s1) = self.in_set(ir, op, 0) else {
                self.value_nodes[idx].set_full();
                return true;
            };
            let in_size = self.value_nodes[s1].vn_size;
            let node = &self.value_nodes[idx];
            let mut range1 = self.value_nodes[s1].range;
            let applies = node.does_equation_apply(eq_pos, 0);
            if applies {
                if !range1.intersect(&node.equations[eq_pos].range) {
                    range1 = node.equations[eq_pos].range;
                }
            }
            if !res.push_forward_unary(op_code, &range1, in_size, out_size) {
                self.value_nodes[idx].set_full();
                return true;
            }
            left_stable = self.value_nodes[s1].left_is_stable;
            right_stable = self.value_nodes[s1].right_is_stable;
        } else if num_params == 2 {
            let (Some(s1), Some(s2)) = (self.in_set(ir, op, 0), self.in_set(ir, op, 1)) else {
                self.value_nodes[idx].set_full();
                return true;
            };
            let in_size = self.value_nodes[s1].vn_size;
            let mut range1 = self.value_nodes[s1].range;
            let mut range2 = self.value_nodes[s2].range;
            let node = &self.value_nodes[idx];
            if !node.equations.is_empty() {
                if node.does_equation_apply(eq_pos, 0) {
                    if !range1.intersect(&node.equations[eq_pos].range) {
                        range1 = node.equations[eq_pos].range;
                    }
                    eq_pos += 1;
                }
                if node.does_equation_apply(eq_pos, 1) && !range2.intersect(&node.equations[eq_pos].range)
                {
                    range2 = node.equations[eq_pos].range;
                }
            }
            if !res.push_forward_binary(op_code, &range1, &range2, in_size, out_size, ValueSet::MAX_STEP)
            {
                self.value_nodes[idx].set_full();
                return true;
            }
            left_stable = self.value_nodes[s1].left_is_stable && self.value_nodes[s2].left_is_stable;
            right_stable =
                self.value_nodes[s1].right_is_stable && self.value_nodes[s2].right_is_stable;
        } else if num_params == 3 {
            let (Some(s1), Some(s2), Some(s3)) = (
                self.in_set(ir, op, 0),
                self.in_set(ir, op, 1),
                self.in_set(ir, op, 2),
            ) else {
                self.value_nodes[idx].set_full();
                return true;
            };
            let in_size = self.value_nodes[s1].vn_size;
            let mut range1 = self.value_nodes[s1].range;
            let mut range2 = self.value_nodes[s2].range;
            let range3 = self.value_nodes[s3].range;
            let node = &self.value_nodes[idx];
            if node.does_equation_apply(eq_pos, 0) {
                if !range1.intersect(&node.equations[eq_pos].range) {
                    range1 = node.equations[eq_pos].range;
                }
                eq_pos += 1;
            }
            if node.does_equation_apply(eq_pos, 1) && !range2.intersect(&node.equations[eq_pos].range) {
                range2 = node.equations[eq_pos].range;
            }
            if !res.push_forward_trinary(
                op_code,
                &range1,
                &range2,
                &range3,
                in_size,
                out_size,
                ValueSet::MAX_STEP,
            ) {
                self.value_nodes[idx].set_full();
                return true;
            }
            left_stable = self.value_nodes[s1].left_is_stable && self.value_nodes[s2].left_is_stable;
            right_stable =
                self.value_nodes[s1].right_is_stable && self.value_nodes[s2].right_is_stable;
        } else {
            return false; // No way to change this value set
        }
        self.value_nodes[idx].left_is_stable = left_stable;
        self.value_nodes[idx].right_is_stable = right_stable;

        if res == self.value_nodes[idx].range {
            return false;
        }
        if self.value_nodes[idx].part_head.is_some() {
            let mut range = self.value_nodes[idx].range;
            if widener.do_widening(&self.value_nodes[idx], &mut range, &res) {
                self.value_nodes[idx].range = range;
            } else {
                self.value_nodes[idx].set_full();
            }
        } else {
            self.value_nodes[idx].range = res;
        }
        true
    }

    /// Compute a read set from the set of the varnode read, narrowed by the read's equation
    /// (`ValueSetRead::compute`).
    fn compute_read(&mut self, ir: &IrGraph, key: &SeqNum) {
        let Some(read) = self.read_nodes.get(key) else {
            return;
        };
        let (op, slot) = (read.op, read.slot);
        let Some(vs) = self.in_set(ir, op, slot) else {
            return;
        };
        let vs = &self.value_nodes[vs];
        let (type_code, mut range, ls, rs) =
            (vs.type_code, vs.range, vs.left_is_stable, vs.right_is_stable);
        if let Some(read) = self.read_nodes.get_mut(key) {
            read.type_code = type_code;
            read.left_is_stable = ls;
            read.right_is_stable = rs;
            if type_code == read.equation_type_code && !range.intersect(&read.equation_constraint) {
                range = read.equation_constraint;
            }
            read.range = range;
        }
    }

    /// Iterate the system in the established ordering, looping within components until a fixed
    /// point is reached or `max` individual iterations have been spent (`solve`).
    pub fn solve<W: Widener + ?Sized>(&mut self, ir: &IrGraph, max: i32, widener: &W) {
        self.max_iterations = max;
        self.num_iterations = 0;
        for node in &mut self.value_nodes {
            node.count = 0;
        }

        let mut component_stack: Vec<usize> = Vec::new();
        let mut cur_component: Option<usize> = None;
        let mut cur_set = self.order_partition.start_node;

        while let Some(cs) = cur_set {
            self.num_iterations += 1;
            if self.num_iterations > self.max_iterations {
                break; // Quit if max iterations exceeded
            }
            if let Some(ph) = self.value_nodes[cs].part_head {
                if cur_component != Some(ph) {
                    component_stack.push(ph);
                    cur_component = Some(ph);
                    self.record_storage[ph].is_dirty = false;
                    // Reset component counter upon entry
                    if let Some(start) = self.record_storage[ph].start_node {
                        let reset = widener.determine_iteration_reset(&self.value_nodes[start]);
                        self.value_nodes[start].count = reset;
                    }
                }
            }
            if let Some(mut cc) = cur_component {
                if self.iterate(ir, cs, widener) {
                    self.record_storage[cc].is_dirty = true;
                }
                if self.record_storage[cc].stop_node != Some(cs) {
                    cur_set = self.value_nodes[cs].next;
                } else {
                    loop {
                        if self.record_storage[cc].is_dirty {
                            self.record_storage[cc].is_dirty = false;
                            cur_set = self.record_storage[cc].start_node;
                            if component_stack.len() > 1 {
                                // Mark parent as dirty if we are restarting dirty child
                                let parent = component_stack[component_stack.len() - 2];
                                self.record_storage[parent].is_dirty = true;
                            }
                            break;
                        }
                        component_stack.pop();
                        match component_stack.last() {
                            None => {
                                cur_component = None;
                                cur_set = self.value_nodes[cs].next;
                                break;
                            }
                            Some(&parent) => {
                                cc = parent;
                                cur_component = Some(cc);
                            }
                        }
                        if self.record_storage[cc].stop_node != Some(cs) {
                            cur_set = self.value_nodes[cs].next;
                            break;
                        }
                    }
                }
            } else {
                self.iterate(ir, cs, widener);
                cur_set = self.value_nodes[cs].next;
            }
        }
        let keys: Vec<SeqNum> = self.read_nodes.keys().copied().collect();
        for key in &keys {
            self.compute_read(ir, key); // Calculate any follow-on value sets
        }
    }
}
