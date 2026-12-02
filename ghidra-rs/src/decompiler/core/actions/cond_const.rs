//! `ActionConditionalConst` (`coreaction.cc`): propagate the constants a conditional branch
//! implies down the branch.

use std::cmp::Ordering;
use std::collections::VecDeque;

use crate::decompiler::core::action::ActionLeaf;
use crate::decompiler::core::address::Address;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::pcode_op_flags as of;
use crate::decompiler::core::ir::{BlockId, OpId, PcodeOpNode, VarnodeId};
use crate::decompiler::core::rules::is_float_op;
use crate::decompiler::opcodes::op_code::OpCode;

use super::lifecycle::LeafResult;

/// Description of a point in control-flow where a varnode can propagate as a constant down a
/// conditional branch (`ConstPoint`).
#[derive(Clone, Copy, Debug)]
struct ConstPoint {
    /// Varnode that is constant for some reads.
    vn: VarnodeId,
    /// Representative of the constant (may be absent).
    const_vn: Option<VarnodeId>,
    /// The constant value.
    value: u64,
    /// Block that dominates all reads where `vn` is constant.
    const_block: BlockId,
    /// Input edge from the condition block.
    in_slot: usize,
    /// Is the block dominated by the constant path?
    block_is_dom: bool,
}

fn inp(d: &Funcdata, op: OpId, slot: usize) -> CoreResult<VarnodeId> {
    d.graph.ir.obank[op].input(slot).ok_or_else(|| CoreError::low("Action applied to an op with a missing input"))
}

fn outp(d: &Funcdata, op: OpId) -> CoreResult<VarnodeId> {
    d.graph.ir.obank[op].output().ok_or_else(|| CoreError::low("Action applied to an op with no output"))
}

fn code(d: &Funcdata, op: OpId) -> OpCode {
    d.graph.ir.obank[op].code()
}

fn parent(d: &Funcdata, op: OpId) -> CoreResult<BlockId> {
    d.graph.ir.obank[op].parent().ok_or_else(|| CoreError::low("Op is not in a block"))
}

/// The order `PcodeOpNode::operator<` gives (`PcodeOpNode::less`).
fn node_order(d: &Funcdata, a: &PcodeOpNode, b: &PcodeOpNode) -> Ordering {
    let obank = &d.graph.ir.obank;
    if a.less(b, obank) {
        Ordering::Less
    } else if b.less(a, obank) {
        Ordering::Greater
    } else {
        Ordering::Equal
    }
}

/// Propagate conditional constants (`ActionConditionalConst`).
#[derive(Default)]
pub struct ActionConditionalConst {
    /// The number of changes made by the current `apply` (`count` of the C++ action, which the
    /// helper methods bump directly).
    changes: i32,
}

/// Clear all marks on the given list of ops (`clearMarks`).
fn clear_marks(d: &mut Funcdata, ops: &[OpId]) {
    for &op in ops {
        d.graph.ir.obank[op].clear_mark();
    }
}

/// Collect `COPY`, `INDIRECT`, and `MULTIEQUAL` ops reachable from the given varnode, without
/// going through excised edges (`collectReachable`).
///
/// If data-flow from the varnode does not go through excised edges and reaches the op via other
/// `MULTIEQUAL`s, `INDIRECT`s, and `COPY`s, the op is put in a list, and its mark is set.
/// `phi_node_edges` is sorted by this call, as the C++ sorts the caller's vector.
fn collect_reachable(
    d: &mut Funcdata,
    mut vn: VarnodeId,
    phi_node_edges: &mut [PcodeOpNode],
    reachable: &mut Vec<OpId>,
) -> CoreResult<()> {
    phi_node_edges.sort_by(|a, b| node_order(d, a, b));
    let mut count = 0;
    if d.graph.ir.vbank[vn].is_written() {
        if let Some(op) = d.graph.ir.vbank[vn].def() {
            if code(d, op) == OpCode::CpuiMultiequal {
                // Consider defining MULTIEQUAL to be "reachable". This allows flowToAlternatePath
                // to discover a loop back to vn from the constBlock, even if no other non-constant
                // path survives
                d.graph.ir.obank[op].set_mark();
                reachable.push(op);
            }
        }
    }
    loop {
        let readers: Vec<OpId> = d.graph.ir.vbank[vn].descend().to_vec();
        for op in readers {
            if d.graph.ir.obank[op].is_mark() {
                continue;
            }
            let opc = code(d, op);
            if opc == OpCode::CpuiMultiequal {
                let n = d.graph.ir.obank[op].num_input();
                let mut slot = 0;
                while slot < n {
                    if inp(d, op, slot)? == vn {
                        // Find incoming slot for current varnode. Don't count as flow if coming
                        // thru excised edge
                        let tmp = PcodeOpNode::new(op, slot);
                        let excised = phi_node_edges.binary_search_by(|e| node_order(d, e, &tmp)).is_ok();
                        if !excised {
                            break;
                        }
                    }
                    slot += 1;
                }
                if slot == n {
                    continue; // Was the MULTIEQUAL reached
                }
            } else if opc != OpCode::CpuiCopy && opc != OpCode::CpuiIndirect {
                continue;
            }
            reachable.push(op);
            d.graph.ir.obank[op].set_mark();
        }
        if count >= reachable.len() {
            break;
        }
        vn = outp(d, reachable[count])?;
        count += 1;
    }
    Ok(())
}

/// Does the output of the given op reunite with the alternate flow (`flowToAlternatePath`)?
///
/// Assuming alternate flows have been marked, follow the flow of the given op forward through
/// `MULTIEQUAL`, `INDIRECT`, and `COPY` ops. If it hits the alternate flow, return `true`.
fn flow_to_alternate_path(d: &mut Funcdata, op: OpId) -> CoreResult<bool> {
    if d.graph.ir.obank[op].is_mark() {
        return Ok(true);
    }
    let mut mark_set: Vec<VarnodeId> = Vec::new();
    let vn = outp(d, op)?;
    mark_set.push(vn);
    d.graph.ir.vbank[vn].set_mark();
    let mut count = 0;
    let mut found_path = false;
    while count < mark_set.len() {
        let vn = mark_set[count];
        count += 1;
        let readers: Vec<OpId> = d.graph.ir.vbank[vn].descend().to_vec();
        for next_op in readers {
            let opc = code(d, next_op);
            if opc == OpCode::CpuiMultiequal {
                if d.graph.ir.obank[next_op].is_mark() {
                    found_path = true;
                    break;
                }
            } else if opc != OpCode::CpuiCopy && opc != OpCode::CpuiIndirect {
                continue;
            }
            let out_vn = outp(d, next_op)?;
            if d.graph.ir.vbank[out_vn].is_mark() {
                continue;
            }
            d.graph.ir.vbank[out_vn].set_mark();
            mark_set.push(out_vn);
        }
        if found_path {
            break;
        }
    }
    for v in mark_set {
        d.graph.ir.vbank[v].clear_mark();
    }
    Ok(found_path)
}

/// Test if flow from a specific edge is disjoint from other edges (`flowTogether`).
///
/// All `MULTIEQUAL` and `COPY` ops reachable from the edge are marked. If any other edge is in
/// this marked set, mark both edges in the result set. Returns `true` if the selected edge flows
/// together with any other edge.
fn flow_together(d: &mut Funcdata, edges: &[PcodeOpNode], i: usize, result: &mut [i32]) -> CoreResult<bool> {
    let mut reachable = Vec::new();
    let mut excise: Vec<PcodeOpNode> = Vec::new(); // No edge excised
    let start = outp(d, edges[i].op)?;
    collect_reachable(d, start, &mut excise, &mut reachable)?;
    let mut res = false;
    for j in 0..edges.len() {
        if i == j {
            continue;
        }
        if result[j] == 0 {
            continue; // Check for disconnected path
        }
        if d.graph.ir.obank[edges[j].op].is_mark() {
            result[i] = 2; // Disconnected paths, which flow together
            result[j] = 2;
            res = true;
        }
    }
    clear_marks(d, &reachable);
    Ok(res)
}

/// Place a `COPY` of a constant at the end of a basic block (`placeCopy`). `op` is an alternate
/// "last" op. Returns the new output varnode of the `COPY`.
fn place_copy(
    d: &mut Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    op: OpId,
    bl: BlockId,
    const_vn: VarnodeId,
) -> CoreResult<VarnodeId> {
    let last_op = d.graph.blocks.last_op_of(bl);
    let (before, addr): (Option<OpId>, Address) = match last_op {
        None => (None, d.graph.ir.obank[op].addr()),
        Some(l) if d.graph.ir.obank[l].is_branch() => (Some(l), d.graph.ir.obank[l].addr()), // Insert before any branch
        Some(l) => (None, d.graph.ir.obank[l].addr()),
    };
    let copy_op = d.new_op(1, addr);
    d.op_set_opcode(copy_op, OpCode::CpuiCopy);
    let size = d.graph.ir.vbank[const_vn].size();
    let out_vn = d.new_unique_out(env, size, copy_op)?;
    d.op_set_input(env, copy_op, const_vn, 0)?;
    d.op_insert(copy_op, bl, before)?;
    Ok(out_vn)
}

/// Place a single `COPY` assignment shared by multiple `MULTIEQUAL`s (`placeMultipleConstants`).
///
/// Find the common ancestor block among all `MULTIEQUAL`s marked as flowing together. Place a
/// `COPY` assigning a constant at the bottom of this block. Replace all the input edge varnodes on
/// the `MULTIEQUAL`s with the output of this `COPY`.
fn place_multiple_constants(
    d: &mut Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    phi_node_edges: &[PcodeOpNode],
    marks: &[i32],
    const_vn: VarnodeId,
) -> CoreResult<()> {
    let mut blocks: Vec<BlockId> = Vec::new();
    let mut last: Option<OpId> = None;
    for (i, e) in phi_node_edges.iter().enumerate() {
        if marks[i] != 2 {
            continue; // Check that the MULTIEQUAL is marked as flowing together
        }
        last = Some(e.op);
        let bl = parent(d, e.op)?;
        blocks.push(d.graph.blocks[bl].in_block(e.slot));
    }
    let Some(op) = last else { return Ok(()) };
    let root_block = d.graph.blocks.find_common_block_of(&blocks);
    let out_vn = place_copy(d, env, op, root_block, const_vn)?;
    for (i, e) in phi_node_edges.iter().enumerate() {
        if marks[i] != 2 {
            continue;
        }
        d.op_set_input(env, e.op, out_vn, e.slot)?;
    }
    Ok(())
}

/// Try to push the constant at the front point through to the output of the given op
/// (`pushConstant`). If successful, create a [`ConstPoint`] to search for reads of this new
/// constant.
fn push_constant(
    d: &Funcdata,
    env: &FuncEnvMut<'_, '_>,
    points: &mut VecDeque<ConstPoint>,
    op: OpId,
) -> CoreResult<()> {
    let o = &d.graph.ir.obank[op];
    if o.eval_type() & of::SPECIAL != 0 {
        return Ok(());
    }
    if is_float_op(o.code()) {
        return Ok(());
    }
    let Some(outvn) = o.output() else { return Ok(()) };
    if d.graph.ir.vbank[outvn].size() > 8 {
        return Ok(());
    }
    let Some(front) = points.front().copied() else { return Ok(()) };
    let Some(slot) = o.get_slot(front.vn) else { return Ok(()) };
    let mut input = [0u64; 3];
    for i in 0..o.num_input() {
        if i == slot {
            input[i] = front.value;
        } else {
            let in_vn = inp(d, op, i)?;
            let v = &d.graph.ir.vbank[in_vn];
            if v.size() > 8 {
                return Ok(());
            }
            if v.is_constant() {
                input[i] = v.offset();
            } else {
                return Ok(()); // Not all inputs are constant
            }
        }
    }
    let behave = env.arch.behavior(o.code()).ok_or_else(|| CoreError::low("No behavior for op-code"))?;
    let Some(outval) = o.execute_simple(&d.graph.ir.vbank, behave, &input)? else { return Ok(()) };
    points.push_back(ConstPoint {
        vn: outvn,
        const_vn: None,
        value: outval,
        const_block: front.const_block,
        in_slot: front.in_slot,
        block_is_dom: front.block_is_dom,
    });
    Ok(())
}

/// Test if we can reach the given varnode via a path other than through the immediate edge
/// (`testAlternatePath`).
///
/// The given varnode is an input to a `MULTIEQUAL` through a specific input slot. If we can reach
/// the same varnode backtracking through one of the other slots, return `true`. We can backtrack
/// through `MULTIEQUAL`s up to a given depth and possibly a final `INT_ADD`.
fn test_alternate_path(d: &Funcdata, vn: VarnodeId, op: OpId, slot: Option<usize>, depth: i32) -> CoreResult<bool> {
    for i in 0..d.graph.ir.obank[op].num_input() {
        if Some(i) == slot {
            continue;
        }
        let in_vn = inp(d, op, i)?;
        if in_vn == vn {
            return Ok(true);
        }
        if d.graph.ir.vbank[in_vn].is_written() {
            let Some(cur_op) = d.graph.ir.vbank[in_vn].def() else { continue };
            match code(d, cur_op) {
                OpCode::CpuiIntAdd | OpCode::CpuiPtrsub | OpCode::CpuiPtradd => {
                    if inp(d, cur_op, 0)? == vn || inp(d, cur_op, 1)? == vn {
                        return Ok(true);
                    }
                }
                OpCode::CpuiMultiequal => {
                    if depth == 0 {
                        continue;
                    }
                    if test_alternate_path(d, vn, cur_op, None, depth - 1)? {
                        return Ok(true);
                    }
                }
                _ => {}
            }
        }
    }
    Ok(false)
}

impl ActionConditionalConst {
    /// Replace `MULTIEQUAL` edges with a constant if there is no alternate flow
    /// (`handlePhiNodes`).
    ///
    /// A given varnode is known to be constant along a set of `MULTIEQUAL` edges. If these edges
    /// are excised from the data-flow, and the output of a `MULTIEQUAL` does not rejoin with the
    /// varnode along an alternate path, then that edge is replaced with a constant.
    fn handle_phi_nodes(
        &mut self,
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        var_vn: VarnodeId,
        const_vn: VarnodeId,
        phi_node_edges: &mut [PcodeOpNode],
    ) -> CoreResult<()> {
        let mut alternate_flow: Vec<OpId> = Vec::new();
        let mut results: Vec<i32> = vec![0; phi_node_edges.len()];
        collect_reachable(d, var_vn, phi_node_edges, &mut alternate_flow)?;
        let mut alternate = 0;
        for i in 0..phi_node_edges.len() {
            if !flow_to_alternate_path(d, phi_node_edges[i].op)? {
                results[i] = 1; // Mark as disconnecting
                alternate += 1;
            }
        }
        clear_marks(d, &alternate_flow);

        let mut has_flow_together = false;
        if alternate > 1 {
            // If we reach here, multiple MULTIEQUAL are disjoint from the non-constant flow
            for i in 0..results.len() {
                if results[i] == 0 {
                    continue; // Is this a disconnected path
                }
                if flow_together(d, phi_node_edges, i, &mut results)? {
                    // Check if the disconnected paths flow together
                    has_flow_together = true;
                }
            }
        }
        // Add COPY assignment for each edge that has its own disconnected path going forward
        for i in 0..phi_node_edges.len() {
            if results[i] != 1 {
                continue; // Check for disconnected path that does not flow into another path
            }
            let (op, slot) = (phi_node_edges[i].op, phi_node_edges[i].slot);
            let pbl = parent(d, op)?;
            let bl = d.graph.blocks[pbl].in_block(slot);
            let out_vn = place_copy(d, env, op, bl, const_vn)?;
            d.op_set_input(env, op, out_vn, slot)?;
            self.changes += 1;
        }
        if has_flow_together {
            // Add COPY assignment for edges that flow together
            place_multiple_constants(d, env, phi_node_edges, &results, const_vn)?;
            self.changes += 1;
        }
        Ok(())
    }

    /// At each [`ConstPoint`], replace reads of the varnode down the constant path with a
    /// constant varnode (`propagateConstant`).
    ///
    /// Process points from the front of the list. For each read op of the current point's
    /// varnode, check if it is in the constant path. If it is, replace the read with a new
    /// constant varnode. If not in the constant path, attempt to make the output varnode into a
    /// new point that may have reads in the constant path.
    fn propagate_constant(
        &mut self,
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        points: &mut VecDeque<ConstPoint>,
        use_multiequal: bool,
    ) -> CoreResult<()> {
        let mut phi_node_edges: Vec<PcodeOpNode> = Vec::new();
        while let Some(point) = points.front().copied() {
            let var_vn = point.vn;
            let mut const_vn = point.const_vn;
            let const_block = point.const_block;
            // The loop edits the descendants: walk a snapshot, skipping repeats of the same op
            let mut readers: Vec<OpId> = d.graph.ir.vbank[var_vn].descend().to_vec();
            readers.dedup();
            for op in readers {
                let opc = code(d, op);
                if opc == OpCode::CpuiIndirect {
                    continue; // Don't propagate constant into these
                } else if opc == OpCode::CpuiMultiequal {
                    if !use_multiequal {
                        continue;
                    }
                    let outvn = outp(d, op)?;
                    if d.graph.ir.vbank[var_vn].is_addr_tied()
                        && d.graph.ir.vbank[var_vn].addr() == d.graph.ir.vbank[outvn].addr()
                    {
                        continue;
                    }
                    let bl = parent(d, op)?;
                    if bl == const_block {
                        // The immediate edge from the conditional block, coming into a MULTIEQUAL
                        if inp(d, op, point.in_slot)? == var_vn {
                            // Its possible the compiler still intends the constant value to be the
                            // same variable. Test for conditions when this is likely so we don't
                            // unnecessarily create a new variable
                            if point.value > 1 {
                                continue;
                            }
                            if d.graph.ir.vbank[outvn].is_addr_tied() {
                                continue;
                            }
                            if test_alternate_path(d, var_vn, op, Some(point.in_slot), 2)? {
                                continue;
                            }
                            phi_node_edges.push(PcodeOpNode::new(op, point.in_slot));
                        }
                    } else if point.block_is_dom {
                        for slot in 0..d.graph.ir.obank[op].num_input() {
                            if inp(d, op, slot)? == var_vn {
                                let inb = d.graph.blocks[bl].in_block(slot);
                                if d.graph.blocks.dominates(const_block, inb) {
                                    phi_node_edges.push(PcodeOpNode::new(op, slot));
                                }
                            }
                        }
                    }
                    continue;
                } else if opc == OpCode::CpuiCopy {
                    // Don't propagate into COPY unless...
                    let out = outp(d, op)?;
                    let Some(follow_op) = d.graph.ir.vbank[out].lone_descend() else { continue };
                    if d.graph.ir.obank[follow_op].is_marker() {
                        continue;
                    }
                    if code(d, follow_op) == OpCode::CpuiCopy {
                        continue;
                    }
                    // ...unless COPY is into something more interesting
                }
                if !point.block_is_dom {
                    continue;
                }
                let opbl = parent(d, op)?;
                if d.graph.blocks.dominates(const_block, opbl) {
                    let cvn = match const_vn {
                        Some(c) => c,
                        None => {
                            let size = d.graph.ir.vbank[var_vn].size();
                            let c = d.new_constant(env, size, point.value)?;
                            const_vn = Some(c);
                            c
                        }
                    };
                    if opc == OpCode::CpuiReturn {
                        // CPUI_RETURN ops can't directly take constants as inputs
                        let (size, addr) = {
                            let v = &d.graph.ir.vbank[var_vn];
                            (v.size(), v.addr())
                        };
                        let at = d.graph.ir.obank[op].addr();
                        let copy_before_ret = d.new_op(1, at);
                        d.op_set_opcode(copy_before_ret, OpCode::CpuiCopy);
                        d.op_set_input(env, copy_before_ret, cvn, 0)?;
                        let cout = d.new_varnode_out(env, size, &addr, copy_before_ret)?;
                        d.op_set_input(env, op, cout, 1)?;
                        d.op_insert_before(copy_before_ret, op)?;
                    } else {
                        let slot = d.graph.ir.obank[op]
                            .get_slot(var_vn)
                            .ok_or_else(|| CoreError::low("Op does not read the varnode"))?;
                        d.op_set_input(env, op, cvn, slot)?; // Replace ref with constant!
                    }
                    self.changes += 1; // We made a change
                } else {
                    push_constant(d, env, points, op)?;
                }
            }
            if !phi_node_edges.is_empty() {
                let cvn = match const_vn {
                    Some(c) => c,
                    None => {
                        let size = d.graph.ir.vbank[var_vn].size();
                        d.new_constant(env, size, point.value)?
                    }
                };
                self.handle_phi_nodes(d, env, var_vn, cvn, &mut phi_node_edges)?;
                phi_node_edges.clear();
            }
            points.pop_front();
        }
        Ok(())
    }
}

/// Find a varnode being compared to a constant creating the given `CBRANCH` boolean
/// (`findConstCompare`).
///
/// If the boolean is created by comparing a varnode to a constant, create a [`ConstPoint`]
/// indicating the path down which the varnode can be considered constant.
fn find_const_compare(
    d: &Funcdata,
    points: &mut VecDeque<ConstPoint>,
    mut bool_vn: VarnodeId,
    bl: BlockId,
    block_dom: [bool; 2],
    mut flip_edge: bool,
) -> CoreResult<()> {
    if !d.graph.ir.vbank[bool_vn].is_written() {
        return Ok(());
    }
    let Some(mut comp_op) = d.graph.ir.vbank[bool_vn].def() else { return Ok(()) };
    let mut opc = code(d, comp_op);
    if opc == OpCode::CpuiBoolNegate {
        flip_edge = !flip_edge;
        bool_vn = inp(d, comp_op, 0)?;
        if !d.graph.ir.vbank[bool_vn].is_written() {
            return Ok(());
        }
        let Some(def) = d.graph.ir.vbank[bool_vn].def() else { return Ok(()) };
        comp_op = def;
        opc = code(d, comp_op);
    }
    // Out edge where value is constant
    let mut const_edge: usize = match opc {
        OpCode::CpuiIntEqual => 1,
        OpCode::CpuiIntNotequal => 0,
        _ => return Ok(()),
    };
    // Find the variable and verify that it is compared to a constant
    let mut var_vn = inp(d, comp_op, 0)?;
    let mut const_vn = inp(d, comp_op, 1)?;
    if !d.graph.ir.vbank[const_vn].is_constant() {
        if !d.graph.ir.vbank[var_vn].is_constant() {
            return Ok(());
        }
        std::mem::swap(&mut var_vn, &mut const_vn);
    }
    if d.graph.ir.vbank[var_vn].lone_descend().is_some() {
        return Ok(());
    }
    if flip_edge {
        const_edge = 1 - const_edge;
    }
    let value = d.graph.ir.vbank[const_vn].offset();
    let blk = &d.graph.blocks[bl];
    points.push_back(ConstPoint {
        vn: var_vn,
        const_vn: Some(const_vn),
        value,
        const_block: blk.out_block(const_edge),
        in_slot: blk.out_rev_index(const_edge),
        block_is_dom: block_dom[const_edge],
    });
    Ok(())
}

impl ActionLeaf for ActionConditionalConst {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        self.changes = 0;
        let mut use_multiequal = true;
        if let Some(stack_space) = env.arch.stack_space() {
            // Determining if conditional constants should apply to MULTIEQUAL operations may
            // require flow calculations.
            let num_passes = data.num_heritage_passes(stack_space)?;
            if num_passes <= 0 {
                // If the stack hasn't been heritaged yet don't propagate into MULTIEQUAL
                use_multiequal = false;
            }
        }
        let g = data.basic_blocks();
        let mut points: VecDeque<ConstPoint> = VecDeque::new();
        let mut i = 0;
        while i < data.graph.blocks.graph_size(g) {
            let bl = data.graph.blocks.graph_block(g, i);
            i += 1;
            let Some(cbranch) = data.graph.blocks.last_op_of(bl) else { continue };
            if code(data, cbranch) != OpCode::CpuiCbranch {
                continue;
            }
            let bool_vn = inp(data, cbranch, 1)?;
            let blocks = &data.graph.blocks;
            // Make sure boolean constant holds down each branch
            let block_dom = [
                blocks.restricted_by_conditional(blocks[bl].out_block(0), bl),
                blocks.restricted_by_conditional(blocks[bl].out_block(1), bl),
            ];
            let flip_edge = data.graph.ir.obank[cbranch].is_boolean_flip();
            if data.graph.ir.vbank[bool_vn].lone_descend().is_none() {
                // If the boolean is read more than once, search for implied constants, bool=0 down
                // false branch, bool=1 down true branch
                let blk = &data.graph.blocks[bl];
                points.push_back(ConstPoint {
                    vn: bool_vn,
                    const_vn: None,
                    value: u64::from(flip_edge),
                    const_block: blk.false_out(),
                    in_slot: blk.out_rev_index(0),
                    block_is_dom: block_dom[0],
                });
                points.push_back(ConstPoint {
                    vn: bool_vn,
                    const_vn: None,
                    value: u64::from(!flip_edge),
                    const_block: blk.true_out(),
                    in_slot: blk.out_rev_index(1),
                    block_is_dom: block_dom[1],
                });
            }
            find_const_compare(data, &mut points, bool_vn, bl, block_dom, flip_edge)?;
            self.propagate_constant(data, env, &mut points, use_multiequal)?;
        }
        Ok(self.changes)
    }
}
