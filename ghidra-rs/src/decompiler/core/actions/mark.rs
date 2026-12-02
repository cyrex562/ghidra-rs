//! `ActionMarkExplicit` and `ActionMarkImplied` (`coreaction.cc`): decide which varnodes get a
//! variable of their own in the output and which are folded into the expression that reads them.

use crate::decompiler::core::action::ActionLeaf;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnv, FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{functional_equality, GraphView, OpId, PieceNode, VarnodeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::lifecycle::LeafResult;
use super::options::{MAX_IMPLIED_REF, MAX_TERM_DUPLICATION};

fn functional_eq(d: &Funcdata, a: VarnodeId, b: VarnodeId) -> bool {
    functional_equality(a, b, &d.graph.ir.vbank, &d.graph.ir.obank)
}

fn input(d: &Funcdata, op: OpId, slot: usize) -> CoreResult<VarnodeId> {
    d.graph.ir.obank[op].input(slot).ok_or_else(|| CoreError::low("Op is missing an input"))
}

/// A single entry in the stack used to traverse varnode expressions (`OpStackElement`).
struct OpStackElement {
    vn: VarnodeId,
    /// The slot of the first input varnode to traverse in this subexpression.
    slot: usize,
    /// The slot (+1) of the last input varnode to traverse in this subexpression.
    slotback: usize,
}

impl OpStackElement {
    /// Record the varnode just encountered and set up the next (backward) edges to traverse.
    fn new(d: &Funcdata, v: VarnodeId) -> Self {
        let (mut slot, mut slotback) = (0, 0);
        let vn = &d.graph.ir.vbank[v];
        if vn.is_written() {
            if let Some(def) = vn.def() {
                let o = &d.graph.ir.obank[def];
                match o.code() {
                    OpCode::CpuiLoad => {
                        slot = 1;
                        slotback = 2;
                    }
                    OpCode::CpuiPtradd => slotback = 1, // Don't traverse the multiplier slot
                    OpCode::CpuiSegmentop => {
                        slot = 2;
                        slotback = 3;
                    }
                    _ => slotback = o.num_input(),
                }
            }
        }
        OpStackElement { vn: v, slot, slotback }
    }
}

/// Find the varnodes that have an explicit token representing them in the output
/// (`ActionMarkExplicit`).
///
/// In the final output, all variables are either *explicit*, with a specific identifier in the
/// source code, or *implied*, an intermediate result of an expression. If there is symbol
/// information, the possibility of aliasing, or too many reads of a varnode, it is explicit.
pub struct ActionMarkExplicit;

impl ActionMarkExplicit {
    /// Make the initial determination whether a varnode should be explicit: -1 or -2 if it should
    /// (-2 if it needs special printing, being the output of `NEW`), the number of descendants
    /// otherwise (`baseExplicit`).
    fn base_explicit(d: &Funcdata, env: &mut FuncEnvMut<'_, '_>, vn: VarnodeId, mut maxref: i32) -> CoreResult<i32> {
        let (vbank, obank) = (&d.graph.ir.vbank, &d.graph.ir.obank);
        let v = &vbank[vn];
        let Some(def) = v.def() else { return Ok(-1) };
        let defop = &obank[def];
        if defop.is_marker() {
            return Ok(-1);
        }
        if defop.is_call() {
            if defop.code() == OpCode::CpuiNew && defop.num_input() == 1 {
                return Ok(-2); // Explicit, but may need special printing
            }
            return Ok(-1);
        }
        if let Some(high) = v.high() {
            if d.highs[high].num_instances() > 1 {
                return Ok(-1); // Must not be merged at all
            }
        }
        if v.is_addr_tied() {
            // We need to see addrtied as explicit because pointers may reference it
            if defop.code() == OpCode::CpuiSubpiece {
                let vin = input(d, def, 0)?;
                if vbank[vin].is_addr_tied() {
                    let ov = v.overlap_join(&vbank[vin], env.arch.spaces())?;
                    let trunc = vbank[input(d, def, 1)?].offset();
                    if ov.is_some_and(|x| x >= 0 && x as u64 == trunc) {
                        return Ok(-1); // Should be explicit, will be a copymarker and not printed
                    }
                }
            }
            let Some(use_op) = v.lone_descend() else { return Ok(-1) };
            match obank[use_op].code() {
                OpCode::CpuiIntZext => {
                    let vnout = obank[use_op].output().ok_or_else(|| CoreError::low("ZEXT without output"))?;
                    if !vbank[vnout].is_addr_tied() || vbank[vnout].contains(v, env.arch.spaces()) != 0 {
                        return Ok(-1);
                    }
                }
                OpCode::CpuiPiece => {
                    let root_vn = PieceNode::find_root(
                        vn,
                        vbank,
                        obank,
                        &GraphView::new(&d.graph.blocks, d.graph.bblocks()),
                        env.arch.spaces_mut(),
                    )?;
                    if vn == root_vn {
                        return Ok(-1);
                    }
                    let root_def = vbank[root_vn].def().ok_or_else(|| CoreError::low("PIECE root is not written"))?;
                    if obank[root_def].is_partial_root() {
                        // Varnode is getting PIECEd into a structure. All such PIECE operations
                        // should be explicit. Internal PIECE operations will be hidden.
                        return Ok(-1);
                    }
                }
                _ => return Ok(-1),
            }
        } else if v.is_mapped() {
            // If NOT addrtied but is still mapped, there must be either a first use (register)
            // mapping or a dynamic mapping causing the bit to be set. In either case, it should
            // probably be explicit
            return Ok(-1);
        } else if v.is_proto_partial() {
            // Varnode is getting PIECEd into a structure
            return Ok(-1);
        } else if defop.code() == OpCode::CpuiPiece {
            if let Some(in0) = defop.input(0) {
                if vbank[in0].is_proto_partial() {
                    // The base of PIECE operations building a structure should be explicit.
                    return Ok(-1);
                }
            }
        }
        if v.has_no_descend() {
            return Ok(-1); // Must have at least one descendant
        }
        if defop.code() == OpCode::CpuiInsert {
            let store_op = defop.output().and_then(|o| vbank[o].lone_descend());
            match store_op {
                Some(s) if obank[s].code() == OpCode::CpuiStore => {}
                _ => return Ok(-1), // INSERT output is explicit unless it is immediately used by STORE
            }
        }
        if defop.code() == OpCode::CpuiPtrsub {
            // A dereference
            let basevn = input(d, def, 0)?;
            let b = &vbank[basevn];
            if b.is_spacebase() && (b.is_constant() || b.is_input()) {
                maxref = 1_000_000; // Should always be implicit, so remove limit on max references
            }
        }
        let mut desccount = 0;
        for &op in v.descend() {
            if obank[op].is_marker() {
                return Ok(-1);
            }
            desccount += 1;
            if desccount > maxref {
                return Ok(-1); // Must not exceed max descendants
            }
        }
        Ok(desccount)
    }

    /// Look for situations where one varnode with multiple descendants has one descendant that
    /// also has multiple descendants, and mark the top varnode explicit. The marks of `multlist`
    /// must already be set. Returns the number of varnodes that were marked explicit
    /// (`multipleInteraction`).
    fn multiple_interaction(d: &mut Funcdata, multlist: &[VarnodeId]) -> CoreResult<i32> {
        let mut purgelist: Vec<VarnodeId> = Vec::new();
        for &vn in multlist {
            // All elements in this list should have a defining op
            let op = d.graph.ir.vbank[vn].def().ok_or_else(|| CoreError::low("Multiple-descendant varnode is free"))?;
            let (opc, bool_out, numin) = {
                let o = &d.graph.ir.obank[op];
                (o.code(), o.is_bool_output(), o.num_input())
            };
            if bool_out || matches!(opc, OpCode::CpuiIntZext | OpCode::CpuiIntSext | OpCode::CpuiPtradd) {
                let maxparam = numin.min(2);
                for j in 0..maxparam {
                    let topvn = input(d, op, j)?;
                    if d.graph.ir.vbank[topvn].is_mark() {
                        // We have a "multiple" interaction between -topvn- and -vn-
                        let mut topopc = OpCode::CpuiCopy;
                        if d.graph.ir.vbank[topvn].is_written() {
                            let tdef = d.graph.ir.vbank[topvn]
                                .def()
                                .ok_or_else(|| CoreError::low("written varnode without a def"))?;
                            if d.graph.ir.obank[tdef].is_bool_output() {
                                continue; // Try not to make boolean outputs explicit
                            }
                            topopc = d.graph.ir.obank[tdef].code();
                        }
                        if opc == OpCode::CpuiPtradd {
                            if topopc == OpCode::CpuiPtradd {
                                purgelist.push(topvn);
                            }
                        } else {
                            purgelist.push(topvn);
                        }
                    }
                }
            }
        }
        for &vn in &purgelist {
            let v = &mut d.graph.ir.vbank[vn];
            v.set_explicit();
            v.clear_implied();
            v.clear_mark();
        }
        Ok(purgelist.len() as i32)
    }

    /// Count the number of terms in the expression making up `vn`, which is assumed to have
    /// multiple descendants. If there are more than `max` terms, mark `vn` explicit. This is a
    /// depth-first traversal along op inputs (`processMultiplier`).
    fn process_multiplier(d: &mut Funcdata, vn: VarnodeId, max: i32) -> CoreResult<()> {
        let mut opstack: Vec<OpStackElement> = vec![OpStackElement::new(d, vn)];
        let mut finalcount = 0;
        while let Some(top) = opstack.last() {
            let vncur = top.vn;
            let v = &d.graph.ir.vbank[vncur];
            let isaterm = v.is_explicit() || !v.is_written();
            if isaterm || top.slotback <= top.slot {
                // Trimming condition
                if isaterm && !v.is_spacebase() {
                    finalcount += 1; // Don't count space base
                }
                if finalcount > max {
                    let v = &mut d.graph.ir.vbank[vn];
                    v.set_explicit(); // Make this variable explicit
                    v.clear_implied();
                    return Ok(());
                }
                opstack.pop();
            } else {
                let op = v.def().ok_or_else(|| CoreError::low("written varnode without a def"))?;
                let slot = top.slot;
                let newvn = input(d, op, slot)?;
                if let Some(t) = opstack.last_mut() {
                    t.slot += 1;
                }
                if d.graph.ir.vbank[newvn].is_mark() {
                    // If an ancestor is marked (also possible implied with multiple descendants)
                    // then automatically consider this to be explicit
                    let v = &mut d.graph.ir.vbank[vn];
                    v.set_explicit();
                    v.clear_implied();
                }
                opstack.push(OpStackElement::new(d, newvn));
            }
        }
        Ok(())
    }

    /// Assume `vn` is produced via a `NEW` operation. If it is immediately fed to a constructor,
    /// set special printing flags on the varnode (`checkNewToConstructor`).
    fn check_new_to_constructor(d: &mut Funcdata, vn: VarnodeId) -> CoreResult<()> {
        let op = d.graph.ir.vbank[vn].def().ok_or_else(|| CoreError::low("NEW output without a def"))?;
        let bb = d.graph.ir.obank[op].parent();
        let mut firstuse: Option<OpId> = None;
        for &curop in d.graph.ir.vbank[vn].descend() {
            let cur = &d.graph.ir.obank[curop];
            if cur.parent() != bb {
                continue;
            }
            match firstuse {
                None => firstuse = Some(curop),
                Some(f) if cur.order() < d.graph.ir.obank[f].order() => firstuse = Some(curop),
                Some(f) => {
                    if cur.code() == OpCode::CpuiCallind {
                        if let Some(ptr) = cur.input(0) {
                            if d.graph.ir.vbank[ptr].is_written() && d.graph.ir.vbank[ptr].def() == Some(f) {
                                firstuse = Some(curop);
                            }
                        }
                    }
                }
            }
        }
        let Some(first) = firstuse else { return Ok(()) };
        let f = &d.graph.ir.obank[first];
        if !f.is_call() || f.output().is_some() || f.num_input() < 2 || f.input(1) != Some(vn) {
            return Ok(()); // First parameter must be the result of new
        }
        d.op_mark_special_print(first); // Mark call to print the new operator as well
        d.op_mark_non_printing(op); // Don't print the new operator as stand-alone operation
        Ok(())
    }
}

impl ActionLeaf for ActionMarkExplicit {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let mut multlist: Vec<VarnodeId> = Vec::new(); // implied varnodes with >1 descendants
        let mut count = 0;
        let maxref = MAX_IMPLIED_REF;
        // `beginDef()` .. `beginDef(0)`: the varnodes that are inputs or written (free ones cut out)
        let vns: Vec<VarnodeId> = {
            let vbank = &data.graph.ir.vbank;
            vbank.iter_def().filter(|&v| !vbank[v].is_free()).collect()
        };
        for vn in vns {
            let desccount = Self::base_explicit(data, env, vn, maxref)?;
            if desccount < 0 {
                data.graph.ir.vbank[vn].set_explicit();
                count += 1;
                if desccount < -1 {
                    Self::check_new_to_constructor(data, vn)?;
                }
            } else if desccount > 1 {
                // Keep track of possible implieds with more than one descendant
                data.graph.ir.vbank[vn].set_mark();
                multlist.push(vn);
            }
        }
        count += Self::multiple_interaction(data, &multlist)?;
        for &vn in &multlist {
            if data.graph.ir.vbank[vn].is_mark() {
                // Mark may have been cleared by multipleInteraction
                Self::process_multiplier(data, vn, MAX_TERM_DUPLICATION)?;
            }
        }
        for &vn in &multlist {
            data.graph.ir.vbank[vn].clear_mark();
        }
        Ok(count)
    }
}

/// Return `false` only if one varnode is obtained by adding a non-zero thing to another
/// (`isPossibleAliasStep`).
fn is_possible_alias_step(d: &Funcdata, vn1: VarnodeId, vn2: VarnodeId) -> bool {
    let (vbank, obank) = (&d.graph.ir.vbank, &d.graph.ir.obank);
    for (i, vncur) in [vn1, vn2].into_iter().enumerate() {
        let v = &vbank[vncur];
        if !v.is_written() {
            continue;
        }
        let Some(op) = v.def() else { continue };
        let o = &obank[op];
        if !matches!(o.code(), OpCode::CpuiIntAdd | OpCode::CpuiPtrsub | OpCode::CpuiPtradd | OpCode::CpuiIntXor) {
            continue;
        }
        let other = if i == 0 { vn2 } else { vn1 };
        if Some(other) != o.input(0) {
            continue;
        }
        if o.input(1).is_some_and(|c| vbank[c].is_constant()) {
            return false;
        }
    }
    true
}

/// Return `false` only if we can guarantee two varnodes have different values
/// (`isPossibleAlias`). `depth` is the maximum level to recurse.
fn is_possible_alias(d: &Funcdata, vn1: VarnodeId, vn2: VarnodeId, mut depth: i32) -> bool {
    if vn1 == vn2 {
        return true; // Definite alias
    }
    let (vbank, obank) = (&d.graph.ir.vbank, &d.graph.ir.obank);
    if !vbank[vn1].is_written() || !vbank[vn2].is_written() {
        if vbank[vn1].is_constant() && vbank[vn2].is_constant() {
            return vbank[vn1].offset() == vbank[vn2].offset();
        }
        return is_possible_alias_step(d, vn1, vn2);
    }
    if !is_possible_alias_step(d, vn1, vn2) {
        return false;
    }
    let (Some(op1), Some(op2)) = (vbank[vn1].def(), vbank[vn2].def()) else { return true };
    let (mut opc1, mut opc2) = (obank[op1].code(), obank[op2].code());
    let (mut mult1, mut mult2) = (1u64, 1u64);
    let ptradd_mult = |op: OpId| obank[op].input(2).map_or(1, |c| vbank[c].offset());
    if opc1 == OpCode::CpuiPtrsub {
        opc1 = OpCode::CpuiIntAdd;
    } else if opc1 == OpCode::CpuiPtradd {
        opc1 = OpCode::CpuiIntAdd;
        mult1 = ptradd_mult(op1);
    }
    if opc2 == OpCode::CpuiPtrsub {
        opc2 = OpCode::CpuiIntAdd;
    } else if opc2 == OpCode::CpuiPtradd {
        opc2 = OpCode::CpuiIntAdd;
        mult2 = ptradd_mult(op2);
    }
    if opc1 != opc2 {
        return true;
    }
    if depth == 0 {
        return true; // Couldn't find absolute difference
    }
    depth -= 1;
    let (Some(a0), Some(b0)) = (obank[op1].input(0), obank[op2].input(0)) else { return true };
    match opc1 {
        OpCode::CpuiCopy | OpCode::CpuiIntZext | OpCode::CpuiIntSext | OpCode::CpuiInt2comp | OpCode::CpuiIntNegate => {
            is_possible_alias(d, a0, b0, depth)
        }
        OpCode::CpuiIntAdd => {
            let (Some(a1), Some(b1)) = (obank[op1].input(1), obank[op2].input(1)) else { return true };
            if vbank[a1].is_constant() && vbank[b1].is_constant() {
                let val1 = mult1.wrapping_mul(vbank[a1].offset());
                let val2 = mult2.wrapping_mul(vbank[b1].offset());
                if val1 == val2 {
                    return is_possible_alias(d, a0, b0, depth);
                }
                return !functional_eq(d, a0, b0);
            }
            if mult1 != mult2 {
                return true;
            }
            if functional_eq(d, a0, b0) {
                return is_possible_alias(d, a1, b1, depth);
            }
            if functional_eq(d, a1, b1) {
                return is_possible_alias(d, a0, b0, depth);
            }
            if functional_eq(d, a0, b1) {
                return is_possible_alias(d, a1, b0, depth);
            }
            if functional_eq(d, a1, b0) {
                return is_possible_alias(d, a0, b1, depth);
            }
            true
        }
        _ => true,
    }
}

/// Mark all the implied varnodes, which will have no explicit token in the output
/// (`ActionMarkImplied`).
pub struct ActionMarkImplied;

impl ActionMarkImplied {
    /// Marking a varnode implied lets the inputs to its defining op propagate farther in the
    /// output, which may make variables hold different values at the same point. Test that every
    /// input's propagated cover does not intersect its current cover (`checkImpliedCover`).
    /// Returns `true` if the varnode may be implied, `false` if there is a cover violation.
    fn check_implied_cover(d: &mut Funcdata, env: &FuncEnv<'_, '_>, vn: VarnodeId) -> CoreResult<bool> {
        let op = d.graph.ir.vbank[vn].def().ok_or_else(|| CoreError::low("implied varnode without a def"))?;
        if d.graph.ir.obank[op].code() == OpCode::CpuiLoad {
            // Check for loads crossing stores
            let stores: Vec<OpId> = d.ops_by_code(OpCode::CpuiStore).collect();
            for storeop in stores {
                if d.graph.ir.obank[storeop].is_dead() {
                    continue;
                }
                if d.cover_contains(vn, storeop, 2) {
                    // The LOAD crosses a STORE. We are cavalier and let it through unless we can
                    // verify that the pointers are actually the same
                    let space_of = |o: OpId| d.graph.ir.obank[o].input(0).map(|s| d.graph.ir.vbank[s].offset());
                    if space_of(storeop) == space_of(op) {
                        let (p1, p2) = (input(d, storeop, 1)?, input(d, op, 1)?);
                        if is_possible_alias(d, p1, p2, 2) {
                            return Ok(false);
                        }
                    }
                }
            }
        }
        if d.graph.ir.obank[op].is_call() || d.graph.ir.obank[op].code() == OpCode::CpuiLoad {
            // loads crossing calls
            for i in 0..d.num_calls() {
                let callop = match d.call_spec(d.call_specs_at(i)) {
                    Some(fc) => fc.op(),
                    None => continue,
                };
                if d.cover_contains(vn, callop, 2) {
                    return Ok(false);
                }
            }
        }
        let high = d.require_high(vn)?;
        for i in 0..d.graph.ir.obank[op].num_input() {
            let defvn = input(d, op, i)?;
            if d.graph.ir.vbank[defvn].is_constant() {
                continue;
            }
            if d.inflate_test(env, defvn, high)? {
                // Test for intersection
                return Ok(false);
            }
        }
        Ok(true)
    }
}

impl ActionLeaf for ActionMarkImplied {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let mut count = 0;
        let all: Vec<VarnodeId> = data.graph.ir.vbank.iter_loc().collect();
        // Depth first varnode traversal stack: a varnode and the position of the next descendant
        let mut varstack: Vec<(VarnodeId, usize)> = Vec::new();
        for vn in all {
            let v = &data.graph.ir.vbank[vn];
            if v.is_free() || v.is_explicit() || v.is_implied() {
                continue;
            }
            varstack.push((vn, 0));
            while let Some(&(vncur, pos)) = varstack.last() {
                let desc_len = data.graph.ir.vbank[vncur].descend().len();
                if pos >= desc_len {
                    // All descendants are traced first, try to make vncur implied
                    count += 1; // Will be marked either explicit or implied
                    if !Self::check_implied_cover(data, &env.view(), vncur)? {
                        // Can this variable be implied? if not, mark explicit
                        data.graph.ir.vbank[vncur].set_explicit();
                    } else {
                        data.mark_implied(vncur);
                    }
                    varstack.pop();
                } else {
                    let op = data.graph.ir.vbank[vncur].descend()[pos];
                    if let Some(last) = varstack.last_mut() {
                        last.1 += 1;
                    }
                    if let Some(outvn) = data.graph.ir.obank[op].output() {
                        let o = &data.graph.ir.vbank[outvn];
                        if !o.is_explicit() && !o.is_implied() {
                            varstack.push((outvn, 0));
                        }
                    }
                }
            }
        }
        Ok(count)
    }
}
