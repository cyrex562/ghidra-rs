//! Whole-function analyses of `funcdata_varnode.cc` that read the data-flow graph: non-zero masks,
//! indirect-only inputs, read-only constants, and the parameter-trial walks `onlyOpUse`,
//! `ancestorOpUse` and [`AncestorRealistic`].
//!
//! C++ marks varnodes and ops with scratch bits while it walks; these walks keep the marks in
//! local sets instead (the same result, and the graph stays shared-borrowed).

use std::collections::HashSet;

use crate::decompiler::core::address::calc_mask;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::fspec::{ParamTrial, CallSpecId};
use crate::decompiler::core::ir::varnode_flags as vf;
use crate::decompiler::core::ir::{DefClass, FuncGraph, GraphView, OpId, VarnodeId};
use crate::decompiler::core::space::SpaceType;
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::core::types::Metatype;
use crate::decompiler::opcodes::op_code::OpCode;

use super::{FuncEnv, FuncEnvMut, Funcdata};

/// A varnode reached by a walk, with the flags describing the path (`TraverseNode`, `expression.hh`).
#[derive(Clone, Copy, Debug)]
pub struct TraverseNode {
    /// The varnode at this point of the traversal.
    pub vn: VarnodeId,
    /// Flags associated with the node (the constants below).
    pub flags: u32,
}

impl TraverseNode {
    /// The alternate path traverses a solid action or non-incidental `COPY`.
    pub const ACTIONALT: u32 = 1;
    /// The main path traverses an `INDIRECT`.
    pub const INDIRECT: u32 = 2;
    /// The alternate path traverses an `INDIRECT`.
    pub const INDIRECTALT: u32 = 4;
    /// Least significant byte(s) of the original value have been truncated.
    pub const LSB_TRUNCATED: u32 = 8;
    /// The original value has been concatenated as the most significant portion.
    pub const CONCAT_HIGH: u32 = 0x10;

    /// A node for `vn` with path flags `flags`.
    pub fn new(vn: VarnodeId, flags: u32) -> TraverseNode {
        TraverseNode { vn, flags }
    }

    /// Does the alternate path, ending at a `CALL`, `CALLIND` or `RETURN` at `vn`, look more
    /// like real parameter or return value passing than the main path
    /// (`isAlternatePathValid`)?
    pub fn is_alternate_path_valid(g: &FuncGraph, vn: VarnodeId, flags: u32) -> bool {
        if flags & (Self::INDIRECT | Self::INDIRECTALT) == Self::INDIRECT {
            // Main path traversed INDIRECT, alternate did not
            return true;
        }
        if flags & (Self::INDIRECT | Self::INDIRECTALT) == Self::INDIRECTALT {
            return false; // Alternate path traversed INDIRECT, main did not
        }
        if flags & Self::ACTIONALT != 0 {
            return true; // Alternate path traversed a dedicated COPY
        }
        let (vbank, obank) = (&g.ir.vbank, &g.ir.obank);
        let mut vn = vn;
        if vbank[vn].lone_descend().is_none() {
            return false;
        }
        let Some(mut op) = vbank[vn].def() else { return true };
        while obank[op].is_incidental_copy() && obank[op].code() == OpCode::CpuiCopy {
            // Skip any incidental COPY
            let Some(i0) = obank[op].input(0) else { return false };
            vn = i0;
            if vbank[vn].lone_descend().is_none() {
                return false;
            }
            let Some(d) = vbank[vn].def() else { return true };
            op = d;
        }
        !obank[op].is_marker() // MULTIEQUAL or INDIRECT indicates multiple values
    }
}

impl Funcdata {
    /// Calculate the non-zero masks of all varnodes (`calcNZMask`).
    pub fn calc_nz_mask(&mut self, env: &FuncEnv<'_, '_>) {
        let bblocks = self.graph.bblocks();
        let ops: Vec<OpId> = self.graph.ir.obank.iter_alive().collect();
        let mut marked: HashSet<OpId> = HashSet::new();
        for &first in &ops {
            if marked.contains(&first) {
                continue;
            }
            let mut opstack: Vec<(OpId, usize)> = vec![(first, 0)];
            marked.insert(first);
            while let Some(&(op, slot)) = opstack.last() {
                let ninput = self.graph.ir.obank[op].num_input();
                if slot >= ninput {
                    // If no edge left
                    if let Some(out) = self.graph.ir.obank[op].output() {
                        let view = GraphView::new(&self.graph.blocks, bblocks);
                        let nz = self.graph.ir.obank[op].get_nz_mask_local(&self.graph.ir.vbank, &view, true);
                        self.graph.ir.vbank[out].set_nz_mask(nz);
                    }
                    opstack.pop(); // Pop a level
                    continue;
                }
                let top = opstack.len() - 1;
                opstack[top].1 += 1; // Advance to next input
                if self.graph.ir.obank[op].code() == OpCode::CpuiMultiequal {
                    if let Some(parent) = self.graph.ir.obank[op].parent() {
                        if self.graph.blocks[parent].is_loop_in(slot) {
                            continue; // Clip looping edges
                        }
                    }
                }
                let Some(vn) = self.graph.ir.obank[op].input(slot) else { continue };
                let v = &self.graph.ir.vbank[vn];
                if !v.is_written() {
                    let nz = if v.is_constant() {
                        v.offset()
                    } else if v.is_type_lock() && env.types.get(v.ty()).metatype() == Metatype::Bool {
                        1
                    } else {
                        let mut m = calc_mask(v.size());
                        if v.is_spacebase() {
                            m &= !0xffu64; // Treat spacebase input as aligned
                        }
                        m
                    };
                    self.graph.ir.vbank[vn].set_nz_mask(nz);
                } else if let Some(def) = v.def() {
                    if marked.insert(def) {
                        // If haven't traversed before
                        opstack.push((def, 0));
                    }
                }
            }
        }
        let mut worklist: Vec<OpId> =
            ops.iter().copied().filter(|&o| self.graph.ir.obank[o].code() == OpCode::CpuiMultiequal).collect();
        while let Some(op) = worklist.pop() {
            let Some(vn) = self.graph.ir.obank[op].output() else { continue };
            let view = GraphView::new(&self.graph.blocks, bblocks);
            let nzmask = self.graph.ir.obank[op].get_nz_mask_local(&self.graph.ir.vbank, &view, false);
            if nzmask != self.graph.ir.vbank[vn].nz_mask() {
                self.graph.ir.vbank[vn].set_nz_mask(nzmask);
                worklist.extend(self.graph.ir.vbank[vn].descend().iter().copied());
            }
        }
    }

    /// Does the (illegal input) varnode feed only `INDIRECT`s and `MULTIEQUAL`s
    /// (`checkIndirectUse`)?
    fn check_indirect_use(&self, vn: VarnodeId) -> bool {
        let (vbank, obank) = (&self.graph.ir.vbank, &self.graph.ir.obank);
        let mut vlist = vec![vn];
        let mut seen: HashSet<VarnodeId> = HashSet::from([vn]);
        let mut i = 0;
        while i < vlist.len() {
            let cur = vlist[i];
            i += 1;
            for &op in vbank[cur].descend() {
                let o = &obank[op];
                match o.code() {
                    OpCode::CpuiIndirect => {
                        if o.is_indirect_store() {
                            if let Some(out) = o.output() {
                                if seen.insert(out) {
                                    vlist.push(out);
                                }
                            }
                        }
                    }
                    OpCode::CpuiMultiequal => {
                        if let Some(out) = o.output() {
                            if seen.insert(out) {
                                vlist.push(out);
                            }
                        }
                    }
                    _ => return false,
                }
            }
        }
        true
    }

    /// Mark illegal input varnodes that are used only in `INDIRECT`s (`markIndirectOnly`).
    pub fn mark_indirect_only(&mut self) {
        let vbank = &self.graph.ir.vbank;
        let from = vbank.begin_def_class(DefClass::Input);
        let to = vbank.end_def_class(DefClass::Input);
        let inputs: Vec<VarnodeId> = vbank.def_iter(from, to).collect();
        for vn in inputs {
            if !self.graph.ir.vbank[vn].is_illegal_input() {
                continue; // Only check illegal inputs
            }
            if self.check_indirect_use(vn) {
                self.highs.set_varnode_flags(&mut self.graph.ir.vbank, vn, vf::INDIRECTONLY);
            }
        }
    }

    /// Is `vn` (derived from) the return address (`testForReturnAddress`)?
    pub fn test_for_return_address(&self, env: &FuncEnv<'_, '_>, vn: VarnodeId) -> bool {
        let Some(retaddr) = env.arch.default_return_addr() else { return false };
        let (vbank, obank) = (&self.graph.ir.vbank, &self.graph.ir.obank);
        let mut vn = vn;
        while vbank[vn].is_written() {
            let Some(def) = vbank[vn].def() else { break };
            let op = &obank[def];
            match op.code() {
                OpCode::CpuiIndirect | OpCode::CpuiCopy => match op.input(0) {
                    Some(i) => vn = i,
                    None => return false,
                },
                OpCode::CpuiIntAnd => {
                    if !op.input(1).is_some_and(|c| vbank[c].is_constant()) {
                        return false;
                    }
                    match op.input(0) {
                        Some(i) => vn = i,
                        None => return false,
                    }
                }
                _ => return false,
            }
        }
        let v = &vbank[vn];
        if v.space() != retaddr.space || v.offset() != retaddr.offset || v.size() != retaddr.size as i32 {
            return false;
        }
        v.is_input()
    }

    /// Replace a read-only varnode with its value in the load image (`fillinReadOnly`). Returns
    /// `true` if a read was changed. A written read-only varnode cannot be replaced; a warning is
    /// recorded instead.
    ///
    /// # Errors
    /// A constant or op cannot be created.
    pub fn fillin_read_only(&mut self, env: &mut FuncEnvMut<'_, '_>, vn: VarnodeId) -> CoreResult<bool> {
        use crate::decompiler::core::load_image::LoadImage;
        let v = &self.graph.ir.vbank[vn];
        if v.is_written() {
            // Can't replace output with constant
            let Some(defop) = v.def() else { return Ok(false) };
            let o = &self.graph.ir.obank[defop];
            if o.is_marker() {
                self.graph.ir.obank[defop].set_additional_flag(crate::decompiler::core::ir::op_addl_flags::WARNING);
            } else if !o.is_warning() {
                // No warning generated before
                self.graph.ir.obank[defop].set_additional_flag(crate::decompiler::core::ir::op_addl_flags::WARNING);
                let v = &self.graph.ir.vbank[vn];
                if !v.is_addr_force() || !v.has_no_descend() {
                    let spaces = env.arch.spaces();
                    let mut s = String::from("Read-only address (");
                    s.push_str(spaces.space(v.space()).name());
                    s.push(',');
                    v.addr().print_raw(spaces, &mut s).map_err(|e| CoreError::low(e.to_string()))?;
                    s.push_str(") is written");
                    let at = self.graph.ir.obank[defop].addr();
                    self.warning(&s, at);
                }
            }
            return Ok(false); // No change was made
        }
        let size = v.size();
        if size > 8 {
            return Ok(false); // Constant will exceed precision
        }
        let (addr, big) = (v.addr(), env.arch.spaces().space(v.space()).is_big_endian());
        let mut bytes = vec![0u8; size as usize];
        if env.arch.loader().load_fill(&mut bytes, &addr).is_err() {
            // Could not get value from LoadImage: treat as writeable
            self.highs.clear_varnode_flags(&mut self.graph.ir.vbank, vn, vf::READONLY);
            return Ok(true);
        }
        let mut res: u64 = 0;
        if big {
            for b in &bytes {
                res = (res << 8) | u64::from(*b);
            }
        } else {
            for b in bytes.iter().rev() {
                res = (res << 8) | u64::from(*b);
            }
        }
        let mut changemade = false;
        let locktype = self.graph.ir.vbank[vn].is_type_lock().then(|| self.graph.ir.vbank[vn].ty());
        let readers: Vec<OpId> = self.graph.ir.vbank[vn].descend().to_vec();
        for op in readers {
            let Some(i) = self.graph.ir.obank[op].get_slot(vn) else { continue };
            if self.graph.ir.obank[op].is_marker() {
                // Must be careful putting constants in here
                if self.graph.ir.obank[op].code() != OpCode::CpuiIndirect || i != 0 {
                    continue;
                }
                let Some(outvn) = self.graph.ir.obank[op].output() else { continue };
                if self.graph.ir.vbank[outvn].addr() == addr {
                    continue; // Ignore indirect to itself
                }
                self.op_remove_input(&env.view(), op, 1);
                self.op_set_opcode(op, OpCode::CpuiCopy);
            }
            let cvn = self.new_constant(env, size, res)?;
            if let Some(lt) = locktype {
                self.update_varnode_type(&env.view(), cvn, lt, true, true); // Try to pass on the locked datatype
            }
            self.op_set_input(env, op, cvn, i)?;
            changemade = true;
        }
        Ok(changemade)
    }

    // ---- the parameter-trial walks -----------------------------------------------------------------

    /// Does the varnode `vn` read by the call `op` look like a double use of a parameter that
    /// the call `opmatch` is being checked for (`checkCallDoubleUse`)?
    ///
    /// # Errors
    /// A call has no specification.
    pub fn check_call_double_use(
        &self,
        spaces: &AddrSpaceManager,
        opmatch: OpId,
        op: OpId,
        vn: VarnodeId,
        fl: u32,
        trial: &ParamTrial,
    ) -> CoreResult<bool> {
        let obank = &self.graph.ir.obank;
        let Some(j) = obank[op].get_slot(vn) else { return Ok(false) };
        if j == 0 {
            return Ok(false); // Flow traces to indirect call variable, definitely not a param
        }
        let fc: CallSpecId = self
            .get_call_specs(op, spaces)
            .ok_or_else(|| CoreError::low("Call has no specification"))?;
        let matchfc: CallSpecId = self
            .get_call_specs(opmatch, spaces)
            .ok_or_else(|| CoreError::low("Call has no specification"))?;
        let (fcs, mfcs) = (&self.calls[fc], &self.calls[matchfc]);
        if obank[op].code() == obank[opmatch].code() {
            let isdirect = obank[opmatch].code() == OpCode::CpuiCall;
            if (isdirect && mfcs.entry_address() == fcs.entry_address())
                || (!isdirect && obank[op].input(0) == obank[opmatch].input(0))
            {
                // If it is a call to the same function
                let curtrial = fcs.active_input().trial_for_input_varnode(j as i32);
                if curtrial.address() == trial.address() {
                    // Check for same memory location
                    if obank[op].parent() == obank[opmatch].parent() {
                        if obank[opmatch].order() < obank[op].order() {
                            return Ok(true); // opmatch has dibs, don't reject
                        }
                    } else {
                        return Ok(true); // Same function, different basic blocks, assume legit doubleuse
                    }
                }
            }
        }
        if fcs.is_input_active() {
            let curtrial = fcs.active_input().trial_for_input_varnode(j as i32);
            if curtrial.is_checked() {
                if curtrial.is_active() {
                    return Ok(false);
                }
            } else if TraverseNode::is_alternate_path_valid(&self.graph, vn, fl) {
                return Ok(false);
            }
            return Ok(true);
        }
        Ok(false)
    }

    /// Is `invn` used *only* by the op `opmatch` at the trial's slot, apart from harmless uses
    /// (`onlyOpUse`)? `main_flags` carries the path flags that reached `invn`.
    ///
    /// # Errors
    /// A call has no specification.
    pub fn only_op_use(
        &self,
        spaces: &AddrSpaceManager,
        invn: VarnodeId,
        opmatch: OpId,
        trial: &ParamTrial,
        main_flags: u32,
    ) -> CoreResult<bool> {
        let (vbank, obank) = (&self.graph.ir.vbank, &self.graph.ir.obank);
        let mut varlist: Vec<TraverseNode> = Vec::with_capacity(64);
        let mut marked: HashSet<VarnodeId> = HashSet::from([invn]); // Marks prevent infinite loops
        varlist.push(TraverseNode::new(invn, main_flags));
        let trial_slot = trial.slot() as usize;
        let mut res = true;
        let mut i = 0;
        'outer: while i < varlist.len() {
            let vn = varlist[i].vn;
            let base_flags = varlist[i].flags;
            i += 1;
            for &op in vbank[vn].descend() {
                if op == opmatch && obank[op].input(trial_slot) == Some(vn) {
                    continue;
                }
                let mut cur_flags = base_flags;
                match obank[op].code() {
                    OpCode::CpuiBranch
                    | OpCode::CpuiCbranch
                    | OpCode::CpuiBranchind
                    | OpCode::CpuiLoad
                    | OpCode::CpuiStore => {
                        // These ops define a USE of a variable
                        res = false;
                    }
                    OpCode::CpuiCall | OpCode::CpuiCallind => {
                        if self.check_call_double_use(spaces, opmatch, op, vn, cur_flags, trial)? {
                            continue;
                        }
                        res = false;
                    }
                    OpCode::CpuiIndirect => cur_flags |= TraverseNode::INDIRECTALT,
                    OpCode::CpuiCopy => {
                        let outspace = obank[op].output().map(|o| vbank[o].space());
                        let internal = outspace.is_some_and(|s| spaces.space(s).space_type() == SpaceType::Internal);
                        if !internal && !obank[op].is_incidental_copy() && !vbank[vn].is_incidental_copy() {
                            cur_flags |= TraverseNode::ACTIONALT;
                        }
                    }
                    OpCode::CpuiReturn => {
                        if obank[opmatch].code() == OpCode::CpuiReturn {
                            // Are we in a different return
                            if obank[op].input(trial_slot) == Some(vn) {
                                continue; // But at the same slot
                            }
                        } else if self.activeoutput.is_some() {
                            // Are we in the middle of analyzing returns
                            if obank[op].input(0) != Some(vn)
                                && !TraverseNode::is_alternate_path_valid(&self.graph, vn, cur_flags)
                            {
                                continue; // Don't consider this a "use"
                            }
                        }
                        res = false;
                    }
                    OpCode::CpuiMultiequal | OpCode::CpuiIntSext | OpCode::CpuiIntZext | OpCode::CpuiCast => {}
                    OpCode::CpuiPiece => {
                        if obank[op].input(0) == Some(vn) {
                            // Concatenated as most significant piece
                            if cur_flags & TraverseNode::LSB_TRUNCATED != 0 {
                                continue; // No longer assume this is a possible use
                            }
                            cur_flags |= TraverseNode::CONCAT_HIGH;
                        }
                    }
                    OpCode::CpuiSubpiece => {
                        let nonzero = obank[op].input(1).is_some_and(|c| vbank[c].offset() != 0);
                        if nonzero && cur_flags & TraverseNode::CONCAT_HIGH == 0 {
                            // Throwing away least significant byte(s), no previous concatenation
                            cur_flags |= TraverseNode::LSB_TRUNCATED;
                        }
                    }
                    _ => cur_flags |= TraverseNode::ACTIONALT,
                }
                if !res {
                    break 'outer;
                }
                if let Some(subvn) = obank[op].output() {
                    if vbank[subvn].is_persist() {
                        res = false;
                        break 'outer;
                    }
                    if marked.insert(subvn) {
                        varlist.push(TraverseNode::new(subvn, cur_flags));
                    }
                }
            }
        }
        Ok(res)
    }

    /// Does the trial's value come from a source that only the op `op` uses, within `maxlevel`
    /// steps of ancestry (`ancestorOpUse`)?
    ///
    /// `trial` is the trial under test (`setRemFormed` may mark it); `marked` is the set of
    /// `MULTIEQUAL`s on the current path.
    ///
    /// # Errors
    /// A call has no specification.
    #[allow(clippy::too_many_arguments)]
    pub fn ancestor_op_use(
        &self,
        spaces: &AddrSpaceManager,
        maxlevel: i32,
        invn: VarnodeId,
        op: OpId,
        trial: &mut ParamTrial,
        offset: i32,
        main_flags: u32,
    ) -> CoreResult<bool> {
        let mut path: HashSet<OpId> = HashSet::new();
        self.ancestor_op_use_inner(spaces, maxlevel, invn, op, trial, offset, main_flags, &mut path)
    }

    #[allow(clippy::too_many_arguments)]
    fn ancestor_op_use_inner(
        &self,
        spaces: &AddrSpaceManager,
        maxlevel: i32,
        invn: VarnodeId,
        op: OpId,
        trial: &mut ParamTrial,
        offset: i32,
        main_flags: u32,
        path: &mut HashSet<OpId>,
    ) -> CoreResult<bool> {
        if maxlevel == 0 {
            return Ok(false);
        }
        let (vbank, obank) = (&self.graph.ir.vbank, &self.graph.ir.obank);
        let inv = &vbank[invn];
        if !inv.is_written() {
            if !inv.is_input() || !inv.is_type_lock() {
                return Ok(false);
            }
            return self.only_op_use(spaces, invn, op, trial, main_flags); // Test if varnode is only used in op
        }
        let Some(def) = inv.def() else { return Ok(false) };
        let d = &obank[def];
        match d.code() {
            OpCode::CpuiIndirect => {
                if d.is_indirect_creation() {
                    return Ok(false);
                }
                let Some(i0) = d.input(0) else { return Ok(false) };
                return self.ancestor_op_use_inner(
                    spaces,
                    maxlevel - 1,
                    i0,
                    op,
                    trial,
                    offset,
                    main_flags | TraverseNode::INDIRECT,
                    path,
                );
            }
            OpCode::CpuiMultiequal => {
                if path.contains(&def) {
                    return Ok(false); // Trim the loop
                }
                path.insert(def); // Mark that this MULTIEQUAL is on the path
                for i in 0..d.num_input() {
                    let Some(inp) = d.input(i) else { continue };
                    if self.ancestor_op_use_inner(spaces, maxlevel - 1, inp, op, trial, offset, main_flags, path)? {
                        path.remove(&def);
                        return Ok(true);
                    }
                }
                path.remove(&def);
                return Ok(false);
            }
            OpCode::CpuiCopy => {
                let internal = spaces.space(inv.space()).space_type() == SpaceType::Internal;
                let i0 = d.input(0);
                let i0_incidental = i0.is_some_and(|i| vbank[i].is_incidental_copy());
                if internal || d.is_incidental_copy() || i0_incidental {
                    let Some(i0) = i0 else { return Ok(false) };
                    return self.ancestor_op_use_inner(spaces, maxlevel - 1, i0, op, trial, offset, main_flags, path);
                }
            }
            OpCode::CpuiPiece => {
                let (Some(i0), Some(i1)) = (d.input(0), d.input(1)) else { return Ok(false) };
                if offset == 0 {
                    return self.ancestor_op_use_inner(spaces, maxlevel - 1, i1, op, trial, 0, main_flags, path); // Follow into least sig piece
                }
                if offset == vbank[i1].size() {
                    return self.ancestor_op_use_inner(spaces, maxlevel - 1, i0, op, trial, 0, main_flags, path); // Follow into most sig piece
                }
                return Ok(false);
            }
            OpCode::CpuiSubpiece => {
                let (Some(i0), Some(i1)) = (d.input(0), d.input(1)) else { return Ok(false) };
                let new_off = vbank[i1].offset() as i32;
                if new_off == 0 {
                    let vn = &vbank[i0];
                    if let Some(rem) = vn.def().filter(|_| vn.is_written()) {
                        if matches!(obank[rem].code(), OpCode::CpuiIntRem | OpCode::CpuiIntSrem) {
                            trial.set_rem_formed();
                        }
                    }
                }
                let internal = spaces.space(inv.space()).space_type() == SpaceType::Internal;
                if internal
                    || d.is_incidental_copy()
                    || vbank[i0].is_incidental_copy()
                    || inv.overlap(&vbank[i0], spaces) == Some(new_off)
                {
                    return self.ancestor_op_use_inner(
                        spaces,
                        maxlevel - 1,
                        i0,
                        op,
                        trial,
                        offset + new_off,
                        main_flags,
                        path,
                    );
                }
            }
            OpCode::CpuiCall | OpCode::CpuiCallind => {
                return Ok(false); // A call is never a good indication of a single op use
            }
            _ => {}
        }
        self.only_op_use(spaces, invn, op, trial, main_flags) // Test if varnode is only used in op
    }
}

// ---- AncestorRealistic -----------------------------------------------------------------------------------

/// What `AncestorRealistic` is doing at one point of its depth-first traversal: the op on the
/// path, the slot read, and the movement seen below.
#[derive(Clone, Copy, Debug)]
struct State {
    op: OpId,
    slot: usize,
    flags: u32,
    offset: i32,
}

const SEEN_SOLID0: u32 = 1;
const SEEN_SOLID1: u32 = 2;
const SEEN_KILL: u32 = 4;

impl State {
    fn new(op: OpId, slot: usize) -> State {
        State { op, slot, flags: 0, offset: 0 }
    }

    /// The state for a `SUBPIECE` step, carrying the offset forward (`State(o, oldState)`).
    fn from_old(g: &FuncGraph, op: OpId, old: &State) -> State {
        let off = g.ir.obank[op].input(1).map_or(0, |c| g.ir.vbank[c].offset() as i32);
        State { op, slot: 0, flags: 0, offset: old.offset + off }
    }

    fn solid_slot(&self) -> usize {
        if self.flags & SEEN_SOLID0 != 0 {
            0
        } else {
            1
        }
    }

    fn mark_solid(&mut self, s: usize) {
        self.flags |= if s == 0 { SEEN_SOLID0 } else { SEEN_SOLID1 };
    }

    fn mark_kill(&mut self) {
        self.flags |= SEEN_KILL;
    }

    fn seen_solid(&self) -> bool {
        self.flags & (SEEN_SOLID0 | SEEN_SOLID1) != 0
    }

    fn seen_kill(&self) -> bool {
        self.flags & SEEN_KILL != 0
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Cmd {
    EnterNode,
    PopSuccess,
    PopSolid,
    PopFail,
    PopFailKill,
}

/// Test whether a sub-function parameter (or return value) trial has a *realistic* ancestor: the
/// value that reaches it was put there by something other than the stack-frame bookkeeping
/// (`AncestorRealistic`). It walks the data-flow backward from one slot of a `CALL` or `RETURN`.
#[derive(Debug, Default)]
pub struct AncestorRealistic {
    state_stack: Vec<State>,
    marked: HashSet<VarnodeId>,
    multi_depth: i32,
    allow_failing_path: bool,
}

impl AncestorRealistic {
    /// A walker with no state.
    pub fn new() -> AncestorRealistic {
        AncestorRealistic::default()
    }

    fn check_conditional_exe(&self, g: &FuncGraph, state: &State) -> bool {
        let Some(bl) = g.ir.obank[state.op].parent() else { return false };
        let b = &g.blocks[bl];
        if b.size_in() != 2 {
            return false;
        }
        let solid_block = b.in_block(state.solid_slot());
        g.blocks[solid_block].size_out() == 1
    }

    fn enter_node(&mut self, g: &FuncGraph, spaces: &AddrSpaceManager, trial: &mut ParamTrial) -> CoreResult<Cmd> {
        let (vbank, obank) = (&g.ir.vbank, &g.ir.obank);
        let state = *self.state_stack.last().ok_or_else(|| CoreError::low("Empty traversal stack"))?;
        let state_vn = obank[state.op]
            .input(state.slot)
            .ok_or_else(|| CoreError::low("Traversal reached a cleared input slot"))?;
        let sv = &vbank[state_vn];
        if self.marked.contains(&state_vn) {
            return Ok(Cmd::PopSuccess);
        }
        if !sv.is_written() {
            if sv.is_input() {
                if sv.is_unaffected() {
                    return Ok(Cmd::PopFail);
                }
                if sv.is_persist() {
                    return Ok(Cmd::PopSuccess); // A global input, not active movement, but a valid possibility
                }
                if !sv.is_direct_write() {
                    return Ok(Cmd::PopFail);
                }
            }
            return Ok(Cmd::PopSuccess); // Probably a normal parameter, not active movement, but valid
        }
        self.marked.insert(state_vn); // Mark that the varnode has now been visited
        let Some(opid) = sv.def() else { return Ok(Cmd::PopFail) };
        let op = &obank[opid];
        let is_internal = |vn: VarnodeId| spaces.space(vbank[vn].space()).space_type() == SpaceType::Internal;
        let out = op.output().ok_or_else(|| CoreError::low("Defining op has no output"))?;
        match op.code() {
            OpCode::CpuiIndirect => {
                if op.is_indirect_creation() {
                    // Backtracking is stopped by a call
                    trial.set_ind_create_formed();
                    if op.input(0).is_some_and(|i| vbank[i].is_indirect_zero()) {
                        // True only if not a possible output
                        return Ok(Cmd::PopFailKill); // Truncate this path, indicating killedbycall
                    }
                    return Ok(Cmd::PopSuccess); // otherwise it could be valid
                }
                if !op.is_indirect_store() {
                    // If flow goes THROUGH a call
                    if vbank[out].is_return_address() {
                        return Ok(Cmd::PopFail); // Storage address location is completely invalid
                    }
                    if trial.is_killed_by_call() {
                        return Ok(Cmd::PopFail); // "Likely" killedbycall is invalid
                    }
                }
                self.state_stack.push(State::new(opid, 0));
                Ok(Cmd::EnterNode) // Enter the new node
            }
            OpCode::CpuiSubpiece => {
                let i0 = op.input(0).ok_or_else(|| CoreError::low("SUBPIECE has no input"))?;
                let i1 = op.input(1).ok_or_else(|| CoreError::low("SUBPIECE has no input"))?;
                if is_internal(out)
                    || op.is_incidental_copy()
                    || vbank[i0].is_incidental_copy()
                    || vbank[out].overlap(&vbank[i0], spaces) == Some(vbank[i1].offset() as i32)
                {
                    self.state_stack.push(State::from_old(g, opid, &state));
                    return Ok(Cmd::EnterNode); // Push into the new node
                }
                let mut vn = i0;
                loop {
                    if !self.marked.contains(&vn) && vbank[vn].is_input() && (vbank[vn].is_unaffected() || !vbank[vn].is_direct_write()) {
                        return Ok(Cmd::PopFail);
                    }
                    match vbank[vn].def() {
                        Some(d) if matches!(obank[d].code(), OpCode::CpuiCopy | OpCode::CpuiSubpiece) => {
                            match obank[d].input(0) {
                                Some(n) => vn = n,
                                None => break,
                            }
                        }
                        _ => break,
                    }
                }
                Ok(Cmd::PopSolid) // treat the COPY as a solid movement
            }
            OpCode::CpuiCopy => {
                let i0 = op.input(0).ok_or_else(|| CoreError::low("COPY has no input"))?;
                if is_internal(out)
                    || op.is_incidental_copy()
                    || vbank[i0].is_incidental_copy()
                    || vbank[out].addr() == vbank[i0].addr()
                {
                    self.state_stack.push(State::new(opid, 0));
                    return Ok(Cmd::EnterNode); // Push into the new node
                }
                let mut vn = i0;
                let mut cur_op = opid;
                loop {
                    if !self.marked.contains(&vn) && vbank[vn].is_input() && !vbank[vn].is_direct_write() {
                        return Ok(Cmd::PopFail);
                    }
                    if obank[cur_op].is_store_unmapped() {
                        return Ok(Cmd::PopFail);
                    }
                    let Some(d) = vbank[vn].def() else { break };
                    cur_op = d;
                    match obank[d].code() {
                        OpCode::CpuiCopy | OpCode::CpuiSubpiece => match obank[d].input(0) {
                            Some(n) => vn = n,
                            None => break,
                        },
                        OpCode::CpuiPiece => match obank[d].input(1) {
                            Some(n) => vn = n, // Follow least significant piece
                            None => break,
                        },
                        _ => break,
                    }
                }
                Ok(Cmd::PopSolid) // treat the COPY as a solid movement
            }
            OpCode::CpuiMultiequal => {
                self.multi_depth += 1;
                self.state_stack.push(State::new(opid, 0));
                Ok(Cmd::EnterNode) // Nothing to check, start traversing inputs of MULTIEQUAL
            }
            OpCode::CpuiPiece => {
                if sv.size() > trial.size() {
                    // Did we already pull-back from a SUBPIECE?
                    let i0 = op.input(0).ok_or_else(|| CoreError::low("PIECE has no input"))?;
                    let i1 = op.input(1).ok_or_else(|| CoreError::low("PIECE has no input"))?;
                    if state.offset == 0 && vbank[i1].size() <= trial.size() {
                        self.state_stack.push(State::new(opid, 1));
                        return Ok(Cmd::EnterNode);
                    } else if state.offset == vbank[i1].size() && vbank[i0].size() <= trial.size() {
                        self.state_stack.push(State::new(opid, 0));
                        return Ok(Cmd::EnterNode);
                    }
                    if spaces.space(sv.space()).space_type() != SpaceType::SpaceBase {
                        return Ok(Cmd::PopFail);
                    }
                }
                Ok(Cmd::PopSolid)
            }
            _ => Ok(Cmd::PopSolid), // Any other LOAD or arithmetic/logical operation is viewed as solid movement
        }
    }

    fn upon_pop(&mut self, g: &FuncGraph, trial: &mut ParamTrial, pop_command: Cmd) -> CoreResult<Cmd> {
        let n = self.state_stack.len();
        let state = self.state_stack[n - 1];
        if g.ir.obank[state.op].code() != OpCode::CpuiMultiequal {
            self.state_stack.pop();
            return Ok(pop_command);
        }
        // All the interesting action happens for MULTIEQUAL branch points
        let mut pop_command = pop_command;
        if pop_command == Cmd::PopFail {
            // For a pop_fail, we always pop and pass along the fail
            self.multi_depth -= 1;
            self.state_stack.pop();
            return Ok(pop_command);
        }
        let num_input = g.ir.obank[state.op].num_input();
        if pop_command == Cmd::PopSolid && self.multi_depth == 1 && num_input == 2 {
            self.state_stack[n - 2].mark_solid(state.slot); // Indicate we have seen a "solid" that could override a "failkill"
        } else if pop_command == Cmd::PopFailKill {
            self.state_stack[n - 2].mark_kill(); // Indicate we have seen a "failkill" along at least one path of MULTIEQUAL
        }
        self.state_stack[n - 1].slot += 1; // Move to the next sibling
        let state = self.state_stack[n - 1];
        if state.slot == num_input {
            // If we have traversed all siblings
            let prev = self.state_stack[n - 2];
            if prev.seen_solid() {
                // If we have seen an overriding "solid" along at least one path
                pop_command = Cmd::PopSuccess; // this is always a success
                if prev.seen_kill() {
                    // UNLESS we have seen a failkill
                    if self.allow_failing_path {
                        if !self.check_conditional_exe(g, &state) {
                            // that can NOT be attributed to conditional execution
                            pop_command = Cmd::PopFail; // in which case we fail despite having solid movement
                        } else {
                            trial.set_cond_exe_effect(); // Slate this trial for additional testing
                        }
                    } else {
                        pop_command = Cmd::PopFail;
                    }
                }
            } else if prev.seen_kill() {
                // If we have seen a failkill without solid movement
                pop_command = Cmd::PopFailKill; // this is always a failure
            } else {
                pop_command = Cmd::PopSuccess; // seeing neither solid nor failkill is still a success
            }
            self.multi_depth -= 1;
            self.state_stack.pop();
            return Ok(pop_command);
        }
        Ok(Cmd::EnterNode)
    }

    /// Test the trial at input `slot` of `op`: does a realistic ancestor reach it? On success the
    /// trial is marked `ancestor_realistic` (and `ancestor_solid` if the movement was solid).
    ///
    /// # Errors
    /// The graph is malformed (a cleared slot or missing output on the path).
    pub fn execute(
        &mut self,
        g: &FuncGraph,
        spaces: &AddrSpaceManager,
        op: OpId,
        slot: usize,
        trial: &mut ParamTrial,
        allow_fail: bool,
    ) -> CoreResult<bool> {
        self.allow_failing_path = allow_fail;
        self.marked.clear(); // Make sure to clear out any old data
        self.state_stack.clear();
        self.multi_depth = 0;
        let invn = g.ir.obank[op].input(slot).ok_or_else(|| CoreError::low("Trial input slot is empty"))?;
        if g.ir.vbank[invn].is_input() && !trial.has_cond_exe_effect() {
            // Make sure we are not retesting
            return Ok(false);
        }
        let mut command = Cmd::EnterNode;
        self.state_stack.push(State::new(op, slot)); // Start by entering the initial node
        while !self.state_stack.is_empty() {
            // Continue until all paths have been exhausted
            command = match command {
                Cmd::EnterNode => self.enter_node(g, spaces, trial)?,
                other => self.upon_pop(g, trial, other)?,
            };
        }
        match command {
            Cmd::PopSuccess => {
                trial.set_ancestor_realistic();
                Ok(true)
            }
            Cmd::PopSolid => {
                trial.set_ancestor_realistic();
                trial.set_ancestor_solid();
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}
