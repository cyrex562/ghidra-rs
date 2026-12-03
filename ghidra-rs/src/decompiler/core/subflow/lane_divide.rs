//! `LaneDivide`: splitting data-flow on laned registers.
//!
//! From a root varnode and a description of its lanes, the trace follows the data-flow as far as
//! possible through the function, propagating each lane. Then [`apply`](LaneDivide::apply) splits
//! the data-flow, making each lane of every traced register an explicit varnode.

use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnv, FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{OpId, VarnodeId};
use crate::decompiler::core::transform::{AddressPolicy, LaneDescription, TransformManager, TvId};
use crate::decompiler::core::types::Metatype;
use crate::decompiler::opcodes::op_code::OpCode;

use super::Cx;

/// A large varnode that needs to be traced (`WorkNode`).
#[derive(Clone, Copy, Debug)]
struct WorkNode {
    /// The lane placeholders of the underlying varnode.
    lanes: TvId,
    /// The number of lanes in the particular varnode.
    num_lanes: i32,
    /// The number of lanes to skip in the global description.
    skip_lanes: i32,
}

/// Splits data-flow on laned registers (`LaneDivide`).
#[derive(Clone, Debug)]
pub struct LaneDivide {
    /// The placeholders and the machinery that applies them (the C++ base class).
    pub tm: TransformManager,
    /// The global description of the lanes that need to be split.
    description: LaneDescription,
    /// The varnodes still left to trace.
    work_list: Vec<WorkNode>,
    /// Is a lane allowed to be cast (by `SUBPIECE`) to a smaller integer size?
    allow_subpiece_terminator: bool,
}

impl LaneDivide {
    /// Start a trace of the lanes `desc` of `root` (`LaneDivide` constructor). `allow_downcast`
    /// allows a `SUBPIECE` of a lane to terminate the trace.
    ///
    /// # Errors
    /// The description has no lanes.
    pub fn new(
        fd: &Funcdata,
        env: &FuncEnv<'_, '_>,
        root: VarnodeId,
        desc: &LaneDescription,
        allow_downcast: bool,
    ) -> CoreResult<LaneDivide> {
        let mut flow = LaneDivide {
            tm: TransformManager::new(AddressPolicy::Default),
            description: desc.clone(),
            work_list: Vec::new(),
            allow_subpiece_terminator: allow_downcast,
        };
        flow.set_replacement(&Cx::new(fd, env), root, desc.num_lanes(), 0)?;
        Ok(flow)
    }

    /// Find or build the placeholders of a varnode split into a subset of the lane description
    /// (`setReplacement`). Constants can be split; other varnodes join the work list. `None` if the
    /// varnode cannot be acceptably split.
    fn set_replacement(
        &mut self,
        cx: &Cx<'_, '_, '_>,
        vn: VarnodeId,
        num_lanes: i32,
        skip_lanes: i32,
    ) -> CoreResult<Option<TvId>> {
        if self.tm.is_marked(vn) {
            // already seen before
            return Ok(Some(self.tm.get_split_subset(cx.fd, &cx.env, vn, &self.description, num_lanes, skip_lanes)?));
        }
        let v = cx.vn(vn);
        if v.is_constant() {
            return Ok(Some(self.tm.new_split_subset(cx.fd, &cx.env, vn, &self.description, num_lanes, skip_lanes)?));
        }
        // free varnodes are allowed to be split
        if v.is_type_lock() {
            let meta = cx.metatype(vn);
            if meta.index() > Metatype::Array.index() {
                return Ok(None); // don't split a primitive type
            }
            if meta == Metatype::Struct || meta == Metatype::Union {
                return Ok(None);
            }
        }
        self.tm.set_mark(vn);
        let res = self.tm.new_split_subset(cx.fd, &cx.env, vn, &self.description, num_lanes, skip_lanes)?;
        if !v.is_free() {
            self.work_list.push(WorkNode { lanes: res, num_lanes, skip_lanes });
        }
        Ok(Some(res))
    }

    /// Build unary op placeholders with the same op-code across a set of lanes (`buildUnaryOp`).
    fn build_unary_op(&mut self, opc: OpCode, op: OpId, in_vars: TvId, out_vars: TvId, num_lanes: i32) {
        for i in 0..num_lanes {
            let rop = self.tm.new_op_replace(1, opc, op);
            self.tm.op_set_output(rop, out_vars.lane(i));
            self.tm.op_set_input(rop, in_vars.lane(i), 0);
        }
    }

    /// Build binary op placeholders with the same op-code across a set of lanes (`buildBinaryOp`).
    fn build_binary_op(&mut self, opc: OpCode, op: OpId, in0: TvId, in1: TvId, out_vars: TvId, num_lanes: i32) {
        for i in 0..num_lanes {
            let rop = self.tm.new_op_replace(2, opc, op);
            self.tm.op_set_output(rop, out_vars.lane(i));
            self.tm.op_set_input(rop, in0.lane(i), 0);
            self.tm.op_set_input(rop, in1.lane(i), 1);
        }
    }

    /// Model a `PIECE` as copies between lanes (`buildPiece`): copies from preexisting varnodes or
    /// from placeholders into the output lanes. `false` if the op cannot be modeled as natural copies.
    fn build_piece(&mut self, cx: &Cx<'_, '_, '_>, op: OpId, out_vars: TvId, num_lanes: i32, skip_lanes: i32) -> CoreResult<bool> {
        let high_vn = cx.inp(op, 0)?;
        let low_vn = cx.inp(op, 1)?;
        let (high_size, low_size) = (cx.vn(high_vn).size(), cx.vn(low_vn).size());
        let Some((high_lanes, high_skip)) = self.description.restriction(num_lanes, skip_lanes, low_size, high_size) else {
            return Ok(false);
        };
        let Some((low_lanes, low_skip)) = self.description.restriction(num_lanes, skip_lanes, 0, low_size) else {
            return Ok(false);
        };
        if high_lanes == 1 {
            let high_rvn = self.tm.get_preexisting_varnode(cx.fd, high_vn);
            let rop = self.tm.new_op_replace(1, OpCode::CpuiCopy, op);
            self.tm.op_set_input(rop, high_rvn, 0);
            self.tm.op_set_output(rop, out_vars.lane(num_lanes - 1));
        } else {
            // multi-lane high
            let Some(high_rvn) = self.set_replacement(cx, high_vn, high_lanes, high_skip)? else {
                return Ok(false);
            };
            let out_high_start = num_lanes - high_lanes;
            for i in 0..high_lanes {
                let rop = self.tm.new_op_replace(1, OpCode::CpuiCopy, op);
                self.tm.op_set_input(rop, high_rvn.lane(i), 0);
                self.tm.op_set_output(rop, out_vars.lane(out_high_start + i));
            }
        }
        if low_lanes == 1 {
            let low_rvn = self.tm.get_preexisting_varnode(cx.fd, low_vn);
            let rop = self.tm.new_op_replace(1, OpCode::CpuiCopy, op);
            self.tm.op_set_input(rop, low_rvn, 0);
            self.tm.op_set_output(rop, out_vars);
        } else {
            // multi-lane low
            let Some(low_rvn) = self.set_replacement(cx, low_vn, low_lanes, low_skip)? else {
                return Ok(false);
            };
            for i in 0..low_lanes {
                let rop = self.tm.new_op_replace(1, OpCode::CpuiCopy, op);
                self.tm.op_set_input(rop, low_rvn.lane(i), 0);
                self.tm.op_set_output(rop, out_vars.lane(i));
            }
        }
        Ok(true)
    }

    /// Split a `MULTIEQUAL` into one `MULTIEQUAL` per lane (`buildMultiequal`).
    fn build_multiequal(&mut self, cx: &Cx<'_, '_, '_>, op: OpId, out_vars: TvId, num_lanes: i32, skip_lanes: i32) -> CoreResult<bool> {
        let num_input = cx.op(op).num_input();
        let mut in_var_sets = Vec::with_capacity(num_input);
        for i in 0..num_input {
            let Some(in_vn) = self.set_replacement(cx, cx.inp(op, i)?, num_lanes, skip_lanes)? else {
                return Ok(false);
            };
            in_var_sets.push(in_vn);
        }
        for i in 0..num_lanes {
            let rop = self.tm.new_op_replace(num_input, OpCode::CpuiMultiequal, op);
            self.tm.op_set_output(rop, out_vars.lane(i));
            for (j, set) in in_var_sets.iter().enumerate() {
                self.tm.op_set_input(rop, set.lane(i), j);
            }
        }
        Ok(true)
    }

    /// Split an `INDIRECT` into one `INDIRECT` per lane that share the same affecting `iop`
    /// (`buildIndirect`).
    fn build_indirect(&mut self, cx: &Cx<'_, '_, '_>, op: OpId, out_vars: TvId, num_lanes: i32, skip_lanes: i32) -> CoreResult<bool> {
        let Some(in_vn) = self.set_replacement(cx, cx.inp(op, 0)?, num_lanes, skip_lanes)? else {
            return Ok(false);
        };
        for i in 0..num_lanes {
            let rop = self.tm.new_op_replace(2, OpCode::CpuiIndirect, op);
            self.tm.op_set_output(rop, out_vars.lane(i));
            self.tm.op_set_input(rop, in_vn.lane(i), 0);
            let iop = self.tm.new_iop(cx.fd, cx.inp(op, 1)?);
            self.tm.op_set_input(rop, iop, 1);
            self.tm.inherit_indirect(cx.fd, rop, op);
        }
        Ok(true)
    }

    /// Build the pointer of lane `i` of a `LOAD`/`STORE` of lanes laid out from the base pointer: the
    /// base pointer for the first lane, else a new temporary `base + byte_pos` made before `before`.
    fn lane_pointer(&mut self, base_ptr: TvId, ptr_size: i32, byte_pos: i64, before: crate::decompiler::core::transform::TopId) -> TvId {
        if byte_pos == 0 {
            return base_ptr;
        }
        let ptr_vn = self.tm.new_unique(ptr_size);
        let add_op = self.tm.new_op(2, OpCode::CpuiIntAdd, before);
        self.tm.op_set_output(add_op, ptr_vn);
        self.tm.op_set_input(add_op, base_ptr, 0);
        let off = self.tm.new_constant(ptr_size, 0, byte_pos as u64);
        self.tm.op_set_input(add_op, off, 1);
        ptr_vn
    }

    /// Split a `STORE` into a sequence of `STORE`s of the individual lanes (`buildStore`); a pointer
    /// is constructed in a temporary for each lane.
    fn build_store(&mut self, cx: &Cx<'_, '_, '_>, op: OpId, num_lanes: i32, skip_lanes: i32) -> CoreResult<bool> {
        let Some(in_vars) = self.set_replacement(cx, cx.inp(op, 2)?, num_lanes, skip_lanes)? else {
            return Ok(false);
        };
        let space_vn = cx.vn(cx.inp(op, 0)?);
        let (space_const, space_const_size) = (space_vn.offset(), space_vn.size());
        let spc = space_vn.space_from_const(); // address space being stored to
        let orig_ptr = cx.inp(op, 1)?;
        if cx.vn(orig_ptr).is_free() && !cx.vn(orig_ptr).is_constant() {
            return Ok(false);
        }
        let base_ptr = self.tm.get_preexisting_varnode(cx.fd, orig_ptr);
        let ptr_size = cx.vn(orig_ptr).size();
        let big_endian = cx.env.arch.spaces().space(spc).is_big_endian();
        // order lanes by pointer offset: least to most significant for little endian, most to least for big endian
        let mut byte_pos: i64 = 0; // smallest pointer offset
        for count in 0..num_lanes {
            let i = if big_endian { num_lanes - 1 - count } else { count };
            let rop_store = self.tm.new_op_replace(3, OpCode::CpuiStore, op);
            let ptr_vn = self.lane_pointer(base_ptr, ptr_size, byte_pos, rop_store); // construct the pointer
            let space = self.tm.new_constant(space_const_size, 0, space_const);
            self.tm.op_set_input(rop_store, space, 0);
            self.tm.op_set_input(rop_store, ptr_vn, 1);
            self.tm.op_set_input(rop_store, in_vars.lane(i), 2);
            byte_pos += i64::from(self.description.size(skip_lanes + i));
        }
        Ok(true)
    }

    /// Split a `LOAD` into a sequence of `LOAD`s of the individual lanes (`buildLoad`).
    fn build_load(&mut self, cx: &Cx<'_, '_, '_>, op: OpId, out_vars: TvId, num_lanes: i32, skip_lanes: i32) -> CoreResult<bool> {
        let space_vn = cx.vn(cx.inp(op, 0)?);
        let (space_const, space_const_size) = (space_vn.offset(), space_vn.size());
        let spc = space_vn.space_from_const(); // address space being loaded from
        let orig_ptr = cx.inp(op, 1)?;
        if cx.vn(orig_ptr).is_free() && !cx.vn(orig_ptr).is_constant() {
            return Ok(false);
        }
        let base_ptr = self.tm.get_preexisting_varnode(cx.fd, orig_ptr);
        let ptr_size = cx.vn(orig_ptr).size();
        let big_endian = cx.env.arch.spaces().space(spc).is_big_endian();
        let mut byte_pos: i64 = 0; // smallest pointer offset
        for count in 0..num_lanes {
            let rop_load = self.tm.new_op_replace(2, OpCode::CpuiLoad, op);
            let i = if big_endian { num_lanes - 1 - count } else { count };
            let ptr_vn = self.lane_pointer(base_ptr, ptr_size, byte_pos, rop_load); // construct the pointer
            let space = self.tm.new_constant(space_const_size, 0, space_const);
            self.tm.op_set_input(rop_load, space, 0);
            self.tm.op_set_input(rop_load, ptr_vn, 1);
            self.tm.op_set_output(rop_load, out_vars.lane(i));
            byte_pos += i64::from(self.description.size(skip_lanes + i));
        }
        Ok(true)
    }

    /// Check that an `INT_RIGHT` respects the lanes and then generate the lane copies that model it
    /// (`buildRightShift`).
    fn build_right_shift(&mut self, cx: &Cx<'_, '_, '_>, op: OpId, out_vars: TvId, num_lanes: i32, skip_lanes: i32) -> CoreResult<bool> {
        let shift = cx.vn(cx.inp(op, 1)?);
        if !shift.is_constant() {
            return Ok(false);
        }
        let mut shift_size = shift.offset() as i32;
        if shift_size & 7 != 0 {
            return Ok(false); // not a multiple of 8
        }
        shift_size /= 8;
        let start_pos = shift_size + self.description.position(skip_lanes);
        let start_lane = self.description.boundary(start_pos);
        if start_lane < 0 {
            return Ok(false); // the shift does not end on a lane boundary
        }
        let mut src_lane = start_lane;
        let mut dest_lane = skip_lanes;
        while src_lane - skip_lanes < num_lanes {
            if self.description.size(src_lane) != self.description.size(dest_lane) {
                return Ok(false);
            }
            src_lane += 1;
            dest_lane += 1;
        }
        let Some(in_vars) = self.set_replacement(cx, cx.inp(op, 0)?, num_lanes, skip_lanes)? else {
            return Ok(false);
        };
        self.build_unary_op(OpCode::CpuiCopy, op, in_vars.lane(start_lane - skip_lanes), out_vars, num_lanes - (start_lane - skip_lanes));
        for zero_lane in (num_lanes - (start_lane - skip_lanes))..num_lanes {
            let rop = self.tm.new_op_replace(1, OpCode::CpuiCopy, op);
            self.tm.op_set_output(rop, out_vars.lane(zero_lane));
            let zero = self.tm.new_constant(self.description.size(zero_lane), 0, 0);
            self.tm.op_set_input(rop, zero, 0);
        }
        Ok(true)
    }

    /// Check that an `INT_LEFT` respects the lanes and then generate the lane copies that model it
    /// (`buildLeftShift`).
    fn build_left_shift(&mut self, cx: &Cx<'_, '_, '_>, op: OpId, out_vars: TvId, num_lanes: i32, skip_lanes: i32) -> CoreResult<bool> {
        let shift = cx.vn(cx.inp(op, 1)?);
        if !shift.is_constant() {
            return Ok(false);
        }
        let mut shift_size = shift.offset() as i32;
        if shift_size & 7 != 0 {
            return Ok(false); // not a multiple of 8
        }
        shift_size /= 8;
        let start_pos = shift_size + self.description.position(skip_lanes);
        let start_lane = self.description.boundary(start_pos);
        if start_lane < 0 {
            return Ok(false); // the shift does not end on a lane boundary
        }
        let mut dest_lane = start_lane;
        let mut src_lane = skip_lanes;
        while dest_lane - skip_lanes < num_lanes {
            if self.description.size(src_lane) != self.description.size(dest_lane) {
                return Ok(false);
            }
            src_lane += 1;
            dest_lane += 1;
        }
        let Some(in_vars) = self.set_replacement(cx, cx.inp(op, 0)?, num_lanes, skip_lanes)? else {
            return Ok(false);
        };
        for zero_lane in 0..(start_lane - skip_lanes) {
            let rop = self.tm.new_op_replace(1, OpCode::CpuiCopy, op);
            self.tm.op_set_output(rop, out_vars.lane(zero_lane));
            let zero = self.tm.new_constant(self.description.size(zero_lane), 0, 0);
            self.tm.op_set_input(rop, zero, 0);
        }
        self.build_unary_op(OpCode::CpuiCopy, op, in_vars, out_vars.lane(start_lane - skip_lanes), num_lanes - (start_lane - skip_lanes));
        Ok(true)
    }

    /// Split an `INT_ZEXT` into copies of lanes and copies of zero into the remaining lanes, if its
    /// input matches the lane boundaries (`buildZext`).
    fn build_zext(&mut self, cx: &Cx<'_, '_, '_>, op: OpId, out_vars: TvId, num_lanes: i32, skip_lanes: i32) -> CoreResult<bool> {
        let invn = cx.inp(op, 0)?;
        let in_lanes;
        if !cx.vn(invn).is_constant() || cx.vn(invn).offset() != 0 {
            // (a zero constant needs no lanes of its own: all the lanes are zero)
            let Some((lanes, in_skip)) = self.description.restriction(num_lanes, skip_lanes, 0, cx.vn(invn).size()) else {
                return Ok(false);
            };
            in_lanes = lanes;
            // in_skip should always come back equal to skip_lanes
            if in_lanes == 1 {
                let rop = self.tm.new_op_replace(1, OpCode::CpuiCopy, op);
                let in_var = self.tm.get_preexisting_varnode(cx.fd, invn);
                self.tm.op_set_input(rop, in_var, 0);
                self.tm.op_set_output(rop, out_vars);
            } else {
                let Some(in_rvn) = self.set_replacement(cx, invn, in_lanes, in_skip)? else {
                    return Ok(false);
                };
                for i in 0..in_lanes {
                    let rop = self.tm.new_op_replace(1, OpCode::CpuiCopy, op);
                    self.tm.op_set_input(rop, in_rvn.lane(i), 0);
                    self.tm.op_set_output(rop, out_vars.lane(i));
                }
            }
        } else {
            in_lanes = 0;
        }
        for i in 0..(num_lanes - in_lanes) {
            // write 0 constants to the remaining lanes
            let rop = self.tm.new_op_replace(1, OpCode::CpuiCopy, op);
            let zero = self.tm.new_constant(self.description.size(skip_lanes + in_lanes + i), 0, 0);
            self.tm.op_set_input(rop, zero, 0);
            self.tm.op_set_output(rop, out_vars.lane(in_lanes + i));
        }
        Ok(true)
    }

    /// Push the lanes forward through each op that reads the placeholder (`traceForward`). Ops that
    /// produce new varnodes only get the output split; `trace_backward` makes their placeholder ops.
    fn trace_forward(&mut self, cx: &Cx<'_, '_, '_>, rvn: TvId, num_lanes: i32, skip_lanes: i32) -> CoreResult<bool> {
        use OpCode::*;
        let origvn = self
            .tm
            .var(rvn)
            .original()
            .ok_or_else(|| CoreError::low("lane placeholder has no varnode"))?;
        for op in cx.descend(origvn) {
            let outvn = cx.op(op).output();
            if outvn.is_some_and(|o| self.tm.is_marked(o)) {
                continue;
            }
            match cx.op(op).code() {
                CpuiSubpiece => {
                    let out = outvn.ok_or_else(no_out)?;
                    let byte_pos = cx.vn(cx.inp(op, 1)?).offset() as i32;
                    let out_size = cx.vn(out).size();
                    let Some((out_lanes, out_skip)) = self.description.restriction(num_lanes, skip_lanes, byte_pos, out_size) else {
                        if self.allow_subpiece_terminator {
                            let lane_index = self.description.boundary(byte_pos);
                            if lane_index < 0 || lane_index >= self.description.num_lanes() {
                                return Ok(false); // does the piece start on a lane boundary?
                            }
                            if self.description.size(lane_index) <= out_size {
                                return Ok(false); // is the piece smaller than a lane?
                            }
                            // treat the SUBPIECE as terminating
                            let rop = self.tm.new_preexisting_op(2, CpuiSubpiece, op);
                            self.tm.op_set_input(rop, rvn.lane(lane_index - skip_lanes), 0);
                            let zero = self.tm.new_constant(4, 0, 0);
                            self.tm.op_set_input(rop, zero, 1);
                            continue;
                        }
                        return Ok(false);
                    };
                    if out_lanes == 1 {
                        let rop = self.tm.new_preexisting_op(1, CpuiCopy, op);
                        self.tm.op_set_input(rop, rvn.lane(out_skip - skip_lanes), 0);
                    } else if self.set_replacement(cx, out, out_lanes, out_skip)?.is_none() {
                        return Ok(false);
                        // don't create the placeholder ops, let trace_backward make them
                    }
                }
                CpuiPiece => {
                    let out = outvn.ok_or_else(no_out)?;
                    let byte_pos = if cx.inp(op, 0)? == origvn { cx.vn(cx.inp(op, 1)?).size() } else { 0 };
                    let Some((out_lanes, out_skip)) =
                        self.description.extension(num_lanes, skip_lanes, byte_pos, cx.vn(out).size())
                    else {
                        return Ok(false);
                    };
                    if self.set_replacement(cx, out, out_lanes, out_skip)?.is_none() {
                        return Ok(false);
                    }
                    // don't create the placeholder ops, let trace_backward make them
                }
                CpuiCopy | CpuiIntNegate | CpuiIntAnd | CpuiIntOr | CpuiIntXor | CpuiMultiequal | CpuiIndirect => {
                    if self.set_replacement(cx, outvn.ok_or_else(no_out)?, num_lanes, skip_lanes)?.is_none() {
                        return Ok(false);
                    }
                }
                CpuiIntRight => {
                    if !cx.vn(cx.inp(op, 1)?).is_constant() {
                        return Ok(false); // the trace must come through input 0
                    }
                    if self.set_replacement(cx, outvn.ok_or_else(no_out)?, num_lanes, skip_lanes)?.is_none() {
                        return Ok(false);
                    }
                }
                CpuiStore => {
                    if cx.inp(op, 2)? != origvn {
                        return Ok(false); // can only propagate through the value being stored
                    }
                    if !self.build_store(cx, op, num_lanes, skip_lanes)? {
                        return Ok(false);
                    }
                }
                _ => return Ok(false),
            }
        }
        Ok(true)
    }

    /// Pull the lanes back through the defining op of the placeholder (`traceBackward`).
    fn trace_backward(&mut self, cx: &Cx<'_, '_, '_>, rvn: TvId, num_lanes: i32, skip_lanes: i32) -> CoreResult<bool> {
        use OpCode::*;
        let origvn = self
            .tm
            .var(rvn)
            .original()
            .ok_or_else(|| CoreError::low("lane placeholder has no varnode"))?;
        let Some(op) = cx.vn(origvn).def() else { return Ok(true) }; // if vn is an input
        let code = cx.op(op).code();
        match code {
            CpuiIntNegate | CpuiCopy => {
                let Some(in_vars) = self.set_replacement(cx, cx.inp(op, 0)?, num_lanes, skip_lanes)? else {
                    return Ok(false);
                };
                self.build_unary_op(code, op, in_vars, rvn, num_lanes);
            }
            CpuiIntAnd | CpuiIntOr | CpuiIntXor => {
                let Some(in0) = self.set_replacement(cx, cx.inp(op, 0)?, num_lanes, skip_lanes)? else {
                    return Ok(false);
                };
                let Some(in1) = self.set_replacement(cx, cx.inp(op, 1)?, num_lanes, skip_lanes)? else {
                    return Ok(false);
                };
                self.build_binary_op(code, op, in0, in1, rvn, num_lanes);
            }
            CpuiMultiequal => {
                if !self.build_multiequal(cx, op, rvn, num_lanes, skip_lanes)? {
                    return Ok(false);
                }
            }
            CpuiIndirect => {
                if !self.build_indirect(cx, op, rvn, num_lanes, skip_lanes)? {
                    return Ok(false);
                }
            }
            CpuiSubpiece => {
                let in_vn = cx.inp(op, 0)?;
                let byte_pos = cx.vn(cx.inp(op, 1)?).offset() as i32;
                let Some((in_lanes, in_skip)) =
                    self.description.extension(num_lanes, skip_lanes, byte_pos, cx.vn(in_vn).size())
                else {
                    return Ok(false);
                };
                let Some(in_vars) = self.set_replacement(cx, in_vn, in_lanes, in_skip)? else {
                    return Ok(false);
                };
                self.build_unary_op(CpuiCopy, op, in_vars.lane(skip_lanes - in_skip), rvn, num_lanes);
            }
            CpuiPiece => {
                if !self.build_piece(cx, op, rvn, num_lanes, skip_lanes)? {
                    return Ok(false);
                }
            }
            CpuiLoad => {
                if !self.build_load(cx, op, rvn, num_lanes, skip_lanes)? {
                    return Ok(false);
                }
            }
            CpuiIntRight => {
                if !self.build_right_shift(cx, op, rvn, num_lanes, skip_lanes)? {
                    return Ok(false);
                }
            }
            CpuiIntLeft => {
                if !self.build_left_shift(cx, op, rvn, num_lanes, skip_lanes)? {
                    return Ok(false);
                }
            }
            CpuiIntZext => {
                if !self.build_zext(cx, op, rvn, num_lanes, skip_lanes)? {
                    return Ok(false);
                }
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// Process the varnode on top of the work list (`processNextWork`).
    fn process_next_work(&mut self, cx: &Cx<'_, '_, '_>) -> CoreResult<bool> {
        let Some(node) = self.work_list.pop() else { return Ok(true) };
        if !self.trace_backward(cx, node.lanes, node.num_lanes, node.skip_lanes)? {
            return Ok(false);
        }
        self.trace_forward(cx, node.lanes, node.num_lanes, node.skip_lanes)
    }

    /// Trace the lanes as far as possible from the root varnode, setting up the explicit transforms
    /// as it goes. Returns `true` if a full transform that splits into explicit lanes has been built,
    /// `false` if the lanes cannot be naturally pushed at some point. The function is not modified.
    ///
    /// # Errors
    /// The function is in an inconsistent state.
    pub fn do_trace(&mut self, fd: &Funcdata, env: &FuncEnv<'_, '_>) -> CoreResult<bool> {
        if self.work_list.is_empty() {
            return Ok(false); // nothing to do
        }
        let cx = Cx::new(fd, env);
        let mut retval = true;
        while !self.work_list.is_empty() {
            if !self.process_next_work(&cx)? {
                retval = false;
                break;
            }
        }
        self.tm.clear_varnode_marks();
        Ok(retval)
    }

    /// Apply the full transform to the function. Only call after a successful
    /// [`do_trace`](Self::do_trace).
    ///
    /// # Errors
    /// An edit of the function fails.
    pub fn apply(&mut self, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        self.tm.apply(fd, env)
    }
}

fn no_out() -> CoreError {
    CoreError::low("transform traced an op with no output")
}
