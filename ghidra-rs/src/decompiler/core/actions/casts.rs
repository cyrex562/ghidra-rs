//! `ActionSetCasts` (`coreaction.cc`): insert the `CAST` ops (and `PTRSUB`s that stand for a
//! structure-field or union-field access) the output language needs.
//!
//! The cast rules are those of C (`CastStrategyC`), as the C printer's `getCastStrategy()` would
//! hand over: the Rust port has no `PrintLanguage` yet, so the Java rules are not selectable here.

use crate::decompiler::core::action::ActionLeaf;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{resolve_in_flow, Chain, OpId, ResolvedUnion, UnionContext, VarnodeId};
use crate::decompiler::core::space::AddrSpace;
use crate::decompiler::core::types::{CastLanguage, CastStrategy, Metatype, TypeId};
use crate::decompiler::core::typeop::{TypeOpContext, TypeOpTable};
use crate::decompiler::opcodes::op_code::OpCode;

use crate::decompiler::core::rules::batch_c::support::ptrsub_matching;

use super::lifecycle::LeafResult;
use super::TypeOpCache;

fn input(d: &Funcdata, op: OpId, slot: usize) -> CoreResult<VarnodeId> {
    d.graph.ir.obank[op].input(slot).ok_or_else(|| CoreError::low("Op is missing an input"))
}

/// Insert casts where the data-types of the varnodes do not match what the ops expect
/// (`ActionSetCasts`).
#[derive(Default)]
pub struct ActionSetCasts {
    ops: TypeOpCache,
}

/// The state shared by the cast routines: the op-code information and the cast rules.
struct Caster<'t> {
    ops: &'t TypeOpTable,
    cast: CastStrategy,
}

impl Caster<'_> {
    /// Test if the given cast conflict can be resolved by passing to the first structure/array
    /// field: if the current data-type is a pointer to a structure, does interpreting it as a
    /// pointer to the structure's first field make it match the required data-type
    /// (`testStructOffset0`)?
    fn test_struct_offset0(&self, env: &FuncEnvMut<'_, '_>, reqtype: TypeId, curtype: TypeId) -> bool {
        let types = &*env.types;
        let Some(high_ptr_to) = types.get(curtype).as_pointer().map(|p| p.ptrto) else { return false };
        let (mut req, mut cur);
        let target = types.get(high_ptr_to);
        match target.metatype() {
            Metatype::Struct => {
                let Some(st) = target.as_struct() else { return false };
                let Some(first) = st.fields.first() else { return false };
                if first.offset != 0 {
                    return false;
                }
                let Some(req_to) = types.get(reqtype).as_pointer().map(|p| p.ptrto) else { return false };
                req = req_to;
                cur = first.ty;
                if types.get(req).metatype() == Metatype::Array {
                    req = types.get(req).as_array().map_or(req, |a| a.arrayof);
                }
                if types.get(cur).metatype() == Metatype::Array {
                    cur = types.get(cur).as_array().map_or(cur, |a| a.arrayof);
                }
            }
            Metatype::Array => {
                let Some(arr) = target.as_array() else { return false };
                let Some(req_to) = types.get(reqtype).as_pointer().map(|p| p.ptrto) else { return false };
                req = req_to;
                cur = arr.arrayof;
            }
            _ => return false,
        }
        if types.get(req).metatype() == Metatype::Void {
            return false; // Don't induce PTRSUB for "void *"
        }
        self.cast.cast_standard(types, req, cur, true, true).is_none()
    }

    /// Test if two data-types are operation identical: at a source code level, a variable of
    /// `ct1` can be legally substituted for another of `ct2` for all possible operations
    /// (`isOpIdentical`).
    fn is_op_identical(env: &FuncEnvMut<'_, '_>, mut ct1: TypeId, mut ct2: TypeId) -> bool {
        let types = &*env.types;
        loop {
            match (types.get(ct1).as_pointer(), types.get(ct2).as_pointer()) {
                (Some(p1), Some(p2)) => {
                    ct1 = p1.ptrto;
                    ct2 = p2.ptrto;
                }
                _ => break,
            }
        }
        while let Some(t) = types.get(ct1).typedef() {
            ct1 = t;
        }
        while let Some(t) = types.get(ct2).typedef() {
            ct2 = t;
        }
        ct1 == ct2
    }

    /// Insert a `PTRSUB` with offset 0 that accesses a field of data-type `ct` just before `op`;
    /// the varnode in `slot` becomes the `PTRSUB` input and its output replaces the varnode in the
    /// op (`insertPtrsubZero`).
    fn insert_ptrsub_zero(
        data: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        op: OpId,
        slot: usize,
        ct: TypeId,
    ) -> CoreResult<OpId> {
        let vn = input(data, op, slot)?;
        let addr = data.graph.ir.obank[op].addr();
        let newop = data.new_op(2, addr);
        let size = data.graph.ir.vbank[vn].size();
        let vnout = data.new_unique_out(env, size, newop)?;
        data.highs.set_varnode_type(&mut data.graph.ir.vbank, vnout, ct);
        data.graph.ir.vbank[vnout].set_implied();
        data.op_set_opcode(newop, OpCode::CpuiPtrsub);
        data.op_set_input(env, newop, vn, 0)?;
        let zero = data.new_constant(env, 4, 0)?;
        data.op_set_input(env, newop, zero, 1)?;
        data.op_set_input(env, op, vnout, slot)?;
        data.op_insert_before(newop, op)?;
        Ok(newop)
    }

    /// Try to eliminate a `CAST` for a data-type needing resolution by matching the data-type
    /// needed by the op: merging can cause the high data-type to become unresolved even though the
    /// underlying data-type requires a specific resolution. This forces the resolution onto the
    /// high variable, if possible, in the context of the specific read or write. `slot` is -1 for
    /// the output. Returns `true` if the resolution was changed and a `CAST` is not needed
    /// (`tryResolutionAdjustment`).
    fn try_resolution_adjustment(
        &self,
        data: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        dt: TypeId,
        op: OpId,
        slot: i32,
    ) -> CoreResult<bool> {
        if env.types.get(dt).needs_resolution() {
            return Ok(false);
        }
        let vn = if slot < 0 {
            data.graph.ir.obank[op].output().ok_or_else(|| CoreError::low("Op has no output"))?
        } else {
            input(data, op, slot as usize)?
        };
        let cur_type = data.high_type_of(&env.view(), data.require_high(vn)?)?;
        if !env.types.get(cur_type).needs_resolution() {
            return Ok(false);
        }
        let is_ptr = env.types.get(cur_type).metatype() == Metatype::Ptr;
        if slot < 0 && is_ptr {
            return Ok(false); // Cannot take field of pointer during assignment
        }
        let field_num = env.types.find_compatible_resolve(cur_type, dt);
        if field_num < 0 {
            return Ok(false);
        }
        let resolve = ResolvedUnion::with_field(env.types, cur_type, field_num)?;
        if !data.op_context(env).set_union_field(cur_type, op, slot, resolve) {
            return Ok(false);
        }
        if slot >= 0 && is_ptr {
            let v = &data.graph.ir.vbank[vn];
            if v.is_written() {
                let def = v.def().ok_or_else(|| CoreError::low("written varnode without a def"))?;
                let d = &data.graph.ir.obank[def];
                let already =
                    d.code() == OpCode::CpuiPtrsub && d.input(0).is_some_and(|i0| data.graph.ir.vbank[i0].ty() == cur_type);
                if !already {
                    // For pointers, if not already inserted, insert a PTRSUB representing the field access
                    let ptrsub = Self::insert_ptrsub_zero(data, env, op, slot as usize, resolve.datatype())?;
                    data.op_context(env).set_union_field(cur_type, ptrsub, -1, resolve); // Attach the resolution to the PTRSUB
                }
            }
        }
        Ok(true)
    }

    /// Try to adjust the input and output varnodes of a `COPY` in order to eliminate a `CAST`: if
    /// input and output data-types differ it may be due to late merges, and for unions the `CAST`
    /// can sometimes be eliminated by adjusting the resolutions relative to the op
    /// (`tryResolutionCopy`).
    fn try_resolution_copy(data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, op: OpId) -> CoreResult<bool> {
        let Some(outvn) = data.graph.ir.obank[op].output() else { return Ok(false) };
        let invn = input(data, op, 0)?;
        let out_type = data.high_type_of(&env.view(), data.require_high(outvn)?)?;
        let in_type = data.high_type_of(&env.view(), data.require_high(invn)?)?;
        let in_needs = env.types.get(in_type).needs_resolution();
        let out_needs = env.types.get(out_type).needs_resolution();
        if !in_needs && !out_needs {
            return Ok(false);
        }
        let mut in_resolve = -1;
        let mut out_resolve = -1;
        if in_needs {
            in_resolve = env.types.find_compatible_resolve(in_type, out_type);
            if in_resolve < 0 {
                return Ok(false);
            }
        }
        if out_needs && env.types.get(out_type).metatype() != Metatype::Ptr {
            if in_resolve >= 0 {
                let dep = env
                    .types
                    .depend(in_type, in_resolve as usize)
                    .ok_or_else(|| CoreError::low("Resolution index out of range"))?;
                out_resolve = env.types.find_compatible_resolve(out_type, dep);
            } else {
                out_resolve = env.types.find_compatible_resolve(out_type, in_type);
            }
            if out_resolve < 0 {
                return Ok(false);
            }
        }
        if in_resolve >= 0 {
            let resolve = ResolvedUnion::with_field(env.types, in_type, in_resolve)?;
            if !data.op_context(env).set_union_field(in_type, op, 0, resolve) {
                return Ok(false);
            }
        }
        if out_resolve >= 0 {
            let resolve = ResolvedUnion::with_field(env.types, out_type, out_resolve)?;
            if !data.op_context(env).set_union_field(out_type, op, -1, resolve) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// If the op reads a pointer to a union, insert the `PTRSUB` that resolves the union. Returns 1
    /// if the read was resolved, 0 otherwise (`resolveUnion`).
    fn resolve_union(
        &self,
        data: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        op: OpId,
        slot: usize,
    ) -> CoreResult<i32> {
        let vn = input(data, op, slot)?;
        if data.graph.ir.vbank[vn].is_annotation() {
            return Ok(0);
        }
        let dt = data.high_type_of(&env.view(), data.require_high(vn)?)?;
        if !env.types.get(dt).needs_resolution() {
            return Ok(0);
        }
        let mut res_union = data.op_context(env).get_union_field(dt, op, slot as i32);
        if res_union.is_none() {
            // Last chance to resolve data-type based on flow
            let mut cx = data.op_context(env);
            resolve_in_flow(&mut cx, dt, op, slot as i32)?;
            res_union = cx.get_union_field(dt, op, slot as i32);
        }
        let Some(res) = res_union else { return Ok(0) };
        if res.field_num() < 0 {
            return Ok(0);
        }
        if env.types.get(dt).metatype() == Metatype::Ptr {
            // Test if a cast is still needed even after resolution
            let reqtype = data.op_context(env).type_read_facing(vn, op)?;
            if self.cast.cast_standard(env.types, reqtype, res.datatype(), true, true).is_some() {
                return Ok(0); // If cast still needed, don't do the resolve
            }
            // Insert specific placeholder indicating which field is accessed
            let ptrsub = Self::insert_ptrsub_zero(data, env, op, slot, reqtype)?;
            data.op_context(env).set_union_field(dt, ptrsub, -1, res); // Attach the resolution to the PTRSUB
        } else if data.graph.ir.vbank[vn].is_implied() {
            if data.graph.ir.vbank[vn].is_written() {
                // If the writefacing and readfacing resolutions for vn (an implied variable) are the
                // same, the resolutions are unnecessary and we treat the vn as if it had the field data-type
                let def = data.graph.ir.vbank[vn].def().ok_or_else(|| CoreError::low("written varnode without a def"))?;
                let write_res = data.op_context(env).get_union_field(dt, def, -1);
                if write_res.is_some_and(|w| w.field_num() == res.field_num()) {
                    return Ok(0); // Don't print implied fields for vn
                }
            }
            data.graph.ir.vbank[vn].set_implied_field();
        }
        Ok(1)
    }

    /// Insert a cast to the output varnode's data-type after the op if it is necessary. Returns 1
    /// if a cast was inserted, 0 otherwise (`castOutput`).
    fn cast_output(&self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, op: OpId) -> CoreResult<i32> {
        let outvn = data.graph.ir.obank[op].output().ok_or_else(|| CoreError::low("Op has no output"))?;
        let tokenct = {
            let mut cx = data.op_context(env);
            self.ops.of(&cx, op)?.get_output_token(&mut cx, op, &self.cast)?
        };
        let out_high_type = data.high_type_of(&env.view(), data.require_high(outvn)?)?;
        if tokenct == out_high_type {
            if env.types.get(tokenct).needs_resolution() {
                // operation copies directly to outvn AS a union
                let resolve = ResolvedUnion::new(env.types, tokenct); // Force the varnode to resolve to the parent data-type
                data.op_context(env).set_union_field(tokenct, op, -1, resolve);
            }
            // Short circuit more sophisticated casting tests. If they are the same type, there is no cast
            return Ok(0);
        }
        let mut out_high_resolve = data.op_context(env).high_type_def_facing(outvn)?;
        let mut force = false;
        if data.graph.ir.vbank[outvn].is_implied() {
            // implied varnode must have parse type
            if data.graph.ir.vbank[outvn].is_type_lock() {
                let out_op = data.graph.ir.vbank[outvn].lone_descend();
                // The varnode input to a RETURN is marked as implied but casting should act as if it were explicit
                if out_op.is_none_or(|o| data.graph.ir.obank[o].code() != OpCode::CpuiReturn) {
                    force = !Self::is_op_identical(env, out_high_resolve, tokenct);
                }
            } else if env.types.get(out_high_resolve).metatype() != Metatype::Ptr {
                // If implied varnode has an atomic (non-pointer) type, ignore it in favor of the token type
                data.highs.set_varnode_type(&mut data.graph.ir.vbank, outvn, tokenct);
                out_high_resolve = data.op_context(env).high_type_def_facing(outvn)?;
            } else if env.types.get(tokenct).metatype() == Metatype::Ptr {
                // If the token is a pointer AND implied varnode is pointer
                let outct = env.types.get(out_high_resolve).as_pointer().map(|p| p.ptrto);
                let meta = outct.map(|t| env.types.get(t).metatype());
                // Preserve implied pointer if it points to a composite
                if !matches!(meta, Some(Metatype::Array | Metatype::Struct | Metatype::Union)) {
                    data.highs.set_varnode_type(&mut data.graph.ir.vbank, outvn, tokenct); // Otherwise ignore it in favor of the token type
                    out_high_resolve = data.op_context(env).high_type_def_facing(outvn)?;
                }
            }
        }
        let mut opc = OpCode::CpuiCast;
        if !force {
            let outct = out_high_resolve; // Type of result
            if env.types.get(outct).metatype() == Metatype::Ptr && self.test_struct_offset0(env, outct, tokenct) {
                opc = OpCode::CpuiPtrsub;
            } else if self.cast.cast_standard(env.types, outct, tokenct, false, true).is_none() {
                return Ok(0);
            }
            if self.try_resolution_adjustment(data, env, tokenct, op, -1)? {
                return Ok(0);
            }
        }
        // Generate the cast op
        let size = data.graph.ir.vbank[outvn].size();
        let vn = data.new_unique(env, size, None)?;
        data.highs.set_varnode_type(&mut data.graph.ir.vbank, vn, tokenct);
        data.graph.ir.vbank[vn].set_implied();
        let addr = data.graph.ir.obank[op].addr();
        let newop = data.new_op(if opc != OpCode::CpuiCast { 2 } else { 1 }, addr);
        data.op_set_opcode(newop, opc);
        data.op_set_output(env, newop, outvn)?;
        data.op_set_input(env, newop, vn, 0)?;
        if opc != OpCode::CpuiCast {
            let zero = data.new_constant(env, 4, 0)?;
            data.op_set_input(env, newop, zero, 1)?;
        }
        data.op_set_output(env, op, vn)?;
        data.op_insert_after(newop, op)?; // Cast comes AFTER this operation
        if env.types.get(tokenct).needs_resolution() {
            data.op_context(env).force_facing_type(tokenct, -1, newop, 0)?;
        }
        if env.types.get(out_high_type).needs_resolution() {
            data.op_context(env).inherit_union_field(out_high_type, newop, -1, op, -1); // Inherit write resolution
        }
        Ok(1)
    }

    /// Insert a cast to produce the input varnode of the op if necessary, or mark a varnode as an
    /// explicit integer constant. Guards against chains of casts. Returns 1 if a change is made
    /// (`castInput`).
    fn cast_input(&self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, op: OpId, slot: usize) -> CoreResult<i32> {
        // Input type expected by this operation
        let ct = {
            let mut cx = data.op_context(env);
            self.ops.of(&cx, op)?.get_input_cast(&mut cx, op, slot, &self.cast)?
        };
        let Some(ct) = ct else {
            let mut cx = data.op_context(env);
            let res_unsigned = self.cast.mark_explicit_unsigned(&mut cx, self.ops, op, slot)?;
            let res_sized = self.cast.mark_explicit_long_size(&mut cx, self.ops, op, slot)?;
            return Ok(i32::from(res_unsigned || res_sized));
        };
        let vn = input(data, op, slot)?;
        let mut vnin = vn;
        let v = &data.graph.ir.vbank[vn];
        let written_cast = v.is_written()
            && v.def().is_some_and(|d| data.graph.ir.obank[d].code() == OpCode::CpuiCast);
        if written_cast {
            // Check to make sure we don't have a double cast
            if v.is_implied() {
                if v.lone_descend() == Some(op) {
                    data.highs.set_varnode_type(&mut data.graph.ir.vbank, vn, ct);
                    if data.graph.ir.vbank[vn].ty() == ct {
                        return Ok(1);
                    }
                }
                let def = data.graph.ir.vbank[vn].def().ok_or_else(|| CoreError::low("written varnode without a def"))?;
                vnin = input(data, def, 0)?; // Cast directly from input of previous cast
                if ct == data.graph.ir.vbank[vnin].ty() {
                    // If the earlier data-type is what the input expects, just use the earlier varnode
                    data.op_set_input(env, op, vnin, slot)?;
                    return Ok(1);
                }
            }
        } else if v.is_constant() {
            data.highs.set_varnode_type(&mut data.graph.ir.vbank, vn, ct);
            if data.graph.ir.vbank[vn].ty() == ct {
                return Ok(1);
            }
        } else {
            let ct_is_ptr = env.types.get(ct).metatype() == Metatype::Ptr;
            let mut ptrsub_zero = false;
            if ct_is_ptr {
                let read_type = data.op_context(env).high_type_read_facing(vn, op)?;
                ptrsub_zero = self.test_struct_offset0(env, ct, read_type);
            }
            if ptrsub_zero {
                // Insert a PTRSUB(vn,#0) instead of a CAST
                let newop = Self::insert_ptrsub_zero(data, env, op, slot, ct)?;
                let high_type = data.high_type_of(&env.view(), data.require_high(vn)?)?;
                if env.types.get(high_type).needs_resolution() {
                    data.op_context(env).inherit_union_field(high_type, newop, 0, op, slot as i32);
                }
                return Ok(1);
            }
            let opc = data.graph.ir.obank[op].code();
            if opc != OpCode::CpuiCopy && self.try_resolution_adjustment(data, env, ct, op, slot as i32)? {
                return Ok(1);
            }
            if opc == OpCode::CpuiCopy && Self::try_resolution_copy(data, env, op)? {
                return Ok(1);
            }
        }
        let addr = data.graph.ir.obank[op].addr();
        let newop = data.new_op(1, addr);
        let size = data.graph.ir.vbank[vnin].size();
        let vnout = data.new_unique_out(env, size, newop)?;
        data.highs.set_varnode_type(&mut data.graph.ir.vbank, vnout, ct);
        data.graph.ir.vbank[vnout].set_implied();
        data.op_set_opcode(newop, OpCode::CpuiCast);
        data.op_set_input(env, newop, vnin, 0)?;
        data.op_set_input(env, op, vnout, slot)?;
        data.op_insert_before(newop, op)?; // Cast comes BEFORE the operation
        if env.types.get(ct).needs_resolution() {
            data.op_context(env).force_facing_type(ct, -1, newop, -1)?;
        }
        let high_type = data.high_type_of(&env.view(), data.require_high(vn)?)?;
        if env.types.get(high_type).needs_resolution() {
            data.op_context(env).inherit_union_field(high_type, newop, 0, op, slot as i32);
        }
        Ok(1)
    }

    /// Check if the data-type of the value used as a pointer by a `LOAD`/`STORE` makes sense: the
    /// pointed-to size must match the size of the value, and any address space attached to the
    /// pointer must match the space of the op. Violations are added as warnings to the output
    /// (`checkPointerIssues`).
    fn check_pointer_issues(
        &self,
        data: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        op: OpId,
        vn: VarnodeId,
    ) -> CoreResult<()> {
        if data.graph.ir.obank[op].does_special_printing() {
            return Ok(());
        }
        let ptr_vn = input(data, op, 1)?;
        let ptrtype = data.op_context(env).high_type_read_facing(ptr_vn, op)?;
        let valsize = data.graph.ir.vbank[vn].size();
        let addr = data.graph.ir.obank[op].addr();
        let name = {
            let cx = data.op_context(env);
            let mut n = self.ops.of(&cx, op)?.name().to_string();
            if let Some(f) = n.get(0..1) {
                let up = f.to_uppercase();
                n.replace_range(0..1, &up);
            }
            n
        };
        let ptr = env.types.get(ptrtype).as_pointer().cloned();
        let is_ptr = env.types.get(ptrtype).metatype() == Metatype::Ptr;
        if !is_ptr || ptr.as_ref().is_none_or(|p| env.types.get(p.ptrto).size() != valsize) {
            data.warning(&format!("{name} size is inaccurate"), addr);
        }
        if let (true, Some(p)) = (is_ptr, ptr) {
            if let Some(spc) = p.space {
                let op_spc = data.graph.ir.vbank[input(data, op, 0)?].space_from_const();
                let spaces = env.arch.spaces();
                if op_spc != spc && spaces.space(spc).contain() != Some(op_spc) {
                    let msg = format!(
                        "{name} refers to '{}' but pointer attribute is '{}'",
                        spaces.space(op_spc).name(),
                        spaces.space(spc).name()
                    );
                    data.warning(&msg, addr);
                }
            }
        }
        Ok(())
    }
}

impl ActionLeaf for ActionSetCasts {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        data.start_cast_phase();
        let cast = CastStrategy::new(CastLanguage::C, env.types);
        let ops = self.ops.get(env);
        let caster = Caster { ops, cast };
        let mut count = 0;
        // We follow data flow, doing basic blocks in dominance order and operations in basic block order
        let bblocks = data.basic_blocks();
        for j in 0..data.graph.blocks.graph_size(bblocks) {
            let bb = data.graph.blocks.graph_block(bblocks, j);
            // The list is walked live, as the C++ iterator does: an op that `cast_output` inserts after
            // the current one (a PTRSUB or CAST) is visited next, and gets its own output cast.
            let mut cursor = data.graph.blocks.iter_ops(bb, &data.graph.ir.obank).next();
            while let Some(op) = cursor {
                'body: {
                if data.graph.ir.obank[op].not_printed() {
                    break 'body;
                }
                let opc = data.graph.ir.obank[op].code();
                if opc == OpCode::CpuiCast {
                    break 'body;
                }
                if opc == OpCode::CpuiPtradd {
                    // Check for PTRADD that no longer fits its pointer
                    let sz = data.graph.ir.vbank[input(data, op, 2)?].offset() as i64;
                    let ptr_vn = input(data, op, 0)?;
                    let ct = data.op_context(env).high_type_read_facing(ptr_vn, op)?;
                    let fits = match env.types.get(ct).as_pointer() {
                        Some(p) => {
                            env.types.get(p.ptrto).align_size() as i64 == AddrSpace::address_to_byte_int(sz, p.wordsize)
                        }
                        None => false,
                    };
                    if !fits {
                        data.op_undo_ptradd(env, op, true)?;
                    }
                } else if opc == OpCode::CpuiPtrsub {
                    // Check for PTRSUB that no longer fits pointer
                    let ptr_vn = input(data, op, 0)?;
                    let off = data.graph.ir.vbank[input(data, op, 1)?].offset();
                    let ty = data.op_context(env).type_read_facing(ptr_vn, op)?;
                    if !ptrsub_matching(data, env, ty, off as i64, 0, 0)? {
                        if off == 0 {
                            data.op_remove_input(&env.view(), op, 1);
                            data.op_set_opcode(op, OpCode::CpuiCopy);
                        } else {
                            data.op_set_opcode(op, OpCode::CpuiIntAdd);
                        }
                    }
                }
                // Allow unresolved high data-types to resolve
                for i in 0..data.graph.ir.obank[op].num_input() {
                    count += caster.resolve_union(data, env, op, i)?;
                }
                let out = data.graph.ir.obank[op].output();
                if let Some(vn) = out {
                    let out_high_type = data.high_type_of(&env.view(), data.require_high(vn)?)?;
                    if env.types.get(out_high_type).needs_resolution() {
                        // Last chance to resolve data-type based on flow
                        let mut cx = data.op_context(env);
                        resolve_in_flow(&mut cx, out_high_type, op, -1)?;
                    }
                }
                // Do input casts first, as output may depend on input
                for i in 0..data.graph.ir.obank[op].num_input() {
                    count += caster.cast_input(data, env, op, i)?;
                }
                if opc == OpCode::CpuiLoad {
                    if let Some(o) = data.graph.ir.obank[op].output() {
                        caster.check_pointer_issues(data, env, op, o)?;
                    }
                } else if opc == OpCode::CpuiStore {
                    let v = input(data, op, 2)?;
                    caster.check_pointer_issues(data, env, op, v)?;
                }
                if out.is_some() {
                    count += caster.cast_output(data, env, op)?;
                }
                }
                cursor = data.graph.ir.obank.chain_next(op, Chain::Basic);
            }
        }
        Ok(count) // Indicate full completion
    }
}
