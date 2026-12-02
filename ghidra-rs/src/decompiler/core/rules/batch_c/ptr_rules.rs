//! Pointer arithmetic rules: `RulePtrArith`, `RuleStructOffset0`, `RulePushPtr`, `RulePtraddUndo`,
//! `RulePtrsubUndo`, `RulePtrsubCharConstant` and `RuleExtensionPush`.

use crate::decompiler::core::action::Rule;
use crate::decompiler::core::address::{calc_mask, sign_extend, Address};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{OpId, UnionContext, VarnodeId};
use crate::decompiler::core::space::{AddrSpace, SpaceType};
use crate::decompiler::core::string_manager::{CharType, StringManager};
use crate::decompiler::core::types::{Metatype, TypeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::add_tree::AddTreeState;
use super::support::{meta_read, pointer_parts, ptrsub_matching, spacebase_map, type_def, type_read, update_type};
use super::{code, def_of, inp, is_const, is_free, off_of, outp, po, readers, size_of, vn};

// ================================================================================================
// RulePtrArith
// ================================================================================================

rule_struct!(
    /// Transform pointer arithmetic (`RulePtrArith`): a string of `INT_ADD`s is converted into
    /// `PTRADD`s and `PTRSUB`s.
    ///
    /// Starting with a varnode of known pointer type (with known size): generate the list of terms
    /// added to the pointer, find all terms that are multiples of the pointer size and all that are
    /// smaller, find the sum of constants smaller than the pointer size; multiples get converted to
    /// `PTRADD`, the constant gets converted to the nearest subfield offset and everything else is
    /// just added back on. Type calculations are always in bytes, so the units of the space being
    /// pointed at are converted.
    RulePtrArith,
    "ptrarith"
);

/// Test for other pointers in the ADD tree above `op` that might be a preferred base: the
/// condition of `RulePushPtr` on the node immediately above the putative base pointer
/// (`RulePtrArith::verifyPreferredPointer`). `true` if the indicated slot holds the preferred
/// pointer.
fn verify_preferred_pointer(d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, op: OpId, slot: usize) -> CoreResult<bool> {
    let v = inp(d, op, slot)?;
    let Some(pre_op) = def_of(d, v) else { return Ok(true) };
    if code(d, pre_op) != OpCode::CpuiIntAdd {
        return Ok(true);
    }
    let mut preslot = 0;
    let in0 = inp(d, pre_op, preslot)?;
    if meta_read(d, env, in0, pre_op)? != Metatype::Ptr {
        preslot = 1;
        let in1 = inp(d, pre_op, preslot)?;
        if meta_read(d, env, in1, pre_op)? != Metatype::Ptr {
            return Ok(true);
        }
    }
    Ok(1 != evaluate_pointer_expression(d, env, pre_op, preslot)?) // Does earlier varnode look like the base pointer
}

/// Determine if the expression rooted at the given `INT_ADD` operation is ready for conversion
/// (`RulePtrArith::evaluatePointerExpression`).
///
/// Converting an expression of `INT_ADD`s into `PTRSUB`s and `PTRADD`s requires that the base
/// pointer be at the root of the expression tree. This evaluates whether the given root has the base
/// pointer at the bottom. If not, a *push* transform needs to be performed before `RulePtrArith`
/// can apply. The result is a command code: 0 if no action should be taken (the expression is not
/// fully linked or should not be converted), 1 if a push action should be taken prior to
/// conversion, 2 if the pointer arithmetic conversion can proceed.
pub(super) fn evaluate_pointer_expression(
    d: &mut Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    op: OpId,
    slot: usize,
) -> CoreResult<i32> {
    let mut res = 1; // Assume we are going to push
    let mut count = 0; // Count descendants
    let ptr_base = inp(d, op, slot)?;
    if is_free(d, ptr_base) && !is_const(d, ptr_base) {
        return Ok(0);
    }
    let other = inp(d, op, 1 - slot)?;
    if meta_read(d, env, other, op)? == Metatype::Ptr {
        res = 2;
    }
    let out_vn = outp(d, op)?;
    for dec_op in readers(d, out_vn) {
        count += 1;
        let opc = code(d, dec_op);
        if opc == OpCode::CpuiIntAdd {
            let s = po(d, dec_op).get_slot(out_vn).ok_or_else(|| CoreError::low("Op does not read its input"))?;
            let other_vn = inp(d, dec_op, 1 - s)?;
            if is_free(d, other_vn) && !is_const(d, other_vn) {
                return Ok(0); // No action if the data-flow isn't fully linked
            }
            if meta_read(d, env, other_vn, dec_op)? == Metatype::Ptr {
                res = 2; // Do not push in the presence of other pointers
            }
        } else if (opc == OpCode::CpuiLoad || opc == OpCode::CpuiStore) && inp(d, dec_op, 1)? == out_vn {
            // If use is as pointer for LOAD or STORE
            let pb = vn(d, ptr_base);
            if pb.is_spacebase() && (pb.is_input() || pb.is_constant()) && is_const(d, inp(d, op, 1 - slot)?) {
                return Ok(0);
            }
            res = 2;
        } else {
            // Any other op besides ADD, do not push
            res = 2;
        }
    }
    if count == 0 {
        return Ok(0);
    }
    if count > 1 && vn(d, out_vn).is_spacebase() {
        return Ok(0); // For the RESULT to be a spacebase pointer it must have only 1 descendant
    }
    Ok(res)
}

/// The slot holding a pointer data-type among the inputs of `op`, if any.
fn find_pointer_slot(d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, op: OpId) -> CoreResult<Option<usize>> {
    for slot in 0..po(d, op).num_input() {
        let v = inp(d, op, slot)?;
        if meta_read(d, env, v, op)? == Metatype::Ptr {
            return Ok(Some(slot)); // Search for pointer type
        }
    }
    Ok(None)
}

impl Rule for RulePtrArith {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntAdd]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        if !d.has_type_recovery_started() {
            return Ok(0);
        }
        let Some(slot) = find_pointer_slot(d, env, op)? else { return Ok(0) };
        if evaluate_pointer_expression(d, env, op, slot)? != 2 {
            return Ok(0);
        }
        if !verify_preferred_pointer(d, env, op, slot)? {
            return Ok(0);
        }
        let mut state = AddTreeState::new(d, env, op, slot)?;
        if state.apply()? {
            return Ok(1);
        }
        if state.init_alternate_form()? && state.apply()? {
            return Ok(1);
        }
        Ok(0)
    }
}

// ================================================================================================
// RuleStructOffset0
// ================================================================================================

rule_struct!(
    /// Convert a `LOAD` or `STORE` to the first element of a structure to a `PTRSUB`
    /// (`RuleStructOffset0`).
    ///
    /// Data-type propagation may indicate we have a pointer to a structure, but we really need a
    /// pointer to the first element of the structure. We can tell this is happening if we load or
    /// store too little data from the pointer, interpreting it as a pointer to the structure. This
    /// rule then applies a `PTRSUB(,0)` to the pointer to drill down to the first component.
    RuleStructOffset0,
    "structoffset0"
);

impl Rule for RuleStructOffset0 {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiLoad, OpCode::CpuiStore]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        if !d.has_type_recovery_started() {
            return Ok(0);
        }
        let movesize = match code(d, op) {
            // Number of bytes being moved by load or store
            OpCode::CpuiLoad => size_of(d, outp(d, op)?),
            OpCode::CpuiStore => size_of(d, inp(d, op, 2)?),
            _ => return Ok(0),
        };
        let ptr_vn = inp(d, op, 1)?;
        let ct = type_read(d, env, ptr_vn, op)?;
        if env.types.get(ct).metatype() != Metatype::Ptr {
            return Ok(0);
        }
        let (mut base_type, wordsize) = pointer_parts(env, ct)?;
        let ptr_size = size_of(d, ptr_vn);
        if env.types.get(ct).is_formal_pointer_rel() && env.types.evaluate_thru_parent(ct, 0) {
            let rel = env.types.get(ct).as_pointer_rel().ok_or_else(|| CoreError::low("Not a relative pointer"))?;
            base_type = rel.parent;
            let rel_offset = rel.offset as i64;
            if env.types.get(base_type).metatype() != Metatype::Struct {
                return Ok(0);
            }
            if rel_offset >= env.types.get(base_type).size() as i64 {
                return Ok(0);
            }
            if env.types.get(base_type).size() < movesize {
                return Ok(0); // Moving something bigger than entire structure
            }
            let Some((sub, newoff)) = env.types.get_sub_type(base_type, rel_offset)? else {
                return Ok(0); // Get field at pointer's offset
            };
            if env.types.get(sub).size() < movesize {
                return Ok(0); // Subtype is too small to handle LOAD/STORE
            }
            let newoff = AddrSpace::byte_to_address(newoff as u64, wordsize) as i64;
            let offset = newoff.wrapping_neg() as u64 & calc_mask(ptr_size);
            // Create pointer up to parent
            let c = d.new_constant(env, ptr_size, offset)?;
            let newop = d.new_op_before(env, op, OpCode::CpuiPtrsub, ptr_vn, c, None)?;
            let ptr_ty = vn(d, ptr_vn).ty();
            if env.types.get(ptr_ty).needs_resolution() {
                d.op_context(env).inherit_union_field(ptr_ty, newop, 0, op, 1);
            }
            d.graph.ir.obank[newop].set_stop_type_propagation();
            let newout = outp(d, newop)?;
            if newoff != 0 {
                // Add newoff in to get back to zero total offset
                let c = d.new_constant(env, ptr_size, newoff as u64)?;
                let addop = d.new_op_before(env, op, OpCode::CpuiIntAdd, newout, c, None)?;
                let addout = outp(d, addop)?;
                d.op_set_input(env, op, addout, 1)?;
            } else {
                d.op_set_input(env, op, newout, 1)?;
            }
            return Ok(1);
        }
        match env.types.get(base_type).metatype() {
            Metatype::Struct => {
                if env.types.get(base_type).size() < movesize {
                    return Ok(0); // Moving something bigger than entire structure
                }
                let Some((sub, _)) = env.types.get_sub_type(base_type, 0)? else {
                    return Ok(0); // Get field at pointer's offset
                };
                if env.types.get(sub).size() < movesize {
                    return Ok(0); // Subtype is too small to handle LOAD/STORE
                }
            }
            Metatype::Array => {
                let bt = env.types.get(base_type);
                if bt.size() < movesize {
                    return Ok(0); // Moving something bigger than entire array
                }
                if bt.size() == movesize {
                    // Moving something the size of entire array
                    if bt.as_array().map_or(0, |a| a.arraysize) != 1 {
                        return Ok(0);
                    }
                    // If we reach here, moving something size of single element. Assume this is normal access.
                }
            }
            _ => return Ok(0),
        }
        let c = d.new_constant(env, ptr_size, 0)?;
        let newop = d.new_op_before(env, op, OpCode::CpuiPtrsub, ptr_vn, c, None)?;
        let ptr_ty = vn(d, ptr_vn).ty();
        if env.types.get(ptr_ty).needs_resolution() {
            d.op_context(env).inherit_union_field(ptr_ty, newop, 0, op, 1);
        }
        d.graph.ir.obank[newop].set_stop_type_propagation();
        let newout = outp(d, newop)?;
        d.op_set_input(env, op, newout, 1)?;
        Ok(1)
    }
}

// ================================================================================================
// RulePushPtr
// ================================================================================================

rule_struct!(
    /// Push a varnode with known pointer data-type to the bottom of its additive expression
    /// (`RulePushPtr`): part of the normalizing process for pointer expressions. The pointer should
    /// be added last onto the expression calculating the offset into its data-type.
    RulePushPtr,
    "pushptr"
);

/// Build a duplicate of `v` as an output of `op`, preserving the storage address if possible
/// (`RulePushPtr::buildVarnodeOut`): a unique, or an address-tied varnode, gets a new unique.
fn build_varnode_out(d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, v: VarnodeId, op: OpId) -> CoreResult<VarnodeId> {
    let x = vn(d, v);
    let (tied, size, addr) = (x.is_addr_tied(), x.size(), x.addr());
    let internal = env.arch.spaces().space(addr.space).space_type() == SpaceType::Internal;
    if tied || internal {
        return d.new_unique_out(env, size, op);
    }
    d.new_varnode_out(env, size, &addr, op)
}

/// Generate the list of ops that need to be duplicated as part of pushing the pointer
/// (`RulePushPtr::collectDuplicateNeeds`): if the pointer `INT_ADD` is duplicated, some of the
/// operations building the offset to the pointer may also need to be duplicated.
fn collect_duplicate_needs(d: &Funcdata, reslist: &mut Vec<OpId>, v: VarnodeId) -> CoreResult<()> {
    let mut v = v;
    loop {
        if !vn(d, v).is_written() {
            return Ok(());
        }
        if vn(d, v).is_auto_live() {
            return Ok(());
        }
        if vn(d, v).lone_descend().is_none() {
            return Ok(()); // Already has multiple descendants
        }
        let Some(op) = def_of(d, v) else { return Ok(()) };
        match code(d, op) {
            OpCode::CpuiIntZext | OpCode::CpuiIntSext | OpCode::CpuiInt2comp => reslist.push(op),
            OpCode::CpuiIntMult => {
                if is_const(d, inp(d, op, 1)?) {
                    reslist.push(op);
                }
            }
            _ => return Ok(()),
        }
        v = inp(d, op, 0)?;
    }
}

/// Duplicate the given op so that the outputs have only one descendant (`RulePushPtr::duplicateNeed`):
/// run through the descendants of the output and create a duplicate of the op right before the
/// descendant. The op is assumed to have a single input, or two inputs where the second is a
/// constant. The (original) op is destroyed.
pub(super) fn duplicate_need(d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, op: OpId) -> CoreResult<()> {
    let out_vn = outp(d, op)?;
    let in_vn = inp(d, op, 0)?;
    let num = po(d, op).num_input();
    let opc = code(d, op);
    loop {
        let dec_op = *vn(d, out_vn)
            .descend()
            .first()
            .ok_or_else(|| CoreError::low("Duplicating an op whose output is not read"))?;
        let slot = po(d, dec_op).get_slot(out_vn).ok_or_else(|| CoreError::low("Op does not read its input"))?;
        let pc = po(d, op).addr();
        let new_op = d.new_op(num, pc); // Duplicate op associated with original address
        let new_out = build_varnode_out(d, env, out_vn, new_op)?; // Result contained in original storage
        let ty = vn(d, out_vn).ty();
        update_type(d, new_out, ty);
        d.op_set_opcode(new_op, opc);
        d.op_set_input(env, new_op, in_vn, 0)?;
        if num > 1 {
            let second = inp(d, op, 1)?;
            d.op_set_input(env, new_op, second, 1)?;
        }
        d.op_set_input(env, dec_op, new_out, slot)?;
        d.op_insert_before(new_op, dec_op)?;
        if vn(d, out_vn).descend().is_empty() {
            break;
        }
    }
    d.op_destroy(&env.view(), op)
}

impl Rule for RulePushPtr {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntAdd]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        if !d.has_type_recovery_started() {
            return Ok(0);
        }
        let Some(slot) = find_pointer_slot(d, env, op)? else { return Ok(0) };
        let vni = inp(d, op, slot)?;
        if evaluate_pointer_expression(d, env, op, slot)? != 1 {
            return Ok(0);
        }
        let v = outp(d, op)?;
        let vnadd2 = inp(d, op, 1 - slot)?;
        let mut duplicate_list: Vec<OpId> = Vec::new();
        if vn(d, v).lone_descend().is_none() {
            collect_duplicate_needs(d, &mut duplicate_list, vnadd2)?;
        }
        while let Some(&decop) = vn(d, v).descend().first() {
            let j = po(d, decop).get_slot(v).ok_or_else(|| CoreError::low("Op does not read its input"))?;
            let vnadd1 = inp(d, decop, 1 - j)?;

            // Create new INT_ADD for the intermediate result that didn't exist in original code.
            // We don't associate it with the address of the original INT_ADD
            // We don't preserve the Varnode address of the original INT_ADD
            let pc = po(d, decop).addr();
            let newop = d.new_op(2, pc); // Use the later address
            d.op_set_opcode(newop, OpCode::CpuiIntAdd);
            let size = size_of(d, vnadd1);
            let newout = d.new_unique_out(env, size, newop)?; // Use a temporary storage address

            d.op_set_input(env, decop, vni, 0)?;
            d.op_set_input(env, decop, newout, 1)?;

            d.op_set_input(env, newop, vnadd1, 0)?;
            d.op_set_input(env, newop, vnadd2, 1)?;

            d.op_insert_before(newop, decop)?;
        }
        if !vn(d, v).is_auto_live() {
            d.op_destroy(&env.view(), op)?;
        }
        for dup in duplicate_list {
            duplicate_need(d, env, dup)?;
        }
        Ok(1)
    }
}

// ================================================================================================
// RulePtraddUndo
// ================================================================================================

rule_struct!(
    /// Remove `PTRADD` operations with mismatched data-type information (`RulePtraddUndo`).
    ///
    /// It is possible for varnodes to be assigned incorrect types in the middle of simplification.
    /// This leads to incorrect `PTRADD` conversions. Once the correct type is found, the `PTRADD`
    /// must be converted back to an `INT_ADD`.
    RulePtraddUndo,
    "ptraddundo"
);

impl Rule for RulePtraddUndo {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiPtradd]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        if !d.has_type_recovery_started() {
            return Ok(0);
        }
        let size = off_of(d, inp(d, op, 2)?) as i32 as i64; // Size the PTRADD thinks we are pointing
        let basevn = inp(d, op, 0)?;
        let dt = type_read(d, env, basevn, op)?;
        if env.types.get(dt).metatype() == Metatype::Ptr {
            // Make sure we are still a pointer
            let (ptrto, wordsize) = pointer_parts(env, dt)?;
            if env.types.get(ptrto).align_size() as i64 == AddrSpace::address_to_byte_int(size, wordsize) {
                // of the correct size
                let ind_vn = inp(d, op, 1)?;
                if !is_const(d, ind_vn) || off_of(d, ind_vn) != 0 {
                    // and that index isn't zero
                    return Ok(0);
                }
            }
        }
        d.op_undo_ptradd(env, op, false)?;
        Ok(1)
    }
}

// ================================================================================================
// RulePtrsubUndo
// ================================================================================================

rule_struct!(
    /// Remove `PTRSUB` operations with mismatched data-type information (`RulePtrsubUndo`).
    ///
    /// Incorrect data-types may be assigned to varnodes in the middle of simplification. This causes
    /// incorrect `PTRSUB`s, which are discovered later. This rule converts the `PTRSUB` back to an
    /// `INT_ADD` when the mistake is discovered.
    RulePtrsubUndo,
    "ptrsubundo"
);

/// The maximum depth of the expression walks (`RulePtrsubUndo::DEPTH_LIMIT`).
const DEPTH_LIMIT: i32 = 8;

/// Recursively search for additive constants and multiplicative constants: walking backward from
/// `v`, the sum of all the constants being added in, with the biggest constant coefficient of any
/// `INT_MULT` term passed back in `multiplier` (`getConstOffsetBack`).
fn get_const_offset_back(d: &Funcdata, v: VarnodeId, multiplier: &mut i64, max_level: i32) -> CoreResult<i64> {
    *multiplier = 0;
    let mut submultiplier = 0i64;
    if is_const(d, v) {
        return Ok(off_of(d, v) as i64);
    }
    let Some(op) = def_of(d, v) else { return Ok(0) };
    let max_level = max_level - 1;
    if max_level < 0 {
        return Ok(0);
    }
    let mut retval = 0i64;
    match code(d, op) {
        OpCode::CpuiIntAdd => {
            retval = retval.wrapping_add(get_const_offset_back(d, inp(d, op, 0)?, &mut submultiplier, max_level)?);
            if submultiplier > *multiplier {
                *multiplier = submultiplier;
            }
            retval = retval.wrapping_add(get_const_offset_back(d, inp(d, op, 1)?, &mut submultiplier, max_level)?);
            if submultiplier > *multiplier {
                *multiplier = submultiplier;
            }
        }
        OpCode::CpuiIntMult => {
            let cvn = inp(d, op, 1)?;
            if !is_const(d, cvn) {
                return Ok(0);
            }
            *multiplier = off_of(d, cvn) as i64;
            get_const_offset_back(d, inp(d, op, 0)?, &mut submultiplier, max_level)?;
            if submultiplier > 0 {
                *multiplier = multiplier.wrapping_mul(submultiplier); // Only contribute to the multiplier
            }
        }
        _ => {}
    }
    Ok(retval)
}

/// Collect constants and the biggest multiplier in the given `PTRSUB` expression (`getExtraOffset`):
/// walking the additive expression (`INT_ADD`, `PTRADD`, and other `PTRSUB`s) and calculate any
/// additional constant value being added to the `PTRSUB`. `multiplier` is the biggest
/// multiplicative coefficient of any term, or 0 if no `INT_MULT` or `PTRADD` is present.
fn get_extra_offset(d: &Funcdata, op: OpId, multiplier: &mut i64) -> CoreResult<i64> {
    let mut extra = 0i64;
    *multiplier = 0;
    let mut submultiplier = 0i64;
    let mut outvn = outp(d, op)?;
    let mut cur = vn(d, outvn).lone_descend();
    while let Some(o) = cur {
        match code(d, o) {
            OpCode::CpuiIntAdd => {
                let slot = po(d, o).get_slot(outvn).ok_or_else(|| CoreError::low("Op does not read its input"))?;
                // Get any constants from other input
                extra = extra.wrapping_add(get_const_offset_back(d, inp(d, o, 1 - slot)?, &mut submultiplier, DEPTH_LIMIT)?);
                if submultiplier > *multiplier {
                    *multiplier = submultiplier;
                }
            }
            OpCode::CpuiPtrsub => {
                extra = extra.wrapping_add(off_of(d, inp(d, o, 1)?) as i64);
            }
            OpCode::CpuiPtradd => {
                if inp(d, o, 0)? != outvn {
                    break;
                }
                let mut ptraddmult = off_of(d, inp(d, o, 2)?) as i64;
                let invn = inp(d, o, 1)?;
                if is_const(d, invn) {
                    // Only contribute to the extra if the index is constant
                    extra = extra.wrapping_add(ptraddmult.wrapping_mul(off_of(d, invn) as i64));
                }
                get_const_offset_back(d, invn, &mut submultiplier, DEPTH_LIMIT)?; // otherwise just contribute to multiplier
                if submultiplier != 0 {
                    ptraddmult = ptraddmult.wrapping_mul(submultiplier);
                }
                if ptraddmult > *multiplier {
                    *multiplier = ptraddmult;
                }
            }
            _ => break,
        }
        outvn = outp(d, o)?;
        cur = vn(d, outvn).lone_descend();
    }
    Ok(sign_extend(extra, 8 * size_of(d, outvn) - 1))
}

/// Remove any constants in the additive expression rooted at `op`, walking back from input `slot`:
/// any `INT_ADD` with a constant input is converted to a `COPY`. The `INT_ADD` must only
/// contribute to the root expression. Returns the sum of all constants that are removed
/// (`removeLocalAddRecurse`).
fn remove_local_add_recurse(
    d: &mut Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    op: OpId,
    slot: usize,
    max_level: i32,
) -> CoreResult<i64> {
    let v = inp(d, op, slot)?;
    if !vn(d, v).is_written() {
        return Ok(0);
    }
    if vn(d, v).lone_descend() != Some(op) {
        return Ok(0); // Varnode must not be used anywhere else
    }
    let max_level = max_level - 1;
    if max_level < 0 {
        return Ok(0);
    }
    let Some(op) = def_of(d, v) else { return Ok(0) };
    let mut retval = 0i64;
    if code(d, op) == OpCode::CpuiIntAdd {
        let c = inp(d, op, 1)?;
        if is_const(d, c) {
            retval = retval.wrapping_add(off_of(d, c) as i64);
            d.op_remove_input(&env.view(), op, 1);
            d.op_set_opcode(op, OpCode::CpuiCopy);
        } else {
            retval = retval.wrapping_add(remove_local_add_recurse(d, env, op, 0, max_level)?);
            retval = retval.wrapping_add(remove_local_add_recurse(d, env, op, 1, max_level)?);
        }
    }
    Ok(retval)
}

/// Remove constants in the additive expression involving the given varnode: any additional
/// `PTRADD`, `PTRSUB`, or `INT_ADD` that uses the varnode and adds a constant is converted to a
/// `COPY`, as is any other `INT_ADD` involved in the expression that adds a constant. Returns the
/// sum of all constants that are removed (`removeLocalAdds`).
fn remove_local_adds(d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, v: VarnodeId) -> CoreResult<i64> {
    let mut extra = 0i64;
    let mut cur = vn(d, v).lone_descend();
    let mut next_vn = v;
    while let Some(op) = cur {
        match code(d, op) {
            OpCode::CpuiIntAdd => {
                let slot = po(d, op).get_slot(next_vn).ok_or_else(|| CoreError::low("Op does not read its input"))?;
                let c = inp(d, op, 1)?;
                if slot == 0 && is_const(d, c) {
                    extra = extra.wrapping_add(off_of(d, c) as i64);
                    d.op_remove_input(&env.view(), op, 1);
                    d.op_set_opcode(op, OpCode::CpuiCopy);
                } else {
                    // Get any constants from other input
                    extra = extra.wrapping_add(remove_local_add_recurse(d, env, op, 1 - slot, DEPTH_LIMIT)?);
                }
            }
            OpCode::CpuiPtrsub => {
                extra = extra.wrapping_add(off_of(d, inp(d, op, 1)?) as i64);
                d.graph.ir.obank[op].clear_stop_type_propagation();
                d.op_remove_input(&env.view(), op, 1);
                d.op_set_opcode(op, OpCode::CpuiCopy);
            }
            OpCode::CpuiPtradd => {
                if inp(d, op, 0)? != next_vn {
                    break;
                }
                // The PTRADD should be converted to an INT_ADD or COPY as it is associated with
                // the invalid PTRSUB
                let ptraddmult = off_of(d, inp(d, op, 2)?) as i64;
                let invn = inp(d, op, 1)?;
                if is_const(d, invn) {
                    extra = extra.wrapping_add(ptraddmult.wrapping_mul(off_of(d, invn) as i64));
                    d.op_remove_input(&env.view(), op, 2);
                    d.op_remove_input(&env.view(), op, 1);
                    d.op_set_opcode(op, OpCode::CpuiCopy);
                } else {
                    d.op_undo_ptradd(env, op, false)?;
                    extra = extra.wrapping_add(remove_local_add_recurse(d, env, op, 1, DEPTH_LIMIT)?);
                }
            }
            _ => break,
        }
        next_vn = outp(d, op)?;
        cur = vn(d, next_vn).lone_descend();
    }
    if next_vn != v {
        let ty = vn(d, next_vn).ty();
        update_type(d, v, ty);
    }
    Ok(extra)
}

impl Rule for RulePtrsubUndo {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiPtrsub]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        if !d.has_type_recovery_started() {
            return Ok(0);
        }
        let basevn = inp(d, op, 0)?;
        let cvn = inp(d, op, 1)?;
        let mut val = off_of(d, cvn) as i64;
        let cvn_size = size_of(d, cvn);
        let mut multiplier = 0i64;
        let extra = get_extra_offset(d, op, &mut multiplier)?;
        let bt = type_read(d, env, basevn, op)?;
        if ptrsub_matching(d, env, bt, val, extra, multiplier)? {
            return Ok(0);
        }
        d.op_set_opcode(op, OpCode::CpuiIntAdd);
        d.graph.ir.obank[op].clear_stop_type_propagation();
        let out = outp(d, op)?;
        let extra = remove_local_adds(d, env, out)?;
        if extra != 0 {
            val = val.wrapping_add(extra); // Lump extra into additive offset
            let c = d.new_constant(env, cvn_size, val as u64 & calc_mask(cvn_size))?;
            d.op_set_input(env, op, c, 1)?;
        }
        Ok(1)
    }
}

// ================================================================================================
// RulePtrsubCharConstant
// ================================================================================================

/// Set-up to print string constants (`RulePtrsubCharConstant`).
///
/// If a `PTRSUB` refers to a global symbol, the output of the `PTRSUB` is a `(char *)`, and the
/// address is read-only, then get rid of the `PTRSUB` in favor of printing a constant string. The
/// rule keeps its own [`StringManager`] (the architecture does not own one yet), which answers
/// `isString` from the load image like the architecture's would.
#[derive(Clone, Debug)]
pub struct RulePtrsubCharConstant {
    base: crate::decompiler::core::action::RuleBase,
    strings: StringManager,
}

/// The number of characters `StringManagerUnicode` keeps (`sleigh_arch.cc`).
const MAX_STRING_CHARS: i32 = 2048;

impl RulePtrsubCharConstant {
    /// Construct the rule in the given group (`Rule(g, 0, "ptrsubcharconstant")`).
    pub fn new(group: &str) -> Self {
        RulePtrsubCharConstant {
            base: crate::decompiler::core::action::RuleBase::new(group, 0, "ptrsubcharconstant"),
            strings: StringManager::new(MAX_STRING_CHARS),
        }
    }
}

/// Try to push a constant pointer further: given a `PTRSUB` has been collapsed to a constant `COPY`
/// of a string address, try to collapse the descendant `PTRADD` `op`, which reads the collapsed
/// `PTRSUB` in input `slot` (`pushConstFurther`). `true` if the descendant was collapsed.
fn push_const_further(
    d: &mut Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    outtype: TypeId,
    op: OpId,
    slot: usize,
    val: u64,
) -> CoreResult<bool> {
    if code(d, op) != OpCode::CpuiPtradd {
        return Ok(false); // Must be a PTRADD
    }
    if slot != 0 {
        return Ok(false);
    }
    let v = inp(d, op, 1)?;
    if !is_const(d, v) {
        return Ok(false); // that is adding a constant
    }
    let mut addval = off_of(d, v);
    addval = addval.wrapping_mul(off_of(d, inp(d, op, 2)?));
    let val = val.wrapping_add(addval);
    let size = size_of(d, v);
    let newconst = d.new_constant(env, size, val)?;
    update_type(d, newconst, outtype); // Put the pointer datatype on new constant
    d.op_remove_input(&env.view(), op, 2);
    d.op_remove_input(&env.view(), op, 1);
    d.op_set_opcode(op, OpCode::CpuiCopy);
    d.op_set_input(env, op, newconst, 0)?;
    Ok(true)
}

impl Rule for RulePtrsubCharConstant {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiPtrsub]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let sb = inp(d, op, 0)?;
        let sb_type = type_read(d, env, sb, op)?;
        if env.types.get(sb_type).metatype() != Metatype::Ptr {
            return Ok(0);
        }
        let (dt, _) = pointer_parts(env, sb_type)?;
        if env.types.get(dt).metatype() != Metatype::Spacebase {
            return Ok(0);
        }
        let vn1 = inp(d, op, 1)?;
        if !is_const(d, vn1) {
            return Ok(0);
        }
        let outvn = outp(d, op)?;
        let outtype = type_def(d, env, outvn)?;
        if env.types.get(outtype).metatype() != Metatype::Ptr {
            return Ok(0);
        }
        let (basetype, _) = pointer_parts(env, outtype)?;
        if !env.types.get(basetype).is_char_print() {
            return Ok(0);
        }
        // TypeSpacebase::getAddress: a global spacebase constant is a full pointer encoding
        let (space, localframe) = {
            let sbd = env.types.get(dt).as_spacebase().ok_or_else(|| CoreError::low("Not a spacebase data-type"))?;
            (sbd.space, sbd.localframe)
        };
        let point = po(d, op).addr();
        let sz = if localframe.is_invalid() { -1 } else { size_of(d, vn1) };
        let symaddr: Address = env.arch.resolve_constant(space, off_of(d, vn1), sz, &point)?.address;
        let scope = spacebase_map(d, env, dt)?;
        if !env.db.is_read_only(scope, &symaddr, 1, &point) {
            return Ok(0);
        }
        // Check if data at the address looks like a string
        let char_type = CharType::of(env.types.get(basetype));
        if !self.strings.is_string(&symaddr, char_type, env.arch.loader(), env.arch.spaces())? {
            return Ok(0);
        }

        // If we reach here, the PTRSUB should be converted to a (COPY of a) pointer constant.
        let const_val = off_of(d, vn1);
        let out_size = size_of(d, outvn);
        let mut remove_copy = false;
        if !vn(d, outvn).is_addr_force() {
            remove_copy = true; // Assume we can remove, unless we can't propagate to all descendants
            for subop in readers(d, outvn) {
                // Give each descendant of op a chance to further propagate the constant
                let slot = po(d, subop).get_slot(outvn).ok_or_else(|| CoreError::low("Op does not read its input"))?;
                if !push_const_further(d, env, outtype, subop, slot, const_val)? {
                    remove_copy = false; // If the descendant does NOT propagate const, do NOT remove op
                }
            }
        }
        if remove_copy {
            d.op_destroy(&env.view(), op)?;
        } else {
            // Convert the original PTRSUB to a COPY of the constant
            let newvn = d.new_constant(env, out_size, const_val)?;
            update_type(d, newvn, outtype);
            d.op_remove_input(&env.view(), op, 1);
            d.op_set_input(env, op, newvn, 0)?;
            d.op_set_opcode(op, OpCode::CpuiCopy);
        }
        Ok(1)
    }

    fn reset(&mut self, _d: &mut Funcdata, _env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        self.strings.clear(); // The image may differ for the next function
        Ok(())
    }
}

// ================================================================================================
// RuleExtensionPush
// ================================================================================================

rule_struct!(
    /// Duplicate `INT_ZEXT` and `INT_SEXT` operations if the result is used in multiple pointer
    /// calculations (`RuleExtensionPush`). By making the extension operation part of each pointer
    /// calculation (where it is usually an implied cast), we can frequently eliminate an explicit
    /// variable that would just hold the extension.
    RuleExtensionPush,
    "extensionpush"
);

impl Rule for RuleExtensionPush {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntZext, OpCode::CpuiIntSext]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let in_vn = inp(d, op, 0)?;
        if is_const(d, in_vn) {
            return Ok(0);
        }
        if vn(d, in_vn).is_addr_force() {
            return Ok(0);
        }
        if vn(d, in_vn).is_addr_tied() {
            return Ok(0);
        }
        let out_vn = outp(d, op)?;
        if vn(d, out_vn).is_type_lock() || vn(d, out_vn).is_name_lock() {
            return Ok(0);
        }
        if vn(d, out_vn).is_addr_force() || vn(d, out_vn).is_addr_tied() {
            return Ok(0);
        }
        let mut addcount = 0; // Number of INT_ADD descendants
        let mut ptrcount = 0; // Number of PTRADD descendants
        for dec_op in readers(d, out_vn) {
            match code(d, dec_op) {
                OpCode::CpuiPtradd => {
                    // This extension will likely be hidden
                    ptrcount += 1;
                }
                OpCode::CpuiIntAdd => {
                    let sub_op = vn(d, outp(d, dec_op)?).lone_descend();
                    if sub_op.is_none_or(|s| code(d, s) != OpCode::CpuiPtradd) {
                        return Ok(0);
                    }
                    addcount += 1;
                }
                _ => return Ok(0),
            }
        }
        if addcount + ptrcount <= 1 {
            return Ok(0);
        }
        if addcount > 0 && vn(d, inp(d, op, 0)?).lone_descend().is_some() {
            return Ok(0);
        }
        duplicate_need(d, env, op)?; // Duplicate the extension to all result descendants
        Ok(1)
    }
}
