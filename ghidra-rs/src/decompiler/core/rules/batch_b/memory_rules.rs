//! `RuleLoadVarnode` and `RuleStoreVarnode`: `LOAD`/`STORE` at a fixed address or a spacebase
//! offset become `COPY` of a varnode in that space.

use crate::decompiler::core::action::Rule;
use crate::decompiler::core::address::Address;
use crate::decompiler::core::error::CoreResult;
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{OpId, VarnodeId};
use crate::decompiler::core::space::{AddrSpace, SpaceId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::support::space_by_spacebase;
use super::{code, def_of, inp, is_const, off_of, outp, po, size_of, vn};

/// Return the associated space if the given varnode is an *active spacebase* (`correctSpacebase`).
///
/// The varnode should be a spacebase register input to the function or a constant, and it should
/// get loaded from the correct space.
fn correct_spacebase(
    d: &Funcdata,
    env: &FuncEnvMut<'_, '_>,
    v: VarnodeId,
    spc: SpaceId,
) -> CoreResult<Option<SpaceId>> {
    let x = vn(d, v);
    if !x.is_spacebase() {
        return Ok(None);
    }
    if x.is_constant() {
        // We have a global pseudo spacebase
        return Ok(Some(spc)); // Associate with load/stored space
    }
    if !x.is_input() {
        return Ok(None);
    }
    let assoc = space_by_spacebase(&*env.arch, &x.addr(), x.size())?;
    if env.arch.spaces().space(assoc).contain() != Some(spc) {
        return Ok(None); // Loading off right space?
    }
    Ok(Some(assoc))
}

/// Check if the given varnode is a spacebase plus a constant (`vnSpacebase`); if it is, return the
/// associated space and the constant.
fn vn_spacebase(
    d: &Funcdata,
    env: &FuncEnvMut<'_, '_>,
    v: VarnodeId,
    spc: SpaceId,
) -> CoreResult<Option<(SpaceId, u64)>> {
    if let Some(rs) = correct_spacebase(d, env, v, spc)? {
        return Ok(Some((rs, 0)));
    }
    let Some(op) = def_of(d, v) else { return Ok(None) };
    if code(d, op) != OpCode::CpuiIntAdd {
        return Ok(None);
    }
    let vn1 = inp(d, op, 0)?;
    let vn2 = inp(d, op, 1)?;
    if let Some(rs) = correct_spacebase(d, env, vn1, spc)? {
        if is_const(d, vn2) {
            return Ok(Some((rs, off_of(d, vn2))));
        }
        return Ok(None);
    }
    if let Some(rs) = correct_spacebase(d, env, vn2, spc)? {
        if is_const(d, vn1) {
            return Ok(Some((rs, off_of(d, vn1))));
        }
    }
    Ok(None)
}

/// Check if the `STORE` or `LOAD` is off of a spacebase plus a constant (`checkSpacebase`). If so
/// return the associated space and the offset.
fn check_spacebase(d: &Funcdata, env: &FuncEnvMut<'_, '_>, op: OpId) -> CoreResult<Option<(SpaceId, u64)>> {
    let mut offvn = inp(d, op, 1)?; // Address offset
    let spc_vn = inp(d, op, 0)?;
    let loadspace = vn(d, spc_vn).space_from_const(); // Space being loaded/stored
    // Treat segmentop as part of load/store
    if let Some(segop) = def_of(d, offvn).filter(|&o| code(d, o) == OpCode::CpuiSegmentop) {
        offvn = inp(d, segop, 2)?;
        // If we are looking for a spacebase (i.e. stackpointer) then currently we COMPLETELY
        // IGNORE the base part of the segment. We assume it is all correct.
        // If the segmentop inner is constant, we are NOT looking for a spacebase, and we do not
        // ignore the base. If the base is also constant, we let RuleSegmentOp reduce the whole
        // segmentop to a constant. If the base is not constant, we are not ready for a fixed address.
        if is_const(d, offvn) {
            return Ok(None);
        }
    } else if is_const(d, offvn) {
        // Check for constant
        return Ok(Some((loadspace, off_of(d, offvn))));
    }
    vn_spacebase(d, env, offvn, loadspace)
}

rule_struct!(
    /// Convert `LOAD` operations using a constant offset to `COPY` (`RuleLoadVarnode`).
    ///
    /// The pointer can either be a constant offset into the `LOAD`'s specified address space, or it
    /// can be a *spacebase* register plus an offset, in which case it points into the *spacebase*
    /// register's address space.
    RuleLoadVarnode,
    "loadvarnode"
);

impl Rule for RuleLoadVarnode {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiLoad]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let Some((baseoff, offoff)) = check_spacebase(d, env, op)? else { return Ok(0) };
        let out = outp(d, op)?;
        let size = size_of(d, out);
        let offoff = AddrSpace::address_to_byte(offoff, env.arch.spaces().space(baseoff).word_size());
        let newvn = d.new_varnode_at(env, size, baseoff, offoff)?;
        d.op_set_input(env, op, newvn, 0)?;
        d.op_remove_input(&env.view(), op, 1);
        d.op_set_opcode(op, OpCode::CpuiCopy);
        let refvn = outp(d, op)?;
        if vn(d, refvn).is_spacebase_placeholder() {
            d.graph.ir.vbank[refvn].clear_spacebase_placeholder(); // Clear the trigger
            if let Some(place_op) = vn(d, refvn).lone_descend() {
                if let Some(fc) = d.get_call_specs(place_op, env.arch.spaces()) {
                    d.resolve_spacebase_relative(env, fc, refvn)?;
                }
            }
        }
        Ok(1)
    }
}

rule_struct!(
    /// Convert `STORE` operations using a constant offset to `COPY` (`RuleStoreVarnode`).
    ///
    /// The pointer can either be a constant offset into the `STORE`'s specified address space, or
    /// it can be a *spacebase* register plus an offset, in which case it points into the
    /// *spacebase* register's address space.
    RuleStoreVarnode,
    "storevarnode"
);

impl Rule for RuleStoreVarnode {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiStore]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let Some((baseoff, offoff)) = check_spacebase(d, env, op)? else { return Ok(0) };
        let stored = inp(d, op, 2)?;
        let size = size_of(d, stored);
        let offoff = AddrSpace::address_to_byte(offoff, env.arch.spaces().space(baseoff).word_size());
        let addr = Address::new(baseoff, offoff);
        let out = d.new_varnode_out(env, size, &addr, op)?;
        d.graph.ir.vbank[out].set_stack_store(); // Mark as originally coming from CPUI_STORE
        d.op_remove_input(&env.view(), op, 1);
        d.op_remove_input(&env.view(), op, 0);
        d.op_set_opcode(op, OpCode::CpuiCopy);
        if po(d, op).is_store_unmapped() {
            if let Some(scope) = d.scope_local() {
                let warning = env.db.mark_not_mapped(scope, baseoff, offoff, size, false, env.arch.spaces())?;
                if let Some(w) = warning {
                    d.warning_header(&w);
                }
            }
        }
        d.op_collapse_indirects_for_copy(env, op)?;
        Ok(1)
    }
}
