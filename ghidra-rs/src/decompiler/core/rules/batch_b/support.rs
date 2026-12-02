//! Helpers the batch-b rules need from `Funcdata`, `FuncCallSpecs` and `Architecture` that earlier
//! tasks left out: `PcodeOp::collapseConstantSymbol`, `FuncCallSpecs::resolveSpacebaseRelative` /
//! `abortSpacebaseRelative` (they edit the function, so they live on `Funcdata`) and
//! `Architecture::getSpaceBySpacebase`.

use crate::decompiler::core::address::Address;
use crate::decompiler::core::arch::Architecture;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::fspec::CallSpecId;
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{OpId, VarnodeId};
use crate::decompiler::core::space::{SpaceId, SpaceType};
use crate::decompiler::opcodes::op_code::OpCode;

/// The address space associated with the given *spacebase* register (`getSpaceBySpacebase`): if
/// the location of the stack pointer is passed in, the `stack` space.
///
/// # Errors
/// No space has that register as a base register.
pub(super) fn space_by_spacebase(arch: &Architecture<'_>, loc: &Address, size: i32) -> CoreResult<SpaceId> {
    let mgr = arch.spaces();
    for i in 0..mgr.num_spaces() {
        let id = SpaceId(i as u8);
        let Some(spc) = mgr.get_space(id) else { continue };
        for j in 0..spc.num_spacebase() {
            let Ok(point) = spc.spacebase(j) else { continue };
            if point.size as i32 != size || point.space != loc.space || point.offset != loc.offset {
                continue;
            }
            return Ok(id);
        }
    }
    Err(CoreError::low("Unable to find entry for spacebase register"))
}

impl Funcdata {
    /// Knowing that `op` has collapsed its constant inputs, one of which has symbol content, decide
    /// whether the symbol propagates to the new output constant `new_const`
    /// (`PcodeOp::collapseConstantSymbol`).
    ///
    /// # Errors
    /// The symbol markup cannot be copied.
    pub fn collapse_constant_symbol(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        op: OpId,
        new_const: VarnodeId,
    ) -> CoreResult<()> {
        let o = &self.graph.ir.obank[op];
        let has_sym = |v: Option<VarnodeId>| v.filter(|&v| self.graph.ir.vbank[v].symbol_entry().is_some());
        let copy_vn = match o.code() {
            OpCode::CpuiSubpiece => {
                let Some(c) = o.input(1) else { return Ok(()) };
                if self.graph.ir.vbank[c].offset() != 0 {
                    return Ok(()); // Must be truncating high bytes
                }
                o.input(0)
            }
            OpCode::CpuiCopy
            | OpCode::CpuiIntZext
            | OpCode::CpuiIntNegate
            | OpCode::CpuiInt2comp
            | OpCode::CpuiIntLeft
            | OpCode::CpuiIntRight
            | OpCode::CpuiIntSright => o.input(0), // Marked varnode must be first input
            OpCode::CpuiIntAdd | OpCode::CpuiIntMult | OpCode::CpuiIntAnd | OpCode::CpuiIntOr | OpCode::CpuiIntXor => {
                match has_sym(o.input(0)) {
                    Some(v) => Some(v),
                    None => o.input(1),
                }
            }
            _ => return Ok(()),
        };
        match has_sym(copy_vn) {
            Some(v) => self.copy_symbol_if_valid(env, new_const, v),
            None => Ok(()), // The first input must be marked
        }
    }

    /// Abort the attempt to recover the relative stack offset for the call `fc`; any stack-pointer
    /// placeholder is removed (`FuncCallSpecs::abortSpacebaseRelative`).
    ///
    /// # Errors
    /// `fc` is not a call of this function, or the placeholder op cannot be destroyed.
    pub fn abort_spacebase_relative(&mut self, env: &mut FuncEnvMut<'_, '_>, fc: CallSpecId) -> CoreResult<()> {
        let spec = self.call_spec(fc).ok_or_else(|| CoreError::low("Unknown call specification"))?;
        let (slot, callop) = (spec.stack_placeholder_slot(), spec.op());
        if slot < 0 {
            return Ok(());
        }
        let slot = slot as usize;
        let Some(vn) = self.graph.ir.obank[callop].input(slot) else { return Ok(()) };
        self.op_remove_input(&env.view(), callop, slot);
        if let Some(spec) = self.call_spec_mut(fc) {
            spec.clear_stack_placeholder_slot();
        }
        // Remove the op producing the placeholder as well
        let v = &self.graph.ir.vbank[vn];
        let internal = env.arch.spaces().space(v.space()).space_type() == SpaceType::Internal;
        if v.has_no_descend() && internal && v.is_written() {
            if let Some(def) = v.def() {
                self.op_destroy(&env.view(), def)?;
            }
        }
        Ok(())
    }

    /// Recover the relative stack offset of the call `fc` from the stack-pointer placeholder `phvn`
    /// (`FuncCallSpecs::resolveSpacebaseRelative`). If the placeholder has no other purpose,
    /// remove it.
    ///
    /// # Errors
    /// The placeholder does not line up with a locked parameter, or is unresolved.
    pub fn resolve_spacebase_relative(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        fc: CallSpecId,
        phvn: VarnodeId,
    ) -> CoreResult<()> {
        let bad = || CoreError::low("Stack placeholder is not defined by a load");
        let phdef = self.graph.ir.vbank[phvn].def().ok_or_else(bad)?;
        let refvn = self.graph.ir.obank[phdef].input(0).ok_or_else(bad)?;
        let spacebase = self.graph.ir.vbank[refvn].space();
        let spacebase_type = env.arch.spaces().space(spacebase).space_type();
        if spacebase_type != SpaceType::SpaceBase {
            self.warning_header("This function may have set the stack pointer");
        }
        let ref_offset = self.graph.ir.vbank[refvn].offset();
        let spec = self.call_spec_mut(fc).ok_or_else(|| CoreError::low("Unknown call specification"))?;
        spec.set_spacebase_offset(ref_offset);
        let (slot, callop) = (spec.stack_placeholder_slot(), spec.op());

        if slot >= 0 && self.graph.ir.obank[callop].input(slot as usize) == Some(phvn) {
            return self.abort_spacebase_relative(env, fc);
        }

        let view = env.view();
        let spec = self.call_spec(fc).ok_or_else(|| CoreError::low("Unknown call specification"))?;
        if spec.proto().is_input_locked(&view) {
            // The prototype is locked and had stack parameters, we grab the relative offset from this
            // rather than from a placeholder
            let slot = self.graph.ir.obank[callop].get_slot(phvn).ok_or_else(bad)? as i64 - 1;
            let aligned = usize::try_from(slot).ok().filter(|&s| s < spec.proto().num_params(view.db));
            let Some(slot) = aligned else {
                return Err(CoreError::low("Stack placeholder does not line up with locked parameter"));
            };
            let param = spec
                .proto()
                .param(slot, &view)
                .ok_or_else(|| CoreError::low("Stack placeholder does not line up with locked parameter"))?;
            let addr = param.address(view.params());
            if addr.space != spacebase && spacebase_type == SpaceType::SpaceBase {
                return Err(CoreError::low("Stack placeholder does not match locked space"));
            }
            let off = env.arch.spaces().space(spacebase).wrap_offset(ref_offset.wrapping_sub(addr.offset));
            let spec = self.call_spec_mut(fc).ok_or_else(|| CoreError::low("Unknown call specification"))?;
            spec.set_spacebase_offset(off);
            return Ok(());
        }
        Err(CoreError::low("Unresolved stack placeholder"))
    }
}
