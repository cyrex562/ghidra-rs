//! Call sites found during flow: call specifications, indirect-jump truncation and calls into the
//! function's own flow (`setupCallSpecs`, `setupCallindSpecs`, `queryCall`,
//! `checkForFlowModification`, `truncateIndirectJump`, `recoverJumpTables`, `checkContainedCall`).

use crate::decompiler::core::address::Address;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::fspec::{CalleeInfo, CallSpecId, FuncCallSpecs};
use crate::decompiler::core::ir::{pcode_op_flags as of, OpId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::info::FlowInfo;
use super::FlowCx;

/// How the recovery of a jump table ended (`JumpTable::RecoveryMode`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryMode {
    /// The jump table is fully recovered (or recovery was not attempted).
    Success,
    /// Normal failure to recover.
    FailNormal,
    /// Likely a thunk.
    FailThunk,
    /// Likely a return operation.
    FailReturn,
    /// The address is formed by a `CALLOTHER`.
    FailCallother,
}

impl FlowInfo {
    /// Check for modifications to flow at a call site given its call specification: the callee
    /// may be in-lined or never return (`checkForFlowModification`). Returns `true` if the
    /// callee never returns, in which case a halt follows the call.
    fn check_for_flow_modification(&mut self, cx: &mut FlowCx<'_, '_, '_>, id: CallSpecId) -> CoreResult<bool> {
        let fc = cx.fd.call_spec(id).ok_or_else(|| CoreError::low("Missing call specification"))?;
        let (op, is_inline, is_noreturn) = (fc.op(), fc.proto().is_inline(), fc.proto().is_no_return());
        if is_inline {
            self.injectlist.push(Some(op));
        }
        if is_noreturn {
            let addr = cx.fd.graph.ir.obank[op].addr();
            let haltop = cx.artificial_halt(addr, of::NORETURN)?;
            cx.fd.op_dead_insert_after(haltop, op)?;
            if !is_inline {
                cx.fd.warning("Subroutine does not return", addr);
            }
            return Ok(true);
        }
        Ok(false)
    }

    /// Look up the function a direct call refers to and adjust its call specification
    /// (`queryCall`).
    fn query_call(&mut self, cx: &mut FlowCx<'_, '_, '_>, id: CallSpecId) -> CoreResult<()> {
        let entry = match cx.fd.call_spec(id) {
            Some(fc) => *fc.entry_address(),
            None => return Ok(()),
        };
        if entry.is_invalid() {
            return Ok(()); // An indirect call
        }
        let Some(callee) = cx.funcs.query_function(cx.env, &entry)? else { return Ok(()) };
        let Some(fc) = cx.fd.call_spec_mut(id) else { return Ok(()) };
        // Associate the symbol with the callsite
        fc.set_funcdata(Some(CalleeInfo { id: callee.id, address: callee.address, display_name: &callee.display_name }))?;
        if !fc.proto().has_model() || callee.proto.is_inline() {
            // If the prototype was not overridden, take the flow effects of the symbol. If the
            // call site is applying just the standard prototype from the symbol, this postpones
            // the full copy of the prototype until ActionDefaultParams.
            fc.proto_mut().copy_flow_effects(&callee.proto);
        }
        Ok(())
    }

    /// Set up the call specification of a new `CALL` (`setupCallSpecs`): create it, apply any
    /// overriding prototype, look up the callee. `fc` is the call being injected, if any, for the
    /// recursion check. Returns `true` if the callee never returns.
    pub(super) fn setup_call_specs(&mut self, cx: &mut FlowCx<'_, '_, '_>, op: OpId, fc: Option<CallSpecId>) -> CoreResult<bool> {
        let target = cx.in_addr(op, 0)?;
        let entry = {
            let fd = &*cx.fd;
            FuncCallSpecs::entry_from_call_input(&target, cx.env.arch.spaces(), |id| {
                fd.call_spec(id).map(|c| *c.entry_address())
            })
        };
        let res = cx.fd.add_call_specs(FuncCallSpecs::new(op, entry));
        let vn = cx.fd.new_varnode_call_specs(cx.env, res)?;
        cx.fd.op_set_input(cx.env, op, vn, 0)?;
        cx.fd.apply_proto_override(res);
        self.query_call(cx, res)?;
        if let Some(f) = fc {
            // If we are already in the midst of an injection
            let same = match (cx.fd.call_spec(f), cx.fd.call_spec(res)) {
                (Some(a), Some(b)) => a.entry_address() == b.entry_address(),
                _ => false,
            };
            if same {
                if let Some(r) = cx.fd.call_spec_mut(res) {
                    r.proto_mut().cancel_inject_id(); // Don't allow recursion
                }
            }
        }
        self.check_for_flow_modification(cx, res)
    }

    /// Set up the call specification of a new `CALLIND` (`setupCallindSpecs`). An indirect call
    /// overridden to a direct address becomes a `CALL`. Returns `true` if the callee never
    /// returns.
    pub(super) fn setup_callind_specs(&mut self, cx: &mut FlowCx<'_, '_, '_>, op: OpId, fc: Option<CallSpecId>) -> CoreResult<bool> {
        let res = cx.fd.add_call_specs(FuncCallSpecs::new(op, Address::invalid()));
        cx.fd.apply_indirect_override(res);
        if let Some(f) = fc {
            let same = match (cx.fd.call_spec(f), cx.fd.call_spec(res)) {
                (Some(a), Some(b)) => a.entry_address() == b.entry_address(),
                _ => false,
            };
            if same {
                if let Some(r) = cx.fd.call_spec_mut(res) {
                    r.set_address(Address::invalid()); // Cancel any indirect override
                }
            }
        }
        cx.fd.apply_proto_override(res);
        self.query_call(cx, res)?;

        let overridden = cx.fd.call_spec(res).is_some_and(|c| !c.entry_address().is_invalid());
        if overridden {
            // If we are overridden to a direct call, change the indirect pcode call into a normal one
            cx.fd.op_set_opcode(op, OpCode::CpuiCall);
            let vn = cx.fd.new_varnode_call_specs(cx.env, res)?;
            cx.fd.op_set_input(cx.env, op, vn, 0)?;
        }
        self.check_for_flow_modification(cx, res)
    }

    /// Treat an indirect jump whose table was not recovered as a `CALLIND` or a `RETURN`
    /// (`truncateIndirectJump`), by the kind of failure.
    pub(super) fn truncate_indirect_jump(&mut self, cx: &mut FlowCx<'_, '_, '_>, op: OpId, mode: RecoveryMode) -> CoreResult<()> {
        let addr = cx.fd.graph.ir.obank[op].addr();
        if mode == RecoveryMode::FailReturn {
            cx.fd.op_set_opcode(op, OpCode::CpuiReturn); // Turn jump into return
            cx.fd.warning("Treating indirect jump as return", addr);
            return Ok(());
        }
        cx.fd.op_set_opcode(op, OpCode::CpuiCallind); // Turn jump into call
        self.setup_callind_specs(cx, op, None)?;
        let id = cx
            .fd
            .get_call_specs(op, cx.env.arch.spaces())
            .ok_or_else(|| CoreError::low("Indirect jump has no call specification"))?;
        let return_type;
        let no_params;
        match mode {
            RecoveryMode::FailThunk => {
                return_type = 0;
                no_params = false;
            }
            RecoveryMode::FailCallother => {
                return_type = of::NORETURN;
                if let Some(fc) = cx.fd.call_spec_mut(id) {
                    fc.proto_mut().set_no_return(true);
                }
                cx.fd.warning("Does not return", addr);
                no_params = true;
            }
            _ => {
                return_type = 0;
                no_params = false;
                if let Some(fc) = cx.fd.call_spec_mut(id) {
                    fc.set_bad_jump_table(true); // Consider using special name for switch variable
                }
                cx.fd.warning("Treating indirect jump as call", addr);
            }
        }
        if no_params && !cx.fd.call_spec(id).is_some_and(|c| c.proto().has_model()) {
            let model = cx
                .env
                .arch
                .default_model()
                .ok_or_else(|| CoreError::low("Architecture has no default prototype model"))?;
            let void = cx.env.types.get_type_void()?;
            if let Some(fc) = cx.fd.call_spec_mut(id) {
                fc.proto_mut().set_internal(model, void, cx.env.arch);
                fc.proto_mut().set_input_lock(true, cx.env);
                fc.proto_mut().set_output_lock(true, cx.env);
            }
        }
        // Create an artificial return
        let truncop = cx.artificial_halt(addr, return_type)?;
        cx.fd.op_dead_insert_after(truncop, op)?;
        Ok(())
    }

    /// Handle the indirect jumps of `tablelist` (`recoverJumpTables`).
    ///
    /// Jump-table recovery (D24) is not ported, so no `BRANCHIND` has a table: as
    /// `Funcdata::recoverJumpTable` does when recovery is switched off, each answers "no table,
    /// mode success", and unless the flow is generated to in-line a function the jump is
    /// truncated into a call.
    pub(super) fn recover_jump_tables(&mut self, cx: &mut FlowCx<'_, '_, '_>) -> CoreResult<()> {
        let ops = self.tablelist.clone();
        for op in ops {
            if !self.is_flow_for_inline() {
                self.truncate_indirect_jump(cx, op, RecoveryMode::Success)?;
            }
        }
        Ok(())
    }

    /// Check whether any call of the function targets code that flow already generated
    /// (`checkContainedCall`): the `CALL` becomes a `BRANCH` with a warning, which most likely
    /// is a position-independent-code construction.
    pub(super) fn check_contained_call(&mut self, cx: &mut FlowCx<'_, '_, '_>) -> CoreResult<()> {
        let ids: Vec<CallSpecId> = cx.fd.call_spec_ids().to_vec();
        let mut i = 0;
        while i < ids.len() {
            let id = ids[i];
            i += 1;
            let Some(fc) = cx.fd.call_spec(id) else { continue };
            if fc.funcdata().is_some() {
                continue;
            }
            let op = fc.op();
            if cx.fd.graph.ir.obank[op].code() != OpCode::CpuiCall {
                continue;
            }
            let addr = *fc.entry_address();
            let Some((k, st)) = self.instruction_at_or_before(&addr) else { continue };
            if k.add(cx.env.arch.spaces(), st.size as i64) <= addr {
                continue;
            }
            let opaddr = cx.fd.graph.ir.obank[op].addr();
            if k == addr {
                let mut s = String::from("Possible PIC construction at ");
                let _ = opaddr.print_raw(cx.env.arch.spaces(), &mut s);
                s.push_str(": Changing call to branch");
                cx.fd.warning_header(&s);
                cx.fd.op_set_opcode(op, OpCode::CpuiBranch);
                // Make sure target of new goto starts a basic block
                let targ = self.target(cx, &addr)?;
                cx.fd.op_mark_start_basic(targ);
                // Make sure the following op starts a basic block
                if let Some(next) = cx.next_dead(op) {
                    cx.fd.op_mark_start_basic(next);
                }
                // Restore original address
                let cr = cx.fd.new_code_ref(cx.env, &addr)?;
                cx.fd.op_set_input(cx.env, op, cr, 0)?;
                cx.fd.delete_call_specs(op); // Delete the call
                // C++ erases from `qlst` inside a `for` loop that then increments the iterator,
                // which skips the call that followed the deleted one.
                i += 1;
            } else {
                cx.fd.warning("Call to offcut address within same function", opaddr);
            }
        }
        Ok(())
    }
}
