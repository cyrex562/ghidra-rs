//! P-code injection during flow: call fixups and injected user-defined ops (`doInjection`,
//! `injectUserOp`, `injectSubFunction`, `injectPcode`).
//!
//! In-lining a sub-function (`inlineSubFunction`) is in `inline.rs`.

use crate::decompiler::core::address::VarnodeData;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::fspec::CallSpecId;
use crate::decompiler::core::inject::InjectContext;
use crate::decompiler::core::ir::OpId;
use crate::decompiler::core::userop::UserOpKind;
use crate::decompiler::opcodes::op_code::OpCode;

use super::info::FlowInfo;
use super::FlowCx;

impl FlowInfo {
    /// Inject the payload `payload_id` into this flow, replacing `op` (`doInjection`): the ops are
    /// generated at the end of the dead list, examined for control flow, moved to right after
    /// `op`, and `op` is destroyed. `fc` is the call being replaced, if it is a call.
    fn do_injection(
        &mut self,
        cx: &mut FlowCx<'_, '_, '_>,
        payload_id: i32,
        icontext: &InjectContext,
        op: OpId,
        fc: Option<CallSpecId>,
    ) -> CoreResult<()> {
        // Create marker at current end of the deadlist
        let marker = cx
            .fd
            .graph
            .ir
            .obank
            .iter_dead()
            .next_back()
            .ok_or_else(|| CoreError::low("Injection with no op to replace"))?; // There must be at least one op
        let raw = cx.env.arch.inject(payload_id, icontext)?; // Do the injection
        for r in &raw {
            cx.fd.dump_raw_op(cx.env, r, icontext.base_addr)?;
        }
        let startbasic_in = cx.fd.graph.ir.obank[op].is_block_start();
        let (name, incidental) = match cx.env.arch.inject_library().payload(payload_id) {
            Some(p) => (p.name().to_string(), p.is_incidental_copy()),
            None => (String::new(), false),
        };
        let Some(firstop) = cx.next_dead(marker) else {
            return Err(CoreError::low(format!("Empty injection: {name}")));
        };
        let mut startbasic = startbasic_in;
        let mut isfallthru = true;
        let lastop = self
            .xref_control_flow(cx, Some(firstop), &mut startbasic, &mut isfallthru, fc)?
            .unwrap_or(firstop);

        if startbasic {
            // If the inject code does NOT fall thru, mark next op after the call as start of basic block
            if let Some(next) = cx.next_dead(op) {
                cx.fd.op_mark_start_basic(next);
            }
        }
        if incidental {
            cx.fd.graph.ir.obank.mark_incidental_copy(firstop, lastop);
        }
        cx.fd.graph.ir.obank.move_sequence_dead(firstop, lastop, op)?; // Move the injection to right after the call

        self.update_target(cx, op, firstop); // Replace -op- with -firstop- in the target map
        // Get rid of the original call
        cx.fd.op_destroy_raw(op)
    }

    /// Perform the injection of an injected user-defined op (`injectUserOp`): the op is a
    /// `CALLOTHER` whose id names an injection; its other inputs and its output are the payload's
    /// parameters.
    fn inject_user_op(&mut self, cx: &mut FlowCx<'_, '_, '_>, op: OpId) -> CoreResult<()> {
        let ir = &cx.fd.graph.ir;
        let id = ir.obank[op]
            .input(0)
            .map(|vn| ir.vbank[vn].offset())
            .ok_or_else(|| CoreError::low("CALLOTHER without a user-op id"))?;
        let inject_id = match cx.env.arch.userops().op(id as u32).map(|u| u.kind()) {
            Some(UserOpKind::Injected { inject_id }) => *inject_id,
            _ => return Err(CoreError::low("Not an injected user-defined op")),
        };
        let mut icontext = InjectContext::new();
        icontext.base_addr = ir.obank[op].addr();
        icontext.next_addr = icontext.base_addr;
        let as_data = |vn| {
            let v = &ir.vbank[vn];
            VarnodeData { space: v.space(), offset: v.offset(), size: v.size() as u32 }
        };
        for i in 1..ir.obank[op].num_input() {
            // Skip the first operand containing the injectid
            let vn = ir.obank[op].input(i).ok_or_else(|| CoreError::low("Injected op is missing an input"))?;
            icontext.input_list.push(as_data(vn));
        }
        if let Some(outvn) = ir.obank[op].output() {
            icontext.output.push(as_data(outvn));
        }
        self.do_injection(cx, inject_id, &icontext, op, None)
    }

    /// Inject the call fixup of a call site in place of the call (`injectSubFunction`).
    fn inject_sub_function(&mut self, cx: &mut FlowCx<'_, '_, '_>, fc: CallSpecId) -> CoreResult<bool> {
        let spec = cx.fd.call_spec(fc).ok_or_else(|| CoreError::low("Missing call specification"))?;
        let (op, calladdr, inject_id) = (spec.op(), *spec.entry_address(), spec.proto().inject_id());
        let mut icontext = InjectContext::new();
        icontext.base_addr = cx.fd.graph.ir.obank[op].addr();
        icontext.next_addr = icontext.base_addr;
        icontext.call_addr = calladdr;
        let shift = cx.env.arch.inject_library().payload(inject_id).map_or(0, |p| p.param_shift());
        self.do_injection(cx, inject_id, &icontext, op, Some(fc))?;
        // If the injection fills in the -paramshift- field of the context pass this information
        // on to the callspec of the injected call, which must be last in the list
        if shift != 0 {
            if let Some(&last) = cx.fd.call_spec_ids().last() {
                if let Some(c) = cx.fd.call_spec_mut(last) {
                    c.set_paramshift(shift);
                }
            }
        }
        Ok(true) // Return true to indicate injection happened and callspec should be deleted
    }

    /// Perform the substitution of every op that requires injection (`injectPcode`): call
    /// fixups of calls marked in-line with an injection id, and injected user-defined ops.
    /// Injected code may itself queue more ops, so the queue is re-examined as it grows.
    ///
    /// A call marked in-line with no call fixup is in-lined (`inlineSubFunction`).
    ///
    /// # Errors
    /// The injection cannot be generated, or its p-code is malformed.
    pub(super) fn inject_pcode(&mut self, cx: &mut FlowCx<'_, '_, '_>) -> CoreResult<()> {
        let mut i = 0;
        while i < self.injectlist.len() {
            let Some(op) = self.injectlist[i] else {
                i += 1;
                continue;
            };
            self.injectlist[i] = None; // Nullify entry, so we don't inject more than once
            i += 1;
            if cx.fd.graph.ir.obank[op].code() == OpCode::CpuiCallother {
                self.inject_user_op(cx, op)?;
                continue;
            }
            // CPUI_CALL or CPUI_CALLIND
            let fc = cx
                .fd
                .get_call_specs(op, cx.env.arch.spaces())
                .ok_or_else(|| CoreError::low("Injected call has no call specification"))?;
            let spec = cx.fd.call_spec(fc).ok_or_else(|| CoreError::low("Missing call specification"))?;
            if spec.proto().is_inline() {
                let name = spec.name().to_string();
                let inject_id = spec.proto().inject_id();
                if inject_id >= 0 {
                    if self.inject_sub_function(cx, fc)? {
                        let fixup = cx.env.arch.inject_library().call_fixup_name(inject_id).to_string();
                        cx.fd.warning_header(&format!("Function: {name} replaced with injection: {fixup}"));
                        cx.fd.delete_call_specs(op);
                    }
                } else if self.inline_sub_function(cx, fc)? {
                    cx.fd.warning_header(&format!("Inlined function: {name}"));
                    cx.fd.delete_call_specs(op);
                }
            }
        }
        self.injectlist.clear();
        Ok(())
    }
}
