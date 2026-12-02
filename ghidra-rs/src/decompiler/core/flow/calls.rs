//! Call sites found during flow: call specifications, indirect-jump truncation and calls into the
//! function's own flow (`setupCallSpecs`, `setupCallindSpecs`, `queryCall`,
//! `checkForFlowModification`, `truncateIndirectJump`, `recoverJumpTables`, `checkMultistageJumptables`,
//! `checkContainedCall`).

use crate::decompiler::core::address::Address;
use crate::decompiler::core::database::FuncId;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::fspec::{CalleeInfo, CallSpecId, FuncCallSpecs};
use crate::decompiler::core::funcdata::Funcdata;
use crate::decompiler::core::jumptable::JumpTable;
use crate::decompiler::core::ir::{pcode_op_flags as of, OpId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::info::FlowInfo;
use super::FlowCx;

/// The high half of the unique id of the local scope of a partial function: the id
/// `Funcdata`'s constructor makes for a function with no symbol differs from it in the low bit.
const PARTIAL_SCOPE_ID_BASE: u64 = 0x57AB_12CE;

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

    /// Look for changes in control flow near indirect jumps that were discovered *after* the
    /// jump-table recovery (`checkMultistageJumptables`): a table that needs another recovery stage
    /// puts its `BRANCHIND` back on `tablelist`.
    pub(super) fn check_multistage_jumptables(&mut self, cx: &mut FlowCx<'_, '_, '_>) {
        for i in 0..cx.fd.num_jump_tables() {
            let needs = cx.fd.with_jump_table(i, |fd, jt| jt.check_for_multistage(fd)).unwrap_or(false);
            if needs {
                if let Some(op) = cx.fd.jump_table(i).and_then(JumpTable::indirect_op) {
                    self.tablelist.push(op);
                }
            }
        }
    }

    /// Recover the jump tables for the current set of `BRANCHIND` ops using the existing flow
    /// (`recoverJumpTables`).
    ///
    /// Returns a list with one entry for each op of `tablelist`: the index of its recovered table
    /// in the function's list, or `None`. If a `BRANCHIND` cannot be recovered because the
    /// current partial control flow cannot legally reach it, it is pushed on `notreached`. An
    /// indirect jump that cannot be recovered is treated as a call, unless this flow is generated
    /// to in-line a function.
    ///
    /// Without a `jump_root` in `cx` no table is analyzed (what C++ does when recovery is switched
    /// off); tables that already exist are still found.
    pub(super) fn recover_jump_tables(
        &mut self,
        cx: &mut FlowCx<'_, '_, '_>,
        notreached: &mut Vec<OpId>,
    ) -> CoreResult<Vec<Option<usize>>> {
        let ops = self.tablelist.clone();
        let mut new_tables: Vec<Option<usize>> = Vec::with_capacity(ops.len());
        let Some(&first) = ops.first() else { return Ok(new_tables) };
        // Prepare the partial Funcdata object for analysis if necessary
        let mut partial = if cx.jump_root.is_some() { Some(self.make_partial(cx, first)?) } else { None };
        let mut failure = None;
        for &op in &ops {
            let rec = match (cx.jump_root.as_deref_mut(), partial.as_mut()) {
                (Some(root), Some(part)) => cx.fd.recover_jump_table(cx.env, cx.funcs, root, part, op, self),
                _ => cx.fd.recover_jump_table_existing(&cx.env.view(), op),
            };
            let rec = match rec {
                Ok(r) => r,
                Err(e) => {
                    failure = Some(e);
                    break;
                }
            };
            match rec.table {
                None => {
                    // Could not recover the jumptable
                    if !self.is_flow_for_inline() {
                        // Unless this flow is being inlined for something else
                        self.truncate_indirect_jump(cx, op, rec.mode)?; // Treat the indirect jump as a call
                    }
                }
                Some(idx) => {
                    if let Some(jt) = cx.fd.jump_table_mut(idx) {
                        if jt.is_partial() {
                            if ops.len() > 1 && jt.recover_count() <= 1 {
                                // If the recovery is incomplete with the current flow AND there is
                                // more flow to generate, AND we haven't tried to recover this
                                // table before, save the op so we can try again later
                                notreached.push(op);
                            } else {
                                jt.mark_complete(); // If we aren't revisiting, mark the table as complete
                            }
                        }
                    }
                }
            }
            new_tables.push(rec.table);
        }
        if let Some(part) = partial {
            if let Some(scope) = part.scope_local() {
                cx.env.db.delete_scope(scope)?; // The partial function is destroyed
            }
        }
        match failure {
            Some(e) => Err(e),
            None => Ok(new_tables),
        }
    }

    /// Make the partial function that jump-table recovery analyzes, named `<function>@@jump@<addr>`
    /// after the first indirect jump (`recoverJumpTables`' `Funcdata partial`).
    fn make_partial(&self, cx: &mut FlowCx<'_, '_, '_>, first: OpId) -> CoreResult<Funcdata> {
        let spaces = cx.env.arch.spaces();
        let mut nm = format!("{}@@jump@", cx.fd.name());
        let _ = cx.fd.graph.ir.obank[first].addr().print_raw(spaces, &mut nm);
        let parent = cx
            .fd
            .scope_local()
            .and_then(|s| cx.env.db.scope(s).parent())
            .or_else(|| cx.env.db.global_scope())
            .ok_or_else(|| CoreError::low("There is no scope to hold the partial function"))?;
        let addr = cx.fd.address();
        Funcdata::new_with_scope_id(FuncId::default(), &nm, &nm, parent, addr, None, 0, Some(PARTIAL_SCOPE_ID_BASE), cx.env)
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
