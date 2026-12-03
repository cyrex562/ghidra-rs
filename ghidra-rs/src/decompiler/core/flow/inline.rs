//! In-lining a sub-function during flow (`FlowInfo::inlineSubFunction`, `Funcdata::inlineFlow`,
//! `FlowInfo::inlineClone`, `inlineEZClone`, `testHardInlineRestrictions`, `checkEZModel`,
//! `forwardRecursion`, `xrefInlinedBranch`).
//!
//! The callee's p-code is generated into a scratch [`Funcdata`] (flow over it in the *for in-line*
//! mode) and cloned into the function being followed, either as straight-line code at the call
//! site's address (the *EZ* model, for a callee with no call or branch) or with its own addresses
//! and a `BRANCH` in place of the `CALL` (the *hard* model). See `docs/decompiler-shapes.md` (I1).

use crate::decompiler::core::address::{Address, SeqNum};
use crate::decompiler::core::database::FuncId;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::fspec::{CallSpecId, FuncCallSpecs};
use crate::decompiler::core::funcdata::Funcdata;
use crate::decompiler::core::ir::{pcode_op_flags as of, OpId};
use crate::decompiler::core::space::SpaceType;
use crate::decompiler::opcodes::op_code::OpCode;

use super::flow_flags as ff;
use super::info::FlowInfo;
use super::{FlowCallee, FlowCx};

/// The high half of the unique id of the local scope of a scratch function made to in-line a
/// callee: it must clash neither with the function's own scope nor with the partial functions of
/// jump-table recovery.
const INLINE_SCOPE_ID_BASE: u64 = 0x57AB_12CF;

impl FlowInfo {
    /// A warning for the function at the head of the in-lining chain (`inline_head->warning`).
    fn inline_warning(&mut self, cx: &mut FlowCx<'_, '_, '_>, msg: &str, addr: Address) {
        if self.inline_nested {
            self.inline_warnings.push((msg.to_string(), addr)); // the head is above this flow
        } else {
            cx.fd.warning(msg, addr);
        }
    }

    /// Pull the in-lining recursion information from the parent flow, prior to p-code generation
    /// (`forwardRecursion`). The recursion set is shared by the whole chain, so the nested flow
    /// holds it while it runs; [`return_recursion`](Self::return_recursion) hands it back.
    fn forward_recursion(&mut self, op2: &mut FlowInfo) {
        self.inline_recursion = op2.inline_recursion.take();
        self.inline_nested = true;
    }

    /// Give the shared recursion set back to the parent flow, and the warnings for the head of
    /// the chain that this nested flow collected.
    fn return_recursion(&mut self, parent: &mut FlowInfo, cx: &mut FlowCx<'_, '_, '_>) {
        parent.inline_recursion = self.inline_recursion.take();
        for (msg, addr) in std::mem::take(&mut self.inline_warnings) {
            parent.inline_warning(cx, &msg, addr);
        }
    }

    /// If the given cloned op is a `CALL`, `CALLIND` or `BRANCHIND`, add references to it in the
    /// other flow tables (`xrefInlinedBranch`).
    fn xref_inlined_branch(&mut self, cx: &mut FlowCx<'_, '_, '_>, op: OpId) -> CoreResult<()> {
        match cx.fd.graph.ir.obank[op].code() {
            OpCode::CpuiCall => {
                self.setup_call_specs(cx, op, None)?;
            }
            OpCode::CpuiCallind => {
                self.setup_callind_specs(cx, op, None)?;
            }
            OpCode::CpuiBranchind => {
                let recovered = cx
                    .fd
                    .link_jump_table(op)
                    .and_then(|i| cx.fd.jump_table(i))
                    .is_some_and(|jt| jt.num_entries() != 0);
                if !recovered {
                    self.tablelist.push(op); // Didn't recover a jumptable
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Clone one op of the in-lined function into this flow's function with the sequence number
    /// `seq`. A `CALL` whose target the scratch function made a call-specification varnode is
    /// given a plain code reference to the callee's entry point, as the clone's own call
    /// specification will be made from it by [`xref_inlined_branch`](Self::xref_inlined_branch).
    fn clone_inlined_op(&mut self, cx: &mut FlowCx<'_, '_, '_>, inlinefd: &Funcdata, op: OpId, seq: SeqNum) -> CoreResult<OpId> {
        let newop = cx.fd.clone_op_raw_seq(cx.env, inlinefd, op, seq)?;
        let sop = &inlinefd.graph.ir.obank[op];
        if sop.code() == OpCode::CpuiCall {
            if let Some(vn0) = sop.input(0) {
                let spaces = cx.env.arch.spaces();
                let v = &inlinefd.graph.ir.vbank[vn0];
                if spaces.space(v.space()).space_type() == SpaceType::Fspec {
                    let target = v.addr();
                    let entry = FuncCallSpecs::entry_from_call_input(&target, spaces, |id| {
                        inlinefd.call_spec(id).map(|c| *c.entry_address())
                    });
                    let old = cx.fd.graph.ir.obank[newop].input(0);
                    let cr = cx.fd.new_code_ref(cx.env, &entry)?;
                    cx.fd.op_set_input(cx.env, newop, cr, 0)?;
                    if let Some(old) = old {
                        if cx.fd.graph.ir.vbank.get(old).is_some() {
                            cx.fd.delete_varnode(old)?;
                        }
                    }
                }
            }
        }
        Ok(newop)
    }

    /// Clone the in-line flow into this flow using the *hard* model (`inlineClone`): the ops of the
    /// function being in-lined keep their addresses, and a `RETURN` becomes a jump to `retaddr`,
    /// the first address after the call site (unless it is invalid, when the callee does not return).
    fn inline_clone(
        &mut self,
        cx: &mut FlowCx<'_, '_, '_>,
        inlinefd: &Funcdata,
        inlineflow: &FlowInfo,
        retaddr: &Address,
    ) -> CoreResult<()> {
        let src_ops: Vec<OpId> = inlinefd.graph.ir.obank.iter_dead().collect();
        for op in src_ops {
            let sop = &inlinefd.graph.ir.obank[op];
            let seq = sop.seq_num();
            let cloneop = if sop.code() == OpCode::CpuiReturn && !retaddr.is_invalid() {
                let cloneop = cx.fd.new_op_seq(1, seq)?;
                cx.fd.op_set_opcode(cloneop, OpCode::CpuiBranch);
                let vn = cx.fd.new_code_ref(cx.env, retaddr)?;
                cx.fd.op_set_input(cx.env, cloneop, vn, 0)?;
                cloneop
            } else {
                self.clone_inlined_op(cx, inlinefd, op, seq)?
            };
            if cx.fd.graph.ir.obank[cloneop].is_call_or_branch() {
                self.xref_inlined_branch(cx, cloneop)?;
            }
        }
        // Copy in the cross-referencing
        self.unprocessed.extend_from_slice(&inlineflow.unprocessed);
        self.addrlist.extend_from_slice(&inlineflow.addrlist);
        for (addr, st) in &inlineflow.visited {
            self.visited.entry(*addr).or_insert(*st); // `std::map::insert` keeps an existing entry
        }
        // We don't copy inline_recursion or inline_head here
        Ok(())
    }

    /// Clone the in-line flow into this flow using the *EZ* model (`inlineEZClone`): the ops are
    /// reassigned the fixed address `calladdr`, and the `RETURN` is eliminated.
    fn inline_ez_clone(&mut self, cx: &mut FlowCx<'_, '_, '_>, inlinefd: &Funcdata, calladdr: &Address) -> CoreResult<()> {
        let src_ops: Vec<OpId> = inlinefd.graph.ir.obank.iter_dead().collect();
        for op in src_ops {
            let sop = &inlinefd.graph.ir.obank[op];
            if sop.code() == OpCode::CpuiReturn {
                break;
            }
            let myseq = SeqNum::new(*calladdr, sop.seq_num().time());
            cx.fd.clone_op_raw_seq(cx.env, inlinefd, op, myseq)?;
        }
        // Because we are processing only straightline code and it is all getting assigned to one
        // address, we don't touch unprocessed, addrlist, or visited
        Ok(())
    }

    /// For in-lining with the *hard* model, make sure the restrictions are met
    /// (`testHardInlineRestrictions`): there must be a p-code op to return to, at a distinct
    /// address, so that the `RETURN` can be replaced with a `BRANCH`. Returns `None` if a
    /// restriction fails, else the return address, invalid if the callee does not return.
    fn test_hard_inline_restrictions(&mut self, cx: &mut FlowCx<'_, '_, '_>, callee: &FlowCallee, op: OpId) -> Option<Address> {
        let mut retaddr = Address::invalid();
        if !callee.proto.is_no_return() {
            let opaddr = cx.fd.graph.ir.obank[op].addr();
            let Some(nextop) = cx.next_dead(op) else {
                self.inline_warning(cx, "No fallthrough prevents inlining here", opaddr);
                return None;
            };
            retaddr = cx.fd.graph.ir.obank[nextop].addr();
            if opaddr == retaddr {
                self.inline_warning(cx, "Return address prevents inlining here", opaddr);
                return None;
            }
            // If the inlining "jumps back" this starts a new basic block
            cx.fd.op_mark_start_basic(nextop);
        }
        Some(retaddr)
    }

    /// Is the flow of `inlinefd` in the EZ model (`checkEZModel`)? It is if it is a straight-line
    /// leaf function: no `CALL` or branch op.
    fn check_ez_model(inlinefd: &Funcdata) -> bool {
        let obank = &inlinefd.graph.ir.obank;
        !obank.iter_dead().any(|op| obank[op].is_call_or_branch())
    }

    /// In-line the p-code of another function into the function being followed
    /// (`Funcdata::inlineFlow`). Returns 0 for a successful in-lining with the easy model, 1 for
    /// the hard model, -1 if in-lining was not successful.
    fn inline_flow(&mut self, cx: &mut FlowCx<'_, '_, '_>, callee: &FlowCallee, callop: OpId) -> CoreResult<i32> {
        // The scratch function that holds the p-code to in-line; it has its own local scope,
        // below the scope the function being followed hangs from
        let parent = cx
            .fd
            .scope_local()
            .and_then(|s| cx.env.db.scope(s).parent())
            .or_else(|| cx.env.db.global_scope())
            .ok_or_else(|| CoreError::low("There is no scope to hold the in-lined function"))?;
        let nm = format!("{}@@inline@", callee.display_name);
        let mut inlinefd = Funcdata::new_with_scope_id(
            FuncId::default(),
            &nm,
            &nm,
            parent,
            callee.address,
            None,
            0,
            Some(INLINE_SCOPE_ID_BASE),
            cx.env,
        )?;
        let result = self.inline_flow_from(cx, callee, callop, &mut inlinefd);
        if let Some(scope) = inlinefd.scope_local() {
            cx.env.db.delete_scope(scope)?; // The scratch function is destroyed
        }
        result
    }

    fn inline_flow_from(&mut self, cx: &mut FlowCx<'_, '_, '_>, callee: &FlowCallee, callop: OpId, inlinefd: &mut Funcdata) -> CoreResult<i32> {
        inlinefd.graph.ir.obank.set_uniq_id(cx.fd.graph.ir.obank.uniq_id());

        // Generate the pcode ops to be inlined
        let space = cx.fd.address().space;
        let mut inlineflow = FlowInfo::new(callee.address, false, &self.opts);
        inlineflow.set_range(Address::new(space, 0), Address::new(space, u64::MAX));
        inlineflow.set_flags(
            ff::ERROR_OUTOFBOUNDS | ff::ERROR_UNIMPLEMENTED | ff::ERROR_BADDATA | ff::ERROR_REINTERPRETED | ff::FLOW_FORINLINE,
        );
        inlineflow.forward_recursion(self);
        let generated = {
            let mut icx = FlowCx { fd: inlinefd, env: &mut *cx.env, funcs: cx.funcs, jump_root: None };
            inlineflow.generate_ops(&mut icx)
        };
        inlineflow.return_recursion(self, cx);
        generated?;

        let res;
        if Self::check_ez_model(inlinefd) {
            res = 0;
            // With an EZ clone there are no jumptables to clone
            let callop_addr = cx.fd.graph.ir.obank[callop].addr();
            let before = cx.fd.graph.ir.obank.iter_dead().next_back(); // There is at least one op
            self.inline_ez_clone(cx, inlinefd, &callop_addr)?;
            let first = match before {
                Some(b) => cx.next_dead(b),
                None => cx.fd.graph.ir.obank.first_dead(),
            };
            if let Some(firstop) = first {
                // If there was at least one PcodeOp cloned
                let lastop = cx.fd.graph.ir.obank.iter_dead().next_back().unwrap_or(firstop);
                cx.fd.graph.ir.obank.move_sequence_dead(firstop, lastop, callop)?; // Move cloned sequence to right after callop
                if cx.fd.graph.ir.obank[callop].is_block_start() {
                    cx.fd.graph.ir.obank[firstop].set_flag(of::STARTBASIC); // First op of inline inherits callop's startbasic flag
                    self.update_target(cx, callop, firstop);
                } else {
                    cx.fd.graph.ir.obank[firstop].clear_flag(of::STARTBASIC);
                }
            }
            cx.fd.op_destroy_raw(callop)?;
        } else {
            let Some(retaddr) = self.test_hard_inline_restrictions(cx, callee, callop) else { return Ok(-1) };
            res = 1;
            // The scratch function holds no jump table (it is not the symbol's function, so no
            // override reaches it, and none was recovered), so there is none to clone here.
            self.inline_clone(cx, inlinefd, &inlineflow, &retaddr)?;

            // Convert CALL op to a jump
            while cx.fd.graph.ir.obank[callop].num_input() > 1 {
                let last = cx.fd.graph.ir.obank[callop].num_input() - 1;
                cx.fd.op_remove_input(&cx.env.view(), callop, last);
            }
            cx.fd.op_set_opcode(callop, OpCode::CpuiBranch);
            let inlineaddr = cx.fd.new_code_ref(cx.env, &callee.address)?;
            cx.fd.op_set_input(cx.env, callop, inlineaddr, 0)?;
        }
        cx.fd.graph.ir.obank.set_uniq_id(inlinefd.graph.ir.obank.uniq_id());
        Ok(res)
    }

    /// In-line the sub-function at the given call site (`inlineSubFunction`): p-code is generated
    /// for the sub-function and then woven into this flow at the call site. Returns `true` if the
    /// in-lining is successful.
    pub(super) fn inline_sub_function(&mut self, cx: &mut FlowCx<'_, '_, '_>, fc: CallSpecId) -> CoreResult<bool> {
        let spec = cx.fd.call_spec(fc).ok_or_else(|| CoreError::low("Missing call specification"))?;
        if spec.funcdata().is_none() {
            return Ok(false);
        }
        let (op, entry) = (spec.op(), *spec.entry_address());
        let Some(callee) = cx.funcs.query_function(cx.env, &entry)? else { return Ok(false) };

        // The top level of in-lining sets up the recursion list
        let me = cx.fd.address();
        let recursion = self.inline_recursion.get_or_insert_with(Default::default);
        recursion.insert(me); // Insert current function
        if recursion.contains(&callee.address) {
            // This function has already been included with current inlining
            let opaddr = cx.fd.graph.ir.obank[op].addr();
            self.inline_warning(cx, "Could not inline here", opaddr);
            return Ok(false);
        }

        let res = self.inline_flow(cx, &callee, op)?;
        if res < 0 {
            return Ok(false);
        }
        let recursion = self.inline_recursion.get_or_insert_with(Default::default);
        if res == 0 {
            // easy model: remove inlined function from list so it can be inlined again, even if it also inlines
            recursion.remove(&callee.address);
        } else {
            // hard model: add inlined function to recursion list, even if it contains no inlined
            // calls, to prevent parent from inlining it twice
            recursion.insert(callee.address);
        }

        // Changing CALL to JUMP may make some original code unreachable
        self.set_possible_unreachable();
        Ok(true)
    }
}
