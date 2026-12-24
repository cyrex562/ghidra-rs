//! The p-code interpreter of [`SymbolicPropogator`](super::SymbolicPropogator): `applyPcode`,
//! the helpers it uses, and p-code injection (call-other fixups, `uponreturn` call mechanisms,
//! the `segment` special case).

use super::*;

use crate::pcode::opbehavior::{
    BinaryOpBehavior, OpBehaviorInt2Comp, OpBehaviorIntCarry, OpBehaviorIntSborrow, OpBehaviorIntScarry,
    UnaryOpBehavior,
};
use crate::program::model::lang::inject_payload::{
    CALLFIXUP_TYPE, CALLMECHANISM_TYPE, CALLOTHERFIXUP_TYPE, EXECUTABLEPCODE_TYPE,
};
use crate::program::model::pcode::{PcodeOp, Varnode};
use crate::program::model::symbol::Reference as _;

/// Java `long >> n` (arithmetic; the count is taken modulo 64).
fn shr(value: i64, count: i64) -> i64 {
    value.wrapping_shr(count as u32)
}

/// Java `long >>> n` (logical; the count is taken modulo 64).
fn ushr(value: i64, count: i64) -> i64 {
    ((value as u64).wrapping_shr(count as u32)) as i64
}

/// Java `Long.divideUnsigned`.
fn div_unsigned(a: i64, b: i64) -> i64 {
    ((a as u64) / (b as u64)) as i64
}

/// Java `Long.remainderUnsigned`.
fn rem_unsigned(a: i64, b: i64) -> i64 {
    ((a as u64) % (b as u64)) as i64
}

/// `getNewTruncatedAddress(wordOffset, true)` / `getTruncatedAddress(wordOffset, true)`: the
/// address in `space` at the addressable word `word_offset`, wrapped into the space.
pub(crate) fn truncated_address(space: &Arc<AddressSpace>, word_offset: i64) -> Address {
    Address::new(space.clone(), space.truncate_offset(word_offset.wrapping_mul(i64::from(space.unit_size()))))
}

impl SymbolicPropogator {
    /// Apply p-code from an instruction to the current varnode context. Following a flow pushes
    /// a new context state based on the current context state onto `context_stack`.
    ///
    /// Returns true to continue this instruction path, false otherwise.
    ///
    /// Port of `applyPcode(Stack<SavedFlowState>, VarnodeContext, Instruction, int, int, TaskMonitor)`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_pcode(
        &mut self,
        context_stack: &mut Vec<SavedFlowState>,
        v_context: &mut VarnodeContext,
        instruction: &Arc<dyn Instruction>,
        start_index: i32,
        continue_after_hitting_flow: i32,
        eval: &mut dyn ContextEvaluator,
        monitor: &dyn TaskMonitor,
    ) -> bool {
        // might have run into this pcode before, cache it, in case we run into it again.
        let mut ops = self.get_instruction_pcode(&**instruction);

        if ops.is_empty() {
            // is a nop
            return true;
        }

        let min_instr_address = instruction.get_min_address();
        if self.debug {
            Msg::info("SymbolicPropogator", &format!("{:?}   {}   {}", min_instr_address, instruction.get_mnemonic_string(), start_index));
        }

        // Java's `mustClearAllUntil_PcodeIndex` is never raised above -1, so the flag never sets
        let must_clear_all = false;
        // callfixup injection targets that have already been used
        let mut previous_injection_target: HashSet<Address> = HashSet::default();
        // if inject pcode, don't want to do any store pcode ops for the injected code
        let mut injected = false;

        macro_rules! getv {
            ($vn:expr, $signed:expr) => {
                v_context.get_varnode_value_signed(Some($vn), $signed, Some(&mut *eval))
            };
        }
        macro_rules! getc {
            ($v:expr) => {
                v_context.get_constant($v.as_ref(), Some(&mut *eval))
            };
        }
        // Folds a binary operation over the constants of its two inputs.
        macro_rules! binop {
            ($input:expr, $out:expr, $s1:expr, $s2:expr, |$a:ident, $b:ident| $body:expr) => {{
                let val1 = getv!(&$input[0], $s1);
                let val2 = getv!(&$input[1], $s2);
                let long1 = getc!(val1);
                let long2 = getc!(val2);
                let mut result = None;
                if let (Some($a), Some($b)) = (long1, long2) {
                    let folded: Option<i64> = $body;
                    if let Some(folded) = folded {
                        let size = val1.as_ref().map_or(0, |v| v.get_size());
                        result = Some(v_context.create_constant_varnode(folded, size));
                    }
                }
                v_context.put_value($out.as_ref(), result, must_clear_all);
            }};
        }

        // Index of the op being interpreted; an injection restarts at -1 so the increment below
        // lands on the first injected op.
        let mut pcode_index: i64 = i64::from(start_index) - 1;
        'ops: loop {
            pcode_index += 1;
            if pcode_index >= ops.len() as i64 {
                break;
            }

            let pcode_op = ops[pcode_index as usize].clone();
            let ptype = pcode_op.get_opcode();
            let pcodeop = ptype as i32;
            let mut out: Option<Varnode> = pcode_op.get_output().cloned();
            let in_: Vec<Varnode> = pcode_op.get_inputs().to_vec();
            if self.debug {
                Msg::info("SymbolicPropogator", &format!("   {:?}", pcode_op));
            }

            'op: {
                match ptype {
                    OpCode::Copy => {
                        if in_[0].is_address() {
                            // if not address mapped, or no register defined there
                            if self.language.get_register_at(in_[0].get_address(), in_[0].get_size()).is_none() {
                                self.make_reference(
                                    v_context,
                                    instruction,
                                    RefType::MNEMONIC,
                                    &in_[0],
                                    None,
                                    RefType::Read,
                                    pcodeop,
                                    true,
                                    eval,
                                    monitor,
                                );
                            }
                        }
                        if let Some(o) = &out {
                            v_context.copy(o, &in_[0], must_clear_all, Some(&mut *eval));
                        }
                    }

                    OpCode::SegmentOp => {
                        // treat like a copy for now, and extend the size as if segment had been applied
                        if let Some(mut vval) = getv!(&in_[2], false) {
                            if v_context.is_symbolic_space_id(vval.get_space_id()) {
                                let size = out.as_ref().map_or(vval.get_size(), |o| o.get_size());
                                vval = v_context.create_varnode(vval.get_offset(), vval.get_space_id(), size);
                            }
                            v_context.put_value(out.as_ref(), Some(vval), must_clear_all);
                        }
                    }

                    OpCode::Load => {
                        let mut mem_val = None;
                        let val1 = getv!(&in_[0], false);
                        let val2 = getv!(&in_[1], false);
                        if let (Some(_), Some(val2)) = (&val1, &val2) {
                            let suspect_offset = v_context.is_suspect_constant(Some(val2));
                            let size = out.as_ref().map_or(0, |o| o.get_size());
                            let vt = v_context.get_varnode_in_space(Some(&in_[0]), Some(val2), size, Some(&mut *eval));
                            if let Some(vt) = vt {
                                self.add_load_store_reference(
                                    v_context,
                                    instruction,
                                    pcodeop,
                                    Some(&vt),
                                    &in_[0],
                                    &in_[1],
                                    RefType::Read,
                                    !suspect_offset,
                                    eval,
                                    monitor,
                                );
                                // If vt is a bad varnode (bad space, no memory, no value in
                                // varnode) you won't get a value
                                mem_val = getv!(&vt, false);
                            }
                        }
                        v_context.put_value(out.as_ref(), mem_val, must_clear_all);
                    }

                    OpCode::Store => {
                        let mut suspect_offset = false;
                        let offs = getv!(&in_[1], true);
                        if let Some(offs) = &offs {
                            suspect_offset = v_context.is_suspect_constant(Some(offs));
                            // getStoredLocation
                            out = v_context.get_varnode_in_space(
                                Some(&in_[0]),
                                Some(offs),
                                in_[2].get_size(),
                                Some(&mut *eval),
                            );
                        }

                        self.add_load_store_reference(
                            v_context,
                            instruction,
                            pcodeop,
                            out.as_ref(),
                            &in_[0],
                            &in_[1],
                            RefType::Write,
                            !suspect_offset,
                            eval,
                            monitor,
                        );

                        let val3 = v_context.get_varnode_value(Some(&in_[2]), None);
                        if let (Some(val3), false) = (&val3, injected) {
                            self.add_stored_references(v_context, instruction, out.as_ref(), val3, eval, monitor);
                        }
                        v_context.put_value(out.as_ref(), val3, must_clear_all);
                    }

                    OpCode::BranchInd => {
                        let val1 = getv!(&in_[0], false);
                        if let Some(val1) = &val1 {
                            let suspect_offset = v_context.is_suspect_constant(Some(val1));

                            let vt = self.get_constant_or_external(v_context, &min_instr_address, val1, eval);
                            if let Some(vt) = vt {
                                self.make_reference(
                                    v_context,
                                    instruction,
                                    -1,
                                    &vt,
                                    None,
                                    instruction.get_flow_type(),
                                    pcodeop,
                                    !suspect_offset,
                                    eval,
                                    monitor,
                                );
                            }
                        }

                        // even if we don't know the destination, branch to any jump references
                        // already on the branch indirect
                        v_context.propogate_results(true);
                        for flow_ref in self.references_from(&min_instr_address) {
                            let reference_type = flow_ref.reference_type();
                            if reference_type.is_computed() && reference_type.is_jump() {
                                let flow = SavedFlowState::new(
                                    v_context,
                                    Some(RefType::UnconditionalJump),
                                    flow_ref.from_address(),
                                    flow_ref.to_address(),
                                    0,
                                    continue_after_hitting_flow,
                                );
                                context_stack.push(flow);
                            }
                        }

                        if eval.evaluate_destination(v_context, &**instruction) {
                            self.canceled = true;
                            return false;
                        }
                    }

                    OpCode::CallInd | OpCode::Call => {
                        let mut target: Option<Address> = None;
                        let mut func: Option<FunctionRecord> = None;
                        if ptype == OpCode::CallInd {
                            let val1 = getv!(&in_[0], false);
                            if let Some(val1) = &val1 {
                                let mut suspect_offset = false;
                                if v_context.is_constant(Some(val1)) {
                                    suspect_offset = v_context.is_suspect_constant(Some(val1));
                                    // indirect target - assume single code space (same as instruction)
                                    target = Some(truncated_address(min_instr_address.space(), val1.get_offset()));
                                } else if val1.is_address() {
                                    // unable to resolve indirect value - can we trust stored
                                    // pointer? if not, we must rely on reference to function.
                                    target = self.resolve_function_reference(val1.get_address());
                                } else if v_context.is_external_space(val1.get_space_id()) {
                                    target = Some(val1.get_address().clone());
                                }
                                // if the value didn't get changed, then the real value isn't in
                                // here, don't make a reference
                                if let Some(old_target) = target.clone() {
                                    let refs = self.references_from(&min_instr_address);
                                    // make sure we aren't replacing a read ref with a call to the same place
                                    if refs.is_empty() || refs[0].to_address() != old_target {
                                        // Use target in case location has shifted (external...)
                                        target = self.make_reference_full(
                                            v_context,
                                            instruction,
                                            RefType::MNEMONIC,
                                            i64::from(old_target.space().space_id()),
                                            old_target.addressable_word_offset(),
                                            val1.get_size(),
                                            None,
                                            instruction.get_flow_type(),
                                            pcodeop,
                                            !suspect_offset,
                                            false,
                                            eval,
                                            monitor,
                                        );
                                        if target.is_none() {
                                            // Target was nulled out, restore old target. Need to
                                            // handle function call side-effects even if didn't
                                            // make a reference. The target can be changed by
                                            // makeReference(), but if it is nulled out, then it
                                            // indicates the reference was already made.
                                            target = Some(old_target);
                                        }
                                    }
                                }
                            }
                        } else {
                            // CALL will always provide address
                            target = Some(in_[0].get_address().clone());
                        }

                        if let Some(t) = target.clone() {
                            if t.is_memory_address() {
                                v_context.propogate_results(false);
                            }
                            func = self.get_function_at(&t);
                            if func.is_none() && ptype == OpCode::CallInd {
                                if let Some(first_ref) = self.references_from(&min_instr_address).first() {
                                    let first_type = first_ref.reference_type();
                                    if first_type.is_data() || first_type.is_indirect() {
                                        let new_target = first_ref.to_address();
                                        func = self.get_function_at(&new_target);
                                        target = Some(new_target);
                                    }
                                }
                            }
                            // check for pcode replacement - callfixup; don't re-inject to the same site
                            if !previous_injection_target.contains(&t) {
                                if let Some(injection) = self.check_for_call_fixup(func.as_ref(), instruction) {
                                    if !injection.is_empty() {
                                        previous_injection_target.insert(t.clone());
                                        ops = Arc::new(Self::inject_pcode(&ops, pcode_index, injection));
                                        pcode_index = -1;
                                        injected = true;
                                        continue 'ops;
                                    }
                                }
                            }
                        }

                        if let Some(inline_func) = func.as_ref().filter(|f| f.is_inline()) {
                            // push fallthru pcodeIndex after call
                            let fall_thru = SavedFlowState::new(
                                v_context,
                                Some(RefType::FallThrough),
                                min_instr_address.clone(),
                                inline_func.entry().clone(),
                                (pcode_index + 1) as i32,
                                continue_after_hitting_flow,
                            );
                            context_stack.push(fall_thru);
                            // push the call so it will happen first
                            let call = SavedFlowState::new(
                                v_context,
                                Some(RefType::UnconditionalCall),
                                min_instr_address.clone(),
                                inline_func.entry().clone(),
                                0,
                                continue_after_hitting_flow,
                            );
                            context_stack.push(call);
                            return false;
                        }
                        self.handle_function_side_effects(instruction, target.as_ref(), v_context, eval, monitor);

                        // check for pcode replacement - calling convention uponreturn injection
                        if let Some(injection) =
                            self.check_for_upon_return_call_mechanism_injection(func.as_ref(), target.as_ref(), instruction)
                        {
                            if !injection.is_empty() {
                                ops = Arc::new(Self::inject_pcode(&ops, pcode_index, injection));
                                pcode_index = -1;
                                injected = true;
                                continue 'ops;
                            }
                        }
                    }

                    // for callother, could be an interrupt, need to look at it like a call
                    OpCode::CallOther => {
                        let call_other_pcode = self.do_call_other_pcode_injection(v_context, instruction, &in_, &out, eval);

                        if let Some(replacement) = call_other_pcode {
                            ops = Arc::new(Self::inject_pcode(&ops, pcode_index, replacement));
                            pcode_index = -1;
                            injected = true;
                        } else if out.is_some() {
                            // clear out settings for the output from call other.
                            let bad = v_context.create_bad_varnode();
                            v_context.put_value(out.as_ref(), Some(bad), must_clear_all);
                        }
                    }

                    OpCode::Branch => {
                        if in_[0].is_constant() {
                            // handle internal branch
                            let sequence_offset = in_[0].get_offset() as i32;
                            if sequence_offset < 0 {
                                // avoid internal looping
                                pcode_index = ops.len() as i64; // break out of the processing
                                break 'op;
                            }
                            pcode_index += i64::from(sequence_offset) - 1;
                            break 'op; // follow internal branch
                        }

                        if !in_[0].is_address() {
                            panic!("Not a valid Address on instruction at {:?}", instruction.get_min_address());
                        }
                        v_context.propogate_results(true);
                        let next_addr = in_[0].get_address().clone();
                        let flow = SavedFlowState::new(
                            v_context,
                            Some(RefType::UnconditionalJump),
                            min_instr_address.clone(),
                            next_addr,
                            0,
                            continue_after_hitting_flow,
                        );
                        context_stack.push(flow);
                        return false;
                    }

                    OpCode::CBranch => {
                        let internal_branch = in_[0].is_constant();
                        if internal_branch {
                            let sequence_offset = in_[0].get_offset() as i32;
                            if pcode_index + i64::from(sequence_offset) >= ops.len() as i64 {
                                v_context.propogate_results(false);
                            }
                        } else if in_[0].is_address() {
                            v_context.propogate_results(false);
                        }

                        let condition = v_context.get_varnode_value(Some(&in_[1]), None);
                        let long_val1: Option<i64> = match &condition {
                            Some(condition) => v_context.get_constant(Some(condition), None),
                            // couldn't find the condition, so arbitrary which way to go
                            None => Some(0), // do fallthru first
                        };
                        let follow_false = eval.follow_false_conditional_branches();
                        let condition_met = long_val1.is_some_and(|v| v != 0);
                        // if conditionMet, followBranch (local/mem), if followFalse, push new
                        // state for (local/mem). Need to push (local/mem) first, false first,
                        // then push branch, so happens first, return false to continue this run.
                        // if conditionNotMet, followFallThru, if followFalse, push new state for
                        // branch (local/mem)
                        if condition_met {
                            if internal_branch {
                                // handle internal branch
                                let sequence_offset = in_[0].get_offset() as i32;
                                // only go forwards in sequence, backwards could be a loop
                                if sequence_offset > 0 {
                                    if follow_false {
                                        let flow = SavedFlowState::new(
                                            v_context,
                                            Some(RefType::FallThrough),
                                            min_instr_address.clone(),
                                            min_instr_address.clone(),
                                            (pcode_index + 1) as i32,
                                            continue_after_hitting_flow,
                                        );
                                        context_stack.push(flow);
                                    }
                                    pcode_index += i64::from(sequence_offset) - 1;
                                } else if !follow_false {
                                    // if not forward internal branch, and not following False
                                    // flows, processing
                                    pcode_index = ops.len() as i64;
                                    break 'op;
                                }
                            } else {
                                // memory branch
                                if follow_false {
                                    // push follow false first
                                    let flow = SavedFlowState::new(
                                        v_context,
                                        Some(RefType::FallThrough),
                                        min_instr_address.clone(),
                                        min_instr_address.clone(),
                                        (pcode_index + 1) as i32,
                                        continue_after_hitting_flow,
                                    );
                                    context_stack.push(flow);
                                }

                                // pcode addresses are raw addresses, make sure address is in same instruction space
                                let next_addr = in_[0].get_address().clone();
                                let flow = SavedFlowState::new(
                                    v_context,
                                    Some(RefType::ConditionalJump),
                                    min_instr_address.clone(),
                                    next_addr,
                                    0,
                                    continue_after_hitting_flow,
                                );
                                context_stack.push(flow);

                                return false; // don't keep going
                            }
                        } else if internal_branch {
                            // handle internal branch
                            let sequence_offset = in_[0].get_offset() as i32;
                            // only go forwards in sequence, backwards could be a loop
                            if sequence_offset > 0 {
                                let internal_index = pcode_index + i64::from(sequence_offset);
                                if follow_false {
                                    let flow = SavedFlowState::new(
                                        v_context,
                                        Some(RefType::FallThrough),
                                        min_instr_address.clone(),
                                        min_instr_address.clone(),
                                        internal_index as i32,
                                        continue_after_hitting_flow,
                                    );
                                    context_stack.push(flow);
                                }
                            } else if !follow_false {
                                // if not forward internal branch, and not following False flows,
                                // processing
                                pcode_index = ops.len() as i64;
                                break 'op;
                            }
                        } else if follow_false {
                            // memory branch: push follow false first
                            let next_addr = in_[0].get_address().clone();
                            let flow = SavedFlowState::new(
                                v_context,
                                Some(RefType::ConditionalJump),
                                min_instr_address.clone(),
                                next_addr,
                                0,
                                continue_after_hitting_flow,
                            );
                            context_stack.push(flow);
                        }
                    }

                    OpCode::Return => {
                        // if return value is a location, give evaluator a chance to check the value
                        let val1 = getv!(&in_[0], false);
                        if let Some(val1) = &val1 {
                            if eval.evaluate_return(val1, v_context, &**instruction) {
                                self.canceled = true;
                                return false;
                            }
                        }
                        // put references on any return value that is a pointer and could be returned
                        self.add_return_references(instruction, v_context, eval, monitor);
                    }

                    OpCode::IntZext | OpCode::IntSext => {
                        if in_[0].is_address() {
                            self.make_reference(
                                v_context,
                                instruction,
                                RefType::MNEMONIC,
                                &in_[0],
                                None,
                                RefType::Read,
                                pcodeop,
                                true,
                                eval,
                                monitor,
                            );
                        }
                        if let Some(o) = &out {
                            let val1 = v_context.extend_value(o, &in_, ptype == OpCode::IntSext, Some(&mut *eval));
                            v_context.put_value(out.as_ref(), val1, must_clear_all);
                        }
                    }

                    OpCode::IntAdd => {
                        let mut val1 = getv!(&in_[0], false);
                        if val1.is_none() {
                            val1 = Some(v_context.create_bad_varnode());
                        }
                        let mut val2 = getv!(&in_[1], false);
                        if val2.is_none() {
                            val2 = Some(v_context.create_bad_varnode());
                        }
                        if val1 == val2 {
                            let v = getc!(val1);
                            if let (Some(v), Some(size)) = (v, val1.as_ref().map(|v| v.get_size())) {
                                let constant = v_context.create_constant_varnode(v, size);
                                val1 = Some(constant.clone());
                                val2 = Some(constant);
                            }
                        }
                        let result = v_context.add(val1.as_ref(), val2.as_ref(), Some(&mut *eval));
                        v_context.put_value(out.as_ref(), result, must_clear_all);
                    }

                    OpCode::IntSub => {
                        let val1 = getv!(&in_[0], false);
                        let val2 = getv!(&in_[1], false);
                        let result = v_context.subtract(val1.as_ref(), val2.as_ref(), Some(&mut *eval));
                        v_context.put_value(out.as_ref(), result, must_clear_all);
                    }

                    OpCode::IntCarry | OpCode::IntScarry | OpCode::IntSborrow => {
                        let val1 = getv!(&in_[0], false);
                        let val2 = getv!(&in_[1], false);
                        let long1 = getc!(val1);
                        let long2 = getc!(val2);
                        let mut result = None;
                        if let (Some(long1), Some(long2)) = (long1, long2) {
                            let size_out = out.as_ref().map_or(0, |o| o.get_size());
                            let size_in = in_[0].get_size();
                            let lresult = match ptype {
                                OpCode::IntCarry => OpBehaviorIntCarry::new().evaluate_binary_i64(size_out, size_in, long1, long2),
                                OpCode::IntScarry => OpBehaviorIntScarry::new().evaluate_binary_i64(size_out, size_in, long1, long2),
                                _ => OpBehaviorIntSborrow::new().evaluate_binary_i64(size_out, size_in, long1, long2),
                            };
                            let size = val1.as_ref().map_or(0, |v| v.get_size());
                            result = Some(v_context.create_constant_varnode(lresult, size));
                        }
                        v_context.put_value(out.as_ref(), result, must_clear_all);
                    }

                    OpCode::Int2Comp => {
                        let val1 = getv!(&in_[0], false);
                        let long1 = getc!(val1);
                        let mut result = None;
                        if let Some(long1) = long1 {
                            let size_out = out.as_ref().map_or(0, |o| o.get_size());
                            let lresult = OpBehaviorInt2Comp::new().evaluate_unary_i64(size_out, in_[0].get_size(), long1);
                            let size = val1.as_ref().map_or(0, |v| v.get_size());
                            result = Some(v_context.create_constant_varnode(lresult, size));
                        }
                        v_context.put_value(out.as_ref(), result, must_clear_all);
                    }

                    OpCode::IntNegate => {
                        let val1 = getv!(&in_[0], false);
                        let long1 = getc!(val1);
                        let mut result = None;
                        if let Some(long1) = long1 {
                            let size = val1.as_ref().map_or(0, |v| v.get_size());
                            result = Some(v_context.create_constant_varnode(!long1, size));
                        }
                        v_context.put_value(out.as_ref(), result, must_clear_all);
                    }

                    OpCode::IntXor => {
                        if in_[0].is_register() && in_[0] == in_[1] {
                            let size = out.as_ref().map_or(0, |o| o.get_size());
                            let result = v_context.create_constant_varnode(0, size);
                            v_context.put_value(out.as_ref(), Some(result), must_clear_all);
                        } else {
                            binop!(in_, out, false, false, |a, b| Some(a ^ b));
                        }
                    }

                    OpCode::IntAnd => {
                        let val1 = getv!(&in_[0], false);
                        let val2 = getv!(&in_[1], false);
                        let result = v_context.and(val1.as_ref(), val2.as_ref(), Some(&mut *eval));
                        v_context.put_value(out.as_ref(), result, must_clear_all);
                    }

                    OpCode::IntOr => {
                        let val1 = getv!(&in_[0], false);
                        let val2 = getv!(&in_[1], false);
                        let result = v_context.or(val1.as_ref(), val2.as_ref(), Some(&mut *eval));
                        v_context.put_value(out.as_ref(), result, must_clear_all);
                    }

                    OpCode::IntLeft => {
                        let val1 = getv!(&in_[0], false);
                        let val2 = getv!(&in_[1], false);
                        let result = v_context.left(val1.as_ref(), val2.as_ref(), Some(&mut *eval));
                        v_context.put_value(out.as_ref(), result, must_clear_all);
                    }

                    // The release: INT_RIGHT is the logical shift and INT_SRIGHT the arithmetic one
                    // (the development snapshot had them swapped); INT_DIV and INT_REM are unsigned.
                    OpCode::IntRight => binop!(in_, out, false, false, |a, b| Some(ushr(a, b))),
                    OpCode::IntSright => binop!(in_, out, true, false, |a, b| Some(shr(a, b))),
                    OpCode::IntMult => binop!(in_, out, true, true, |a, b| Some(a.wrapping_mul(b))),
                    OpCode::IntDiv => binop!(in_, out, false, false, |a, b| (b != 0).then(|| div_unsigned(a, b))),
                    OpCode::IntSdiv => binop!(in_, out, true, true, |a, b| (b != 0).then(|| a.wrapping_div(b))),
                    OpCode::IntRem => binop!(in_, out, false, false, |a, b| (b != 0).then(|| rem_unsigned(a, b))),
                    OpCode::IntSrem => binop!(in_, out, true, true, |a, b| (b != 0).then(|| a.wrapping_rem(b))),

                    OpCode::Subpiece => {
                        let val1 = getv!(&in_[0], true);
                        let val2 = getv!(&in_[1], true);

                        let long2 = getc!(val2);
                        let mut result = None;
                        if let (Some(val1), Some(long2)) = (&val1, long2) {
                            let out_size = out.as_ref().map_or(0, |o| o.get_size());
                            let subbyte = 8_i64.wrapping_mul(long2);

                            if v_context.is_symbol(Some(val1))
                                && subbyte == 0
                                && out_size == instruction.get_min_address().space().pointer_size()
                            {
                                // assume the subpiece is just downcasting to be used as a pointer,
                                // just ignore, since this is already an offset, and shouldn't matter.
                                result = Some(val1.clone());
                            } else if out_size > 8 {
                                // too big, result will be null
                            } else {
                                let long1 = v_context.get_constant(Some(val1), Some(&mut *eval));
                                if let Some(long1) = long1 {
                                    let lresult = shr(long1, subbyte) & MASK_SIZE[out_size.clamp(0, 8) as usize];
                                    result = Some(v_context.create_constant_varnode(lresult, out_size));
                                }
                            }
                        }
                        v_context.put_value(out.as_ref(), result, must_clear_all);
                    }

                    OpCode::IntLess => {
                        binop!(in_, out, false, false, |a, b| Some(i64::from((a as u64) < (b as u64))))
                    }
                    OpCode::IntSless => binop!(in_, out, true, true, |a, b| Some(i64::from(a < b))),
                    OpCode::IntLessEqual => {
                        binop!(in_, out, false, false, |a, b| Some(i64::from((a as u64) <= (b as u64))))
                    }
                    OpCode::IntSlessEqual => binop!(in_, out, true, true, |a, b| Some(i64::from(a <= b))),
                    OpCode::IntEqual => binop!(in_, out, false, false, |a, b| Some(i64::from(a == b))),
                    OpCode::IntNotEqual => binop!(in_, out, false, false, |a, b| Some(i64::from(a != b))),

                    OpCode::BoolNegate => {
                        let val1 = getv!(&in_[0], false);
                        let long1 = getc!(val1);
                        let mut result = None;
                        if let Some(long1) = long1 {
                            let size = val1.as_ref().map_or(0, |v| v.get_size());
                            result = Some(v_context.create_constant_varnode(i64::from(long1 == 0), size));
                        }
                        v_context.put_value(out.as_ref(), result, must_clear_all);
                    }

                    OpCode::BoolXor => binop!(in_, out, false, false, |a, b| Some(a ^ b)),
                    OpCode::BoolAnd => binop!(in_, out, false, false, |a, b| Some(a & b)),
                    OpCode::BoolOr => binop!(in_, out, false, false, |a, b| Some(a | b)),

                    _ => {
                        // clear out any output varnode - set to null
                        if out.is_some() {
                            v_context.put_value(out.as_ref(), None, false);
                        }
                    }
                }
            }
        }

        v_context.propogate_results(true);

        true
    }

    /// The varnode to reference for the value of an indirect branch: the constant in the
    /// instruction's space, or the external location itself.
    ///
    /// Port of `getConstantOrExternal(VarnodeContext, Address, Varnode)`.
    fn get_constant_or_external(
        &self,
        v_context: &mut VarnodeContext,
        min_instr_address: &Address,
        val1: &Varnode,
        eval: &mut dyn ContextEvaluator,
    ) -> Option<Varnode> {
        if v_context.is_external_space(val1.get_space_id()) {
            return Some(val1.clone());
        }
        let lval = v_context.get_constant(Some(val1), Some(eval))?;
        v_context.get_varnode(min_instr_address.space().space_id(), lval, 0)
    }

    /// The address a stored pointer at `addr` refers to, when the reference at `addr` is a call
    /// into memory, or the external location it is a reference to.
    ///
    /// Port of `resolveFunctionReference(Address)`.
    fn resolve_function_reference(&self, addr: &Address) -> Option<Address> {
        let mut ext_addr = None;
        for reference in self.references_from(addr) {
            if reference.to_address().is_external_address() {
                ext_addr = Some(reference.to_address());
            } else if reference.is_memory_reference() && reference.reference_type().is_call() {
                return Some(reference.to_address());
            }
        }
        ext_addr
    }

    /// The p-code of the call-fixup the callee `func` has (see `Function.getCallFixup`), if the
    /// compiler spec defines it. The CALL it replaces is gone, so the caller's stack pointer is
    /// not adjusted by the callee's purge afterwards.
    ///
    /// Port of `checkForCallFixup(Program, Function, Instruction)`.
    fn check_for_call_fixup(&self, func: Option<&FunctionRecord>, instr: &Arc<dyn Instruction>) -> Option<Vec<PcodeOp>> {
        let func = func?;
        let call_fixup_name = {
            let functions = self.program.get_function_store();
            let functions = functions.read().unwrap_or_else(|p| p.into_inner());
            functions.call_fixup(func.id())?.to_string()
        };
        let spec = self.compiler_spec.as_ref()?;
        let library = spec.get_pcode_inject_library();
        let payload = library.get_payload(CALLFIXUP_TYPE, Some(&call_fixup_name))?;
        let mut con = library.build_inject_context();
        con.base_addr = instr.get_min_address();
        con.next_addr = con.base_addr.add_wrap(i64::from(instr.get_default_fall_through_offset()));
        con.call_addr = func.entry().clone();
        con.ref_addr = con.call_addr.clone();
        let program: &dyn Program = &*self.program;
        match payload.get_pcode(program, &con) {
            Ok(ops) => Some(ops),
            Err(e) => {
                Msg::warn("SymbolicPropogator", &e);
                None
            }
        }
    }

    /// The `uponreturn` call mechanism injection of the callee's calling convention, if it has one.
    ///
    /// Port of `checkForUponReturnCallMechanismInjection(Program, Function, Address, Instruction)`.
    fn check_for_upon_return_call_mechanism_injection(
        &self,
        func: Option<&FunctionRecord>,
        target: Option<&Address>,
        instr: &Arc<dyn Instruction>,
    ) -> Option<Vec<PcodeOp>> {
        let calling_convention = self.calling_convention_of(func)?;
        // magic incantation to get the uponreturn injection from the injection library
        let injection_name = format!("{}@@inject_uponreturn", calling_convention.get_name()?);

        let spec = self.compiler_spec.as_ref()?;
        let library = spec.get_pcode_inject_library();
        let payload = library.get_payload(CALLMECHANISM_TYPE, Some(&injection_name))?;
        let mut con = library.build_inject_context();
        con.base_addr = instr.get_min_address();
        con.next_addr = con.base_addr.add_wrap(i64::from(instr.get_default_fall_through_offset()));
        con.call_addr = target.cloned().unwrap_or_else(SpecialAddress::no_address);
        con.ref_addr = con.call_addr.clone();
        let program: &dyn Program = &*self.program;
        match payload.get_pcode(program, &con) {
            Ok(ops) => Some(ops),
            Err(e) => {
                Msg::warn("SymbolicPropogator", &e);
                None
            }
        }
    }

    /// Replaces the op at `pcode_index` of `current_pcode` with `replace_pcode`, keeping the ops
    /// that follow it.
    ///
    /// Port of `injectPcode(PcodeOp[], int, PcodeOp[])`.
    fn inject_pcode(current_pcode: &[PcodeOp], pcode_index: i64, replace_pcode: Vec<PcodeOp>) -> Vec<PcodeOp> {
        let ops_remaining = current_pcode.len() as i64 - pcode_index - 1;
        if ops_remaining == 0 {
            // simple case, call is the last pcode-op
            return replace_pcode;
        }
        // include any remaining pcode-ops to be processed after call-fixup
        let mut expanded = replace_pcode;
        expanded.extend_from_slice(&current_pcode[(pcode_index + 1) as usize..]);
        expanded
    }

    /// Check for p-code replacement for a call-other p-code op.
    ///
    /// `ins[0]` is the call-other name index. Returns the p-code that should replace the
    /// call-other, `None` otherwise.
    ///
    /// Port of `doCallOtherPcodeInjection(Instruction, Varnode[], Varnode)`.
    fn do_call_other_pcode_injection(
        &mut self,
        v_context: &mut VarnodeContext,
        instr: &Arc<dyn Instruction>,
        ins: &[Varnode],
        out: &Option<Varnode>,
        eval: &mut dyn ContextEvaluator,
    ) -> Option<Vec<PcodeOp>> {
        let (payload_type, payload_name) = self.find_pcode_injection(ins[0].get_offset())?;
        let spec = self.compiler_spec.clone()?;
        let library = spec.get_pcode_inject_library();
        // no injection defined for this call-other pcodeop
        let payload = library.get_payload(payload_type, Some(&payload_name))?;

        let mut inputs = Vec::new();
        for input in &ins[1..] {
            match v_context.get_varnode_value(Some(input), Some(&mut *eval)) {
                Some(vval) if v_context.is_constant(Some(&vval)) => inputs.push(vval),
                _ => return self.check_segment_call_other(v_context, &payload.get_name(), instr, ins, out, eval),
            }
        }

        let mut con = library.build_inject_context();
        con.base_addr = instr.get_min_address();
        con.next_addr = con.base_addr.add_wrap(i64::from(instr.get_default_fall_through_offset()));
        con.call_addr = SpecialAddress::no_address();
        con.ref_addr = con.call_addr.clone();
        con.input_list = Some(inputs);
        con.output = Some(out.iter().cloned().collect());
        let program: &dyn Program = &*self.program;
        match payload.get_pcode(program, &con) {
            Ok(ops) => Some(ops),
            Err(e) => {
                Msg::warn("SymbolicPropogator", &e);
                None
            }
        }
    }

    /// A call-other to `segment_pcode` whose segment is still symbolic morphs into a
    /// `SEGMENTOP`.
    ///
    /// Port of `checkSegmentCallOther(InjectPayload, Instruction, Varnode[], Varnode)`.
    fn check_segment_call_other(
        &self,
        v_context: &mut VarnodeContext,
        payload_name: &str,
        instr: &Arc<dyn Instruction>,
        ins: &[Varnode],
        out: &Option<Varnode>,
        eval: &mut dyn ContextEvaluator,
    ) -> Option<Vec<PcodeOp>> {
        if payload_name != "segment_pcode" || ins.len() != 3 {
            return None;
        }
        let vval = v_context.get_varnode_value(Some(&ins[2]), Some(eval))?;
        if !v_context.is_symbolic_space_id(vval.get_space_id()) {
            return None;
        }
        if !v_context.is_register(Some(&ins[1])) {
            return None;
        }
        // morph segment into COPY as long as still symbolic
        Some(vec![PcodeOp::with_address(
            instr.get_min_address(),
            1,
            OpCode::SegmentOp,
            ins.to_vec(),
            out.clone(),
        )])
    }

    /// The `(type, name)` of the payload that replaces the call-other with index
    /// `call_other_index`, if the injection library defines one.
    ///
    /// Port of `findPcodeInjection(Program, PcodeInjectLibrary, long)`.
    fn find_pcode_injection(&mut self, call_other_index: i64) -> Option<(i32, String)> {
        if let Some(cached) = self.inject_payload_cache.get(&call_other_index) {
            return cached.clone();
        }
        let op_name = self.language.get_user_defined_op_name(call_other_index as i32);

        // segment is special named injection
        let key = match op_name.as_deref() {
            Some("segment") => (EXECUTABLEPCODE_TYPE, "segment_pcode".to_string()),
            Some(name) => (CALLOTHERFIXUP_TYPE, name.to_string()),
            None => {
                self.inject_payload_cache.insert(call_other_index, None);
                return None;
            }
        };
        let found = self
            .compiler_spec
            .as_ref()
            .and_then(|spec| spec.get_pcode_inject_library().get_payload(key.0, Some(&key.1)).map(|_| key));
        // save payload in cache for next lookup
        self.inject_payload_cache.insert(call_other_index, found.clone());
        found
    }
}
