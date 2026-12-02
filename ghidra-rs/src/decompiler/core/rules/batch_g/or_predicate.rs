//! `RuleOrPredicate` (`condexe.cc`): simplify predication constructions involving `INT_OR`.
//!
//! In this form of predication, two variables are set based on a condition and then ORed
//! together. Both variables may be set to zero, or to some other value, based on the condition,
//! and the zero values are such that at least one of the variables is zero.
//! ```text
//!     tmp1 = cond ? val1 : 0;
//!     tmp2 = cond ?  0 : val2;
//!     result = tmp1 | tmp2;
//! ```
//! simplifies to a single `MULTIEQUAL` of `val1` and `val2`. In the alternate form
//! ```text
//!     tmp1 = (val2 == 0) ? val1 : 0
//!     result = tmp1 | val2;
//! ```
//! one of `val1` or `val2` must be zero, so the `MULTIEQUAL` takes `val2` where it set zero.

use crate::decompiler::core::action::Rule;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{BlockId, BooleanExpressionMatch, OpId, VarnodeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::super::batch_b::{code, def_of, inp, is_const, is_free, off_of, outp, po, size_of, vn};

rule_struct!(
    /// Simplify predication constructions involving the `INT_OR` operator (`RuleOrPredicate`).
    RuleOrPredicate,
    "orpredicate"
);

/// A helper to mark up predicated `INT_OR` expressions (`RuleOrPredicate::MultiPredicate`).
#[derive(Clone, Copy)]
struct MultiPredicate {
    /// Base `MULTIEQUAL` op.
    op: OpId,
    /// Input slot containing the path that sets zero.
    zero_slot: usize,
    /// Final block in the path that sets zero.
    zero_block: Option<BlockId>,
    /// Conditional block determining if zero is set or not.
    cond_block: Option<BlockId>,
    /// `CBRANCH` determining if zero is set.
    cbranch: Option<OpId>,
    /// Other (non-zero) varnode getting set on the other path.
    other_vn: Option<VarnodeId>,
    /// `true` if the path that sets zero is the `true` path out of `cond_block`.
    zero_path_is_true: bool,
}

impl MultiPredicate {
    /// Check if `v` is produced by a 2-branch `MULTIEQUAL`, one side of which is a zero constant
    /// (`discoverZeroSlot`).
    fn discover_zero_slot(d: &Funcdata, v: VarnodeId) -> Option<MultiPredicate> {
        let op = def_of(d, v)?;
        if code(d, op) != OpCode::CpuiMultiequal || po(d, op).num_input() != 2 {
            return None;
        }
        for zero_slot in 0..2 {
            let tmpvn = po(d, op).input(zero_slot)?;
            let Some(copyop) = def_of(d, tmpvn) else { continue };
            if code(d, copyop) != OpCode::CpuiCopy {
                continue; // Multiequal must have COPY input
            }
            let zerovn = po(d, copyop).input(0)?;
            if !is_const(d, zerovn) || off_of(d, zerovn) != 0 {
                continue; // which copies #0
            }
            let other = po(d, op).input(1 - zero_slot)?; // store off varnode from other path
            if is_free(d, other) {
                return None;
            }
            return Some(MultiPredicate {
                op,
                zero_slot,
                zero_block: None,
                cond_block: None,
                cbranch: None,
                other_vn: Some(other),
                zero_path_is_true: false,
            });
        }
        None
    }

    /// Find the `CBRANCH` that determines whether zero is set or not (`discoverCbranch`): a single
    /// `CBRANCH` whose two out edges correspond to the in edges of the `MULTIEQUAL`.
    fn discover_cbranch(&mut self, d: &Funcdata) -> CoreResult<bool> {
        let blocks = &d.graph.blocks;
        let parent = po(d, self.op).parent().ok_or_else(|| CoreError::low("MULTIEQUAL is not in a block"))?;
        let zero_block = blocks[parent].in_block(self.zero_slot);
        let other_block = blocks[parent].in_block(1 - self.zero_slot);
        self.zero_block = Some(zero_block);
        let cond_block = if blocks[zero_block].size_out() == 1 {
            if blocks[zero_block].size_in() != 1 {
                return Ok(false);
            }
            blocks[zero_block].in_block(0)
        } else if blocks[zero_block].size_out() == 2 {
            zero_block
        } else {
            return Ok(false);
        };
        self.cond_block = Some(cond_block);
        if blocks[cond_block].size_out() != 2 {
            return Ok(false);
        }
        if blocks[other_block].size_out() == 1 {
            if blocks[other_block].size_in() != 1 || cond_block != blocks[other_block].in_block(0) {
                return Ok(false);
            }
        } else if blocks[other_block].size_out() == 2 {
            if cond_block != other_block {
                return Ok(false);
            }
        } else {
            return Ok(false);
        }
        let Some(cb) = blocks.last_op_of(cond_block) else { return Ok(false) };
        self.cbranch = Some(cb);
        Ok(code(d, cb) == OpCode::CpuiCbranch)
    }

    /// Does the `cond_block` `true` outgoing edge flow to the block that sets zero
    /// (`discoverPathIsTrue`)?
    fn discover_path_is_true(&mut self, d: &Funcdata) -> CoreResult<()> {
        let blocks = &d.graph.blocks;
        let (Some(cond), Some(zero)) = (self.cond_block, self.zero_block) else {
            return Err(CoreError::low("Predicate has no conditional block"));
        };
        let parent = po(d, self.op).parent().ok_or_else(|| CoreError::low("MULTIEQUAL is not in a block"))?;
        self.zero_path_is_true = if blocks[cond].true_out() == zero {
            true
        } else if blocks[cond].false_out() == zero {
            false
        } else {
            // cond_block must be zero_block: true if the "true" path does not override the zero set
            blocks[cond].true_out() == parent
        };
        Ok(())
    }

    /// Verify that the `CBRANCH` boolean expression is either (`v == 0`) or (`v != 0`)
    /// (`discoverConditionalZero`). Modifies `zero_path_is_true` so that if it is `true`, a `v`
    /// value equal to zero causes execution to flow to where the output of the `MULTIEQUAL` is set
    /// to zero.
    fn discover_conditional_zero(&mut self, d: &Funcdata, v: VarnodeId) -> CoreResult<bool> {
        let cb = self.cbranch.ok_or_else(|| CoreError::low("Predicate has no CBRANCH"))?;
        let boolvn = inp(d, cb, 1)?;
        let Some(compareop) = def_of(d, boolvn) else { return Ok(false) };
        match code(d, compareop) {
            OpCode::CpuiIntNotequal => self.zero_path_is_true = !self.zero_path_is_true,
            OpCode::CpuiIntEqual => {}
            _ => return Ok(false),
        }
        let a1 = inp(d, compareop, 0)?;
        let a2 = inp(d, compareop, 1)?;
        let zerovn = if a1 == v {
            a2
        } else if a2 == v {
            a1
        } else {
            return Ok(false);
        };
        if !is_const(d, zerovn) || off_of(d, zerovn) != 0 {
            return Ok(false); // Verify we are comparing to zero
        }
        if po(d, cb).is_boolean_flip() {
            self.zero_path_is_true = !self.zero_path_is_true;
        }
        Ok(true)
    }
}

/// Check for the *alternate form*, `tmp1 = (val2 == 0) ? val1 : 0` (`checkSingle`). We know we
/// have the basic form `tmp1 = cond ? val1 : 0; result = tmp1 | other;` so we just need to check
/// that `other` (`v`) plays the role of `val2`. Returns 1 if the form was matched and simplified.
fn check_single(
    d: &mut Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    v: VarnodeId,
    mut branch: MultiPredicate,
    op: OpId,
) -> CoreResult<i32> {
    if is_free(d, v) {
        return Ok(0);
    }
    if !branch.discover_cbranch(d)? {
        return Ok(0);
    }
    let multi_out = outp(d, branch.op)?;
    if vn(d, multi_out).lone_descend() != Some(op) {
        return Ok(0); // Must only be one use of MULTIEQUAL, because we rewrite it
    }
    branch.discover_path_is_true(d)?;
    if !branch.discover_conditional_zero(d, v)? {
        return Ok(0);
    }
    if branch.zero_path_is_true {
        return Ok(0); // true condition (v == 0) must not go to zero set
    }
    d.op_set_input(env, branch.op, v, branch.zero_slot)?;
    d.op_remove_input(&env.view(), op, 1);
    d.op_set_opcode(op, OpCode::CpuiCopy);
    d.op_set_input(env, op, multi_out, 0)?;
    Ok(1)
}

impl Rule for RuleOrPredicate {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntOr, OpCode::CpuiIntXor]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let in0 = inp(d, op, 0)?;
        let in1 = inp(d, op, 1)?;
        let b0 = MultiPredicate::discover_zero_slot(d, in0);
        let b1 = MultiPredicate::discover_zero_slot(d, in1);
        let (mut branch0, mut branch1) = match (b0, b1) {
            (None, None) => return Ok(0),
            (None, Some(b)) => return check_single(d, env, in0, b, op), // branch1 has the form, branch0 does not
            (Some(b), None) => return check_single(d, env, in1, b, op),
            (Some(a), Some(b)) => (a, b),
        };
        if !branch0.discover_cbranch(d)? || !branch1.discover_cbranch(d)? {
            return Ok(0);
        }
        if branch0.cond_block == branch1.cond_block {
            if branch0.zero_block == branch1.zero_block {
                return Ok(0); // zero sets must be along different paths
            }
        } else {
            // Make sure cbranches have shared condition and the different zero sets have
            // complementary paths
            let (Some(cb0), Some(cb1)) = (branch0.cbranch, branch1.cbranch) else { return Ok(0) };
            let mut condmarker = BooleanExpressionMatch::new();
            if !condmarker.verify_condition(cb0, cb1, &d.graph.ir.vbank, &d.graph.ir.obank) {
                return Ok(0);
            }
            if condmarker.multi_slot() != -1 {
                return Ok(0);
            }
            branch0.discover_path_is_true(d)?;
            branch1.discover_path_is_true(d)?;
            let mut final_bool = branch0.zero_path_is_true == branch1.zero_path_is_true;
            if condmarker.flip() {
                final_bool = !final_bool;
            }
            if final_bool {
                return Ok(0); // One path hits both zero sets, they must be on different paths
            }
        }
        let order = d.graph.ir.obank.compare_order(branch0.op, branch1.op, &d.graph.blocks);
        if order == 0 {
            return Ok(0); // can this happen?
        }
        let final_block;
        let slot0_sets_branch0; // true if the non-zero setting of branch0 flows through slot 0
        if order < 0 {
            // branch1 happens after
            final_block = po(d, branch1.op).parent();
            slot0_sets_branch0 = branch1.zero_slot == 0;
        } else {
            final_block = po(d, branch0.op).parent();
            slot0_sets_branch0 = branch0.zero_slot == 1;
        }
        let final_block = final_block.ok_or_else(|| CoreError::low("MULTIEQUAL is not in a block"))?;
        let (Some(other0), Some(other1)) = (branch0.other_vn, branch1.other_vn) else { return Ok(0) };
        let start = d.graph.blocks.get_start(final_block);
        let new_multi = d.new_op(2, start);
        d.op_set_opcode(new_multi, OpCode::CpuiMultiequal);
        if slot0_sets_branch0 {
            d.op_set_input(env, new_multi, other0, 0)?;
            d.op_set_input(env, new_multi, other1, 1)?;
        } else {
            d.op_set_input(env, new_multi, other1, 0)?;
            d.op_set_input(env, new_multi, other0, 1)?;
        }
        let sz = size_of(d, other0);
        let newvn = d.new_unique_out(env, sz, new_multi)?;
        d.op_insert_begin(new_multi, final_block)?;
        d.op_remove_input(&env.view(), op, 1);
        d.op_set_input(env, op, newvn, 0)?;
        d.op_set_opcode(op, OpCode::CpuiCopy);
        Ok(1)
    }
}
