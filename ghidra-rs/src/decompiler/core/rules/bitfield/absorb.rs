//! `RulePullAbsorb` and `RuleInsertAbsorb`: simplify expressions around the explicit `ZPULL`,
//! `SPULL` and `INSERT` ops that the bit-field transforms create.

use crate::decompiler::core::action::Rule;
use crate::decompiler::core::address::{calc_mask, coveringmask, popcount};
use crate::decompiler::core::error::CoreResult;
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{BitFieldExpression, InsertExpression, OpId, VarnodeId};
use crate::decompiler::core::types::Metatype;
use crate::decompiler::opcodes::op_code::OpCode;

use super::super::batch_b::{code, def_of, inp, is_const, off_of, outp, po, readers, size_of, vn};

/// Does `v` hold the constant `val` (`Varnode::constantMatch`)?
fn const_match(d: &Funcdata, v: VarnodeId, val: u64) -> bool {
    vn(d, v).constant_match(val)
}

/// The data-type resized to `size` bytes, set on the varnode (`resizeInteger` then `updateType`).
fn set_resized_type(
    d: &mut Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    v: VarnodeId,
    like: crate::decompiler::core::types::TypeId,
) -> CoreResult<()> {
    let size = size_of(d, v);
    let ty = env.types.resize_integer(like, size)?;
    d.highs.set_varnode_type(&mut d.graph.ir.vbank, v, ty);
    Ok(())
}

rule_struct!(
    /// Simplify expressions explicitly using `ZPULL` and `SPULL` p-code ops (`RulePullAbsorb`).
    RulePullAbsorb,
    "pull_absorb"
);

impl RulePullAbsorb {
    /// Perform transforms involving the expression `field >> #c` (`absorbRight`).
    fn absorb_right(&self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, right_op: OpId, pull_op: OpId) -> CoreResult<i32> {
        let outvn = outp(d, right_op)?;
        for read_op in readers(d, outvn) {
            if code(d, read_op) == OpCode::CpuiIntAnd {
                let res = self.absorb_right_and_comp_zero(d, env, right_op, read_op, pull_op)?;
                if res != 0 {
                    return Ok(res);
                }
            }
        }
        Ok(0)
    }

    /// `((sfield >> #n) & #1) == #0  =>  #0 <= sfield`, and the variant
    /// `((sfield >> #n) & #1) != #0  =>  sfield < #0` (`absorbRightAndCompZero`).
    fn absorb_right_and_comp_zero(
        &self,
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        right_op: OpId,
        and_op: OpId,
        pull_op: OpId,
    ) -> CoreResult<i32> {
        if code(d, pull_op) != OpCode::CpuiSpull {
            return Ok(0);
        }
        let cvn = inp(d, right_op, 1)?;
        if !is_const(d, cvn) {
            return Ok(0);
        }
        let sa = off_of(d, cvn) as i32;
        let numbits = off_of(d, inp(d, pull_op, 2)?) as i32;
        if numbits - 1 != sa {
            return Ok(0); // Check that the shift puts the sign bit into the least significant position
        }
        if !const_match(d, inp(d, and_op, 1)?, 1) {
            return Ok(0);
        }
        let outvn = outp(d, and_op)?;
        for read_op in readers(d, outvn) {
            let opc = code(d, read_op);
            if opc != OpCode::CpuiIntEqual && opc != OpCode::CpuiIntNotequal {
                continue;
            }
            if !const_match(d, inp(d, read_op, 1)?, 0) {
                continue;
            }
            let v = outp(d, pull_op)?;
            if opc == OpCode::CpuiIntEqual {
                d.op_set_opcode(read_op, OpCode::CpuiIntLessequal);
                let zvn = inp(d, read_op, 1)?;
                d.op_set_input(env, read_op, v, 1)?;
                d.op_set_input(env, read_op, zvn, 0)?;
            } else {
                d.op_set_opcode(read_op, OpCode::CpuiIntSless);
                d.op_set_input(env, read_op, v, 0)?;
            }
            d.destroy_varnode_recursive(&env.view(), outvn)?;
            return Ok(1);
        }
        Ok(0)
    }

    /// Perform transforms involving the expression `field << #c` (`absorbLeft`).
    fn absorb_left(&self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, left_op: OpId, pull_op: OpId) -> CoreResult<i32> {
        let outvn = outp(d, left_op)?;
        for read_op in readers(d, outvn) {
            let res = match code(d, read_op) {
                OpCode::CpuiIntSless => self.absorb_compare(d, env, read_op, Some(left_op), pull_op)?,
                OpCode::CpuiIntRight => self.absorb_left_right(d, env, read_op, left_op, pull_op)?,
                OpCode::CpuiIntAnd => self.absorb_left_and(d, env, read_op, left_op)?,
                _ => 0,
            };
            if res != 0 {
                return Ok(res);
            }
        }
        Ok(0)
    }

    /// `(field << #c) >> #d  =>  field >> (#d-#c)` (`absorbLeftRight`).
    fn absorb_left_right(
        &self,
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        right_op: OpId,
        left_op: OpId,
        pull_op: OpId,
    ) -> CoreResult<i32> {
        let leftcvn = inp(d, left_op, 1)?;
        if !is_const(d, leftcvn) {
            return Ok(0);
        }
        let rightcvn = inp(d, right_op, 1)?;
        if !is_const(d, rightcvn) {
            return Ok(0);
        }
        let bitsize = off_of(d, inp(d, pull_op, 2)?) as i32;
        let container_size = size_of(d, inp(d, pull_op, 0)?) * 8;
        let leftshift = off_of(d, leftcvn) as i32;
        let rightshift = off_of(d, rightcvn) as i32;
        if leftshift + bitsize > container_size {
            return Ok(0); // Check if the left shift destroys field data
        }
        let sa = rightshift - leftshift;
        let pull_out = outp(d, pull_op)?;
        if sa == 0 {
            let right_out = outp(d, right_op)?;
            d.total_replace(env, right_out, pull_out)?;
            d.destroy_varnode_recursive(&env.view(), right_out)?;
        } else if sa > 0 {
            // The right shift is bigger than the left
            let c = d.new_constant(env, size_of(d, rightcvn), sa as u64)?;
            d.op_set_input(env, right_op, c, 1)?;
            d.op_set_input(env, right_op, pull_out, 0)?;
            d.destroy_varnode_recursive(&env.view(), outp(d, left_op)?)?;
        } else {
            // The left shift is bigger than the right
            d.op_set_opcode(right_op, OpCode::CpuiIntLeft);
            let c = d.new_constant(env, size_of(d, rightcvn), (-sa) as u64)?;
            d.op_set_input(env, right_op, c, 1)?;
            d.op_set_input(env, right_op, pull_out, 0)?;
            d.destroy_varnode_recursive(&env.view(), outp(d, left_op)?)?;
        }
        Ok(1)
    }

    /// `((field << #c) & #b) == #d  =>  (field & #b>>c) == #d>>c` (`absorbLeftAnd`).
    fn absorb_left_and(&self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, and_op: OpId, left_op: OpId) -> CoreResult<i32> {
        let shift_amount = inp(d, left_op, 1)?;
        if !is_const(d, shift_amount) {
            return Ok(0);
        }
        let sa = off_of(d, shift_amount) as i32;
        if !(0..64).contains(&sa) {
            return Ok(0);
        }
        let mask_vn = inp(d, and_op, 1)?;
        if !is_const(d, mask_vn) {
            return Ok(0);
        }
        let mut mask = off_of(d, mask_vn);
        let outvn = outp(d, and_op)?;
        for read_op in readers(d, outvn) {
            let opc = code(d, read_op);
            if opc != OpCode::CpuiIntEqual && opc != OpCode::CpuiIntNotequal {
                continue;
            }
            let comp_val = inp(d, read_op, 1)?;
            if !is_const(d, comp_val) {
                continue;
            }
            let val = off_of(d, comp_val) >> sa;
            if (val << sa) != off_of(d, comp_val) {
                continue;
            }
            mask >>= sa;
            let new_and = d.new_constant(env, size_of(d, mask_vn), mask)?;
            let mask_ty = vn(d, mask_vn).ty();
            d.highs.set_varnode_type(&mut d.graph.ir.vbank, new_and, mask_ty);
            d.op_set_input(env, and_op, new_and, 1)?;
            if val != off_of(d, comp_val) {
                let new_val = d.new_constant(env, size_of(d, comp_val), val)?;
                let comp_ty = vn(d, comp_val).ty();
                d.highs.set_varnode_type(&mut d.graph.ir.vbank, new_val, comp_ty);
                d.op_set_input(env, read_op, new_val, 1)?;
            }
            let field = inp(d, left_op, 0)?;
            d.op_set_input(env, and_op, field, 0)?;
            d.destroy_varnode_recursive(&env.view(), outp(d, left_op)?)?;
            return Ok(1);
        }
        Ok(0)
    }

    /// `field & #signbit == #0  =>  field < 0` (`absorbAnd`).
    fn absorb_and(&self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, and_op: OpId, pull_op: OpId) -> CoreResult<i32> {
        let mask_vn = inp(d, and_op, 1)?;
        if !is_const(d, mask_vn) {
            return Ok(0);
        }
        let v = outp(d, pull_op)?;
        if code(d, pull_op) != OpCode::CpuiSpull {
            return Ok(0); // Not signed
        }
        let bitsize = off_of(d, inp(d, pull_op, 2)?) as i32;
        let match_val = 1u64.checked_shl((bitsize - 1) as u32).unwrap_or(0); // Mask for the sign-bit
        if match_val != off_of(d, mask_vn) {
            return Ok(0);
        }
        let outvn = outp(d, and_op)?;
        for read_op in readers(d, outvn) {
            let opc = code(d, read_op);
            if opc != OpCode::CpuiIntEqual && opc != OpCode::CpuiIntNotequal {
                continue;
            }
            if !const_match(d, inp(d, read_op, 1)?, 0) {
                continue;
            }
            let new_zero = d.new_constant(env, size_of(d, v), 0)?;
            let v_ty = vn(d, v).ty();
            set_resized_type(d, env, new_zero, v_ty)?;
            if opc == OpCode::CpuiIntEqual {
                d.op_set_opcode(read_op, OpCode::CpuiIntSlessequal);
                d.op_set_input(env, read_op, new_zero, 0)?;
                d.op_set_input(env, read_op, v, 1)?;
            } else {
                d.op_set_opcode(read_op, OpCode::CpuiIntSless);
                d.op_set_input(env, read_op, v, 0)?;
                d.op_set_input(env, read_op, new_zero, 1)?;
            }
            d.destroy_varnode_recursive(&env.view(), outvn)?;
            return Ok(1);
        }
        Ok(0)
    }

    /// Transforms involving `INT_LESS` and `INT_SLESS` (`absorbCompare`):
    ///   - `(boolfield << #c) s< #0   => boolfield`
    ///   - `#0 s< (boolfield << #c)   => !boolfield`
    ///   - `(field << #c) < (#d<<#c)   =>  field < #d`
    ///   - `(#d<<#c) < (field << #c)   =>  #d < field`
    fn absorb_compare(
        &self,
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        comp_op: OpId,
        left_op: Option<OpId>,
        pull_op: OpId,
    ) -> CoreResult<i32> {
        let mut sa = 0i32;
        if let Some(left) = left_op {
            let cvn = inp(d, left, 1)?;
            if !is_const(d, cvn) {
                return Ok(0);
            }
            sa = off_of(d, cvn) as i32;
        }
        let numbits = off_of(d, inp(d, pull_op, 2)?) as i32;
        let sz = size_of(d, inp(d, pull_op, 0)?) * 8;
        if numbits + sa != sz {
            return Ok(0); // Verify that the high bit of the field is shifted into the sign-bit
        }
        let in_vn = match left_op {
            None => outp(d, pull_op)?,
            Some(left) => outp(d, left)?,
        };
        let less_vn0 = inp(d, comp_op, 0)?;
        let less_vn1 = inp(d, comp_op, 1)?;
        let pull_out = outp(d, pull_op)?;
        if code(d, comp_op) == OpCode::CpuiIntSless {
            if numbits == 1 && less_vn0 == in_vn && is_const(d, less_vn1) && off_of(d, less_vn1) == 0 {
                let old_vn = outp(d, comp_op)?;
                d.total_replace(env, old_vn, pull_out)?;
                d.destroy_varnode_recursive(&env.view(), old_vn)?;
                return Ok(1);
            }
            if numbits == 1
                && less_vn1 == in_vn
                && is_const(d, less_vn0)
                && off_of(d, less_vn0) == calc_mask(size_of(d, in_vn))
            {
                d.op_remove_input(&env.view(), comp_op, 0);
                d.op_set_opcode(comp_op, OpCode::CpuiBoolNegate);
                d.op_set_input(env, comp_op, pull_out, 0)?;
                d.destroy_varnode_recursive(&env.view(), in_vn)?;
                return Ok(1);
            }
        }
        let mask = 1u64.checked_shl(sa as u32).unwrap_or(0).wrapping_sub(1);
        if sa > 0 && sa < 64 && in_vn == less_vn0 && is_const(d, less_vn1) {
            let orig_val = off_of(d, less_vn1);
            let low_bits = mask & orig_val;
            if low_bits == 0 || low_bits == 1 {
                let new_val = if low_bits == 1 {
                    let v = (orig_val - 1) >> sa; // Convert to a constant for LESSEQUAL
                    v.wrapping_add(1) & calc_mask(size_of(d, in_vn)) // Convert back to LESS after the shift
                } else {
                    orig_val >> sa
                };
                d.op_set_input(env, comp_op, pull_out, 0)?;
                let c = d.new_constant(env, size_of(d, in_vn), new_val)?;
                d.op_set_input(env, comp_op, c, 1)?;
                d.destroy_varnode_recursive(&env.view(), in_vn)?;
                return Ok(1);
            }
        }
        if sa > 0 && sa < 64 && in_vn == less_vn1 && is_const(d, less_vn0) {
            let orig_val = off_of(d, less_vn0);
            let low_bits = mask & orig_val;
            if low_bits == 0 || low_bits == mask {
                let new_val = if low_bits == mask {
                    let v = orig_val.wrapping_add(1) >> sa; // Convert to a constant for LESSEQUAL
                    v.wrapping_sub(1) & calc_mask(size_of(d, in_vn)) // Convert back to LESS after the shift
                } else {
                    orig_val >> sa
                };
                d.op_set_input(env, comp_op, pull_out, 1)?;
                let c = d.new_constant(env, size_of(d, in_vn), new_val)?;
                d.op_set_input(env, comp_op, c, 0)?;
                d.destroy_varnode_recursive(&env.view(), in_vn)?;
                return Ok(1);
            }
        }
        Ok(0)
    }

    /// `y = SEXT( SPULL( x, #p, #n ) )  =>  y = SPULL( x, #p, #n )` and the variant
    /// `y = ZEXT( ZPULL( x, #p, #n ) )  =>  y = ZPULL( x, #p, #n )` (`absorbExt`).
    fn absorb_ext(&self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, ext_op: OpId, pull_op: OpId) -> CoreResult<i32> {
        let pull_signed = code(d, pull_op) == OpCode::CpuiSpull;
        let ext_signed = code(d, ext_op) == OpCode::CpuiIntSext;
        if ext_signed != pull_signed {
            return Ok(0);
        }
        let v = inp(d, ext_op, 0)?;
        if vn(d, v).lone_descend() != Some(ext_op) {
            return Ok(0);
        }
        d.op_set_opcode(ext_op, code(d, pull_op));
        let base = inp(d, pull_op, 0)?;
        d.op_set_input(env, ext_op, base, 0)?;
        let (pos_vn, num_vn) = (inp(d, pull_op, 1)?, inp(d, pull_op, 2)?);
        d.op_insert_input(env, ext_op, pos_vn, 1)?;
        d.op_insert_input(env, ext_op, num_vn, 2)?;
        d.destroy_varnode_recursive(&env.view(), v)?;
        Ok(1)
    }

    /// `y = SUB( PULL( x, #p, #n ) )  =>  y = PULL( x, #p, #n )` (`absorbSubpiece`).
    fn absorb_subpiece(&self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, sub_op: OpId, pull_op: OpId) -> CoreResult<i32> {
        if off_of(d, inp(d, sub_op, 1)?) != 0 {
            return Ok(0);
        }
        let bitsize = off_of(d, inp(d, pull_op, 2)?) as i32;
        let outvn = outp(d, sub_op)?;
        if bitsize > 8 * size_of(d, outvn) {
            return Ok(0);
        }
        let v = inp(d, sub_op, 0)?;
        if vn(d, v).lone_descend() != Some(sub_op) {
            return Ok(0);
        }
        d.op_set_opcode(sub_op, code(d, pull_op));
        let base = inp(d, pull_op, 0)?;
        d.op_set_input(env, sub_op, base, 0)?;
        let (pos_vn, num_vn) = (inp(d, pull_op, 1)?, inp(d, pull_op, 2)?);
        d.op_set_input(env, sub_op, pos_vn, 1)?;
        d.op_insert_input(env, sub_op, num_vn, 2)?;
        d.destroy_varnode_recursive(&env.view(), v)?;
        Ok(1)
    }

    /// `ZPULL( x, #p, #1) != #0  =>  ZPULL(x, #p, #1)` and the variant
    /// `ZPULL( x, #p, #1) == #0  =>  !ZPULL(x, #p, #1)` (`absorbCompZero`).
    fn absorb_comp_zero(&self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, comp_op: OpId, pull_op: OpId) -> CoreResult<i32> {
        if !const_match(d, inp(d, comp_op, 1)?, 0) {
            return Ok(0);
        }
        let bitsize = off_of(d, inp(d, pull_op, 2)?) as i32;
        if bitsize != 1 {
            return Ok(0);
        }
        let v = inp(d, comp_op, 0)?;
        if vn(d, v).lone_descend() != Some(comp_op) {
            return Ok(0);
        }
        if vn(d, v).is_addr_tied() {
            return Ok(0);
        }
        if code(d, pull_op) == OpCode::CpuiSpull {
            return Ok(0);
        }
        let field = BitFieldExpression::get_pull_field(&mut d.op_context(env), pull_op)?;
        let Some(field) = field else { return Ok(0) };
        let Some(bit_field) = env.types.get(field.container).as_struct().and_then(|s| s.bitfields.get(field.index)) else {
            return Ok(0);
        };
        if env.types.get(bit_field.ty).metatype() != Metatype::Bool {
            return Ok(0);
        }
        if code(d, comp_op) == OpCode::CpuiIntEqual {
            if size_of(d, v) > 1 {
                let mut small_addr = vn(d, v).addr();
                if env.arch.spaces().space(small_addr.space).is_big_endian() {
                    small_addr = small_addr.add(env.arch.spaces(), i64::from(size_of(d, v) - 1));
                }
                d.op_unset_output(pull_op);
                let new_vn = d.new_varnode_out(env, 1, &small_addr, pull_op)?;
                let dt = env.types.get_base(1, Metatype::Bool)?;
                d.highs.set_varnode_type(&mut d.graph.ir.vbank, new_vn, dt);
                d.op_set_input(env, comp_op, new_vn, 0)?;
                d.delete_varnode(v)?;
            }
            d.op_set_opcode(comp_op, OpCode::CpuiBoolNegate);
            d.op_remove_input(&env.view(), comp_op, 1);
        } else {
            d.op_set_opcode(comp_op, code(d, pull_op));
            let base = inp(d, pull_op, 0)?;
            d.op_set_input(env, comp_op, base, 0)?;
            let (pos_vn, num_vn) = (inp(d, pull_op, 1)?, inp(d, pull_op, 2)?);
            d.op_set_input(env, comp_op, pos_vn, 1)?;
            d.op_insert_input(env, comp_op, num_vn, 2)?;
            d.destroy_varnode_recursive(&env.view(), v)?;
        }
        Ok(1)
    }
}

impl Rule for RulePullAbsorb {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiZpull, OpCode::CpuiSpull]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let outvn = outp(d, op)?;
        for read_op in readers(d, outvn) {
            let res = match code(d, read_op) {
                OpCode::CpuiIntRight | OpCode::CpuiIntSright => self.absorb_right(d, env, read_op, op)?,
                OpCode::CpuiIntLeft => self.absorb_left(d, env, read_op, op)?,
                OpCode::CpuiIntAnd => self.absorb_and(d, env, read_op, op)?,
                OpCode::CpuiIntSless | OpCode::CpuiIntLess => self.absorb_compare(d, env, read_op, None, op)?,
                OpCode::CpuiIntZext | OpCode::CpuiIntSext => self.absorb_ext(d, env, read_op, op)?,
                OpCode::CpuiSubpiece => self.absorb_subpiece(d, env, read_op, op)?,
                OpCode::CpuiIntEqual | OpCode::CpuiIntNotequal => self.absorb_comp_zero(d, env, read_op, op)?,
                _ => 0,
            };
            if res != 0 {
                return Ok(res);
            }
        }
        Ok(0)
    }
}

rule_struct!(
    /// Simplify expressions feeding an `INSERT` op (`RuleInsertAbsorb`).
    RuleInsertAbsorb,
    "insert_absorb"
);

impl RuleInsertAbsorb {
    /// If the varnode is shifted left by `sa` (an `INT_MULT` by `2^sa` or an `INT_LEFT` by `sa`),
    /// return the varnode stripped of the shift (`leftShiftVarnode`).
    fn left_shift_varnode(d: &Funcdata, v: VarnodeId, sa: i32) -> Option<VarnodeId> {
        let mult_op = def_of(d, v)?;
        let mult_val = po(d, mult_op).input(1)?;
        if !is_const(d, mult_val) {
            return None;
        }
        let match_val = match code(d, mult_op) {
            OpCode::CpuiIntMult => 1u64.checked_shl(sa as u32).unwrap_or(0),
            OpCode::CpuiIntLeft => sa as u64,
            _ => return None,
        };
        if off_of(d, mult_val) != match_val {
            return None;
        }
        po(d, mult_op).input(0)
    }

    /// `INSERT( x & #mask, #p, #n )  =>  INSERT( x, #p, #n )` (`absorbAnd`).
    fn absorb_and(&self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, and_op: OpId, insert_op: OpId) -> CoreResult<i32> {
        let cvn = inp(d, and_op, 1)?;
        if !is_const(d, cvn) {
            return Ok(0);
        }
        let val = off_of(d, cvn);
        let mask = InsertExpression::get_lsb_mask(&d.op_context(env), insert_op)?;
        if (mask & val) != mask {
            return Ok(0); // The AND mask must be of the least significant bits that get INSERTed
        }
        let x = inp(d, and_op, 0)?;
        d.op_set_input(env, insert_op, x, 1)?;
        d.destroy_varnode_recursive(&env.view(), outp(d, and_op)?)?;
        Ok(1)
    }

    /// `INSERT( (x << #c) >> #c, #p, #n )  =>  INSERT(x, #p, #n )` and the variant
    /// `INSERT( SUB( x << #c, #0) >> #c, #p, #n )  =>  INSERT(x, #p, #n)` (`absorbRightLeft`).
    fn absorb_right_left(
        &self,
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        next_op: OpId,
        right_op: OpId,
        insert_op: OpId,
    ) -> CoreResult<i32> {
        let left_op = if code(d, next_op) == OpCode::CpuiIntLeft {
            next_op
        } else if code(d, next_op) == OpCode::CpuiSubpiece {
            if off_of(d, inp(d, next_op, 1)?) != 0 {
                return Ok(0);
            }
            let Some(left) = def_of(d, inp(d, next_op, 0)?) else { return Ok(0) };
            if code(d, left) != OpCode::CpuiIntLeft {
                return Ok(0);
            }
            left
        } else {
            return Ok(0);
        };
        let lvn = inp(d, left_op, 1)?;
        if !is_const(d, lvn) {
            return Ok(0);
        }
        let rvn = inp(d, right_op, 1)?;
        if !is_const(d, rvn) {
            return Ok(0);
        }
        let lsa = off_of(d, lvn) as i32;
        let rsa = off_of(d, rvn) as i32;
        if lsa != rsa {
            return Ok(0);
        }
        let bitsize = off_of(d, inp(d, insert_op, 3)?) as i32;
        if bitsize > size_of(d, inp(d, insert_op, 1)?) * 8 - lsa {
            return Ok(0); // Shifts cancel unless bitsize exceeds the number of bits preserved
        }
        let x = inp(d, left_op, 0)?;
        d.op_set_input(env, insert_op, x, 1)?;
        d.destroy_varnode_recursive(&env.view(), outp(d, right_op)?)?;
        Ok(1)
    }

    /// `field = (a * #c + b * #c) >> #n  =>  field = a + b` (`absorbShiftAdd`).
    fn absorb_shift_add(
        &self,
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        right_op: OpId,
        add_op: OpId,
        insert_op: OpId,
    ) -> CoreResult<i32> {
        let sa = off_of(d, inp(d, right_op, 1)?) as i32;
        if sa <= 0 || sa >= 64 {
            return Ok(0);
        }
        let Some(vn0) = Self::left_shift_varnode(d, inp(d, add_op, 0)?, sa) else { return Ok(0) };
        let add_vn1 = inp(d, add_op, 1)?;
        let vn1;
        if is_const(d, add_vn1) {
            let mut add_val = off_of(d, add_vn1);
            add_val >>= sa;
            if (add_val << sa) != off_of(d, add_vn1) {
                return Ok(0);
            }
            vn1 = d.new_constant(env, size_of(d, vn0), add_val)?;
            let ty = vn(d, add_vn1).ty();
            d.highs.set_varnode_type(&mut d.graph.ir.vbank, vn1, ty);
        } else {
            let Some(v) = Self::left_shift_varnode(d, add_vn1, sa) else { return Ok(0) };
            vn1 = v;
        }
        let bitsize = off_of(d, inp(d, insert_op, 3)?) as i32;
        if bitsize > size_of(d, vn0) * 8 - sa {
            return Ok(0); // Check that none of the carry bits make it into the field
        }
        d.op_set_opcode(right_op, OpCode::CpuiIntAdd);
        d.op_set_input(env, right_op, vn0, 0)?;
        d.op_set_input(env, right_op, vn1, 1)?;
        d.destroy_varnode_recursive(&env.view(), outp(d, add_op)?)?;
        Ok(1)
    }

    /// `INSERT( (x & #0xff) + y )  =>  INSERT( x + y )` (`absorbNestedAnd`). The op feeding the
    /// `INSERT` can be any operation where more significant bits of the input do not affect the
    /// less significant bits.
    fn absorb_nested_and(&self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, base_op: OpId, insert_op: OpId) -> CoreResult<i32> {
        if vn(d, outp(d, base_op)?).lone_descend() != Some(insert_op) {
            return Ok(0); // The result is only used by the INSERT
        }
        for slot in 0..2 {
            let v = inp(d, base_op, slot)?;
            let Some(and_op) = def_of(d, v) else { continue };
            if code(d, and_op) != OpCode::CpuiIntAnd {
                continue;
            }
            let cvn = inp(d, and_op, 1)?;
            if !is_const(d, cvn) {
                continue;
            }
            let mask = coveringmask(off_of(d, cvn));
            if mask != off_of(d, cvn) {
                continue;
            }
            if (mask & 1) == 0 {
                continue; // Masking off the least significant bits
            }
            let count = popcount(mask);
            let bitsize = off_of(d, inp(d, insert_op, 3)?) as i32;
            if count < bitsize {
                continue; // The INSERT masks off fewer bits, so the AND still has an effect
            }
            let x = inp(d, and_op, 0)?;
            d.op_set_input(env, base_op, x, slot)?;
            d.destroy_varnode_recursive(&env.view(), outp(d, and_op)?)?;
            return Ok(1);
        }
        Ok(0)
    }
}

impl Rule for RuleInsertAbsorb {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiInsert]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let in_vn = inp(d, op, 1)?;
        let Some(in_op) = def_of(d, in_vn) else { return Ok(0) };
        match code(d, in_op) {
            OpCode::CpuiSubpiece => {
                if off_of(d, inp(d, in_op, 1)?) != 0 {
                    return Ok(0);
                }
                let x = inp(d, in_op, 0)?;
                d.op_set_input(env, op, x, 1)?;
                d.destroy_varnode_recursive(&env.view(), in_vn)?;
                Ok(1)
            }
            OpCode::CpuiIntRight | OpCode::CpuiIntSright => {
                if !is_const(d, inp(d, in_op, 1)?) {
                    return Ok(0);
                }
                let v = inp(d, in_op, 0)?;
                let Some(next_op) = def_of(d, v) else { return Ok(0) };
                match code(d, next_op) {
                    OpCode::CpuiIntAdd => self.absorb_shift_add(d, env, in_op, next_op, op),
                    OpCode::CpuiIntLeft | OpCode::CpuiSubpiece => self.absorb_right_left(d, env, next_op, in_op, op),
                    _ => Ok(0),
                }
            }
            OpCode::CpuiIntAnd => self.absorb_and(d, env, in_op, op),
            OpCode::CpuiIntAdd | OpCode::CpuiIntOr | OpCode::CpuiIntXor | OpCode::CpuiIntMult => {
                self.absorb_nested_and(d, env, in_op, op)
            }
            _ => Ok(0),
        }
    }
}
