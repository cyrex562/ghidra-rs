//! Rules about the bitwise operators `INT_AND`, `INT_OR`, `INT_XOR`, `INT_NEGATE` and their
//! interaction with extensions, `PIECE` and boolean negation.

use crate::decompiler::core::action::{Rule, RuleBase};
use crate::decompiler::core::address::{calc_mask, pcode_left, pcode_right};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{OpId, VarnodeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::util::{build_before, code, def, inp, op_addr, outp, po, size, vn, RuleResult};

simple_rule! {
    /// Simplify `INT_OR` with full mask: `V = W | 0xffff  =>  V = W`
    RuleOrMask, "ormask"
}

impl Rule for RuleOrMask {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntOr]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        let sz = size(data, outp(data, op)?);
        if sz > 8 {
            return Ok(0); // FIXME (C++): uintb should be arbitrary precision
        }
        let constvn = inp(data, op, 1)?;
        if !vn(data, constvn).is_constant() {
            return Ok(0);
        }
        let val = vn(data, constvn).offset();
        let mask = calc_mask(sz);
        if (val & mask) != mask {
            return Ok(0);
        }
        data.op_set_opcode(op, OpCode::CpuiCopy);
        data.op_set_input(env, op, constvn, 0)?;
        data.op_remove_input(&env.view(), op, 1);
        Ok(1)
    }
}

simple_rule! {
    /// Collapse unnecessary `INT_AND`.
    RuleAndMask, "andmask"
}

impl Rule for RuleAndMask {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntAnd]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        let out = outp(data, op)?;
        let sz = size(data, out);
        if sz > 8 {
            return Ok(0); // FIXME (C++): uintb should be arbitrary precision
        }
        let (in0, in1) = (inp(data, op, 0)?, inp(data, op, 1)?);
        let mask1 = vn(data, in0).nz_mask();
        let andmask = if mask1 == 0 { 0 } else { mask1 & vn(data, in1).nz_mask() };

        let v = if andmask == 0 {
            // Result of AND is always zero
            data.new_constant(env, sz, 0)?
        } else if (andmask & vn(data, out).consume()) == 0 {
            data.new_constant(env, sz, 0)?
        } else if andmask == mask1 {
            if !vn(data, in1).is_constant() {
                return Ok(0);
            }
            in0 // Result of AND is equal to input(0)
        } else {
            return Ok(0);
        };
        if !vn(data, v).is_heritage_known() {
            return Ok(0);
        }
        data.op_set_opcode(op, OpCode::CpuiCopy);
        data.op_remove_input(&env.view(), op, 1);
        data.op_set_input(env, op, v, 0)?;
        Ok(1)
    }
}

simple_rule! {
    /// Simplify `OR` with unconsumed input: `V = A | B  =>  V = B  if  nzm(A) & consume(V) == 0`
    RuleOrConsume, "orconsume"
}

impl Rule for RuleOrConsume {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntOr, OpCode::CpuiIntXor]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        let outvn = outp(data, op)?;
        if size(data, outvn) > 8 {
            return Ok(0); // FIXME (C++): uintb should be arbitrary precision
        }
        let consume = vn(data, outvn).consume();
        let (in0, in1) = (inp(data, op, 0)?, inp(data, op, 1)?);
        if (consume & vn(data, in0).nz_mask()) == 0 {
            data.op_remove_input(&env.view(), op, 0);
            data.op_set_opcode(op, OpCode::CpuiCopy);
            return Ok(1);
        } else if (consume & vn(data, in1).nz_mask()) == 0 {
            data.op_remove_input(&env.view(), op, 1);
            data.op_set_opcode(op, OpCode::CpuiCopy);
            return Ok(1);
        }
        Ok(0)
    }
}

simple_rule! {
    /// Collapse unnecessary `INT_OR`: replace `V | c` with `c`, if any bit not set in `c` is also
    /// not set in `V`, i.e. `NZM(V) | c == c`.
    RuleOrCollapse, "orcollapse"
}

impl Rule for RuleOrCollapse {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntOr]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        let sz = size(data, outp(data, op)?);
        let cvn = inp(data, op, 1)?;
        if !vn(data, cvn).is_constant() {
            return Ok(0);
        }
        if sz > 8 {
            return Ok(0); // FIXME (C++): uintb should be arbitrary precision
        }
        let mask = vn(data, inp(data, op, 0)?).nz_mask();
        let val = vn(data, cvn).offset();
        if (mask | val) != val {
            return Ok(0); // first param may turn on other bits
        }
        data.op_set_opcode(op, OpCode::CpuiCopy);
        data.op_remove_input(&env.view(), op, 0);
        Ok(1)
    }
}

simple_rule! {
    /// Collapse constants in logical expressions: `(V & c) & d  =>  V & (c & d)`
    RuleAndOrLump, "andorlump"
}

impl Rule for RuleAndOrLump {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntAnd, OpCode::CpuiIntOr, OpCode::CpuiIntXor]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        let opc = code(data, op);
        let c1 = inp(data, op, 1)?;
        if !vn(data, c1).is_constant() {
            return Ok(0);
        }
        let vn1 = inp(data, op, 0)?;
        if !vn(data, vn1).is_written() {
            return Ok(0);
        }
        let Some(op2) = def(data, vn1) else { return Ok(0) };
        if code(data, op2) != opc {
            return Ok(0); // Must be same op
        }
        let c2 = inp(data, op2, 1)?;
        if !vn(data, c2).is_constant() {
            return Ok(0);
        }
        let basevn = inp(data, op2, 0)?;
        if vn(data, basevn).is_free() {
            return Ok(0);
        }
        let mut val = vn(data, c1).offset();
        let val2 = vn(data, c2).offset();
        match opc {
            OpCode::CpuiIntAnd => val &= val2,
            OpCode::CpuiIntOr => val |= val2,
            OpCode::CpuiIntXor => val ^= val2,
            _ => {}
        }
        data.op_set_input(env, op, basevn, 0)?;
        let c = data.new_constant(env, size(data, basevn), val)?;
        data.op_set_input(env, op, c, 1)?;
        Ok(1)
    }
}

simple_rule! {
    /// Apply `INT_NEGATE` identities: `V & ~V  => #0,  V | ~V  ->  #-1`
    RuleNegateIdentity, "negateidentity"
}

impl Rule for RuleNegateIdentity {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntNegate]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        let v = inp(data, op, 0)?;
        let out_vn = outp(data, op)?;
        let descend: Vec<OpId> = vn(data, out_vn).descend().to_vec();
        for logic_op in descend {
            let opc = code(data, logic_op);
            if opc != OpCode::CpuiIntAnd && opc != OpCode::CpuiIntOr && opc != OpCode::CpuiIntXor {
                continue;
            }
            let Some(slot) = po(data, logic_op).get_slot(out_vn) else { continue };
            if po(data, logic_op).input(1 - slot) != Some(v) {
                continue;
            }
            let value = if opc != OpCode::CpuiIntAnd { calc_mask(size(data, v)) } else { 0 };
            let c = data.new_constant(env, size(data, v), value)?;
            data.op_set_input(env, logic_op, c, 0)?;
            data.op_remove_input(&env.view(), logic_op, 1);
            data.op_set_opcode(logic_op, OpCode::CpuiCopy);
            return Ok(1);
        }
        Ok(0)
    }
}

simple_rule! {
    /// Simplify `INT_AND` when applied to aligned `INT_ADD`: `(V + c) & 0xfff0  =>  V + (c & 0xfff0)`.
    /// If V and W are aligned to a mask, then `((V + c) + W) & 0xfff0   =>   (V + (c & 0xfff0)) + W`
    RuleHighOrderAnd, "highorderand"
}

impl Rule for RuleHighOrderAnd {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntAnd]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        let cvn1 = inp(data, op, 1)?;
        if !vn(data, cvn1).is_constant() {
            return Ok(0);
        }
        let in0 = inp(data, op, 0)?;
        if !vn(data, in0).is_written() {
            return Ok(0);
        }
        let Some(addop) = def(data, in0) else { return Ok(0) };
        if code(data, addop) != OpCode::CpuiIntAdd {
            return Ok(0);
        }
        let mut val = vn(data, cvn1).offset();
        let sz = size(data, cvn1);
        // Check that cvn1 is of the form    11110000
        if (val.wrapping_sub(1) | val) != calc_mask(sz) {
            return Ok(0);
        }
        let cvn2 = inp(data, addop, 1)?;
        if vn(data, cvn2).is_constant() {
            let xalign = inp(data, addop, 0)?;
            if vn(data, xalign).is_free() {
                return Ok(0);
            }
            let mask1 = vn(data, xalign).nz_mask();
            // addop->Input(0) must be unaffected by the AND
            if (mask1 & val) != mask1 {
                return Ok(0);
            }
            data.op_set_opcode(op, OpCode::CpuiIntAdd);
            data.op_set_input(env, op, xalign, 0)?;
            val &= vn(data, cvn2).offset();
            let c = data.new_constant(env, sz, val)?;
            data.op_set_input(env, op, c, 1)?;
            return Ok(1);
        }
        let addout = outp(data, addop)?;
        if vn(data, addout).lone_descend() != Some(op) {
            return Ok(0);
        }
        for i in 0..2 {
            let zerovn = inp(data, addop, i)?;
            let mask2 = vn(data, zerovn).nz_mask();
            if (mask2 & val) != mask2 {
                continue; // zerovn must be unaffected by the AND operation
            }
            let nonzerovn = inp(data, addop, 1 - i)?;
            if !vn(data, nonzerovn).is_written() {
                continue;
            }
            let Some(addop2) = def(data, nonzerovn) else { continue };
            if code(data, addop2) != OpCode::CpuiIntAdd {
                continue;
            }
            if vn(data, nonzerovn).lone_descend() != Some(addop) {
                continue;
            }
            let c2 = inp(data, addop2, 1)?;
            if !vn(data, c2).is_constant() {
                continue;
            }
            let xalign = inp(data, addop2, 0)?;
            let mask2 = vn(data, xalign).nz_mask();
            if (mask2 & val) != mask2 {
                continue;
            }
            val &= vn(data, c2).offset();
            let c = data.new_constant(env, sz, val)?;
            data.op_set_input(env, addop2, c, 1)?;
            // Convert the AND to a COPY
            data.op_remove_input(&env.view(), op, 1);
            data.op_set_opcode(op, OpCode::CpuiCopy);
            return Ok(1);
        }
        Ok(0)
    }
}

simple_rule! {
    /// Distribute `INT_AND` through `INT_OR` if the result is simpler.
    RuleAndDistribute, "anddistribute"
}

impl Rule for RuleAndDistribute {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntAnd]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        let sz = size(data, outp(data, op)?);
        if sz > 8 {
            return Ok(0); // FIXME (C++): uintb should be arbitrary precision
        }
        let fullmask = calc_mask(sz);
        let mut found: Option<(OpId, VarnodeId)> = None; // the OR op and the other input
        for i in 0..2 {
            let othervn = inp(data, op, 1 - i)?;
            if !vn(data, othervn).is_heritage_known() {
                continue;
            }
            let orvn = inp(data, op, i)?;
            let Some(orop) = def(data, orvn) else { continue };
            if code(data, orop) != OpCode::CpuiIntOr {
                continue;
            }
            let (or0, or1) = (inp(data, orop, 0)?, inp(data, orop, 1)?);
            if !vn(data, or0).is_heritage_known() {
                continue;
            }
            if !vn(data, or1).is_heritage_known() {
                continue;
            }
            let othermask = vn(data, othervn).nz_mask();
            if othermask == 0 {
                continue; // This case picked up by andmask
            }
            if othermask == fullmask {
                continue; // Nothing useful from distributing
            }
            let ormask1 = vn(data, or0).nz_mask();
            if (ormask1 & othermask) == 0 {
                found = Some((orop, othervn)); // AND would cancel if distributed
                break;
            }
            let ormask2 = vn(data, or1).nz_mask();
            if (ormask2 & othermask) == 0 {
                found = Some((orop, othervn)); // AND would cancel if distributed
                break;
            }
            if vn(data, othervn).is_constant() {
                if (ormask1 & othermask) == ormask1 {
                    found = Some((orop, othervn)); // AND is trivial if distributed
                    break;
                }
                if (ormask2 & othermask) == ormask2 {
                    found = Some((orop, othervn));
                    break;
                }
            }
        }
        let Some((orop, othervn)) = found else { return Ok(0) };
        // Do distribution
        let (or0, or1) = (inp(data, orop, 0)?, inp(data, orop, 1)?);
        let (_, newvn1) = build_before(data, env, op, OpCode::CpuiIntAnd, sz, &[or0, othervn])?; // To first input of original OR
        let (_, newvn2) = build_before(data, env, op, OpCode::CpuiIntAnd, sz, &[or1, othervn])?; // To second input of original OR
        data.op_set_input(env, op, newvn1, 0)?; // new OR's inputs are outputs of new ANDs
        data.op_set_input(env, op, newvn2, 1)?;
        data.op_set_opcode(op, OpCode::CpuiIntOr);
        Ok(1)
    }
}

simple_rule! {
    /// Commute `INT_AND` with `INT_LEFT` and `INT_RIGHT`: `(V << W) & d  =>  (V & (W >> c)) << c`.
    /// This makes sense if W is constant and there is no other use of `(V << W)`; if W is not
    /// constant, only if the `INT_AND` is likely to cancel with a specific `INT_OR` or `PIECE`.
    RuleAndCommute, "andcommute"
}

impl Rule for RuleAndCommute {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntAnd]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        let sz = size(data, outp(data, op)?);
        if sz > 8 {
            return Ok(0); // FIXME (C++): uintb should be arbitrary precision
        }
        let fullmask = calc_mask(sz);
        // (opcode of the shift, the shift's input 0, the other input, the shift amount varnode)
        let mut found: Option<(OpCode, VarnodeId, VarnodeId, VarnodeId)> = None;
        for i in 0..2 {
            let shiftvn = inp(data, op, i)?;
            let Some(shiftop) = def(data, shiftvn) else { continue };
            let opc = code(data, shiftop);
            if opc != OpCode::CpuiIntLeft && opc != OpCode::CpuiIntRight {
                continue;
            }
            let savn = inp(data, shiftop, 1)?;
            if !vn(data, savn).is_constant() {
                continue;
            }
            let sa = vn(data, savn).offset() as i32;
            let othervn = inp(data, op, 1 - i)?;
            if !vn(data, othervn).is_heritage_known() {
                continue;
            }
            let mut othermask = vn(data, othervn).nz_mask();
            // Check if AND is only zeroing bits which are already zeroed by the shift, in
            // which case andmask takes care of it
            if opc == OpCode::CpuiIntRight {
                if pcode_right(fullmask, sa) == othermask {
                    continue;
                }
                othermask = pcode_left(othermask, sa); // Calc mask as it will be after commute
            } else {
                // The C++ writes `((fullmask<<sa)&&fullmask)==othermask`: a logical AND, so the
                // left side is 0 or 1. Kept.
                let logical = u64::from(pcode_left(fullmask, sa) != 0 && fullmask != 0);
                if logical == othermask {
                    continue;
                }
                othermask = pcode_right(othermask, sa); // Calc mask as it will be after commute
            }
            if othermask == 0 {
                continue; // Handled by andmask
            }
            if othermask == fullmask {
                continue;
            }
            let orvn = inp(data, shiftop, 0)?;
            if opc == OpCode::CpuiIntLeft && vn(data, othervn).is_constant() {
                //  (v & #c) << #sa     if preferred to (v << #sa) & #(c << sa)
                // because the mask is right/least justified, so it makes sense as a normalization
                // NOTE: if the shift is right(>>) then performing the AND first does NOT give a justified mask
                // NOTE: if we don't check that AND is masking with a constant, RuleAndCommute causes an infinite
                //       sequence of transforms
                if vn(data, shiftvn).lone_descend() == Some(op) {
                    found = Some((opc, orvn, othervn, savn)); // If there is no other use of shift, always do the commute
                    break;
                }
            }
            if !vn(data, orvn).is_written() {
                continue;
            }
            let Some(orop) = def(data, orvn) else { continue };
            if code(data, orop) == OpCode::CpuiIntOr {
                let ormask1 = vn(data, inp(data, orop, 0)?).nz_mask();
                if (ormask1 & othermask) == 0 {
                    found = Some((opc, orvn, othervn, savn));
                    break;
                }
                let ormask2 = vn(data, inp(data, orop, 1)?).nz_mask();
                if (ormask2 & othermask) == 0 {
                    found = Some((opc, orvn, othervn, savn));
                    break;
                }
                if vn(data, othervn).is_constant() {
                    if (ormask1 & othermask) == ormask1 || (ormask2 & othermask) == ormask2 {
                        found = Some((opc, orvn, othervn, savn));
                        break;
                    }
                }
            } else if code(data, orop) == OpCode::CpuiPiece {
                let ormask1 = vn(data, inp(data, orop, 1)?).nz_mask(); // Low part of piece
                if (ormask1 & othermask) == 0 {
                    found = Some((opc, orvn, othervn, savn));
                    break;
                }
                let mut ormask2 = vn(data, inp(data, orop, 0)?).nz_mask(); // High part
                ormask2 = pcode_left(ormask2, size(data, inp(data, orop, 1)?) * 8);
                if (ormask2 & othermask) == 0 {
                    found = Some((opc, orvn, othervn, savn));
                    break;
                }
            } else {
                continue;
            }
        }
        let Some((opc, orvn, othervn, savn)) = found else { return Ok(0) };
        // Do the commute
        let flipped = if opc == OpCode::CpuiIntLeft { OpCode::CpuiIntRight } else { OpCode::CpuiIntLeft };
        let (_, newvn1) = build_before(data, env, op, flipped, sz, &[othervn, savn])?;
        let (_, newvn2) = build_before(data, env, op, OpCode::CpuiIntAnd, sz, &[orvn, newvn1])?;
        data.op_set_input(env, op, newvn2, 0)?;
        data.op_set_input(env, op, savn, 1)?;
        data.op_set_opcode(op, opc);
        Ok(1)
    }
}

simple_rule! {
    /// Convert `PIECE` to `INT_ZEXT` where appropriate: `V & concat(W,X)  =>  zext(X)`. Conversion
    /// to `INT_ZEXT` works if we know the upper part of the result is zero. Similarly if the lower
    /// part is zero: `V & concat(W,X)  =>  V & concat(#0,X)`
    RuleAndPiece, "andpiece"
}

impl Rule for RuleAndPiece {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntAnd]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        let sz = size(data, outp(data, op)?);
        // (slot of the PIECE, the replacement op-code, the high part, the low part)
        let mut found: Option<(usize, OpCode, VarnodeId, VarnodeId)> = None;
        for i in 0..2 {
            let piecevn = inp(data, op, i)?;
            if !vn(data, piecevn).is_written() {
                continue;
            }
            let Some(pieceop) = def(data, piecevn) else { continue };
            if code(data, pieceop) != OpCode::CpuiPiece {
                continue;
            }
            let othervn = inp(data, op, 1 - i)?;
            let othermask = vn(data, othervn).nz_mask();
            if othermask == calc_mask(sz) {
                continue;
            }
            if othermask == 0 {
                continue; // Handled by andmask
            }
            let highvn = inp(data, pieceop, 0)?;
            if !vn(data, highvn).is_heritage_known() {
                continue;
            }
            let lowvn = inp(data, pieceop, 1)?;
            if !vn(data, lowvn).is_heritage_known() {
                continue;
            }
            let maskhigh = vn(data, highvn).nz_mask();
            let masklow = vn(data, lowvn).nz_mask();
            if (maskhigh & pcode_right(othermask, size(data, lowvn) * 8)) == 0 {
                if maskhigh == 0 && vn(data, highvn).is_constant() {
                    continue; // Handled by piece2zext
                }
                found = Some((i, OpCode::CpuiIntZext, highvn, lowvn));
                break;
            } else if (masklow & othermask) == 0 {
                if vn(data, lowvn).is_constant() {
                    continue; // Nothing to do
                }
                found = Some((i, OpCode::CpuiPiece, highvn, lowvn));
                break;
            }
        }
        let Some((i, opc, highvn, lowvn)) = found else { return Ok(0) };
        let pc = op_addr(data, op);
        let newop;
        if opc == OpCode::CpuiIntZext {
            // Change PIECE(a,b) to ZEXT(b)
            newop = data.new_op(1, pc);
            data.op_set_opcode(newop, opc);
            data.op_set_input(env, newop, lowvn, 0)?;
        } else {
            // Change PIECE(a,b) to PIECE(a,#0)
            let newvn2 = data.new_constant(env, size(data, lowvn), 0)?;
            newop = data.new_op(2, pc);
            data.op_set_opcode(newop, opc);
            data.op_set_input(env, newop, highvn, 0)?;
            data.op_set_input(env, newop, newvn2, 1)?;
        }
        let newvn = data.new_unique_out(env, sz, newop)?;
        data.op_insert_before(newop, op)?;
        data.op_set_input(env, op, newvn, i)?;
        Ok(1)
    }
}

simple_rule! {
    /// Convert `INT_AND` to `INT_ZEXT` where appropriate: `sext(X) & 0xffff  =>  zext(X)`.
    /// Similarly `concat(Y,X) & 0xffff  =>  zext(X)`
    RuleAndZext, "andzext"
}

impl Rule for RuleAndZext {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntAnd]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        let cvn1 = inp(data, op, 1)?;
        if !vn(data, cvn1).is_constant() {
            return Ok(0);
        }
        let in0 = inp(data, op, 0)?;
        if !vn(data, in0).is_written() {
            return Ok(0);
        }
        let Some(otherop) = def(data, in0) else { return Ok(0) };
        let rootvn = match code(data, otherop) {
            OpCode::CpuiIntSext => inp(data, otherop, 0)?,
            OpCode::CpuiPiece => inp(data, otherop, 1)?,
            _ => return Ok(0),
        };
        let mask = calc_mask(size(data, rootvn));
        if mask != vn(data, cvn1).offset() {
            return Ok(0);
        }
        if vn(data, rootvn).is_free() {
            return Ok(0);
        }
        if size(data, rootvn) > 8 {
            return Ok(0); // FIXME (C++): Should be arbitrary precision
        }
        data.op_set_opcode(op, OpCode::CpuiIntZext);
        data.op_remove_input(&env.view(), op, 1);
        data.op_set_input(env, op, rootvn, 0)?;
        Ok(1)
    }
}

simple_rule! {
    /// Simplify `INT_ZEXT` and `SUBPIECE` in masked comparison: `zext(V) & c == 0  =>  V & (c & mask) == 0`.
    /// Similarly: `sub(V,c) & d == 0  =>  V & (d & mask) == 0`
    RuleAndCompare, "andcompare"
}

impl Rule for RuleAndCompare {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntEqual, OpCode::CpuiIntNotequal]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        let c = inp(data, op, 1)?;
        if !vn(data, c).is_constant() {
            return Ok(0);
        }
        if vn(data, c).offset() != 0 {
            return Ok(0);
        }
        let andvn = inp(data, op, 0)?;
        if !vn(data, andvn).is_written() {
            return Ok(0);
        }
        let Some(andop) = def(data, andvn) else { return Ok(0) };
        if code(data, andop) != OpCode::CpuiIntAnd {
            return Ok(0);
        }
        let and_c = inp(data, andop, 1)?;
        if !vn(data, and_c).is_constant() {
            return Ok(0);
        }
        let subvn = inp(data, andop, 0)?;
        if !vn(data, subvn).is_written() {
            return Ok(0);
        }
        let Some(subop) = def(data, subvn) else { return Ok(0) };
        let (basevn, baseconst, andconst);
        match code(data, subop) {
            OpCode::CpuiSubpiece => {
                basevn = inp(data, subop, 0)?;
                if size(data, basevn) > 8 {
                    return Ok(0);
                }
                baseconst = vn(data, and_c).offset();
                let sa = vn(data, inp(data, subop, 1)?).offset().wrapping_mul(8);
                andconst = if sa >= 64 { 0 } else { baseconst << sa };
            }
            OpCode::CpuiIntZext => {
                basevn = inp(data, subop, 0)?;
                baseconst = vn(data, and_c).offset();
                andconst = baseconst & calc_mask(size(data, basevn));
            }
            _ => return Ok(0),
        }
        if baseconst == calc_mask(size(data, andvn)) {
            return Ok(0); // Degenerate AND
        }
        if vn(data, basevn).is_free() {
            return Ok(0);
        }
        let bsz = size(data, basevn);
        let constvn = data.new_constant(env, bsz, andconst)?;
        if baseconst == andconst {
            // If no effective change in constant (except varnode size)
            data.copy_symbol(env, constvn, and_c)?; // Keep any old symbol
        }
        // New version of and with bigger inputs
        let pc = op_addr(data, andop);
        let newop = data.new_op(2, pc);
        data.op_set_opcode(newop, OpCode::CpuiIntAnd);
        let newout = data.new_unique_out(env, bsz, newop)?;
        data.op_set_input(env, newop, basevn, 0)?;
        data.op_set_input(env, newop, constvn, 1)?;
        data.op_insert_before(newop, andop)?;

        data.op_set_input(env, op, newout, 0)?;
        let zero = data.new_constant(env, bsz, 0)?;
        data.op_set_input(env, op, zero, 1)?;
        Ok(1)
    }
}

simple_rule! {
    /// Undo distributed operations through `INT_AND`, `INT_OR`, and `INT_XOR`:
    /// `zext(V) & zext(W)  =>  zext( V & W )`, `(V >> X) | (W >> X)  =>  (V | W) >> X`.
    /// Works with `INT_ZEXT`, `INT_SEXT`, `INT_LEFT`, `INT_RIGHT`, and `INT_SRIGHT`.
    RuleBitUndistribute, "bitundistribute"
}

impl Rule for RuleBitUndistribute {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntAnd, OpCode::CpuiIntOr, OpCode::CpuiIntXor]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        let vn1 = inp(data, op, 0)?;
        let vn2 = inp(data, op, 1)?;
        if !vn(data, vn1).is_written() || !vn(data, vn2).is_written() {
            return Ok(0);
        }
        let (Some(def1), Some(def2)) = (def(data, vn1), def(data, vn2)) else { return Ok(0) };
        let opc = code(data, def1);
        if code(data, def2) != opc {
            return Ok(0);
        }
        let (in1, in2);
        match opc {
            OpCode::CpuiIntZext | OpCode::CpuiIntSext => {
                // Test for full equality of extension operation
                in1 = inp(data, def1, 0)?;
                if vn(data, in1).is_free() {
                    return Ok(0);
                }
                in2 = inp(data, def2, 0)?;
                if vn(data, in2).is_free() {
                    return Ok(0);
                }
                if size(data, in1) != size(data, in2) {
                    return Ok(0);
                }
                data.op_remove_input(&env.view(), op, 1);
            }
            OpCode::CpuiIntLeft | OpCode::CpuiIntRight | OpCode::CpuiIntSright => {
                // Test for full equality of shift operation
                let s1 = inp(data, def1, 1)?;
                let s2 = inp(data, def2, 1)?;
                let vnextra;
                if vn(data, s1).is_constant() && vn(data, s2).is_constant() {
                    if vn(data, s1).offset() != vn(data, s2).offset() {
                        return Ok(0);
                    }
                    vnextra = data.new_constant(env, size(data, s1), vn(data, s1).offset())?;
                } else if s1 != s2 {
                    return Ok(0);
                } else {
                    if vn(data, s1).is_free() {
                        return Ok(0);
                    }
                    vnextra = s1;
                }
                in1 = inp(data, def1, 0)?;
                if vn(data, in1).is_free() {
                    return Ok(0);
                }
                in2 = inp(data, def2, 0)?;
                if vn(data, in2).is_free() {
                    return Ok(0);
                }
                data.op_set_input(env, op, vnextra, 1)?;
            }
            _ => return Ok(0),
        }
        let pc = op_addr(data, op);
        let newext = data.new_op(2, pc);
        let smalllogic = data.new_unique_out(env, size(data, in1), newext)?;
        data.op_set_input(env, newext, in1, 0)?;
        data.op_set_input(env, newext, in2, 1)?;
        let logic = code(data, op);
        data.op_set_opcode(newext, logic);

        data.op_set_opcode(op, opc);
        data.op_set_input(env, op, smalllogic, 0)?;
        data.op_insert_before(newext, op)?;
        Ok(1)
    }
}

simple_rule! {
    /// Distribute `BOOL_NEGATE`: `!(V && W)  =>  !V || !W`
    RuleNotDistribute, "notdistribute"
}

impl Rule for RuleNotDistribute {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiBoolNegate]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        let in0 = inp(data, op, 0)?;
        let Some(compop) = def(data, in0) else { return Ok(0) };
        let opc = match code(data, compop) {
            OpCode::CpuiBoolAnd => OpCode::CpuiBoolOr,
            OpCode::CpuiBoolOr => OpCode::CpuiBoolAnd,
            _ => return Ok(0),
        };
        let (c0, c1) = (inp(data, compop, 0)?, inp(data, compop, 1)?);
        let (_, newout1) = build_before(data, env, op, OpCode::CpuiBoolNegate, 1, &[c0])?;
        let (_, newout2) = build_before(data, env, op, OpCode::CpuiBoolNegate, 1, &[c1])?;
        data.op_set_opcode(op, opc);
        data.op_set_input(env, op, newout1, 0)?;
        data.op_insert_input(env, op, newout2, 1)?;
        Ok(1)
    }
}
