//! Rules about shifts: `INT_LEFT`, `INT_RIGHT`, `INT_SRIGHT` (and `INT_MULT` / `INT_DIV` by a
//! power of two, which the C++ treats as shifts).

use crate::decompiler::core::action::{Rule, RuleBase};
use crate::decompiler::core::address::{calc_mask, leastsigbit_set, pcode_left, pcode_right};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::OpId;
use crate::decompiler::opcodes::op_code::OpCode;

use super::util::{code, def, inp, op_addr, outp, po, size, vn, RuleResult};

simple_rule! {
    /// Shifting away all non-zero bits of one side of a logical/arithmetic op:
    /// `( V & 0xf000 ) << 4   =>   #0 << 4`, `( V + 0xf000 ) << 4   =>    V << 4`
    RuleShiftBitops, "shiftbitops"
}

impl Rule for RuleShiftBitops {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntLeft, OpCode::CpuiIntRight, OpCode::CpuiSubpiece, OpCode::CpuiIntMult]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        let constvn = inp(data, op, 1)?;
        if !vn(data, constvn).is_constant() {
            return Ok(0); // Must be a constant shift
        }
        let v = inp(data, op, 0)?;
        if !vn(data, v).is_written() {
            return Ok(0);
        }
        if size(data, v) > 8 {
            return Ok(0); // FIXME (C++): Can't exceed uintb precision
        }
        let off = vn(data, constvn).offset();
        let (sa, leftshift) = match code(data, op) {
            OpCode::CpuiIntLeft => (off as i32, true),
            OpCode::CpuiIntRight => (off as i32, false),
            OpCode::CpuiSubpiece => ((off as i32).wrapping_mul(8), false),
            OpCode::CpuiIntMult => {
                let sa = leastsigbit_set(off);
                if sa == -1 {
                    return Ok(0);
                }
                (sa, true)
            }
            _ => return Ok(0), // Never reaches here
        };
        let Some(bitop) = def(data, v) else { return Ok(0) };
        match code(data, bitop) {
            OpCode::CpuiIntAnd | OpCode::CpuiIntOr | OpCode::CpuiIntXor => {}
            OpCode::CpuiIntMult | OpCode::CpuiIntAdd => {
                if !leftshift {
                    return Ok(0);
                }
            }
            _ => return Ok(0),
        }
        let outsize = size(data, outp(data, op)?);
        let n = po(data, bitop).num_input();
        let mut i = 0;
        while i < n {
            let mut nzm = vn(data, inp(data, bitop, i)?).nz_mask();
            let mask = calc_mask(outsize);
            nzm = if leftshift { pcode_left(nzm, sa) } else { pcode_right(nzm, sa) };
            if (nzm & mask) == 0 {
                break;
            }
            i += 1;
        }
        if i == n {
            return Ok(0);
        }
        match code(data, bitop) {
            OpCode::CpuiIntMult | OpCode::CpuiIntAnd => {
                let z = data.new_constant(env, size(data, v), 0)?;
                data.op_set_input(env, op, z, 0)?; // Result will be zero
            }
            OpCode::CpuiIntAdd | OpCode::CpuiIntXor | OpCode::CpuiIntOr => {
                let other = inp(data, bitop, 1 - i)?;
                if !vn(data, other).is_heritage_known() {
                    return Ok(0);
                }
                data.op_set_input(env, op, other, 0)?;
            }
            _ => {}
        }
        Ok(1)
    }
}

simple_rule! {
    /// Simplify `INT_RIGHT` and `INT_SRIGHT` ops where an `INT_AND` mask becomes unnecessary:
    /// `( V & 0xf000 ) >> 24   =>   V >> 24`, `( V & 0xf000 ) s>> 24  =>   V s>> 24`
    RuleRightShiftAnd, "rightshiftand"
}

impl Rule for RuleRightShiftAnd {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntRight, OpCode::CpuiIntSright]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        let const_vn = inp(data, op, 1)?;
        if !vn(data, const_vn).is_constant() {
            return Ok(0);
        }
        let in_vn = inp(data, op, 0)?;
        if !vn(data, in_vn).is_written() {
            return Ok(0);
        }
        let Some(and_op) = def(data, in_vn) else { return Ok(0) };
        if code(data, and_op) != OpCode::CpuiIntAnd {
            return Ok(0);
        }
        let mask_vn = inp(data, and_op, 1)?;
        if !vn(data, mask_vn).is_constant() {
            return Ok(0);
        }
        let sa = vn(data, const_vn).offset() as i32;
        let mask = pcode_right(vn(data, mask_vn).offset(), sa);
        let root_vn = inp(data, and_op, 0)?;
        let full = pcode_right(calc_mask(size(data, root_vn)), sa);
        if full != mask {
            return Ok(0);
        }
        if vn(data, root_vn).is_free() {
            return Ok(0);
        }
        data.op_set_input(env, op, root_vn, 0)?; // Bypass the INT_AND
        Ok(1)
    }
}

simple_rule! {
    /// Simplify chained shifts `INT_LEFT` and `INT_RIGHT`. `INT_MULT` is considered a shift if it
    /// multiplies by a constant power of 2. The shifts can combine or cancel; combined shifts may
    /// zero out the result: `(V << c) << d  =>  V << (c+d)`, `(V << c) >> c  =>  V & 0xff`,
    /// `(V << c) >> d  =>  (V & 0xffff) << (c - d)`
    RuleDoubleShift, "doubleshift"
}

impl Rule for RuleDoubleShift {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntLeft, OpCode::CpuiIntRight, OpCode::CpuiIntMult]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        let c1 = inp(data, op, 1)?;
        if !vn(data, c1).is_constant() {
            return Ok(0);
        }
        let secvn = inp(data, op, 0)?;
        if !vn(data, secvn).is_written() {
            return Ok(0);
        }
        let Some(secop) = def(data, secvn) else { return Ok(0) };
        let mut opc2 = code(data, secop);
        if opc2 != OpCode::CpuiIntLeft && opc2 != OpCode::CpuiIntRight && opc2 != OpCode::CpuiIntMult {
            return Ok(0);
        }
        let c2 = inp(data, secop, 1)?;
        if !vn(data, c2).is_constant() {
            return Ok(0);
        }
        let mut opc1 = code(data, op);
        let sz = size(data, secvn);
        let sec_in0 = inp(data, secop, 0)?;
        if !vn(data, sec_in0).is_heritage_known() {
            return Ok(0);
        }

        let sa1: i32;
        if opc1 == OpCode::CpuiIntMult {
            let val = vn(data, c1).offset();
            sa1 = leastsigbit_set(val);
            if pcode_right(val, sa1) != 1 {
                return Ok(0); // Not multiplying by a power of 2
            }
            opc1 = OpCode::CpuiIntLeft;
        } else {
            sa1 = vn(data, c1).offset() as i32;
        }
        let sa2: i32;
        if opc2 == OpCode::CpuiIntMult {
            let val = vn(data, c2).offset();
            sa2 = leastsigbit_set(val);
            if pcode_right(val, sa2) != 1 {
                return Ok(0); // Not multiplying by a power of 2
            }
            opc2 = OpCode::CpuiIntLeft;
        } else {
            sa2 = vn(data, c2).offset() as i32;
        }
        if opc1 == opc2 {
            // Shifts in the same direction
            if sa1.wrapping_add(sa2) < 8 * sz {
                let newvn = data.new_constant(env, 4, sa1.wrapping_add(sa2) as u32 as u64)?;
                data.op_set_opcode(op, opc1);
                data.op_set_input(env, op, sec_in0, 0)?;
                data.op_set_input(env, op, newvn, 1)?;
            } else {
                let newvn = data.new_constant(env, sz, 0)?;
                data.op_set_opcode(op, OpCode::CpuiCopy);
                data.op_set_input(env, op, newvn, 0)?;
                data.op_remove_input(&env.view(), op, 1);
            }
        } else {
            // Shifts in opposite directions
            if sz > 8 {
                return Ok(0); // FIXME (C++): precision
            }
            let mut mask = calc_mask(sz);
            let mut diffsa: i32; // Bits (to the left) after cancellation
            if opc1 == OpCode::CpuiIntLeft {
                // The INT_LEFT is highly likely to be a multiply
                if vn(data, secvn).lone_descend().is_none() {
                    return Ok(0);
                }
                mask = pcode_left(mask, sa2) & mask; // Most significant bits remain after initial INT_RIGHT
                diffsa = sa1.wrapping_sub(sa2);
                if diffsa != 0 {
                    // Don't collapse unless shift amounts are identical
                    return Ok(0);
                }
            } else {
                mask = pcode_right(mask, sa2) & mask; // Least significant bits remain after initial INT_LEFT
                diffsa = sa2.wrapping_sub(sa1);
            }
            if diffsa == 0 {
                // Opposite shifts exactly cancel
                let newvn = data.new_constant(env, sz, mask)?;
                data.op_set_opcode(op, OpCode::CpuiIntAnd);
                data.op_set_input(env, op, sec_in0, 0)?;
                data.op_set_input(env, op, newvn, 1)?;
            } else {
                // Shifts only partly cancel
                let pc = op_addr(data, op);
                let new_and = data.new_op(2, pc);
                data.op_set_opcode(new_and, OpCode::CpuiIntAnd);
                data.op_set_input(env, new_and, sec_in0, 0)?;
                let m = data.new_constant(env, sz, mask)?;
                data.op_set_input(env, new_and, m, 1)?;
                let new_out = data.new_unique_out(env, sz, new_and)?;
                data.op_insert_before(new_and, op)?;
                let mut finalopc = OpCode::CpuiIntLeft;
                if diffsa < 0 {
                    finalopc = OpCode::CpuiIntRight;
                    diffsa = -diffsa;
                }
                data.op_set_opcode(op, finalopc);
                data.op_set_input(env, op, new_out, 0)?;
                let d = data.new_constant(env, 4, diffsa as u32 as u64)?;
                data.op_set_input(env, op, d, 1)?;
            }
        }
        Ok(1)
    }
}

simple_rule! {
    /// Simplify two sequential `INT_SRIGHT`: `(x s>> c) s>> d   =>  x s>> saturate(c + d)`.
    /// Division optimization in particular can produce a sequence of signed right shifts whose
    /// amounts add up to the point where the sign bit has saturated the entire result.
    RuleDoubleArithShift, "doublearithshift"
}

impl Rule for RuleDoubleArithShift {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntSright]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        let const_d = inp(data, op, 1)?;
        if !vn(data, const_d).is_constant() {
            return Ok(0);
        }
        let shiftin = inp(data, op, 0)?;
        if !vn(data, shiftin).is_written() {
            return Ok(0);
        }
        let Some(shift2op) = def(data, shiftin) else { return Ok(0) };
        if code(data, shift2op) != OpCode::CpuiIntSright {
            return Ok(0);
        }
        let const_c = inp(data, shift2op, 1)?;
        if !vn(data, const_c).is_constant() {
            return Ok(0);
        }
        let in_vn = inp(data, shift2op, 0)?;
        if vn(data, in_vn).is_free() {
            return Ok(0);
        }
        let max = size(data, outp(data, op)?) * 8 - 1; // This is maximum possible shift.
        let mut sa = (vn(data, const_c).offset() as i32).wrapping_add(vn(data, const_d).offset() as i32);
        if sa <= 0 {
            return Ok(0); // Something is wrong
        }
        if sa > max {
            sa = max; // Shift amount has saturated
        }
        data.op_set_input(env, op, in_vn, 0)?;
        let c = data.new_constant(env, 4, sa as u32 as u64)?;
        data.op_set_input(env, op, c, 1)?;
        Ok(1)
    }
}

simple_rule! {
    /// Simplify `INT_RIGHT` canceling `PIECE`: `concat(V,W) >> c  =>  zext(V)`. Right shifts
    /// (signed and unsigned) can throw away the least significant part of a concatenation. The
    /// result is a (sign or zero) extension of the most significant part, which may still need to
    /// be shifted depending on the original shift amount.
    RuleConcatShift, "concatshift"
}

impl Rule for RuleConcatShift {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntRight, OpCode::CpuiIntSright]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        let c = inp(data, op, 1)?;
        if !vn(data, c).is_constant() {
            return Ok(0);
        }
        let shiftin = inp(data, op, 0)?;
        if !vn(data, shiftin).is_written() {
            return Ok(0);
        }
        let Some(concat) = def(data, shiftin) else { return Ok(0) };
        if code(data, concat) != OpCode::CpuiPiece {
            return Ok(0);
        }
        let mut sa = vn(data, c).offset() as i32;
        let leastsize = size(data, inp(data, concat, 1)?) * 8;
        if sa < leastsize {
            return Ok(0); // Does shift throw away least sig part
        }
        let mainin = inp(data, concat, 0)?;
        if vn(data, mainin).is_free() {
            return Ok(0);
        }
        sa -= leastsize;
        let extcode = if code(data, op) == OpCode::CpuiIntRight { OpCode::CpuiIntZext } else { OpCode::CpuiIntSext };
        if sa == 0 {
            // Exact cancelation
            data.op_remove_input(&env.view(), op, 1); // Remove thrown away least
            data.op_set_opcode(op, extcode); // Change to extension
            data.op_set_input(env, op, mainin, 0)?;
        } else {
            // Create a new extension op
            let pc = op_addr(data, op);
            let extop = data.new_op(1, pc);
            data.op_set_opcode(extop, extcode);
            let newvn = data.new_unique_out(env, size(data, shiftin), extop)?;
            data.op_set_input(env, extop, mainin, 0)?;

            // Adjust the shift amount
            data.op_set_input(env, op, newvn, 0)?;
            let csz = size(data, c);
            let nc = data.new_constant(env, csz, sa as u32 as u64)?;
            data.op_set_input(env, op, nc, 1)?;
            data.op_insert_before(extop, op)?;
        }
        Ok(1)
    }
}

simple_rule! {
    /// Transform canceling `INT_RIGHT` or `INT_SRIGHT` of `INT_LEFT`. This works for both signed
    /// and unsigned right shifts. The shift amount must be a multiple of 8.
    /// `(V << c) s>> c  =>  sext( sub(V, #0) )`
    RuleLeftRight, "leftright"
}

impl Rule for RuleLeftRight {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntRight, OpCode::CpuiIntSright]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        let c = inp(data, op, 1)?;
        if !vn(data, c).is_constant() {
            return Ok(0);
        }
        let shiftin = inp(data, op, 0)?;
        if !vn(data, shiftin).is_written() {
            return Ok(0);
        }
        let Some(leftshift) = def(data, shiftin) else { return Ok(0) };
        if code(data, leftshift) != OpCode::CpuiIntLeft {
            return Ok(0);
        }
        let lc = inp(data, leftshift, 1)?;
        if !vn(data, lc).is_constant() {
            return Ok(0);
        }
        let sa = vn(data, c).offset();
        if vn(data, lc).offset() != sa {
            return Ok(0); // Left shift must be by same amount
        }
        if (sa & 7) != 0 {
            return Ok(0); // Must be multiple of 8
        }
        let isa = (sa >> 3) as i32;
        let tsz = size(data, shiftin) - isa;
        if tsz != 1 && tsz != 2 && tsz != 4 && tsz != 8 {
            return Ok(0);
        }
        if vn(data, shiftin).lone_descend() != Some(op) {
            return Ok(0);
        }
        let mut addr = vn(data, shiftin).addr();
        if addr.is_big_endian(env.arch.spaces()) {
            addr = addr.add(env.arch.spaces(), i64::from(isa));
        }
        data.op_unset_input(&env.view(), op, 0);
        data.op_unset_output(leftshift);
        addr.renormalize(env.arch.spaces_mut(), tsz)?;
        let newvn = data.new_varnode_out(env, tsz, &addr, leftshift)?;
        data.op_set_opcode(leftshift, OpCode::CpuiSubpiece);
        let lcsz = size(data, lc);
        let zero = data.new_constant(env, lcsz, 0)?;
        data.op_set_input(env, leftshift, zero, 1)?;
        data.op_set_input(env, op, newvn, 0)?;
        data.op_remove_input(&env.view(), op, 1); // Remove the right-shift constant
        let ext = if code(data, op) == OpCode::CpuiIntSright { OpCode::CpuiIntSext } else { OpCode::CpuiIntZext };
        data.op_set_opcode(op, ext);
        Ok(1)
    }
}

simple_rule! {
    /// Transform shifts in comparisons: `V >> c == d  =>  V == (d << c)`. Similarly:
    /// `V << c == d  =>  V & mask == (d >> c)`. Works on both `INT_EQUAL` and `INT_NOTEQUAL`.
    RuleShiftCompare, "shiftcompare"
}

impl Rule for RuleShiftCompare {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntEqual, OpCode::CpuiIntNotequal]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        let shiftvn = inp(data, op, 0)?;
        let constvn = inp(data, op, 1)?;
        if !vn(data, constvn).is_constant() {
            return Ok(0);
        }
        if !vn(data, shiftvn).is_written() {
            return Ok(0);
        }
        let Some(shiftop) = def(data, shiftvn) else { return Ok(0) };
        let isleft;
        let mut sa: i32;
        match code(data, shiftop) {
            OpCode::CpuiIntLeft => {
                isleft = true;
                let savn = inp(data, shiftop, 1)?;
                if !vn(data, savn).is_constant() {
                    return Ok(0);
                }
                sa = vn(data, savn).offset() as i32;
            }
            OpCode::CpuiIntRight => {
                isleft = false;
                let savn = inp(data, shiftop, 1)?;
                if !vn(data, savn).is_constant() {
                    return Ok(0);
                }
                sa = vn(data, savn).offset() as i32;
                // There are definitely some situations where you don't want this rule to apply, like jump
                // table analysis where the switch variable is a bit field.
                // When shifting to the right, this is a likely shift out of a bitfield, which we would want to keep
                // We only apply when we know we will eliminate a variable
                if vn(data, shiftvn).lone_descend() != Some(op) {
                    return Ok(0);
                }
            }
            OpCode::CpuiIntMult => {
                isleft = true;
                let savn = inp(data, shiftop, 1)?;
                if !vn(data, savn).is_constant() {
                    return Ok(0);
                }
                let val = vn(data, savn).offset();
                sa = leastsigbit_set(val);
                if pcode_right(val, sa) != 1 {
                    return Ok(0); // Not multiplying by a power of 2
                }
            }
            OpCode::CpuiIntDiv => {
                isleft = false;
                let savn = inp(data, shiftop, 1)?;
                if !vn(data, savn).is_constant() {
                    return Ok(0);
                }
                let val = vn(data, savn).offset();
                sa = leastsigbit_set(val);
                if pcode_right(val, sa) != 1 {
                    return Ok(0); // Not dividing by a power of 2
                }
                if vn(data, shiftvn).lone_descend() != Some(op) {
                    return Ok(0);
                }
            }
            _ => return Ok(0),
        }

        if sa == 0 {
            return Ok(0);
        }
        let mainvn = inp(data, shiftop, 0)?;
        if vn(data, mainvn).is_free() {
            return Ok(0);
        }
        if size(data, mainvn) > 8 {
            return Ok(0); // FIXME (C++): uintb should be arbitrary precision
        }
        let csz = size(data, constvn);
        let constval = vn(data, constvn).offset();
        let nzmask = vn(data, mainvn).nz_mask();
        let newconst: u64;
        if isleft {
            newconst = pcode_right(constval, sa);
            if pcode_left(newconst, sa) != constval {
                return Ok(0); // Information lost in constval
            }
            let tmp = pcode_left(nzmask, sa) & calc_mask(size(data, shiftvn));
            if pcode_right(tmp, sa) != nzmask {
                // Information is lost in main
                // We replace the LEFT with and AND mask
                // This must be the lone use of the shift
                if vn(data, shiftvn).lone_descend() != Some(op) {
                    return Ok(0);
                }
                sa = 8 * size(data, shiftvn) - sa;
                let tmp = pcode_left(1, sa).wrapping_sub(1);
                let newmask = data.new_constant(env, csz, tmp)?;
                let pc = op_addr(data, op);
                let newop = data.new_op(2, pc);
                data.op_set_opcode(newop, OpCode::CpuiIntAnd);
                let newtmpvn = data.new_unique_out(env, csz, newop)?;
                data.op_set_input(env, newop, mainvn, 0)?;
                data.op_set_input(env, newop, newmask, 1)?;
                data.op_insert_before(newop, shiftop)?;
                data.op_set_input(env, op, newtmpvn, 0)?;
                let nc = data.new_constant(env, csz, newconst)?;
                data.op_set_input(env, op, nc, 1)?;
                return Ok(1);
            }
        } else {
            if pcode_left(pcode_right(nzmask, sa), sa) != nzmask {
                return Ok(0); // Information is lost
            }
            newconst = pcode_left(constval, sa) & calc_mask(size(data, shiftvn));
            if pcode_right(newconst, sa) != constval {
                return Ok(0); // Information is lost in constval
            }
        }
        let newconstvn = data.new_constant(env, csz, newconst)?;
        data.op_set_input(env, op, mainvn, 0)?;
        data.op_set_input(env, op, newconstvn, 1)?;
        Ok(1)
    }
}
