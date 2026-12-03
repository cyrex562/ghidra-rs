//! Comparisons of arithmetic against constants: `RuleEqual2Zero` and `RuleEqual2Constant`.

use crate::decompiler::core::action::Rule;
use crate::decompiler::core::address::{calc_mask, uintb_negate, Address};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{OpId, VarnodeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::{code, def_of, inp, is_const, is_free, off_of, po, readers, size_of, vn};

rule_struct!(
    /// Simplify `INT_EQUAL` applied to 0: `0 == V + W * -1  =>  V == W  or  0 == V + c  =>  V == -c`
    /// (`RuleEqual2Zero`). The rule also applies to `INT_NOTEQUAL`.
    RuleEqual2Zero,
    "equal2zero"
);

impl Rule for RuleEqual2Zero {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntEqual, OpCode::CpuiIntNotequal]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let mut v = inp(d, op, 0)?;
        let addvn;
        if is_const(d, v) && off_of(d, v) == 0 {
            addvn = inp(d, op, 1)?;
        } else {
            addvn = v;
            v = inp(d, op, 1)?;
            if !is_const(d, v) || off_of(d, v) != 0 {
                return Ok(0);
            }
        }
        for boolop in readers(d, addvn) {
            // make sure the sum is only used in comparisons
            if !po(d, boolop).is_bool_output() {
                return Ok(0);
            }
        }
        let Some(addop) = def_of(d, addvn) else { return Ok(0) };
        if code(d, addop) != OpCode::CpuiIntAdd {
            return Ok(0);
        }
        let v = inp(d, addop, 0)?;
        let v2 = inp(d, addop, 1)?;
        let (posvn, unnegvn);
        if is_const(d, v2) {
            let (space, size) = (vn(d, v2).space(), size_of(d, v2));
            let val = Address::new(space, uintb_negate(off_of(d, v2).wrapping_sub(1), size));
            unnegvn = d.new_varnode(env, size, &val, None)?;
            d.copy_symbol_if_valid(env, unnegvn, v2)?; // Propagate any markup
            posvn = v;
        } else {
            // Released 12.2: the multiplication must really be by -1 (`verifyMultNegOne`), and
            // when the first input is some other multiplication the second one is still tried.
            let is_neg_one = |d: &Funcdata, x: VarnodeId| {
                def_of(d, x).is_some_and(|o| d.graph.ir.obank[o].verify_mult_neg_one(&d.graph.ir.vbank))
            };
            if is_neg_one(d, v) {
                posvn = v2;
                unnegvn = inp(d, def_of(d, v).ok_or_else(|| CoreError::low("Written varnode has no op"))?, 0)?;
            } else if is_neg_one(d, v2) {
                posvn = v;
                unnegvn = inp(d, def_of(d, v2).ok_or_else(|| CoreError::low("Written varnode has no op"))?, 0)?;
            } else {
                return Ok(0);
            }
        }
        if !vn(d, posvn).is_heritage_known() {
            return Ok(0);
        }
        if !vn(d, unnegvn).is_heritage_known() {
            return Ok(0);
        }
        d.op_set_input(env, op, posvn, 0)?;
        d.op_set_input(env, op, unnegvn, 1)?;
        Ok(1)
    }
}

rule_struct!(
    /// Simplify `INT_EQUAL` applied to arithmetic expressions (`RuleEqual2Constant`): `V * -1 == c  =>
    /// V == -c`, `V + c == d  =>  V == (d-c)` and `~V == c  =>  V == ~c`.
    RuleEqual2Constant,
    "equal2constant"
);

impl Rule for RuleEqual2Constant {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntEqual, OpCode::CpuiIntNotequal]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let cvn = inp(d, op, 1)?;
        if !is_const(d, cvn) {
            return Ok(0);
        }
        let lhs = inp(d, op, 0)?;
        let Some(leftop) = def_of(d, lhs) else { return Ok(0) };
        let newconst;
        match code(d, leftop) {
            OpCode::CpuiIntAdd => {
                let otherconst = inp(d, leftop, 1)?;
                if !is_const(d, otherconst) {
                    return Ok(0);
                }
                newconst = off_of(d, cvn).wrapping_sub(off_of(d, otherconst)) & calc_mask(size_of(d, cvn));
            }
            OpCode::CpuiIntMult => {
                let otherconst = inp(d, leftop, 1)?;
                if !is_const(d, otherconst) {
                    return Ok(0);
                }
                // The only multiply we transform, is multiply by -1
                if off_of(d, otherconst) != calc_mask(size_of(d, otherconst)) {
                    return Ok(0);
                }
                newconst = 0u64.wrapping_sub(off_of(d, cvn)) & calc_mask(size_of(d, otherconst));
            }
            OpCode::CpuiIntNegate => {
                newconst = !off_of(d, cvn) & calc_mask(size_of(d, lhs));
            }
            _ => return Ok(0),
        }
        let a = inp(d, leftop, 0)?;
        if is_free(d, a) {
            return Ok(0);
        }
        // Make sure the transformed form of a is only used in comparisons of similar form
        for dop in readers(d, lhs) {
            if dop == op {
                continue;
            }
            let c = code(d, dop);
            if c != OpCode::CpuiIntEqual && c != OpCode::CpuiIntNotequal {
                return Ok(0);
            }
            if !is_const(d, inp(d, dop, 1)?) {
                return Ok(0);
            }
        }
        d.op_set_input(env, op, a, 0)?;
        let c = d.new_constant(env, size_of(d, a), newconst)?;
        d.op_set_input(env, op, c, 1)?;
        Ok(1)
    }
}
