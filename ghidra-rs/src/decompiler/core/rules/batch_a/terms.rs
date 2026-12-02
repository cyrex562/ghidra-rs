//! Rules about the terms of a sum and the order of operands: `RuleCollectTerms`, `RuleTermOrder`
//! and the (unregistered) `RuleEquality`.

use crate::decompiler::core::action::{Rule, RuleBase};
use crate::decompiler::core::address::calc_mask;
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{functional_equality, AdditiveEdge, OpId, TermOrder, VarnodeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::util::{code, def, inp, op_addr, outp, size, vn, RuleResult};

simple_rule! {
    /// Collect terms in a sum: `V * c + V * d   =>  V * (c + d)`
    RuleCollectTerms, "collect_terms"
}

/// Given a varnode term in the expression, check if the last operation producing it is to
/// multiply by a constant. If so return the underlying varnode and the constant coefficient,
/// otherwise the varnode itself and the coefficient 1 (`RuleCollectTerms::getMultCoeff`).
fn get_mult_coeff(d: &Funcdata, v: VarnodeId) -> (VarnodeId, u64) {
    if !vn(d, v).is_written() {
        return (v, 1);
    }
    let Some(testop) = def(d, v) else { return (v, 1) };
    if code(d, testop) != OpCode::CpuiIntMult {
        return (v, 1);
    }
    match (d.graph.ir.obank[testop].input(0), d.graph.ir.obank[testop].input(1)) {
        (Some(base), Some(c)) if vn(d, c).is_constant() => (base, vn(d, c).offset()),
        _ => (v, 1),
    }
}

impl Rule for RuleCollectTerms {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntAdd]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        let out = outp(data, op)?;
        if let Some(nextop) = vn(data, out).lone_descend() {
            // Do we have the root of an ADD tree
            if code(data, nextop) == OpCode::CpuiIntAdd {
                return Ok(0);
            }
        }
        let mut termorder = TermOrder::new(op);
        termorder.collect(&data.graph.ir.vbank, &data.graph.ir.obank); // Collect additive terms in the expression
        termorder.sort_terms(&data.graph.ir.vbank, &data.graph.ir.obank); // Sort them based on termorder
        let order: Vec<AdditiveEdge> = termorder.sorted().copied().collect();
        let n = order.len();
        if n == 0 {
            return Ok(0);
        }
        let mut i = 0usize;
        if !vn(data, order[0].varnode()).is_constant() {
            i = 1;
            while i < n {
                let vn1 = order[i - 1].varnode();
                let vn2 = order[i].varnode();
                if vn(data, vn2).is_constant() {
                    break;
                }
                let (base1, coef1) = get_mult_coeff(data, vn1);
                let (base2, coef2) = get_mult_coeff(data, vn2);
                if base1 == base2 {
                    // Terms that can be combined
                    if let Some(m) = order[i - 1].multiplier() {
                        return Ok(i32::from(data.distribute_int_mult_add(env, m)?));
                    }
                    if let Some(m) = order[i].multiplier() {
                        return Ok(i32::from(data.distribute_int_mult_add(env, m)?));
                    }
                    let sz = size(data, base1);
                    let coef = coef1.wrapping_add(coef2) & calc_mask(sz); // The new coefficient
                    let newcoeff = data.new_constant(env, sz, coef)?;
                    let zerocoeff = data.new_constant(env, sz, 0)?;
                    data.op_set_input(env, order[i - 1].op(), zerocoeff, order[i - 1].slot())?;
                    if coef == 0 {
                        data.op_set_input(env, order[i].op(), newcoeff, order[i].slot())?;
                    } else {
                        let pc = op_addr(data, order[i].op());
                        let nextop = data.new_op(2, pc);
                        let newvn = data.new_unique_out(env, sz, nextop)?;
                        data.op_set_opcode(nextop, OpCode::CpuiIntMult);
                        data.op_set_input(env, nextop, base1, 0)?;
                        data.op_set_input(env, nextop, newcoeff, 1)?;
                        data.op_insert_before(nextop, order[i].op())?;
                        data.op_set_input(env, order[i].op(), newvn, order[i].slot())?;
                    }
                    return Ok(1);
                }
                i += 1;
            }
        }
        let mut coef1: u64 = 0;
        let mut nonzerocount = 0; // Count non-zero constants
        let mut lastconst = 0usize;
        for j in (i..n).rev() {
            if order[j].multiplier().is_some() {
                continue;
            }
            let val = vn(data, order[j].varnode()).offset();
            if val != 0 {
                nonzerocount += 1;
                coef1 = coef1.wrapping_add(val); // Sum up all the constants
                lastconst = j;
            }
        }
        if nonzerocount <= 1 {
            return Ok(0); // Must sum at least two things
        }
        let sz = size(data, order[lastconst].varnode());
        coef1 &= calc_mask(sz);
        // Lump all the non-zero constants into one varnode
        for e in &order[lastconst + 1..] {
            if e.multiplier().is_none() {
                let zero = data.new_constant(env, sz, 0)?;
                data.op_set_input(env, e.op(), zero, e.slot())?;
            }
        }
        let c = data.new_constant(env, sz, coef1)?;
        data.op_set_input(env, order[lastconst].op(), c, order[lastconst].slot())?;
        Ok(1)
    }
}

simple_rule! {
    /// Order the inputs to commutative operations. Constants always come last in particular,
    /// which eliminates some of the combinatorial explosion of expression variations.
    RuleTermOrder, "termorder"
}

impl Rule for RuleTermOrder {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        use OpCode::*;
        vec![
            CpuiIntEqual,
            CpuiIntNotequal,
            CpuiIntAdd,
            CpuiIntCarry,
            CpuiIntScarry,
            CpuiIntXor,
            CpuiIntAnd,
            CpuiIntOr,
            CpuiIntMult,
            CpuiBoolXor,
            CpuiBoolAnd,
            CpuiBoolOr,
            CpuiFloatEqual,
            CpuiFloatNotequal,
            CpuiFloatAdd,
            CpuiFloatMult,
        ]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        let vn1 = inp(data, op, 0)?;
        let vn2 = inp(data, op, 1)?;
        if vn(data, vn1).is_constant() && !vn(data, vn2).is_constant() {
            data.op_swap_input(&env.view(), op, 0, 1); // Reverse the order of the terms
            return Ok(1);
        }
        Ok(0)
    }
}

simple_rule! {
    /// Collapse `INT_EQUAL` and `INT_NOTEQUAL`: `f(V,W) == f(V,W)  =>  true`. If both inputs are
    /// functionally equivalent, the op becomes a `COPY` of a true or false constant.
    ///
    /// Not a member of the universal action (the C++ never constructs it), so it is not registered.
    RuleEquality, "equality"
}

impl Rule for RuleEquality {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntEqual, OpCode::CpuiIntNotequal]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        let (a, b) = (inp(data, op, 0)?, inp(data, op, 1)?);
        if !functional_equality(a, b, &data.graph.ir.vbank, &data.graph.ir.obank) {
            return Ok(0);
        }
        let truth = u64::from(code(data, op) == OpCode::CpuiIntEqual);
        data.op_set_opcode(op, OpCode::CpuiCopy);
        data.op_remove_input(&env.view(), op, 1);
        let c = data.new_constant(env, 1, truth)?;
        data.op_set_input(env, op, c, 0)?;
        Ok(1)
    }
}
