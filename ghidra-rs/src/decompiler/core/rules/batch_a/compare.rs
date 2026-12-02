//! Rules about comparisons and boolean combinations of them.

use crate::decompiler::core::action::{Rule, RuleBase};
use crate::decompiler::core::address::{pcode_right, signbit_negative};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{functional_equality, BooleanMatch, BooleanMatchResult, OpId, VarnodeId};
use crate::decompiler::core::range::circle_range::{CircleRange, RangeComparison};
use crate::decompiler::opcodes::op_code::OpCode;

use super::util::{code, def, inp, op_addr, outp, po, size, vn, RuleResult};

simple_rule! {
    /// Eliminate `BOOL_XOR`: `V ^^ W  =>  V != W`
    RuleBxor2NotEqual, "bxor2notequal"
}

impl Rule for RuleBxor2NotEqual {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiBoolXor]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, _env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        data.op_set_opcode(op, OpCode::CpuiIntNotequal);
        Ok(1)
    }
}

simple_rule! {
    /// Convert `LESSEQUAL` to `LESS`: `V <= c  =>  V < (c+1)`
    RuleIntLessEqual, "intlessequal"
}

impl Rule for RuleIntLessEqual {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntLessequal, OpCode::CpuiIntSlessequal]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        Ok(i32::from(data.replace_lessequal(env, op)?))
    }
}

simple_rule! {
    /// Transform `INT_LESS` of 0 or 1: `V < 1  =>  V == 0,  V <= 0  =>  V == 0`
    RuleLessOne, "lessone"
}

impl Rule for RuleLessOne {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntLess, OpCode::CpuiIntLessequal]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        let constvn = inp(data, op, 1)?;
        if !vn(data, constvn).is_constant() {
            return Ok(0);
        }
        let val = vn(data, constvn).offset();
        let opc = code(data, op);
        if opc == OpCode::CpuiIntLess && val != 1 {
            return Ok(0);
        }
        if opc == OpCode::CpuiIntLessequal && val != 0 {
            return Ok(0);
        }
        data.op_set_opcode(op, OpCode::CpuiIntEqual);
        if val != 0 {
            let z = data.new_constant(env, size(data, constvn), 0)?;
            data.op_set_input(env, op, z, 1)?;
        }
        Ok(1)
    }
}

simple_rule! {
    /// Merge range conditions of the form `V s< c, c s< V, V == c, V != c`. Look for combinations
    /// of these forms based on `BOOL_AND` and `BOOL_OR`, such as `<range1>&&<range2>` or
    /// `<range1>||<range2>`, and try to union or intersect the ranges to produce a more concise
    /// expression.
    RuleRangeMeld, "rangemeld"
}

impl Rule for RuleRangeMeld {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiBoolOr, OpCode::CpuiBoolAnd]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        let vn1 = inp(data, op, 0)?;
        if !vn(data, vn1).is_written() {
            return Ok(0);
        }
        let vn2 = inp(data, op, 1)?;
        if !vn(data, vn2).is_written() {
            return Ok(0);
        }
        let (Some(sub1), Some(sub2)) = (def(data, vn1), def(data, vn2)) else { return Ok(0) };
        if !po(data, sub1).is_bool_output() {
            return Ok(0);
        }
        if !po(data, sub2).is_bool_output() {
            return Ok(0);
        }

        let mut range1 = CircleRange::from_bool(true);
        let mut markup: Option<VarnodeId> = None;
        // Pull `op` back through a range, remembering any constant markup (the shared `markup` of C++)
        let mut pull = |data: &Funcdata, range: &mut CircleRange, o: OpId| -> Option<VarnodeId> {
            let pb = range.pull_back(&data.graph.ir, o, false)?;
            if pb.const_markup.is_some() {
                markup = pb.const_markup;
            }
            Some(pb.vn)
        };
        let Some(mut a1) = pull(data, &mut range1, sub1) else { return Ok(0) };
        let mut range2 = CircleRange::from_bool(true);
        let Some(mut a2) = pull(data, &mut range2, sub2) else { return Ok(0) };
        if code(data, sub1) == OpCode::CpuiBoolNegate {
            // Do an extra pull back, if the last step is a '!'
            let Some(d) = def(data, a1) else { return Ok(0) };
            let Some(n) = pull(data, &mut range1, d) else { return Ok(0) };
            a1 = n;
        }
        if code(data, sub2) == OpCode::CpuiBoolNegate {
            // Do an extra pull back, if the last step is a '!'
            let Some(d) = def(data, a2) else { return Ok(0) };
            let Some(n) = pull(data, &mut range2, d) else { return Ok(0) };
            a2 = n;
        }
        if !functional_equality(a1, a2, &data.graph.ir.vbank, &data.graph.ir.obank) {
            if size(data, a2) == size(data, a1) {
                return Ok(0);
            }
            let (mut n1, mut n2) = (Some(a1), Some(a2));
            if size(data, a1) < size(data, a2) && vn(data, a2).is_written() {
                n2 = def(data, a2).and_then(|d| pull(data, &mut range2, d));
            } else if vn(data, a1).is_written() {
                n1 = def(data, a1).and_then(|d| pull(data, &mut range1, d));
            }
            if n1 != n2 {
                return Ok(0);
            }
            let Some(n) = n1 else { return Ok(0) };
            a1 = n;
        }
        if !vn(data, a1).is_heritage_known() {
            return Ok(0);
        }

        let combined = if code(data, op) == OpCode::CpuiBoolAnd {
            range1.intersect(&range2)
        } else {
            range1.circle_union(&range2)
        };
        // `restype` of C++: 0 handled inline, 1 everything, 2 cannot represent, 3 nothing
        let restype = if combined {
            match range1.translate_to_op() {
                RangeComparison::Op { opcode, constant, slot } => {
                    let new_const = data.new_constant(env, size(data, a1), constant)?;
                    if let Some(m) = markup {
                        // We have potential constant markup
                        data.copy_symbol_if_valid(env, new_const, m)?; // Propagate the markup into our new constant
                    }
                    data.op_set_opcode(op, opcode);
                    data.op_set_input(env, op, a1, 1 - slot)?;
                    data.op_set_input(env, op, new_const, slot)?;
                    return Ok(1);
                }
                RangeComparison::All => 1,
                RangeComparison::Impossible => 2,
                RangeComparison::None => 3,
            }
        } else {
            2
        };
        match restype {
            2 => return Ok(0), // Cannot represent
            1 => {
                // Pieces covers everything, condition is always true
                data.op_set_opcode(op, OpCode::CpuiCopy);
                data.op_remove_input(&env.view(), op, 1);
                let c = data.new_constant(env, 1, 1)?;
                data.op_set_input(env, op, c, 0)?;
            }
            _ => {
                // Nothing left in intersection, condition is always false
                data.op_set_opcode(op, OpCode::CpuiCopy);
                data.op_remove_input(&env.view(), op, 1);
                let c = data.new_constant(env, 1, 0)?;
                data.op_set_input(env, op, c, 0)?;
            }
        }
        Ok(1)
    }
}

simple_rule! {
    /// Merge range conditions of the form `V f< c, c f< V, V f== c` etc. Convert
    /// `(V f< W)||(V f== W)   =>   V f<= W` (and similar variants).
    RuleFloatRange, "floatrange"
}

impl Rule for RuleFloatRange {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiBoolOr, OpCode::CpuiBoolAnd]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        let vn1 = inp(data, op, 0)?;
        if !vn(data, vn1).is_written() {
            return Ok(0);
        }
        let vn2 = inp(data, op, 1)?;
        if !vn(data, vn2).is_written() {
            return Ok(0);
        }
        let (Some(mut cmp1), Some(mut cmp2)) = (def(data, vn1), def(data, vn2)) else { return Ok(0) };
        let mut opccmp1 = code(data, cmp1);
        // Set cmp1 to LESS or LESSEQUAL operator, cmp2 is the "other" operator
        if opccmp1 != OpCode::CpuiFloatLess && opccmp1 != OpCode::CpuiFloatLessequal {
            cmp1 = cmp2;
            cmp2 = def(data, vn1).ok_or_else(|| crate::decompiler::core::error::CoreError::low("written varnode with no def"))?;
            opccmp1 = code(data, cmp1);
        }
        let mut resultopc = OpCode::CpuiCopy;
        let opc = code(data, op);
        if opccmp1 == OpCode::CpuiFloatLess {
            if code(data, cmp2) == OpCode::CpuiFloatEqual && opc == OpCode::CpuiBoolOr {
                resultopc = OpCode::CpuiFloatLessequal;
            }
        } else if opccmp1 == OpCode::CpuiFloatLessequal
            && code(data, cmp2) == OpCode::CpuiFloatNotequal
            && opc == OpCode::CpuiBoolAnd
        {
            resultopc = OpCode::CpuiFloatLess;
        }
        if resultopc == OpCode::CpuiCopy {
            return Ok(0);
        }

        // Make sure both operators are comparing the same things
        let mut slot1 = 0;
        let mut nvn1 = inp(data, cmp1, slot1)?; // Set nvn1 to a non-constant off of cmp1
        if vn(data, nvn1).is_constant() {
            slot1 = 1;
            nvn1 = inp(data, cmp1, slot1)?;
            if vn(data, nvn1).is_constant() {
                return Ok(0);
            }
        }
        if vn(data, nvn1).is_free() {
            return Ok(0);
        }
        let cvn1 = inp(data, cmp1, 1 - slot1)?; // Set cvn1 to the "other" slot off of cmp1
        let slot2;
        if nvn1 != inp(data, cmp2, 0)? {
            slot2 = 1;
            if nvn1 != inp(data, cmp2, 1)? {
                return Ok(0);
            }
        } else {
            slot2 = 0;
        }
        let matchvn = inp(data, cmp2, 1 - slot2)?;
        if vn(data, cvn1).is_constant() {
            if !vn(data, matchvn).is_constant() {
                return Ok(0);
            }
            if vn(data, matchvn).offset() != vn(data, cvn1).offset() {
                return Ok(0);
            }
        } else if cvn1 != matchvn || vn(data, cvn1).is_free() {
            return Ok(0);
        }

        // Collapse the 2 comparisons into 1 comparison
        data.op_set_opcode(op, resultopc);
        data.op_set_input(env, op, nvn1, slot1)?;
        if vn(data, cvn1).is_constant() {
            let c = data.new_constant(env, size(data, cvn1), vn(data, cvn1).offset())?;
            data.op_set_input(env, op, c, 1 - slot1)?;
        } else {
            data.op_set_input(env, op, cvn1, 1 - slot1)?;
        }
        Ok(1)
    }
}

/// Shared by `RuleLessEqual` and `RuleLessNotEqual`: find which of the two boolean inputs of `op`
/// is the `less` comparison (one of `lessops`) and which is the equality one. Returns
/// `(op_less, op_equal)`.
fn split_less_equal(data: &Funcdata, op: OpId, lessops: [OpCode; 2]) -> Result<Option<(OpId, OpId)>, crate::decompiler::core::error::CoreError> {
    let vnout1 = inp(data, op, 0)?;
    if !vn(data, vnout1).is_written() {
        return Ok(None);
    }
    let vnout2 = inp(data, op, 1)?;
    if !vn(data, vnout2).is_written() {
        return Ok(None);
    }
    let (Some(d1), Some(d2)) = (def(data, vnout1), def(data, vnout2)) else { return Ok(None) };
    let c1 = code(data, d1);
    if c1 != lessops[0] && c1 != lessops[1] {
        let c2 = code(data, d2);
        if c2 != lessops[0] && c2 != lessops[1] {
            return Ok(None);
        }
        Ok(Some((d2, d1)))
    } else {
        Ok(Some((d1, d2)))
    }
}

/// `(*compvn1 == *eq.in0 && *compvn2 == *eq.in1) || (*compvn1 == *eq.in1 && *compvn2 == *eq.in0)`
fn same_operands(data: &Funcdata, compvn1: VarnodeId, compvn2: VarnodeId, op_equal: OpId) -> Result<bool, crate::decompiler::core::error::CoreError> {
    let (e0, e1) = (inp(data, op_equal, 0)?, inp(data, op_equal, 1)?);
    let same = |a: VarnodeId, b: VarnodeId| vn(data, a).same_value(vn(data, b));
    Ok((same(compvn1, e0) && same(compvn2, e1)) || (same(compvn1, e1) && same(compvn2, e0)))
}

simple_rule! {
    /// Simplify 'less than or equal': `V < W || V == W  =>  V <= W`. Similarly:
    /// `V < W || V != W  =>  V != W`. Handles `INT_SLESS` variants as well.
    RuleLessEqual, "lessequal"
}

impl Rule for RuleLessEqual {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiBoolOr]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        let Some((op_less, op_equal)) = split_less_equal(data, op, [OpCode::CpuiIntLess, OpCode::CpuiIntSless])? else {
            return Ok(0);
        };
        let opc = code(data, op_less);
        let equalopc = code(data, op_equal);
        if equalopc != OpCode::CpuiIntEqual && equalopc != OpCode::CpuiIntNotequal {
            return Ok(0);
        }
        let compvn1 = inp(data, op_less, 0)?;
        let compvn2 = inp(data, op_less, 1)?;
        if !vn(data, compvn1).is_heritage_known() {
            return Ok(0);
        }
        if !vn(data, compvn2).is_heritage_known() {
            return Ok(0);
        }
        if !same_operands(data, compvn1, compvn2, op_equal)? {
            return Ok(0);
        }

        if equalopc == OpCode::CpuiIntNotequal {
            // op_less is redundant
            data.op_set_opcode(op, OpCode::CpuiCopy); // Convert OR to COPY
            data.op_remove_input(&env.view(), op, 1);
            let eq_out = outp(data, op_equal)?;
            data.op_set_input(env, op, eq_out, 0)?; // Taking the NOTEQUAL output
        } else {
            data.op_set_input(env, op, compvn1, 0)?;
            data.op_set_input(env, op, compvn2, 1)?;
            data.op_set_opcode(
                op,
                if opc == OpCode::CpuiIntSless { OpCode::CpuiIntSlessequal } else { OpCode::CpuiIntLessequal },
            );
        }
        Ok(1)
    }
}

simple_rule! {
    /// Simplify `INT_LESSEQUAL && INT_NOTEQUAL`: `V <= W && V != W  =>  V < W`. Handles the
    /// `INT_SLESSEQUAL` variant.
    RuleLessNotEqual, "lessnotequal"
}

impl Rule for RuleLessNotEqual {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiBoolAnd]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        // Convert [(s)lessequal AND notequal] to (s)less
        let Some((op_less, op_equal)) =
            split_less_equal(data, op, [OpCode::CpuiIntLessequal, OpCode::CpuiIntSlessequal])?
        else {
            return Ok(0);
        };
        let opc = code(data, op_less);
        if code(data, op_equal) != OpCode::CpuiIntNotequal {
            return Ok(0);
        }
        let compvn1 = inp(data, op_less, 0)?;
        let compvn2 = inp(data, op_less, 1)?;
        if !vn(data, compvn1).is_heritage_known() {
            return Ok(0);
        }
        if !vn(data, compvn2).is_heritage_known() {
            return Ok(0);
        }
        if !same_operands(data, compvn1, compvn2, op_equal)? {
            return Ok(0);
        }
        data.op_set_input(env, op, compvn1, 0)?;
        data.op_set_input(env, op, compvn2, 1)?;
        data.op_set_opcode(op, if opc == OpCode::CpuiIntSlessequal { OpCode::CpuiIntSless } else { OpCode::CpuiIntLess });
        Ok(1)
    }
}

simple_rule! {
    /// Simplify trivial arithmetic expressions. All forms are binary operations where both inputs
    /// hold the same value: `V == V => true`, `V != V => false`, `V < V => false`, `V <= V => true`,
    /// `V & V => V`, `V | V => V`, `V ^ V => #0`. Handles other signed, boolean, and
    /// floating-point variants.
    RuleTrivialArith, "trivialarith"
}

impl Rule for RuleTrivialArith {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        use OpCode::*;
        vec![
            CpuiIntNotequal,
            CpuiIntSless,
            CpuiIntLess,
            CpuiBoolXor,
            CpuiBoolAnd,
            CpuiBoolOr,
            CpuiIntEqual,
            CpuiIntSlessequal,
            CpuiIntLessequal,
            CpuiIntXor,
            CpuiIntAnd,
            CpuiIntOr,
            CpuiFloatEqual,
            CpuiFloatNotequal,
            CpuiFloatLess,
            CpuiFloatLessequal,
        ]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        if po(data, op).num_input() != 2 {
            return Ok(0);
        }
        let in0 = inp(data, op, 0)?;
        let in1 = inp(data, op, 1)?;
        if in0 != in1 {
            // Inputs must be identical
            if !vn(data, in0).is_written() || !vn(data, in1).is_written() {
                return Ok(0);
            }
            let (Some(d0), Some(d1)) = (def(data, in0), def(data, in1)) else { return Ok(0) };
            let ir = &data.graph.ir;
            if !ir.obank[d0].is_cse_match(&ir.obank[d1], &ir.vbank) {
                return Ok(0); // or constructed identically
            }
        }
        use OpCode::*;
        let v: Option<VarnodeId> = match code(data, op) {
            // Boolean 0
            CpuiIntNotequal | CpuiIntSless | CpuiIntLess | CpuiBoolXor | CpuiFloatNotequal | CpuiFloatLess => {
                Some(data.new_constant(env, 1, 0)?)
            }
            // Boolean 1
            CpuiIntEqual | CpuiIntSlessequal | CpuiIntLessequal | CpuiFloatEqual | CpuiFloatLessequal => {
                Some(data.new_constant(env, 1, 1)?)
            }
            // Same size 0
            CpuiIntXor => {
                let sz = size(data, outp(data, op)?);
                Some(data.new_constant(env, sz, 0)?)
            }
            // Identity
            CpuiBoolAnd | CpuiBoolOr | CpuiIntAnd | CpuiIntOr => None,
            _ => return Ok(0),
        };
        data.op_remove_input(&env.view(), op, 1);
        data.op_set_opcode(op, CpuiCopy);
        if let Some(v) = v {
            data.op_set_input(env, op, v, 0)?;
        }
        Ok(1)
    }
}

simple_rule! {
    /// Simplify boolean expressions when one side is constant: `V && false => false`,
    /// `V && true => V`, `V || false => V`, `V || true => true`, `V ^^ true => !V`, `V ^^ false => V`
    RuleTrivialBool, "trivialbool"
}

impl Rule for RuleTrivialBool {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiBoolAnd, OpCode::CpuiBoolOr, OpCode::CpuiBoolXor]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        let vnconst = inp(data, op, 1)?;
        if !vn(data, vnconst).is_constant() {
            return Ok(0);
        }
        let val = vn(data, vnconst).offset();
        let (opc, v) = match code(data, op) {
            OpCode::CpuiBoolXor => {
                let v = inp(data, op, 0)?;
                (if val == 1 { OpCode::CpuiBoolNegate } else { OpCode::CpuiCopy }, v)
            }
            OpCode::CpuiBoolAnd => {
                let v = if val == 1 { inp(data, op, 0)? } else { data.new_constant(env, 1, 0)? }; // Copy false
                (OpCode::CpuiCopy, v)
            }
            OpCode::CpuiBoolOr => {
                let v = if val == 1 { data.new_constant(env, 1, 1)? } else { inp(data, op, 0)? };
                (OpCode::CpuiCopy, v)
            }
            _ => return Ok(0),
        };
        data.op_remove_input(&env.view(), op, 1);
        data.op_set_opcode(op, opc);
        data.op_set_input(env, op, v, 0)?;
        Ok(1)
    }
}

/// The two inputs of a comparison where one is a zero-extension: `(zext varnode, other, zext slot,
/// other slot)`, or `None` (the preamble of `RuleZextEliminate` and `RuleZextSless`).
fn find_zext_input(data: &Funcdata, op: OpId) -> Result<Option<(VarnodeId, VarnodeId, usize, usize)>, crate::decompiler::core::error::CoreError> {
    let mut vn1 = inp(data, op, 0)?;
    let mut vn2 = inp(data, op, 1)?;
    let is_zext = |v: VarnodeId| vn(data, v).is_written() && def(data, v).is_some_and(|d| code(data, d) == OpCode::CpuiIntZext);
    if is_zext(vn2) {
        std::mem::swap(&mut vn1, &mut vn2);
        Ok(Some((vn1, vn2, 1, 0)))
    } else if !is_zext(vn1) {
        Ok(None)
    } else {
        Ok(Some((vn1, vn2, 0, 1)))
    }
}

simple_rule! {
    /// Eliminate `INT_ZEXT` in comparisons: `zext(V) == c  =>  V == c`. The constant varnode
    /// changes size and must not lose any non-zero bits. Handles `INT_NOTEQUAL`, `INT_LESS`, and
    /// `INT_LESSEQUAL` as well.
    RuleZextEliminate, "zexteliminate"
}

impl Rule for RuleZextEliminate {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntEqual, OpCode::CpuiIntNotequal, OpCode::CpuiIntLess, OpCode::CpuiIntLessequal]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        // vn1 equals ZEXTed input, vn2 = other input
        let Some((vn1, vn2, zextslot, otherslot)) = find_zext_input(data, op)? else { return Ok(0) };
        if !vn(data, vn2).is_constant() {
            return Ok(0);
        }
        let Some(zext) = def(data, vn1) else { return Ok(0) };
        let zin = inp(data, zext, 0)?;
        if !vn(data, zin).is_heritage_known() {
            return Ok(0);
        }
        if vn(data, vn1).lone_descend() != Some(op) {
            return Ok(0); // Make sure extension is not used for anything else
        }
        let smallsize = size(data, zin);
        let val = vn(data, vn2).offset();
        if pcode_right(val, 8 * smallsize) == 0 {
            // Is zero extension unnecessary
            let newvn = data.new_constant(env, smallsize, val)?;
            data.copy_symbol_if_valid(env, newvn, vn2)?;
            data.op_set_input(env, op, zin, zextslot)?;
            data.op_set_input(env, op, newvn, otherslot)?;
            return Ok(1);
        }
        // Should have else for doing constant comparison here and now
        Ok(0)
    }
}

simple_rule! {
    /// Convert `INT_SLESS` to `INT_LESS` when comparing positive values. This also works
    /// converting `INT_SLESSEQUAL` to `INT_LESSEQUAL`. The non-zero mask verifies the sign bit is zero.
    RuleSlessToLess, "slesstoless"
}

impl Rule for RuleSlessToLess {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntSless, OpCode::CpuiIntSlessequal]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, _env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        let v = inp(data, op, 0)?;
        let sz = size(data, v);
        if signbit_negative(vn(data, v).nz_mask(), sz) {
            return Ok(0);
        }
        if signbit_negative(vn(data, inp(data, op, 1)?).nz_mask(), sz) {
            return Ok(0);
        }
        data.op_set_opcode(
            op,
            if code(data, op) == OpCode::CpuiIntSless { OpCode::CpuiIntLess } else { OpCode::CpuiIntLessequal },
        );
        Ok(1)
    }
}

simple_rule! {
    /// Transform `INT_ZEXT` and `INT_SLESS`: `zext(V) s< c  =>  V < c`
    RuleZextSless, "zextsless"
}

impl Rule for RuleZextSless {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntSless, OpCode::CpuiIntSlessequal]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        let Some((vn1, vn2, zextslot, otherslot)) = find_zext_input(data, op)? else { return Ok(0) };
        if !vn(data, vn2).is_constant() {
            return Ok(0);
        }
        let Some(zext) = def(data, vn1) else { return Ok(0) };
        let zin = inp(data, zext, 0)?;
        if !vn(data, zin).is_heritage_known() {
            return Ok(0);
        }
        let smallsize = size(data, zin);
        let val = vn(data, vn2).offset();
        if pcode_right(val, 8 * smallsize - 1) != 0 {
            return Ok(0); // Is zero extension unnecessary, sign bit must also be 0
        }
        let newvn = data.new_constant(env, smallsize, val)?;
        data.op_set_input(env, op, zin, zextslot)?;
        data.op_set_input(env, op, newvn, otherslot)?;
        data.op_set_opcode(
            op,
            if code(data, op) == OpCode::CpuiIntSless { OpCode::CpuiIntLess } else { OpCode::CpuiIntLessequal },
        );
        Ok(1)
    }
}

simple_rule! {
    /// Undo distributed `BOOL_AND` through `INT_NOTEQUAL`: `A && B != A && C  =>  A && (B != C)`,
    /// `A || B == A || C  =>  A || (B == C)`, `A && B == A && C  => !A || (B == C)`
    RuleBooleanUndistribute, "booleanundistribute"
}

/// Test if the two given varnodes are matching boolean expressions. If the expressions are
/// complementary, `true` is still returned, but `right_flip` is flipped
/// (`RuleBooleanUndistribute::isMatch`).
fn is_match(data: &Funcdata, left: VarnodeId, right: VarnodeId, right_flip: &mut bool) -> bool {
    match BooleanMatch::evaluate(left, right, 1, &data.graph.ir.vbank, &data.graph.ir.obank) {
        BooleanMatchResult::Same => true,
        BooleanMatchResult::Complementary => {
            *right_flip = !*right_flip;
            true
        }
        _ => false,
    }
}

impl Rule for RuleBooleanUndistribute {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntEqual, OpCode::CpuiIntNotequal]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> RuleResult {
        let vn0 = inp(data, op, 0)?;
        if !vn(data, vn0).is_written() {
            return Ok(0);
        }
        let vn1 = inp(data, op, 1)?;
        if !vn(data, vn1).is_written() {
            return Ok(0);
        }
        let (Some(op0), Some(op1)) = (def(data, vn0), def(data, vn1)) else { return Ok(0) };
        let opc0 = code(data, op0);
        if opc0 != OpCode::CpuiBoolAnd && opc0 != OpCode::CpuiBoolOr {
            return Ok(0);
        }
        let opc1 = code(data, op1);
        if opc1 != OpCode::CpuiBoolAnd && opc1 != OpCode::CpuiBoolOr {
            return Ok(0);
        }
        let ins = [inp(data, op0, 0)?, inp(data, op0, 1)?, inp(data, op1, 0)?, inp(data, op1, 1)?];
        if ins.iter().any(|&v| vn(data, v).is_free()) {
            return Ok(0);
        }
        let mut isflipped = [false; 4];
        let mut central_equal = code(data, op) == OpCode::CpuiIntEqual;
        if opc0 == OpCode::CpuiBoolOr {
            isflipped[0] = !isflipped[0];
            isflipped[1] = !isflipped[1];
            central_equal = !central_equal;
        }
        if opc1 == OpCode::CpuiBoolOr {
            isflipped[2] = !isflipped[2];
            isflipped[3] = !isflipped[3];
            central_equal = !central_equal;
        }
        let (left_slot, right_slot): (usize, usize) = if is_match(data, ins[0], ins[2], &mut isflipped[2]) {
            (0, 2)
        } else if is_match(data, ins[0], ins[3], &mut isflipped[3]) {
            (0, 3)
        } else if is_match(data, ins[1], ins[2], &mut isflipped[2]) {
            (1, 2)
        } else if is_match(data, ins[1], ins[3], &mut isflipped[3]) {
            (1, 3)
        } else {
            return Ok(0);
        };
        if isflipped[left_slot] != isflipped[right_slot] {
            return Ok(0);
        }
        let combine_opc;
        if central_equal {
            combine_opc = OpCode::CpuiBoolOr;
            isflipped[left_slot] = !isflipped[left_slot];
        } else {
            combine_opc = OpCode::CpuiBoolAnd;
        }
        let mut final_a = ins[left_slot];
        if isflipped[left_slot] {
            final_a = data.op_bool_negate(env, final_a, op, false)?;
        }
        if isflipped[1 - left_slot] {
            central_equal = !central_equal;
        }
        if isflipped[5 - right_slot] {
            central_equal = !central_equal;
        }
        let final_b = ins[1 - left_slot];
        let final_c = ins[5 - right_slot];
        let pc = op_addr(data, op);
        let eq_op = data.new_op(2, pc);
        data.op_set_opcode(eq_op, if central_equal { OpCode::CpuiIntEqual } else { OpCode::CpuiIntNotequal });
        let tmp1 = data.new_unique_out(env, 1, eq_op)?;
        data.op_set_input(env, eq_op, final_b, 0)?;
        data.op_set_input(env, eq_op, final_c, 1)?;
        data.op_insert_before(eq_op, op)?;
        data.op_set_opcode(op, combine_opc);
        data.op_set_input(env, op, tmp1, 1)?;
        data.op_set_input(env, op, final_a, 0)?;
        Ok(1)
    }
}
