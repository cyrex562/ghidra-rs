//! Clean-up rules: `RuleMultNegOne`, `RuleAddUnsigned`, `Rule2Comp2Sub` and `RuleSubRight`.

use crate::decompiler::core::action::Rule;
use crate::decompiler::core::address::calc_mask;
use crate::decompiler::core::database::SymbolKind;
use crate::decompiler::core::error::CoreResult;
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::OpId;
use crate::decompiler::core::types::Metatype;
use crate::decompiler::opcodes::op_code::OpCode;

use super::support::type_read;
use super::{code, inp, is_const, off_of, outp, po, shl, shr, size_of, vn};

rule_struct!(
    /// Clean-up: convert `INT_2COMP` from `INT_MULT`: `V * -1  =>  -V` (`RuleMultNegOne`).
    RuleMultNegOne,
    "multnegone"
);

impl Rule for RuleMultNegOne {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntMult]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        // a * -1 -> -a
        let constvn = inp(d, op, 1)?;
        if !is_const(d, constvn) {
            return Ok(0);
        }
        if off_of(d, constvn) != calc_mask(size_of(d, constvn)) {
            return Ok(0);
        }
        d.op_set_opcode(op, OpCode::CpuiInt2comp);
        d.op_remove_input(&env.view(), op, 1);
        Ok(1)
    }
}

rule_struct!(
    /// Clean-up: convert `INT_ADD` of constants to `INT_SUB`: `V + 0xff...  =>  V - 0x00...`
    /// (`RuleAddUnsigned`).
    RuleAddUnsigned,
    "addunsigned"
);

impl Rule for RuleAddUnsigned {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntAdd]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let constvn = inp(d, op, 1)?;
        if !is_const(d, constvn) {
            return Ok(0);
        }
        let dt = type_read(d, env, constvn, op)?;
        if env.types.get(dt).metatype() != Metatype::Uint {
            return Ok(0);
        }
        if env.types.get(dt).is_char_print() {
            return Ok(0); // Only change integer forms
        }
        let val = off_of(d, constvn);
        let size = size_of(d, constvn);
        let mask = calc_mask(size);
        let sa = i64::from(size) * 6; // 1/4 less than full bitsize
        let quarter = shl(shr(mask, sa), sa);
        if val & quarter != quarter {
            return Ok(0); // The first quarter of bits must all be 1's
        }
        if let Some(entry) = vn(d, constvn).symbol_entry() {
            let sym = env.db.symbol(env.db.entry(entry).symbol());
            if matches!(sym.kind(), SymbolKind::Equate { .. }) && sym.is_name_locked() {
                return Ok(0); // Dont transform a named equate
            }
        }
        let negated_val = 0u64.wrapping_sub(val) & mask;
        let dtype = env.types.get(dt);
        if dtype.is_enum_type() && !dtype.has_named_value(negated_val) && dtype.has_named_value(!val & mask) {
            return Ok(0);
        }
        d.op_set_opcode(op, OpCode::CpuiIntSub);
        let cvn = d.new_constant(env, size, negated_val)?;
        d.copy_symbol(env, cvn, constvn)?;
        d.op_set_input(env, op, cvn, 1)?;
        Ok(1)
    }
}

rule_struct!(
    /// Clean-up: convert `INT_ADD` back to `INT_SUB`: `V + -W  ==> V - W` (`Rule2Comp2Sub`).
    Rule2Comp2Sub,
    "2comp2sub"
);

impl Rule for Rule2Comp2Sub {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiInt2comp]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let out = outp(d, op)?;
        let Some(addop) = vn(d, out).lone_descend() else { return Ok(0) };
        if code(d, addop) != OpCode::CpuiIntAdd {
            return Ok(0);
        }
        if inp(d, addop, 0)? == out {
            let other = inp(d, addop, 1)?;
            d.op_set_input(env, addop, other, 0)?;
        }
        let src = inp(d, op, 0)?;
        d.op_set_input(env, addop, src, 1)?;
        d.op_set_opcode(addop, OpCode::CpuiIntSub);
        d.op_destroy(&env.view(), op)?; // Completely remove 2COMP
        Ok(1)
    }
}

rule_struct!(
    /// Clean-up: convert truncation to cast: `sub(V,c)  =>  sub(V>>c*8,0)` (`RuleSubRight`).
    ///
    /// Before attempting the transform, check if the `SUBPIECE` is really extracting a field from a
    /// structure. If so, mark the op as requiring special printing and return. If the lone
    /// descendant of the `SUBPIECE` is an `INT_RIGHT` or `INT_SRIGHT`, lump that into the shift as
    /// well.
    RuleSubRight,
    "subright"
);

impl Rule for RuleSubRight {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiSubpiece]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let mut op = op;
        if po(d, op).does_special_printing() {
            return Ok(0);
        }
        let a = inp(d, op, 0)?;
        let at = type_read(d, env, a, op)?;
        if env.types.get(at).is_piece_structured() {
            d.op_mark_special_print(op); // Print this as a field extraction
            return Ok(0);
        }

        let c = off_of(d, inp(d, op, 1)?) as i32;
        if c == 0 {
            return Ok(0); // SUBPIECE is not least sig
        }
        let outvn = outp(d, op)?;
        if vn(d, outvn).is_addr_tied() && vn(d, a).is_addr_tied() {
            // This SUBPIECE should get converted to a marker by ActionCopyMarker, so don't convert it
            if vn(d, outvn).overlap(vn(d, a), env.arch.spaces()) == Some(c) {
                return Ok(0);
            }
        }
        let mut opc = OpCode::CpuiIntRight; // Default shift type
        let mut dsh = c.wrapping_mul(8); // Convert to bit shift
        // Search for lone right shift descendant
        if let Some(lone) = vn(d, outvn).lone_descend() {
            let opc2 = code(d, lone);
            if (opc2 == OpCode::CpuiIntRight || opc2 == OpCode::CpuiIntSright) && is_const(d, inp(d, lone, 1)?) {
                // Shift by constant
                if size_of(d, outvn) + c == size_of(d, a) {
                    // If SUB is "hi" lump the SUB and shift together
                    dsh = (dsh as u64).wrapping_add(off_of(d, inp(d, lone, 1)?)) as i32;
                    if dsh >= size_of(d, a) * 8 {
                        if opc2 == OpCode::CpuiIntRight {
                            return Ok(0); // Result should have been 0
                        }
                        dsh = size_of(d, a) * 8 - 1; // sign extraction
                    }
                    d.op_unlink(&env.view(), op)?;
                    op = lone;
                    d.op_set_opcode(op, OpCode::CpuiSubpiece);
                    opc = opc2;
                }
            }
        }
        // Create shift BEFORE the SUBPIECE happens
        let asize = size_of(d, a);
        let ct = if opc == OpCode::CpuiIntRight {
            env.types.get_base(asize, Metatype::Uint)?
        } else {
            env.types.get_base(asize, Metatype::Int)?
        };
        let pc = po(d, op).addr();
        let shiftop = d.new_op(2, pc);
        d.op_set_opcode(shiftop, opc);
        let newout = d.new_unique(env, asize, Some(ct))?;
        d.op_set_output(env, shiftop, newout)?;
        d.op_set_input(env, shiftop, a, 0)?;
        let shift_amount = d.new_constant(env, 4, dsh as u64)?;
        d.op_set_input(env, shiftop, shift_amount, 1)?;
        d.op_insert_before(shiftop, op)?;

        // Change SUBPIECE into a least sig SUBPIECE
        d.op_set_input(env, op, newout, 0)?;
        let zero = d.new_constant(env, 4, 0)?;
        d.op_set_input(env, op, zero, 1)?;
        Ok(1)
    }
}
