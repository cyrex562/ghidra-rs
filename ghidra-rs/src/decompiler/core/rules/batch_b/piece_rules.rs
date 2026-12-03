//! Rules about `SUBPIECE`, `PIECE` and extensions: `RuleSubExtComm`, `RuleSubCommute`,
//! `RuleConcatCommute`, `RuleConcatZext`, `RuleZextCommute`, `RuleZextShiftZext`,
//! `RuleConcatZero`, `RuleConcatLeftShift`, `RuleSubZext`, `RuleSubCancel`, `RuleShiftSub`,
//! `RuleHumptyDumpty`, `RuleDumptyHump` and `RuleHumptyOr`.

use crate::decompiler::core::action::Rule;
use crate::decompiler::core::address::{calc_mask, sign_extend_sized};
use crate::decompiler::core::error::CoreResult;
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{OpId, VarnodeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::{code, def_of, inp, is_const, is_free, off_of, outp, po, shl, size_of, vn};

rule_struct!(
    /// Commute `SUBPIECE` and `INT_ZEXT` (`RuleSubExtComm`): `sub(zext(V),c)  =>  zext(sub(V,c))`.
    ///
    /// This is in keeping with the philosophy to push `SUBPIECE` back earlier in the expression.
    /// The original `SUBPIECE` is changed into the `INT_ZEXT`, but the original `INT_ZEXT` is not
    /// changed, a new `SUBPIECE` is created. There are corner cases, if the `SUBPIECE` doesn't hit
    /// extended bits or is ultimately unnecessary.
    ///    - `sub(zext(V),c)  =>  sub(V,C)`
    ///    - `sub(zext(V),0)  =>  zext(V)`
    ///
    /// This rule also works with `INT_SEXT`.
    RuleSubExtComm,
    "subextcomm"
);

impl Rule for RuleSubExtComm {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiSubpiece]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let base = inp(d, op, 0)?;
        let Some(extop) = def_of(d, base) else { return Ok(0) };
        if code(d, extop) != OpCode::CpuiIntZext && code(d, extop) != OpCode::CpuiIntSext {
            return Ok(0);
        }
        let invn = inp(d, extop, 0)?;
        if is_free(d, invn) {
            return Ok(0);
        }
        let cutvn = inp(d, op, 1)?;
        let subcut = off_of(d, cutvn) as i32;
        let out = outp(d, op)?;
        if size_of(d, out) + subcut <= size_of(d, invn) {
            // SUBPIECE doesn't hit the extended bits at all
            d.op_set_input(env, op, invn, 0)?;
            if size_of(d, invn) == size_of(d, out) {
                d.op_remove_input(&env.view(), op, 1);
                d.op_set_opcode(op, OpCode::CpuiCopy);
            }
            return Ok(1);
        }

        if subcut >= size_of(d, invn) {
            return Ok(0);
        }

        let newvn;
        if subcut != 0 {
            let pc = po(d, op).addr();
            let newop = d.new_op(2, pc);
            d.op_set_opcode(newop, OpCode::CpuiSubpiece);
            newvn = d.new_unique_out(env, size_of(d, invn) - subcut, newop)?;
            let c = d.new_constant(env, size_of(d, cutvn), subcut as u64)?;
            d.op_set_input(env, newop, c, 1)?;
            d.op_set_input(env, newop, invn, 0)?;
            d.op_insert_before(newop, op)?;
        } else {
            newvn = invn;
        }

        d.op_remove_input(&env.view(), op, 1);
        let ext = code(d, extop);
        d.op_set_opcode(op, ext);
        d.op_set_input(env, op, newvn, 0)?;
        Ok(1)
    }
}

rule_struct!(
    /// Commute `SUBPIECE` operations with earlier operations where possible (`RuleSubCommute`).
    ///
    /// A `SUBPIECE` commutes with long and short forms of many operations. We try to push
    /// `SUBPIECE` earlier in the expression trees (preferring short versions of ops over long) in
    /// the hopes that the `SUBPIECE` will run into a constant, an `INT_SEXT`, or an `INT_ZEXT`,
    /// canceling out.
    RuleSubCommute,
    "subcommute"
);

/// Shrink the output of an extension to the given size (`shortenExtension`): the output of an
/// `INT_ZEXT` or `INT_SEXT` is replaced with a smaller/truncated varnode, which is returned.
fn shorten_extension(
    d: &mut Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    ext_op: OpId,
    max_size: i32,
) -> CoreResult<VarnodeId> {
    let orig_out = outp(d, ext_op)?;
    let mut addr = vn(d, orig_out).addr();
    if addr.is_big_endian(env.arch.spaces()) {
        addr = addr.add(env.arch.spaces(), (size_of(d, orig_out) - max_size) as i64);
    }
    d.op_unset_output(ext_op);
    d.new_varnode_out(env, max_size, &addr, ext_op)
}

/// Eliminate input extensions on the given binary op (`cancelExtensions`): make some basic checks
/// then replace the input and output varnodes with smaller sizes. Returns `true` if the op was
/// modified.
fn cancel_extensions(
    d: &mut Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    longform: OpId,
    sub_op: OpId,
    mut ext0_in: VarnodeId,
    mut ext1_in: VarnodeId,
) -> CoreResult<bool> {
    let outvn = outp(d, longform)?;
    if vn(d, outvn).lone_descend() != Some(sub_op) {
        return Ok(false); // Must be exactly one output to SUBPIECE
    }
    let max_size;
    if size_of(d, ext0_in) == size_of(d, ext1_in) {
        max_size = size_of(d, ext0_in);
        if (is_free(d, ext0_in) && !is_const(d, ext0_in)) || (is_free(d, ext1_in) && !is_const(d, ext1_in)) {
            return Ok(false); // Must be able to propagate inputs
        }
    } else if size_of(d, ext0_in) < size_of(d, ext1_in) {
        max_size = size_of(d, ext1_in);
        if is_free(d, ext1_in) && !is_const(d, ext1_in) {
            return Ok(false);
        }
        let l0 = inp(d, longform, 0)?;
        if vn(d, l0).lone_descend() != Some(longform) {
            return Ok(false);
        }
        let Some(ext) = vn(d, l0).def() else { return Ok(false) };
        ext0_in = shorten_extension(d, env, ext, max_size)?;
    } else {
        max_size = size_of(d, ext0_in);
        if is_free(d, ext0_in) && !is_const(d, ext0_in) {
            return Ok(false);
        }
        let l1 = inp(d, longform, 1)?;
        if vn(d, l1).lone_descend() != Some(longform) {
            return Ok(false);
        }
        let Some(ext) = vn(d, l1).def() else { return Ok(false) };
        ext1_in = shorten_extension(d, env, ext, max_size)?;
    }
    d.op_unset_output(longform);
    let outvn = d.new_unique_out(env, max_size, longform)?; // Create truncated form of longform output
    d.op_set_input(env, longform, ext0_in, 0)?;
    d.op_set_input(env, longform, ext1_in, 1)?;
    d.op_set_input(env, sub_op, outvn, 0)?;
    Ok(true)
}

impl Rule for RuleSubCommute {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiSubpiece]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let base = inp(d, op, 0)?;
        let Some(longform) = def_of(d, base) else { return Ok(0) };
        let offset = off_of(d, inp(d, op, 1)?) as i32;
        let outvn = outp(d, op)?;
        if vn(d, outvn).is_precis_lo() || vn(d, outvn).is_precis_hi() {
            return Ok(0);
        }
        let insize = size_of(d, base);
        let mut j: i32 = -1;
        match code(d, longform) {
            // Determine if this op commutes with SUBPIECE
            OpCode::CpuiIntLeft => {
                j = 1; // Special processing for shift amount param
                if offset != 0 {
                    return Ok(0);
                }
                let l0 = inp(d, longform, 0)?;
                match def_of(d, l0) {
                    Some(o) => {
                        let opc = code(d, o);
                        if opc != OpCode::CpuiIntZext && opc != OpCode::CpuiPiece {
                            return Ok(0);
                        }
                    }
                    None => return Ok(0),
                }
            }
            OpCode::CpuiIntRem | OpCode::CpuiIntDiv => {
                // Only commutes if inputs are zero extended
                if offset != 0 {
                    return Ok(0);
                }
                let Some(zext0) = def_of(d, inp(d, longform, 0)?) else { return Ok(0) };
                if code(d, zext0) != OpCode::CpuiIntZext {
                    return Ok(0);
                }
                let zext0_in = inp(d, zext0, 0)?;
                let l1 = inp(d, longform, 1)?;
                if let Some(zext1) = def_of(d, l1) {
                    if code(d, zext1) != OpCode::CpuiIntZext {
                        return Ok(0);
                    }
                    let zext1_in = inp(d, zext1, 0)?;
                    if size_of(d, zext1_in) > size_of(d, outvn) || size_of(d, zext0_in) > size_of(d, outvn) {
                        // Special case where we need a PARTIAL commute of the SUBPIECE.
                        // SUBPIECE cancels the ZEXTs, but there is still some SUBPIECE left
                        // Cancel ZEXT operations, leaving SUBPIECE intact
                        return Ok(i32::from(cancel_extensions(d, env, longform, op, zext0_in, zext1_in)?));
                    }
                    // If ZEXT sizes are both not bigger, go ahead and commute SUBPIECE (fallthru)
                } else if is_const(d, l1) && size_of(d, zext0_in) <= size_of(d, outvn) {
                    let val = off_of(d, l1);
                    let smallval = val & calc_mask(size_of(d, outvn));
                    if val != smallval {
                        return Ok(0);
                    }
                } else {
                    return Ok(0);
                }
            }
            OpCode::CpuiIntSrem | OpCode::CpuiIntSdiv => {
                // Only commutes if inputs are sign extended
                if offset != 0 {
                    return Ok(0);
                }
                let Some(sext0) = def_of(d, inp(d, longform, 0)?) else { return Ok(0) };
                if code(d, sext0) != OpCode::CpuiIntSext {
                    return Ok(0);
                }
                let sext0_in = inp(d, sext0, 0)?;
                let l1 = inp(d, longform, 1)?;
                if let Some(sext1) = def_of(d, l1) {
                    if code(d, sext1) != OpCode::CpuiIntSext {
                        return Ok(0);
                    }
                    let sext1_in = inp(d, sext1, 0)?;
                    if size_of(d, sext1_in) > size_of(d, outvn) || size_of(d, sext0_in) > size_of(d, outvn) {
                        // Special case where we need a PARTIAL commute of the SUBPIECE.
                        // SUBPIECE cancels the SEXTs, but there is still some SUBPIECE left
                        return Ok(i32::from(cancel_extensions(d, env, longform, op, sext0_in, sext1_in)?));
                    }
                    // If SEXT sizes are both not bigger, go ahead and commute SUBPIECE (fallthru)
                } else if is_const(d, l1) && size_of(d, sext0_in) <= size_of(d, outvn) {
                    let val = off_of(d, l1);
                    let mut smallval = val & calc_mask(size_of(d, outvn));
                    smallval = sign_extend_sized(smallval, size_of(d, outvn), insize);
                    if val != smallval {
                        return Ok(0);
                    }
                } else {
                    return Ok(0);
                }
            }
            OpCode::CpuiIntAdd => {
                if offset != 0 {
                    return Ok(0); // Only commutes with least significant SUBPIECE
                }
                if vn(d, inp(d, longform, 0)?).is_spacebase() {
                    return Ok(0); // Deconflict with RulePtrArith
                }
            }
            OpCode::CpuiIntMult => {
                if offset != 0 {
                    return Ok(0); // Only commutes with least significant SUBPIECE
                }
            }
            // Bitwise ops, type of subpiece doesnt matter
            OpCode::CpuiIntNegate | OpCode::CpuiIntXor | OpCode::CpuiIntAnd | OpCode::CpuiIntOr => {}
            _ => return Ok(0), // Most ops don't commute
        }

        // Make sure no other piece of base is getting used
        if vn(d, base).lone_descend() != Some(op) {
            return Ok(0);
        }

        if offset == 0 {
            // Look for overlap with RuleSubZext
            if let Some(nextop) = vn(d, outvn).lone_descend() {
                if code(d, nextop) == OpCode::CpuiIntZext && size_of(d, outp(d, nextop)?) == insize {
                    return Ok(0);
                }
            }
        }

        let outsize = size_of(d, outvn);
        let pc = po(d, op).addr();
        let mut last_in: Option<VarnodeId> = None;
        let mut new_vn: Option<VarnodeId> = None;
        for i in 0..po(d, longform).num_input() {
            let v = inp(d, longform, i)?;
            if i as i32 != j {
                match new_vn {
                    Some(nv) if last_in == Some(v) => {
                        // Don't duplicate the SUBPIECE if inputs are the same
                        d.op_set_input(env, longform, nv, i)?;
                    }
                    _ => {
                        let newsub = d.new_op(2, pc); // Commuted SUBPIECE op
                        d.op_set_opcode(newsub, OpCode::CpuiSubpiece);
                        let nv = d.new_unique_out(env, outsize, newsub)?; // New varnode is SUBPIECE of old varnode
                        new_vn = Some(nv);
                        d.op_set_input(env, longform, nv, i)?;
                        d.op_set_input(env, newsub, v, 0)?; // v may be free, so set as input after setting nv
                        let c = d.new_constant(env, 4, offset as u64)?;
                        d.op_set_input(env, newsub, c, 1)?;
                        d.op_insert_before(newsub, longform)?;
                    }
                }
            }
            last_in = Some(v);
        }
        d.op_set_output(env, longform, outvn)?;
        d.op_destroy(&env.view(), op)?; // Get rid of old SUBPIECE
        Ok(1)
    }
}

rule_struct!(
    /// Commute `PIECE` with `INT_AND`, `INT_OR`, and `INT_XOR` (`RuleConcatCommute`):
    ///   - `concat( V & c, W)  =>  concat(V,W) & (c<<16 | 0xffff)`
    ///   - `concat( V, W | c)  =>  concat(V,W) | c`
    RuleConcatCommute,
    "concatcommute"
);

impl Rule for RuleConcatCommute {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiPiece]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let outsz = size_of(d, outp(d, op)?);
        if outsz > 8 {
            return Ok(0); // FIXME (C++): precision problem for constants
        }
        for i in 0..2 {
            let v = inp(d, op, i)?;
            let Some(logicop) = def_of(d, v) else { continue };
            let opc = code(d, logicop);
            let (hi, lo, val);
            if opc == OpCode::CpuiIntOr || opc == OpCode::CpuiIntXor {
                let lc = inp(d, logicop, 1)?;
                if !is_const(d, lc) {
                    continue;
                }
                let mut value = off_of(d, lc);
                if i == 0 {
                    hi = inp(d, logicop, 0)?;
                    lo = inp(d, op, 1)?;
                    value = shl(value, 8 * size_of(d, lo) as i64);
                } else {
                    hi = inp(d, op, 0)?;
                    lo = inp(d, logicop, 0)?;
                }
                val = value;
            } else if opc == OpCode::CpuiIntAnd {
                let lc = inp(d, logicop, 1)?;
                if !is_const(d, lc) {
                    continue;
                }
                let mut value = off_of(d, lc);
                if i == 0 {
                    hi = inp(d, logicop, 0)?;
                    lo = inp(d, op, 1)?;
                    value = shl(value, 8 * size_of(d, lo) as i64);
                    value |= calc_mask(size_of(d, lo));
                } else {
                    hi = inp(d, op, 0)?;
                    lo = inp(d, logicop, 0)?;
                    value |= shl(calc_mask(size_of(d, hi)), 8 * size_of(d, lo) as i64);
                }
                val = value;
            } else {
                continue;
            }
            if is_free(d, hi) || is_free(d, lo) {
                continue;
            }
            let pc = po(d, op).addr();
            let newconcat = d.new_op(2, pc);
            d.op_set_opcode(newconcat, OpCode::CpuiPiece);
            let newvn = d.new_unique_out(env, outsz, newconcat)?;
            d.op_set_input(env, newconcat, hi, 0)?;
            d.op_set_input(env, newconcat, lo, 1)?;
            d.op_insert_before(newconcat, op)?;
            d.op_set_opcode(op, opc);
            d.op_set_input(env, op, newvn, 0)?;
            let c = d.new_constant(env, size_of(d, newvn), val)?;
            d.op_set_input(env, op, c, 1)?;
            return Ok(1);
        }
        Ok(0)
    }
}

rule_struct!(
    /// Commute `PIECE` with `INT_ZEXT` (`RuleConcatZext`): `concat(zext(V),W)  =>  zext(concat(V,W))`.
    RuleConcatZext,
    "concatzext"
);

impl Rule for RuleConcatZext {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiPiece]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let hi0 = inp(d, op, 0)?;
        let Some(zextop) = def_of(d, hi0) else { return Ok(0) };
        if code(d, zextop) != OpCode::CpuiIntZext {
            return Ok(0);
        }
        let hi = inp(d, zextop, 0)?;
        let lo = inp(d, op, 1)?;
        if is_free(d, hi) || is_free(d, lo) {
            return Ok(0);
        }

        // Create new (earlier) concat out of hi and lo
        let pc = po(d, op).addr();
        let newconcat = d.new_op(2, pc);
        d.op_set_opcode(newconcat, OpCode::CpuiPiece);
        let newvn = d.new_unique_out(env, size_of(d, hi) + size_of(d, lo), newconcat)?;
        d.op_set_input(env, newconcat, hi, 0)?;
        d.op_set_input(env, newconcat, lo, 1)?;
        d.op_insert_before(newconcat, op)?;

        // Change original op into a ZEXT
        d.op_remove_input(&env.view(), op, 1);
        d.op_set_input(env, op, newvn, 0)?;
        d.op_set_opcode(op, OpCode::CpuiIntZext);
        Ok(1)
    }
}

rule_struct!(
    /// Commute `INT_ZEXT` with `INT_RIGHT` (`RuleZextCommute`): `zext(V) >> W  =>  zext(V >> W)`.
    RuleZextCommute,
    "zextcommute"
);

impl Rule for RuleZextCommute {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntRight]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let zextvn = inp(d, op, 0)?;
        let Some(zextop) = def_of(d, zextvn) else { return Ok(0) };
        if code(d, zextop) != OpCode::CpuiIntZext {
            return Ok(0);
        }
        let zextin = inp(d, zextop, 0)?;
        if is_free(d, zextin) {
            return Ok(0);
        }
        let savn = inp(d, op, 1)?;
        if !is_const(d, savn) && is_free(d, savn) {
            return Ok(0);
        }

        let pc = po(d, op).addr();
        let newop = d.new_op(2, pc);
        d.op_set_opcode(newop, OpCode::CpuiIntRight);
        let newout = d.new_unique_out(env, size_of(d, zextin), newop)?;
        d.op_remove_input(&env.view(), op, 1);
        d.op_set_input(env, op, newout, 0)?;
        d.op_set_opcode(op, OpCode::CpuiIntZext);
        d.op_set_input(env, newop, zextin, 0)?;
        d.op_set_input(env, newop, savn, 1)?;
        d.op_insert_before(newop, op)?;
        Ok(1)
    }
}

rule_struct!(
    /// Simplify multiple `INT_ZEXT` operations (`RuleZextShiftZext`): `zext( zext(V) << c )  => zext(V) << c`.
    RuleZextShiftZext,
    "zextshiftzext"
);

impl Rule for RuleZextShiftZext {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntZext]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let invn = inp(d, op, 0)?;
        let Some(shiftop) = def_of(d, invn) else { return Ok(0) };
        if code(d, shiftop) == OpCode::CpuiIntZext {
            // Check for ZEXT( ZEXT( a ) )
            let v = inp(d, shiftop, 0)?;
            if is_free(d, v) && !is_const(d, v) {
                return Ok(0);
            }
            if vn(d, invn).lone_descend() != Some(op) {
                return Ok(0); // Only propagate if -op- is only use of -invn-
            }
            d.op_set_input(env, op, v, 0)?;
            return Ok(1);
        }
        if code(d, shiftop) != OpCode::CpuiIntLeft {
            return Ok(0);
        }
        let sh1 = inp(d, shiftop, 1)?;
        if !is_const(d, sh1) {
            return Ok(0);
        }
        let Some(zext2op) = def_of(d, inp(d, shiftop, 0)?) else { return Ok(0) };
        if code(d, zext2op) != OpCode::CpuiIntZext {
            return Ok(0);
        }
        let rootvn = inp(d, zext2op, 0)?;
        if is_free(d, rootvn) {
            return Ok(0);
        }

        let sa = off_of(d, sh1);
        let z2out = outp(d, zext2op)?;
        if sa > 8 * (size_of(d, z2out) - size_of(d, rootvn)) as u64 {
            return Ok(0); // Shift might lose bits off the top
        }
        let pc = po(d, op).addr();
        let newop = d.new_op(1, pc);
        d.op_set_opcode(newop, OpCode::CpuiIntZext);
        let outsize = size_of(d, outp(d, op)?);
        let outvn = d.new_unique_out(env, outsize, newop)?;
        d.op_set_input(env, newop, rootvn, 0)?;
        d.op_set_opcode(op, OpCode::CpuiIntLeft);
        d.op_set_input(env, op, outvn, 0)?;
        let c = d.new_constant(env, 4, sa)?;
        d.op_insert_input(env, op, c, 1)?;
        d.op_insert_before(newop, op)?;
        Ok(1)
    }
}

rule_struct!(
    /// Simplify concatenation with zero (`RuleConcatZero`): `concat(V,0)  =>  zext(V) << c`.
    RuleConcatZero,
    "concatzero"
);

impl Rule for RuleConcatZero {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiPiece]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let lo = inp(d, op, 1)?;
        if !is_const(d, lo) || off_of(d, lo) != 0 {
            return Ok(0);
        }
        let sa = 8 * size_of(d, lo);
        let highvn = inp(d, op, 0)?;
        if is_const(d, highvn) && off_of(d, highvn) == 0 {
            return Ok(0);
        }
        let pc = po(d, op).addr();
        let newop = d.new_op(1, pc);
        let outsize = size_of(d, outp(d, op)?);
        let outvn = d.new_unique_out(env, outsize, newop)?;
        d.op_set_opcode(newop, OpCode::CpuiIntZext);
        d.op_set_opcode(op, OpCode::CpuiIntLeft);
        d.op_set_input(env, op, outvn, 0)?;
        let c = d.new_constant(env, 4, sa as u64)?;
        d.op_set_input(env, op, c, 1)?;
        d.op_set_input(env, newop, highvn, 0)?;
        d.op_insert_before(newop, op)?;
        Ok(1)
    }
}

rule_struct!(
    /// Simplify concatenation of extended value (`RuleConcatLeftShift`):
    /// `concat(V, zext(W) << c)  =>  concat( concat(V,W), 0)`.
    RuleConcatLeftShift,
    "concatleftshift"
);

impl Rule for RuleConcatLeftShift {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiPiece]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let vn2 = inp(d, op, 1)?;
        let Some(shiftop) = def_of(d, vn2) else { return Ok(0) };
        if code(d, shiftop) != OpCode::CpuiIntLeft {
            return Ok(0);
        }
        let sh1 = inp(d, shiftop, 1)?;
        if !is_const(d, sh1) {
            return Ok(0); // Must be a constant shift
        }
        let mut sa = off_of(d, sh1) as i32;
        if (sa & 7) != 0 {
            return Ok(0); // Not a multiple of 8
        }
        let tmpvn = inp(d, shiftop, 0)?;
        let Some(zextop) = def_of(d, tmpvn) else { return Ok(0) };
        if code(d, zextop) != OpCode::CpuiIntZext {
            return Ok(0);
        }
        let b = inp(d, zextop, 0)?;
        if is_free(d, b) {
            return Ok(0);
        }
        let vn1 = inp(d, op, 0)?;
        if is_free(d, vn1) {
            return Ok(0);
        }
        sa /= 8; // bits to bytes
        if sa + size_of(d, b) != size_of(d, tmpvn) {
            return Ok(0); // Must shift to most sig boundary
        }

        let pc = po(d, op).addr();
        let newop = d.new_op(2, pc);
        d.op_set_opcode(newop, OpCode::CpuiPiece);
        let newout = d.new_unique_out(env, size_of(d, vn1) + size_of(d, b), newop)?;
        d.op_set_input(env, newop, vn1, 0)?;
        d.op_set_input(env, newop, b, 1)?;
        d.op_insert_before(newop, op)?;
        d.op_set_input(env, op, newout, 0)?;
        let rest = size_of(d, outp(d, op)?) - size_of(d, newout);
        let c = d.new_constant(env, rest, 0)?;
        d.op_set_input(env, op, c, 1)?;
        Ok(1)
    }
}

rule_struct!(
    /// Simplify `INT_ZEXT` applied to `SUBPIECE` expressions (`RuleSubZext`):
    ///  - `zext( sub( V, 0) )        =>    V & mask`
    ///  - `zext( sub( V, c)          =>    (V >> c*8) & mask`
    ///  - `zext( sub( V, c) >> d )   =>    (V >> (c*8+d)) & mask`
    RuleSubZext,
    "subzext"
);

impl Rule for RuleSubZext {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntZext]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let subvn = inp(d, op, 0)?;
        let Some(subop) = def_of(d, subvn) else { return Ok(0) };
        let opsize = size_of(d, outp(d, op)?);
        if code(d, subop) == OpCode::CpuiSubpiece {
            let basevn = inp(d, subop, 0)?;
            if is_free(d, basevn) {
                return Ok(0);
            }
            if size_of(d, basevn) != opsize {
                return Ok(0); // Truncating then extending to same size
            }
            if size_of(d, basevn) > 8 {
                return Ok(0);
            }
            let cutvn = inp(d, subop, 1)?;
            if off_of(d, cutvn) != 0 {
                // If truncating from middle
                if vn(d, subvn).lone_descend() != Some(op) {
                    return Ok(0); // and there is no other use of the truncated value
                }
                let newvn = d.new_unique(env, size_of(d, basevn), None)?;
                let right_val = off_of(d, cutvn).wrapping_mul(8);
                let cutsize = size_of(d, cutvn);
                d.op_set_input(env, op, newvn, 0)?;
                d.op_set_opcode(subop, OpCode::CpuiIntRight); // Convert the truncation to a shift
                let c = d.new_constant(env, cutsize, right_val)?;
                d.op_set_input(env, subop, c, 1)?;
                d.op_set_output(env, subop, newvn)?;
            } else {
                d.op_set_input(env, op, basevn, 0)?; // Otherwise, bypass the truncation entirely
            }
            let val = calc_mask(size_of(d, subvn));
            let constvn = d.new_constant(env, size_of(d, basevn), val)?;
            d.op_set_opcode(op, OpCode::CpuiIntAnd);
            d.op_insert_input(env, op, constvn, 1)?;
            return Ok(1);
        } else if code(d, subop) == OpCode::CpuiIntRight {
            let shiftop = subop;
            let sh1 = inp(d, shiftop, 1)?;
            if !is_const(d, sh1) {
                return Ok(0);
            }
            let midvn = inp(d, shiftop, 0)?;
            let Some(subop) = def_of(d, midvn) else { return Ok(0) };
            if code(d, subop) != OpCode::CpuiSubpiece {
                return Ok(0);
            }
            let basevn = inp(d, subop, 0)?;
            if is_free(d, basevn) {
                return Ok(0);
            }
            if size_of(d, basevn) != opsize {
                return Ok(0); // Truncating then extending to same size
            }
            if vn(d, midvn).lone_descend() != Some(shiftop) {
                return Ok(0);
            }
            if vn(d, subvn).lone_descend() != Some(op) {
                return Ok(0);
            }
            let mut val = calc_mask(size_of(d, midvn)); // Mask based on truncated size
            let mut sa = off_of(d, sh1); // The shift shrinks the mask even further
            val = super::shr(val, sa as i64);
            sa = sa.wrapping_add(off_of(d, inp(d, subop, 1)?).wrapping_mul(8)); // The total shift = truncation + small shift
            let newvn = d.new_unique(env, size_of(d, basevn), None)?;
            d.op_set_input(env, op, newvn, 0)?;
            d.op_set_input(env, shiftop, basevn, 0)?; // Shift the full value, instead of the truncated value
            let c = d.new_constant(env, size_of(d, sh1), sa)?; // by the combined amount
            d.op_set_input(env, shiftop, c, 1)?;
            d.op_set_output(env, shiftop, newvn)?;
            let constvn = d.new_constant(env, size_of(d, basevn), val)?;
            d.op_set_opcode(op, OpCode::CpuiIntAnd); // Turn the ZEXT into an AND
            d.op_insert_input(env, op, constvn, 1)?; // With the appropriate mask
            return Ok(1);
        }
        Ok(0)
    }
}

rule_struct!(
    /// Simplify composition of `SUBPIECE` with `INT_ZEXT`, `INT_SEXT`, and `INT_AND`
    /// (`RuleSubCancel`). The `SUBPIECE` may partially or wholly cancel out the extension or
    /// `INT_AND`:
    ///  - `sub(zext(V),0)  =>  zext(V)`
    ///  - `sub(zext(V),0)  =>  V`
    ///  - `sub(zext(V),0)  =>  sub(V)`
    ///  - `sub(V & 0xffff, 0)  =>  sub(V)`
    ///
    /// This also supports the corner case `sub(zext(V),c)  =>  0  when c is big enough`.
    RuleSubCancel,
    "subcancel"
);

impl Rule for RuleSubCancel {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiSubpiece]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let base = inp(d, op, 0)?;
        let Some(extop) = def_of(d, base) else { return Ok(0) };
        let mut opc = code(d, extop);
        if opc != OpCode::CpuiIntZext && opc != OpCode::CpuiIntSext && opc != OpCode::CpuiIntAnd {
            return Ok(0);
        }
        let offset = off_of(d, inp(d, op, 1)?) as i32;
        let outsize = size_of(d, outp(d, op)?);

        if opc == OpCode::CpuiIntAnd {
            let cvn = inp(d, extop, 1)?;
            if offset == 0 && is_const(d, cvn) && off_of(d, cvn) == calc_mask(outsize) {
                let thruvn = inp(d, extop, 0)?;
                if !is_free(d, thruvn) {
                    d.op_set_input(env, op, thruvn, 0)?;
                    return Ok(1);
                }
            }
            return Ok(0);
        }
        let insize = size_of(d, base);
        let mut thruvn = inp(d, extop, 0)?;
        let farinsize = size_of(d, thruvn);

        if offset == 0 {
            // If SUBPIECE is of least sig part, something still comes through
            if is_free(d, thruvn) {
                if is_const(d, thruvn) && insize > 8 && outsize == farinsize {
                    // If we have a constant that is too big to represent, and the elimination is total
                    opc = OpCode::CpuiCopy; // go ahead and do elimination
                    thruvn = d.new_constant(env, size_of(d, thruvn), off_of(d, thruvn))?; // with new constant varnode
                } else {
                    return Ok(0); // If original is constant or undefined don't proceed
                }
            } else if outsize == farinsize {
                opc = OpCode::CpuiCopy; // Total elimination of extension
            } else if outsize < farinsize {
                opc = OpCode::CpuiSubpiece;
            }
        } else if opc == OpCode::CpuiIntZext && farinsize <= offset {
            // output contains nothing of original input
            opc = OpCode::CpuiCopy; // Nothing but zero coming through
            thruvn = d.new_constant(env, outsize, 0)?;
        } else {
            return Ok(0); // Missing one case here
        }

        d.op_set_opcode(op, opc); // SUBPIECE <- EXT replaced with one op
        d.op_set_input(env, op, thruvn, 0)?;

        if opc != OpCode::CpuiSubpiece {
            d.op_remove_input(&env.view(), op, 1); // ZEXT, SEXT, or COPY has only 1 input
        }
        Ok(1)
    }
}

rule_struct!(
    /// Simplify `SUBPIECE` applied to `INT_LEFT` (`RuleShiftSub`): `sub( V << 8*k, c)  =>  sub(V,c-k)`.
    RuleShiftSub,
    "shiftsub"
);

impl Rule for RuleShiftSub {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiSubpiece]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let Some(shiftop) = def_of(d, inp(d, op, 0)?) else { return Ok(0) };
        if code(d, shiftop) != OpCode::CpuiIntLeft {
            return Ok(0);
        }
        let sa = inp(d, shiftop, 1)?;
        if !is_const(d, sa) {
            return Ok(0);
        }
        let n = off_of(d, sa) as i32;
        if (n & 7) != 0 {
            return Ok(0); // Must shift by a multiple of 8 bits
        }
        let cvn = inp(d, op, 1)?;
        let mut c = off_of(d, cvn) as i32;
        let v = inp(d, shiftop, 0)?;
        if is_free(d, v) {
            return Ok(0);
        }
        let insize = size_of(d, v);
        let outsize = size_of(d, outp(d, op)?);
        c -= n / 8;
        if c < 0 || c + outsize > insize {
            // Check if this is a natural truncation
            return Ok(0);
        }
        d.op_set_input(env, op, v, 0)?;
        let cc = d.new_constant(env, size_of(d, cvn), c as u64)?;
        d.op_set_input(env, op, cc, 1)?;
        Ok(1)
    }
}

rule_struct!(
    /// Simplify break and rejoin (`RuleHumptyDumpty`): `concat( sub(V,c), sub(V,0) )  =>  V`.
    /// There is also the variation `concat( sub(V,c), sub(V,d) )  => sub(V,d)`.
    RuleHumptyDumpty,
    "humptydumpty"
);

impl Rule for RuleHumptyDumpty {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiPiece]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        // op is something "put together"
        let vn1 = inp(d, op, 0)?;
        let Some(sub1) = def_of(d, vn1) else { return Ok(0) };
        if code(d, sub1) != OpCode::CpuiSubpiece {
            return Ok(0); // from piece1
        }
        let vn2 = inp(d, op, 1)?;
        let Some(sub2) = def_of(d, vn2) else { return Ok(0) };
        if code(d, sub2) != OpCode::CpuiSubpiece {
            return Ok(0); // from piece2
        }

        let root = inp(d, sub1, 0)?;
        if root != inp(d, sub2, 0)? {
            return Ok(0); // pieces of the same whole
        }

        let pos1 = off_of(d, inp(d, sub1, 1)?);
        let pos2c = inp(d, sub2, 1)?;
        let pos2 = off_of(d, pos2c);
        let size1 = size_of(d, vn1);
        let size2 = size_of(d, vn2);

        if pos1 != pos2.wrapping_add(size2 as u64) {
            return Ok(0); // Pieces do not match up
        }

        if pos2 == 0 && size1 + size2 == size_of(d, root) {
            // Pieced together whole thing
            d.op_remove_input(&env.view(), op, 1);
            d.op_set_input(env, op, root, 0)?;
            d.op_set_opcode(op, OpCode::CpuiCopy);
        } else {
            // Pieced together a larger part of the whole
            d.op_set_input(env, op, root, 0)?;
            let c = d.new_constant(env, size_of(d, pos2c), pos2)?;
            d.op_set_input(env, op, c, 1)?;
            d.op_set_opcode(op, OpCode::CpuiSubpiece);
        }
        Ok(1)
    }
}

rule_struct!(
    /// Simplify join and break apart (`RuleDumptyHump`): `sub( concat(V,W), c)  =>  sub(W,c)`.
    /// Depending on c, there are other variants:
    ///  - `sub( concat(V,W), 0)  =>  W`
    ///  - `sub( concat(V,W), c)  =>  V`
    ///  - `sub( concat(V,W), c)  =>  sub(V,c)`
    RuleDumptyHump,
    "dumptyhump"
);

impl Rule for RuleDumptyHump {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiSubpiece]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        // If we append something to a varnode and then take a subpiece that cuts off what we just
        // appended, treat whole thing as COPY
        let base = inp(d, op, 0)?;
        let Some(pieceop) = def_of(d, base) else { return Ok(0) };
        if code(d, pieceop) != OpCode::CpuiPiece {
            return Ok(0);
        }
        let mut offset = off_of(d, inp(d, op, 1)?) as i32;
        let outsize = size_of(d, outp(d, op)?);

        let vn1 = inp(d, pieceop, 0)?;
        let vn2 = inp(d, pieceop, 1)?;

        let v;
        if offset < size_of(d, vn2) {
            // Sub draws from vn2
            if offset + outsize > size_of(d, vn2) {
                return Ok(0); // Also from vn1
            }
            v = vn2;
        } else {
            // Sub draws from vn1
            v = vn1;
            offset -= size_of(d, vn2); // offset relative to vn1
        }

        if is_free(d, v) && !is_const(d, v) {
            return Ok(0);
        }
        if offset == 0 && outsize == size_of(d, v) {
            // Eliminate SUB and CONCAT altogether
            d.op_set_opcode(op, OpCode::CpuiCopy);
            d.op_remove_input(&env.view(), op, 1);
            d.op_set_input(env, op, v, 0)?; // Skip over CONCAT
        } else {
            // Eliminate CONCAT and adjust SUB
            d.op_set_input(env, op, v, 0)?; // Skip over CONCAT
            let c = d.new_constant(env, 4, offset as u64)?;
            d.op_set_input(env, op, c, 1)?;
        }
        Ok(1)
    }
}

rule_struct!(
    /// Simplify masked pieces `INT_OR`ed together (`RuleHumptyOr`): `(V & ff00) | (V & 00ff)  =>  V`.
    /// This supports the more general form `(V & W) | (V & X)  =>  V & (W|X)`.
    RuleHumptyOr,
    "humptyor"
);

impl Rule for RuleHumptyOr {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntOr]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let vn1 = inp(d, op, 0)?;
        let Some(and1) = def_of(d, vn1) else { return Ok(0) };
        let vn2 = inp(d, op, 1)?;
        let Some(and2) = def_of(d, vn2) else { return Ok(0) };
        if code(d, and1) != OpCode::CpuiIntAnd || code(d, and2) != OpCode::CpuiIntAnd {
            return Ok(0);
        }
        let mut a = inp(d, and1, 0)?;
        let mut b = inp(d, and1, 1)?;
        let mut c = inp(d, and2, 0)?;
        let dd = inp(d, and2, 1)?;
        if a == c {
            c = dd; // non-matching are b and d
        } else if a == dd {
            // non-matching are b and c
        } else if b == c {
            // non-matching are a and d
            b = a;
            a = c;
            c = dd;
        } else if b == dd {
            // non-matching are a and c
            b = a;
            a = dd;
        } else {
            return Ok(0);
        }
        // Reaching here a, matches across both ANDs, b and c are the respective other params
        // We know a is not free, because there are at least two references to it
        if is_const(d, b) && is_const(d, c) {
            let totalbits = off_of(d, b) | off_of(d, c);
            if totalbits == calc_mask(size_of(d, a)) {
                // Between the two sides, we get all bits of a. Convert to COPY
                d.op_set_opcode(op, OpCode::CpuiCopy);
                d.op_remove_input(&env.view(), op, 1);
                d.op_set_input(env, op, a, 0)?;
            } else {
                // We get some bits, but not all. Convert to an AND
                d.op_set_opcode(op, OpCode::CpuiIntAnd);
                d.op_set_input(env, op, a, 0)?;
                let newconst = d.new_constant(env, size_of(d, a), totalbits)?;
                d.op_set_input(env, op, newconst, 1)?;
            }
        } else {
            if !vn(d, b).is_heritage_known() || !vn(d, c).is_heritage_known() {
                return Ok(0);
            }
            let a_mask = vn(d, a).nz_mask();
            if (vn(d, b).nz_mask() & a_mask) == 0 {
                return Ok(0); // RuleAndDistribute would reverse us
            }
            if (vn(d, c).nz_mask() & a_mask) == 0 {
                return Ok(0); // RuleAndDistribute would reverse us
            }
            let pc = po(d, op).addr();
            let new_or_op = d.new_op(2, pc);
            d.op_set_opcode(new_or_op, OpCode::CpuiIntOr);
            let or_vn = d.new_unique_out(env, size_of(d, a), new_or_op)?;
            d.op_set_input(env, new_or_op, b, 0)?;
            d.op_set_input(env, new_or_op, c, 1)?;
            d.op_insert_before(new_or_op, op)?;
            d.op_set_input(env, op, a, 0)?;
            d.op_set_input(env, op, or_vn, 1)?;
            d.op_set_opcode(op, OpCode::CpuiIntAnd);
        }
        Ok(1)
    }
}
