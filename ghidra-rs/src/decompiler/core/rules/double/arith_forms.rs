//! The arithmetic forms of `double.cc`: `AddForm`, `SubForm`, `LogicalForm`, `ShiftForm` and
//! `MultForm`. Each is overlaid on the data-flow starting from a known double precision input;
//! the first that matches rewrites the pieces into one operation on the logical whole.

use crate::decompiler::core::address::calc_mask;
use crate::decompiler::core::error::CoreResult;
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{OpId, VarnodeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::split_varnode::SplitVarnode;
use super::{code, def_of, inp, is_const, outp, po, slot_of, vn};

/// The two pieces of a `SplitVarnode` that has both.
fn pieces(s: &SplitVarnode) -> CoreResult<(VarnodeId, VarnodeId)> {
    match (s.hi(), s.lo()) {
        (Some(h), Some(l)) => Ok((h, l)),
        _ => Err(crate::decompiler::core::error::CoreError::low("Double precision form without both pieces")),
    }
}

/// The only way `lo2` can be absent when a form is applied is a bug in `verify`.
fn need(v: Option<VarnodeId>) -> CoreResult<VarnodeId> {
    v.ok_or_else(|| crate::decompiler::core::error::CoreError::low("Double precision form is missing a piece"))
}

/// Double precision add: `hi1, lo1` is a known pair and we look for
/// `reshi = hi1 + hi2 + hizext` (two variants), `hizext = zext(bool)`,
/// `bool = (-lo1 <= lo2)` or `(-lo2 <= lo1)`, `reslo = lo1 + lo2` (`AddForm`).
#[derive(Clone, Debug, Default)]
pub struct AddForm {
    hi1: VarnodeId,
    hi2: Option<VarnodeId>,
    lo1: VarnodeId,
    lo2: Option<VarnodeId>,
    reshi: VarnodeId,
    reslo: VarnodeId,
    negconst: u64,
    indoub: SplitVarnode,
    outdoub: SplitVarnode,
}

impl AddForm {
    /// If `op` matches a CARRY construction based on `lo1` (i.e. `CARRY(x,lo1)`), set `lo2` (and
    /// `negconst` if `lo2` is a constant) to the corresponding part of the carry (`checkForCarry`).
    fn check_for_carry(&mut self, d: &Funcdata, op: OpId) -> CoreResult<bool> {
        if code(d, op) != OpCode::CpuiIntZext {
            return Ok(false);
        }
        let Some(carryop) = def_of(d, inp(d, op, 0)?) else { return Ok(false) };
        match code(d, carryop) {
            OpCode::CpuiIntCarry => {
                // Normal CARRY form
                let (c0, c1) = (inp(d, carryop, 0)?, inp(d, carryop, 1)?);
                let lo2 = if c0 == self.lo1 {
                    c1
                } else if c1 == self.lo1 {
                    c0
                } else {
                    return Ok(false);
                };
                self.lo2 = Some(lo2);
                Ok(!is_const(d, lo2))
            }
            OpCode::CpuiIntLess => {
                // Possible CARRY
                let tmpvn = inp(d, carryop, 0)?;
                if is_const(d, tmpvn) {
                    if inp(d, carryop, 1)? != self.lo1 {
                        return Ok(false);
                    }
                    // In constant forms, the <= will get converted to a <. Note the lessthan to less
                    // conversion adds 1 then the 2's complement subtracts 1 and negates, so all we
                    // really need to do is negate
                    self.negconst = (!vn(d, tmpvn).offset()) & calc_mask(vn(d, self.lo1).size());
                    self.lo2 = None;
                    return Ok(true);
                }
                if vn(d, tmpvn).is_written() {
                    // Calculate CARRY relative to result of loadd
                    let Some(loadd_op) = def_of(d, tmpvn) else { return Ok(false) };
                    if code(d, loadd_op) != OpCode::CpuiIntAdd {
                        return Ok(false);
                    }
                    let (a0, a1) = (inp(d, loadd_op, 0)?, inp(d, loadd_op, 1)?);
                    let othervn = if a0 == self.lo1 {
                        a1
                    } else if a1 == self.lo1 {
                        a0
                    } else {
                        return Ok(false); // One side of the add must be lo1
                    };
                    if is_const(d, othervn) {
                        self.negconst = vn(d, othervn).offset();
                        self.lo2 = None;
                        let relvn = inp(d, carryop, 1)?;
                        if relvn == self.lo1 {
                            return Ok(true); // Comparison can be relative to lo1
                        }
                        if !is_const(d, relvn) {
                            return Ok(false);
                        }
                        return Ok(vn(d, relvn).offset() == self.negconst); // Otherwise must be relative to (constant)lo2
                    }
                    self.lo2 = Some(othervn); // Other side of putative loadd must be lo2
                    let compvn = inp(d, carryop, 1)?;
                    if compvn == othervn || compvn == self.lo1 {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            OpCode::CpuiIntNotequal => {
                // Possible CARRY against -1
                let c = inp(d, carryop, 1)?;
                if !is_const(d, c) {
                    return Ok(false);
                }
                if inp(d, carryop, 0)? != self.lo1 {
                    return Ok(false);
                }
                if vn(d, c).offset() != 0 {
                    return Ok(false);
                }
                self.negconst = calc_mask(vn(d, self.lo1).size()); // Original CARRY constant must have been -1
                self.lo2 = None;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    /// Given the known pair `(h, l)` and the `INT_ADD` `op` reading `h`, recover the other input
    /// and the output (`AddForm::verify`).
    pub fn verify(&mut self, d: &Funcdata, h: VarnodeId, l: VarnodeId, op: OpId) -> CoreResult<bool> {
        self.hi1 = h;
        self.lo1 = l;
        let slot1 = slot_of(d, op, h)?;
        for i in 0..3 {
            let (reshi, hizext1, hizext2): (VarnodeId, VarnodeId, Option<VarnodeId>);
            if i == 0 {
                // Assume we have to descend one more add
                let Some(add2) = vn(d, outp(d, op)?).lone_descend() else { continue };
                if code(d, add2) != OpCode::CpuiIntAdd {
                    continue;
                }
                reshi = outp(d, add2)?;
                hizext1 = inp(d, op, 1 - slot1)?;
                hizext2 = Some(inp(d, add2, 1 - slot_of(d, add2, outp(d, op)?)?)?);
            } else if i == 1 {
                // Assume we are at the bottom most of two adds
                let tmpvn = inp(d, op, 1 - slot1)?;
                let Some(add2) = def_of(d, tmpvn) else { continue };
                if code(d, add2) != OpCode::CpuiIntAdd {
                    continue;
                }
                reshi = outp(d, op)?;
                hizext1 = inp(d, add2, 0)?;
                hizext2 = Some(inp(d, add2, 1)?);
            } else {
                // Assume there is only one add, with second implied add by 0
                reshi = outp(d, op)?;
                hizext1 = inp(d, op, 1 - slot1)?;
                hizext2 = None;
            }
            for j in 0..2 {
                let zextop;
                let hi2;
                if i == 2 {
                    // hi2 is an implied 0
                    let Some(z) = def_of(d, hizext1) else { continue };
                    zextop = z;
                    hi2 = None;
                } else if j == 0 {
                    let Some(z) = def_of(d, hizext1) else { continue };
                    zextop = z;
                    hi2 = hizext2;
                } else {
                    let Some(z) = hizext2.and_then(|v| def_of(d, v)) else { continue };
                    zextop = z;
                    hi2 = Some(hizext1);
                }
                self.hi2 = hi2;
                if !self.check_for_carry(d, zextop)? {
                    continue; // Calculate lo2 and negconst
                }
                for &loadd in vn(d, self.lo1).descend() {
                    if code(d, loadd) != OpCode::CpuiIntAdd {
                        continue;
                    }
                    let tmpvn = inp(d, loadd, 1 - slot_of(d, loadd, self.lo1)?)?;
                    match self.lo2 {
                        None => {
                            if !is_const(d, tmpvn) {
                                continue;
                            }
                            if vn(d, tmpvn).offset() != self.negconst {
                                continue; // Must add same constant used to calculate CARRY
                            }
                            self.lo2 = Some(tmpvn);
                        }
                        Some(lo2) if is_const(d, lo2) => {
                            if !is_const(d, tmpvn) {
                                continue;
                            }
                            if vn(d, lo2).offset() != vn(d, tmpvn).offset() {
                                continue;
                            }
                        }
                        Some(lo2) => {
                            if tmpvn != lo2 {
                                continue; // Must add same value used to calculate CARRY
                            }
                        }
                    }
                    self.reshi = reshi;
                    self.reslo = outp(d, loadd)?;
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Verify the form and rewrite it as a logical `INT_ADD` (`AddForm::applyRule`).
    pub fn apply_rule(
        &mut self,
        i: &SplitVarnode,
        op: OpId,
        workishi: bool,
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
    ) -> CoreResult<bool> {
        if !workishi || !i.has_both_pieces() {
            return Ok(false);
        }
        let mut in_ = *i;
        let (h, l) = pieces(&in_)?;
        if !self.verify(d, h, l, op)? {
            return Ok(false);
        }
        self.indoub.init_partial(d, in_.size(), need(self.lo2)?, self.hi2);
        if self.indoub.exceeds_const_precision() {
            return Ok(false);
        }
        self.outdoub.init_partial(d, in_.size(), self.reslo, Some(self.reshi));
        let Some(existop) = SplitVarnode::prepare_binary_op(d, &mut self.outdoub, &mut in_, &mut self.indoub)? else {
            return Ok(false);
        };
        SplitVarnode::create_binary_op(d, env, &mut self.outdoub, &mut in_, &mut self.indoub, existop, OpCode::CpuiIntAdd)?;
        Ok(true)
    }
}

/// Double precision subtraction: with `hi1, lo1` known, look for
/// `reshi = hi1 + -hi2 + - zext(lo1 < lo2)` and `reslo = lo1 + -lo2` (`SubForm`).
#[derive(Clone, Debug, Default)]
pub struct SubForm {
    hi2: VarnodeId,
    lo1: VarnodeId,
    lo2: VarnodeId,
    reshi: VarnodeId,
    reslo: VarnodeId,
    indoub: SplitVarnode,
    outdoub: SplitVarnode,
}

impl SubForm {
    /// Recover the other input and the output of a double precision subtraction (`SubForm::verify`).
    pub fn verify(&mut self, d: &Funcdata, h: VarnodeId, l: VarnodeId, op: OpId) -> CoreResult<bool> {
        let hi1 = h;
        self.lo1 = l;
        let slot1 = slot_of(d, op, hi1)?;
        for i in 0..2 {
            let (reshi, hineg1, hineg2);
            if i == 0 {
                // Assume we have to descend one more add
                let Some(add2) = vn(d, outp(d, op)?).lone_descend() else { continue };
                if code(d, add2) != OpCode::CpuiIntAdd {
                    continue;
                }
                reshi = outp(d, add2)?;
                hineg1 = inp(d, op, 1 - slot1)?;
                hineg2 = inp(d, add2, 1 - slot_of(d, add2, outp(d, op)?)?)?;
            } else {
                let tmpvn = inp(d, op, 1 - slot1)?;
                let Some(add2) = def_of(d, tmpvn) else { continue };
                if code(d, add2) != OpCode::CpuiIntAdd {
                    continue;
                }
                reshi = outp(d, op)?;
                hineg1 = inp(d, add2, 0)?;
                hineg2 = inp(d, add2, 1)?;
            }
            let (Some(neg1), Some(neg2)) = (def_of(d, hineg1), def_of(d, hineg2)) else { continue };
            if !d.graph.ir.obank[neg1].verify_mult_neg_one(&d.graph.ir.vbank) || !d.graph.ir.obank[neg2].verify_mult_neg_one(&d.graph.ir.vbank) {
                continue;
            }
            let hizext1 = inp(d, neg1, 0)?;
            let hizext2 = inp(d, neg2, 0)?;
            for j in 0..2 {
                let (zextop, hi2) = if j == 0 {
                    let Some(z) = def_of(d, hizext1) else { continue };
                    (z, hizext2)
                } else {
                    let Some(z) = def_of(d, hizext2) else { continue };
                    (z, hizext1)
                };
                if code(d, zextop) != OpCode::CpuiIntZext {
                    continue;
                }
                let Some(lessop) = def_of(d, inp(d, zextop, 0)?) else { continue };
                if code(d, lessop) != OpCode::CpuiIntLess {
                    continue;
                }
                if inp(d, lessop, 0)? != self.lo1 {
                    continue;
                }
                let lo2 = inp(d, lessop, 1)?;
                for &loadd in vn(d, self.lo1).descend() {
                    if code(d, loadd) != OpCode::CpuiIntAdd {
                        continue;
                    }
                    let tmpvn = inp(d, loadd, 1 - slot_of(d, loadd, self.lo1)?)?;
                    let Some(negop) = def_of(d, tmpvn) else { continue };
                    if !d.graph.ir.obank[negop].verify_mult_neg_one(&d.graph.ir.vbank) {
                        continue;
                    }
                    if inp(d, negop, 0)? != lo2 {
                        continue;
                    }
                    self.lo2 = lo2;
                    self.hi2 = hi2;
                    self.reshi = reshi;
                    self.reslo = outp(d, loadd)?;
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// Verify the form and rewrite it as a logical `INT_SUB` (`SubForm::applyRule`).
    pub fn apply_rule(
        &mut self,
        i: &SplitVarnode,
        op: OpId,
        workishi: bool,
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
    ) -> CoreResult<bool> {
        if !workishi || !i.has_both_pieces() {
            return Ok(false);
        }
        let mut in_ = *i;
        let (h, l) = pieces(&in_)?;
        if !self.verify(d, h, l, op)? {
            return Ok(false);
        }
        self.indoub.init_partial(d, in_.size(), self.lo2, Some(self.hi2));
        if self.indoub.exceeds_const_precision() {
            return Ok(false);
        }
        self.outdoub.init_partial(d, in_.size(), self.reslo, Some(self.reshi));
        let Some(existop) = SplitVarnode::prepare_binary_op(d, &mut self.outdoub, &mut in_, &mut self.indoub)? else {
            return Ok(false);
        };
        SplitVarnode::create_binary_op(d, env, &mut self.outdoub, &mut in_, &mut self.indoub, existop, OpCode::CpuiIntSub)?;
        Ok(true)
    }
}

/// Double precision logical operation: `reshi = hi1 OP hi2`, `reslo = lo1 OP lo2` where `OP` is
/// one of `INT_AND`, `INT_OR`, `INT_XOR` (`LogicalForm`).
#[derive(Clone, Debug, Default)]
pub struct LogicalForm {
    in_: SplitVarnode,
    loop_: Option<OpId>,
    hiop: Option<OpId>,
    hi1: VarnodeId,
    hi2: VarnodeId,
    lo1: VarnodeId,
    lo2: VarnodeId,
    indoub: SplitVarnode,
    outdoub: SplitVarnode,
}

impl LogicalForm {
    /// Look for the op computing the most significant part of the result for which `loop_`
    /// computes the least significant part. Returns 0 if an op was found, -1 if one can't be found
    /// unambiguously, -2 if no op exists (`findHiMatch`).
    fn find_hi_match(&mut self, d: &Funcdata) -> CoreResult<i32> {
        let loop_ = need_op(self.loop_)?;
        let lo1tmp = need(self.in_.lo())?;
        let vn2 = inp(d, loop_, 1 - slot_of(d, loop_, lo1tmp)?)?;

        let mut out = SplitVarnode::new();
        if out.in_hand_lo_out(d, lo1tmp)? {
            // If we already know what the double precision output looks like
            let hi = need(out.hi())?;
            if let Some(maybeop) = def_of(d, hi) {
                // Just look at construction of hi precision
                if code(d, maybeop) == code(d, loop_) {
                    if inp(d, maybeop, 0)? == self.hi1 {
                        if is_const(d, inp(d, maybeop, 1)?) == is_const(d, vn2) {
                            self.hiop = Some(maybeop);
                            return Ok(0);
                        }
                    } else if inp(d, maybeop, 1)? == self.hi1 && is_const(d, inp(d, maybeop, 0)?) == is_const(d, vn2) {
                        self.hiop = Some(maybeop);
                        return Ok(0);
                    }
                }
            }
        }

        if !is_const(d, vn2) {
            let mut in2 = SplitVarnode::new();
            if in2.in_hand_lo(d, vn2)? {
                // If we already know what the other double precision input looks like
                for &maybeop in vn(d, need(in2.hi())?).descend() {
                    if code(d, maybeop) == code(d, loop_) && (inp(d, maybeop, 0)? == self.hi1 || inp(d, maybeop, 1)? == self.hi1) {
                        self.hiop = Some(maybeop);
                        return Ok(0);
                    }
                }
            }
            return Ok(-1);
        }
        let mut count = 0;
        let mut lastop = None;
        for &maybeop in vn(d, self.hi1).descend() {
            if code(d, maybeop) == code(d, loop_) && is_const(d, inp(d, maybeop, 1)?) {
                count += 1;
                if count > 1 {
                    break;
                }
                lastop = Some(maybeop);
            }
        }
        if count == 1 {
            self.hiop = lastop;
            return Ok(0);
        }
        if count > 1 {
            return Ok(-1); // Couldn't distinguish between multiple possibilities
        }
        Ok(-2)
    }

    /// Recover the other input and the output of a double precision logical op (`verify`).
    pub fn verify(&mut self, d: &Funcdata, h: VarnodeId, l: VarnodeId, lop: OpId) -> CoreResult<bool> {
        self.loop_ = Some(lop);
        self.lo1 = l;
        self.hi1 = h;
        if self.find_hi_match(d)? != 0 {
            return Ok(false);
        }
        // We found a matching lo precision operation
        let hiop = need_op(self.hiop)?;
        self.lo2 = inp(d, lop, 1 - slot_of(d, lop, self.lo1)?)?;
        self.hi2 = inp(d, hiop, 1 - slot_of(d, hiop, self.hi1)?)?;
        let (lo1, lo2, hi1, hi2) = (self.lo1, self.lo2, self.hi1, self.hi2);
        if lo2 == lo1 || lo2 == hi1 || hi2 == hi1 || hi2 == lo1 {
            return Ok(false); // No manipulation of itself
        }
        Ok(lo2 != hi2)
    }

    /// Verify the form and rewrite it as one logical op of the same op-code (`applyRule`).
    pub fn apply_rule(
        &mut self,
        i: &SplitVarnode,
        lop: OpId,
        workishi: bool,
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
    ) -> CoreResult<bool> {
        if workishi || !i.has_both_pieces() {
            return Ok(false);
        }
        self.in_ = *i;
        let mut in_ = *i;
        let (h, l) = pieces(&in_)?;
        if !self.verify(d, h, l, lop)? {
            return Ok(false);
        }
        let (loop_, hiop) = (need_op(self.loop_)?, need_op(self.hiop)?);
        self.outdoub.init_partial(d, in_.size(), outp(d, loop_)?, Some(outp(d, hiop)?));
        self.indoub.init_partial(d, in_.size(), self.lo2, Some(self.hi2));
        if self.indoub.exceeds_const_precision() {
            return Ok(false);
        }
        let Some(existop) = SplitVarnode::prepare_binary_op(d, &mut self.outdoub, &mut in_, &mut self.indoub)? else {
            return Ok(false);
        };
        let opc = code(d, loop_);
        SplitVarnode::create_binary_op(d, env, &mut self.outdoub, &mut in_, &mut self.indoub, existop, opc)?;
        Ok(true)
    }
}

/// A set op slot that `verify` must have filled.
fn need_op(o: Option<OpId>) -> CoreResult<OpId> {
    o.ok_or_else(|| crate::decompiler::core::error::CoreError::low("Double precision form is missing an op"))
}

/// Double precision shift: the pieces of a shift by a constant, built from two shifts of the
/// pieces and a third shift moving bits across, combined by `OR`/`XOR`/`ADD` (`ShiftForm`).
#[derive(Clone, Debug, Default)]
pub struct ShiftForm {
    opc: Option<OpCode>,
    loshift: OpId,
    midshift: OpId,
    hishift: OpId,
    orop: OpId,
    lo: VarnodeId,
    hi: VarnodeId,
    midlo: VarnodeId,
    midhi: VarnodeId,
    salo: VarnodeId,
    sahi: VarnodeId,
    samid: VarnodeId,
    reslo: VarnodeId,
    reshi: VarnodeId,
    out: SplitVarnode,
}

impl ShiftForm {
    /// With `reshi` and `reslo` filled in, find the other ops and varnodes of a left shift (`mapLeft`).
    fn map_left(&mut self, d: &Funcdata) -> CoreResult<bool> {
        let (Some(loshift), Some(orop)) = (def_of(d, self.reslo), def_of(d, self.reshi)) else { return Ok(false) };
        self.loshift = loshift;
        self.opc = Some(code(d, loshift));
        if self.opc != Some(OpCode::CpuiIntLeft) {
            return Ok(false);
        }
        self.orop = orop;
        if !matches!(code(d, orop), OpCode::CpuiIntOr | OpCode::CpuiIntXor | OpCode::CpuiIntAdd) {
            return Ok(false);
        }
        self.midlo = inp(d, orop, 0)?;
        self.midhi = inp(d, orop, 1)?;
        let (Some(_), Some(midhidef)) = (def_of(d, self.midlo), def_of(d, self.midhi)) else { return Ok(false) };
        if code(d, midhidef) != OpCode::CpuiIntLeft {
            std::mem::swap(&mut self.midlo, &mut self.midhi);
        }
        let (Some(midshift), Some(hishift)) = (def_of(d, self.midlo), def_of(d, self.midhi)) else { return Ok(false) };
        self.midshift = midshift;
        if code(d, midshift) != OpCode::CpuiIntRight {
            return Ok(false); // Must be unsigned RIGHT
        }
        self.hishift = hishift;
        if code(d, hishift) != OpCode::CpuiIntLeft {
            return Ok(false);
        }
        if self.lo != inp(d, loshift, 0)? || self.hi != inp(d, hishift, 0)? || self.lo != inp(d, midshift, 0)? {
            return Ok(false);
        }
        self.salo = inp(d, loshift, 1)?;
        self.sahi = inp(d, hishift, 1)?;
        self.samid = inp(d, midshift, 1)?;
        Ok(true)
    }

    /// With `reshi` and `reslo` filled in, find the other ops and varnodes of a right shift (`mapRight`).
    fn map_right(&mut self, d: &Funcdata) -> CoreResult<bool> {
        let (Some(hishift), Some(orop)) = (def_of(d, self.reshi), def_of(d, self.reslo)) else { return Ok(false) };
        self.hishift = hishift;
        self.opc = Some(code(d, hishift));
        if self.opc != Some(OpCode::CpuiIntRight) && self.opc != Some(OpCode::CpuiIntSright) {
            return Ok(false);
        }
        self.orop = orop;
        if !matches!(code(d, orop), OpCode::CpuiIntOr | OpCode::CpuiIntXor | OpCode::CpuiIntAdd) {
            return Ok(false);
        }
        self.midlo = inp(d, orop, 0)?;
        self.midhi = inp(d, orop, 1)?;
        let (Some(midlodef), Some(_)) = (def_of(d, self.midlo), def_of(d, self.midhi)) else { return Ok(false) };
        if code(d, midlodef) != OpCode::CpuiIntRight {
            // Must be unsigned RIGHT
            std::mem::swap(&mut self.midlo, &mut self.midhi);
        }
        let (Some(midshift), Some(loshift)) = (def_of(d, self.midhi), def_of(d, self.midlo)) else { return Ok(false) };
        self.midshift = midshift;
        if code(d, midshift) != OpCode::CpuiIntLeft {
            return Ok(false);
        }
        self.loshift = loshift;
        if code(d, loshift) != OpCode::CpuiIntRight {
            return Ok(false); // Must be unsigned RIGHT
        }
        if self.lo != inp(d, loshift, 0)? || self.hi != inp(d, hishift, 0)? || self.hi != inp(d, midshift, 0)? {
            return Ok(false);
        }
        self.salo = inp(d, loshift, 1)?;
        self.sahi = inp(d, hishift, 1)?;
        self.samid = inp(d, midshift, 1)?;
        Ok(true)
    }

    /// Make sure all the shift amount varnodes are consistent (`verifyShiftAmount`).
    fn verify_shift_amount(&self, d: &Funcdata) -> bool {
        if !is_const(d, self.salo) || !is_const(d, self.samid) || !is_const(d, self.sahi) {
            return false;
        }
        let val = vn(d, self.salo).offset();
        if val != vn(d, self.sahi).offset() {
            return false;
        }
        let bits = (8 * vn(d, self.lo).size()) as u64;
        if val >= bits {
            return false; // If shift amount is so big, we would not use this form
        }
        vn(d, self.samid).offset() == bits - val
    }

    /// Match the form of a left shift starting from `loop_`, the shift of the low piece (`verifyLeft`).
    pub fn verify_left(&mut self, d: &Funcdata, h: VarnodeId, l: VarnodeId, loop_: OpId) -> CoreResult<bool> {
        self.hi = h;
        self.lo = l;
        self.loshift = loop_;
        self.reslo = outp(d, loop_)?;
        for &hishift in vn(d, self.hi).descend() {
            if code(d, hishift) != OpCode::CpuiIntLeft {
                continue;
            }
            self.hishift = hishift;
            let Some(outvn) = po(d, hishift).output() else { continue };
            for &midshift in vn(d, outvn).descend() {
                self.midshift = midshift;
                let Some(tmpvn) = po(d, midshift).output() else { continue };
                self.reshi = tmpvn;
                if !self.map_left(d)? {
                    continue;
                }
                if !self.verify_shift_amount(d) {
                    continue;
                }
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Match the form of a right shift starting from `hiop`, the shift of the high piece (`verifyRight`).
    pub fn verify_right(&mut self, d: &Funcdata, h: VarnodeId, l: VarnodeId, hiop: OpId) -> CoreResult<bool> {
        self.hi = h;
        self.lo = l;
        self.hishift = hiop;
        self.reshi = outp(d, hiop)?;
        for &loshift in vn(d, self.lo).descend() {
            if code(d, loshift) != OpCode::CpuiIntRight {
                continue;
            }
            self.loshift = loshift;
            let Some(outvn) = po(d, loshift).output() else { continue };
            for &midshift in vn(d, outvn).descend() {
                self.midshift = midshift;
                let Some(tmpvn) = po(d, midshift).output() else { continue };
                self.reslo = tmpvn;
                if !self.map_right(d)? {
                    continue;
                }
                if !self.verify_shift_amount(d) {
                    continue;
                }
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Rewrite a double precision left shift as one shift of the whole (`applyRuleLeft`).
    pub fn apply_rule_left(
        &mut self,
        i: &SplitVarnode,
        loop_: OpId,
        workishi: bool,
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
    ) -> CoreResult<bool> {
        if workishi || !i.has_both_pieces() {
            return Ok(false);
        }
        let mut in_ = *i;
        let (h, l) = pieces(&in_)?;
        if !self.verify_left(d, h, l, loop_)? {
            return Ok(false);
        }
        self.finish(&mut in_, d, env)
    }

    /// Rewrite a double precision right shift as one shift of the whole (`applyRuleRight`).
    pub fn apply_rule_right(
        &mut self,
        i: &SplitVarnode,
        hiop: OpId,
        workishi: bool,
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
    ) -> CoreResult<bool> {
        if !workishi || !i.has_both_pieces() {
            return Ok(false);
        }
        let mut in_ = *i;
        let (h, l) = pieces(&in_)?;
        if !self.verify_right(d, h, l, hiop)? {
            return Ok(false);
        }
        self.finish(&mut in_, d, env)
    }

    /// The tail both `applyRule*` share once the form is verified.
    fn finish(&mut self, in_: &mut SplitVarnode, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<bool> {
        self.out.init_partial(d, in_.size(), self.reslo, Some(self.reshi));
        let Some(existop) = SplitVarnode::prepare_shift_op(d, &mut self.out, in_)? else {
            return Ok(false);
        };
        let opc = self.opc.ok_or_else(|| crate::decompiler::core::error::CoreError::low("Shift form without an op-code"))?;
        SplitVarnode::create_shift_op(d, env, &mut self.out, in_, self.salo, existop, opc)?;
        Ok(true)
    }
}

/// Double precision multiply: `reshi = hi1*lo2 + hi2*lo1 + (tmp>>32)`, `reslo = (lo1 * lo2)`
/// computed in the extended size, with a variant where `lo2` is a small constant (`MultForm`).
#[derive(Clone, Debug, Default)]
pub struct MultForm {
    in_: SplitVarnode,
    add1: OpId,
    add2: OpId,
    subhi: OpId,
    multlo: OpId,
    multhi1: OpId,
    multhi2: OpId,
    midtmp: VarnodeId,
    lo1zext: VarnodeId,
    lo2zext: VarnodeId,
    hi1: VarnodeId,
    lo1: VarnodeId,
    hi2: Option<VarnodeId>,
    lo2: VarnodeId,
    reslo: VarnodeId,
    reshi: VarnodeId,
    outdoub: SplitVarnode,
    in2: SplitVarnode,
}

impl MultForm {
    /// Find `reshi = hi1*lo2 + (tmp>>32)` (`mapResHiSmallConst`).
    fn map_res_hi_small_const(&mut self, d: &Funcdata, rhi: VarnodeId) -> CoreResult<bool> {
        self.reshi = rhi;
        let Some(add1) = def_of(d, rhi) else { return Ok(false) };
        self.add1 = add1;
        if code(d, add1) != OpCode::CpuiIntAdd {
            return Ok(false);
        }
        let (ad1, ad2) = (inp(d, add1, 0)?, inp(d, add1, 1)?);
        let (Some(d1), Some(d2)) = (def_of(d, ad1), def_of(d, ad2)) else { return Ok(false) };
        if code(d, d1) != OpCode::CpuiIntMult {
            self.subhi = d1;
            self.multhi1 = d2;
        } else {
            self.multhi1 = d1;
            self.subhi = d2;
        }
        if code(d, self.multhi1) != OpCode::CpuiIntMult || code(d, self.subhi) != OpCode::CpuiSubpiece {
            return Ok(false);
        }
        self.midtmp = inp(d, self.subhi, 0)?;
        let Some(multlo) = def_of(d, self.midtmp) else { return Ok(false) };
        self.multlo = multlo;
        if code(d, multlo) != OpCode::CpuiIntMult {
            return Ok(false);
        }
        self.lo1zext = inp(d, multlo, 0)?;
        self.lo2zext = inp(d, multlo, 1)?;
        Ok(true)
    }

    /// Find `reshi = hi1*lo2 + hi2*lo1 + (tmp>>32)` (`mapResHi`).
    fn map_res_hi(&mut self, d: &Funcdata, rhi: VarnodeId) -> CoreResult<bool> {
        self.reshi = rhi;
        let Some(add1) = def_of(d, rhi) else { return Ok(false) };
        self.add1 = add1;
        if code(d, add1) != OpCode::CpuiIntAdd {
            return Ok(false);
        }
        let (mut ad1, mut ad2) = (inp(d, add1, 0)?, inp(d, add1, 1)?);
        let (Some(d1), Some(d2)) = (def_of(d, ad1), def_of(d, ad2)) else { return Ok(false) };
        let ad3;
        self.add2 = d1;
        if code(d, d1) == OpCode::CpuiIntAdd {
            ad1 = inp(d, d1, 0)?;
            ad3 = inp(d, d1, 1)?;
        } else {
            self.add2 = d2;
            if code(d, d2) != OpCode::CpuiIntAdd {
                return Ok(false);
            }
            ad2 = inp(d, d2, 0)?;
            ad3 = inp(d, d2, 1)?;
        }
        let (Some(o1), Some(o2), Some(o3)) = (def_of(d, ad1), def_of(d, ad2), def_of(d, ad3)) else {
            return Ok(false);
        };
        if code(d, o1) == OpCode::CpuiSubpiece {
            self.subhi = o1;
            self.multhi1 = o2;
            self.multhi2 = o3;
        } else if code(d, o2) == OpCode::CpuiSubpiece {
            self.subhi = o2;
            self.multhi1 = o1;
            self.multhi2 = o3;
        } else if code(d, o3) == OpCode::CpuiSubpiece {
            self.subhi = o3;
            self.multhi1 = o1;
            self.multhi2 = o2;
        } else {
            return Ok(false);
        }
        if code(d, self.multhi1) != OpCode::CpuiIntMult || code(d, self.multhi2) != OpCode::CpuiIntMult {
            return Ok(false);
        }
        self.midtmp = inp(d, self.subhi, 0)?;
        let Some(multlo) = def_of(d, self.midtmp) else { return Ok(false) };
        self.multlo = multlo;
        if code(d, multlo) != OpCode::CpuiIntMult {
            return Ok(false);
        }
        self.lo1zext = inp(d, multlo, 0)?;
        self.lo2zext = inp(d, multlo, 1)?;
        Ok(true)
    }

    /// With `multhi1`, `lo1` and `hi1` in hand, label `lo2` (a constant) (`findLoFromInSmallConst`).
    fn find_lo_from_in_small_const(&mut self, d: &Funcdata) -> CoreResult<bool> {
        let (vn1, vn2) = (inp(d, self.multhi1, 0)?, inp(d, self.multhi1, 1)?);
        let lo2 = if vn1 == self.hi1 {
            vn2
        } else if vn2 == self.hi1 {
            vn1
        } else {
            return Ok(false);
        };
        self.lo2 = lo2;
        if !is_const(d, lo2) {
            return Ok(false);
        }
        self.hi2 = None; // hi2 is an implied zero in this case
        Ok(true)
    }

    /// With `multhi1`, `multhi2`, `lo1` and `hi1` in hand, label the `lo2`/`hi2` pair (`findLoFromIn`).
    fn find_lo_from_in(&mut self, d: &Funcdata) -> CoreResult<bool> {
        let (mut vn1, mut vn2) = (inp(d, self.multhi1, 0)?, inp(d, self.multhi1, 1)?);
        if vn1 != self.lo1 && vn2 != self.lo1 {
            // Try to normalize so multhi1 contains lo1
            std::mem::swap(&mut self.multhi1, &mut self.multhi2);
            vn1 = inp(d, self.multhi1, 0)?;
            vn2 = inp(d, self.multhi1, 1)?;
        }
        if vn1 == self.lo1 {
            self.hi2 = Some(vn2);
        } else if vn2 == self.lo1 {
            self.hi2 = Some(vn1);
        } else {
            return Ok(false);
        }
        vn1 = inp(d, self.multhi2, 0)?; // multhi2 should contain hi1 and lo2
        vn2 = inp(d, self.multhi2, 1)?;
        if vn1 == self.hi1 {
            self.lo2 = vn2;
        } else if vn2 == self.hi1 {
            self.lo2 = vn1;
        } else {
            return Ok(false);
        }
        Ok(true)
    }

    /// Is `big` (some form of) a zero extension of `small` (`zextOf`)?
    fn zext_of(d: &Funcdata, big: VarnodeId, small: VarnodeId) -> CoreResult<bool> {
        if is_const(d, small) {
            if !is_const(d, big) {
                return Ok(false);
            }
            return Ok(vn(d, big).offset() == vn(d, small).offset());
        }
        let Some(op) = def_of(d, big) else { return Ok(false) };
        if code(d, op) == OpCode::CpuiIntZext {
            return Ok(inp(d, op, 0)? == small);
        }
        if code(d, op) == OpCode::CpuiIntAnd {
            let mask = inp(d, op, 1)?;
            if !is_const(d, mask) {
                return Ok(false);
            }
            if vn(d, mask).offset() != calc_mask(vn(d, small).size()) {
                return Ok(false);
            }
            let whole = inp(d, op, 0)?;
            let Some(sub) = def_of(d, small) else { return Ok(false) };
            if code(d, sub) != OpCode::CpuiSubpiece {
                return Ok(false);
            }
            return Ok(inp(d, sub, 0)? == whole);
        }
        Ok(false)
    }

    /// With `lo1`/`hi1`, `lo2`/`hi2` labelled, make sure `midtmp` is formed properly (`verifyLo`).
    fn verify_lo(&self, d: &Funcdata) -> CoreResult<bool> {
        if vn(d, inp(d, self.subhi, 1)?).offset() != vn(d, self.lo1).size() as u64 {
            return Ok(false);
        }
        if Self::zext_of(d, self.lo1zext, self.lo1)? {
            if Self::zext_of(d, self.lo2zext, self.lo2)? {
                return Ok(true);
            }
        } else if Self::zext_of(d, self.lo1zext, self.lo2)? && Self::zext_of(d, self.lo2zext, self.lo1)? {
            return Ok(true);
        }
        Ok(false)
    }

    /// Having found `midtmp`, find a potential `reslo` (`findResLo`).
    fn find_res_lo(&mut self, d: &Funcdata) -> CoreResult<bool> {
        for &op in vn(d, self.midtmp).descend() {
            if code(d, op) != OpCode::CpuiSubpiece {
                continue;
            }
            if vn(d, inp(d, op, 1)?).offset() != 0 {
                continue; // Must grab low bytes
            }
            let reslo = outp(d, op)?;
            if vn(d, reslo).size() != vn(d, self.lo1).size() {
                continue;
            }
            self.reslo = reslo;
            return Ok(true);
        }
        // If we reach here, it may be that separate multiplies of lo1*lo2 were used for reshi and reslo
        for &op in vn(d, self.lo1).descend() {
            if code(d, op) != OpCode::CpuiIntMult {
                continue;
            }
            let (vn1, vn2) = (inp(d, op, 0)?, inp(d, op, 1)?);
            if is_const(d, self.lo2) {
                let c = vn(d, self.lo2).offset();
                if (!is_const(d, vn1) || vn(d, vn1).offset() != c) && (!is_const(d, vn2) || vn(d, vn2).offset() != c) {
                    continue;
                }
            } else if vn1 != self.lo2 && vn2 != self.lo2 {
                continue;
            }
            self.reslo = outp(d, op)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Mapping from the input for the small constant model (`mapFromInSmallConst`).
    fn map_from_in_small_const(&mut self, d: &Funcdata, rhi: VarnodeId) -> CoreResult<bool> {
        Ok(self.map_res_hi_small_const(d, rhi)? && self.find_lo_from_in_small_const(d)? && self.verify_lo(d)? && self.find_res_lo(d)?)
    }

    /// Full mapping from the input given a putative `reshi` (`mapFromIn`).
    fn map_from_in(&mut self, d: &Funcdata, rhi: VarnodeId) -> CoreResult<bool> {
        Ok(self.map_res_hi(d, rhi)? && self.find_lo_from_in(d)? && self.verify_lo(d)? && self.find_res_lo(d)?)
    }

    /// We have matched a double precision multiply, now transform to logical variables (`replace`).
    fn replace(&mut self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<bool> {
        let mut in_ = self.in_;
        self.outdoub.init_partial(d, in_.size(), self.reslo, Some(self.reshi));
        self.in2.init_partial(d, in_.size(), self.lo2, self.hi2);
        if self.in2.exceeds_const_precision() {
            return Ok(false);
        }
        let Some(existop) = SplitVarnode::prepare_binary_op(d, &mut self.outdoub, &mut in_, &mut self.in2)? else {
            return Ok(false);
        };
        SplitVarnode::create_binary_op(d, env, &mut self.outdoub, &mut in_, &mut self.in2, existop, OpCode::CpuiIntMult)?;
        Ok(true)
    }

    /// Recover the other input and the output of a double precision multiply (`verify`).
    pub fn verify(&mut self, d: &Funcdata, h: VarnodeId, l: VarnodeId, hop: OpId) -> CoreResult<bool> {
        self.hi1 = h;
        self.lo1 = l;
        let hout = outp(d, hop)?;
        for &add1 in vn(d, hout).descend() {
            if code(d, add1) != OpCode::CpuiIntAdd {
                continue;
            }
            self.add1 = add1;
            let add1out = outp(d, add1)?;
            for &add2 in vn(d, add1out).descend() {
                self.add2 = add2;
                if code(d, add2) != OpCode::CpuiIntAdd {
                    continue;
                }
                if self.map_from_in(d, outp(d, add2)?)? {
                    return Ok(true);
                }
            }
            if self.map_from_in(d, add1out)? {
                return Ok(true);
            }
            if self.map_from_in_small_const(d, add1out)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Verify the form and rewrite it as a logical `INT_MULT` (`applyRule`).
    pub fn apply_rule(
        &mut self,
        i: &SplitVarnode,
        hop: OpId,
        workishi: bool,
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
    ) -> CoreResult<bool> {
        if !workishi || !i.has_both_pieces() {
            return Ok(false);
        }
        self.in_ = *i;
        let (h, l) = pieces(&self.in_)?;
        if !self.verify(d, h, l, hop)? {
            return Ok(false);
        }
        self.replace(d, env)
    }
}
