//! The comparison forms of `double.cc`: `Equal1Form`, `Equal2Form`, `Equal3Form`, `LessThreeWay`
//! and `LessConstForm`. They collapse the compares of the pieces of a double precision value into
//! one compare of the whole.

use crate::decompiler::core::address::calc_mask;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{BlockId, OpId, VarnodeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::split_varnode::SplitVarnode;
use super::{code, def_of, inp, is_const, outp, po, slot_of, vn};

/// `v << sh` where C++ would be undefined for a shift count outside `0..64`.
fn shl(v: u64, sh: i64) -> u64 {
    u32::try_from(sh).ok().and_then(|s| v.checked_shl(s)).unwrap_or(0)
}

/// `v >> sh` where C++ would be undefined for a shift count outside `0..64`.
fn shr(v: u64, sh: i64) -> u64 {
    u32::try_from(sh).ok().and_then(|s| v.checked_shr(s)).unwrap_or(0)
}

fn both(s: &SplitVarnode) -> CoreResult<(VarnodeId, VarnodeId)> {
    match (s.hi(), s.lo()) {
        (Some(h), Some(l)) => Ok((h, l)),
        _ => Err(CoreError::low("Double precision form without both pieces")),
    }
}

/// `a == b` or `a != b` where the pieces are compared in two separate branches:
/// `hibool = hi1 == hi2`, `lobool = lo1 == lo2`, each inducing a `CBRANCH` (`Equal1Form`).
#[derive(Clone, Debug, Default)]
pub struct Equal1Form {
    in1: SplitVarnode,
    in2: SplitVarnode,
}

impl Equal1Form {
    /// Verify and rewrite the branching form of the equality (`Equal1Form::applyRule`).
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
        self.in1 = *i;
        let hiop = hop;
        let (hi1, lo1) = both(&self.in1)?;
        let hi1slot = slot_of(d, hiop, hi1)?;
        let hi2 = inp(d, hiop, 1 - hi1slot)?;
        let notequalformhi = code(d, hiop) == OpCode::CpuiIntNotequal;

        let loops: Vec<OpId> = vn(d, lo1).descend().to_vec();
        for loop_ in loops {
            let notequalformlo = match code(d, loop_) {
                OpCode::CpuiIntEqual => false,
                OpCode::CpuiIntNotequal => true,
                _ => continue,
            };
            let lo1slot = slot_of(d, loop_, lo1)?;
            let lo2 = inp(d, loop_, 1 - lo1slot)?;

            let hibools: Vec<OpId> = vn(d, outp(d, hiop)?).descend().to_vec();
            for hibool in hibools {
                let lobools: Vec<OpId> = vn(d, outp(d, loop_)?).descend().to_vec();
                for lobool in lobools {
                    self.in2.init_partial(d, self.in1.size(), lo2, Some(hi2));
                    if self.in2.exceeds_const_precision() {
                        continue;
                    }
                    if code(d, hibool) != OpCode::CpuiCbranch || code(d, lobool) != OpCode::CpuiCbranch {
                        continue;
                    }
                    // Branching form of the equal operation
                    let (hibooltrue, hiboolfalse) = SplitVarnode::get_true_false(d, hibool, notequalformhi)?;
                    let (lobooltrue, loboolfalse) = SplitVarnode::get_true_false(d, lobool, notequalformlo)?;

                    if Some(hibooltrue) == po(d, lobool).parent()
                        && hiboolfalse == loboolfalse
                        && SplitVarnode::otherwise_empty(d, lobool)?
                    {
                        // hi is checked first then lo
                        if SplitVarnode::prepare_bool_op(d, &mut self.in1, &mut self.in2, hibool)? {
                            let opc = if notequalformhi { OpCode::CpuiIntNotequal } else { OpCode::CpuiIntEqual };
                            SplitVarnode::create_bool_op(d, env, hibool, &mut self.in1, &mut self.in2, opc)?;
                            // We change lobool so that it always goes to the original TRUE block
                            let c = d.new_constant(env, 1, if notequalformlo { 0 } else { 1 })?;
                            d.op_set_input(env, lobool, c, 1)?;
                            return Ok(true);
                        }
                    } else if Some(lobooltrue) == po(d, hibool).parent()
                        && hiboolfalse == loboolfalse
                        && SplitVarnode::otherwise_empty(d, hibool)?
                    {
                        // lo is checked first then hi
                        if SplitVarnode::prepare_bool_op(d, &mut self.in1, &mut self.in2, lobool)? {
                            let opc = if notequalformlo { OpCode::CpuiIntNotequal } else { OpCode::CpuiIntEqual };
                            SplitVarnode::create_bool_op(d, env, lobool, &mut self.in1, &mut self.in2, opc)?;
                            // We change hibool so that it always goes to the original TRUE block
                            let c = d.new_constant(env, 1, if notequalformhi { 0 } else { 1 })?;
                            d.op_set_input(env, hibool, c, 1)?;
                            return Ok(true);
                        }
                    }
                }
            }
        }
        Ok(false)
    }
}

/// `res = (hi1 == hi2) && (lo1 == lo2)` or `res = (hi1 != hi2) || (lo1 != lo2)` (`Equal2Form`).
#[derive(Clone, Debug, Default)]
pub struct Equal2Form {
    in_: SplitVarnode,
    param2: SplitVarnode,
}

impl Equal2Form {
    /// Build the second logical operand and check the whole can be made before `bool_and_or`
    /// (`replace`, up to the point where C++ only checks).
    fn replace(&mut self, d: &Funcdata, lo1: VarnodeId, hi2: VarnodeId, lo2: VarnodeId, bool_and_or: OpId) -> CoreResult<bool> {
        if is_const(d, hi2) && is_const(d, lo2) {
            let val = shl(vn(d, hi2).offset(), 8 * vn(d, lo1).size() as i64) | vn(d, lo2).offset();
            self.param2.init_partial_const(self.in_.size(), val);
            return SplitVarnode::prepare_bool_op(d, &mut self.in_, &mut self.param2, bool_and_or);
        }
        if is_const(d, hi2) || is_const(d, lo2) {
            // Some kind of mixed form
            return Ok(false);
        }
        self.param2.init_partial(d, self.in_.size(), lo2, Some(hi2));
        SplitVarnode::prepare_bool_op(d, &mut self.in_, &mut self.param2, bool_and_or)
    }

    /// Verify and rewrite the compound-boolean form of the equality (`Equal2Form::applyRule`).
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
        self.in_ = *i;
        let (hi1, lo1) = both(&self.in_)?;
        let eq_code = code(d, op);
        let hi1slot = slot_of(d, op, hi1)?;
        let hi2 = inp(d, op, 1 - hi1slot)?;
        let outvn = outp(d, op)?;
        let readers: Vec<OpId> = vn(d, outvn).descend().to_vec();
        for bool_and_or in readers {
            if eq_code == OpCode::CpuiIntEqual && code(d, bool_and_or) != OpCode::CpuiBoolAnd {
                continue;
            }
            if eq_code == OpCode::CpuiIntNotequal && code(d, bool_and_or) != OpCode::CpuiBoolOr {
                continue;
            }
            let slot = slot_of(d, bool_and_or, outvn)?;
            let othervn = inp(d, bool_and_or, 1 - slot)?;
            let Some(equal_lo) = def_of(d, othervn) else { continue };
            if code(d, equal_lo) != eq_code {
                continue;
            }
            let lo2 = if inp(d, equal_lo, 0)? == lo1 {
                inp(d, equal_lo, 1)?
            } else if inp(d, equal_lo, 1)? == lo1 {
                inp(d, equal_lo, 0)?
            } else {
                continue;
            };
            if !self.replace(d, lo1, hi2, lo2, bool_and_or)? {
                continue;
            }
            if self.param2.exceeds_const_precision() {
                continue;
            }
            SplitVarnode::replace_bool_op(d, env, bool_and_or, &mut self.in_, &mut self.param2, eq_code)?;
            return Ok(true);
        }
        Ok(false)
    }
}

/// `a == -1` or `a != -1`, as `(hi & lo) == -1` (`Equal3Form`).
#[derive(Clone, Debug, Default)]
pub struct Equal3Form {
    in_: SplitVarnode,
    compareop: Option<OpId>,
}

impl Equal3Form {
    /// Is `aop` the `AND` of the two pieces, whose only reader compares with all ones (`verify`)?
    pub fn verify(&mut self, d: &Funcdata, h: VarnodeId, l: VarnodeId, aop: OpId) -> CoreResult<bool> {
        if code(d, aop) != OpCode::CpuiIntAnd {
            return Ok(false);
        }
        let hislot = slot_of(d, aop, h)?;
        if inp(d, aop, 1 - hislot)? != l {
            return Ok(false); // hi and lo must be ANDed together
        }
        let Some(compareop) = vn(d, outp(d, aop)?).lone_descend() else { return Ok(false) };
        if code(d, compareop) != OpCode::CpuiIntEqual && code(d, compareop) != OpCode::CpuiIntNotequal {
            return Ok(false);
        }
        let smallc = inp(d, compareop, 1)?;
        if !is_const(d, smallc) {
            return Ok(false);
        }
        self.compareop = Some(compareop);
        Ok(vn(d, smallc).offset() == calc_mask(vn(d, l).size()))
    }

    /// Verify and rewrite as a compare of the whole with the constant -1 (`applyRule`).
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
        self.in_ = *i;
        let (h, l) = both(&self.in_)?;
        if !self.verify(d, h, l, op)? {
            return Ok(false);
        }
        let compareop = self.compareop.ok_or_else(|| CoreError::low("Equal3Form without a compare"))?;
        let mut in2 = SplitVarnode::new_const(self.in_.size(), calc_mask(self.in_.size())); // Create the -1 value
        if in2.exceeds_const_precision() {
            return Ok(false);
        }
        if !SplitVarnode::prepare_bool_op(d, &mut self.in_, &mut in2, compareop)? {
            return Ok(false);
        }
        let opc = code(d, compareop);
        SplitVarnode::replace_bool_op(d, env, compareop, &mut self.in_, &mut in2, opc)?;
        Ok(true)
    }
}

/// The three way compare of a double precision less than: three separate compares
/// `hiless = hi1 LESS hi2`, `hiequal = hi1 == hi2`, `loless = lo1 < lo2` either combined in a
/// boolean formula or each inducing a `CBRANCH` (`LessThreeWay`).
#[derive(Clone, Debug, Default)]
pub struct LessThreeWay {
    in_: SplitVarnode,
    in2: SplitVarnode,
    hilessbl: BlockId,
    lolessbl: BlockId,
    hieqbl: BlockId,
    hilesstrue: BlockId,
    hilessfalse: BlockId,
    hieqtrue: BlockId,
    hieqfalse: BlockId,
    lolesstrue: BlockId,
    lolessfalse: BlockId,
    hilessbool: OpId,
    lolessbool: OpId,
    hieqbool: OpId,
    hiless: OpId,
    hiequal: OpId,
    loless: OpId,
    vnhil1: VarnodeId,
    vnhil2: VarnodeId,
    vnhie1: VarnodeId,
    vnhie2: VarnodeId,
    vnlo1: VarnodeId,
    vnlo2: VarnodeId,
    hi: Option<VarnodeId>,
    lo: VarnodeId,
    hi2: VarnodeId,
    lo2: VarnodeId,
    hislot: usize,
    hiflip: bool,
    equalflip: bool,
    loflip: bool,
    lolessiszerocomp: bool,
    lolessequalform: bool,
    hilessequalform: bool,
    signcompare: bool,
    midlessform: bool,
    midlessequal: bool,
    midsigncompare: bool,
    hiconstform: bool,
    midconstform: bool,
    loconstform: bool,
    hival: u64,
    midval: u64,
    loval: u64,
    finalopc: Option<OpCode>,
}

impl LessThreeWay {
    /// Assuming `lobl` contains the low precision test, map out all the blocks (`mapBlocksFromLow`).
    fn map_blocks_from_low(&mut self, d: &Funcdata, lobl: BlockId) -> bool {
        let blocks = &d.graph.blocks;
        self.lolessbl = lobl;
        if blocks[lobl].size_in() != 1 || blocks[lobl].size_out() != 2 {
            return false;
        }
        self.hieqbl = blocks[lobl].in_block(0);
        if blocks[self.hieqbl].size_in() != 1 || blocks[self.hieqbl].size_out() != 2 {
            return false;
        }
        self.hilessbl = blocks[self.hieqbl].in_block(0);
        blocks[self.hilessbl].size_out() == 2
    }

    /// Map the compare ops from the `CBRANCH`es of the three blocks (`mapOpsFromBlocks`).
    fn map_ops_from_blocks(&mut self, d: &Funcdata) -> CoreResult<bool> {
        let blocks = &d.graph.blocks;
        let (Some(lolessbool), Some(hieqbool), Some(hilessbool)) =
            (blocks.last_op_of(self.lolessbl), blocks.last_op_of(self.hieqbl), blocks.last_op_of(self.hilessbl))
        else {
            return Ok(false);
        };
        if code(d, lolessbool) != OpCode::CpuiCbranch || code(d, hieqbool) != OpCode::CpuiCbranch || code(d, hilessbool) != OpCode::CpuiCbranch {
            return Ok(false);
        }
        self.lolessbool = lolessbool;
        self.hieqbool = hieqbool;
        self.hilessbool = hilessbool;

        self.hiflip = false;
        self.equalflip = false;
        self.loflip = false;
        self.midlessform = false;
        self.lolessiszerocomp = false;

        let Some(hiequal) = def_of(d, inp(d, hieqbool, 1)?) else { return Ok(false) };
        self.hiequal = hiequal;
        match code(d, hiequal) {
            OpCode::CpuiIntEqual | OpCode::CpuiIntNotequal => self.midlessform = false,
            OpCode::CpuiIntLess => {
                self.midlessequal = false;
                self.midsigncompare = false;
                self.midlessform = true;
            }
            OpCode::CpuiIntLessequal => {
                self.midlessequal = true;
                self.midsigncompare = false;
                self.midlessform = true;
            }
            OpCode::CpuiIntSless => {
                self.midlessequal = false;
                self.midsigncompare = true;
                self.midlessform = true;
            }
            OpCode::CpuiIntSlessequal => {
                self.midlessequal = true;
                self.midsigncompare = true;
                self.midlessform = true;
            }
            _ => return Ok(false),
        }

        let Some(loless) = def_of(d, inp(d, lolessbool, 1)?) else { return Ok(false) };
        self.loless = loless;
        match code(d, loless) {
            // Only unsigned forms
            OpCode::CpuiIntLess => self.lolessequalform = false,
            OpCode::CpuiIntLessequal => self.lolessequalform = true,
            OpCode::CpuiIntEqual | OpCode::CpuiIntNotequal => {
                let c = inp(d, loless, 1)?;
                if !is_const(d, c) || vn(d, c).offset() != 0 {
                    return Ok(false);
                }
                self.lolessiszerocomp = true;
                self.lolessequalform = code(d, loless) == OpCode::CpuiIntEqual;
            }
            _ => return Ok(false),
        }

        let Some(hiless) = def_of(d, inp(d, hilessbool, 1)?) else { return Ok(false) };
        self.hiless = hiless;
        let (eqform, sign) = match code(d, hiless) {
            OpCode::CpuiIntLess => (false, false),
            OpCode::CpuiIntLessequal => (true, false),
            OpCode::CpuiIntSless => (false, true),
            OpCode::CpuiIntSlessequal => (true, true),
            _ => return Ok(false),
        };
        self.hilessequalform = eqform;
        self.signcompare = sign;
        Ok(true)
    }

    /// The signedness of the high compare and of a signed middle compare must agree (`checkSignedness`).
    fn check_signedness(&self) -> bool {
        !self.midlessform || self.midsigncompare == self.signcompare
    }

    /// Normalize the high compare: constant on the right, lessequal as less (`normalizeHi`).
    fn normalize_hi(&mut self, d: &Funcdata) -> CoreResult<bool> {
        self.vnhil1 = inp(d, self.hiless, 0)?;
        self.vnhil2 = inp(d, self.hiless, 1)?;
        if is_const(d, self.vnhil1) {
            // Start with constant on the right
            self.hiflip = !self.hiflip;
            self.hilessequalform = !self.hilessequalform;
            std::mem::swap(&mut self.vnhil1, &mut self.vnhil2);
        }
        self.hiconstform = false;
        if is_const(d, self.vnhil2) {
            if self.in_.size() as usize > std::mem::size_of::<u64>() {
                return Ok(false); // Must have enough precision for constant
            }
            self.hiconstform = true;
            self.hival = vn(d, self.vnhil2).offset();
            let (_, hilessfalse) = SplitVarnode::get_true_false(d, self.hilessbool, self.hiflip)?;
            let mut inc: i64 = 1;
            if hilessfalse != self.hieqbl {
                // Make sure the hiless false branch goes to the hieq block
                self.hiflip = !self.hiflip;
                self.hilessequalform = !self.hilessequalform;
                std::mem::swap(&mut self.vnhil1, &mut self.vnhil2);
                inc = -1;
            }
            if self.hilessequalform {
                // Make sure to normalize lessequal to less
                self.hival = self.hival.wrapping_add(inc as u64);
                self.hival &= calc_mask(self.in_.size());
                self.hilessequalform = false;
            }
            self.hival = shr(self.hival, vn(d, need_lo(&self.in_)?).size() as i64 * 8);
        } else if self.hilessequalform {
            // Make sure the false branch contains the equal case
            self.hilessequalform = false;
            self.hiflip = !self.hiflip;
            std::mem::swap(&mut self.vnhil1, &mut self.vnhil2);
        }
        Ok(true)
    }

    /// Normalize the equality in the middle block (`normalizeMid`).
    fn normalize_mid(&mut self, d: &Funcdata) -> CoreResult<bool> {
        self.vnhie1 = inp(d, self.hiequal, 0)?;
        self.vnhie2 = inp(d, self.hiequal, 1)?;
        if is_const(d, self.vnhie1) {
            // Make sure constant is on the right
            std::mem::swap(&mut self.vnhie1, &mut self.vnhie2);
            if self.midlessform {
                self.equalflip = !self.equalflip;
                self.midlessequal = !self.midlessequal;
            }
        }
        self.midconstform = false;
        if is_const(d, self.vnhie2) {
            if !self.hiconstform {
                return Ok(false); // If mid is constant, both mid and hi must be constant
            }
            self.midconstform = true;
            self.midval = vn(d, self.vnhie2).offset();
            let losize = vn(d, need_lo(&self.in_)?).size();
            if vn(d, self.vnhie2).size() == self.in_.size() {
                // Convert to comparison on high part
                let lopart = self.midval & calc_mask(losize);
                self.midval = shr(self.midval, losize as i64 * 8);
                if self.midlessform {
                    if self.midlessequal {
                        if lopart != calc_mask(losize) {
                            return Ok(false);
                        }
                    } else if lopart != 0 {
                        return Ok(false);
                    }
                } else {
                    return Ok(false); // Compare is forcing restriction on lo part
                }
            }
            if self.midval != self.hival {
                // If the mid and hi don't match
                if !self.midlessform {
                    return Ok(false);
                }
                self.midval = self.midval.wrapping_add(if self.midlessequal { 1 } else { u64::MAX }); // We may just be one off
                self.midval &= calc_mask(losize);
                self.midlessequal = !self.midlessequal;
                if self.midval != self.hival {
                    return Ok(false); // Last chance
                }
            }
        }
        if self.midlessform {
            // Normalize to EQUAL
            if !self.midlessequal {
                self.equalflip = !self.equalflip;
            }
        } else if code(d, self.hiequal) == OpCode::CpuiIntNotequal {
            self.equalflip = !self.equalflip;
        }
        Ok(true)
    }

    /// Normalize the low compare; basically identical to `normalize_hi` (`normalizeLo`).
    fn normalize_lo(&mut self, d: &Funcdata) -> CoreResult<bool> {
        self.vnlo1 = inp(d, self.loless, 0)?;
        self.vnlo2 = inp(d, self.loless, 1)?;
        if self.lolessiszerocomp {
            self.loconstform = true;
            if self.lolessequalform {
                // Treat as if we see vnlo1 <= 0
                self.loval = 1;
                self.lolessequalform = false;
            } else {
                // Treat as if we see 0 < vnlo1
                self.loflip = !self.loflip;
                self.loval = 1;
            }
            return Ok(true);
        }
        if is_const(d, self.vnlo1) {
            // Make sure constant is on the right
            self.loflip = !self.loflip;
            self.lolessequalform = !self.lolessequalform;
            std::mem::swap(&mut self.vnlo1, &mut self.vnlo2);
        }
        self.loconstform = false;
        if is_const(d, self.vnlo2) {
            // Make sure normalize lessequal to less
            self.loconstform = true;
            self.loval = vn(d, self.vnlo2).offset();
            if self.lolessequalform {
                self.loval = self.loval.wrapping_add(1);
                self.loval &= calc_mask(vn(d, self.vnlo2).size());
                self.lolessequalform = false;
            }
        } else if self.lolessequalform {
            self.lolessequalform = false;
            self.loflip = !self.loflip;
            std::mem::swap(&mut self.vnlo1, &mut self.vnlo2);
        }
        Ok(true)
    }

    /// Do the branches of the three blocks lead to the same places (`checkBlockForm`)?
    fn check_block_form(&mut self, d: &Funcdata) -> CoreResult<bool> {
        (self.hilesstrue, self.hilessfalse) = SplitVarnode::get_true_false(d, self.hilessbool, self.hiflip)?;
        (self.lolesstrue, self.lolessfalse) = SplitVarnode::get_true_false(d, self.lolessbool, self.loflip)?;
        (self.hieqtrue, self.hieqfalse) = SplitVarnode::get_true_false(d, self.hieqbool, self.equalflip)?;
        if self.hilesstrue == self.lolesstrue
            && self.hieqfalse == self.lolessfalse
            && self.hilessfalse == self.hieqbl
            && self.hieqtrue == self.lolessbl
            && SplitVarnode::otherwise_empty(d, self.hieqbool)?
            && SplitVarnode::otherwise_empty(d, self.lolessbool)?
        {
            return Ok(true);
        }
        Ok(false)
    }

    /// Do the operands of the three compares line up with `in_` (`checkOpForm`)?
    fn check_op_form(&mut self, d: &Funcdata) -> CoreResult<bool> {
        self.lo = need_lo(&self.in_)?;
        self.hi = self.in_.hi();
        let lo = self.lo;

        if self.midconstform {
            if !self.hiconstform {
                return Ok(false);
            }
            if vn(d, self.vnhie2).size() == self.in_.size() {
                if self.vnhie1 != self.vnhil1 && self.vnhie1 != self.vnhil2 {
                    return Ok(false);
                }
            } else if Some(self.vnhie1) != self.in_.hi() {
                return Ok(false);
            }
            // normalizeMid checks that midval == hival
        } else {
            // hi and hi2 must appear as inputs in both -hiless- and -hiequal-
            if self.vnhil1 != self.vnhie1 && self.vnhil1 != self.vnhie2 {
                return Ok(false);
            }
            if self.vnhil2 != self.vnhie1 && self.vnhil2 != self.vnhie2 {
                return Ok(false);
            }
        }
        if self.hi.is_some() && self.hi == Some(self.vnhil1) {
            if self.hiconstform {
                return Ok(false);
            }
            self.hislot = 0;
            self.hi2 = self.vnhil2;
            if self.vnlo1 != lo {
                // Pieces must be on the same side
                std::mem::swap(&mut self.vnlo1, &mut self.vnlo2);
                if self.vnlo1 != lo {
                    return Ok(false);
                }
                self.loflip = !self.loflip;
                self.lolessequalform = !self.lolessequalform;
            }
            self.lo2 = self.vnlo2;
        } else if self.hi.is_some() && self.hi == Some(self.vnhil2) {
            if self.hiconstform {
                return Ok(false);
            }
            self.hislot = 1;
            self.hi2 = self.vnhil1;
            if self.vnlo2 != lo {
                std::mem::swap(&mut self.vnlo1, &mut self.vnlo2);
                if self.vnlo2 != lo {
                    return Ok(false);
                }
                self.loflip = !self.loflip;
                self.lolessequalform = !self.lolessequalform;
            }
            self.lo2 = self.vnlo1;
        } else if self.in_.whole() == Some(self.vnhil1) {
            if !self.hiconstform || !self.loconstform {
                return Ok(false);
            }
            if self.vnlo1 != lo {
                return Ok(false);
            }
            self.hislot = 0;
        } else if self.in_.whole() == Some(self.vnhil2) {
            // Whole constant appears on the left
            if !self.hiconstform || !self.loconstform {
                return Ok(false);
            }
            if self.vnlo2 != lo {
                self.loflip = !self.loflip;
                self.loval = self.loval.wrapping_sub(1);
                self.loval &= calc_mask(vn(d, lo).size());
                if self.vnlo1 != lo {
                    return Ok(false);
                }
            }
            self.hislot = 1;
        } else {
            return Ok(false);
        }
        Ok(true)
    }

    /// Decide on the op-code of the final double precision compare (`setOpCode`).
    fn set_op_code(&mut self) {
        self.finalopc = Some(if self.lolessequalform != self.hiflip {
            if self.signcompare { OpCode::CpuiIntSlessequal } else { OpCode::CpuiIntLessequal }
        } else if self.signcompare {
            OpCode::CpuiIntSless
        } else {
            OpCode::CpuiIntLess
        });
        if self.hiflip {
            self.hislot = 1 - self.hislot;
            self.hiflip = false;
        }
    }

    /// Check the wholes of the single compare can be created before the high compare (`setBoolOp`).
    fn set_bool_op(&mut self, d: &Funcdata) -> CoreResult<bool> {
        if self.hislot == 0 {
            SplitVarnode::prepare_bool_op(d, &mut self.in_, &mut self.in2, self.hilessbool)
        } else {
            SplitVarnode::prepare_bool_op(d, &mut self.in2, &mut self.in_, self.hilessbool)
        }
    }

    /// Given the less than comparison for the lo piece (marked `isPrecisLo`), map out the three
    /// way less than form (`mapFromLow`).
    fn map_from_low(&mut self, d: &Funcdata, op: OpId) -> CoreResult<bool> {
        let Some(loop_) = vn(d, outp(d, op)?).lone_descend() else { return Ok(false) };
        let Some(parent) = po(d, loop_).parent() else { return Ok(false) };
        if !self.map_blocks_from_low(d, parent) {
            return Ok(false);
        }
        Ok(self.map_ops_from_blocks(d)?
            && self.check_signedness()
            && self.normalize_hi(d)?
            && self.normalize_mid(d)?
            && self.normalize_lo(d)?
            && self.check_op_form(d)?
            && self.check_block_form(d)?)
    }

    /// Choose the final compare and test it can be built (`testReplace`).
    fn test_replace(&mut self, d: &Funcdata) -> CoreResult<bool> {
        self.set_op_code();
        if self.hiconstform {
            let losize = vn(d, need_lo(&self.in_)?).size();
            self.in2.init_partial_const(self.in_.size(), shl(self.hival, 8 * losize as i64) | self.loval);
        } else {
            self.in2.init_partial(d, self.in_.size(), self.lo2, Some(self.hi2));
        }
        self.set_bool_op(d)
    }

    /// Verify the form and rewrite the branches as one double precision compare (`applyRule`).
    pub fn apply_rule(
        &mut self,
        i: &SplitVarnode,
        loop_: OpId,
        workishi: bool,
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
    ) -> CoreResult<bool> {
        if workishi || i.lo().is_none() {
            return Ok(false); // Doesn't necessarily need the hi
        }
        self.in_ = *i;
        if !self.map_from_low(d, loop_)? {
            return Ok(false);
        }
        let res = self.test_replace(d)?;
        if res {
            if self.in2.exceeds_const_precision() {
                return Ok(false);
            }
            let opc = self.finalopc.ok_or_else(|| CoreError::low("Three way compare without an op-code"))?;
            if self.hislot == 0 {
                SplitVarnode::create_bool_op(d, env, self.hilessbool, &mut self.in_, &mut self.in2, opc)?;
            } else {
                SplitVarnode::create_bool_op(d, env, self.hilessbool, &mut self.in2, &mut self.in_, opc)?;
            }
            // We change hieqbool so that it always goes to the original FALSE block
            let c = d.new_constant(env, 1, if self.equalflip { 1 } else { 0 })?;
            d.op_set_input(env, self.hieqbool, c, 1)?;
            // The lolessbool block now becomes unreachable and is eventually removed
        }
        Ok(res)
    }
}

fn need_lo(s: &SplitVarnode) -> CoreResult<VarnodeId> {
    s.lo().ok_or_else(|| CoreError::low("Double precision form without a low piece"))
}

/// Compares that involve only the high portion of the value, like `val > 0` which needs only
/// `hi > 0`: `hi COMPARE #const` becomes `whole COMPARE #constextend` (`LessConstForm`).
#[derive(Clone, Debug, Default)]
pub struct LessConstForm {
    in_: SplitVarnode,
    constin: SplitVarnode,
}

impl LessConstForm {
    /// Verify and rewrite the high-only compare (`applyRule`).
    pub fn apply_rule(
        &mut self,
        i: &SplitVarnode,
        op: OpId,
        workishi: bool,
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
    ) -> CoreResult<bool> {
        if !workishi {
            return Ok(false);
        }
        let Some(v) = i.hi() else { return Ok(false) }; // We don't necessarily need the lo part
        self.in_ = *i;
        let inslot = slot_of(d, op, v)?;
        let cvn = inp(d, op, 1 - inslot)?;
        let losize = self.in_.size() - vn(d, v).size();

        if !is_const(d, cvn) {
            return Ok(false);
        }
        let opc = code(d, op);
        let hilessequalform = matches!(opc, OpCode::CpuiIntSlessequal | OpCode::CpuiIntLessequal);

        let mut val = shl(vn(d, cvn).offset(), 8 * losize as i64);
        if hilessequalform != (inslot == 1) {
            val |= calc_mask(losize);
        }

        // This rule can apply and mess up less,equal rules, so we only apply it if it directly affects a branch
        let Some(desc) = vn(d, outp(d, op)?).lone_descend() else { return Ok(false) };
        if code(d, desc) != OpCode::CpuiCbranch {
            return Ok(false);
        }

        self.constin.init_partial_const(self.in_.size(), val);
        if self.constin.exceeds_const_precision() {
            return Ok(false);
        }

        if inslot == 0 {
            if SplitVarnode::prepare_bool_op(d, &mut self.in_, &mut self.constin, op)? {
                SplitVarnode::replace_bool_op(d, env, op, &mut self.in_, &mut self.constin, opc)?;
                return Ok(true);
            }
        } else if SplitVarnode::prepare_bool_op(d, &mut self.constin, &mut self.in_, op)? {
            SplitVarnode::replace_bool_op(d, env, op, &mut self.constin, &mut self.in_, opc)?;
            return Ok(true);
        }
        Ok(false)
    }
}
