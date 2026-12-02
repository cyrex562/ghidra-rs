//! The data-flow merging forms of `double.cc`: `PhiForm`, `IndirectForm` and `CopyForceForm`.

use crate::decompiler::core::address::Address;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{op_from_iop_offset, OpId, VarnodeId};
use crate::decompiler::core::space::SpaceType;
use crate::decompiler::opcodes::op_code::OpCode;

use super::split_varnode::{space_type_of, SplitVarnode};
use super::{code, def_of, inp, outp, po, slot_of, vn};

fn both(s: &SplitVarnode) -> CoreResult<(VarnodeId, VarnodeId)> {
    match (s.hi(), s.lo()) {
        (Some(h), Some(l)) => Ok((h, l)),
        _ => Err(CoreError::low("Double precision form without both pieces")),
    }
}

/// A known double precision pair coming together with two other pieces through phi-nodes: create
/// a double precision phi-node (`PhiForm`).
#[derive(Clone, Debug, Default)]
pub struct PhiForm {
    in_: SplitVarnode,
    outvn: SplitVarnode,
    lophi: Option<OpId>,
    hiphi: Option<OpId>,
}

impl PhiForm {
    /// Find the `MULTIEQUAL` of the low pieces that goes with `hphi` (`verify`).
    pub fn verify(&mut self, d: &Funcdata, h: VarnodeId, l: VarnodeId, hphi: OpId) -> CoreResult<bool> {
        let hibase = h;
        let lobase = l;
        self.hiphi = Some(hphi);
        let inslot = slot_of(d, hphi, hibase)?;
        if vn(d, outp(d, hphi)?).has_no_descend() {
            return Ok(false);
        }
        let blbase = po(d, hphi).parent();
        for &lophi in vn(d, lobase).descend() {
            if code(d, lophi) != OpCode::CpuiMultiequal {
                continue;
            }
            if po(d, lophi).parent() != blbase {
                continue;
            }
            if inp(d, lophi, inslot)? != lobase {
                continue;
            }
            self.lophi = Some(lophi);
            return Ok(true);
        }
        Ok(false)
    }

    /// Verify the form and replace the two phi-nodes by one (`applyRule`).
    pub fn apply_rule(
        &mut self,
        i: &SplitVarnode,
        hphi: OpId,
        workishi: bool,
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
    ) -> CoreResult<bool> {
        if !workishi || !i.has_both_pieces() {
            return Ok(false);
        }
        self.in_ = *i;
        let (h, l) = both(&self.in_)?;
        if !self.verify(d, h, l, hphi)? {
            return Ok(false);
        }
        let (Some(hiphi), Some(lophi)) = (self.hiphi, self.lophi) else { return Ok(false) };
        let numin = po(d, hiphi).num_input();
        let mut inlist = Vec::with_capacity(numin);
        for j in 0..numin {
            let vhi = inp(d, hiphi, j)?;
            let vlo = inp(d, lophi, j)?;
            inlist.push(SplitVarnode::from_pieces(d, vlo, vhi));
        }
        self.outvn.init_partial(d, self.in_.size(), outp(d, lophi)?, Some(outp(d, hiphi)?));
        let Some(existop) = SplitVarnode::prepare_phi_op(d, &mut self.outvn, &mut inlist)? else {
            return Ok(false);
        };
        SplitVarnode::create_phi_op(d, env, &mut self.outvn, &mut inlist, existop)?;
        Ok(true)
    }
}

/// Two partial `INDIRECT` ops with the same affector, over the two pieces of a double precision
/// value, replaced by one `INDIRECT` of the whole (`IndirectForm`).
#[derive(Clone, Debug, Default)]
pub struct IndirectForm {
    in_: SplitVarnode,
    outvn: SplitVarnode,
    reslo: VarnodeId,
    reshi: VarnodeId,
    affector: Option<OpId>,
}

impl IndirectForm {
    /// Verify the basic double precision indirect form and fill out the pieces (`verify`).
    pub fn verify(
        &mut self,
        d: &Funcdata,
        env: &crate::decompiler::core::funcdata::FuncEnv<'_, '_>,
        _h: VarnodeId,
        l: VarnodeId,
        ind: OpId,
    ) -> CoreResult<bool> {
        let indhi = ind;
        if space_type_of(d, env, inp(d, indhi, 1)?) != SpaceType::Iop {
            return Ok(false);
        }
        let affector = op_from_iop_offset(vn(d, inp(d, indhi, 1)?).offset());
        if po(d, affector).is_dead() {
            return Ok(false);
        }
        self.affector = Some(affector);
        self.reshi = outp(d, indhi)?;
        if space_type_of(d, env, self.reshi) == SpaceType::Internal {
            return Ok(false); // Indirect must not be through a temporary
        }
        for &indlo in vn(d, l).descend() {
            if code(d, indlo) != OpCode::CpuiIndirect {
                continue;
            }
            if space_type_of(d, env, inp(d, indlo, 1)?) != SpaceType::Iop {
                continue;
            }
            if affector != op_from_iop_offset(vn(d, inp(d, indlo, 1)?).offset()) {
                continue; // hi and lo must be affected by same op
            }
            self.reslo = outp(d, indlo)?;
            if space_type_of(d, env, self.reslo) == SpaceType::Internal {
                return Ok(false); // Indirect must not be through a temporary
            }
            if vn(d, self.reslo).is_addr_tied() || vn(d, self.reshi).is_addr_tied() {
                // If one piece is address tied, the other must be as well, and they must fit together as contiguous whole
                if SplitVarnode::is_addr_tied_contiguous(d, env, self.reslo, self.reshi).is_none() {
                    return Ok(false);
                }
            }
            return Ok(true);
        }
        Ok(false)
    }

    /// Verify the form and replace the two `INDIRECT`s by one over the whole (`applyRule`).
    pub fn apply_rule(
        &mut self,
        i: &SplitVarnode,
        ind: OpId,
        workishi: bool,
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
    ) -> CoreResult<bool> {
        if !workishi || !i.has_both_pieces() {
            return Ok(false);
        }
        self.in_ = *i;
        let (h, l) = both(&self.in_)?;
        if !self.verify(d, &env.view(), h, l, ind)? {
            return Ok(false);
        }
        let affector = self.affector.ok_or_else(|| CoreError::low("IndirectForm without an affector"))?;
        self.outvn.init_partial(d, self.in_.size(), self.reslo, Some(self.reshi));
        if !SplitVarnode::prepare_indirect_op(d, &mut self.in_, affector)? {
            return Ok(false);
        }
        SplitVarnode::replace_indirect_op(d, env, &mut self.outvn, &mut self.in_, affector)?;
        Ok(true)
    }
}

/// Collapse two `COPY`s into contiguous address forced varnodes: the inputs must be pieces of a
/// logical whole and the outputs address forced with no descendants. Takes into account the
/// special form of `COPY`s holding global variables up to a `RETURN` (`CopyForceForm`).
#[derive(Clone, Debug, Default)]
pub struct CopyForceForm {
    in_: SplitVarnode,
    copylo: Option<OpId>,
    copyhi: Option<OpId>,
    addr_out: Option<Address>,
}

impl CopyForceForm {
    /// Make sure the `COPY`s have the correct form (`verify`).
    pub fn verify(
        &mut self,
        d: &Funcdata,
        env: &crate::decompiler::core::funcdata::FuncEnv<'_, '_>,
        h: VarnodeId,
        l: VarnodeId,
        w: Option<VarnodeId>,
        cpy: OpId,
    ) -> CoreResult<bool> {
        let Some(w) = w else { return Ok(false) };
        let copyhi = cpy;
        if inp(d, copyhi, 0)? != h {
            return Ok(false);
        }
        let reshi = outp(d, copyhi)?;
        if !vn(d, reshi).is_addr_force() || !vn(d, reshi).has_no_descend() {
            return Ok(false);
        }
        for &copylo in vn(d, l).descend() {
            if code(d, copylo) != OpCode::CpuiCopy || po(d, copylo).parent() != po(d, copyhi).parent() {
                continue;
            }
            let reslo = outp(d, copylo)?;
            if !vn(d, reslo).is_addr_force() || !vn(d, reslo).has_no_descend() {
                continue;
            }
            let Some(addr_out) = SplitVarnode::is_addr_tied_contiguous(d, env, reslo, reshi) else {
                continue; // Output MUST be contiguous addresses
            };
            if po(d, copyhi).is_return_copy() {
                // Special form has additional requirements
                if vn(d, h).lone_descend().is_none() || vn(d, l).lone_descend().is_none() {
                    continue;
                }
                if vn(d, w).addr() != addr_out {
                    // Input whole MUST also be the same address, unless there are additional COPYs from the same basic block
                    let (Some(other_lo), Some(other_hi)) = (def_of(d, l), def_of(d, h)) else { continue };
                    if code(d, other_lo) != OpCode::CpuiCopy || code(d, other_hi) != OpCode::CpuiCopy {
                        continue;
                    }
                    if po(d, other_lo).parent() != po(d, other_hi).parent() {
                        continue;
                    }
                }
            }
            self.copylo = Some(copylo);
            self.copyhi = Some(copyhi);
            self.addr_out = Some(addr_out);
            return Ok(true);
        }
        Ok(false)
    }

    /// Verify and then collapse the `COPY`s (`applyRule`).
    pub fn apply_rule(
        &mut self,
        i: &SplitVarnode,
        cpy: OpId,
        workishi: bool,
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
    ) -> CoreResult<bool> {
        if !workishi || !i.has_both_pieces() {
            return Ok(false);
        }
        self.in_ = *i;
        let (h, l) = both(&self.in_)?;
        if !self.verify(d, &env.view(), h, l, self.in_.whole(), cpy)? {
            return Ok(false);
        }
        let (Some(copylo), Some(copyhi), Some(addr)) = (self.copylo, self.copyhi, self.addr_out) else {
            return Ok(false);
        };
        SplitVarnode::replace_copy_force(d, env, &addr, &self.in_, copylo, copyhi)?;
        Ok(true)
    }
}
