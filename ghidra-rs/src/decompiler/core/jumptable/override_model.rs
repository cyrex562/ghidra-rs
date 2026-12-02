//! A basic jump-table model incorporating manual override information (`JumpBasicOverride`).
//!
//! The list of potential target addresses produced by the `BRANCHIND` is not recovered by this
//! model, but is provided explicitly ([`JumpBasicOverride::set_addresses`]). The model tries to
//! repurpose some of the analysis that [`JumpBasic`] does to recover the switch variable, but it
//! reverts to the trivial model if it cannot find a suitable switch variable.

use std::collections::{BTreeSet, HashSet};

use crate::decompiler::core::address::{Address, VarnodeData};
use crate::decompiler::core::space_manager::RegisterLookup;
use crate::decompiler::core::funcdata::{FuncEnv, Funcdata};
use crate::decompiler::core::ir::{DynamicHash, OpId, VarnodeId};
use crate::decompiler::core::space::AddrSpace;
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::opcodes::op_code::OpCode;
use crate::program::model::pcode::decoder::Decoder;
use crate::program::model::pcode::encoder::Encoder;
use crate::program::model::pcode::ids::{
    ATTRIB_CONTENT, ELEM_BASICOVERRIDE, ELEM_DEST, ELEM_NORMADDR, ELEM_NORMHASH, ELEM_STARTVAL,
};

use super::basic::{with_emulator, BackupError, JumpBasic};
use super::error::{JumpError, JumpResult};
use super::values::NO_LABEL;

/// The basic model with a manually specified address table (`JumpBasicOverride`); extends
/// [`JumpBasic`] by holding it.
#[derive(Clone, Debug, Default)]
pub struct JumpBasicOverride {
    pub(super) basic: JumpBasic,
    /// Absolute address table (manually specified).
    adset: BTreeSet<Address>,
    /// Normalized switch variable values associated with the addresses.
    values: Vec<u64>,
    /// The address associated with each value.
    addrtable: Vec<Address>,
    /// A possible start for guessing values that match the addresses.
    startingvalue: u64,
    /// Dynamic info for recovering the normalized switch variable.
    normaddress: Address,
    /// If zero there is no normalized switch (use the trivial model).
    hash: u64,
    /// Do we use a trivial value model?
    istrivial: bool,
}

impl JumpBasicOverride {
    /// A fresh override model (`JumpBasicOverride(jt)`).
    pub fn new() -> JumpBasicOverride {
        JumpBasicOverride::default()
    }

    /// Manually set the address table; duplicates are dropped (`setAddresses`).
    pub fn set_addresses(&mut self, adtable: &[Address]) {
        for a in adtable {
            self.adset.insert(*a);
        }
    }

    /// Set the normalized switch variable by its address and hash (`setNorm`).
    pub fn set_norm(&mut self, addr: Address, h: u64) {
        self.normaddress = addr;
        self.hash = h;
    }

    /// Set the starting value for the normalized range (`setStartingValue`).
    pub fn set_starting_value(&mut self, val: u64) {
        self.startingvalue = val;
    }

    /// The number of entries in the address table (`getTableSize`).
    pub fn table_size(&self) -> usize {
        self.addrtable.len()
    }

    /// Return the index of the op (within the path meld) that reads `vn`, the first one in
    /// execution order, or `None` if no op of the set reads it (`findStartOp`).
    fn find_start_op(&self, fd: &Funcdata, vn: VarnodeId) -> Option<usize> {
        let readers: HashSet<OpId> = fd.graph.ir.vbank[vn].descend().iter().copied().collect();
        (0..self.basic.path_meld.num_ops()).find(|&i| readers.contains(&self.basic.path_meld.op(i)))
    }

    /// Test a varnode as a potential normalized switch variable (`trialNorm`). Starting with the
    /// starting value and incrementing by one, the path from the potential variable to the
    /// `BRANCHIND` is emulated to produce addresses in the manual set; duplicates and misses are
    /// allowed (up to `tolerance` in a row). Once all addresses of the manual set are seen the
    /// index of the starting op is returned.
    fn trial_norm(&mut self, fd: &Funcdata, env: &FuncEnv<'_, '_>, trialvn: VarnodeId, tolerance: u32) -> Option<usize> {
        let opi = self.find_start_op(fd, trialvn)?;
        let startop = self.basic.path_meld.op(opi);
        if !self.values.is_empty() {
            return Some(opi); // Have we already worked out the values and addresses
        }
        let spc = fd.graph.ir.obank[startop].addr().space;
        let word_size = env.arch.spaces().space(spc).word_size();
        let path = self.basic.path_meld.ops();
        let mut val = self.startingvalue;
        let mut total = 0usize;
        let mut miss = 0u32;
        let mut alreadyseen: HashSet<Address> = HashSet::new();
        let adsize = self.adset.len();
        let mut values: Vec<u64> = Vec::new();
        let mut addrtable: Vec<Address> = Vec::new();
        with_emulator(fd, env, |emul| {
            while total < adsize {
                let addr = match emul.emulate_path(val, &path, startop, trialvn) {
                    Ok(a) => a,
                    Err(_) => {
                        // Something went wrong with emulation
                        miss = tolerance; // Terminate early
                        0
                    }
                };
                let addr = AddrSpace::address_to_byte(addr, word_size);
                let newaddr = Address::new(spc, addr);
                if self.adset.contains(&newaddr) {
                    if alreadyseen.insert(newaddr) {
                        total += 1; // If this is the first time we've seen this address, count it
                    }
                    values.push(val);
                    addrtable.push(newaddr);
                    // We may be seeing the same (valid) address over and over, without seeing
                    // others in adset. Terminate if things get too large
                    if values.len() > adsize + 100 {
                        break;
                    }
                    miss = 0;
                } else {
                    miss += 1;
                    if miss >= tolerance {
                        break;
                    }
                }
                val = val.wrapping_add(1);
            }
        });
        if total == adsize {
            self.values = values;
            self.addrtable = addrtable;
            return Some(opi);
        }
        None
    }

    /// Convert to a trivial model: since there is an absolute set of addresses, if all else fails
    /// the indirect variable can be the normalized switch and the addresses the values, like
    /// `JumpModelTrivial` (`setupTrivial`).
    fn setup_trivial(&mut self) {
        if self.addrtable.is_empty() {
            self.addrtable.extend(self.adset.iter().copied());
        }
        self.values = self.addrtable.iter().map(|a| a.offset).collect();
        self.basic.varnode_index = 0;
        self.basic.normalvn = Some(self.basic.path_meld.varnode(0));
        self.istrivial = true;
    }

    /// Find a potential normalized switch variable in the most common jump-table constructions
    /// (`findLikelyNorm`): the input of the multiply that follows the add that follows the last
    /// `LOAD`.
    fn find_likely_norm(&self, fd: &Funcdata) -> Option<VarnodeId> {
        let ir = &fd.graph.ir;
        let meld = &self.basic.path_meld;
        let n = meld.num_ops();
        let mut res: Option<VarnodeId> = None;
        let mut i = 0;
        while i < n {
            // Look for the last LOAD
            if ir.obank[meld.op(i)].code() == OpCode::CpuiLoad {
                res = Some(meld.op_parent(i));
                break;
            }
            i += 1;
        }
        res?;
        i += 1;
        while i < n {
            // Look for the preceding ADD
            if ir.obank[meld.op(i)].code() == OpCode::CpuiIntAdd {
                res = Some(meld.op_parent(i));
                break;
            }
            i += 1;
        }
        i += 1;
        while i < n {
            // Look for the preceding MULT
            if ir.obank[meld.op(i)].code() == OpCode::CpuiIntMult {
                res = Some(meld.op_parent(i));
                break;
            }
            i += 1;
        }
        res
    }

    /// Clear the varnodes and ops that are specific to one instance of a function
    /// (`clearCopySpecific`).
    fn clear_copy_specific(&mut self) {
        self.basic.selectguards.clear();
        self.basic.path_meld.clear();
        self.basic.normalvn = None;
        self.basic.switchvn = None;
    }

    /// Recover the model (`recoverModel`): always succeeds, reverting to the trivial model when no
    /// normalized switch variable matches the manual addresses.
    pub(super) fn recover_model(&mut self, fd: &Funcdata, env: &FuncEnv<'_, '_>, indop: OpId) -> JumpResult<bool> {
        self.clear_copy_specific();
        self.basic.find_determining_varnodes(&fd.graph.ir, indop, 0)?;
        if !self.istrivial {
            // If we haven't previously decided to use the trivial model
            let mut trialvn: Option<VarnodeId> = None;
            if self.hash != 0 {
                let mut dyn_hash = DynamicHash::new();
                trialvn = dyn_hash.find_varnode(&fd.graph.ir, env.arch.spaces(), &self.normaddress, self.hash);
            }
            // If there was never a specified norm, or the specified norm was never recovered
            if trialvn.is_none() && (self.values.is_empty() || self.hash == 0) {
                trialvn = self.find_likely_norm(fd);
            }
            if let Some(tvn) = trialvn {
                if let Some(opi) = self.trial_norm(fd, env, tvn, 10) {
                    self.basic.varnode_index = opi;
                    self.basic.normalvn = Some(tvn);
                    return Ok(true);
                }
            }
        }
        self.setup_trivial();
        Ok(true)
    }

    /// The addresses are already calculated; copy them out (`buildAddresses`).
    pub(super) fn build_addresses(&self, addresstable: &mut Vec<Address>) {
        *addresstable = self.addrtable.clone();
    }

    /// Recover the case labels from the values (`buildLabels`).
    pub(super) fn build_labels(
        &self,
        fd: &mut Funcdata,
        env: &FuncEnv<'_, '_>,
        addresstable: &[Address],
        label: &mut Vec<u64>,
    ) -> JumpResult<()> {
        let normalvn = self.basic.normalvn.ok_or_else(|| JumpError::low("Normalized switch variable not recovered"))?;
        let switchvn = self.basic.switchvn.unwrap_or(normalvn);
        for &v in &self.values {
            let addr = match JumpBasic::backup2_switch(fd, env, v, normalvn, switchvn) {
                Ok(a) => a,
                Err(BackupError::Evaluation) => NO_LABEL,
                Err(BackupError::Low(e)) => return Err(e),
            };
            label.push(addr);
            if label.len() >= addresstable.len() {
                break; // This should never happen
            }
        }
        while label.len() < addresstable.len() {
            fd.warning("Bad switch case", addresstable[label.len()]); // This should never happen
            label.push(NO_LABEL);
        }
        Ok(())
    }

    /// The permanent part of the model (`clone`): the manual addresses, the values and the
    /// normalization hint.
    pub(super) fn clone_model(&self) -> JumpBasicOverride {
        JumpBasicOverride {
            basic: JumpBasic::default(),
            adset: self.adset.clone(),
            values: self.values.clone(),
            addrtable: self.addrtable.clone(),
            startingvalue: self.startingvalue,
            normaddress: self.normaddress,
            hash: self.hash,
            istrivial: false,
        }
    }

    /// Clear the data derived from the function (`clear`): `adset`, `startingvalue`, `normaddress`
    /// and `hash` are permanent.
    pub(super) fn clear(&mut self) {
        self.values.clear();
        self.addrtable.clear();
        self.istrivial = false;
    }

    /// Encode the override as a `<basicoverride>` element (`encode`).
    pub(super) fn encode(&self, encoder: &mut dyn Encoder, spaces: &AddrSpaceManager) -> JumpResult<()> {
        encoder.open_element(ELEM_BASICOVERRIDE)?;
        for a in &self.adset {
            encoder.open_element(ELEM_DEST)?;
            spaces.encode_attributes(encoder, a.space, a.offset, None)?;
            encoder.close_element(ELEM_DEST)?;
        }
        if self.hash != 0 {
            encoder.open_element(ELEM_NORMADDR)?;
            spaces.encode_attributes(encoder, self.normaddress.space, self.normaddress.offset, None)?;
            encoder.close_element(ELEM_NORMADDR)?;
            encoder.open_element(ELEM_NORMHASH)?;
            encoder.write_unsigned_integer(ATTRIB_CONTENT, self.hash)?;
            encoder.close_element(ELEM_NORMHASH)?;
        }
        if self.startingvalue != 0 {
            encoder.open_element(ELEM_STARTVAL)?;
            encoder
                .write_unsigned_integer(ATTRIB_CONTENT, self.startingvalue)
                ?;
            encoder.close_element(ELEM_STARTVAL)?;
        }
        encoder.close_element(ELEM_BASICOVERRIDE)?;
        Ok(())
    }

    /// Decode the override from a `<basicoverride>` element (`decode`).
    pub(super) fn decode(
        &mut self,
        decoder: &dyn Decoder,
        spaces: &mut AddrSpaceManager,
        regs: &dyn RegisterLookup,
    ) -> JumpResult<()> {
        let elem = decoder.open_element_with_id(ELEM_BASICOVERRIDE)?;
        loop {
            let sub = decoder.open_element()?;
            if sub == 0 {
                break;
            }
            if sub == ELEM_DEST.id {
                let v = VarnodeData::decode_from_attributes(decoder, spaces, regs)?;
                self.adset.insert(v.addr());
            } else if sub == ELEM_NORMADDR.id {
                let v = VarnodeData::decode_from_attributes(decoder, spaces, regs)?;
                self.normaddress = v.addr();
            } else if sub == ELEM_NORMHASH.id {
                self.hash = decoder
                    .read_unsigned_integer_with_id(ATTRIB_CONTENT)
                    ?;
            } else if sub == ELEM_STARTVAL.id {
                self.startingvalue = decoder
                    .read_unsigned_integer_with_id(ATTRIB_CONTENT)
                    ?;
            }
            decoder.close_element(sub)?;
        }
        decoder.close_element(elem)?;
        if self.adset.is_empty() {
            return Err(JumpError::low("Empty jumptable override"));
        }
        Ok(())
    }
}
