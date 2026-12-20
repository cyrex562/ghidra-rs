//! `ParamTrial` and `ParamActive` (`fspec.hh/.cc`): the working set of putative parameters.
//!
//! A trial refers to the model entry that matched it by *index into the entry list* of the
//! [`ParamList`](super::ParamList) it was matched against (C++ holds a `const ParamEntry *`).
//! Operations that must read the entry (ordering, [`ParamTrial::slot_group`]) therefore take that
//! list's entries as a slice.

use std::cmp::Ordering;

use crate::decompiler::core::address::Address;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::space::SpaceType;
use crate::decompiler::core::space_manager::AddrSpaceManager;

use super::param_entry::ParamEntry;

/// Flags of a [`ParamTrial`] (the C++ anonymous enumeration).
pub mod trial_flags {
    /// Trial has been checked.
    pub const CHECKED: u32 = 1;
    /// Trial is definitely used (final verdict).
    pub const USED: u32 = 2;
    /// Trial is definitely not used.
    pub const DEFNOUSE: u32 = 4;
    /// Trial looks active (hint that it is used).
    pub const ACTIVE: u32 = 8;
    /// There is no direct reference to this parameter trial.
    pub const UNREF: u32 = 0x10;
    /// Data in this location is unlikely to flow through a function and still be a parameter.
    pub const KILLEDBYCALL: u32 = 0x20;
    /// The trial is built out of a remainder operation.
    pub const REM_FORMED: u32 = 0x40;
    /// The trial is built out of an indirect creation.
    pub const INDCREATE_FORMED: u32 = 0x80;
    /// This trial may be affected by conditional execution.
    pub const CONDEXE_EFFECT: u32 = 0x100;
    /// Trial has a realistic ancestor.
    pub const ANCESTOR_REALISTIC: u32 = 0x200;
    /// Solid movement into the varnode.
    pub const ANCESTOR_SOLID: u32 = 0x400;
}

use trial_flags as tf;

/// A register or memory range that may be used to pass a parameter or return value
/// (`ParamTrial`): its address and size, properties of its use in context, and a link to the
/// matching entry of the prototype model.
///
/// The data-flow of the putative parameter is held by a varnode; to map to it the concept of
/// *slot* is used. Slots start at 1.
#[derive(Clone, Debug)]
pub struct ParamTrial {
    flags: u32,
    addr: Address,
    size: i32,
    slot: i32,
    entry: Option<usize>,
    offset: i32,
    fixed_position: i32,
}

impl ParamTrial {
    /// Construct from components.
    pub fn new(addr: Address, size: i32, slot: i32) -> ParamTrial {
        ParamTrial { flags: 0, addr, size, slot, entry: None, offset: -1, fixed_position: -1 }
    }

    /// The starting address of the trial.
    pub fn address(&self) -> &Address {
        &self.addr
    }

    /// The number of bytes in the trial.
    pub fn size(&self) -> i32 {
        self.size
    }

    /// The slot associated with the trial.
    pub fn slot(&self) -> i32 {
        self.slot
    }

    /// Set the slot associated with the trial.
    pub fn set_slot(&mut self, val: i32) {
        self.slot = val;
    }

    /// The model entry (index into the list's entries) matched by the trial.
    pub fn entry(&self) -> Option<usize> {
        self.entry
    }

    /// The "justified" offset into the entry.
    pub fn offset(&self) -> i32 {
        self.offset
    }

    /// Set the model entry for this trial (`setEntry`).
    pub fn set_entry(&mut self, ent: Option<usize>, off: i32) {
        self.entry = ent;
        self.offset = off;
    }

    /// Mark the trial as a formal parameter.
    pub fn mark_used(&mut self) {
        self.flags |= tf::USED;
    }

    /// Mark that the trial is actively used (in data-flow).
    pub fn mark_active(&mut self) {
        self.flags |= tf::ACTIVE | tf::CHECKED;
    }

    /// Mark that the trial is not actively used.
    pub fn mark_inactive(&mut self) {
        self.flags &= !tf::ACTIVE;
        self.flags |= tf::CHECKED;
    }

    /// Mark the trial as definitely *not* a parameter.
    pub fn mark_no_use(&mut self) {
        self.flags &= !(tf::ACTIVE | tf::USED);
        self.flags |= tf::CHECKED | tf::DEFNOUSE;
    }

    /// Mark that the trial has no varnode representative.
    pub fn mark_unref(&mut self) {
        self.flags |= tf::UNREF | tf::CHECKED;
        self.slot = -1;
    }

    /// Mark that the storage is killed-by-call.
    pub fn mark_killed_by_call(&mut self) {
        self.flags |= tf::KILLEDBYCALL;
    }

    /// Has the trial been checked?
    pub fn is_checked(&self) -> bool {
        self.flags & tf::CHECKED != 0
    }

    /// Is the trial actively used in data-flow?
    pub fn is_active(&self) -> bool {
        self.flags & tf::ACTIVE != 0
    }

    /// Is the trial definitely not a parameter?
    pub fn is_definitely_not_used(&self) -> bool {
        self.flags & tf::DEFNOUSE != 0
    }

    /// Is the trial a formal parameter?
    pub fn is_used(&self) -> bool {
        self.flags & tf::USED != 0
    }

    /// Does the trial lack a varnode representative?
    pub fn is_unref(&self) -> bool {
        self.flags & tf::UNREF != 0
    }

    /// Is the storage killed-by-call?
    pub fn is_killed_by_call(&self) -> bool {
        self.flags & tf::KILLEDBYCALL != 0
    }

    /// Mark that the trial is formed by an `INT_REM` operation.
    pub fn set_rem_formed(&mut self) {
        self.flags |= tf::REM_FORMED;
    }

    /// Is the trial formed by an `INT_REM` operation?
    pub fn is_rem_formed(&self) -> bool {
        self.flags & tf::REM_FORMED != 0
    }

    /// Mark the trial as formed by *indirect creation*.
    pub fn set_ind_create_formed(&mut self) {
        self.flags |= tf::INDCREATE_FORMED;
    }

    /// Is the trial formed by indirect creation?
    pub fn is_ind_create_formed(&self) -> bool {
        self.flags & tf::INDCREATE_FORMED != 0
    }

    /// Mark the trial as possibly affected by conditional execution.
    pub fn set_cond_exe_effect(&mut self) {
        self.flags |= tf::CONDEXE_EFFECT;
    }

    /// Is the trial possibly affected by conditional execution?
    pub fn has_cond_exe_effect(&self) -> bool {
        self.flags & tf::CONDEXE_EFFECT != 0
    }

    /// Mark the trial as having a realistic ancestor.
    pub fn set_ancestor_realistic(&mut self) {
        self.flags |= tf::ANCESTOR_REALISTIC;
    }

    /// Does the trial have a realistic ancestor?
    pub fn has_ancestor_realistic(&self) -> bool {
        self.flags & tf::ANCESTOR_REALISTIC != 0
    }

    /// Mark the trial as showing solid movement into the varnode.
    pub fn set_ancestor_solid(&mut self) {
        self.flags |= tf::ANCESTOR_SOLID;
    }

    /// Does the trial show solid movement into the varnode?
    pub fn has_ancestor_solid(&self) -> bool {
        self.flags & tf::ANCESTOR_SOLID != 0
    }

    /// The position of the trial within its parameter group (`slotGroup`). `entries` are the
    /// entries of the list the trial was matched against.
    ///
    /// # Panics
    /// Panics if the trial has not been matched to an entry.
    pub fn slot_group(&self, entries: &[ParamEntry]) -> i32 {
        let entry = &entries[self.entry.expect("trial has no matching entry")];
        entry.slot(&self.addr, self.size - 1)
    }

    /// Reset the memory range of the trial (`setAddress`).
    pub fn set_address(&mut self, ad: Address, sz: i32) {
        self.addr = ad;
        self.size = sz;
    }

    /// A trial representing the first `sz` bytes of this trial (`splitHi`).
    pub fn split_hi(&self, sz: i32) -> ParamTrial {
        let mut res = ParamTrial::new(self.addr, sz, self.slot);
        res.flags = self.flags;
        res
    }

    /// A trial representing the last `sz` bytes of this trial (`splitLo`).
    pub fn split_lo(&self, spaces: &AddrSpaceManager, sz: i32) -> ParamTrial {
        let newaddr = self.addr.add(spaces, (self.size - sz) as i64);
        let mut res = ParamTrial::new(newaddr, sz, self.slot + 1);
        res.flags = self.flags;
        res
    }

    /// Can the trial be made smaller, covering `(newaddr, sz)`? The new range must respect the
    /// endianness of the putative parameter and any existing match with the model
    /// (`testShrink`).
    pub fn test_shrink(&self, spaces: &AddrSpaceManager, newaddr: &Address, sz: i32) -> bool {
        let testaddr = if self.addr.is_big_endian(spaces) {
            self.addr.add(spaces, (self.size - sz) as i64)
        } else {
            self.addr
        };
        if testaddr != *newaddr {
            return false;
        }
        if self.entry.is_some() {
            return false;
        }
        true
    }

    /// The `operator<` of the C++ class: trials sort primarily by the *group* index assigned by
    /// the model, then (within an entry) by offset for an exclusion entry, else by address (or
    /// its reverse for a reversed stack). Unmatched trials sort last.
    pub fn compare(&self, b: &ParamTrial, entries: &[ParamEntry]) -> Ordering {
        if self.less(b, entries) {
            Ordering::Less
        } else if b.less(self, entries) {
            Ordering::Greater
        } else {
            Ordering::Equal
        }
    }

    fn less(&self, b: &ParamTrial, entries: &[ParamEntry]) -> bool {
        let Some(ea) = self.entry else { return false };
        let Some(eb) = b.entry else { return true };
        let (entry, bentry) = (&entries[ea], &entries[eb]);
        let (grpa, grpb) = (entry.group(), bentry.group());
        if grpa != grpb {
            return grpa < grpb;
        }
        if ea != eb {
            return ea < eb; // C++ compares the entry pointers directly
        }
        if entry.is_exclusion() {
            return self.offset < b.offset;
        }
        if self.addr != b.addr {
            return if entry.is_reverse_stack() { b.addr < self.addr } else { self.addr < b.addr };
        }
        self.size < b.size
    }

    /// Set the argument position of a fixed argument of a varargs function.
    pub fn set_fixed_position(&mut self, pos: i32) {
        self.fixed_position = pos;
    }

    /// Sort by fixed position, stable for a fixed position of -1, which sorts last and then
    /// by [`compare`](Self::compare) (`fixedPositionCompare`).
    pub fn fixed_position_compare(a: &ParamTrial, b: &ParamTrial, entries: &[ParamEntry]) -> Ordering {
        match (a.fixed_position, b.fixed_position) {
            (-1, -1) => a.compare(b, entries),
            (-1, _) => Ordering::Greater,
            (_, -1) => Ordering::Less,
            (x, y) => x.cmp(&y),
        }
    }
}

/// The collection of [`ParamTrial`] being considered for a function, and the state of the
/// analysis (`ParamActive`).
///
/// Trials are kept in two stages: before parameter decisions they are in input index order
/// relative to the call op (or address order for the active function's inputs); after, they
/// are in formal parameter order as dictated by the prototype model.
#[derive(Clone, Debug)]
pub struct ParamActive {
    trial: Vec<ParamTrial>,
    slotbase: i32,
    stackplaceholder: i32,
    numpasses: i32,
    maxpass: i32,
    isfullychecked: bool,
    needsfinalcheck: bool,
    recoversubcall: bool,
    join_reverse: bool,
}

impl ParamActive {
    /// Construct an empty container. `recoversub` selects whether a sub-function call or the
    /// active function is being analysed.
    pub fn new(recoversub: bool) -> ParamActive {
        ParamActive {
            trial: Vec::new(),
            slotbase: 1,
            stackplaceholder: -1,
            numpasses: 0,
            maxpass: 0,
            isfullychecked: false,
            needsfinalcheck: false,
            recoversubcall: recoversub,
            join_reverse: false,
        }
    }

    /// Reset to an empty container (`clear`).
    pub fn clear(&mut self) {
        self.trial.clear();
        self.slotbase = 1;
        self.stackplaceholder = -1;
        self.numpasses = 0;
        self.isfullychecked = false;
        self.join_reverse = false;
    }

    /// Add a new trial for the range `(addr, sz)` (`registerTrial`), assigning it a slot.
    ///
    /// A trial outside a spacebase space is assumed killed-by-call: locations other than the
    /// stack are unlikely to carry a parameter through a sub-function.
    pub fn register_trial(&mut self, spaces: &AddrSpaceManager, addr: Address, sz: i32) {
        self.trial.push(ParamTrial::new(addr, sz, self.slotbase));
        if spaces.space(addr.space).space_type() != SpaceType::SpaceBase {
            self.trial.last_mut().expect("just pushed").mark_killed_by_call();
        }
        self.slotbase += 1;
    }

    /// The number of trials (`getNumTrials`).
    pub fn num_trials(&self) -> usize {
        self.trial.len()
    }

    /// The `i`-th trial (`getTrial`).
    pub fn trial(&self, i: usize) -> &ParamTrial {
        &self.trial[i]
    }

    /// The `i`-th trial, mutably.
    pub fn trial_mut(&mut self, i: usize) -> &mut ParamTrial {
        &mut self.trial[i]
    }

    /// The trial corresponding to the input varnode `slot` of the call op
    /// (`getTrialForInputVarnode`).
    pub fn trial_for_input_varnode(&self, mut slot: i32) -> &ParamTrial {
        slot -= if self.stackplaceholder < 0 || slot < self.stackplaceholder { 1 } else { 2 };
        &self.trial[slot as usize]
    }

    /// As [`trial_for_input_varnode`](Self::trial_for_input_varnode), but `None` if `slot` is
    /// outside the trials (where C++ reads past the end).
    pub fn try_trial_for_input_varnode(&self, mut slot: i32) -> Option<&ParamTrial> {
        slot -= if self.stackplaceholder < 0 || slot < self.stackplaceholder { 1 } else { 2 };
        usize::try_from(slot).ok().and_then(|i| self.trial.get(i))
    }

    /// The index of the first trial overlapping `(addr, sz)`, if any (`whichTrial`).
    pub fn which_trial(&self, spaces: &AddrSpaceManager, addr: &Address, sz: i32) -> Option<usize> {
        for (i, t) in self.trial.iter().enumerate() {
            if addr.overlap(spaces, 0, t.address(), t.size()).is_some() {
                return Some(i);
            }
            if sz <= 1 {
                return None;
            }
            let endaddr = addr.add(spaces, (sz - 1) as i64);
            if endaddr.overlap(spaces, 0, t.address(), t.size()).is_some() {
                return Some(i);
            }
        }
        None
    }

    /// Is a final check required (`needsFinalCheck`)?
    pub fn needs_final_check(&self) -> bool {
        self.needsfinalcheck
    }

    /// Mark that a final check is required.
    pub fn mark_needs_final_check(&mut self) {
        self.needsfinalcheck = true;
    }

    /// Do varnodes need to be joined in reverse order (`isJoinReverse`)?
    pub fn is_join_reverse(&self) -> bool {
        self.join_reverse
    }

    /// Mark that varnodes need to be joined in reverse order.
    pub fn set_join_reverse(&mut self) {
        self.join_reverse = true;
    }

    /// Are these trials for a call to a sub-function (`isRecoverSubcall`)?
    pub fn is_recover_subcall(&self) -> bool {
        self.recoversubcall
    }

    /// Are all trials checked, with no new trials expected?
    pub fn is_fully_checked(&self) -> bool {
        self.isfullychecked
    }

    /// Mark that all trials are checked.
    pub fn mark_fully_checked(&mut self) {
        self.isfullychecked = true;
    }

    /// Establish a stack placeholder slot (`setPlaceholderSlot`).
    pub fn set_placeholder_slot(&mut self) {
        self.stackplaceholder = self.slotbase;
        self.slotbase += 1;
    }

    /// Free the stack placeholder slot, which may cause trial slots to be adjusted.
    pub fn free_placeholder_slot(&mut self) {
        for t in &mut self.trial {
            if t.slot() > self.stackplaceholder {
                t.set_slot(t.slot() - 1);
            }
        }
        self.stackplaceholder = -2;
        self.slotbase -= 1;
        // If we've found the placeholder, then the -next- time we analyze parameters, we will
        // have given all locations the chance to show up, so we prevent any analysis after -next-
        self.maxpass = 0;
    }

    /// How many trial analysis passes were performed (`getNumPasses`).
    pub fn num_passes(&self) -> i32 {
        self.numpasses
    }

    /// The maximum number of passes (`getMaxPass`).
    pub fn max_pass(&self) -> i32 {
        self.maxpass
    }

    /// Set the maximum number of passes.
    pub fn set_max_pass(&mut self, val: i32) {
        self.maxpass = val;
    }

    /// Mark that an analysis pass has completed.
    pub fn finish_pass(&mut self) {
        self.numpasses += 1;
    }

    /// Sort the trials in formal parameter order (`sortTrials`); `entries` are the entries of
    /// the list the trials were matched against.
    pub fn sort_trials(&mut self, entries: &[ParamEntry]) {
        // `std::sort`: trials with no entry, or the same storage, tie (see `stl_sort`)
        crate::decompiler::core::stl_sort::stl_sort_vec_by(&mut self.trial, |a, b| a.compare(b, entries) == Ordering::Less);
    }

    /// Sort the trials by fixed position and then formal parameter order (`sortFixedPosition`).
    pub fn sort_fixed_position(&mut self, entries: &[ParamEntry]) {
        crate::decompiler::core::stl_sort::stl_sort_vec_by(&mut self.trial, |a, b| {
            ParamTrial::fixed_position_compare(a, b, entries) == Ordering::Less
        });
    }

    /// Remove trials that were found not to be parameters, renumbering the slots
    /// (`deleteUnusedTrials`).
    pub fn delete_unused_trials(&mut self) {
        let mut newtrials = Vec::new();
        let mut slot = 1;
        for cur in &self.trial {
            if cur.is_used() {
                let mut t = cur.clone();
                t.set_slot(slot);
                slot += 1;
                newtrials.push(t);
            }
        }
        self.trial = newtrials;
    }

    /// Split trial `i` in two, the first piece having `sz` bytes (`splitTrial`).
    ///
    /// # Errors
    /// Fails if the stack placeholder has not been recovered yet.
    pub fn split_trial(&mut self, spaces: &AddrSpaceManager, i: usize, sz: i32) -> CoreResult<()> {
        if self.stackplaceholder >= 0 {
            return Err(CoreError::low("Cannot split parameter when the placeholder has not been recovered"));
        }
        let mut newtrials: Vec<ParamTrial> = Vec::new();
        let slot = self.trial[i].slot();
        for j in 0..i {
            newtrials.push(self.trial[j].clone());
            let oldslot = newtrials.last().expect("just pushed").slot();
            if oldslot > slot {
                newtrials.last_mut().expect("just pushed").set_slot(oldslot + 1);
            }
        }
        newtrials.push(self.trial[i].split_hi(sz));
        newtrials.push(self.trial[i].split_lo(spaces, self.trial[i].size() - sz));
        for j in (i + 1)..self.trial.len() {
            newtrials.push(self.trial[j].clone());
            let oldslot = newtrials.last().expect("just pushed").slot();
            if oldslot > slot {
                newtrials.last_mut().expect("just pushed").set_slot(oldslot + 1);
            }
        }
        self.slotbase += 1;
        self.trial = newtrials;
        Ok(())
    }

    /// Join the trial at `slot` with the trial in the next slot into one covering `(addr, sz)`
    /// (`joinTrial`).
    ///
    /// # Errors
    /// Fails if the placeholder has not been removed, or the sizes do not add up.
    pub fn join_trial(&mut self, slot: i32, addr: Address, sz: i32) -> CoreResult<()> {
        if self.stackplaceholder >= 0 {
            return Err(CoreError::low("Cannot join parameters when the placeholder has not been removed"));
        }
        let mut newtrials: Vec<ParamTrial> = Vec::new();
        let mut sizecheck = 0;
        for cur in &self.trial {
            let curslot = cur.slot();
            if curslot < slot {
                newtrials.push(cur.clone());
            } else if curslot == slot {
                sizecheck += cur.size();
                let mut t = ParamTrial::new(addr, sz, slot);
                t.mark_used();
                t.mark_active();
                newtrials.push(t);
            } else if curslot == slot + 1 {
                // this slot is thrown out
                sizecheck += cur.size();
            } else {
                let mut t = cur.clone();
                t.set_slot(curslot - 1);
                newtrials.push(t);
            }
        }
        if sizecheck != sz {
            return Err(CoreError::low("Size mismatch when joining parameters"));
        }
        self.slotbase -= 1;
        self.trial = newtrials;
        Ok(())
    }

    /// The number of trials marked as formal parameters (`getNumUsed`); the trials must have
    /// been sorted, so the used ones come first.
    pub fn num_used(&self) -> usize {
        self.trial.iter().take_while(|t| t.is_used()).count()
    }

    /// Can trial `i` be shrunk to `(addr, sz)` (`testShrink`)?
    pub fn test_shrink(&self, spaces: &AddrSpaceManager, i: usize, addr: &Address, sz: i32) -> bool {
        self.trial[i].test_shrink(spaces, addr, sz)
    }

    /// Shrink trial `i` to the new range (`shrink`).
    pub fn shrink(&mut self, i: usize, addr: Address, sz: i32) {
        self.trial[i].set_address(addr, sz);
    }
}
