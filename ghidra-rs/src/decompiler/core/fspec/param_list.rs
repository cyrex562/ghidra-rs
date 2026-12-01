//! `ParamList` and its variants (`ParamListStandard`, `ParamListStandardOut`,
//! `ParamListRegister`, `ParamListRegisterOut`, `ParamListMerged`).
//!
//! A parameter list is a group of [`ParamEntry`] objects forming a complete set for passing
//! parameters in one direction. The C++ classes form a small closed hierarchy (all but the base
//! add or override a method or two), so here they are one struct with a [`ListKind`]:
//!
//! | C++ class | [`ListKind`] | overrides of `ParamListStandard` |
//! |---|---|---|
//! | `ParamListStandard` | `Standard` | |
//! | `ParamListStandardOut` | `StandardOut` | `assignMap`, `fillinMap`, `possibleParam`, `decode` |
//! | `ParamListRegister` | `Register` | `fillinMap` |
//! | `ParamListRegisterOut` | `RegisterOut` | as `StandardOut`, with its own `assignMap` |
//! | `ParamListMerged` | `Merged` | `assignMap` and `fillinMap` are errors |

use crate::decompiler::core::address::{Address, RangeList, VarnodeData};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::space::SpaceId;
use crate::decompiler::core::space_manager::{AddrSpaceManager, RegisterLookup};
use crate::decompiler::core::types::{Metatype, TypeClass, TypeId};
use crate::decompiler::opcodes::op_code::OpCode;
use crate::program::model::pcode::decoder::Decoder;
use crate::program::model::pcode::ids::{
    ATTRIB_KILLEDBYCALL, ATTRIB_POINTERMAX, ATTRIB_SEPARATEFLOAT, ATTRIB_THISBEFORERETPOINTER, ELEM_GROUP,
    ELEM_PENTRY, ELEM_RULE,
};

use super::effect::{EffectKind, EffectRecord};
use super::model_rule::{AssignAction, DatatypeFilter, ModelRule, SizeRestrictedFilter};
use super::param_active::ParamActive;
use super::param_entry::{Containment, ParamEntry, ParamEntryRange, ParamEntryResolver, SlotAddress};
use super::pieces::{piece_flags, AssignContext, AssignResponse, ParameterPieces, PrototypePieces};

/// The kind of a [`ParamList`] (`ParamList::p_standard` ...).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListKind {
    /// Standard input parameter model (`p_standard`).
    Standard,
    /// Standard output (return value) model (`p_standard_out`).
    StandardOut,
    /// Unordered parameter passing locations model (`p_register`).
    Register,
    /// Multiple possible return value locations model (`p_register_out`).
    RegisterOut,
    /// A merged model: several models merged together (`p_merged`).
    Merged,
}

impl ListKind {
    /// The numeric value of the C++ enumerator.
    pub const fn value(self) -> u32 {
        match self {
            ListKind::Standard => 0,
            ListKind::StandardOut => 1,
            ListKind::Register => 2,
            ListKind::RegisterOut => 3,
            ListKind::Merged => 4,
        }
    }
}

/// A group of [`ParamEntry`] objects that form a complete set for passing parameters in one
/// direction (input or output).
///
/// The main tasks are: [`possible_param`](Self::possible_param) (quick test if a varnode could
/// ever be a parameter), [`fill_in_map`](Self::fill_in_map) (select trials completing a
/// prototype, given analysis info), [`assign_map`](Self::assign_map) (derive the slot to address
/// map, given a list of types), and [`check_join`](Self::check_join) (can two parameters be
/// converted into a single logical parameter).
#[derive(Clone, Debug)]
pub struct ParamList {
    kind: ListKind,
    numgroup: i32,
    maxdelay: i32,
    thisbeforeret: bool,
    auto_killed_by_call: bool,
    resource_start: Vec<i32>,
    entry: Vec<ParamEntry>,
    resolver_map: Vec<Option<ParamEntryResolver>>,
    model_rules: Vec<ModelRule>,
    spacebase: Option<SpaceId>,
    use_fillin_fallback: bool,
}

impl ParamList {
    /// An empty list of the given kind, for use with [`decode`](Self::decode) (the default
    /// constructors).
    pub fn new(kind: ListKind) -> ParamList {
        ParamList {
            kind,
            numgroup: 0,
            maxdelay: 0,
            thisbeforeret: false,
            auto_killed_by_call: false,
            resource_start: Vec::new(),
            entry: Vec::new(),
            resolver_map: Vec::new(),
            model_rules: Vec::new(),
            spacebase: None,
            use_fillin_fallback: false,
        }
    }

    /// The kind of list (`getType`).
    pub fn kind(&self) -> ListKind {
        self.kind
    }

    /// The list of parameter entries (`getEntry`).
    pub fn entries(&self) -> &[ParamEntry] {
        &self.entry
    }

    /// The rules applied when assigning addresses.
    pub fn model_rules(&self) -> &[ModelRule] {
        &self.model_rules
    }

    /// The number of *groups* in the convention.
    pub fn num_groups(&self) -> i32 {
        self.numgroup
    }

    /// The first group of each resource section, plus the total number of groups at the end.
    pub fn resource_starts(&self) -> &[i32] {
        &self.resource_start
    }

    /// `true` if the resources are big endian (`isBigEndian`).
    pub fn is_big_endian(&self) -> bool {
        self.entry.first().map(ParamEntry::is_big_endian).unwrap_or(false)
    }

    /// The address space containing relative offset parameters (`getSpacebase`).
    pub fn spacebase(&self) -> Option<SpaceId> {
        self.spacebase
    }

    /// Does a `this` parameter come before a hidden return parameter (`isThisBeforeRetPointer`)?
    pub fn is_this_before_ret_pointer(&self) -> bool {
        self.thisbeforeret
    }

    /// The maximum heritage delay across all parameters (`getMaxDelay`).
    pub fn max_delay(&self) -> i32 {
        self.maxdelay
    }

    /// Are storage locations in the list automatically *killed by call* (`isAutoKilledByCall`)?
    pub fn is_auto_killed_by_call(&self) -> bool {
        self.auto_killed_by_call
    }

    /// The registers of the given storage class, as indices of entries (`extractTiles`): the
    /// exclusion entries of the class that overlap no other entry.
    pub fn extract_tiles(&self, class: TypeClass) -> Vec<usize> {
        self.entry
            .iter()
            .enumerate()
            .filter(|(_, e)| e.is_exclusion() && e.type_class() == class && e.all_groups().len() == 1)
            .map(|(i, _)| i)
            .collect()
    }

    /// The index of the stack entry, which is necessarily the last entry (`getStackEntry`).
    pub fn stack_entry_index(&self) -> Option<usize> {
        let last = self.entry.last()?;
        if !last.is_exclusion() && last.is_spacebase() {
            Some(self.entry.len() - 1)
        } else {
            None
        }
    }

    /// The stack entry, if there is one (`getStackEntry`).
    pub fn stack_entry(&self) -> Option<&ParamEntry> {
        self.stack_entry_index().map(|i| &self.entry[i])
    }

    /// Find the (first) entry containing the memory range, as an index (`findEntry`). `just`
    /// enforces a justified match.
    pub fn find_entry(&self, spaces: &AddrSpaceManager, loc: &Address, size: i32, just: bool) -> Option<usize> {
        let resolver = self.resolver_map.get(loc.space.index())?.as_ref()?;
        for rec in resolver.find(loc.offset) {
            let test_entry = &self.entry[rec.entry];
            if test_entry.min_size() > size {
                continue;
            }
            if !just || test_entry.justified_contain(spaces, loc, size) == 0 {
                // Make sure the range is properly justified in the entry
                return Some(rec.entry);
            }
        }
        None
    }

    // ----------------------------------------------------------------------------------------
    // Storage assignment from data-types
    // ----------------------------------------------------------------------------------------

    /// Assign storage for the given storage class using the fallback algorithm
    /// (`assignAddressFallback`): the first entry (in order) with room.
    ///
    /// `status` is indexed by group: a positive value is how many slots have been consumed
    /// from the group, -1 a group fully consumed. `match_exact` is `false` if
    /// [`TypeClass::General`] entries match any class.
    ///
    /// # Errors
    /// Fails if a floating-point extension join cannot be created.
    pub fn assign_address_fallback(
        &self,
        ctx: &mut AssignContext<'_>,
        resource: TypeClass,
        tp: TypeId,
        match_exact: bool,
        status: &mut [i32],
        param: &mut ParameterPieces,
    ) -> CoreResult<AssignResponse> {
        let (align_size, alignment) = ctx.align_info(tp);
        for cur_entry in &self.entry {
            let grp = cur_entry.group() as usize;
            if status[grp] < 0 {
                continue;
            }
            if resource != cur_entry.type_class() && (match_exact || cur_entry.type_class() != TypeClass::General) {
                continue; // Wrong type
            }
            let Some(addr) = cur_entry.addr_by_slot(ctx.spaces, &mut status[grp], align_size, alignment)? else {
                continue; // If -tp- doesn't fit an invalid address is returned
            };
            param.addr = addr;
            if cur_entry.is_exclusion() {
                for &g in cur_entry.all_groups() {
                    // For an exclusion entry some number of groups are taken up
                    status[g as usize] = -1;
                }
            }
            param.ty = Some(tp);
            param.flags = 0;
            return Ok(AssignResponse::Success);
        }
        Ok(AssignResponse::Fail) // Unable to make an assignment
    }

    /// Fill in the address and other details for a parameter (`assignAddress`): apply the model
    /// rules first, then the fallback algorithm.
    ///
    /// `pos` is the position of the parameter (-1 for output, 0 or more for input).
    ///
    /// # Errors
    /// As [`assign_address_fallback`](Self::assign_address_fallback), and for rule failures.
    pub fn assign_address(
        &self,
        dt: TypeId,
        proto: &PrototypePieces,
        pos: i32,
        ctx: &mut AssignContext<'_>,
        status: &mut [i32],
        res: &mut ParameterPieces,
    ) -> CoreResult<AssignResponse> {
        for rule in &self.model_rules {
            let response = rule.assign_address(self, dt, proto, pos, ctx, status, res)?;
            if response != AssignResponse::Fail {
                return Ok(response);
            }
        }
        let store = ctx.types.get(dt).metatype().type_class();
        self.assign_address_fallback(ctx, store, dt, false, status, res)
    }

    fn unassigned(ctx: &AssignContext<'_>, dt: TypeId, what: &str) -> CoreError {
        CoreError::ParamUnassigned(format!("{what} {}", ctx.types.get(dt).name()))
    }

    /// Given a list of data-types, map the list positions to storage locations (`assignMap`).
    /// The locations are appended to `res`: for an output list one entry (the return value, and
    /// possibly a hidden parameter), for an input list one per input. Call the output list first.
    ///
    /// # Errors
    /// [`CoreError::ParamUnassigned`] if a data-type cannot be given storage, or
    /// [`CoreError::LowLevel`] for a merged list (the model must be resolved first).
    pub fn assign_map(
        &self,
        proto: &PrototypePieces,
        ctx: &mut AssignContext<'_>,
        res: &mut Vec<ParameterPieces>,
    ) -> CoreResult<()> {
        match self.kind {
            ListKind::Standard | ListKind::Register => self.assign_map_standard(proto, ctx, res),
            ListKind::StandardOut => self.assign_map_standard_out(proto, ctx, res),
            ListKind::RegisterOut => self.assign_map_register_out(proto, ctx, res),
            ListKind::Merged => Err(CoreError::low("Cannot assign prototype before model has been resolved")),
        }
    }

    fn assign_map_standard(
        &self,
        proto: &PrototypePieces,
        ctx: &mut AssignContext<'_>,
        res: &mut Vec<ParameterPieces>,
    ) -> CoreResult<()> {
        let mut status = vec![0i32; self.numgroup as usize];
        if res.len() == 2 {
            // Check for hidden parameters defined by the output list
            let last = res.len() - 1;
            let dt = res[last].ty.ok_or_else(|| CoreError::low("hidden return parameter has no data-type"))?;
            if res[last].flags & piece_flags::HIDDENRETPARM != 0 {
                // Need to pull from registers marked as hiddenret
                if self.assign_address_fallback(ctx, TypeClass::HiddenRet, dt, false, &mut status, &mut res[last])?
                    == AssignResponse::Fail
                {
                    return Err(Self::unassigned(ctx, dt, "Cannot assign parameter address for"));
                }
            } else {
                // Assign as a regular first input pointer parameter
                let proto0 = proto;
                if self.assign_address(dt, proto0, 0, ctx, &mut status, &mut res[last])? == AssignResponse::Fail {
                    return Err(Self::unassigned(ctx, dt, "Cannot assign parameter address for"));
                }
            }
            res[last].flags |= piece_flags::HIDDENRETPARM;
        }
        for (i, &dt) in proto.intypes.iter().enumerate() {
            res.push(ParameterPieces::default());
            let last = res.len() - 1;
            let code = self.assign_address(dt, proto, i as i32, ctx, &mut status, &mut res[last])?;
            if code == AssignResponse::Fail || code == AssignResponse::NoAssignment {
                return Err(Self::unassigned(ctx, dt, "Cannot assign parameter address for"));
            }
        }
        Ok(())
    }

    fn assign_map_register_out(
        &self,
        proto: &PrototypePieces,
        ctx: &mut AssignContext<'_>,
        res: &mut Vec<ParameterPieces>,
    ) -> CoreResult<()> {
        let mut status = vec![0i32; self.numgroup as usize];
        res.push(ParameterPieces::default());
        let last = res.len() - 1;
        if ctx.types.get(proto.outtype).metatype() != Metatype::Void {
            self.assign_address(proto.outtype, proto, -1, ctx, &mut status, &mut res[last])?;
            if res[last].addr.is_invalid() {
                return Err(Self::unassigned(ctx, proto.outtype, "Cannot assign parameter address for"));
            }
        } else {
            res[last].ty = Some(proto.outtype);
            res[last].flags = 0;
        }
        Ok(())
    }

    fn assign_map_standard_out(
        &self,
        proto: &PrototypePieces,
        ctx: &mut AssignContext<'_>,
        res: &mut Vec<ParameterPieces>,
    ) -> CoreResult<()> {
        let mut status = vec![0i32; self.numgroup as usize];
        res.push(ParameterPieces::default());
        let last = res.len() - 1;
        if ctx.types.get(proto.outtype).metatype() == Metatype::Void {
            res[last].ty = Some(proto.outtype);
            res[last].flags = 0;
            return Ok(()); // Leave the address as invalid
        }
        let mut response = self.assign_address(proto.outtype, proto, -1, ctx, &mut status, &mut res[last])?;
        if response == AssignResponse::Fail {
            response = AssignResponse::HiddenRetPtrParam; // Invoke default hidden return input assignment action
        }
        if matches!(
            response,
            AssignResponse::HiddenRetPtrParam
                | AssignResponse::HiddenRetSpecialReg
                | AssignResponse::HiddenRetSpecialRegVoid
        ) {
            // Could not assign an address (too big)
            let spc = match self.spacebase {
                Some(s) => s,
                None => ctx.default_data_space()?,
            };
            let (pointersize, wordsize) = {
                let s = ctx.spaces.space(spc);
                (s.addr_size() as i32, s.word_size())
            };
            let pointertp = ctx.types.get_type_pointer(pointersize, proto.outtype, wordsize)?;
            if response == AssignResponse::HiddenRetSpecialRegVoid {
                res[last].ty = Some(ctx.types.get_type_void()?);
            } else {
                res[last].ty = Some(pointertp);
                if self.assign_address(pointertp, proto, -1, ctx, &mut status, &mut res[last])? == AssignResponse::Fail {
                    return Err(CoreError::ParamUnassigned("Cannot assign return value as a pointer".to_string()));
                }
            }
            res[last].flags = piece_flags::INDIRECTSTORAGE;

            res.push(ParameterPieces::default()); // Add extra storage location in the input params
            let hidden = res.len() - 1;
            res[hidden].ty = Some(pointertp); // that holds a pointer to where the return value should be stored
            // leave its address invalid, to be filled in by the input list assignMap
            // Encode whether or not hidden return should be drawn from TYPECLASS_HIDDENRET
            let is_special = matches!(
                response,
                AssignResponse::HiddenRetSpecialReg | AssignResponse::HiddenRetSpecialRegVoid
            );
            res[hidden].flags = if is_special { piece_flags::HIDDENRETPARM } else { 0 };
        }
        Ok(())
    }

    // ----------------------------------------------------------------------------------------
    // Parameter recovery from trials
    // ----------------------------------------------------------------------------------------

    /// From among the entries of `grp`, the one that best matches the preferred storage class
    /// (`selectUnreferenceEntry`); `None` if the group has no entries.
    fn select_unreference_entry(&self, grp: i32, pref_type: TypeClass) -> Option<usize> {
        let mut best_score = -1;
        let mut best_entry = None;
        for (i, cur) in self.entry.iter().enumerate() {
            if cur.group() != grp {
                continue;
            }
            let cur_score = if cur.type_class() == pref_type {
                2
            } else if pref_type == TypeClass::General {
                1
            } else {
                0
            };
            if cur_score > best_score {
                best_score = cur_score;
                best_entry = Some(i);
            }
        }
        best_entry
    }

    /// Associate each trial with a model entry (`buildTrialMap`). Trials without a matching
    /// entry are marked unused; holes in the resource list are filled with *unreferenced*
    /// trials; and the trial list is sorted.
    fn build_trial_map(&self, spaces: &AddrSpaceManager, active: &mut ParamActive) {
        let mut hitlist: Vec<Option<usize>> = Vec::new(); // Groups for which we have a representative
        let mut float_count = 0;
        let mut int_count = 0;

        for i in 0..active.num_trials() {
            let (addr, size) = (*active.trial(i).address(), active.trial(i).size());
            let entry_slot = self.find_entry(spaces, &addr, size, true);
            // Note: if a trial is "definitely not used" but there is a matching entry,
            // we still include it in the map
            match entry_slot {
                None => active.trial_mut(i).mark_no_use(),
                Some(es) => {
                    active.trial_mut(i).set_entry(Some(es), 0); // Keep track of entry recovered for this trial
                    if active.trial(i).is_active() {
                        if self.entry[es].type_class() == TypeClass::Float {
                            float_count += 1;
                        } else {
                            int_count += 1;
                        }
                    }
                    // Make sure we list that the entries group is marked
                    let grp = self.entry[es].group() as usize;
                    while hitlist.len() <= grp {
                        hitlist.push(None);
                    }
                    if hitlist[grp].is_none() {
                        hitlist[grp] = Some(es); // This is the first hit for this group
                    }
                }
            }
        }

        // Create unreferenced (unref) trials for any group that we don't have a representative
        // for, if that group occurs before one where we do have a representative
        for (i, hit) in hitlist.iter().enumerate() {
            match hit {
                None => {
                    let pref = if float_count > int_count { TypeClass::Float } else { TypeClass::General };
                    let Some(curentry) = self.select_unreference_entry(i as i32, pref) else { continue };
                    let ce = &self.entry[curentry];
                    let sz = if ce.is_exclusion() { ce.size() } else { ce.align() };
                    let mut nextslot = 0;
                    let addr = match ce.slot_address(spaces, &mut nextslot, sz, 1) {
                        SlotAddress::Plain(a) => a,
                        _ => Address::invalid(),
                    };
                    let trialpos = active.num_trials();
                    active.register_trial(spaces, addr, sz);
                    let t = active.trial_mut(trialpos);
                    t.mark_unref();
                    t.set_entry(Some(curentry), 0);
                }
                Some(curentry) => {
                    let ce = &self.entry[*curentry];
                    if ce.is_exclusion() {
                        continue;
                    }
                    // For non-exclusion groups, we need to create a secondary hitlist to find
                    // holes within the group
                    let mut slotlist: Vec<i32> = Vec::new();
                    for j in 0..active.num_trials() {
                        let t = active.trial(j);
                        if t.entry() != Some(*curentry) {
                            continue;
                        }
                        let mut slot = ce.slot(t.address(), 0) - ce.group();
                        let mut endslot = ce.slot(t.address(), t.size() - 1) - ce.group();
                        if endslot < slot {
                            // With reverse stacks, the ending address may be in an earlier slot
                            std::mem::swap(&mut slot, &mut endslot);
                        }
                        while (slotlist.len() as i32) <= endslot {
                            slotlist.push(0);
                        }
                        while slot <= endslot {
                            slotlist[slot as usize] = 1;
                            slot += 1;
                        }
                    }
                    for (j, &filled) in slotlist.iter().enumerate() {
                        if filled == 0 {
                            let mut nextslot = j as i32; // Make copy of j, so that slot_address can change it
                            let addr = match ce.slot_address(spaces, &mut nextslot, ce.align(), 1) {
                                SlotAddress::Plain(a) => a,
                                _ => Address::invalid(),
                            };
                            let trialpos = active.num_trials();
                            active.register_trial(spaces, addr, ce.align());
                            let t = active.trial_mut(trialpos);
                            t.mark_unref();
                            t.set_entry(Some(*curentry), 0);
                        }
                    }
                }
            }
        }
        active.sort_trials(&self.entry);
    }

    /// The starting index of the range of trials in each resource section (`separateSections`).
    /// The trials must already be mapped, which puts them in group order.
    fn separate_sections(&self, active: &ParamActive) -> CoreResult<Vec<usize>> {
        let numtrials = active.num_trials();
        let mut trial_start = vec![0usize];
        let mut next_group = *self
            .resource_start
            .get(1)
            .ok_or_else(|| CoreError::low("Missing next resource start"))?;
        let mut next_section = 2usize;
        for current_trial in 0..numtrials {
            let Some(e) = active.trial(current_trial).entry() else { continue };
            if self.entry[e].group() >= next_group {
                if next_section > self.resource_start.len() {
                    return Err(CoreError::low("Missing next resource start"));
                }
                next_group = *self
                    .resource_start
                    .get(next_section)
                    .ok_or_else(|| CoreError::low("Missing next resource start"))?;
                next_section += 1;
                trial_start.push(current_trial);
            }
        }
        trial_start.push(numtrials);
        Ok(trial_start)
    }

    /// Mark all the trials within the groups of trial `active_trial` as *not used*, except that
    /// trial (`markGroupNoUse`). `trial_start` is the first trial to examine.
    fn mark_group_no_use(&self, active: &mut ParamActive, active_trial: usize, trial_start: usize) {
        let num_trials = active.num_trials();
        let active_entry = active.trial(active_trial).entry().expect("active trial has an entry");
        for i in trial_start..num_trials {
            // Mark entries intersecting the group set as definitely not used
            if i == active_trial {
                continue; // The trial NOT to mark
            }
            if active.trial(i).is_definitely_not_used() {
                continue;
            }
            let other = active.trial(i).entry().expect("trial in a group has an entry");
            if !self.entry[other].group_overlap(&self.entry[active_entry]) {
                break;
            }
            active.trial_mut(i).mark_no_use();
        }
    }

    /// From among multiple *inactive* trials of a group, select the most likely to be active
    /// and mark the others as not used (`markBestInactive`).
    fn mark_best_inactive(&self, active: &mut ParamActive, group: i32, group_start: usize, pref_type: TypeClass) {
        let num_trials = active.num_trials();
        let mut best_trial: i32 = -1;
        let mut best_score = -1;
        for i in group_start..num_trials {
            let trial = active.trial(i);
            if trial.is_definitely_not_used() {
                continue;
            }
            let entry = &self.entry[trial.entry().expect("trial in a group has an entry")];
            if entry.group() != group {
                break;
            }
            if entry.all_groups().len() > 1 {
                continue; // Covering multiple slots automatically give low score
            }
            let mut score = 0;
            if trial.has_ancestor_realistic() {
                score += 5;
                if trial.has_ancestor_solid() {
                    score += 5;
                }
            }
            if entry.type_class() == pref_type {
                score += 1;
            }
            if score > best_score {
                best_score = score;
                best_trial = i as i32;
            }
        }
        if best_trial >= 0 {
            self.mark_group_no_use(active, best_trial as usize, group_start);
        }
    }

    /// Enforce the exclusion rules (`forceExclusionGroup`): if there is more than one active
    /// trial in an exclusion group, all but the first are marked not used.
    fn force_exclusion_group(&self, active: &mut ParamActive) {
        let num_trials = active.num_trials();
        let mut cur_group = -1;
        let mut group_start = 0usize;
        let mut inactive_count = 0;
        for i in 0..num_trials {
            let cur = active.trial(i);
            if cur.is_definitely_not_used() {
                continue;
            }
            let Some(e) = cur.entry() else { continue };
            if !self.entry[e].is_exclusion() {
                continue;
            }
            let grp = self.entry[e].group();
            if grp != cur_group {
                if inactive_count > 1 {
                    self.mark_best_inactive(active, cur_group, group_start, TypeClass::General);
                }
                cur_group = grp;
                group_start = i;
                inactive_count = 0;
            }
            if active.trial(i).is_active() {
                self.mark_group_no_use(active, i, group_start);
            } else {
                inactive_count += 1;
            }
        }
        if inactive_count > 1 {
            self.mark_best_inactive(active, cur_group, group_start, TypeClass::General);
        }
    }

    /// Mark every trial above the first "definitely not used" as *inactive*, within the range
    /// `start..stop` (`forceNoUse`).
    fn force_no_use(&self, active: &mut ParamActive, start: usize, stop: usize) {
        let mut seendefnouse = false;
        let mut curgroup = -1;
        let mut alldefnouse = false;
        for i in start..stop {
            let Some(e) = active.trial(i).entry() else { continue }; // Already marked as not used
            let grp = self.entry[e].group();
            let exclusion = self.entry[e].is_exclusion();
            if grp <= curgroup && exclusion {
                // If in the same exclusion group
                if !active.trial(i).is_definitely_not_used() {
                    // A single element that might be used means that the whole group might be used
                    alldefnouse = false;
                }
            } else {
                // First trial in a new group (or next element in same non-exclusion group)
                if alldefnouse {
                    // If all in the last group were defnotused then force everything afterward
                    // to be defnotused
                    seendefnouse = true;
                }
                alldefnouse = active.trial(i).is_definitely_not_used();
                curgroup = grp;
            }
            if seendefnouse {
                active.trial_mut(i).mark_inactive();
            }
        }
    }

    /// Enforce the rules about chains of inactive slots, within the range `start..stop`
    /// (`forceInactiveChain`): once a chain of inactive trials longer than `maxchain` is seen,
    /// every later trial is marked inactive, and inactive trials before it are marked active.
    fn force_inactive_chain(
        &self,
        active: &mut ParamActive,
        spaces: &AddrSpaceManager,
        maxchain: i32,
        start: usize,
        stop: usize,
        groupstart: i32,
    ) {
        let mut seenchain = false;
        let mut chainlength = 0;
        let mut max: i64 = -1;
        for i in start..stop {
            if active.trial(i).is_definitely_not_used() {
                continue; // Already know not used
            }
            if !active.trial(i).is_active() {
                if active.trial(i).is_unref() && active.is_recover_subcall() {
                    // If there is no reference to the trial within the function, the only real
                    // possibility is that a register is an input to the calling function and it
                    // is being reused (immediately) to pass the input into the called function.
                    // This really can't happen on the stack because the stack relative caller
                    // offset and callee offset are different
                    if spaces.space(active.trial(i).address().space).space_type()
                        == crate::decompiler::core::space::SpaceType::SpaceBase
                    {
                        // So if the parameter is on the stack
                        seenchain = true; // Mark that we have already seen an inactive chain
                    }
                }
                if i == start {
                    chainlength += active.trial(i).slot_group(&self.entry) - groupstart + 1;
                } else {
                    chainlength += active.trial(i).slot_group(&self.entry) - active.trial(i - 1).slot_group(&self.entry);
                }
                if chainlength > maxchain {
                    seenchain = true;
                }
            } else {
                chainlength = 0;
                if !seenchain {
                    max = i as i64;
                }
            }
            if seenchain {
                active.trial_mut(i).mark_inactive();
            }
        }
        if max >= 0 {
            for i in start..=(max as usize) {
                // Across the range of active trials, fill in "holes" of inactive trials
                if active.trial(i).is_definitely_not_used() {
                    continue;
                }
                if !active.trial(i).is_active() {
                    active.trial_mut(i).mark_active();
                }
            }
        }
    }

    /// Given a set of putative parameter trials, calculate the formal parameter list
    /// (`fillinMap`): trials are added, removed, or reordered as needed and each is marked used
    /// or not.
    ///
    /// # Errors
    /// Fails for a list with no entries or a merged list.
    pub fn fill_in_map(&self, spaces: &AddrSpaceManager, active: &mut ParamActive) -> CoreResult<()> {
        match self.kind {
            ListKind::Standard => self.fill_in_map_standard(spaces, active),
            ListKind::Register => {
                self.fill_in_map_register(spaces, active);
                Ok(())
            }
            ListKind::StandardOut | ListKind::RegisterOut => {
                self.fill_in_map_standard_out(spaces, active);
                Ok(())
            }
            ListKind::Merged => Err(CoreError::low("Cannot determine prototype before model has been resolved")),
        }
    }

    fn fill_in_map_standard(&self, spaces: &AddrSpaceManager, active: &mut ParamActive) -> CoreResult<()> {
        if active.num_trials() == 0 {
            return Ok(()); // No trials to check
        }
        if self.entry.is_empty() {
            return Err(CoreError::low("Cannot derive parameter storage for prototype model without parameter entries"));
        }
        self.build_trial_map(spaces, active); // Associate varnodes with sorted list of parameter locations

        self.force_exclusion_group(active);
        let trial_start = self.separate_sections(active)?;
        let num_section = trial_start.len() - 1;
        for i in 0..num_section {
            // Definitely not used -- overrides active
            self.force_no_use(active, trial_start[i], trial_start[i + 1]);
        }
        for i in 0..num_section {
            // Chains of inactivity override later actives
            let groupstart = *self
                .resource_start
                .get(i)
                .ok_or_else(|| CoreError::low("Missing next resource start"))?;
            self.force_inactive_chain(active, spaces, 2, trial_start[i], trial_start[i + 1], groupstart);
        }

        // Mark every active trial as used
        for i in 0..active.num_trials() {
            if active.trial(i).is_active() {
                active.trial_mut(i).mark_used();
            }
        }
        Ok(())
    }

    fn fill_in_map_register(&self, spaces: &AddrSpaceManager, active: &mut ParamActive) {
        if active.num_trials() == 0 {
            return; // No trials to check
        }
        // Mark anything active as used
        for i in 0..active.num_trials() {
            let (addr, size) = (*active.trial(i).address(), active.trial(i).size());
            match self.find_entry(spaces, &addr, size, true) {
                None => active.trial_mut(i).mark_no_use(), // There may be no matching entry (if the model was recovered late)
                Some(e) => {
                    active.trial_mut(i).set_entry(Some(e), 0); // Keep track of entry recovered for this trial
                    if active.trial(i).is_active() {
                        active.trial_mut(i).mark_used();
                    }
                }
            }
        }
        active.sort_trials(&self.entry);
    }

    /// Find the return value storage using the older *fallback* method
    /// (`ParamListStandardOut::fillinMapFallback`): pick the entry best covered by the active
    /// trials and mark the trials it contains as used. If `first_only`, only the first entry in
    /// each storage class may match.
    pub fn fill_in_map_fallback(&self, spaces: &AddrSpaceManager, active: &mut ParamActive, first_only: bool) {
        let mut best_entry: Option<usize> = None;
        let mut best_cover = 0;
        let mut best_class = TypeClass::Ptr;

        // Find entry which is best covered by the active trials
        for (ei, cur) in self.entry.iter().enumerate() {
            if first_only && !cur.is_first_in_class() && cur.is_exclusion() && cur.all_groups().len() == 1 {
                continue; // This is not the first entry in the storage class
            }
            let mut putative_match = false;
            for j in 0..active.num_trials() {
                // Evaluate all trials in terms of current ParamEntry
                if active.trial(j).is_active() {
                    let res = cur.justified_contain(spaces, active.trial(j).address(), active.trial(j).size());
                    if res >= 0 {
                        active.trial_mut(j).set_entry(Some(ei), res);
                        putative_match = true;
                    } else {
                        active.trial_mut(j).set_entry(None, 0);
                    }
                } else {
                    active.trial_mut(j).set_entry(None, 0);
                }
            }
            if !putative_match {
                continue;
            }
            active.sort_trials(&self.entry);
            // Calculate number of least justified, contiguous, bytes for this entry
            let mut offmatch = 0;
            let mut k = 0usize;
            while k < active.num_trials() {
                let t = active.trial(k);
                if t.entry().is_none() {
                    k += 1;
                    continue;
                }
                if offmatch != t.offset() {
                    break;
                }
                if (offmatch == 0 && cur.is_param_check_low()) || (offmatch != 0 && cur.is_param_check_high()) {
                    // If this is multi-precision, do extra checks that this portion isn't created normally
                    if t.is_rem_formed() {
                        break; // Formed as a remainder of dual div/rem operation
                    }
                    if t.is_ind_create_formed() {
                        break; // Formed indirectly by call
                    }
                }
                offmatch += t.size();
                k += 1;
            }
            if offmatch < cur.min_size() {
                // If we didn't match enough to cover minimum size, don't use this entry
                k = 0;
            }
            // Prefer a more generic type restriction if we have it, prefer the larger coverage
            if k == active.num_trials() && (cur.type_class() < best_class || offmatch > best_cover) {
                best_entry = Some(ei);
                best_cover = offmatch;
                best_class = cur.type_class();
            }
        }
        match best_entry {
            None => {
                for i in 0..active.num_trials() {
                    active.trial_mut(i).mark_no_use();
                }
            }
            Some(be) => {
                let best = &self.entry[be];
                for i in 0..active.num_trials() {
                    if active.trial(i).is_active() {
                        let res = best.justified_contain(spaces, active.trial(i).address(), active.trial(i).size());
                        if res >= 0 {
                            active.trial_mut(i).mark_used(); // Only actives are ever marked used
                            active.trial_mut(i).set_entry(Some(be), res);
                        } else {
                            active.trial_mut(i).mark_no_use();
                            active.trial_mut(i).set_entry(None, 0);
                        }
                    } else {
                        active.trial_mut(i).mark_no_use();
                        active.trial_mut(i).set_entry(None, 0);
                    }
                }
                active.sort_trials(&self.entry);
            }
        }
    }

    fn fill_in_map_standard_out(&self, spaces: &AddrSpaceManager, active: &mut ParamActive) {
        if active.num_trials() == 0 {
            return; // No trials to check
        }
        if self.use_fillin_fallback {
            self.fill_in_map_fallback(spaces, active, false);
            return;
        }
        for i in 0..active.num_trials() {
            active.trial_mut(i).set_entry(None, 0);
            if !active.trial(i).is_active() {
                continue;
            }
            let (addr, size) = (*active.trial(i).address(), active.trial(i).size());
            let Some(e) = self.find_entry(spaces, &addr, size, false) else {
                active.trial_mut(i).mark_no_use();
                continue;
            };
            let res = self.entry[e].justified_contain(spaces, &addr, size);
            let t = active.trial(i);
            if (t.is_rem_formed() || t.is_ind_create_formed()) && !self.entry[e].is_first_in_class() {
                active.trial_mut(i).mark_no_use();
                continue;
            }
            active.trial_mut(i).set_entry(Some(e), res);
        }
        active.sort_trials(&self.entry);
        for rule in &self.model_rules {
            if rule.fillin_output_map(self, active) {
                for i in 0..active.num_trials() {
                    if active.trial(i).is_active() {
                        active.trial_mut(i).mark_used();
                    } else {
                        active.trial_mut(i).mark_no_use();
                        active.trial_mut(i).set_entry(None, 0);
                    }
                }
                return;
            }
        }
        self.fill_in_map_fallback(spaces, active, true);
    }

    // ----------------------------------------------------------------------------------------
    // Queries about storage locations
    // ----------------------------------------------------------------------------------------

    /// Can the two storage locations (hi and lo pieces) be replaced by a single logical
    /// parameter (`checkJoin`)?
    pub fn check_join(
        &self,
        spaces: &AddrSpaceManager,
        hiaddr: &Address,
        hisize: i32,
        loaddr: &Address,
        losize: i32,
    ) -> bool {
        let Some(entry_hi) = self.find_entry(spaces, hiaddr, hisize, true) else { return false };
        let Some(entry_lo) = self.find_entry(spaces, loaddr, losize, true) else { return false };
        let (entry_hi, entry_lo) = (&self.entry[entry_hi], &self.entry[entry_lo]);
        if entry_hi.group() == entry_lo.group() {
            if entry_hi.is_exclusion() || entry_lo.is_exclusion() {
                return false;
            }
            if !hiaddr.is_contiguous(spaces, hisize, loaddr, losize) {
                return false;
            }
            if hiaddr.offset.wrapping_sub(entry_hi.base()) % entry_hi.align() as u64 != 0 {
                return false;
            }
            if loaddr.offset.wrapping_sub(entry_lo.base()) % entry_lo.align() as u64 != 0 {
                return false;
            }
            true
        } else {
            let sizesum = hisize + losize;
            self.entry.iter().any(|e| {
                e.size() >= sizesum
                    && e.justified_contain(spaces, loaddr, losize) == 0
                    && e.justified_contain(spaces, hiaddr, hisize) == losize
            })
        }
    }

    /// Does it make sense to split a single storage location into two parameters
    /// (`checkSplit`)? `splitpoint` is the number of bytes in the first (in address order) piece.
    pub fn check_split(&self, spaces: &AddrSpaceManager, loc: &Address, size: i32, splitpoint: i32) -> bool {
        let loc2 = loc.add(spaces, splitpoint as i64);
        let size2 = size - splitpoint;
        if self.find_entry(spaces, loc, splitpoint, true).is_none() {
            return false;
        }
        self.find_entry(spaces, &loc2, size2, true).is_some()
    }

    /// Characterize whether the range overlaps parameter storage (`characterizeAsParam`): does
    /// the range fit inside a parameter entry or contain one?
    pub fn characterize_as_param(&self, spaces: &AddrSpaceManager, loc: &Address, size: i32) -> Containment {
        let Some(Some(resolver)) = self.resolver_map.get(loc.space.index()) else {
            return Containment::None;
        };
        let mut res_contains = false;
        let mut res_contained_by = false;
        for rec in resolver.find(loc.offset) {
            let test_entry = &self.entry[rec.entry];
            let off = test_entry.justified_contain(spaces, loc, size);
            if off == 0 {
                return Containment::ContainsJustified;
            } else if off > 0 {
                res_contains = true;
            }
            if test_entry.is_exclusion() && test_entry.contained_by(loc, size) {
                res_contained_by = true;
            }
        }
        if res_contains {
            return Containment::ContainsUnjustified;
        }
        if res_contained_by {
            return Containment::ContainedBy;
        }
        // Entries that begin after the point but inside the range
        let end = loc.offset.wrapping_add((size - 1) as i64 as u64);
        for rec in resolver.find_overlapping(loc.offset, end) {
            let test_entry = &self.entry[rec.entry];
            if test_entry.is_exclusion() && test_entry.contained_by(loc, size) {
                return Containment::ContainedBy;
            }
        }
        Containment::None
    }

    /// Does the storage location make sense as a parameter (`possibleParam`)?
    pub fn possible_param(&self, spaces: &AddrSpaceManager, loc: &Address, size: i32) -> bool {
        match self.kind {
            ListKind::StandardOut | ListKind::RegisterOut => {
                self.entry.iter().any(|e| e.justified_contain(spaces, loc, size) >= 0)
            }
            _ => self.find_entry(spaces, loc, size, true).is_some(),
        }
    }

    /// The `(slot, slotsize)` of the storage location as a parameter, if it can be one
    /// (`possibleParamWithSlot`).
    pub fn possible_param_with_slot(&self, spaces: &AddrSpaceManager, loc: &Address, size: i32) -> Option<(i32, i32)> {
        let entry = &self.entry[self.find_entry(spaces, loc, size, true)?];
        let slot = entry.slot(loc, 0);
        let slotsize = if entry.is_exclusion() {
            entry.all_groups().len() as i32
        } else {
            ((size - 1) / entry.align()) + 1
        };
        Some((slot, slotsize))
    }

    /// The biggest parameter contained within the range (`getBiggestContainedParam`).
    pub fn biggest_contained_param(&self, loc: &Address, size: i32) -> Option<VarnodeData> {
        let resolver = self.resolver_map.get(loc.space.index())?.as_ref()?;
        let end_off = loc.offset.wrapping_add((size - 1) as i64 as u64);
        if end_off < loc.offset {
            return None; // Assume there is no parameter if we see wrapping
        }
        let mut max_entry: Option<&ParamEntry> = None;
        for rec in resolver.find_overlapping(loc.offset, end_off) {
            let test_entry = &self.entry[rec.entry];
            if test_entry.contained_by(loc, size) {
                match max_entry {
                    None => max_entry = Some(test_entry),
                    Some(m) if test_entry.size() > m.size() => max_entry = Some(test_entry),
                    _ => {}
                }
            }
        }
        let m = max_entry?;
        if !m.is_exclusion() {
            return None;
        }
        Some(VarnodeData::new(m.space(), m.base(), m.size() as u32))
    }

    /// Does the storage look like an *unjustified* parameter (`unjustifiedContainer`)? If so
    /// return the full parameter location.
    pub fn unjustified_container(&self, spaces: &AddrSpaceManager, loc: &Address, size: i32) -> Option<VarnodeData> {
        for e in &self.entry {
            if e.min_size() > size {
                continue;
            }
            let just = e.justified_contain(spaces, loc, size);
            if just < 0 {
                continue;
            }
            if just == 0 {
                return None;
            }
            return e.container(spaces, loc, size);
        }
        None
    }

    /// The extension to assume for the logical value `(addr, size)` (`assumedExtension`); with
    /// an extension operator, the container being extended is returned too.
    pub fn assumed_extension(&self, spaces: &AddrSpaceManager, addr: &Address, size: i32) -> (OpCode, Option<VarnodeData>) {
        for e in &self.entry {
            if e.min_size() > size {
                continue;
            }
            let (ext, res) = e.assumed_extension(spaces, addr, size);
            if ext != OpCode::CpuiCopy {
                return (ext, res);
            }
        }
        (OpCode::CpuiCopy, None)
    }

    /// Collect the ranges of the entries in the space `spc` into `res` (`getRangeList`).
    pub fn get_range_list(&self, spc: SpaceId, res: &mut RangeList) {
        for e in &self.entry {
            if e.space() != spc {
                continue;
            }
            let baseoff = e.base();
            let endoff = baseoff.wrapping_add(e.size() as i64 as u64).wrapping_sub(1);
            res.insert_range(spc, baseoff, endoff);
        }
    }

    // ----------------------------------------------------------------------------------------
    // Decoding
    // ----------------------------------------------------------------------------------------

    /// Calculate the maximum heritage delay for any potential parameter (`calcDelay`).
    fn calc_delay(&mut self, spaces: &AddrSpaceManager) {
        self.maxdelay = 0;
        for e in &self.entry {
            let delay = spaces.space(e.space()).delay();
            if delay > self.maxdelay {
                self.maxdelay = delay;
            }
        }
    }

    /// Add all the entries to the interval maps, one per address space (`populateResolver`).
    fn populate_resolver(&mut self) {
        self.resolver_map.clear();
        let mut position = 0;
        for (ei, e) in self.entry.iter().enumerate() {
            let mut add = |spc: SpaceId, first: u64, last: u64, position: i32| {
                let index = spc.index();
                while self.resolver_map.len() <= index {
                    self.resolver_map.push(None);
                }
                self.resolver_map[index]
                    .get_or_insert_with(ParamEntryResolver::default)
                    .insert(ParamEntryRange { first, last, position, entry: ei });
            };
            if let Some(join) = e.join_record() {
                for piece in join.pieces() {
                    // Individual pieces making up the join are mapped to the ParamEntry
                    let last = piece.offset.wrapping_add(piece.size as u64 - 1);
                    add(piece.space, piece.offset, last, position);
                    position += 1;
                }
            } else {
                let first = e.base();
                let last = first.wrapping_add(e.size() as i64 as u64).wrapping_sub(1);
                add(e.space(), first, last, position);
                position += 1;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn parse_pentry(
        &mut self,
        decoder: &dyn Decoder,
        effectlist: &mut Vec<EffectRecord>,
        groupid: i32,
        normalstack: bool,
        split_float: bool,
        grouped: bool,
        spaces: &mut AddrSpaceManager,
        regs: &dyn RegisterLookup,
    ) -> CoreResult<()> {
        let mut last_class = TypeClass::Class4;
        if let Some(back) = self.entry.last() {
            last_class = if back.is_grouped() { TypeClass::General } else { back.type_class() };
        }
        let new_entry = ParamEntry::decode(decoder, groupid, normalstack, grouped, &self.entry, spaces, regs)?;
        self.entry.push(new_entry);
        let back = self.entry.last().expect("just pushed");
        if split_float {
            let current_class = if grouped { TypeClass::General } else { back.type_class() };
            if last_class != current_class {
                if last_class < current_class {
                    return Err(CoreError::low("parameter list entries must be ordered by storage class"));
                }
                self.resource_start.push(groupid);
            }
        }
        if back.is_spacebase() {
            self.spacebase = Some(back.space());
        } else if self.auto_killed_by_call {
            // If a register parameter AND we automatically generate killedbycall
            effectlist.push(EffectRecord::from_entry(back, EffectKind::KilledByCall));
        }
        let maxgroup = *back.all_groups().last().expect("a group set is never empty") + 1;
        if maxgroup > self.numgroup {
            self.numgroup = maxgroup;
        }
        Ok(())
    }

    fn parse_group(
        &mut self,
        decoder: &dyn Decoder,
        effectlist: &mut Vec<EffectRecord>,
        normalstack: bool,
        split_float: bool,
        spaces: &mut AddrSpaceManager,
        regs: &dyn RegisterLookup,
    ) -> CoreResult<()> {
        let basegroup = self.numgroup;
        let mut previous1: Option<usize> = None;
        let mut previous2: Option<usize> = None;
        let elem = decoder.open_element_with_id(ELEM_GROUP)?;
        while decoder.peek_element()? != 0 {
            self.parse_pentry(decoder, effectlist, basegroup, normalstack, split_float, true, spaces, regs)?;
            let cur = self.entry.len() - 1;
            if self.entry[cur].is_join() {
                return Err(CoreError::low("<pentry> in the join space not allowed in <group> tag"));
            }
            if let Some(p1) = previous1 {
                ParamEntry::order_within_group(&self.entry[p1], &self.entry[cur])?;
                if let Some(p2) = previous2 {
                    ParamEntry::order_within_group(&self.entry[p2], &self.entry[cur])?;
                }
            }
            previous2 = previous1;
            previous1 = Some(cur);
        }
        decoder.close_element(elem)?;
        Ok(())
    }

    /// Restore the list from an `<input>` or `<output>` element (`decode`).
    ///
    /// * `effectlist` receives the *killed by call* effects of register entries, if the list
    ///   generates them
    /// * `normalstack` is `true` if stack parameters are allocated from the front of the range
    ///
    /// # Errors
    /// Fails on a malformed element, entries out of order, or rules naming resources the list
    /// does not have.
    pub fn decode(
        &mut self,
        decoder: &dyn Decoder,
        effectlist: &mut Vec<EffectRecord>,
        normalstack: bool,
        spaces: &mut AddrSpaceManager,
        regs: &dyn RegisterLookup,
    ) -> CoreResult<()> {
        self.numgroup = 0;
        self.spacebase = None;
        let mut pointermax = 0i64;
        self.thisbeforeret = false;
        self.auto_killed_by_call = false;
        let mut split_float = true; // True if we should split FLOAT entries into their own resource section
        self.entry.clear();
        self.resource_start.clear();
        self.model_rules.clear();
        let elem = decoder.open_element()?;
        loop {
            let attrib = decoder.get_next_attribute_id()?;
            if attrib == 0 {
                break;
            }
            if attrib == ATTRIB_POINTERMAX.id {
                pointermax = decoder.read_signed_integer()?;
            } else if attrib == ATTRIB_THISBEFORERETPOINTER.id {
                self.thisbeforeret = decoder.read_bool()?;
            } else if attrib == ATTRIB_KILLEDBYCALL.id {
                self.auto_killed_by_call = decoder.read_bool()?;
            } else if attrib == ATTRIB_SEPARATEFLOAT.id {
                split_float = decoder.read_bool()?;
            }
        }
        loop {
            let sub = decoder.peek_element()?;
            if sub == 0 || sub == ELEM_RULE.id {
                break;
            }
            if sub == ELEM_PENTRY.id {
                let group = self.numgroup;
                self.parse_pentry(decoder, effectlist, group, normalstack, split_float, false, spaces, regs)?;
            } else if sub == ELEM_GROUP.id {
                self.parse_group(decoder, effectlist, normalstack, split_float, spaces, regs)?;
            } else {
                return Err(CoreError::low("Unknown element in parameter list"));
            }
        }
        loop {
            let sub = decoder.peek_element()?;
            if sub == 0 {
                break;
            }
            if sub == ELEM_RULE.id {
                let rule = ModelRule::decode(decoder, self)?;
                self.model_rules.push(rule);
            } else {
                return Err(CoreError::low("<pentry> and <group> elements must come before any <modelrule>"));
            }
        }
        decoder.close_element(elem)?;
        if self.resource_start.is_empty() {
            // With no separate float section there is just one section starting at group 0.
            // The C++ leaves the list without a starting group, which makes `separateSections`
            // read past the end of the vector.
            self.resource_start.push(0);
        }
        self.resource_start.push(self.numgroup);
        self.calc_delay(spaces);
        self.populate_resolver();
        if pointermax > 0 {
            // Add a ModelRule at the end that converts too big data-types to pointers
            let filter = DatatypeFilter::SizeRestricted(SizeRestrictedFilter::with_range(pointermax as i32 + 1, 0));
            let action = AssignAction::ConvertToPointer { space: self.spacebase };
            self.model_rules.push(ModelRule::from_components(filter, action));
        }
        if matches!(self.kind, ListKind::StandardOut | ListKind::RegisterOut) {
            self.initialize_out();
        }
        Ok(())
    }

    /// Cache the model rule information of an output list (`ParamListStandardOut::initialize`).
    fn initialize_out(&mut self) {
        self.use_fillin_fallback = true;
        if self.model_rules.iter().any(ModelRule::can_affect_fillin_output) {
            self.use_fillin_fallback = false;
        }
        if self.use_fillin_fallback {
            self.auto_killed_by_call = true; // Legacy behavior if there are no rules
        }
    }

    /// For a merged list: fold the entries of `op2` into `self`, eliminating duplicates; a
    /// containing entry subsumes what it contains (`ParamListMerged::foldIn`).
    ///
    /// # Errors
    /// Fails if the lists use different stacks.
    pub fn fold_in(&mut self, op2: &ParamList) -> CoreResult<()> {
        if self.entry.is_empty() {
            self.spacebase = op2.spacebase;
            self.entry = op2.entry.clone();
            return Ok(());
        }
        if self.spacebase != op2.spacebase && op2.spacebase.is_some() {
            return Err(CoreError::low("Cannot merge prototype models with different stacks"));
        }
        for opentry in &op2.entry {
            let mut typeint = 0;
            let mut found = 0usize;
            for (i, e) in self.entry.iter().enumerate() {
                if e.subsumes_definition(opentry) {
                    typeint = 2;
                    found = i;
                    break;
                }
                if opentry.subsumes_definition(e) {
                    typeint = 1;
                    found = i;
                    break;
                }
            }
            if typeint == 2 {
                if self.entry[found].min_size() != opentry.min_size() {
                    typeint = 0;
                }
            } else if typeint == 1 {
                if self.entry[found].min_size() != opentry.min_size() {
                    typeint = 0;
                } else {
                    self.entry[found] = opentry.clone(); // Replace with the containing entry
                }
            }
            if typeint == 0 {
                self.entry.push(opentry.clone());
            }
        }
        Ok(())
    }

    /// For a merged list: fold-ins are finished, build the lookup maps (`finalize`).
    pub fn finalize(&mut self, spaces: &AddrSpaceManager) {
        self.calc_delay(spaces);
        self.populate_resolver();
    }

    /// Reinterpret the list as a plain standard output list, keeping its contents
    /// (`new ParamListStandardOut(*(ParamListStandardOut *)model->output)`, which slices a
    /// register output list to its base).
    pub(crate) fn as_standard_out(&self) -> ParamList {
        let mut res = self.clone();
        res.kind = ListKind::StandardOut;
        res
    }
}
