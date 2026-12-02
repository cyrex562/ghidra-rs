//! `FuncCallSpecs` (`fspec.hh/.cc`): the analysis state of one call to a sub-function, and the
//! printing and encoding of its `fspec` space address.
//!
//! This can be viewed as a function prototype that evolves over the course of analysis. It
//! embeds a [`FuncProto`] and adds facilities for analysing data-flow for parameter information
//! ([`ParamActive`]), a stack-pointer placeholder slot to facilitate stack analysis, and the
//! working *extrapop* of the call.
//!
//! The call specs of a function are owned by its `Funcdata` (task D13) in a `SlotMap` keyed by
//! [`CallSpecId`]; the offset of an `fspec` space address is the FFI form of that key.
//! The methods that need the function's op or varnode graph are not here: see
//! `docs/decompiler-shapes.md` (D10).

use std::fmt;

use slotmap::{Key, KeyData};

use crate::decompiler::core::address::Address;
use crate::decompiler::core::database::FuncId;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::ir::OpId;
use crate::decompiler::core::space::SpaceType;
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::program::model::pcode::encoder::Encoder;
use crate::program::model::pcode::ids::{ATTRIB_OFFSET, ATTRIB_SIZE, ATTRIB_SPACE};

use super::effect::EffectKind;
use super::func_proto::FuncProto;
use super::param_active::ParamActive;
use super::proto_env::{ProtoEnv, ProtoEnvMut};
use super::proto_model::EXTRAPOP_UNKNOWN;

slotmap::new_key_type! {
    /// Handle to a [`FuncCallSpecs`] in the arena owned by `Funcdata` (task D13). Its FFI form is
    /// the offset of an `fspec` space address ([`fspec_offset`]).
    pub struct CallSpecId;
}

/// The `fspec` space offset that stands for a call spec (the C++ `(uintb)(uintp)fc`). Decode
/// with [`call_spec_from_fspec_offset`].
pub fn fspec_offset(id: CallSpecId) -> u64 {
    id.data().as_ffi()
}

/// The call spec referred to by an `fspec` space offset (`FuncCallSpecs::getFspecFromConst`).
/// Only meaningful for an offset produced by [`fspec_offset`] in the same arena.
pub fn call_spec_from_fspec_offset(offset: u64) -> CallSpecId {
    CallSpecId::from(KeyData::from_ffi(offset))
}

/// The "magic" stack offset that indicates the offset is unknown (`offset_unknown`).
pub const OFFSET_UNKNOWN: u64 = 0xBADBEEF;

/// What a call spec needs to know about its callee's `Funcdata` (task D13), which it holds only
/// by id.
#[derive(Clone, Copy, Debug)]
pub struct CalleeInfo<'a> {
    /// The callee.
    pub id: FuncId,
    /// Its entry address (`Funcdata::getAddress`).
    pub address: Address,
    /// Its display name, possibly empty (`Funcdata::getDisplayName`).
    pub display_name: &'a str,
}

/// The analysis state of one call (`CALL` or `CALLIND`) to a sub-function (`FuncCallSpecs`).
///
/// A *stack-pointer placeholder* is a temporary varnode among the inputs of the call that is
/// defined by a `LOAD` from the stack-pointer. Examining the pointer gives the value of the
/// stack-pointer, relative to its incoming value, at the call. It arises naturally if stack
/// parameters are possible, otherwise a placeholder is inserted artificially. At the time the
/// stack space is heritaged the placeholder is read and removed.
#[derive(Clone, Debug)]
pub struct FuncCallSpecs {
    pub(super) proto: FuncProto,
    pub(super) op: OpId,
    pub(super) name: String,
    pub(super) entryaddress: Address,
    pub(super) fd: Option<FuncId>,
    pub(super) effective_extrapop: i32,
    pub(super) stackoffset: u64,
    pub(super) stack_placeholder_slot: i32,
    pub(super) paramshift: i32,
    pub(super) match_call_count: i32,
    pub(super) activeinput: ParamActive,
    pub(super) activeoutput: ParamActive,
    pub(super) input_consume: Vec<i32>,
    pub(super) isinputactive: bool,
    pub(super) isoutputactive: bool,
    pub(super) isbadjumptable: bool,
    pub(super) isstackoutputlock: bool,
}

impl FuncCallSpecs {
    /// The call specs of the call `call_op` whose target is `entry_address` (`FuncCallSpecs(op)`):
    /// the invalid address for an indirect call. See [`entry_from_call_input`](Self::entry_from_call_input)
    /// for what a direct call's target is.
    pub fn new(call_op: OpId, entry_address: Address) -> FuncCallSpecs {
        FuncCallSpecs {
            proto: FuncProto::new(),
            op: call_op,
            name: String::new(),
            entryaddress: entry_address,
            fd: None,
            effective_extrapop: EXTRAPOP_UNKNOWN,
            stackoffset: OFFSET_UNKNOWN,
            stack_placeholder_slot: -1,
            paramshift: 0,
            match_call_count: 0,
            activeinput: ParamActive::new(true),
            activeoutput: ParamActive::new(true),
            input_consume: Vec::new(),
            isinputactive: false,
            isoutputactive: false,
            isbadjumptable: false,
            isstackoutputlock: false,
        }
    }

    /// The entry address of a direct `CALL` whose first input (the call target) is `target`
    /// (the part of the `FuncCallSpecs(op)` constructor that reads the op). If the target is
    /// already in the `fspec` space it was converted earlier, which can happen when an op is
    /// cloned for in-lining; the entry address is then that of the other call spec, which
    /// `other_entry` returns for its id.
    pub fn entry_from_call_input(
        target: &Address,
        spaces: &AddrSpaceManager,
        other_entry: impl FnOnce(CallSpecId) -> Option<Address>,
    ) -> Address {
        if spaces.space(target.space).space_type() == SpaceType::Fspec {
            return other_entry(call_spec_from_fspec_offset(target.offset)).unwrap_or_else(Address::invalid);
        }
        *target
    }

    /// The function prototype portion (the C++ base class).
    pub fn proto(&self) -> &FuncProto {
        &self.proto
    }

    /// The function prototype portion, for changing.
    pub fn proto_mut(&mut self) -> &mut FuncProto {
        &mut self.proto
    }

    /// Set (override) the callee's entry address (`setAddress`).
    pub fn set_address(&mut self, addr: Address) {
        self.entryaddress = addr;
    }

    /// The `CALL` or `CALLIND` op (`getOp`).
    pub fn op(&self) -> OpId {
        self.op
    }

    /// The `Funcdata` of the called function, if known (`getFuncdata`).
    pub fn funcdata(&self) -> Option<FuncId> {
        self.fd
    }

    /// Set the `Funcdata` of the called function (`setFuncdata`): the entry address and the name
    /// are taken from it.
    ///
    /// # Errors
    /// "Setting call spec function multiple times".
    pub fn set_funcdata(&mut self, callee: Option<CalleeInfo<'_>>) -> CoreResult<()> {
        if self.fd.is_some() {
            return Err(CoreError::low("Setting call spec function multiple times"));
        }
        if let Some(c) = callee {
            self.fd = Some(c.id);
            self.entryaddress = c.address;
            if !c.display_name.is_empty() {
                self.name = c.display_name.to_string();
            }
        }
        Ok(())
    }

    /// Clone the call specs for the mirrored call op `newop` (`clone`). `newop_entry` is the
    /// entry address of the new op as [`new`](Self::new) takes it, `callee` describes
    /// [`funcdata`](Self::funcdata) if there is one. The active inputs and outputs are not
    /// cloned.
    ///
    /// # Errors
    /// See [`set_funcdata`](Self::set_funcdata).
    pub fn clone_for_op(&self, newop: OpId, newop_entry: Address, callee: Option<CalleeInfo<'_>>) -> CoreResult<FuncCallSpecs> {
        let mut res = FuncCallSpecs::new(newop, newop_entry);
        res.set_funcdata(callee)?;
        // This sets op, name, address, fd
        res.effective_extrapop = self.effective_extrapop;
        res.stackoffset = self.stackoffset;
        res.paramshift = self.paramshift;
        // We are skipping activeinput, activeoutput
        res.isbadjumptable = self.isbadjumptable;
        res.proto.copy_from(&self.proto); // Copy the FuncProto portion
        Ok(res)
    }

    /// The name of the callee, empty if not known (`getName`).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The entry address of the callee (`getEntryAddress`); invalid for an indirect call.
    pub fn entry_address(&self) -> &Address {
        &self.entryaddress
    }

    /// Set the *extrapop* specific to this call site (`setEffectiveExtraPop`).
    pub fn set_effective_extra_pop(&mut self, epop: i32) {
        self.effective_extrapop = epop;
    }

    /// The *extrapop* specific to this call site (`getEffectiveExtraPop`).
    pub fn effective_extra_pop(&self) -> i32 {
        self.effective_extrapop
    }

    /// The stack-pointer relative offset at the point of the call (`getSpacebaseOffset`);
    /// [`OFFSET_UNKNOWN`] if not known.
    pub fn spacebase_offset(&self) -> u64 {
        self.stackoffset
    }

    /// Record the stack-pointer relative offset at the call, which resolving the stack
    /// placeholder reads off the data-flow.
    pub fn set_spacebase_offset(&mut self, offset: u64) {
        self.stackoffset = offset;
    }

    /// Set a parameter shift for this call site (`setParamshift`).
    pub fn set_paramshift(&mut self, val: i32) {
        self.paramshift = val;
    }

    /// The parameter shift for this call site (`getParamshift`).
    pub fn paramshift(&self) -> i32 {
        self.paramshift
    }

    /// The number of calls the caller makes to this sub-function (`getMatchCallCount`).
    pub fn match_call_count(&self) -> i32 {
        self.match_call_count
    }

    /// The slot of the stack-pointer placeholder among the inputs of the call, -1 if unused
    /// (`getStackPlaceholderSlot`).
    pub fn stack_placeholder_slot(&self) -> i32 {
        self.stack_placeholder_slot
    }

    /// Set the slot of the stack-pointer placeholder (`setStackPlaceholderSlot`).
    pub fn set_stack_placeholder_slot(&mut self, slot: i32) {
        self.stack_placeholder_slot = slot;
        if self.isinputactive {
            self.activeinput.set_placeholder_slot();
        }
    }

    /// Release the stack-pointer placeholder (`clearStackPlaceholderSlot`).
    pub fn clear_stack_placeholder_slot(&mut self) {
        self.stack_placeholder_slot = -1;
        if self.isinputactive {
            self.activeinput.free_placeholder_slot();
        }
    }

    /// Turn on analysis recovering the input parameters (`initActiveInput`).
    pub fn init_active_input(&mut self, env: &ProtoEnv<'_, '_>) {
        self.isinputactive = true;
        let mut maxdelay = self.proto.max_input_delay(env);
        if maxdelay > 0 {
            maxdelay = 3;
        }
        self.activeinput.set_max_pass(maxdelay);
    }

    /// Turn off analysis recovering the input parameters (`clearActiveInput`).
    pub fn clear_active_input(&mut self) {
        self.isinputactive = false;
    }

    /// Turn on analysis recovering the return value (`initActiveOutput`).
    pub fn init_active_output(&mut self) {
        self.isoutputactive = true;
    }

    /// Turn off analysis recovering the return value (`clearActiveOutput`).
    pub fn clear_active_output(&mut self) {
        self.isoutputactive = false;
    }

    /// Is input parameter recovery analysis active (`isInputActive`)?
    pub fn is_input_active(&self) -> bool {
        self.isinputactive
    }

    /// Is return value recovery analysis active (`isOutputActive`)?
    pub fn is_output_active(&self) -> bool {
        self.isoutputactive
    }

    /// Toggle whether the call site looked like an indirect jump (`setBadJumpTable`).
    pub fn set_bad_jump_table(&mut self, val: bool) {
        self.isbadjumptable = val;
    }

    /// Did the call site look like an indirect jump (`isBadJumpTable`)?
    pub fn is_bad_jump_table(&self) -> bool {
        self.isbadjumptable
    }

    /// Toggle whether the output is locked and on the stack (`setStackOutputLock`).
    pub fn set_stack_output_lock(&mut self, val: bool) {
        self.isstackoutputlock = val;
    }

    /// Is the return value locked and on the stack (`isStackOutputLock`)?
    pub fn is_stack_output_lock(&self) -> bool {
        self.isstackoutputlock
    }

    /// The analysis object for input parameter recovery (`getActiveInput`).
    pub fn active_input(&self) -> &ParamActive {
        &self.activeinput
    }

    /// The analysis object for input parameter recovery, for changing.
    pub fn active_input_mut(&mut self) -> &mut ParamActive {
        &mut self.activeinput
    }

    /// The analysis object for return value recovery (`getActiveOutput`).
    pub fn active_output(&self) -> &ParamActive {
        &self.activeoutput
    }

    /// The analysis object for return value recovery, for changing.
    pub fn active_output_mut(&mut self) -> &mut ParamActive {
        &mut self.activeoutput
    }

    /// Check whether adjacent parameter trials can be combined into a single logical
    /// parameter (`checkInputJoin`). `slot1` is the input slot of the first trial, the other
    /// trial following it; `ishislot` is `true` if the first is the most significant piece.
    /// `size1` and `size2` are the sizes of the varnodes that correspond to the two trials (the
    /// only thing C++ reads of them).
    pub fn check_input_join(&self, slot1: i32, ishislot: bool, size1: i32, size2: i32, env: &ProtoEnv<'_, '_>) -> bool {
        if self.is_input_active() {
            return false;
        }
        if usize::try_from(slot1).map_or(true, |s| s >= self.activeinput.num_trials()) {
            return false; // Not enough params
        }
        let (Some(first), Some(second)) =
            (self.activeinput.try_trial_for_input_varnode(slot1), self.activeinput.try_trial_for_input_varnode(slot1 + 1))
        else {
            return false;
        };
        let (hislot, loslot) = if ishislot {
            // slot1 looks like the high slot
            if first.size() != size1 || second.size() != size2 {
                return false;
            }
            (first, second)
        } else {
            if first.size() != size1 || second.size() != size2 {
                return false;
            }
            (second, first)
        };
        self.proto.check_input_join(hislot.address(), hislot.size(), loslot.address(), loslot.size(), env)
    }

    /// Join two parameter trials (`doInputJoin`): replace the adjacent trials with a single
    /// merged parameter. [`check_input_join`](Self::check_input_join) must have returned `true`.
    ///
    /// # Errors
    /// The prototype is input-locked, the trials do not exist, or the join cannot be made.
    pub fn do_input_join(&mut self, slot1: i32, ishislot: bool, env: &mut ProtoEnvMut<'_, '_>) -> CoreResult<()> {
        if self.proto.is_input_locked(&env.view()) {
            return Err(CoreError::low("Trying to join parameters on locked function prototype"));
        }
        let (Some(trial1), Some(trial2)) =
            (self.activeinput.try_trial_for_input_varnode(slot1), self.activeinput.try_trial_for_input_varnode(slot1 + 1))
        else {
            return Err(CoreError::low("Trying to join parameters that do not exist"));
        };
        let (addr1, size1) = (*trial1.address(), trial1.size());
        let (addr2, size2) = (*trial2.address(), trial2.size());
        let regs = env.arch.program();
        let spaces = env.arch.spaces_mut();
        let joinaddr = if ishislot {
            spaces.construct_join_address(regs, &addr1, size1, &addr2, size2)?
        } else {
            spaces.construct_join_address(regs, &addr2, size2, &addr1, size1)?
        };
        self.activeinput.join_trial(slot1, joinaddr, size1 + size2)
    }

    /// The estimated number of bytes of the given input parameter that the sub-function
    /// consumes (`getInputBytesConsumed`). A non-zero value means that many least significant
    /// bytes of the storage location are used, zero that all are presumed used.
    pub fn input_bytes_consumed(&self, slot: usize) -> i32 {
        self.input_consume.get(slot).copied().unwrap_or(0)
    }

    /// Set the estimated number of bytes of the given input parameter that the sub-function
    /// consumes (`setInputBytesConsumed`). The estimate only gets smaller; `true` if it changed.
    pub fn set_input_bytes_consumed(&mut self, slot: usize, val: i32) -> bool {
        while self.input_consume.len() <= slot {
            self.input_consume.push(0);
        }
        let old = self.input_consume[slot];
        if old == 0 || val < old {
            // Only let the value get smaller
            self.input_consume[slot] = val;
            return true;
        }
        false
    }

    /// Prepend any extra parameters if a parameter shift is required (`paramshiftModifyStart`).
    ///
    /// # Errors
    /// See [`FuncProto::param_shift`].
    pub fn paramshift_modify_start(&mut self, env: &mut ProtoEnvMut<'_, '_>) -> CoreResult<()> {
        if self.paramshift == 0 {
            return Ok(());
        }
        self.proto.param_shift(self.paramshift, env)
    }

    /// The side-effect on a storage location, with stack locations given from the caller's point
    /// of view and translated to the callee's (`hasEffectTranslate`).
    pub fn has_effect_translate(&self, addr: &Address, size: i32, env: &ProtoEnv<'_, '_>) -> EffectKind {
        let spaces = env.arch.spaces();
        let spc = spaces.space(addr.space);
        if spc.space_type() != SpaceType::SpaceBase {
            return self.proto.has_effect(addr, size, env);
        }
        if self.stackoffset == OFFSET_UNKNOWN {
            return EffectKind::Unknown;
        }
        // Translate to callee's spacebase point of view
        let newoff = spc.wrap_offset(addr.offset.wrapping_sub(self.stackoffset));
        self.proto.has_effect(&Address::new(addr.space, newoff), size, env)
    }

    /// Tally the number of calls to the same sub-function among the call sites of a calling
    /// function and set [`match_call_count`](Self::match_call_count) of each
    /// (`countMatchingCalls`). Indirect calls (invalid entry address) count as one each.
    pub fn count_matching_calls(qlst: &mut [&mut FuncCallSpecs]) {
        let mut order: Vec<usize> = (0..qlst.len()).collect();
        order.sort_by(|&a, &b| qlst[a].entryaddress.cmp(&qlst[b].entryaddress));
        let mut i = 0;
        while i < order.len() {
            if !qlst[order[i]].entryaddress.is_invalid() {
                break;
            }
            qlst[order[i]].match_call_count = 1; // Mark all invalid addresses as a singleton
            i += 1;
        }
        let mut start = i;
        while start < order.len() {
            let addr = qlst[order[start]].entryaddress;
            let mut end = start + 1;
            while end < order.len() && qlst[order[end]].entryaddress == addr {
                end += 1;
            }
            let num = (end - start) as i32;
            for &k in &order[start..end] {
                qlst[k].match_call_count = num;
            }
            start = end;
        }
    }

    /// Order call specs by the entry address of the callee (`compareByEntryAddress`).
    pub fn compare_by_entry_address(a: &FuncCallSpecs, b: &FuncCallSpecs) -> std::cmp::Ordering {
        a.entryaddress.cmp(&b.entryaddress)
    }
}

/// Print an `fspec` space address (`FspecSpace::printRaw`): the callee's name, or `func_` and
/// its entry address when it has no name.
///
/// # Errors
/// The writer fails.
pub fn fspec_print_raw(w: &mut dyn fmt::Write, spaces: &AddrSpaceManager, call: &FuncCallSpecs) -> fmt::Result {
    if !call.name.is_empty() {
        w.write_str(&call.name)
    } else {
        w.write_str("func_")?;
        call.entryaddress.print_raw(spaces, w)
    }
}

/// Encode the main attributes of an `fspec` space address (`FspecSpace::encodeAttributes`):
/// `space="fspec"` if the entry address is invalid, otherwise the entry address's space and
/// offset, and, for the sized overload, a `size`.
///
/// # Errors
/// An encoder failure.
pub fn fspec_encode_attributes(
    encoder: &mut dyn Encoder,
    spaces: &AddrSpaceManager,
    call: &FuncCallSpecs,
    size: Option<i32>,
) -> CoreResult<()> {
    let entry = call.entry_address();
    if entry.is_invalid() {
        encoder.write_string(ATTRIB_SPACE, "fspec")?;
    } else {
        let spc = spaces.space(entry.space);
        encoder.write_space_indexed(ATTRIB_SPACE, spc.index().0 as i32, spc.name())?;
        encoder.write_unsigned_integer(ATTRIB_OFFSET, entry.offset)?;
        if let Some(sz) = size {
            encoder.write_signed_integer(ATTRIB_SIZE, i64::from(sz))?;
        }
    }
    Ok(())
}
