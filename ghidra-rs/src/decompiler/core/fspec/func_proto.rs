//! `FuncProto` (`fspec.hh/.cc`): a function prototype.
//!
//! A description of the parameters and return value of a specific function: names, data-types
//! and storage, following a calling convention ([`ProtoModel`]) from which individual
//! parameters may deviate. The prototype also describes side-effects on non-parameter storage,
//! the p-code injection that replaces the function, the extra bytes popped from the stack, and
//! method flags. See `docs/decompiler-shapes.md` (D10).
//!
//! A prototype holds only the [`ModelId`] of its model and a [`ProtoStore`]; the architecture,
//! symbol table and data-types are lent by the caller through [`ProtoEnv`]/[`ProtoEnvMut`].

use std::fmt;

use crate::decompiler::core::address::{Address, RangeList, VarnodeData};
use crate::decompiler::core::arch::Architecture;
use crate::decompiler::core::database::{Database, ScopeId};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::space::SpaceType;
use crate::decompiler::core::space_manager::JoinRecord;
use crate::decompiler::core::types::datatype::ProtoSummary;
use crate::decompiler::core::types::{DecodeContext, EncodeContext, Metatype, PrototypeCodec, TypeId};
use crate::decompiler::opcodes::op_code::OpCode;
use crate::program::model::pcode::decoder::{Decoder, DecoderError};
use crate::program::model::pcode::encoder::Encoder;
use crate::program::model::pcode::ids::{
    ATTRIB_CONSTRUCTOR, ATTRIB_CONTENT, ATTRIB_EXTRAPOP, ATTRIB_TYPELOCK, ATTRIB_VOIDLOCK, ELEM_ADDR, ELEM_INJECT,
    ELEM_INTERNALLIST, ELEM_KILLEDBYCALL, ELEM_LIKELYTRASH, ELEM_PROTOTYPE, ELEM_RETURNADDRESS, ELEM_RETURNSYM,
    ELEM_UNAFFECTED,
};

use super::effect::{EffectKind, EffectRecord};
use super::param_active::ParamActive;
use super::param_entry::Containment;
use super::pieces::{piece_flags, ParameterPieces, PrototypePieces};
use super::proto_env::{ProtoEnv, ProtoEnvMut};
use super::proto_ids::{
    ATTRIB_CUSTOM, ATTRIB_DESTRUCTOR, ATTRIB_DOTDOTDOT, ATTRIB_INLINE, ATTRIB_MODEL, ATTRIB_MODELLOCK, ATTRIB_NORETURN,
};
use super::proto_model::{ModelId, ModelKind, ProtoModel, EXTRAPOP_UNKNOWN};
use super::proto_param::{ProtoParameter, ProtoParameterMut};
use super::proto_store::{ProtoStore, ProtoStoreInternal, ProtoStoreSymbol};

/// Boolean properties of a [`FuncProto`] (the C++ anonymous enumeration).
pub mod proto_flags {
    /// The prototype takes variable arguments (varargs).
    pub const DOTDOTDOT: u32 = 1;
    /// The prototype takes no inputs and is locked.
    pub const VOIDINPUTLOCK: u32 = 2;
    /// The prototype model is locked.
    pub const MODELLOCK: u32 = 4;
    /// The function is inlined (within the calling function) by the decompiler.
    pub const IS_INLINE: u32 = 8;
    /// The function does not return.
    pub const NO_RETURN: u32 = 16;
    /// The `paramshift` parameters have been added and removed.
    pub const PARAMSHIFT_APPLIED: u32 = 32;
    /// The input parameters are not properly represented.
    pub const ERROR_INPUTPARAM: u32 = 64;
    /// The return value(s) are not properly represented.
    pub const ERROR_OUTPUTPARAM: u32 = 128;
    /// Parameter storage is custom (not derived from the model).
    pub const CUSTOM_STORAGE: u32 = 256;
    /// The function is an (object-oriented) constructor.
    pub const IS_CONSTRUCTOR: u32 = 0x200;
    /// The function is an (object-oriented) destructor.
    pub const IS_DESTRUCTOR: u32 = 0x400;
    /// The function is a method with a `this` pointer as an argument.
    pub const HAS_THISPTR: u32 = 0x800;
    /// The prototype was created to override a single call site.
    pub const IS_OVERRIDE: u32 = 0x1000;
    /// Potential output storage should always be considered *killed by call*.
    pub const AUTO_KILLEDBYCALL: u32 = 0x2000;
}

use proto_flags as pf;

/// The p-code injection library, as far as a prototype needs it: the call-fixup payloads are
/// named in a marshalled prototype and numbered in memory (`PcodeInjectLibrary::getCallFixupName`
/// and `getPayloadId(CALLFIXUP_TYPE, ..)`).
///
/// The library itself is a later port (D15), so the caller supplies it. A list of names is a
/// library whose ids are the positions in the list.
pub trait CallFixupLibrary {
    /// The name of the call-fixup payload with the given id.
    ///
    /// # Errors
    /// The id is not a call-fixup.
    fn call_fixup_name(&self, id: i32) -> CoreResult<String>;

    /// The id of the call-fixup payload with the given name.
    ///
    /// # Errors
    /// There is no such call-fixup ("Unknown injection").
    fn call_fixup_id(&self, name: &str) -> CoreResult<i32>;
}

impl CallFixupLibrary for [String] {
    fn call_fixup_name(&self, id: i32) -> CoreResult<String> {
        usize::try_from(id)
            .ok()
            .and_then(|i| self.get(i))
            .cloned()
            .ok_or_else(|| CoreError::low(format!("Bad call-fixup id: {id}")))
    }

    fn call_fixup_id(&self, name: &str) -> CoreResult<i32> {
        self.iter()
            .position(|n| n == name)
            .map(|i| i as i32)
            .ok_or_else(|| CoreError::low(format!("Unknown injection: {name}")))
    }
}

impl CallFixupLibrary for Vec<String> {
    fn call_fixup_name(&self, id: i32) -> CoreResult<String> {
        self.as_slice().call_fixup_name(id)
    }

    fn call_fixup_id(&self, name: &str) -> CoreResult<i32> {
        self.as_slice().call_fixup_id(name)
    }
}

/// The return value of a call as the data-flow found it: what `updateOutputTypes` reads of the
/// first (and only) varnode of `triallist`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutputTrial {
    /// Where the value is stored (`Varnode::getAddr`).
    pub addr: Address,
    /// The size of the value in bytes (`Varnode::getSize`).
    pub size: i32,
    /// The data-type of its high-level variable (`Varnode::getHigh()->getType()`); unused by
    /// [`FuncProto::update_output_no_types`].
    pub ty: TypeId,
}

/// A function prototype (`FuncProto`).
#[derive(Clone, Debug)]
pub struct FuncProto {
    model: Option<ModelId>,
    store: Option<ProtoStore>,
    extrapop: i32,
    flags: u32,
    effectlist: Vec<EffectRecord>,
    likelytrash: Vec<VarnodeData>,
    injectid: i32,
    return_bytes_consumed: i32,
}

impl Default for FuncProto {
    fn default() -> Self {
        FuncProto::new()
    }
}

impl FuncProto {
    /// A prototype with no model and no store (`FuncProto()`). The extra pop starts unknown
    /// (uninitialised in C++).
    pub fn new() -> FuncProto {
        FuncProto {
            model: None,
            store: None,
            extrapop: EXTRAPOP_UNKNOWN,
            flags: 0,
            effectlist: Vec::new(),
            likelytrash: Vec::new(),
            injectid: -1,
            return_bytes_consumed: 0,
        }
    }

    // ----------------------------------------------------------------------------------------
    // Flags
    // ----------------------------------------------------------------------------------------

    fn set_flag(&mut self, flag: u32, val: bool) {
        if val {
            self.flags |= flag;
        } else {
            self.flags &= !flag;
        }
    }

    /// The raw flags, [`proto_flags`].
    pub fn flags(&self) -> u32 {
        self.flags
    }

    /// Is the prototype model locked (`isModelLocked`)?
    pub fn is_model_locked(&self) -> bool {
        self.flags & pf::MODELLOCK != 0
    }

    /// Toggle the lock on the prototype model (`setModelLock`). The model can be locked while
    /// leaving parameters unlocked; parameter recovery then follows the rules of the model.
    pub fn set_model_lock(&mut self, val: bool) {
        self.set_flag(pf::MODELLOCK, val);
    }

    /// Is this a "custom" function prototype (`hasCustomStorage`)?
    pub fn has_custom_storage(&self) -> bool {
        self.flags & pf::CUSTOM_STORAGE != 0
    }

    /// Does the function get in-lined during decompilation (`isInline`)?
    pub fn is_inline(&self) -> bool {
        self.flags & pf::IS_INLINE != 0
    }

    /// Toggle the in-line setting (`setInline`). In-lining can be based on a call-fixup, or the
    /// full body of the function can be in-lined.
    pub fn set_inline(&mut self, val: bool) {
        self.set_flag(pf::IS_INLINE, val);
    }

    /// Does a function with this prototype never return (`isNoReturn`)?
    pub fn is_no_return(&self) -> bool {
        self.flags & pf::NO_RETURN != 0
    }

    /// Toggle the no-return setting (`setNoReturn`).
    pub fn set_no_return(&mut self, val: bool) {
        self.set_flag(pf::NO_RETURN, val);
    }

    /// Is this a prototype for a class method, taking a `this` pointer (`hasThisPointer`)?
    pub fn has_this_pointer(&self) -> bool {
        self.flags & pf::HAS_THISPTR != 0
    }

    /// Is this a prototype for a class constructor (`isConstructor`)?
    pub fn is_constructor(&self) -> bool {
        self.flags & pf::IS_CONSTRUCTOR != 0
    }

    /// Toggle whether this is a constructor (`setConstructor`).
    pub fn set_constructor(&mut self, val: bool) {
        self.set_flag(pf::IS_CONSTRUCTOR, val);
    }

    /// Is this a prototype for a class destructor (`isDestructor`)?
    pub fn is_destructor(&self) -> bool {
        self.flags & pf::IS_DESTRUCTOR != 0
    }

    /// Toggle whether this is a destructor (`setDestructor`).
    pub fn set_destructor(&mut self, val: bool) {
        self.set_flag(pf::IS_DESTRUCTOR, val);
    }

    /// Is the prototype marked as having incorrect input parameter descriptions
    /// (`hasInputErrors`)?
    pub fn has_input_errors(&self) -> bool {
        self.flags & pf::ERROR_INPUTPARAM != 0
    }

    /// Is the prototype marked as having an incorrect return value description
    /// (`hasOutputErrors`)?
    pub fn has_output_errors(&self) -> bool {
        self.flags & pf::ERROR_OUTPUTPARAM != 0
    }

    /// Toggle the input error setting (`setInputErrors`).
    pub fn set_input_errors(&mut self, val: bool) {
        self.set_flag(pf::ERROR_INPUTPARAM, val);
    }

    /// Toggle the output error setting (`setOutputErrors`).
    pub fn set_output_errors(&mut self, val: bool) {
        self.set_flag(pf::ERROR_OUTPUTPARAM, val);
    }

    /// Does the prototype take a variable number of arguments (`isDotdotdot`)?
    pub fn is_dotdotdot(&self) -> bool {
        self.flags & pf::DOTDOTDOT != 0
    }

    /// Toggle whether the prototype takes variable arguments (`setDotdotdot`).
    pub fn set_dotdotdot(&mut self, val: bool) {
        self.set_flag(pf::DOTDOTDOT, val);
    }

    /// Is the prototype a call site override (`isOverride`)?
    pub fn is_override(&self) -> bool {
        self.flags & pf::IS_OVERRIDE != 0
    }

    /// Toggle whether the prototype is a call site override (`setOverride`).
    pub fn set_override(&mut self, val: bool) {
        self.set_flag(pf::IS_OVERRIDE, val);
    }

    /// Has a parameter shift been applied (`isParamshiftApplied`)?
    pub fn is_paramshift_applied(&self) -> bool {
        self.flags & pf::PARAMSHIFT_APPLIED != 0
    }

    /// Toggle whether a parameter shift has been applied (`setParamshiftApplied`).
    pub fn set_paramshift_applied(&mut self, val: bool) {
        self.set_flag(pf::PARAMSHIFT_APPLIED, val);
    }

    /// The comparable properties: the flags without locking, error and in-lining
    /// (`getComparableFlags`).
    pub fn comparable_flags(&self) -> u32 {
        self.flags & (pf::DOTDOTDOT | pf::IS_CONSTRUCTOR | pf::IS_DESTRUCTOR | pf::HAS_THISPTR)
    }

    /// Is a potential output automatically considered *killed by call* (`isAutoKilledByCall`)?
    /// This assumes the storage location was already determined to be in a standard return value
    /// location.
    pub fn is_auto_killed_by_call(&self, env: &ProtoEnv<'_, '_>) -> bool {
        if self.flags & pf::AUTO_KILLEDBYCALL != 0 {
            return true; // The model always does killedbycall
        }
        self.is_output_locked(env) // A locked output location is killedbycall by definition
    }

    /// The general *extrapop* of the prototype (`getExtraPop`).
    pub fn extra_pop(&self) -> i32 {
        self.extrapop
    }

    /// Set the general *extrapop* (`setExtraPop`).
    pub fn set_extra_pop(&mut self, ep: i32) {
        self.extrapop = ep;
    }

    /// The injection id of the call-fixup that in-lines functions with this prototype, or -1
    /// (`getInjectId`).
    pub fn inject_id(&self) -> i32 {
        self.injectid
    }

    /// Associate an injection with the prototype (`setInjectId`); a negative id cancels it.
    pub fn set_inject_id(&mut self, id: i32) {
        if id < 0 {
            self.cancel_inject_id();
        } else {
            self.injectid = id;
            self.flags |= pf::IS_INLINE;
        }
    }

    /// Turn off any in-lining for the function (`cancelInjectId`).
    pub fn cancel_inject_id(&mut self) {
        self.injectid = -1;
        self.flags &= !pf::IS_INLINE;
    }

    /// An estimate of the number of bytes of the return value consumed by callers; 0 means all
    /// (`getReturnBytesConsumed`).
    pub fn return_bytes_consumed(&self) -> i32 {
        self.return_bytes_consumed
    }

    /// Provide a hint as to how many bytes of the return value are important (`0` for all). The
    /// smallest hint is kept, and `true` is returned if it changed (`setReturnBytesConsumed`).
    pub fn set_return_bytes_consumed(&mut self, val: i32) -> bool {
        if val == 0 {
            return false;
        }
        if self.return_bytes_consumed == 0 || val < self.return_bytes_consumed {
            self.return_bytes_consumed = val;
            return true;
        }
        false
    }

    // ----------------------------------------------------------------------------------------
    // Model
    // ----------------------------------------------------------------------------------------

    /// Does the prototype have a model (`hasModel`)?
    pub fn has_model(&self) -> bool {
        self.model.is_some()
    }

    /// The model of the prototype.
    pub fn model(&self) -> Option<ModelId> {
        self.model
    }

    /// Does the prototype use the given model (`hasMatchingModel`)?
    pub fn has_matching_model(&self, op2: Option<ModelId>) -> bool {
        self.model == op2
    }

    fn model_of<'e>(&self, env: &ProtoEnv<'e, '_>) -> Option<&'e ProtoModel> {
        self.model.map(|m| env.arch.model(m))
    }

    /// The name of the prototype model (`getModelName`).
    pub fn model_name<'e>(&self, env: &ProtoEnv<'e, '_>) -> Option<&'e str> {
        self.model_of(env).map(ProtoModel::name)
    }

    /// The *extrapop* of the prototype model (`getModelExtraPop`).
    pub fn model_extra_pop(&self, env: &ProtoEnv<'_, '_>) -> i32 {
        self.model_of(env).map_or(EXTRAPOP_UNKNOWN, ProtoModel::extra_pop)
    }

    /// Is the prototype model an *unknown* placeholder (`isModelUnknown`)?
    pub fn is_model_unknown(&self, env: &ProtoEnv<'_, '_>) -> bool {
        self.model_of(env).is_some_and(ProtoModel::is_unknown)
    }

    /// Should the model name be printed in declarations (`printModelInDecl`)?
    pub fn print_model_in_decl(&self, env: &ProtoEnv<'_, '_>) -> bool {
        self.model_of(env).is_some_and(ProtoModel::print_in_decl)
    }

    /// The library id of the model's *upon-entry* injection (`getInjectUponEntry`).
    pub fn inject_upon_entry(&self, env: &ProtoEnv<'_, '_>) -> Option<i32> {
        self.model_of(env).and_then(ProtoModel::inject_upon_entry)
    }

    /// The library id of the model's *upon-return* injection (`getInjectUponReturn`).
    pub fn inject_upon_return(&self, env: &ProtoEnv<'_, '_>) -> Option<i32> {
        self.model_of(env).and_then(ProtoModel::inject_upon_return)
    }

    /// The range of potential local stack variables (`getLocalRange`).
    pub fn local_range<'e>(&self, env: &ProtoEnv<'e, '_>) -> Option<&'e RangeList> {
        self.model_of(env).map(ProtoModel::local_range)
    }

    /// The range of potential stack parameters (`getParamRange`).
    pub fn param_range<'e>(&self, env: &ProtoEnv<'e, '_>) -> Option<&'e RangeList> {
        self.model_of(env).map(ProtoModel::param_range)
    }

    /// Does the stack grow toward smaller addresses (`isStackGrowsNegative`)?
    pub fn is_stack_grows_negative(&self, env: &ProtoEnv<'_, '_>) -> bool {
        self.model_of(env).is_none_or(ProtoModel::is_stack_grows_negative)
    }

    /// The stack address space of the model (`getSpacebase`).
    pub fn spacebase(&self, env: &ProtoEnv<'_, '_>) -> Option<crate::decompiler::core::space::SpaceId> {
        self.model_of(env).and_then(ProtoModel::spacebase)
    }

    /// The maximum heritage delay across all possible input parameters (`getMaxInputDelay`).
    pub fn max_input_delay(&self, env: &ProtoEnv<'_, '_>) -> i32 {
        self.model_of(env).map_or(0, ProtoModel::max_input_delay)
    }

    /// The maximum heritage delay across all possible return values (`getMaxOutputDelay`).
    pub fn max_output_delay(&self, env: &ProtoEnv<'_, '_>) -> i32 {
        self.model_of(env).map_or(0, ProtoModel::max_output_delay)
    }

    /// Establish a specific prototype model (`setModel`). Some basic properties are inherited
    /// from the model, otherwise parameters are unchanged. `None` clears the model and the
    /// *extrapop*.
    pub fn set_model(&mut self, m: Option<ModelId>, arch: &Architecture<'_>) {
        match m {
            Some(id) => {
                let model = arch.model(id);
                let expop = model.extra_pop();
                // If a model previously existed don't overwrite extrapop with unknown
                if self.model.is_none() || expop != EXTRAPOP_UNKNOWN {
                    self.extrapop = expop;
                }
                if model.has_this_pointer() {
                    self.flags |= pf::HAS_THISPTR;
                }
                if model.is_constructor() {
                    self.flags |= pf::IS_CONSTRUCTOR;
                }
                if model.is_auto_killed_by_call() {
                    self.flags |= pf::AUTO_KILLEDBYCALL;
                }
                self.model = Some(id);
            }
            None => {
                self.model = None;
                self.extrapop = EXTRAPOP_UNKNOWN;
            }
        }
    }

    /// If the prototype has a merged model, pick the most likely model of the merged set using
    /// the parameter trials, and specialize the prototype to it (`resolveModel`). Trials need
    /// not be remarked: `ParamList::fillinMap` does that.
    ///
    /// # Errors
    /// No model of the merged set matches the trials.
    pub fn resolve_model(&mut self, active: &ParamActive, arch: &Architecture<'_>) -> CoreResult<()> {
        let Some(id) = self.model else { return Ok(()) };
        let model = arch.model(id);
        if !matches!(model.kind(), ModelKind::Merged(_)) {
            return Ok(()); // Already been resolved
        }
        let newmodel = model.select_model(arch.models(), arch.spaces(), active)?;
        self.set_model(Some(newmodel), arch);
        Ok(())
    }

    /// Assuming the prototype is locked, calculate the *extrapop* if it is unknown
    /// (`resolveExtraPop`). This is only designed to work with 32-bit x86 binaries.
    pub fn resolve_extra_pop(&mut self, env: &ProtoEnv<'_, '_>) {
        if !self.is_input_locked(env) {
            return;
        }
        let numparams = self.num_params(env.db);
        if self.is_dotdotdot() {
            if numparams != 0 {
                // If this is a "standard" varargs, with fixed initial parameters
                self.set_extra_pop(4); // then this must be __cdecl
            }
            return; // otherwise we can't resolve the extrapop, as in the FARPROC prototype
        }
        let mut expop = 4; // Extrapop is at least 4 for the return address
        for i in 0..numparams {
            let Some(param) = self.param(i, env) else { continue };
            let addr = param.address(env.params());
            if env.arch.spaces().space(addr.space).space_type() != SpaceType::SpaceBase {
                continue;
            }
            let mut cur = (addr.offset as i32).wrapping_add(param.size(env.params()));
            cur = cur.wrapping_add(3) & 0xffffffc; // Must be 4-byte aligned
            if cur > expop {
                expop = cur;
            }
        }
        self.set_extra_pop(expop);
    }

    // ----------------------------------------------------------------------------------------
    // Copying
    // ----------------------------------------------------------------------------------------

    /// Copy another function prototype into this (`copy`). As in C++ the return-bytes-consumed
    /// hint is not copied.
    pub fn copy_from(&mut self, op2: &FuncProto) {
        self.model = op2.model;
        self.extrapop = op2.extrapop;
        self.flags = op2.flags;
        self.store = op2.store.clone();
        self.effectlist = op2.effectlist.clone();
        self.likelytrash = op2.likelytrash.clone();
        self.injectid = op2.injectid;
    }

    /// Copy the properties that affect data-flow: in-lining, no-return and the injection
    /// (`copyFlowEffects`).
    pub fn copy_flow_effects(&mut self, op2: &FuncProto) {
        self.flags &= !(pf::IS_INLINE | pf::NO_RETURN);
        self.flags |= op2.flags & (pf::IS_INLINE | pf::NO_RETURN);
        self.injectid = op2.injectid;
    }

    // ----------------------------------------------------------------------------------------
    // The store
    // ----------------------------------------------------------------------------------------

    /// The parameter store, if one has been set.
    pub fn store(&self) -> Option<&ProtoStore> {
        self.store.as_ref()
    }

    /// Set a backing symbol scope for the prototype (`setScope`). Input parameters are those of
    /// the scope, and parameters added during analysis are reflected in its symbol table. If
    /// there is no model, the default model is set. Only for initialization.
    ///
    /// # Errors
    /// The factory cannot build `void`.
    pub fn set_scope(&mut self, s: ScopeId, startpoint: Address, env: &mut ProtoEnvMut<'_, '_>) -> CoreResult<()> {
        self.store = Some(ProtoStore::Symbol(ProtoStoreSymbol::new(s, startpoint, env.types)?));
        if self.model.is_none() {
            let default = env.arch.default_model();
            self.set_model(default, env.arch);
        }
        Ok(())
    }

    /// Set internal backing storage (`setInternal`): parameters added during analysis are
    /// stored in the prototype. `m` is the model to set if there is none, `vt` the default
    /// *void* data-type of an unassigned return value.
    pub fn set_internal(&mut self, m: ModelId, vt: TypeId, arch: &Architecture<'_>) {
        self.store = Some(ProtoStore::Internal(ProtoStoreInternal::new(vt)));
        if self.model.is_none() {
            self.set_model(Some(m), arch);
        }
    }

    fn store_ref(&self) -> CoreResult<&ProtoStore> {
        self.store.as_ref().ok_or_else(|| CoreError::low("Prototype has no parameter storage"))
    }

    fn store_mut(&mut self) -> CoreResult<&mut ProtoStore> {
        self.store.as_mut().ok_or_else(|| CoreError::low("Prototype has no parameter storage"))
    }

    /// The number of input parameters (`numParams`).
    pub fn num_params(&self, db: &Database) -> usize {
        self.store.as_ref().map_or(0, |s| s.num_inputs(db))
    }

    /// The `i`-th input parameter (`getParam`).
    pub fn param<'a>(&'a self, i: usize, env: &ProtoEnv<'a, '_>) -> Option<ProtoParameter<'a>> {
        self.store.as_ref()?.input(i, env.db)
    }

    /// Set parameter storage directly (`setParam`).
    ///
    /// # Errors
    /// No store, or the store refuses the parameter.
    pub fn set_param(&mut self, i: usize, name: &str, piece: &ParameterPieces, env: &mut ProtoEnvMut<'_, '_>) -> CoreResult<()> {
        let mut senv = env.store_env();
        self.store_mut()?.set_input(i, name, piece, &mut senv)
    }

    /// Remove the `i`-th input parameter (`removeParam`).
    ///
    /// # Errors
    /// No store.
    pub fn remove_param(&mut self, i: usize, env: &mut ProtoEnvMut<'_, '_>) -> CoreResult<()> {
        let mut senv = env.store_env();
        self.store_mut()?.clear_input(i, &mut senv);
        Ok(())
    }

    /// The return value (`getOutput`).
    pub fn output(&self) -> Option<ProtoParameter<'_>> {
        self.store.as_ref().map(|s| ProtoParameter::Basic(s.output()))
    }

    /// Set the return value storage directly (`setOutput`).
    ///
    /// # Errors
    /// No store, or the piece has no data-type.
    pub fn set_output(&mut self, piece: &ParameterPieces) -> CoreResult<()> {
        self.store_mut()?.set_output(piece)
    }

    /// The data-type of the return value (`getOutputType`).
    pub fn output_type(&self) -> Option<TypeId> {
        self.store.as_ref().map(|s| s.output().ty())
    }

    // ----------------------------------------------------------------------------------------
    // Locks
    // ----------------------------------------------------------------------------------------

    /// Are the input data-types locked (`isInputLocked`)?
    pub fn is_input_locked(&self, env: &ProtoEnv<'_, '_>) -> bool {
        if self.flags & pf::VOIDINPUTLOCK != 0 {
            return true;
        }
        if self.num_params(env.db) == 0 {
            return false;
        }
        self.param(0, env).is_some_and(|p| p.is_type_locked(env.params()))
    }

    /// Is the output data-type locked (`isOutputLocked`)?
    pub fn is_output_locked(&self, _env: &ProtoEnv<'_, '_>) -> bool {
        self.store.as_ref().is_some_and(|s| s.output().is_type_locked())
    }

    /// Toggle the data-type lock on the input parameters (`setInputLock`). A `true` value
    /// indicates that future analysis will not change the number of input parameters or their
    /// data-type; zero parameters or *void* can be locked. Locking the input also locks the
    /// model.
    pub fn set_input_lock(&mut self, val: bool, env: &mut ProtoEnvMut<'_, '_>) {
        if val {
            self.flags |= pf::MODELLOCK; // Locking input locks the model
        }
        let num = self.num_params(env.db);
        if num == 0 {
            self.set_flag(pf::VOIDINPUTLOCK, val);
            return;
        }
        let mut senv = env.store_env();
        let Some(store) = self.store.as_mut() else { return };
        for i in 0..num {
            if let Some(mut param) = store.input_mut(i, &*senv.db) {
                param.set_type_lock(val, &mut senv);
            }
        }
    }

    /// Lock the name of every input parameter that has one (`namelock="true"` of a `<param>` with a
    /// `name` attribute, as `FunctionPrototype.encodePrototype` sends it).
    pub fn set_input_name_locks(&mut self, env: &mut ProtoEnvMut<'_, '_>) {
        self.set_input_name_locks_where(env, |_| true);
    }

    /// Lock the name of each input parameter that has one and whose slot `keep` accepts
    /// (`LocalSymbolMap.grabFromFunction` name-locks only a parameter whose name is user-defined,
    /// not a `param_` default, when the decompiler is not told to include default names).
    pub fn set_input_name_locks_where(&mut self, env: &mut ProtoEnvMut<'_, '_>, keep: impl Fn(usize) -> bool) {
        let num = self.num_params(env.db);
        let mut senv = env.store_env();
        let Some(store) = self.store.as_mut() else { return };
        for i in (0..num).filter(|i| keep(*i as usize)) {
            if let Some(mut param) = store.input_mut(i, &*senv.db) {
                let named = match &param {
                    ProtoParameterMut::Basic(p) => !p.is_name_undefined(),
                    ProtoParameterMut::Symbol(_) => true,
                };
                if named {
                    param.set_name_lock(true, &mut senv);
                }
            }
        }
    }

    /// Toggle the data-type lock on the return value (`setOutputLock`). A `true` value
    /// indicates that future analysis will not change the presence or data-type of the return
    /// value; a *void* return can be locked. Locking the output also locks the model.
    pub fn set_output_lock(&mut self, val: bool, env: &mut ProtoEnvMut<'_, '_>) {
        if val {
            self.flags |= pf::MODELLOCK; // Locking output locks the model
        }
        if let Some(store) = self.store.as_mut() {
            store.output_mut().set_type_lock(val, env.types);
        }
    }

    /// Clear the input parameters that have not been locked (`clearUnlockedInput`).
    pub fn clear_unlocked_input(&mut self, env: &mut ProtoEnvMut<'_, '_>) {
        if self.is_input_locked(&env.view()) {
            return;
        }
        let mut senv = env.store_env();
        if let Some(store) = self.store.as_mut() {
            store.clear_all_inputs(&mut senv);
        }
    }

    /// Clear the return value if it has not been locked (`clearUnlockedOutput`); a size-locked
    /// return value is reset to its `unknown` data-type.
    ///
    /// # Errors
    /// No store, or the factory cannot build a data-type.
    pub fn clear_unlocked_output(&mut self, env: &mut ProtoEnvMut<'_, '_>) -> CoreResult<()> {
        let has_model = self.model.is_some();
        let store = self.store.as_mut().ok_or_else(|| CoreError::low("Prototype has no parameter storage"))?;
        let out = store.output();
        if out.is_type_locked() {
            if out.is_size_type_locked() && has_model {
                store.output_mut().reset_size_lock_type(env.types)?;
            }
        } else {
            store.clear_output(&mut env.store_env())?;
        }
        self.return_bytes_consumed = 0;
        Ok(())
    }

    /// Clear all input parameters regardless of lock (`clearInput`).
    pub fn clear_input(&mut self, env: &mut ProtoEnvMut<'_, '_>) {
        let mut senv = env.store_env();
        if let Some(store) = self.store.as_mut() {
            store.clear_all_inputs(&mut senv);
        }
        self.flags &= !pf::VOIDINPUTLOCK; // If a void was locked in clear it
    }

    // ----------------------------------------------------------------------------------------
    // Parameter updates
    // ----------------------------------------------------------------------------------------

    /// Make sure any `this` parameter is explicitly marked, if the model calls for one
    /// (`updateThisPointer`). Called after a new prototype is established.
    fn update_this_pointer(&mut self, env: &mut ProtoEnvMut<'_, '_>) {
        if !self.model.is_some_and(|m| env.arch.model(m).has_this_pointer()) {
            return;
        }
        let num_inputs = self.num_params(env.db);
        if num_inputs == 0 {
            return;
        }
        let mut index = 0;
        let view = env.view();
        if self.param(0, &view).is_some_and(|p| p.is_hidden_return(view.params())) {
            if num_inputs < 2 {
                return;
            }
            index = 1;
        }
        let mut senv = env.store_env();
        let Some(store) = self.store.as_mut() else { return };
        if let Some(mut param) = store.input_mut(index, &*senv.db) {
            param.set_this_pointer(true, &mut senv);
        }
    }

    /// Mark the prototype as one of custom storage (`ATTRIB_CUSTOM` of `FuncProto::decode`): a
    /// function whose program record has `hasCustomVariableStorage` is sent so even when the
    /// stored storage is what the model assigns.
    pub fn mark_custom_storage(&mut self) {
        self.flags |= pf::CUSTOM_STORAGE;
    }

    /// Put parameter storage that the model did not assign into the prototype, as a function whose
    /// program record keeps custom storage (`FunctionPrototype.custom`, `HighFunctionDBUtil.
    /// commitParamsToDatabase`'s `CUSTOM_STORAGE` update) has it: `output` is the return value's
    /// address (`None` leaves it), `inputs` the address of every input parameter in order. Names,
    /// data-types and the types' locks stay; only the storage changes. The prototype is marked
    /// `custom` (`custom_storage`) when any address differs from the one the model gave. Nothing
    /// happens, and `false` is returned, when the number of inputs differs from `inputs`, or an
    /// input is a hidden return, `this` or indirect-storage parameter (whose markup the pieces
    /// here do not carry).
    ///
    /// # Errors
    /// No store, or the store refuses a parameter.
    pub fn set_custom_storage(
        &mut self,
        output: Option<Address>,
        inputs: &[Address],
        env: &mut ProtoEnvMut<'_, '_>,
    ) -> CoreResult<bool> {
        self.set_custom_storage_sized(output, inputs, &[], env)
    }

    /// [`set_custom_storage`](Self::set_custom_storage) for storage whose size may differ from its data-type's:
    /// `storage_sizes[i]` is the size of the storage of input `i` when it is a floating-point parameter that the
    /// client sends with a logical size (`MappedEntry.encode`: a storage of another size than an
    /// `AbstractFloatDataType`'s is encoded with `logicalsize` = the type's length). The decompiler reads
    /// that as a float extension: the storage's register, `q0:16` for a `double`, joined down to the type's size.
    /// An entry that is `None` (or missing), or a parameter whose type is not a float, keeps the plain address.
    ///
    /// # Errors
    /// No store, or the store refuses a parameter.
    pub fn set_custom_storage_sized(
        &mut self,
        output: Option<Address>,
        inputs: &[Address],
        storage_sizes: &[Option<u32>],
        env: &mut ProtoEnvMut<'_, '_>,
    ) -> CoreResult<bool> {
        if inputs.len() != self.num_params(env.db) {
            return Ok(false);
        }
        let mut pieces = Vec::with_capacity(inputs.len());
        let mut differs = false;
        // (slot, the storage size, the type's size): the addresses that take a float extension
        let mut extend = Vec::new();
        {
            let view = env.view();
            let penv = view.params();
            for (i, addr) in inputs.iter().enumerate() {
                let Some(p) = self.param(i, &view) else { return Ok(false) };
                if p.is_hidden_return(penv) || p.is_this_pointer(penv) || p.is_indirect_storage(penv) {
                    return Ok(false);
                }
                if let Some(Some(real)) = storage_sizes.get(i) {
                    let logical = p.size(penv);
                    if env.types.get(p.ty(penv)).metatype() == Metatype::Float && logical > 0 && logical != *real as i32 {
                        extend.push((i, *real as i32, logical));
                    }
                }
                differs |= p.address(penv) != *addr;
                pieces.push((p.name(penv).to_string(), ParameterPieces { addr: *addr, ty: Some(p.ty(penv)), flags: 0 }));
            }
            if let (Some(addr), Some(out)) = (output.as_ref(), self.output()) {
                if !out.address(penv).is_invalid() && out.address(penv) != *addr {
                    differs = true;
                }
            }
        }
        for (i, real, logical) in extend {
            let addr = env.arch.spaces_mut().construct_float_extension_address(&pieces[i].1.addr, real, logical)?;
            differs |= addr != pieces[i].1.addr;
            pieces[i].1.addr = addr;
        }
        if !differs {
            return Ok(false);
        }
        let mut senv = env.store_env();
        let store = self.store_mut()?;
        for (i, (name, piece)) in pieces.iter().enumerate() {
            store.set_input(i, name, piece, &mut senv)?;
        }
        if let Some(addr) = output {
            let out = store.output();
            if !out.address().is_invalid() {
                let piece = ParameterPieces { addr, ty: Some(out.ty()), flags: out.flags() };
                store.set_output(&piece)?;
            }
        }
        self.flags |= pf::CUSTOM_STORAGE;
        Ok(true)
    }

    /// Give the input parameters the model assigned a float extension (`ParamEntry.getAddrBySlot`
    /// with `smallsize_floatext`: the join of a register with a logical size of the data-type's)
    /// the register itself, as large as the data-type. The client does that for a parameter whose
    /// data-type is not itself a floating-point type, such as a typedef of one (`MappedEntry.encode`
    /// sends a logical size only for an `AbstractFloatDataType`): the parameter's symbol is mapped
    /// at the register for the data-type's size, and the decompiler sees no float extension.
    /// `wanted` says which parameters (by position) take this. The prototype is not marked custom.
    ///
    /// # Errors
    /// No store, or the store refuses a parameter.
    pub fn unjoin_float_extensions(&mut self, wanted: &dyn Fn(usize) -> bool, env: &mut ProtoEnvMut<'_, '_>) -> CoreResult<bool> {
        let mut changes = Vec::new();
        {
            let view = env.view();
            let penv = view.params();
            let spaces = env.arch.spaces();
            for i in 0..self.num_params(env.db) {
                let Some(p) = self.param(i, &view) else { continue };
                if !wanted(i) || p.is_hidden_return(penv) || p.is_this_pointer(penv) || p.is_indirect_storage(penv) {
                    continue;
                }
                let addr = p.address(penv);
                if !addr.is_join(spaces) {
                    continue;
                }
                let Ok(rec) = spaces.find_join(addr.offset) else { continue };
                if !rec.is_float_extension() {
                    continue;
                }
                let piece = ParameterPieces { addr: rec.piece(0).addr(), ty: Some(p.ty(penv)), flags: 0 };
                changes.push((i, p.name(penv).to_string(), piece));
            }
        }
        if changes.is_empty() {
            return Ok(false);
        }
        let mut senv = env.store_env();
        let store = self.store_mut()?;
        for (i, name, piece) in &changes {
            store.set_input(*i, name, piece, &mut senv)?;
        }
        Ok(true)
    }

    /// Merge the pieces of the parameters and return value that the model joined the way the Java client
    /// merges them (`ParameterPieces.mergeSequence`, [`JoinRecord::merge_sequence_as_client`]). The
    /// decompiler is sent the client's storage for a function, and the client calls a merged range of
    /// registers a register when a register starts there and is big enough: a 10-byte float the model
    /// put in `s0:4,s1:4,s2:2` is stored at `q0:10`. A join the merge leaves alone is kept. Returns
    /// `true` if any storage changed.
    ///
    /// # Errors
    /// No store, or the store refuses a parameter.
    pub fn merge_joins_as_client(&mut self, env: &mut ProtoEnvMut<'_, '_>) -> CoreResult<bool> {
        // (slot, name, type, merged pieces); the return value is slot `None`
        let mut changes: Vec<(Option<usize>, String, Option<TypeId>, u32, Vec<VarnodeData>)> = Vec::new();
        {
            let view = env.view();
            let penv = view.params();
            let spaces = env.arch.spaces();
            let regs = env.arch.program();
            let merged = |addr: &Address| -> Option<Vec<VarnodeData>> {
                if addr.is_invalid() || !addr.is_join(spaces) {
                    return None;
                }
                let rec = spaces.find_join(addr.offset).ok()?;
                if rec.num_pieces() < 2 {
                    return None;
                }
                let mut pieces = rec.pieces().to_vec();
                JoinRecord::merge_sequence_as_client(&mut pieces, spaces, regs);
                (pieces.len() != rec.num_pieces()).then_some(pieces)
            };
            for i in 0..self.num_params(env.db) {
                let Some(p) = self.param(i, &view) else { continue };
                if p.is_hidden_return(penv) || p.is_this_pointer(penv) || p.is_indirect_storage(penv) {
                    continue;
                }
                if let Some(pieces) = merged(&p.address(penv)) {
                    changes.push((Some(i), p.name(penv).to_string(), Some(p.ty(penv)), 0, pieces));
                }
            }
            if let Some(out) = self.output() {
                if let Some(pieces) = merged(&out.address(penv)) {
                    changes.push((None, String::new(), Some(out.ty(penv)), self.store.as_ref().map_or(0, |s| s.output().flags()), pieces));
                }
            }
        }
        if changes.is_empty() {
            return Ok(false);
        }
        let mut resolved = Vec::with_capacity(changes.len());
        for (slot, name, ty, flags, pieces) in changes {
            let addr = if pieces.len() == 1 {
                pieces[0].addr()
            } else {
                env.arch.spaces_mut().find_add_join(&pieces, 0)?.unified().addr()
            };
            resolved.push((slot, name, ParameterPieces { addr, ty, flags }));
        }
        let mut senv = env.store_env();
        let store = self.store_mut()?;
        for (slot, name, piece) in &resolved {
            match slot {
                Some(i) => store.set_input(*i, name, piece, &mut senv)?,
                None => store.set_output(piece)?,
            }
        }
        Ok(true)
    }

    /// Name the hidden return pointer parameters (`rethidden`, what `updateAllTypes` calls the one
    /// it creates) `name`. A client that has the function's own `__return_storage_ptr__`
    /// auto-parameter sends it as a symbol, whose name the decompiler keeps. Returns `true` if a
    /// parameter was renamed.
    ///
    /// # Errors
    /// No store, or the store refuses the parameter.
    pub fn rename_hidden_return(&mut self, name: &str, env: &mut ProtoEnvMut<'_, '_>) -> CoreResult<bool> {
        let mut changes = Vec::new();
        {
            let view = env.view();
            let penv = view.params();
            for i in 0..self.num_params(env.db) {
                let Some(p) = self.param(i, &view) else { continue };
                if !p.is_hidden_return(penv) || p.name(penv) == name {
                    continue;
                }
                let flags = piece_flags::HIDDENRETPARM
                    | if p.is_type_locked(penv) { piece_flags::TYPELOCK } else { 0 }
                    | if p.is_name_locked(penv) { piece_flags::NAMELOCK } else { 0 };
                changes.push((i, ParameterPieces { addr: p.address(penv), ty: Some(p.ty(penv)), flags }));
            }
        }
        if changes.is_empty() {
            return Ok(false);
        }
        let mut senv = env.store_env();
        let store = self.store_mut()?;
        for (i, piece) in &changes {
            store.set_input(*i, name, piece, &mut senv)?;
        }
        Ok(true)
    }

    /// Update the return value from the data-flow's trial (`updateOutputTypes`). If the output
    /// is locked nothing changes. Otherwise a return value is created from the trial, taking
    /// the data-type of the varnode; with no trial the old return value is removed. A
    /// size-locked output takes the trial's data-type as an override.
    ///
    /// # Errors
    /// No store, or the override is refused.
    pub fn update_output_types(&mut self, trial: Option<&OutputTrial>, env: &mut ProtoEnvMut<'_, '_>) -> CoreResult<()> {
        let store = self.store_mut()?;
        let out = store.output();
        if !out.is_type_locked() {
            if trial.is_none() {
                return store.clear_output(&mut env.store_env());
            }
        } else if out.is_size_type_locked() {
            let Some(t) = trial else { return Ok(()) };
            let (addr, size) = (out.address(), out.size(env.types));
            if t.addr == addr && t.size == size {
                store.output_mut().override_size_lock_type(t.ty, env.types)?;
            }
            return Ok(());
        } else {
            return Ok(()); // Locked
        }
        let Some(t) = trial else { return Ok(()) };
        // If we reach here, output is not locked, not sizelocked, and there is a valid trial
        store.set_output(&ParameterPieces { addr: t.addr, ty: Some(t.ty), flags: 0 })
    }

    /// As [`update_output_types`](Self::update_output_types), but the data-type is not stored:
    /// an `unknown` data-type of the trial's size is built from the factory
    /// (`updateOutputNoTypes`).
    ///
    /// # Errors
    /// No store, or the factory cannot build the data-type.
    pub fn update_output_no_types(&mut self, trial: Option<&OutputTrial>, env: &mut ProtoEnvMut<'_, '_>) -> CoreResult<()> {
        if self.is_output_locked(&env.view()) {
            return Ok(());
        }
        let store = self.store_mut()?;
        let Some(t) = trial else {
            return store.clear_output(&mut env.store_env());
        };
        let ty = env.types.get_base(t.size, Metatype::Unknown)?;
        store.set_output(&ParameterPieces { addr: t.addr, ty: Some(ty), flags: 0 })
    }

    /// Replace the input parameters by the given pieces, one parameter per piece, in order, and
    /// mark the `this` pointer: the part of `updateInputTypes` / `updateInputNoTypes` that
    /// follows from the choice of trials. If the input is locked nothing changes.
    ///
    /// # Errors
    /// No store, or the store refuses a parameter.
    pub fn update_input_from_pieces(&mut self, pieces: &[ParameterPieces], env: &mut ProtoEnvMut<'_, '_>) -> CoreResult<()> {
        if self.is_input_locked(&env.view()) {
            return Ok(()); // Input is locked, do no updating
        }
        {
            let mut senv = env.store_env();
            let store = self.store_mut()?;
            store.clear_all_inputs(&mut senv);
            for (count, piece) in pieces.iter().enumerate() {
                store.set_input(count, "", piece, &mut senv)?;
            }
        }
        self.update_this_pointer(env);
        Ok(())
    }

    /// Set the entire prototype from a list of names and data-types (`updateAllTypes`). Storage
    /// locations and hidden return parameters are calculated, creating a complete prototype;
    /// existing locks are overridden. If storage cannot be assigned the prototype is marked as
    /// having input errors.
    ///
    /// # Errors
    /// No model or store, or a failure other than unassignable storage.
    pub fn update_all_types(&mut self, proto: &PrototypePieces, env: &mut ProtoEnvMut<'_, '_>) -> CoreResult<()> {
        let model = self.model;
        self.set_model(model, env.arch); // This resets extrapop
        {
            let mut senv = env.store_env();
            let store = self.store_mut()?;
            store.clear_all_inputs(&mut senv);
            store.clear_output(&mut senv)?;
        }
        self.flags &= !pf::VOIDINPUTLOCK;
        self.set_dotdotdot(proto.first_var_arg_slot >= 0);

        // Calculate what memory locations hold each type
        let model = model.ok_or_else(|| CoreError::low("Prototype has no model"))?;
        let mut pieces = Vec::new();
        match env.arch.assign_parameter_storage(model, env.types, proto, &mut pieces, false) {
            Ok(()) => {
                let mut senv = env.store_env();
                let store = self.store_mut()?;
                store.set_output(&pieces[0])?;
                let mut j = 0;
                for i in 1..pieces.len() {
                    if pieces[i].flags & piece_flags::HIDDENRETPARM != 0 {
                        store.set_input(i - 1, "rethidden", &pieces[i], &mut senv)?;
                        continue; // increment i but not j
                    }
                    let nm = proto.innames.get(j).map_or("", String::as_str);
                    store.set_input(i - 1, nm, &pieces[i], &mut senv)?;
                    j += 1;
                }
            }
            Err(CoreError::ParamUnassigned(_)) => self.flags |= pf::ERROR_INPUTPARAM,
            Err(e) => return Err(e),
        }
        self.update_this_pointer(env);
        Ok(())
    }

    /// Set the full prototype from a model, names and data-types (`setPieces`). Input and output
    /// are both assumed locked.
    ///
    /// # Errors
    /// See [`update_all_types`](Self::update_all_types).
    pub fn set_pieces(&mut self, pieces: &PrototypePieces, env: &mut ProtoEnvMut<'_, '_>) -> CoreResult<()> {
        if let Some(m) = pieces.model {
            self.set_model(Some(m), env.arch);
        }
        self.update_all_types(pieces, env)?;
        self.set_input_lock(true, env);
        self.set_output_lock(true, env);
        self.set_model_lock(true);
        Ok(())
    }

    /// The raw pieces of the prototype as stand-alone values (`getPieces`): model, names and
    /// data-types. `None` if the prototype has no store (C++ leaves the pieces untouched).
    pub fn pieces(&self, env: &ProtoEnv<'_, '_>) -> Option<PrototypePieces> {
        let store = self.store.as_ref()?;
        let num = store.num_inputs(env.db);
        let mut pieces = PrototypePieces {
            model: self.model,
            name: String::new(),
            outtype: store.output().ty(),
            intypes: Vec::with_capacity(num),
            innames: Vec::with_capacity(num),
            first_var_arg_slot: if self.is_dotdotdot() { num as i32 } else { -1 },
        };
        for i in 0..num {
            let param = store.input(i, env.db)?;
            pieces.intypes.push(param.ty(env.params()));
            pieces.innames.push(param.name(env.params()).to_string());
        }
        Some(pieces)
    }

    /// Prepend `paramshift` input parameters of data-type `xunknown4` (`paramShift`). If the
    /// inputs were locked the existing parameters are preserved after them. The result always
    /// has an internal store, and its input is locked.
    ///
    /// # Errors
    /// No model or store, or storage cannot be assigned.
    pub fn param_shift(&mut self, paramshift: i32, env: &mut ProtoEnvMut<'_, '_>) -> CoreResult<()> {
        let (Some(model), Some(_)) = (self.model, &self.store) else {
            return Err(CoreError::low("Cannot parameter shift without a model"));
        };
        let view = env.view();
        let outtype = if self.is_output_locked(&view) {
            self.output_type().ok_or_else(|| CoreError::low("Prototype has no parameter storage"))?
        } else {
            env.types.get_type_void()?
        };
        let mut proto = PrototypePieces {
            model: Some(model),
            name: String::new(),
            outtype,
            intypes: Vec::new(),
            innames: Vec::new(),
            first_var_arg_slot: -1,
        };
        let extra = env.types.get_base(4, Metatype::Unknown)?; // The extra parameters have this type
        for _ in 0..paramshift {
            proto.innames.push(String::new());
            proto.intypes.push(extra);
        }
        let view = env.view();
        if self.is_input_locked(&view) {
            // Copy in the original parameter types
            for i in 0..self.num_params(env.db) {
                if let Some(param) = self.param(i, &view) {
                    proto.innames.push(param.name(view.params()).to_string());
                    proto.intypes.push(param.ty(view.params()));
                }
            }
        } else {
            proto.first_var_arg_slot = paramshift;
        }

        // Reassign the storage locations for this new parameter list
        let mut pieces = Vec::new();
        env.arch.assign_parameter_storage(model, env.types, &proto, &mut pieces, false)?;

        // This routine always converts this to have a ProtoStoreInternal
        let void = env.types.get_type_void()?;
        let mut store = ProtoStore::Internal(ProtoStoreInternal::new(void));
        store.set_output(&pieces[0])?;
        {
            let mut senv = env.store_env();
            let mut j = 0;
            for i in 1..pieces.len() {
                if pieces[i].flags & piece_flags::HIDDENRETPARM != 0 {
                    store.set_input(i - 1, "rethidden", &pieces[i], &mut senv)?;
                    continue; // increment i but not j
                }
                let nm = proto.innames.get(j).map_or("", String::as_str);
                store.set_input(j, nm, &pieces[i], &mut senv)?;
                j += 1;
            }
        }
        self.store = Some(store);
        self.set_input_lock(true, env);
        self.set_dotdotdot(proto.first_var_arg_slot >= 0);
        Ok(())
    }

    // ----------------------------------------------------------------------------------------
    // Effects and storage queries
    // ----------------------------------------------------------------------------------------

    /// The side-effects of the function on non-parameter storage: the prototype's own list if it
    /// has one, else the model's (`effectBegin`..`effectEnd`).
    pub fn effects<'e>(&'e self, env: &ProtoEnv<'e, '_>) -> &'e [EffectRecord] {
        if self.effectlist.is_empty() {
            return self.model_of(env).map_or(&[], ProtoModel::effects);
        }
        &self.effectlist
    }

    /// The locations that may hold *trash* values: the prototype's own list if it has one, else
    /// the model's (`trashBegin`..`trashEnd`).
    pub fn likely_trash<'e>(&'e self, env: &ProtoEnv<'e, '_>) -> &'e [VarnodeData] {
        if self.likelytrash.is_empty() {
            return self.model_of(env).map_or(&[], ProtoModel::likely_trash);
        }
        &self.likelytrash
    }

    /// The model's internal storage locations (`internalBegin`..`internalEnd`).
    pub fn internal_storage<'e>(&self, env: &ProtoEnv<'e, '_>) -> &'e [VarnodeData] {
        self.model_of(env).map_or(&[], ProtoModel::internal_storage)
    }

    /// The effect of the function on a storage location that is active before and after a call
    /// (`hasEffect`).
    pub fn has_effect(&self, addr: &Address, size: i32, env: &ProtoEnv<'_, '_>) -> EffectKind {
        if self.effectlist.is_empty() {
            return self.model_of(env).map_or(EffectKind::Unknown, |m| m.has_effect(env.arch.spaces(), addr, size));
        }
        ProtoModel::lookup_effect(&self.effectlist, env.arch.spaces(), addr, size)
    }

    /// Derive the most likely inputs from a list of input trials (`deriveInputMap`): trials are
    /// sorted and marked used or not.
    ///
    /// # Errors
    /// No model, or the model's list fails.
    pub fn derive_input_map(&self, active: &mut ParamActive, env: &ProtoEnv<'_, '_>) -> CoreResult<()> {
        self.req_model(env)?.derive_input_map(env.arch.spaces(), active)
    }

    /// Sort the trials of a varargs call so the fixed arguments come first
    /// (`ParamActive::sortFixedPosition`), in the order of this prototype's model.
    ///
    /// # Errors
    /// No model.
    pub fn sort_fixed_position(&self, active: &mut ParamActive, env: &ProtoEnv<'_, '_>) -> CoreResult<()> {
        self.req_model(env)?.sort_fixed_position(active);
        Ok(())
    }

    /// Derive the most likely return value from a list of output trials (`deriveOutputMap`).
    ///
    /// # Errors
    /// No model, or the model's list fails.
    pub fn derive_output_map(&self, active: &mut ParamActive, env: &ProtoEnv<'_, '_>) -> CoreResult<()> {
        self.req_model(env)?.derive_output_map(env.arch.spaces(), active)
    }

    fn req_model<'e>(&self, env: &ProtoEnv<'e, '_>) -> CoreResult<&'e ProtoModel> {
        self.model_of(env).ok_or_else(|| CoreError::low("Prototype has no model"))
    }

    /// Can the two (hi/lo) input locations be replaced by a single logical parameter
    /// (`checkInputJoin`)?
    pub fn check_input_join(&self, hiaddr: &Address, hisize: i32, loaddr: &Address, losize: i32, env: &ProtoEnv<'_, '_>) -> bool {
        self.model_of(env).is_some_and(|m| m.check_input_join(env.arch.spaces(), hiaddr, hisize, loaddr, losize))
    }

    /// Does it make sense to split an input storage location into two parameters
    /// (`checkInputSplit`)?
    pub fn check_input_split(&self, loc: &Address, size: i32, splitpoint: i32, env: &ProtoEnv<'_, '_>) -> bool {
        self.model_of(env).is_some_and(|m| m.check_input_split(env.arch.spaces(), loc, size, splitpoint))
    }

    /// Decide whether a storage location could be, or could hold, an input parameter
    /// (`characterizeAsInputParam`). With locked input the current parameters are checked,
    /// otherwise the model. A prototype with no model answers [`Containment::None`].
    pub fn characterize_as_input_param(&self, addr: &Address, size: i32, env: &ProtoEnv<'_, '_>) -> Containment {
        let spaces = env.arch.spaces();
        let pe = env.params();
        if !self.is_dotdotdot() {
            // If the proto is varargs, go straight to the model
            if self.flags & pf::VOIDINPUTLOCK != 0 {
                return Containment::None;
            }
            let num = self.num_params(env.db);
            if num > 0 {
                let mut locktest = false; // Have tested against locked symbol
                let mut res_contains = false;
                let mut res_contained_by = false;
                for i in 0..num {
                    let Some(param) = self.param(i, env) else { continue };
                    if !param.is_type_locked(pe) {
                        continue;
                    }
                    locktest = true;
                    let iaddr = param.address(pe);
                    // If the parameter already exists, the varnode must be justified in the
                    // parameter relative to the endianness of the space, irregardless of the
                    // forceleft flag
                    match iaddr.justified_contain(spaces, param.size(pe), addr, size, false) {
                        Some(0) => return Containment::ContainsJustified,
                        Some(off) if off > 0 => res_contains = true,
                        _ => {}
                    }
                    if iaddr.contained_by(param.size(pe), addr, size) {
                        res_contained_by = true;
                    }
                }
                if locktest {
                    if res_contains {
                        return Containment::ContainsUnjustified;
                    }
                    if res_contained_by {
                        return Containment::ContainedBy;
                    }
                    return Containment::None;
                }
            }
        }
        self.model_of(env).map_or(Containment::None, |m| m.characterize_as_input_param(spaces, addr, size))
    }

    /// Decide whether a storage location could be, or could hold, the return value
    /// (`characterizeAsOutput`). With a locked output the current storage is checked, otherwise
    /// the model.
    pub fn characterize_as_output(&self, addr: &Address, size: i32, env: &ProtoEnv<'_, '_>) -> Containment {
        let spaces = env.arch.spaces();
        let pe = env.params();
        if self.is_output_locked(env) {
            let Some(out) = self.output() else { return Containment::None };
            if env.types.get(out.ty(pe)).metatype() == Metatype::Void {
                return Containment::None;
            }
            let iaddr = out.address(pe);
            // If the output is locked, the varnode must be justified in the location relative
            // to the endianness of the space, irregardless of the forceleft flag
            match iaddr.justified_contain(spaces, out.size(pe), addr, size, false) {
                Some(0) => return Containment::ContainsJustified,
                Some(off) if off > 0 => return Containment::ContainsUnjustified,
                _ => {}
            }
            if iaddr.contained_by(out.size(pe), addr, size) {
                return Containment::ContainedBy;
            }
            return Containment::None;
        }
        self.model_of(env).map_or(Containment::None, |m| m.characterize_as_output(spaces, addr, size))
    }

    /// Decide whether a storage location could be an input parameter (`possibleInputParam`).
    /// With locked input the location must match a current parameter, otherwise it must be
    /// possible under the model.
    pub fn possible_input_param(&self, addr: &Address, size: i32, env: &ProtoEnv<'_, '_>) -> bool {
        let spaces = env.arch.spaces();
        let pe = env.params();
        if !self.is_dotdotdot() {
            // If the proto is varargs, go straight to the model
            if self.flags & pf::VOIDINPUTLOCK != 0 {
                return false;
            }
            let num = self.num_params(env.db);
            if num > 0 {
                let mut locktest = false; // Have tested against locked symbol
                for i in 0..num {
                    let Some(param) = self.param(i, env) else { continue };
                    if !param.is_type_locked(pe) {
                        continue;
                    }
                    locktest = true;
                    let iaddr = param.address(pe);
                    // If the parameter already exists, the varnode must be justified in the
                    // parameter relative to the endianness of the space
                    if iaddr.justified_contain(spaces, param.size(pe), addr, size, false) == Some(0) {
                        return true;
                    }
                }
                if locktest {
                    return false;
                }
            }
        }
        self.model_of(env).is_some_and(|m| m.possible_input_param(spaces, addr, size))
    }

    /// Decide whether a storage location could be a return value (`possibleOutputParam`).
    pub fn possible_output_param(&self, addr: &Address, size: i32, env: &ProtoEnv<'_, '_>) -> bool {
        let spaces = env.arch.spaces();
        let pe = env.params();
        if self.is_output_locked(env) {
            let Some(out) = self.output() else { return false };
            if env.types.get(out.ty(pe)).metatype() == Metatype::Void {
                return false;
            }
            // If the output is locked, the varnode must be justified in the location relative
            // to the endianness of the space, irregardless of the forceleft flag
            return out.address(pe).justified_contain(spaces, out.size(pe), addr, size, false) == Some(0);
        }
        self.model_of(env).is_some_and(|m| m.possible_output_param(spaces, addr, size))
    }

    /// If the storage is contained in a normal input parameter but unjustified within it (the
    /// least significant bytes are not used), the full parameter location
    /// (`unjustifiedInputParam`). With locked input the check is against the current parameters,
    /// otherwise against the model.
    pub fn unjustified_input_param(&self, addr: &Address, size: i32, env: &ProtoEnv<'_, '_>) -> Option<VarnodeData> {
        let spaces = env.arch.spaces();
        let pe = env.params();
        if !self.is_dotdotdot() {
            // If the proto is varargs, go straight to the model
            if self.flags & pf::VOIDINPUTLOCK != 0 {
                return None;
            }
            let num = self.num_params(env.db);
            if num > 0 {
                let mut locktest = false; // Have tested against locked symbol
                for i in 0..num {
                    let Some(param) = self.param(i, env) else { continue };
                    if !param.is_type_locked(pe) {
                        continue;
                    }
                    locktest = true;
                    let iaddr = param.address(pe);
                    // If the parameter already exists, test if addr/size is improperly contained
                    match iaddr.justified_contain(spaces, param.size(pe), addr, size, false) {
                        Some(0) => return None, // Contained but not improperly
                        Some(off) if off > 0 => {
                            return Some(VarnodeData::new(iaddr.space, iaddr.offset, param.size(pe) as u32));
                        }
                        _ => {}
                    }
                }
                if locktest {
                    return None;
                }
            }
        }
        self.model_of(env).and_then(|m| m.unjustified_input_param(spaces, addr, size))
    }

    /// The extension of a small value into the full input parameter container that the model
    /// assumes, and that container (`assumedInputExtension`).
    pub fn assumed_input_extension(&self, addr: &Address, size: i32, env: &ProtoEnv<'_, '_>) -> (OpCode, Option<VarnodeData>) {
        self.model_of(env)
            .map_or((OpCode::CpuiCopy, None), |m| m.assumed_input_extension(env.arch.spaces(), addr, size))
    }

    /// The extension of a small value into the full return value location that the model
    /// assumes, and that location (`assumedOutputExtension`).
    pub fn assumed_output_extension(&self, addr: &Address, size: i32, env: &ProtoEnv<'_, '_>) -> (OpCode, Option<VarnodeData>) {
        self.model_of(env)
            .map_or((OpCode::CpuiCopy, None), |m| m.assumed_output_extension(env.arch.spaces(), addr, size))
    }

    /// The biggest potential input parameter contained in the range (`getBiggestContainedInputParam`).
    ///
    /// With locked input the answer comes from the current parameters. C++ returns
    /// `res.size == 0` in that case, which says "found" when nothing was found and leaves the
    /// result unset; here the result is `Some` exactly when a parameter is contained.
    pub fn biggest_contained_input_param(&self, loc: &Address, size: i32, env: &ProtoEnv<'_, '_>) -> Option<VarnodeData> {
        let pe = env.params();
        if !self.is_dotdotdot() {
            // If the proto is varargs, go straight to the model
            if self.flags & pf::VOIDINPUTLOCK != 0 {
                return None;
            }
            let num = self.num_params(env.db);
            if num > 0 {
                let mut locktest = false; // Have tested against locked symbol
                let mut res = VarnodeData::new(loc.space, loc.offset, 0);
                for i in 0..num {
                    let Some(param) = self.param(i, env) else { continue };
                    if !param.is_type_locked(pe) {
                        continue;
                    }
                    locktest = true;
                    let iaddr = param.address(pe);
                    let psize = param.size(pe);
                    if iaddr.contained_by(psize, loc, size) && psize > res.size as i32 {
                        res = VarnodeData::new(iaddr.space, iaddr.offset, psize as u32);
                    }
                }
                if locktest {
                    return (res.size != 0).then_some(res);
                }
            }
        }
        self.model_of(env).and_then(|m| m.biggest_contained_input_param(loc, size))
    }

    /// The biggest potential return value location contained in the range
    /// (`getBiggestContainedOutput`).
    pub fn biggest_contained_output(&self, loc: &Address, size: i32, env: &ProtoEnv<'_, '_>) -> Option<VarnodeData> {
        let pe = env.params();
        if self.is_output_locked(env) {
            let out = self.output()?;
            if env.types.get(out.ty(pe)).metatype() == Metatype::Void {
                return None;
            }
            let iaddr = out.address(pe);
            if iaddr.contained_by(out.size(pe), loc, size) {
                return Some(VarnodeData::new(iaddr.space, iaddr.offset, out.size(pe) as u32));
            }
            return None;
        }
        self.model_of(env).and_then(|m| m.biggest_contained_output(loc, size))
    }

    /// The storage of the `this` pointer for a likely pointer data-type `dt`, which may be a
    /// pointer to void (`getThisPointerStorage`). As the storage may depend on the whole
    /// prototype, if it is not locked in, the prototype is assumed to take the data-type as its
    /// single input. The invalid address if the model has no `this` pointer.
    ///
    /// # Errors
    /// Storage assignment fails.
    pub fn this_pointer_storage(&self, dt: TypeId, env: &mut ProtoEnvMut<'_, '_>) -> CoreResult<Address> {
        let Some(model) = self.model else { return Ok(Address::invalid()) };
        if !env.arch.model(model).has_this_pointer() {
            return Ok(Address::invalid());
        }
        let outtype = self.output_type().ok_or_else(|| CoreError::low("Prototype has no parameter storage"))?;
        let proto = PrototypePieces {
            model: Some(model),
            name: String::new(),
            outtype,
            intypes: vec![dt],
            innames: Vec::new(),
            first_var_arg_slot: -1,
        };
        let mut res = Vec::new();
        env.arch.assign_parameter_storage(model, env.types, &proto, &mut res, true)?;
        for piece in res.iter().skip(1) {
            if piece.flags & piece_flags::HIDDENRETPARM != 0 {
                continue;
            }
            return Ok(piece.addr);
        }
        Ok(Address::invalid())
    }

    /// Can the prototype be safely restricted to match another without missing data-flow
    /// (`isCompatible`)?
    pub fn is_compatible(&self, op2: &FuncProto, env: &ProtoEnv<'_, '_>) -> bool {
        let (Some(a), Some(b)) = (self.model, op2.model) else { return false };
        if !ProtoModel::is_compatible(env.arch.models(), a, b) {
            return false;
        }
        if op2.is_output_locked(env) && self.is_output_locked(env) {
            let (Some(out1), Some(out2)) = (self.output(), op2.output()) else { return false };
            if !out1.same_storage_and_type(&out2, env.params()) {
                return false;
            }
        }
        if self.extrapop != EXTRAPOP_UNKNOWN && self.extrapop != op2.extrapop {
            return false;
        }
        if self.is_dotdotdot() != op2.is_dotdotdot() {
            // Mismatch in varargs
            if op2.is_dotdotdot() {
                // If this is a generic prototype, then the trials are still setup to recover
                // varargs even though the prototype hasn't been marked as varargs
                if self.is_input_locked(env) {
                    return false;
                }
            } else {
                return false;
            }
        }
        if self.injectid != op2.injectid {
            return false;
        }
        if (self.flags & (pf::IS_INLINE | pf::NO_RETURN)) != (op2.flags & (pf::IS_INLINE | pf::NO_RETURN)) {
            return false;
        }
        self.effectlist == op2.effectlist && self.likelytrash == op2.likelytrash
    }

    /// What the data-type layer compares and prints of a prototype (`getComparableFlags`, the
    /// model, the parameter data-types and the return data-type).
    pub fn summary(&self, env: &ProtoEnv<'_, '_>) -> ProtoSummary {
        let pe = env.params();
        let num = self.num_params(env.db);
        ProtoSummary {
            model_name: self.model_name(env).map(str::to_string),
            comparable_flags: self.comparable_flags(),
            params: (0..num).filter_map(|i| self.param(i, env)).map(|p| p.ty(pe)).collect(),
            output: self.output_type(),
        }
    }

    /// Print the prototype as a single line of text (`printRaw`), `funcname` being an identifier
    /// of the function.
    ///
    /// # Errors
    /// The writer fails.
    pub fn print_raw(&self, funcname: &str, w: &mut dyn fmt::Write, env: &ProtoEnv<'_, '_>) -> fmt::Result {
        let spaces = env.arch.spaces();
        let pe = env.params();
        match self.model_name(env) {
            Some(name) => write!(w, "{name} ")?,
            None => w.write_str("(no model) ")?,
        }
        if let Some(out) = self.output_type() {
            env.types.print_raw(out, spaces, w)?;
        }
        write!(w, " {funcname}(")?;
        let num = self.num_params(env.db);
        for i in 0..num {
            if i != 0 {
                w.write_char(',')?;
            }
            if let Some(param) = self.param(i, env) {
                env.types.print_raw(param.ty(pe), spaces, w)?;
            }
        }
        if self.is_dotdotdot() {
            if num != 0 {
                w.write_char(',')?;
            }
            w.write_str("...")?;
        }
        write!(w, ") extrapop={}", self.extrapop)
    }

    // ----------------------------------------------------------------------------------------
    // Marshalling
    // ----------------------------------------------------------------------------------------

    /// Encode the overriding effect records: those that differ from the model's list
    /// (`encodeEffect`).
    fn encode_effect(&self, encoder: &mut dyn Encoder, env: &ProtoEnv<'_, '_>) -> CoreResult<()> {
        if self.effectlist.is_empty() {
            return Ok(());
        }
        let model = self.req_model(env)?;
        let spaces = env.arch.spaces();
        let mut unaffected = Vec::new();
        let mut killed_by_call = Vec::new();
        let mut ret_addr = None;
        for rec in &self.effectlist {
            let kind = model.has_effect(spaces, &rec.address(), rec.size());
            if kind == rec.kind() {
                continue;
            }
            match rec.kind() {
                EffectKind::Unaffected => unaffected.push(rec),
                EffectKind::KilledByCall => killed_by_call.push(rec),
                EffectKind::ReturnAddress => ret_addr = Some(rec),
                EffectKind::Unknown => {}
            }
        }
        if !unaffected.is_empty() {
            encoder.open_element(ELEM_UNAFFECTED)?;
            for rec in unaffected {
                rec.encode(encoder, spaces)?;
            }
            encoder.close_element(ELEM_UNAFFECTED)?;
        }
        if !killed_by_call.is_empty() {
            encoder.open_element(ELEM_KILLEDBYCALL)?;
            for rec in killed_by_call {
                rec.encode(encoder, spaces)?;
            }
            encoder.close_element(ELEM_KILLEDBYCALL)?;
        }
        if let Some(rec) = ret_addr {
            encoder.open_element(ELEM_RETURNADDRESS)?;
            rec.encode(encoder, spaces)?;
            encoder.close_element(ELEM_RETURNADDRESS)?;
        }
        Ok(())
    }

    /// Encode the likely-trash locations that are not in the model's list (`encodeLikelyTrash`).
    fn encode_likely_trash(&self, encoder: &mut dyn Encoder, env: &ProtoEnv<'_, '_>) -> CoreResult<()> {
        if self.likelytrash.is_empty() {
            return Ok(());
        }
        let model = self.req_model(env)?;
        let spaces = env.arch.spaces();
        encoder.open_element(ELEM_LIKELYTRASH)?;
        for cur in &self.likelytrash {
            if model.likely_trash().binary_search(cur).is_ok() {
                continue; // Already exists in the model
            }
            encoder.open_element(ELEM_ADDR)?;
            spaces.encode_attributes(encoder, cur.space, cur.offset, Some(cur.size as i32))?;
            encoder.close_element(ELEM_ADDR)?;
        }
        encoder.close_element(ELEM_LIKELYTRASH)?;
        Ok(())
    }

    /// Encode the prototype as a `<prototype>` element (`encode`). This is everything under the
    /// control of the prototype, which may not include the input parameters: those are
    /// typically controlled by the function's symbol table scope.
    ///
    /// # Errors
    /// No model or store, an injection unknown to `fixups`, or an encoder failure.
    pub fn encode<P: PrototypeCodec + ?Sized>(
        &self,
        encoder: &mut dyn Encoder,
        env: &ProtoEnv<'_, '_>,
        protos: &P,
        fixups: &dyn CallFixupLibrary,
    ) -> CoreResult<()> {
        let model = self.req_model(env)?;
        let spaces = env.arch.spaces();
        encoder.open_element(ELEM_PROTOTYPE)?;
        encoder.write_string(ATTRIB_MODEL, model.name())?;
        if self.extrapop == EXTRAPOP_UNKNOWN {
            encoder.write_string(ATTRIB_EXTRAPOP, "unknown")?;
        } else {
            encoder.write_signed_integer(ATTRIB_EXTRAPOP, i64::from(self.extrapop))?;
        }
        if self.is_dotdotdot() {
            encoder.write_bool(ATTRIB_DOTDOTDOT, true)?;
        }
        if self.is_model_locked() {
            encoder.write_bool(ATTRIB_MODELLOCK, true)?;
        }
        if self.flags & pf::VOIDINPUTLOCK != 0 {
            encoder.write_bool(ATTRIB_VOIDLOCK, true)?;
        }
        if self.is_inline() {
            encoder.write_bool(ATTRIB_INLINE, true)?;
        }
        if self.is_no_return() {
            encoder.write_bool(ATTRIB_NORETURN, true)?;
        }
        if self.has_custom_storage() {
            encoder.write_bool(ATTRIB_CUSTOM, true)?;
        }
        if self.is_constructor() {
            encoder.write_bool(ATTRIB_CONSTRUCTOR, true)?;
        }
        if self.is_destructor() {
            encoder.write_bool(ATTRIB_DESTRUCTOR, true)?;
        }
        let store = self.store_ref()?;
        let outparam = store.output();
        encoder.open_element(ELEM_RETURNSYM)?;
        if outparam.is_type_locked() {
            encoder.write_bool(ATTRIB_TYPELOCK, true)?;
        }
        outparam.address().encode_with_size(encoder, spaces, outparam.size(env.types))?;
        env.types.encode_ref(outparam.ty(), encoder, &EncodeContext { spaces, protos })?;
        encoder.close_element(ELEM_RETURNSYM)?;
        self.encode_effect(encoder, env)?;
        self.encode_likely_trash(encoder, env)?;
        if self.injectid >= 0 {
            encoder.open_element(ELEM_INJECT)?;
            encoder.write_string(ATTRIB_CONTENT, &fixups.call_fixup_name(self.injectid)?)?;
            encoder.close_element(ELEM_INJECT)?;
        }
        store.encode(encoder, env, protos)?; // Store any internally backed prototyped symbols
        encoder.close_element(ELEM_PROTOTYPE)?;
        Ok(())
    }

    /// Merge the effect records read by [`decode`](Self::decode) into the model's list: the
    /// list becomes a complete override (`decodeEffect`).
    fn decode_effect(&mut self, env: &ProtoEnv<'_, '_>) -> CoreResult<()> {
        if self.effectlist.is_empty() {
            return Ok(());
        }
        let model = self.req_model(env)?;
        let spaces = env.arch.spaces();
        let tmp = std::mem::take(&mut self.effectlist);
        self.effectlist = model.effects().to_vec();
        let mut has_new = false;
        let list_size = self.effectlist.len();
        for rec in tmp {
            let off = ProtoModel::lookup_record(&self.effectlist, spaces, list_size, &rec.address(), rec.size());
            if off == -2 {
                return Err(CoreError::low("Partial overlap of prototype override with existing effects"));
            } else if off >= 0 {
                // Found matching record, change its type
                self.effectlist[off as usize] = rec;
            } else {
                self.effectlist.push(rec);
                has_new = true;
            }
        }
        if has_new {
            crate::decompiler::core::stl_sort::stl_sort_by(&mut self.effectlist, EffectRecord::less_by_address); // `std::sort`
        }
        Ok(())
    }

    /// Merge the likely-trash locations read by [`decode`](Self::decode) with the model's
    /// (`decodeLikelyTrash`).
    fn decode_likely_trash(&mut self, env: &ProtoEnv<'_, '_>) -> CoreResult<()> {
        if self.likelytrash.is_empty() {
            return Ok(());
        }
        let model = self.req_model(env)?;
        let tmp = std::mem::take(&mut self.likelytrash);
        self.likelytrash = model.likely_trash().to_vec();
        for v in tmp {
            if model.likely_trash().binary_search(&v).is_err() {
                self.likelytrash.push(v); // Add in the new register
            }
        }
        self.likelytrash.sort();
        Ok(())
    }

    /// Restore the prototype from a `<prototype>` element (`decode`). The backing store must
    /// already have been established with [`set_scope`](Self::set_scope) or
    /// [`set_internal`](Self::set_internal). An unknown child element is an error (C++ never
    /// consumes it and loops).
    ///
    /// # Errors
    /// No store, a malformed element, a missing `<returnsym>`, an unknown injection or an
    /// unresolvable data-type.
    pub fn decode<P: PrototypeCodec + ?Sized>(
        &mut self,
        decoder: &dyn Decoder,
        env: &mut ProtoEnvMut<'_, '_>,
        protos: &mut P,
        fixups: &dyn CallFixupLibrary,
    ) -> CoreResult<()> {
        // Model must be set first
        if self.store.is_none() {
            return Err(CoreError::low("Prototype storage must be set before restoring FuncProto"));
        }
        let mut model: Option<ModelId> = None;
        self.flags = 0;
        self.injectid = -1;
        let elem = decoder.open_element_with_id(ELEM_PROTOTYPE)?;
        let readextrapop = match ProtoModel::read_extrapop(decoder) {
            Ok(v) => Some(v),
            Err(CoreError::Decoder(DecoderError::MissingAttribute(_))) => None,
            Err(e) => return Err(e),
        };
        loop {
            let attrib = decoder.get_next_attribute_id()?;
            if attrib == 0 {
                break;
            }
            if attrib == ATTRIB_MODEL.id {
                let modelname = decoder.read_string()?;
                if modelname.is_empty() || modelname == "default" {
                    model = env.arch.default_model(); // Use the default model
                } else {
                    model = match env.arch.model_by_name(&modelname) {
                        Some(m) => Some(m),
                        None => Some(env.arch.create_unknown_model(&modelname)?), // placeholder behavior
                    };
                }
            } else if attrib == ATTRIB_MODELLOCK.id {
                if decoder.read_bool()? {
                    self.flags |= pf::MODELLOCK;
                }
            } else if attrib == ATTRIB_DOTDOTDOT.id {
                if decoder.read_bool()? {
                    self.flags |= pf::DOTDOTDOT;
                }
            } else if attrib == ATTRIB_VOIDLOCK.id {
                if decoder.read_bool()? {
                    self.flags |= pf::VOIDINPUTLOCK;
                }
            } else if attrib == ATTRIB_INLINE.id {
                if decoder.read_bool()? {
                    self.flags |= pf::IS_INLINE;
                }
            } else if attrib == ATTRIB_NORETURN.id {
                if decoder.read_bool()? {
                    self.flags |= pf::NO_RETURN;
                }
            } else if attrib == ATTRIB_CUSTOM.id {
                if decoder.read_bool()? {
                    self.flags |= pf::CUSTOM_STORAGE;
                }
            } else if attrib == ATTRIB_CONSTRUCTOR.id {
                if decoder.read_bool()? {
                    self.flags |= pf::IS_CONSTRUCTOR;
                }
            } else if attrib == ATTRIB_DESTRUCTOR.id && decoder.read_bool()? {
                self.flags |= pf::IS_DESTRUCTOR;
            }
        }
        if model.is_some() {
            // If a model was specified
            self.set_model(model, env.arch); // This sets extrapop to model default
        }
        if let Some(e) = readextrapop {
            self.extrapop = e; // If explicitly set
        }

        let sub = decoder.peek_element()?;
        if sub == 0 {
            return Err(CoreError::low("Missing <returnsym> tag"));
        }
        let mut outpieces = ParameterPieces::default();
        let mut outputlock = false;
        if sub == ELEM_RETURNSYM.id {
            decoder.open_element()?;
            loop {
                let attrib = decoder.get_next_attribute_id()?;
                if attrib == 0 {
                    break;
                }
                if attrib == ATTRIB_TYPELOCK.id {
                    outputlock = decoder.read_bool()?;
                }
            }
            let regs = env.arch.program();
            outpieces.addr = Address::decode(decoder, env.arch.spaces_mut(), regs)?;
            let mut ctx = DecodeContext { spaces: env.arch.spaces_mut(), regs, protos: &mut *protos };
            outpieces.ty = Some(env.types.decode_type(decoder, &mut ctx)?);
            decoder.close_element(sub)?;
        } else if sub == ELEM_ADDR.id {
            // Old-style specification of return (supported partially for backward compat)
            let regs = env.arch.program();
            outpieces.addr = Address::decode(decoder, env.arch.spaces_mut(), regs)?;
            let mut ctx = DecodeContext { spaces: env.arch.spaces_mut(), regs, protos: &mut *protos };
            outpieces.ty = Some(env.types.decode_type(decoder, &mut ctx)?);
        } else {
            return Err(CoreError::low("Missing <returnsym> tag"));
        }
        {
            let store = self.store_mut()?;
            store.set_output(&outpieces)?; // output may be missing storage at this point but ProtoStore should fillin
            store.output_mut().set_type_lock(outputlock, env.types);
        }

        if self.flags & pf::VOIDINPUTLOCK != 0 || self.is_output_locked(&env.view()) {
            self.flags |= pf::MODELLOCK;
        }

        loop {
            let sub = decoder.peek_element()?;
            if sub == 0 {
                break;
            }
            if sub == ELEM_UNAFFECTED.id || sub == ELEM_KILLEDBYCALL.id || sub == ELEM_RETURNADDRESS.id {
                let kind = if sub == ELEM_UNAFFECTED.id {
                    EffectKind::Unaffected
                } else if sub == ELEM_KILLEDBYCALL.id {
                    EffectKind::KilledByCall
                } else {
                    EffectKind::ReturnAddress
                };
                decoder.open_element()?;
                while decoder.peek_element()? != 0 {
                    let regs = env.arch.program();
                    let rec = EffectRecord::decode(kind, decoder, env.arch.spaces_mut(), regs)?;
                    self.effectlist.push(rec);
                }
                decoder.close_element(sub)?;
            } else if sub == ELEM_LIKELYTRASH.id {
                decoder.open_element()?;
                while decoder.peek_element()? != 0 {
                    let regs = env.arch.program();
                    let v = VarnodeData::decode(decoder, env.arch.spaces_mut(), regs)?;
                    self.likelytrash.push(v);
                }
                decoder.close_element(sub)?;
            } else if sub == ELEM_INJECT.id {
                decoder.open_element()?;
                let inject = decoder.read_string_with_id(ATTRIB_CONTENT)?;
                self.injectid = fixups.call_fixup_id(&inject)?;
                self.flags |= pf::IS_INLINE;
                decoder.close_element(sub)?;
            } else if sub == ELEM_INTERNALLIST.id {
                let model = self.model.ok_or_else(|| CoreError::low("Prototype has no model"))?;
                let store = self.store.as_mut().ok_or_else(|| CoreError::low("Prototype has no parameter storage"))?;
                store.decode(decoder, model, env, protos)?;
            } else {
                return Err(CoreError::low("Unknown element in <prototype>"));
            }
        }
        decoder.close_element(elem)?;
        self.decode_effect(&env.view())?;
        self.decode_likely_trash(&env.view())?;
        if !self.is_model_locked() && self.is_input_locked(&env.view()) {
            self.flags |= pf::MODELLOCK;
        }
        if self.extrapop == EXTRAPOP_UNKNOWN {
            self.resolve_extra_pop(&env.view());
        }

        let view = env.view();
        if let Some(out) = self.output() {
            let pe = view.params();
            if view.types.get(out.ty(pe)).metatype() != Metatype::Void && out.address(pe).is_invalid() {
                return Err(CoreError::low("<returnsym> tag must include a valid storage address"));
            }
        }
        self.update_this_pointer(env);
        Ok(())
    }
}
