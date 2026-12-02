//! `ProtoModel` (`fspec.hh/.cc`): a calling convention.
//!
//! A model describes how parameters and return values of a function are stored (an input and
//! an output [`ParamList`]), which registers a call preserves or destroys, and where the stack
//! frame of the callee lies.
//!
//! The architecture owns every model in a `Vec<ProtoModel>` and models refer to each other
//! (an alias to its parent, a merged model to its constituents, an unknown model to its
//! placeholder) by [`ModelId`], the index into that vector, so a model is plain data and a
//! function prototype can name its model by a `Copy` id.

use std::cmp::Ordering;

use crate::decompiler::core::address::{Address, Range, RangeList, VarnodeData};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::inject::{InjectKind, PcodeInjectLibrary};
use crate::decompiler::core::space::{SpaceId, SpaceType};
use crate::decompiler::core::space_manager::{AddrSpaceManager, RegisterLookup};
use crate::decompiler::opcodes::op_code::OpCode;
use crate::program::model::pcode::decoder::Decoder;
use crate::program::model::pcode::ids::{
    ATTRIB_CONSTRUCTOR, ATTRIB_EXTRAPOP, ATTRIB_HASTHIS, ATTRIB_NAME, ATTRIB_STACKSHIFT,
    ATTRIB_STRATEGY, ELEM_INPUT, ELEM_INTERNAL_STORAGE, ELEM_KILLEDBYCALL, ELEM_LIKELYTRASH, ELEM_LOCALRANGE,
    ELEM_MODEL, ELEM_OUTPUT, ELEM_PARAMRANGE, ELEM_PCODE, ELEM_PROTOTYPE, ELEM_RESOLVEPROTOTYPE,
    ELEM_RETURNADDRESS, ELEM_UNAFFECTED,
};

use super::effect::{EffectKind, EffectRecord};
use super::param_active::ParamActive;
use super::param_entry::Containment;
use super::param_list::{ListKind, ParamList};
use super::pieces::{piece_flags, AssignContext, ParameterPieces, PrototypePieces};

/// The index of a [`ProtoModel`] in its architecture's list of models.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ModelId(pub u32);

impl ModelId {
    /// The index into the architecture's vector of models.
    pub const fn index(self) -> usize {
        self.0 as usize
    }
}

/// The reserved `extrapop` value meaning the function's extrapop is unknown
/// (`ProtoModel::extrapop_unknown`).
pub const EXTRAPOP_UNKNOWN: i32 = 0x8000;

/// What a model is (the C++ classes `ProtoModel`, `ProtoModelMerged` and `UnknownProtoModel`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModelKind {
    /// An ordinary model, decoded from a `<prototype>` (or an alias copied from one).
    Standard,
    /// Several models merged together, the model to use being chosen by the parameter trials
    /// of a call (`ProtoModelMerged`).
    Merged(Vec<ModelId>),
    /// A model for an unrecognised name, which adopts the behavior of a placeholder model
    /// (`UnknownProtoModel`).
    Unknown {
        /// The model whose behavior is adopted.
        placeholder: ModelId,
    },
}

/// A prototype model: a calling convention (`ProtoModel`).
#[derive(Clone, Debug)]
pub struct ProtoModel {
    name: String,
    extrapop: i32,
    input: ParamList,
    output: ParamList,
    compat_model: Option<ModelId>,
    effectlist: Vec<EffectRecord>,
    likelytrash: Vec<VarnodeData>,
    internalstorage: Vec<VarnodeData>,
    inject_upon_entry: Option<i32>,
    inject_upon_return: Option<i32>,
    localrange: RangeList,
    paramrange: RangeList,
    stackgrowsnegative: bool,
    has_this: bool,
    is_construct: bool,
    is_printed: bool,
    kind: ModelKind,
}

impl ProtoModel {
    /// An empty model, to be filled in with [`decode`](Self::decode) (`ProtoModel(Architecture *)`).
    /// The default local and parameter ranges are set from the stack space, if there is one.
    pub fn new(spaces: &AddrSpaceManager) -> ProtoModel {
        let mut res = ProtoModel {
            name: String::new(),
            extrapop: 0,
            input: ParamList::new(ListKind::Standard),
            output: ParamList::new(ListKind::StandardOut),
            compat_model: None,
            effectlist: Vec::new(),
            likelytrash: Vec::new(),
            internalstorage: Vec::new(),
            inject_upon_entry: None,
            inject_upon_return: None,
            localrange: RangeList::new(),
            paramrange: RangeList::new(),
            stackgrowsnegative: true, // Normal stack parameter ordering
            has_this: false,
            is_construct: false,
            is_printed: true,
            kind: ModelKind::Standard,
        };
        res.default_local_range(spaces);
        res.default_param_range(spaces);
        res
    }

    /// An empty model to merge others into (`ProtoModelMerged(Architecture *)`).
    pub fn new_merged(spaces: &AddrSpaceManager) -> ProtoModel {
        let mut res = ProtoModel::new(spaces);
        res.kind = ModelKind::Merged(Vec::new());
        res
    }

    /// A copy of `op2` (which is `op2_id` in the architecture) with a new name
    /// (`ProtoModel(nm, op2)`): everything is copied except the name; the copy is an *alias* of
    /// the original.
    pub fn copy_with_name(name: &str, op2: &ProtoModel, op2_id: ModelId) -> ProtoModel {
        let mut res = op2.clone();
        res.name = name.to_string();
        res.is_printed = true; // Don't inherit. Always print unless set_print_in_decl is called explicitly
        res.kind = ModelKind::Standard;
        if res.name == "__thiscall" {
            res.has_this = true;
        }
        res.compat_model = Some(op2_id);
        res
    }

    /// A model for an unrecognised name that clones its behavior from the `placeholder` model,
    /// which is `placeholder_id` in the architecture (`UnknownProtoModel(nm, placeHold)`).
    pub fn new_unknown(name: &str, placeholder: &ProtoModel, placeholder_id: ModelId) -> ProtoModel {
        let mut res = ProtoModel::copy_with_name(name, placeholder, placeholder_id);
        res.kind = ModelKind::Unknown { placeholder: placeholder_id };
        res
    }

    /// Set the default stack range used for local variables (`defaultLocalRange`).
    fn default_local_range(&mut self, spaces: &AddrSpaceManager) {
        let Some(stack) = spaces.stack_space() else { return };
        let spc = spaces.space(stack);
        let (first, last);
        if self.stackgrowsnegative {
            // This the normal stack convention: default locals are negative offsets off the stack
            last = spc.highest();
            first = if spc.addr_size() >= 4 {
                last.wrapping_sub(999_999)
            } else if spc.addr_size() >= 2 {
                last.wrapping_sub(9_999)
            } else {
                last.wrapping_sub(99)
            };
        } else {
            // This is the flipped stack convention
            first = 0;
            last = if spc.addr_size() >= 4 {
                999_999
            } else if spc.addr_size() >= 2 {
                9_999
            } else {
                99
            };
        }
        self.localrange.insert_range(stack, first, last);
    }

    /// Set the default stack range used for input parameters (`defaultParamRange`).
    fn default_param_range(&mut self, spaces: &AddrSpaceManager) {
        let Some(stack) = spaces.stack_space() else { return };
        let spc = spaces.space(stack);
        let (first, last);
        if self.stackgrowsnegative {
            // This the normal stack convention: default parameters are positive offsets off the stack
            first = 0;
            last = if spc.addr_size() >= 4 {
                511
            } else if spc.addr_size() >= 2 {
                255
            } else {
                15
            };
        } else {
            // This is the flipped stack convention: parameters are negative offsets
            last = spc.highest();
            first = if spc.addr_size() >= 4 {
                last.wrapping_sub(511)
            } else if spc.addr_size() >= 2 {
                last.wrapping_sub(255)
            } else {
                last.wrapping_sub(15)
            };
        }
        self.paramrange.insert_range(stack, first, last);
    }

    /// Generate the input and output lists for a resource *strategy*: `standard` (or none) or
    /// `register` (`buildParamList`).
    fn build_param_list(&mut self, strategy: &str) -> CoreResult<()> {
        match strategy {
            "" | "standard" => {
                self.input = ParamList::new(ListKind::Standard);
                self.output = ParamList::new(ListKind::StandardOut);
            }
            "register" => {
                self.input = ParamList::new(ListKind::Register);
                self.output = ParamList::new(ListKind::RegisterOut);
            }
            _ => return Err(CoreError::low(format!("Unknown strategy type: {strategy}"))),
        }
        Ok(())
    }

    // ----------------------------------------------------------------------------------------
    // Accessors
    // ----------------------------------------------------------------------------------------

    /// The name of the model (`getName`).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// What kind of model this is.
    pub fn kind(&self) -> &ModelKind {
        &self.kind
    }

    /// The model `self` is an alias of (`getAliasParent`).
    pub fn alias_parent(&self) -> Option<ModelId> {
        self.compat_model
    }

    /// The stack-pointer *extrapop* for the model (`getExtraPop`).
    pub fn extra_pop(&self) -> i32 {
        self.extrapop
    }

    /// Set the stack-pointer extrapop (`setExtraPop`).
    pub fn set_extra_pop(&mut self, ep: i32) {
        self.extrapop = ep;
    }

    /// The id, in the architecture's [`PcodeInjectLibrary`], of the injection to perform at the
    /// beginning of a function, if any (`getInjectUponEntry`; C++ -1 is `None`).
    pub fn inject_upon_entry(&self) -> Option<i32> {
        self.inject_upon_entry
    }

    /// The id, in the architecture's [`PcodeInjectLibrary`], of the injection to perform after a
    /// call to the function, if any (`getInjectUponReturn`; C++ -1 is `None`).
    pub fn inject_upon_return(&self) -> Option<i32> {
        self.inject_upon_return
    }

    /// The input parameter list (`input`).
    pub fn input(&self) -> &ParamList {
        &self.input
    }

    /// The output (return value) list (`output`).
    pub fn output(&self) -> &ParamList {
        &self.output
    }

    /// The memory range(s) of (possible) local stack variables (`getLocalRange`).
    pub fn local_range(&self) -> &RangeList {
        &self.localrange
    }

    /// The memory range(s) of (possible) stack parameters (`getParamRange`).
    pub fn param_range(&self) -> &RangeList {
        &self.paramrange
    }

    /// The side-effects of the function on memory, sorted by address (`effectBegin`).
    pub fn effects(&self) -> &[EffectRecord] {
        &self.effectlist
    }

    /// The storage locations that potentially carry *trash* values, sorted (`trashBegin`).
    pub fn likely_trash(&self) -> &[VarnodeData] {
        &self.likelytrash
    }

    /// The registers that hold internal compiler constants, sorted (`internalBegin`).
    pub fn internal_storage(&self) -> &[VarnodeData] {
        &self.internalstorage
    }

    /// The stack space associated with the model (`getSpacebase`).
    pub fn spacebase(&self) -> Option<SpaceId> {
        self.input.spacebase()
    }

    /// `true` if the stack grows toward smaller addresses (`isStackGrowsNegative`).
    pub fn is_stack_grows_negative(&self) -> bool {
        self.stackgrowsnegative
    }

    /// Is the model for (non-static) class methods (`hasThisPointer`)?
    pub fn has_this_pointer(&self) -> bool {
        self.has_this
    }

    /// Is the model for class constructors (`isConstructor`)?
    pub fn is_constructor(&self) -> bool {
        self.is_construct
    }

    /// Should the name be printed in function declarations (`printInDecl`)?
    pub fn print_in_decl(&self) -> bool {
        self.is_printed
    }

    /// Set whether the name is printed in declarations (`setPrintInDecl`).
    pub fn set_print_in_decl(&mut self, val: bool) {
        self.is_printed = val;
    }

    /// The maximum heritage delay of any input parameter (`getMaxInputDelay`).
    pub fn max_input_delay(&self) -> i32 {
        self.input.max_delay()
    }

    /// The maximum heritage delay of any output parameter (`getMaxOutputDelay`).
    pub fn max_output_delay(&self) -> i32 {
        self.output.max_delay()
    }

    /// Are the storage locations of the output list automatically *killed by call*
    /// (`isAutoKilledByCall`)?
    pub fn is_auto_killed_by_call(&self) -> bool {
        self.output.is_auto_killed_by_call()
    }

    /// Is the model a merger of several models (`isMerged`)?
    pub fn is_merged(&self) -> bool {
        matches!(self.kind, ModelKind::Merged(_))
    }

    /// Is the model an unknown-name placeholder (`isUnknown`)?
    pub fn is_unknown(&self) -> bool {
        matches!(self.kind, ModelKind::Unknown { .. })
    }

    /// The model an unknown model adopts the behavior of (`getPlaceholderModel`).
    pub fn placeholder_model(&self) -> Option<ModelId> {
        match self.kind {
            ModelKind::Unknown { placeholder } => Some(placeholder),
            _ => None,
        }
    }

    /// Can `b` be substituted for `a` during `FuncCallSpecs::deindirect` (`isCompatible`)? That
    /// is the case if one is a copy of the other (the only difference may be `hasThis`).
    pub fn is_compatible(models: &[ProtoModel], a: ModelId, b: ModelId) -> bool {
        a == b
            || models[a.index()].compat_model == Some(b)
            || models[b.index()].compat_model == Some(a)
    }

    // ----------------------------------------------------------------------------------------
    // Effects
    // ----------------------------------------------------------------------------------------

    /// Look up the effect on a memory range in a list of records sorted by address
    /// (`lookupEffect`); [`EffectKind::Unknown`] if no record covers the range.
    pub fn lookup_effect(efflist: &[EffectRecord], spaces: &AddrSpaceManager, addr: &Address, size: i32) -> EffectKind {
        // Unique is always local to function
        if spaces.space(addr.space).space_type() == SpaceType::Internal {
            return EffectKind::Unaffected;
        }
        let cur = EffectRecord::unknown(addr, size);
        // First element greater than cur (address must be greater); go back one more, and we
        // get the first element less than or equal to cur
        let iter = efflist.partition_point(|e| EffectRecord::compare_by_address(&cur, e) != Ordering::Less);
        if iter == 0 {
            return EffectKind::Unknown; // Can't go back one
        }
        let rec = &efflist[iter - 1];
        let hit = rec.address();
        let sz = rec.size();
        if sz == 0 && hit.space == addr.space {
            // A size of zero indicates the whole space is unaffected
            return EffectKind::Unaffected;
        }
        match addr.overlap(spaces, 0, &hit, sz) {
            Some(wh) if wh + size <= sz => rec.kind(),
            _ => EffectKind::Unknown,
        }
    }

    /// Look up a particular record, by address and size, among the first `list_size` records of
    /// a list sorted by address (`lookupRecord`). Returns its index, or
    ///   - -1 if the range does not overlap any other record
    ///   - -2 if there is overlap with another record
    pub fn lookup_record(
        efflist: &[EffectRecord],
        spaces: &AddrSpaceManager,
        list_size: usize,
        addr: &Address,
        size: i32,
    ) -> i32 {
        if list_size == 0 {
            return -1;
        }
        let cur = EffectRecord::unknown(addr, size);
        let sub = &efflist[..list_size];
        let iter = sub.partition_point(|e| EffectRecord::compare_by_address(&cur, e) != Ordering::Less);
        if iter == 0 {
            let close_addr = efflist[0].address();
            return if close_addr.overlap(spaces, 0, addr, size).is_none() { -1 } else { -2 };
        }
        let rec = &sub[iter - 1];
        let close_addr = rec.address();
        let sz = rec.size();
        if *addr == close_addr && size == sz {
            return (iter - 1) as i32;
        }
        if addr.overlap(spaces, 0, &close_addr, sz).is_none() {
            -1
        } else {
            -2
        }
    }

    /// The effect of the function on a memory range (`hasEffect`).
    pub fn has_effect(&self, spaces: &AddrSpaceManager, addr: &Address, size: i32) -> EffectKind {
        Self::lookup_effect(&self.effectlist, spaces, addr, size)
    }

    // ----------------------------------------------------------------------------------------
    // Parameter lists
    // ----------------------------------------------------------------------------------------

    /// Calculate input and output storage locations given a function prototype
    /// (`assignParameterStorage`).
    ///
    /// The locations are passed back in `res` with the output storage first, followed by the
    /// input locations; a hidden return value pointer may be inserted among the inputs. A `void`
    /// return type is the formal `void`. If `ignore_output_error` the failure to map the output
    /// is tolerated and the output is assumed `void`.
    ///
    /// # Errors
    /// [`CoreError::ParamUnassigned`] if a parameter cannot be given storage.
    pub fn assign_parameter_storage(
        &self,
        proto: &PrototypePieces,
        ctx: &mut AssignContext<'_>,
        res: &mut Vec<ParameterPieces>,
        ignore_output_error: bool,
    ) -> CoreResult<()> {
        if ignore_output_error {
            match self.output.assign_map(proto, ctx, res) {
                Ok(()) => {}
                Err(CoreError::ParamUnassigned(_)) => {
                    res.clear();
                    // leave address undefined
                    res.push(ParameterPieces { addr: Address::invalid(), ty: Some(ctx.types.get_type_void()?), flags: 0 });
                }
                Err(e) => return Err(e),
            }
        } else {
            self.output.assign_map(proto, ctx, res)?;
        }
        self.input.assign_map(proto, ctx, res)?;

        if self.has_this && res.len() > 1 {
            let mut this_index = 1;
            if (res[1].flags & piece_flags::HIDDENRETPARM) != 0 && res.len() > 2 {
                if self.input.is_this_before_ret_pointer() {
                    // pointer has been bumped by auto-return-storage: must swap markup for slots 1 and 2
                    let (a, b) = res.split_at_mut(2);
                    a[1].swap_markup(&mut b[0]);
                } else {
                    this_index = 2;
                }
            }
            res[this_index].flags |= piece_flags::ISTHIS;
        }
        Ok(())
    }

    /// Derive the formal input parameters from a set of trials (`deriveInputMap`).
    ///
    /// # Errors
    /// See [`ParamList::fill_in_map`].
    pub fn derive_input_map(&self, spaces: &AddrSpaceManager, active: &mut ParamActive) -> CoreResult<()> {
        self.input.fill_in_map(spaces, active)
    }

    /// Sort the trials by fixed position, then in formal input order (`ParamActive::sortFixedPosition`,
    /// which C++ runs against the entries of this model's input list).
    pub fn sort_fixed_position(&self, active: &mut ParamActive) {
        active.sort_fixed_position(self.input.entries());
    }

    /// Derive the formal output parameter from a set of trials (`deriveOutputMap`).
    ///
    /// # Errors
    /// See [`ParamList::fill_in_map`].
    pub fn derive_output_map(&self, spaces: &AddrSpaceManager, active: &mut ParamActive) -> CoreResult<()> {
        self.output.fill_in_map(spaces, active)
    }

    /// Can the two input pieces be a single logical parameter (`checkInputJoin`)?
    pub fn check_input_join(&self, spaces: &AddrSpaceManager, hiaddr: &Address, hisize: i32, loaddr: &Address, losize: i32) -> bool {
        self.input.check_join(spaces, hiaddr, hisize, loaddr, losize)
    }

    /// Can the two output pieces be a single logical return value (`checkOutputJoin`)?
    pub fn check_output_join(&self, spaces: &AddrSpaceManager, hiaddr: &Address, hisize: i32, loaddr: &Address, losize: i32) -> bool {
        self.output.check_join(spaces, hiaddr, hisize, loaddr, losize)
    }

    /// Does it make sense to split an input storage location into two parameters
    /// (`checkInputSplit`)?
    pub fn check_input_split(&self, spaces: &AddrSpaceManager, loc: &Address, size: i32, splitpoint: i32) -> bool {
        self.input.check_split(spaces, loc, size, splitpoint)
    }

    /// How the range relates to input parameter storage (`characterizeAsInputParam`).
    pub fn characterize_as_input_param(&self, spaces: &AddrSpaceManager, loc: &Address, size: i32) -> Containment {
        self.input.characterize_as_param(spaces, loc, size)
    }

    /// How the range relates to output parameter storage (`characterizeAsOutput`).
    pub fn characterize_as_output(&self, spaces: &AddrSpaceManager, loc: &Address, size: i32) -> Containment {
        self.output.characterize_as_param(spaces, loc, size)
    }

    /// Can the location be an input parameter (`possibleInputParam`)?
    pub fn possible_input_param(&self, spaces: &AddrSpaceManager, loc: &Address, size: i32) -> bool {
        self.input.possible_param(spaces, loc, size)
    }

    /// Can the location be a return value (`possibleOutputParam`)?
    pub fn possible_output_param(&self, spaces: &AddrSpaceManager, loc: &Address, size: i32) -> bool {
        self.output.possible_param(spaces, loc, size)
    }

    /// The `(slot, slotsize)` of the location as an input parameter (`possibleInputParamWithSlot`).
    pub fn possible_input_param_with_slot(&self, spaces: &AddrSpaceManager, loc: &Address, size: i32) -> Option<(i32, i32)> {
        self.input.possible_param_with_slot(spaces, loc, size)
    }

    /// The `(slot, slotsize)` of the location as a return value (`possibleOutputParamWithSlot`).
    pub fn possible_output_param_with_slot(&self, spaces: &AddrSpaceManager, loc: &Address, size: i32) -> Option<(i32, i32)> {
        self.output.possible_param_with_slot(spaces, loc, size)
    }

    /// If the storage is an *unjustified* input parameter, the full parameter location
    /// (`unjustifiedInputParam`).
    pub fn unjustified_input_param(&self, spaces: &AddrSpaceManager, loc: &Address, size: i32) -> Option<VarnodeData> {
        self.input.unjustified_container(spaces, loc, size)
    }

    /// The extension assumed for an input value (`assumedInputExtension`).
    pub fn assumed_input_extension(&self, spaces: &AddrSpaceManager, addr: &Address, size: i32) -> (OpCode, Option<VarnodeData>) {
        self.input.assumed_extension(spaces, addr, size)
    }

    /// The extension assumed for a return value (`assumedOutputExtension`).
    pub fn assumed_output_extension(&self, spaces: &AddrSpaceManager, addr: &Address, size: i32) -> (OpCode, Option<VarnodeData>) {
        self.output.assumed_extension(spaces, addr, size)
    }

    /// The biggest input parameter contained in the range (`getBiggestContainedInputParam`).
    pub fn biggest_contained_input_param(&self, loc: &Address, size: i32) -> Option<VarnodeData> {
        self.input.biggest_contained_param(loc, size)
    }

    /// The biggest return value location contained in the range (`getBiggestContainedOutput`).
    pub fn biggest_contained_output(&self, loc: &Address, size: i32) -> Option<VarnodeData> {
        self.output.biggest_contained_param(loc, size)
    }

    // ----------------------------------------------------------------------------------------
    // Decoding
    // ----------------------------------------------------------------------------------------

    /// Read the `extrapop` attribute of the open element, which is an integer or the string
    /// `unknown` (`readSignedIntegerExpectString("unknown", extrapop_unknown)`).
    pub(super) fn read_extrapop(decoder: &dyn Decoder) -> CoreResult<i32> {
        match decoder.read_signed_integer_with_id(ATTRIB_EXTRAPOP) {
            Ok(v) => Ok(v as i32),
            Err(first) => {
                let text = decoder.read_string_with_id(ATTRIB_EXTRAPOP).map_err(|_| CoreError::from(first))?;
                if text == "unknown" {
                    Ok(EXTRAPOP_UNKNOWN)
                } else {
                    Err(CoreError::low(format!("Expecting string \"unknown\" but read \"{text}\"")))
                }
            }
        }
    }

    /// Restore the model from a `<prototype>` element (`decode`).
    ///
    /// `default_return_addr` is the `<returnaddress>` of the compiler specification, if there is
    /// one; it supplies the return address effect of a model that does not give its own.
    ///
    /// A `<pcode>` child is registered with `inject` as a call-mechanism payload and its id is
    /// kept (see [`inject_upon_entry`](Self::inject_upon_entry)).
    ///
    /// # Errors
    /// Fails on a malformed element, or one that names unknown registers or strategies.
    pub fn decode(
        &mut self,
        decoder: &dyn Decoder,
        spaces: &mut AddrSpaceManager,
        regs: &dyn RegisterLookup,
        default_return_addr: Option<&VarnodeData>,
        inject: &mut PcodeInjectLibrary,
    ) -> CoreResult<()> {
        let mut sawlocalrange = false;
        let mut sawparamrange = false;
        let mut sawretaddr = false;
        self.stackgrowsnegative = true; // Default growth direction
        let stackspc = spaces.stack_space();
        if let Some(s) = stackspc {
            self.stackgrowsnegative = spaces.space(s).stack_grows_negative(); // Get growth boolean from stack space itself
        }
        let mut strategystring = String::new();
        self.localrange.clear();
        self.paramrange.clear();
        self.extrapop = -300;
        self.has_this = false;
        self.is_construct = false;
        self.is_printed = true;
        self.effectlist.clear();
        self.inject_upon_entry = None;
        self.inject_upon_return = None;
        self.likelytrash.clear();
        self.internalstorage.clear();
        let elem = decoder.open_element_with_id(ELEM_PROTOTYPE)?;
        self.extrapop = match Self::read_extrapop(decoder) {
            Ok(v) => v,
            Err(CoreError::Decoder(crate::program::model::pcode::decoder::DecoderError::MissingAttribute(_))) => -300,
            Err(e) => return Err(e),
        };
        loop {
            let attrib = decoder.get_next_attribute_id()?;
            if attrib == 0 {
                break;
            }
            if attrib == ATTRIB_NAME.id {
                self.name = decoder.read_string()?;
            } else if attrib == ATTRIB_EXTRAPOP.id {
                // read above
            } else if attrib == ATTRIB_STACKSHIFT.id {
                // Allow this attribute for backward compatibility
            } else if attrib == ATTRIB_STRATEGY.id {
                strategystring = decoder.read_string()?;
            } else if attrib == ATTRIB_HASTHIS.id {
                self.has_this = decoder.read_bool()?;
            } else if attrib == ATTRIB_CONSTRUCTOR.id {
                self.is_construct = decoder.read_bool()?;
            } else {
                return Err(CoreError::low("Unknown prototype attribute"));
            }
        }
        if self.name == "__thiscall" {
            self.has_this = true;
        }
        if self.extrapop == -300 {
            return Err(CoreError::low("Missing prototype attributes"));
        }

        self.build_param_list(&strategystring)?; // Allocate input and output ParamLists
        loop {
            let sub = decoder.peek_element()?;
            if sub == 0 {
                break;
            }
            if sub == ELEM_INPUT.id {
                self.input.decode(decoder, &mut self.effectlist, self.stackgrowsnegative, spaces, regs)?;
                if let Some(s) = stackspc {
                    self.input.get_range_list(s, &mut self.paramrange);
                    if !self.paramrange.is_empty() {
                        sawparamrange = true;
                    }
                }
            } else if sub == ELEM_OUTPUT.id {
                self.output.decode(decoder, &mut self.effectlist, self.stackgrowsnegative, spaces, regs)?;
            } else if sub == ELEM_UNAFFECTED.id {
                Self::decode_effects(decoder, EffectKind::Unaffected, &mut self.effectlist, spaces, regs)?;
            } else if sub == ELEM_KILLEDBYCALL.id {
                Self::decode_effects(decoder, EffectKind::KilledByCall, &mut self.effectlist, spaces, regs)?;
            } else if sub == ELEM_RETURNADDRESS.id {
                Self::decode_effects(decoder, EffectKind::ReturnAddress, &mut self.effectlist, spaces, regs)?;
                sawretaddr = true;
            } else if sub == ELEM_LOCALRANGE.id {
                sawlocalrange = true;
                Self::decode_ranges(decoder, &mut self.localrange, spaces, regs)?;
            } else if sub == ELEM_PARAMRANGE.id {
                sawparamrange = true;
                Self::decode_ranges(decoder, &mut self.paramrange, spaces, regs)?;
            } else if sub == ELEM_LIKELYTRASH.id {
                Self::decode_varnodes(decoder, &mut self.likelytrash, spaces, regs)?;
            } else if sub == ELEM_INTERNAL_STORAGE.id {
                Self::decode_varnodes(decoder, &mut self.internalstorage, spaces, regs)?;
            } else if sub == ELEM_PCODE.id {
                let src = format!("Protomodel : {}", self.name);
                let id = inject.decode_inject(&src, &self.name, InjectKind::CallMechanism, decoder)?;
                let upon_entry = inject.payload(id).is_some_and(|p| p.name().contains("uponentry"));
                if upon_entry {
                    self.inject_upon_entry = Some(id);
                } else {
                    self.inject_upon_return = Some(id);
                }
            } else {
                return Err(CoreError::low("Unknown element in prototype"));
            }
        }
        decoder.close_element(elem)?;
        if !sawretaddr {
            if let Some(ra) = default_return_addr {
                // Provide the default return address, if there isn't a specific one for the model
                self.effectlist.push(EffectRecord::new(*ra, EffectKind::ReturnAddress));
            }
        }
        self.effectlist.sort_by(EffectRecord::compare_by_address);
        self.likelytrash.sort();
        self.internalstorage.sort();
        if !sawlocalrange {
            self.default_local_range(spaces);
        }
        if !sawparamrange {
            self.default_param_range(spaces);
        }
        Ok(())
    }

    fn decode_effects(
        decoder: &dyn Decoder,
        kind: EffectKind,
        list: &mut Vec<EffectRecord>,
        spaces: &mut AddrSpaceManager,
        regs: &dyn RegisterLookup,
    ) -> CoreResult<()> {
        let id = decoder.open_element()?;
        while decoder.peek_element()? != 0 {
            list.push(EffectRecord::decode(kind, decoder, spaces, regs)?);
        }
        decoder.close_element(id)?;
        Ok(())
    }

    fn decode_ranges(
        decoder: &dyn Decoder,
        list: &mut RangeList,
        spaces: &AddrSpaceManager,
        regs: &dyn RegisterLookup,
    ) -> CoreResult<()> {
        let id = decoder.open_element()?;
        while decoder.peek_element()? != 0 {
            let range: Range = Range::decode(decoder, spaces, regs)?;
            list.insert_range(range.space, range.first, range.last);
        }
        decoder.close_element(id)?;
        Ok(())
    }

    fn decode_varnodes(
        decoder: &dyn Decoder,
        list: &mut Vec<VarnodeData>,
        spaces: &mut AddrSpaceManager,
        regs: &dyn RegisterLookup,
    ) -> CoreResult<()> {
        let id = decoder.open_element()?;
        while decoder.peek_element()? != 0 {
            list.push(VarnodeData::decode(decoder, spaces, regs)?);
        }
        decoder.close_element(id)?;
        Ok(())
    }

    // ----------------------------------------------------------------------------------------
    // Merged models
    // ----------------------------------------------------------------------------------------

    /// The number of constituent models of a merged model (`numModels`).
    pub fn num_models(&self) -> usize {
        match &self.kind {
            ModelKind::Merged(list) => list.len(),
            _ => 0,
        }
    }

    /// The `i`-th constituent model of a merged model (`getModel`).
    pub fn model(&self, i: usize) -> Option<ModelId> {
        match &self.kind {
            ModelKind::Merged(list) => list.get(i).copied(),
            _ => None,
        }
    }

    /// Fold an additional prototype model into a merged model (`ProtoModelMerged::foldIn`),
    /// adding it to the constituents.
    ///
    /// # Errors
    /// Fails if `self` is not a merged model, if the model is not a standard or register
    /// model, or if the models cannot be merged (different stacks or injections).
    pub fn fold_in(&mut self, model_id: ModelId, model: &ProtoModel) -> CoreResult<()> {
        let first = match &self.kind {
            ModelKind::Merged(list) => list.is_empty(),
            _ => return Err(CoreError::low("Can only fold models into a merged model")),
        };
        if !matches!(model.input.kind(), ListKind::Standard | ListKind::Register) {
            return Err(CoreError::low("Can only resolve between standard prototype models"));
        }
        if first {
            // First fold in
            self.input = ParamList::new(ListKind::Merged);
            self.output = model.output.as_standard_out();
            self.input.fold_in(&model.input)?; // Fold in the parameter lists
            self.extrapop = model.extrapop;
            self.effectlist = model.effectlist.clone();
            self.inject_upon_entry = model.inject_upon_entry;
            self.inject_upon_return = model.inject_upon_return;
            self.likelytrash = model.likelytrash.clone();
            self.localrange = model.localrange.clone();
            self.paramrange = model.paramrange.clone();
        } else {
            self.input.fold_in(&model.input)?;
            // We assume here that the output models are the same, but we don't check
            if self.extrapop != model.extrapop {
                self.extrapop = EXTRAPOP_UNKNOWN;
            }
            if self.inject_upon_entry != model.inject_upon_entry || self.inject_upon_return != model.inject_upon_return {
                return Err(CoreError::low("Cannot merge prototype models with different inject ids"));
            }
            self.intersect_effects(&model.effectlist);
            Self::intersect_registers(&mut self.likelytrash, &model.likelytrash);
            Self::intersect_registers(&mut self.internalstorage, &model.internalstorage);
            // Take the union of the localrange and paramrange
            for r in model.localrange.iter() {
                self.localrange.insert_range(r.space, r.first, r.last);
            }
            for r in model.paramrange.iter() {
                self.paramrange.insert_range(r.space, r.first, r.last);
            }
        }
        if let ModelKind::Merged(list) = &mut self.kind {
            list.push(model_id);
        }
        Ok(())
    }

    /// Fold the effect records into `self`: anything in `self` that is not also in the given
    /// list is removed (`intersectEffects`).
    fn intersect_effects(&mut self, efflist: &[EffectRecord]) {
        let mut newlist = Vec::new();
        let (mut i, mut j) = (0, 0);
        while i < self.effectlist.len() && j < efflist.len() {
            let (eff1, eff2) = (&self.effectlist[i], &efflist[j]);
            if EffectRecord::less_by_address(eff1, eff2) {
                i += 1;
            } else if EffectRecord::less_by_address(eff2, eff1) {
                j += 1;
            } else {
                if eff1 == eff2 {
                    newlist.push(*eff1);
                }
                i += 1;
                j += 1;
            }
        }
        self.effectlist = newlist;
    }

    /// Replace `reg_list1` by its intersection with `reg_list2`; both must be sorted
    /// (`intersectRegisters`).
    fn intersect_registers(reg_list1: &mut Vec<VarnodeData>, reg_list2: &[VarnodeData]) {
        let mut newlist = Vec::new();
        let (mut i, mut j) = (0, 0);
        while i < reg_list1.len() && j < reg_list2.len() {
            let (trs1, trs2) = (&reg_list1[i], &reg_list2[j]);
            if trs1 < trs2 {
                i += 1;
            } else if trs2 < trs1 {
                j += 1;
            } else {
                newlist.push(*trs1);
                i += 1;
                j += 1;
            }
        }
        *reg_list1 = newlist;
    }

    /// Select the constituent model that best matches the input parameter trials
    /// (`selectModel`), scoring each with [`ScoreProtoModel`].
    ///
    /// # Errors
    /// Fails if `self` is not merged or no model scores below the cutoff.
    pub fn select_model(
        &self,
        models: &[ProtoModel],
        spaces: &AddrSpaceManager,
        active: &ParamActive,
    ) -> CoreResult<ModelId> {
        let ModelKind::Merged(list) = &self.kind else {
            return Err(CoreError::low("Can only select among the models of a merged model"));
        };
        let mut bestscore = 500;
        let mut bestindex: Option<usize> = None;
        for (i, &mid) in list.iter().enumerate() {
            let numtrials = active.num_trials();
            let mut scoremodel = ScoreProtoModel::new(true, &models[mid.index()], numtrials);
            for j in 0..numtrials {
                let trial = active.trial(j);
                if trial.is_active() {
                    scoremodel.add_parameter(spaces, trial.address(), trial.size());
                }
            }
            scoremodel.do_score();
            let score = scoremodel.score();
            if score < bestscore {
                bestscore = score;
                bestindex = Some(i);
                if bestscore == 0 {
                    break; // Can't get any lower
                }
            }
        }
        match bestindex {
            Some(i) => Ok(list[i]),
            None => Err(CoreError::low("No model matches : missing default")),
        }
    }

    /// Restore a merged model from a `<resolveprototype>` element (`ProtoModelMerged::decode`).
    /// `lookup` finds the constituent models, which must already exist, by name.
    ///
    /// # Errors
    /// Fails on a malformed element or a missing model.
    pub fn decode_merged(
        &mut self,
        decoder: &dyn Decoder,
        spaces: &AddrSpaceManager,
        models: &[ProtoModel],
        lookup: &dyn Fn(&str) -> Option<ModelId>,
    ) -> CoreResult<()> {
        let elem = decoder.open_element_with_id(ELEM_RESOLVEPROTOTYPE)?;
        self.name = decoder.read_string_with_id(ATTRIB_NAME)?;
        loop {
            // A tag for each merged prototype
            if decoder.peek_element()? != ELEM_MODEL.id {
                break;
            }
            let sub = decoder.open_element()?;
            let model_name = decoder.read_string_with_id(ATTRIB_NAME)?;
            let mid = lookup(&model_name)
                .ok_or_else(|| CoreError::low(format!("Missing prototype model: {model_name}")))?;
            decoder.close_element(sub)?;
            self.fold_in(mid, &models[mid.index()])?;
        }
        decoder.close_element(elem)?;
        if self.num_models() == 0 {
            return Err(CoreError::low("A <resolveprototype> must name at least one model"));
        }
        self.input.finalize(spaces);
        Ok(())
    }
}

/// An entry of a [`ScoreProtoModel`]: the slot a trial maps to within the model's resource list.
#[derive(Clone, Copy, Debug)]
struct ScoreEntry {
    slot: i32,
    size: i32,
}

/// A scoring object for a model against a set of parameter trials (`ScoreProtoModel`): how
/// well the trials fit the model's resource list.
pub struct ScoreProtoModel<'a> {
    isinputscore: bool,
    entry: Vec<ScoreEntry>,
    model: &'a ProtoModel,
    finalscore: i32,
    mismatch: i32,
}

impl<'a> ScoreProtoModel<'a> {
    /// Score against the input part of the model if `isinput`, else the output part.
    /// `numparam` is the presumed number of trials.
    pub fn new(isinput: bool, model: &'a ProtoModel, numparam: usize) -> Self {
        ScoreProtoModel { isinputscore: isinput, entry: Vec::with_capacity(numparam), model, finalscore: -1, mismatch: 0 }
    }

    /// Register a trial to be scored (`addParameter`).
    pub fn add_parameter(&mut self, spaces: &AddrSpaceManager, addr: &Address, sz: i32) {
        let found = if self.isinputscore {
            self.model.possible_input_param_with_slot(spaces, addr, sz)
        } else {
            self.model.possible_output_param_with_slot(spaces, addr, sz)
        };
        match found {
            Some((slot, size)) => self.entry.push(ScoreEntry { slot, size }),
            None => self.mismatch += 1,
        }
    }

    /// Compute the fitness score (`doScore`): lower is better.
    pub fn do_score(&mut self) {
        self.entry.sort_by_key(|e| e.slot); // Sort our entries via slot

        let mut nextfree = 0; // Next slot we expect to see
        let mut basescore = 0;
        let penalty = [16, 10, 7, 5];
        let penaltyfinal = 3;
        let mismatchpenalty = 20;

        for p in &self.entry {
            if p.slot > nextfree {
                // We have some kind of hole in our slot coverage
                while nextfree < p.slot {
                    if nextfree < 4 {
                        basescore += penalty[nextfree as usize];
                    } else {
                        basescore += penaltyfinal;
                    }
                    nextfree += 1;
                }
                nextfree += p.size;
            } else if nextfree > p.slot {
                // Some kind of slot duplication
                basescore += mismatchpenalty;
                if p.slot + p.size > nextfree {
                    nextfree = p.slot + p.size;
                }
            } else {
                nextfree = p.slot + p.size;
            }
        }
        self.finalscore = basescore + mismatchpenalty * self.mismatch;
    }

    /// The fitness score (`getScore`).
    pub fn score(&self) -> i32 {
        self.finalscore
    }

    /// The number of trials that don't fit the model at all (`getNumMismatch`).
    pub fn num_mismatch(&self) -> i32 {
        self.mismatch
    }
}
