//! Model rules (`modelrules.hh/.cc`): how data-types get assigned storage by a parameter list.
//!
//! A [`ModelRule`] is a [`DatatypeFilter`], optional [`QualifierFilter`]s, an [`AssignAction`],
//! and extra actions before and after. The C++ class hierarchies of filters and actions are
//! closed sets decoded from a fixed list of elements, so they are enums here.
//!
//! The actions of C++ keep a `const ParamListStandard *resource` and cache pointers to its
//! entries. Here an action is handed the list it applies to at every call and caches *indices*
//! into the list's entries. That is only valid for the list the action was decoded against or a
//! clone of it, which is how rules are used: a list owns its rules.

use std::collections::BTreeSet;

use crate::decompiler::core::address::VarnodeData;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::space::SpaceId;
use crate::decompiler::core::types::{Metatype, TypeClass, TypeFactory, TypeId};
use crate::program::model::pcode::decoder::{Decoder, DecoderError};
use crate::program::model::pcode::ids::{
    ATTRIB_A, ATTRIB_AFTER_BYTES, ATTRIB_AFTER_STORAGE, ATTRIB_ALIGN, ATTRIB_B, ATTRIB_FILL_ALTERNATE,
    ATTRIB_FIRST, ATTRIB_INDEX, ATTRIB_LAST, ATTRIB_MATCHSIZE, ATTRIB_MAXSIZE, ATTRIB_MAX_PRIMITIVES,
    ATTRIB_MINSIZE, ATTRIB_NAME, ATTRIB_REVERSEJUSTIFY, ATTRIB_REVERSESIGNIF, ATTRIB_SIZES,
    ATTRIB_STACKSPILL, ATTRIB_STORAGE, ATTRIB_STRATEGY, ATTRIB_VOIDLOCK, ELEM_CONSUME,
    ELEM_CONSUME_EXTRA, ELEM_CONSUME_REMAINING, ELEM_CONVERT_TO_PTR, ELEM_DATATYPE,
    ELEM_DATATYPE_AT, ELEM_EXTRA_STACK, ELEM_GOTO_STACK, ELEM_HIDDEN_RETURN, ELEM_JOIN,
    ELEM_JOIN_DUAL_CLASS, ELEM_JOIN_PER_PRIMITIVE, ELEM_POSITION, ELEM_RULE, ELEM_VARARGS,
};

use super::param_active::ParamActive;
use super::param_list::{ListKind, ParamList};
use super::pieces::{piece_flags, AssignContext, AssignResponse, ParameterPieces, PrototypePieces};
use super::primitives::PrimitiveExtractor;

fn decode_err(msg: &str) -> CoreError {
    CoreError::Decoder(DecoderError::Generic(msg.to_string()))
}

// ---------------------------------------------------------------------------------------------
// Data-type filters
// ---------------------------------------------------------------------------------------------

/// A filter on the size of a data-type (`SizeRestrictedFilter`); `name="any"` in a `<datatype>`.
///
/// Either an inclusive range of sizes, or an enumerated list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SizeRestrictedFilter {
    min_size: i32,
    max_size: i32,
    sizes: BTreeSet<i32>,
}

impl SizeRestrictedFilter {
    /// A filter with no restriction yet, for use with [`decode`](Self::decode)
    /// (`SizeRestrictedFilter()`).
    pub fn new() -> Self {
        SizeRestrictedFilter { min_size: 0, max_size: 0, sizes: BTreeSet::new() }
    }

    /// A filter for sizes `min..=max`; a `max` of 0 means no upper bound (`SizeRestrictedFilter(min, max)`).
    pub fn with_range(min: i32, max: i32) -> Self {
        let mut max_size = max;
        if max_size == 0 && min >= 0 {
            // If no ATTRIB_MAXSIZE is given, assume there is no upper bound on size
            max_size = 0x7fff_ffff;
        }
        SizeRestrictedFilter { min_size: min, max_size, sizes: BTreeSet::new() }
    }

    /// Initialize the filter from an enumerated, comma separated list of sizes
    /// (`initFromSizeList`).
    fn init_from_size_list(&mut self, text: &str) -> CoreResult<()> {
        for tok in text.split(',') {
            let tok = tok.trim();
            if tok.is_empty() {
                continue;
            }
            let val: i32 = tok.parse().unwrap_or(-1);
            if val <= 0 {
                return Err(decode_err("Bad filter size"));
            }
            self.sizes.insert(val);
        }
        if let (Some(&lo), Some(&hi)) = (self.sizes.iter().next(), self.sizes.iter().next_back()) {
            self.min_size = lo;
            self.max_size = hi;
        }
        Ok(())
    }

    /// Enforce the size bounds on a data-type (`filterOnSize`).
    pub fn filter_on_size(&self, size: i32) -> bool {
        if self.max_size == 0 {
            return true; // maxSize of 0 means no size filtering is performed
        }
        if !self.sizes.is_empty() {
            return self.sizes.contains(&size);
        }
        size >= self.min_size && size <= self.max_size
    }

    /// Read the size attributes of the open `<datatype>` element (`decode`).
    fn decode(&mut self, decoder: &dyn Decoder) -> CoreResult<()> {
        loop {
            let attrib = decoder.get_next_attribute_id()?;
            if attrib == 0 {
                break;
            }
            if attrib == ATTRIB_MINSIZE.id {
                if !self.sizes.is_empty() {
                    return Err(decode_err("Mixing \"sizes\" with \"minsize\" and \"maxsize\""));
                }
                self.min_size = decoder.read_unsigned_integer()? as i32;
            } else if attrib == ATTRIB_MAXSIZE.id {
                if !self.sizes.is_empty() {
                    return Err(decode_err("Mixing \"sizes\" with \"minsize\" and \"maxsize\""));
                }
                self.max_size = decoder.read_unsigned_integer()? as i32;
            } else if attrib == ATTRIB_SIZES.id {
                if self.min_size != 0 || self.max_size != 0 {
                    return Err(decode_err("Mixing \"sizes\" with \"minsize\" and \"maxsize\""));
                }
                let list = decoder.read_string()?;
                self.init_from_size_list(&list)?;
            }
        }
        if self.max_size == 0 && self.min_size >= 0 {
            // If no ATTRIB_MAXSIZE is given, assume there is no upper bound on size
            self.max_size = 0x7fff_ffff;
        }
        Ok(())
    }
}

impl Default for SizeRestrictedFilter {
    fn default() -> Self {
        Self::new()
    }
}

/// Which data-types a [`ModelRule`] applies to (`DatatypeFilter`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DatatypeFilter {
    /// Any data-type within a size range (`SizeRestrictedFilter`).
    SizeRestricted(SizeRestrictedFilter),
    /// Data-types of one metatype within a size range (`MetaTypeFilter`).
    MetaType {
        /// The size restriction.
        size: SizeRestrictedFilter,
        /// The metatype that gets through.
        meta: Metatype,
    },
    /// Arrays and structures made up of one metatype of primitive (`HomogeneousAggregate`).
    Homogeneous {
        /// The size restriction.
        size: SizeRestrictedFilter,
        /// The expected metatype of every primitive.
        meta: Metatype,
        /// The maximum number of primitives in the aggregate.
        max_primitives: i32,
    },
}

impl DatatypeFilter {
    /// Does the filter let the data-type through (`filter`)?
    pub fn filter(&self, types: &TypeFactory, dt: TypeId) -> bool {
        match self {
            DatatypeFilter::SizeRestricted(f) => f.filter_on_size(types.get(dt).size()),
            DatatypeFilter::MetaType { size, meta } => {
                let d = types.get(dt);
                if d.metatype() != *meta {
                    return false;
                }
                size.filter_on_size(d.size())
            }
            DatatypeFilter::Homogeneous { meta, max_primitives, .. } => {
                let m = types.get(dt).metatype();
                if m != Metatype::Array && m != Metatype::Struct {
                    return false;
                }
                let prims = PrimitiveExtractor::new(types, dt, true, 0, *max_primitives);
                if !prims.is_valid()
                    || prims.size() == 0
                    || prims.contains_unknown()
                    || !prims.is_aligned()
                    || prims.contains_holes()
                {
                    return false;
                }
                let base = prims.get(0).dt;
                if types.get(base).metatype() != *meta {
                    return false;
                }
                (1..prims.size()).all(|i| prims.get(i).dt == base)
            }
        }
    }

    /// Instantiate a filter from a `<datatype>` element (`decodeFilter`).
    ///
    /// # Errors
    /// Fails on a malformed element or an unknown metatype name.
    pub fn decode_filter(decoder: &dyn Decoder) -> CoreResult<DatatypeFilter> {
        let elem = decoder.open_element_with_id(ELEM_DATATYPE)?;
        let nm = decoder.read_string_with_id(ATTRIB_NAME)?;
        let mut filter = if nm == "any" {
            DatatypeFilter::SizeRestricted(SizeRestrictedFilter::new())
        } else if nm == "homogeneous-float-aggregate" {
            DatatypeFilter::Homogeneous {
                size: SizeRestrictedFilter::with_range(0, 0),
                meta: Metatype::Float,
                max_primitives: 4,
            }
        } else {
            // If no other name matches, assume this is a metatype
            DatatypeFilter::MetaType { size: SizeRestrictedFilter::new(), meta: Metatype::from_name(&nm)? }
        };
        match &mut filter {
            DatatypeFilter::SizeRestricted(f) => f.decode(decoder)?,
            DatatypeFilter::MetaType { size, .. } => size.decode(decoder)?,
            DatatypeFilter::Homogeneous { size, max_primitives, .. } => {
                size.decode(decoder)?;
                decoder.rewind_attributes();
                loop {
                    let attrib = decoder.get_next_attribute_id()?;
                    if attrib == 0 {
                        break;
                    }
                    if attrib == ATTRIB_MAX_PRIMITIVES.id {
                        let xml_max_prim = decoder.read_unsigned_integer()? as i32;
                        if xml_max_prim > 0 {
                            *max_primitives = xml_max_prim;
                        }
                    }
                }
            }
        }
        decoder.close_element(elem)?;
        Ok(filter)
    }
}

// ---------------------------------------------------------------------------------------------
// Qualifier filters
// ---------------------------------------------------------------------------------------------

/// An additional condition on when a [`ModelRule`] applies (`QualifierFilter`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QualifierFilter {
    /// All of the sub-filters must pass (`AndFilter`).
    And(Vec<QualifierFilter>),
    /// The parameter is a variable argument within a range of positions (`VarargsFilter`).
    Varargs {
        /// Start of the range (offset relative to the first variable argument).
        first_pos: i32,
        /// End of the range.
        last_pos: i32,
    },
    /// The parameter is at one position (`PositionMatchFilter`).
    PositionMatch(i32),
    /// The data-type at another position passes a filter (`DatatypeMatchFilter`).
    DatatypeMatch {
        /// The position of the data-type to check (-1 for the return value).
        position: i32,
        /// The filter the data-type there must pass.
        type_filter: Box<DatatypeFilter>,
    },
}

impl QualifierFilter {
    /// Does the parameter at `pos` of the prototype pass (`filter`)?
    pub fn filter(&self, types: &TypeFactory, proto: &PrototypePieces, pos: i32) -> bool {
        match self {
            QualifierFilter::And(subs) => subs.iter().all(|s| s.filter(types, proto, pos)),
            QualifierFilter::Varargs { first_pos, last_pos } => {
                if proto.first_var_arg_slot < 0 {
                    return false;
                }
                let rel = pos - proto.first_var_arg_slot;
                rel >= *first_pos && rel <= *last_pos
            }
            QualifierFilter::PositionMatch(position) => pos == *position,
            QualifierFilter::DatatypeMatch { position, type_filter } => {
                // The position of the current parameter being assigned, pos, is NOT used
                let dt = if *position < 0 {
                    proto.outtype
                } else {
                    match proto.intypes.get(*position as usize) {
                        Some(&dt) => dt,
                        None => return false,
                    }
                };
                type_filter.filter(types, dt)
            }
        }
    }

    /// Try to instantiate a qualifier filter from the next element (`decodeFilter`); `None` if
    /// the next element is not a qualifier.
    ///
    /// # Errors
    /// Fails on a malformed qualifier element.
    pub fn decode_filter(decoder: &dyn Decoder) -> CoreResult<Option<QualifierFilter>> {
        let elem_id = decoder.peek_element()?;
        if elem_id == ELEM_VARARGS.id {
            let elem = decoder.open_element_with_id(ELEM_VARARGS)?;
            let mut first_pos = i32::MIN;
            let mut last_pos = i32::MAX;
            loop {
                let attrib = decoder.get_next_attribute_id()?;
                if attrib == 0 {
                    break;
                }
                if attrib == ATTRIB_FIRST.id {
                    first_pos = decoder.read_signed_integer()? as i32;
                } else if attrib == ATTRIB_LAST.id {
                    last_pos = decoder.read_signed_integer()? as i32;
                }
            }
            decoder.close_element(elem)?;
            Ok(Some(QualifierFilter::Varargs { first_pos, last_pos }))
        } else if elem_id == ELEM_POSITION.id {
            let elem = decoder.open_element_with_id(ELEM_POSITION)?;
            let position = decoder.read_signed_integer_with_id(ATTRIB_INDEX)? as i32;
            decoder.close_element(elem)?;
            Ok(Some(QualifierFilter::PositionMatch(position)))
        } else if elem_id == ELEM_DATATYPE_AT.id {
            let elem = decoder.open_element_with_id(ELEM_DATATYPE_AT)?;
            let position = decoder.read_signed_integer_with_id(ATTRIB_INDEX)? as i32;
            let type_filter = Box::new(DatatypeFilter::decode_filter(decoder)?);
            decoder.close_element(elem)?;
            Ok(Some(QualifierFilter::DatatypeMatch { position, type_filter }))
        } else {
            Ok(None)
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Assignment actions
// ---------------------------------------------------------------------------------------------

/// Justify the pieces within their containers when the data-type has an odd size
/// (`AssignAction::justifyPieces`): remove `offset` bytes of padding from one end.
fn justify_pieces(
    pieces: &mut [VarnodeData],
    offset: i32,
    is_big_endian: bool,
    consume_most_sig: bool,
    justify_right: bool,
) {
    let add_offset = is_big_endian ^ consume_most_sig ^ justify_right;
    let pos = if justify_right { 0 } else { pieces.len() - 1 };
    let vndata = &mut pieces[pos];
    if add_offset {
        vndata.offset = vndata.offset.wrapping_add(offset as i64 as u64);
    }
    vndata.size = (vndata.size as i32 - offset) as u32;
}

/// `<join>`: assign a data-type to consecutive registers of one storage class, spilling to the
/// stack if there are not enough (`MultiSlotAssign`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultiSlotAssign {
    resource_type: TypeClass,
    is_big_endian: bool,
    consume_from_stack: bool,
    consume_most_sig: bool,
    enforce_alignment: bool,
    justify_right: bool,
    tiles: Vec<usize>,
    stack_entry: Option<usize>,
}

/// `<join_per_primitive>`: assign each primitive of an aggregate its own register
/// (`MultiMemberAssign`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultiMemberAssign {
    resource_type: TypeClass,
    consume_from_stack: bool,
    consume_most_sig: bool,
}

/// `<join_dual_class>`: tile a data-type with registers of two storage classes by the class of
/// the primitives in each tile (`MultiSlotDualAssign`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultiSlotDualAssign {
    base_type: TypeClass,
    alt_type: TypeClass,
    is_big_endian: bool,
    consume_from_stack: bool,
    consume_most_sig: bool,
    justify_right: bool,
    fill_alternate: bool,
    tile_size: i32,
    base_tiles: Vec<usize>,
    alt_tiles: Vec<usize>,
    stack_entry: Option<usize>,
}

/// `<consume_extra>`: consume resources of another storage class (`ConsumeExtra`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsumeExtra {
    resource_type: TypeClass,
    match_size: bool,
    tiles: Vec<usize>,
}

/// `<extra_stack>`: consume stack space once enough of another resource is used (`ExtraStack`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtraStack {
    after_bytes: i32,
    after_storage: TypeClass,
    stack_entry: usize,
}

/// `<consume_remaining>`: consume every remaining register of a storage class (`ConsumeRemaining`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsumeRemaining {
    resource_type: TypeClass,
    tiles: Vec<usize>,
}

/// How a [`ModelRule`] assigns storage (`AssignAction`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AssignAction {
    /// `<goto_stack>`: assign to the stack entry (`GotoStack`).
    GotoStack {
        /// Index of the stack entry.
        stack_entry: usize,
    },
    /// `<convert_to_ptr>`: pass a pointer to the value instead (`ConvertToPointer`).
    ConvertToPointer {
        /// The space whose address size is the pointer size (the list's spacebase, if any).
        space: Option<SpaceId>,
    },
    /// `<join>` (`MultiSlotAssign`).
    MultiSlot(MultiSlotAssign),
    /// `<join_per_primitive>` (`MultiMemberAssign`).
    MultiMember(MultiMemberAssign),
    /// `<join_dual_class>` (`MultiSlotDualAssign`).
    MultiSlotDual(MultiSlotDualAssign),
    /// `<consume>`: consume one entry of a storage class (`ConsumeAs`).
    ConsumeAs {
        /// The resource list the parameter is consumed from.
        resource_type: TypeClass,
    },
    /// `<hidden_return>`: signal a hidden return pointer (`HiddenReturnAssign`).
    HiddenReturn {
        /// The specific signal to pass back.
        ret_code: AssignResponse,
    },
    /// `<consume_extra>` (`ConsumeExtra`).
    ConsumeExtra(ConsumeExtra),
    /// `<extra_stack>` (`ExtraStack`).
    ExtraStack(ExtraStack),
    /// `<consume_remaining>` (`ConsumeRemaining`).
    ConsumeRemaining(ConsumeRemaining),
}

impl AssignAction {
    /// `true` if [`fillin_output_map`](Self::fillin_output_map) is active
    /// (`canAffectFillinOutput`).
    pub fn can_affect_fillin_output(&self) -> bool {
        matches!(
            self,
            AssignAction::GotoStack { .. }
                | AssignAction::MultiSlot(_)
                | AssignAction::MultiMember(_)
                | AssignAction::MultiSlotDual(_)
                | AssignAction::ConsumeAs { .. }
        )
    }

    /// Make an assignment of storage for `dt` (`assignAddress`). `status` marks how many slots
    /// of each group are used (-1 for a consumed group).
    ///
    /// # Errors
    /// Fails if a join record cannot be created, or a pointer type cannot be built.
    pub fn assign_address(
        &self,
        list: &ParamList,
        dt: TypeId,
        proto: &PrototypePieces,
        pos: i32,
        ctx: &mut AssignContext<'_>,
        status: &mut [i32],
        res: &mut ParameterPieces,
    ) -> CoreResult<AssignResponse> {
        match self {
            AssignAction::GotoStack { stack_entry } => {
                let entry = &list.entries()[*stack_entry];
                let grp = entry.group();
                let (_, align) = ctx.align_info(dt);
                let size = ctx.size_of(dt);
                res.ty = Some(dt);
                res.addr = entry
                    .addr_by_slot(ctx.spaces, &mut status[grp as usize], size, align)?
                    .unwrap_or_default();
                res.flags = 0;
                Ok(AssignResponse::Success)
            }
            AssignAction::ConvertToPointer { space } => {
                let spc = match space {
                    Some(s) => *s,
                    None => ctx.default_data_space()?,
                };
                let (pointersize, wordsize) = {
                    let s = ctx.spaces.space(spc);
                    (s.addr_size() as i32, s.word_size())
                };
                // Convert the data-type to a pointer
                let pointertp = ctx.types.get_type_pointer(pointersize, dt, wordsize)?;
                // (Recursively) assign storage
                let response = list.assign_address(pointertp, proto, pos, ctx, status, res)?;
                res.flags = piece_flags::INDIRECTSTORAGE;
                Ok(response)
            }
            AssignAction::MultiSlot(a) => a.assign_address(list, dt, ctx, status, res),
            AssignAction::MultiMember(a) => a.assign_address(list, dt, ctx, status, res),
            AssignAction::MultiSlotDual(a) => a.assign_address(list, dt, ctx, status, res),
            AssignAction::ConsumeAs { resource_type } => {
                list.assign_address_fallback(ctx, *resource_type, dt, true, status, res)
            }
            AssignAction::HiddenReturn { ret_code } => Ok(*ret_code), // Signal to assignMap to use TYPECLASS_HIDDENRET
            AssignAction::ConsumeExtra(a) => Ok(a.assign_address(list, dt, ctx, status)),
            AssignAction::ExtraStack(a) => a.assign_address(list, dt, ctx, status, res),
            AssignAction::ConsumeRemaining(a) => Ok(a.assign_address(list, status)),
        }
    }

    /// Test and mark the trial(s) that can be a valid return value (`fillinOutputMap`).
    /// Returns `true` if the action matches the trials. The default (inactive) answer is `false`.
    pub fn fillin_output_map(&self, list: &ParamList, active: &mut ParamActive) -> bool {
        match self {
            AssignAction::GotoStack { stack_entry } => {
                let mut count = 0;
                for i in 0..active.num_trials() {
                    let Some(entry) = active.trial(i).entry() else { break };
                    if entry != *stack_entry {
                        return false;
                    }
                    count += 1;
                    if count > 1 {
                        return false;
                    }
                }
                count == 1
            }
            AssignAction::MultiSlot(a) => {
                fillin_join(list, active, a.consume_most_sig, a.justify_right, |entry_class, _| {
                    entry_class == a.resource_type
                })
            }
            AssignAction::MultiMember(a) => {
                let mut count = 0;
                let mut cur_group = -1;
                for i in 0..active.num_trials() {
                    let trial = active.trial(i);
                    let Some(ei) = trial.entry() else { break };
                    let entry = &list.entries()[ei];
                    if entry.type_class() != a.resource_type {
                        // Trials must come from action's type_class
                        return false;
                    }
                    if count == 0 {
                        if !entry.is_first_in_class() {
                            return false;
                        }
                    } else if entry.group() != cur_group + 1 {
                        return false; // Trials must be consecutive
                    }
                    cur_group = entry.group();
                    if trial.offset() != 0 {
                        return false; // Entry must be justified
                    }
                    count += 1;
                }
                if count == 0 {
                    return false;
                }
                if a.consume_most_sig {
                    active.set_join_reverse();
                }
                true
            }
            AssignAction::MultiSlotDual(a) => {
                fillin_join(list, active, a.consume_most_sig, a.justify_right, |entry_class, first_class| {
                    match first_class {
                        None => entry_class == a.base_type || entry_class == a.alt_type,
                        Some(first) => entry_class == first,
                    }
                })
            }
            AssignAction::ConsumeAs { resource_type } => {
                let mut count = 0;
                for i in 0..active.num_trials() {
                    let trial = active.trial(i);
                    let Some(ei) = trial.entry() else { break };
                    let entry = &list.entries()[ei];
                    if entry.type_class() != *resource_type {
                        // Trials must come from action's type_class
                        return false;
                    }
                    if !entry.is_first_in_class() {
                        return false;
                    }
                    count += 1;
                    if count > 1 {
                        return false;
                    }
                    if trial.offset() != 0 {
                        return false; // Entry must be justified
                    }
                }
                count > 0
            }
            AssignAction::ConvertToPointer { .. }
            | AssignAction::HiddenReturn { .. }
            | AssignAction::ConsumeExtra(_)
            | AssignAction::ExtraStack(_)
            | AssignAction::ConsumeRemaining(_) => false,
        }
    }

    /// Instantiate the main action of a rule from the next element (`decodeAction`).
    ///
    /// # Errors
    /// Fails if the next element is not an action or cannot be decoded.
    pub fn decode_action(decoder: &dyn Decoder, list: &ParamList) -> CoreResult<AssignAction> {
        let elem_id = decoder.peek_element()?;
        if elem_id == ELEM_GOTO_STACK.id {
            let elem = decoder.open_element_with_id(ELEM_GOTO_STACK)?;
            decoder.close_element(elem)?;
            let stack_entry = list
                .stack_entry_index()
                .ok_or_else(|| CoreError::low("Cannot find matching <pentry> for action: goto_stack"))?;
            Ok(AssignAction::GotoStack { stack_entry })
        } else if elem_id == ELEM_JOIN.id {
            Ok(AssignAction::MultiSlot(MultiSlotAssign::decode(decoder, list)?))
        } else if elem_id == ELEM_CONSUME.id {
            let elem = decoder.open_element_with_id(ELEM_CONSUME)?;
            let resource_type = TypeClass::from_name(&decoder.read_string_with_id(ATTRIB_STORAGE)?)?;
            decoder.close_element(elem)?;
            Ok(AssignAction::ConsumeAs { resource_type })
        } else if elem_id == ELEM_CONVERT_TO_PTR.id {
            let elem = decoder.open_element_with_id(ELEM_CONVERT_TO_PTR)?;
            decoder.close_element(elem)?;
            Ok(AssignAction::ConvertToPointer { space: list.spacebase() })
        } else if elem_id == ELEM_HIDDEN_RETURN.id {
            let elem = decoder.open_element_with_id(ELEM_HIDDEN_RETURN)?;
            let mut ret_code = AssignResponse::HiddenRetSpecialReg;
            loop {
                let attrib = decoder.get_next_attribute_id()?;
                if attrib == ATTRIB_VOIDLOCK.id {
                    ret_code = AssignResponse::HiddenRetSpecialRegVoid;
                } else if attrib == ATTRIB_STRATEGY.id {
                    let strategy = decoder.read_string()?;
                    ret_code = match strategy.as_str() {
                        "normalparam" => AssignResponse::HiddenRetPtrParam,
                        "special" => AssignResponse::HiddenRetSpecialReg,
                        _ => return Err(decode_err(&format!("Bad <hidden_return> strategy: {strategy}"))),
                    };
                } else {
                    break;
                }
            }
            decoder.close_element(elem)?;
            Ok(AssignAction::HiddenReturn { ret_code })
        } else if elem_id == ELEM_JOIN_PER_PRIMITIVE.id {
            let elem = decoder.open_element_with_id(ELEM_JOIN_PER_PRIMITIVE)?;
            let mut resource_type = TypeClass::General;
            loop {
                let attrib = decoder.get_next_attribute_id()?;
                if attrib == 0 {
                    break;
                }
                if attrib == ATTRIB_STORAGE.id {
                    resource_type = TypeClass::from_name(&decoder.read_string()?)?;
                }
            }
            decoder.close_element(elem)?;
            Ok(AssignAction::MultiMember(MultiMemberAssign {
                resource_type,
                consume_from_stack: false,
                consume_most_sig: list.is_big_endian(),
            }))
        } else if elem_id == ELEM_JOIN_DUAL_CLASS.id {
            Ok(AssignAction::MultiSlotDual(MultiSlotDualAssign::decode(decoder, list)?))
        } else {
            Err(decode_err("Expecting model rule action"))
        }
    }

    /// Instantiate a precondition action if the next element is one (`decodePrecondition`).
    ///
    /// # Errors
    /// Fails if the element cannot be decoded.
    pub fn decode_precondition(decoder: &dyn Decoder, list: &ParamList) -> CoreResult<Option<AssignAction>> {
        if decoder.peek_element()? == ELEM_CONSUME_EXTRA.id {
            Ok(Some(AssignAction::ConsumeExtra(ConsumeExtra::decode(decoder, list)?)))
        } else {
            Ok(None)
        }
    }

    /// Instantiate a side-effect action from the next element (`decodeSideeffect`).
    ///
    /// # Errors
    /// Fails if the next element is not a side-effect or cannot be decoded.
    pub fn decode_sideeffect(decoder: &dyn Decoder, list: &ParamList) -> CoreResult<AssignAction> {
        let elem_id = decoder.peek_element()?;
        if elem_id == ELEM_CONSUME_EXTRA.id {
            Ok(AssignAction::ConsumeExtra(ConsumeExtra::decode(decoder, list)?))
        } else if elem_id == ELEM_EXTRA_STACK.id {
            Ok(AssignAction::ExtraStack(ExtraStack::decode(decoder, list)?))
        } else if elem_id == ELEM_CONSUME_REMAINING.id {
            Ok(AssignAction::ConsumeRemaining(ConsumeRemaining::decode(decoder, list)?))
        } else {
            Err(decode_err("Expecting model rule sideeffect"))
        }
    }
}

/// The shared part of `MultiSlotAssign::fillinOutputMap` and `MultiSlotDualAssign::fillinOutputMap`.
/// `class_ok(entry class, class of the first trial's entry)` decides whether a trial's entry
/// comes from an acceptable storage class.
fn fillin_join(
    list: &ParamList,
    active: &mut ParamActive,
    consume_most_sig: bool,
    justify_right: bool,
    class_ok: impl Fn(TypeClass, Option<TypeClass>) -> bool,
) -> bool {
    let mut count = 0;
    let mut cur_group = -1;
    let mut partial: i32 = -1;
    let mut first_class: Option<TypeClass> = None;
    for i in 0..active.num_trials() {
        let trial = active.trial(i);
        let Some(ei) = trial.entry() else { break };
        let entry = &list.entries()[ei];
        if !class_ok(entry.type_class(), first_class) {
            // Trials must come from action's type_class
            return false;
        }
        if count == 0 {
            first_class = Some(entry.type_class());
            if !entry.is_first_in_class() {
                return false; // Trials must start on first entry of the type_class
            }
        } else if entry.group() != cur_group + 1 {
            return false; // Trials must be consecutive
        }
        cur_group = entry.group();
        if trial.size() != entry.size() {
            if partial != -1 {
                return false; // At most, one trial can be partial size
            }
            partial = i as i32;
        }
        count += 1;
    }
    if partial != -1 {
        if justify_right {
            if partial != 0 {
                return false;
            }
        } else if partial != count - 1 {
            return false;
        }
        let trial = active.trial(partial as usize);
        if justify_right == consume_most_sig {
            if trial.offset() != 0 {
                return false; // Partial entry must be least sig bytes
            }
        } else {
            let entry = &list.entries()[trial.entry().expect("a partial trial has an entry")];
            if trial.offset() + trial.size() != entry.size() {
                return false; // Partial entry must be most sig bytes
            }
        }
    }
    if count == 0 {
        return false;
    }
    if consume_most_sig {
        active.set_join_reverse();
    }
    true
}

/// Close a `<join_dual_class>` element.
///
/// Ghidra's Java encoder of this action (`MultiSlotDualAssign.encode`) opens the element with
/// `ELEM_JOIN_DUAL_CLASS` but closes it with `ELEM_JOIN`. The packed decoder checks the id of
/// the closing tag, so a specification encoded from the Java model could not be read. The close
/// is accepted when it carries that id; the stream is then positioned after it, as it should be.
fn close_join_dual_class(decoder: &dyn Decoder, elem: i32) -> CoreResult<()> {
    match decoder.close_element(elem) {
        Ok(()) => Ok(()),
        Err(DecoderError::Generic(msg))
            if msg == format!("Did not see expected closing element (expected {elem}, found {})", ELEM_JOIN.id) =>
        {
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

fn tiles_of(list: &ParamList, class: TypeClass) -> Vec<usize> {
    list.extract_tiles(class)
}

fn piece_of(addr: crate::decompiler::core::address::Address, size: i32) -> VarnodeData {
    VarnodeData::new(addr.space, addr.offset, size as u32)
}

impl MultiSlotAssign {
    fn initialize_entries(&mut self, list: &ParamList) -> CoreResult<()> {
        self.tiles = tiles_of(list, self.resource_type);
        self.stack_entry = list.stack_entry_index();
        if self.tiles.is_empty() {
            return Err(CoreError::low("Could not find matching resources for action: join"));
        }
        if self.consume_from_stack && self.stack_entry.is_none() {
            return Err(CoreError::low("Cannot find matching <pentry> for action: join"));
        }
        Ok(())
    }

    fn decode(decoder: &dyn Decoder, list: &ParamList) -> CoreResult<MultiSlotAssign> {
        let is_big_endian = list.is_big_endian();
        let list_type = list.kind();
        // Consume from stack on input parameters by default
        let mut res = MultiSlotAssign {
            resource_type: TypeClass::General, // Join general purpose registers
            is_big_endian,
            consume_from_stack: list_type != ListKind::RegisterOut && list_type != ListKind::StandardOut,
            consume_most_sig: is_big_endian,
            enforce_alignment: false,
            justify_right: is_big_endian,
            tiles: Vec::new(),
            stack_entry: None,
        };
        let elem = decoder.open_element_with_id(ELEM_JOIN)?;
        loop {
            let attrib = decoder.get_next_attribute_id()?;
            if attrib == 0 {
                break;
            }
            if attrib == ATTRIB_REVERSEJUSTIFY.id {
                if decoder.read_bool()? {
                    res.justify_right = !res.justify_right;
                }
            } else if attrib == ATTRIB_REVERSESIGNIF.id {
                if decoder.read_bool()? {
                    res.consume_most_sig = !res.consume_most_sig;
                }
            } else if attrib == ATTRIB_STORAGE.id {
                res.resource_type = TypeClass::from_name(&decoder.read_string()?)?;
            } else if attrib == ATTRIB_ALIGN.id {
                res.enforce_alignment = decoder.read_bool()?;
            } else if attrib == ATTRIB_STACKSPILL.id {
                res.consume_from_stack = decoder.read_bool()?;
            }
        }
        decoder.close_element(elem)?;
        res.initialize_entries(list)?; // Need new firstIter
        Ok(res)
    }

    fn assign_address(
        &self,
        list: &ParamList,
        dt: TypeId,
        ctx: &mut AssignContext<'_>,
        status: &mut [i32],
        res: &mut ParameterPieces,
    ) -> CoreResult<AssignResponse> {
        let entries = list.entries();
        let mut tmp_status: Vec<i32> = status.to_vec();
        let mut pieces: Vec<VarnodeData> = Vec::new();
        let dt_size = ctx.size_of(dt);
        let (_, dt_align) = ctx.align_info(dt);
        let mut size_left = dt_size;
        let mut align = dt_align;
        let mut iter = 0usize;
        if self.enforce_alignment {
            let mut resources_consumed = 0;
            while iter != self.tiles.len() {
                let entry = &entries[self.tiles[iter]];
                if tmp_status[entry.group() as usize] == 0 {
                    // Not consumed
                    let reg_size = entry.size();
                    if align <= reg_size || (resources_consumed % align) == 0 {
                        break;
                    }
                    tmp_status[entry.group() as usize] = -1; // Consume unaligned register
                }
                resources_consumed += entry.size();
                iter += 1;
            }
        }
        while size_left > 0 && iter != self.tiles.len() {
            let entry = &entries[self.tiles[iter]];
            iter += 1;
            let grp = entry.group() as usize;
            if tmp_status[grp] != 0 {
                continue; // Already consumed
            }
            let trial_size = entry.size();
            let Some(addr) = entry.addr_by_slot(ctx.spaces, &mut tmp_status[grp], trial_size, align)? else {
                return Ok(AssignResponse::Fail);
            };
            tmp_status[grp] = -1; // Consume the register
            pieces.push(piece_of(addr, trial_size));
            size_left -= trial_size;
            align = 1; // Treat remaining partial pieces as having no alignment requirement
        }
        if size_left > 0 {
            // Have to use stack to get enough bytes
            if !self.consume_from_stack {
                return Ok(AssignResponse::Fail);
            }
            let stack = &entries[self.stack_entry.expect("checked on decode")];
            let grp = stack.group() as usize;
            // Consume all the space we need
            let Some(addr) =
                stack.addr_by_slot_justified(ctx.spaces, &mut tmp_status[grp], size_left, align, self.justify_right)?
            else {
                return Ok(AssignResponse::Fail);
            };
            pieces.push(piece_of(addr, size_left));
        } else if size_left < 0 {
            // Have odd data-type size
            if self.resource_type == TypeClass::Float && pieces.len() == 1 {
                let tmp = pieces[0];
                let addr = ctx.spaces.construct_float_extension_address(&tmp.addr(), tmp.size as i32, dt_size)?;
                pieces[0] = piece_of(addr, dt_size);
            } else {
                justify_pieces(&mut pieces, -size_left, self.is_big_endian, self.consume_most_sig, self.justify_right);
            }
        }
        status.copy_from_slice(&tmp_status); // Commit resource usage for all the pieces
        res.flags = 0;
        res.ty = Some(dt);
        res.assign_address_from_pieces(&mut pieces, self.consume_most_sig, ctx.spaces, ctx.regs)?;
        Ok(AssignResponse::Success)
    }
}

impl MultiMemberAssign {
    fn assign_address(
        &self,
        list: &ParamList,
        dt: TypeId,
        ctx: &mut AssignContext<'_>,
        status: &mut [i32],
        res: &mut ParameterPieces,
    ) -> CoreResult<AssignResponse> {
        let mut tmp_status: Vec<i32> = status.to_vec();
        let mut pieces: Vec<VarnodeData> = Vec::new();
        let prim_types: Vec<TypeId> = {
            let primitives = PrimitiveExtractor::new(ctx.types, dt, false, 0, 16);
            if !primitives.is_valid()
                || primitives.size() == 0
                || primitives.contains_unknown()
                || !primitives.is_aligned()
                || primitives.contains_holes()
            {
                return Ok(AssignResponse::Fail);
            }
            (0..primitives.size()).map(|i| primitives.get(i).dt).collect()
        };
        let mut param = ParameterPieces::default();
        for cur_type in prim_types {
            if list.assign_address_fallback(
                ctx,
                self.resource_type,
                cur_type,
                !self.consume_from_stack,
                &mut tmp_status,
                &mut param,
            )? == AssignResponse::Fail
            {
                return Ok(AssignResponse::Fail);
            }
            pieces.push(piece_of(param.addr, ctx.size_of(cur_type)));
        }
        status.copy_from_slice(&tmp_status); // Commit resource usage for all the pieces
        res.flags = 0;
        res.ty = Some(dt);
        res.assign_address_from_pieces(&mut pieces, self.consume_most_sig, ctx.spaces, ctx.regs)?;
        Ok(AssignResponse::Success)
    }
}

impl MultiSlotDualAssign {
    fn initialize_entries(&mut self, list: &ParamList) -> CoreResult<()> {
        self.base_tiles = tiles_of(list, self.base_type);
        self.alt_tiles = tiles_of(list, self.alt_type);
        self.stack_entry = list.stack_entry_index();
        if self.base_tiles.is_empty() || self.alt_tiles.is_empty() {
            return Err(CoreError::low("Could not find matching resources for action: join_dual_class"));
        }
        let entries = list.entries();
        self.tile_size = entries[self.base_tiles[0]].size();
        if self.tile_size != entries[self.alt_tiles[0]].size() {
            return Err(CoreError::low("Storage class register sizes do not match for action: join_dual_class"));
        }
        if self.consume_from_stack && self.stack_entry.is_none() {
            return Err(CoreError::low("Cannot find matching stack resource for action: join_dual_class"));
        }
        Ok(())
    }

    fn decode(decoder: &dyn Decoder, list: &ParamList) -> CoreResult<MultiSlotDualAssign> {
        let is_big_endian = list.is_big_endian();
        let mut res = MultiSlotDualAssign {
            base_type: TypeClass::General, // Tile from general purpose registers
            alt_type: TypeClass::Float,    // Use specialized registers for floating-point components
            is_big_endian,
            consume_from_stack: false,
            consume_most_sig: is_big_endian,
            justify_right: is_big_endian,
            fill_alternate: false,
            tile_size: 0,
            base_tiles: Vec::new(),
            alt_tiles: Vec::new(),
            stack_entry: None,
        };
        let elem = decoder.open_element_with_id(ELEM_JOIN_DUAL_CLASS)?;
        loop {
            let attrib = decoder.get_next_attribute_id()?;
            if attrib == 0 {
                break;
            }
            if attrib == ATTRIB_REVERSEJUSTIFY.id {
                if decoder.read_bool()? {
                    res.justify_right = !res.justify_right;
                }
            } else if attrib == ATTRIB_REVERSESIGNIF.id {
                if decoder.read_bool()? {
                    res.consume_most_sig = !res.consume_most_sig;
                }
            } else if attrib == ATTRIB_STORAGE.id || attrib == ATTRIB_A.id {
                res.base_type = TypeClass::from_name(&decoder.read_string()?)?;
            } else if attrib == ATTRIB_B.id {
                res.alt_type = TypeClass::from_name(&decoder.read_string()?)?;
            } else if attrib == ATTRIB_STACKSPILL.id {
                res.consume_from_stack = decoder.read_bool()?;
            } else if attrib == ATTRIB_FILL_ALTERNATE.id {
                res.fill_alternate = decoder.read_bool()?;
            }
        }
        close_join_dual_class(decoder, elem)?;
        res.initialize_entries(list)?; // Need new firstIter
        Ok(res)
    }

    /// The first unconsumed tile at or after `iter` (`getFirstUnused`).
    fn first_unused(list: &ParamList, mut iter: usize, tiles: &[usize], status: &[i32]) -> usize {
        while iter != tiles.len() {
            if status[list.entries()[tiles[iter]].group() as usize] == 0 {
                return iter;
            }
            iter += 1;
        }
        tiles.len()
    }

    /// The class of the tile at offset `off`: 1 for the alternate class, 0 for the base class,
    /// -1 if the primitives do not tile properly (`getTileClass`). `index` is advanced past the
    /// primitives of the tile.
    fn tile_class(&self, types: &TypeFactory, prims: &PrimitiveExtractor<'_>, off: i32, index: &mut usize) -> i32 {
        let mut res = 1;
        let mut count = 0;
        let end_boundary = off + self.tile_size;
        if *index >= prims.size() {
            return -1;
        }
        let first_primitive = *prims.get(*index);
        while *index < prims.size() {
            let element = *prims.get(*index);
            if element.offset < off {
                return -1;
            }
            if element.offset >= end_boundary {
                break;
            }
            if element.offset + types.get(element.dt).size() > end_boundary {
                return -1;
            }
            count += 1;
            *index += 1;
            let storage = types.get(element.dt).metatype().type_class();
            if storage != self.alt_type {
                res = 0;
            }
        }
        if count == 0 {
            return -1; // Must be at least one primitive in section
        }
        if self.fill_alternate {
            // Only use altType if the tile contains one primitive of exactly the tile size
            if count > 1 {
                res = 0;
            }
            if types.get(first_primitive.dt).size() != self.tile_size {
                res = 0;
            }
        }
        res
    }

    fn assign_address(
        &self,
        list: &ParamList,
        dt: TypeId,
        ctx: &mut AssignContext<'_>,
        status: &mut [i32],
        res: &mut ParameterPieces,
    ) -> CoreResult<AssignResponse> {
        let entries = list.entries();
        let type_size = ctx.size_of(dt);
        let (_, align) = ctx.align_info(dt);
        let primitives = PrimitiveExtractor::new(ctx.types, dt, false, 0, 1024);
        if !primitives.is_valid() || primitives.size() == 0 || primitives.contains_holes() {
            return Ok(AssignResponse::Fail);
        }
        let mut primitive_index = 0usize;
        let mut tmp_status: Vec<i32> = status.to_vec();
        let mut pieces: Vec<VarnodeData> = Vec::new();
        let mut size_left = type_size;
        let mut iter_base = 0usize;
        let mut iter_alt = 0usize;
        while size_left > 0 {
            let iter_type = self.tile_class(ctx.types, &primitives, type_size - size_left, &mut primitive_index);
            if iter_type < 0 {
                return Ok(AssignResponse::Fail);
            }
            let entry = if iter_type == 0 {
                iter_base = Self::first_unused(list, iter_base, &self.base_tiles, &tmp_status);
                if iter_base == self.base_tiles.len() {
                    if !self.consume_from_stack {
                        return Ok(AssignResponse::Fail); // Out of general purpose registers
                    }
                    break;
                }
                &entries[self.base_tiles[iter_base]]
            } else {
                iter_alt = Self::first_unused(list, iter_alt, &self.alt_tiles, &tmp_status);
                if iter_alt == self.alt_tiles.len() {
                    if !self.consume_from_stack {
                        return Ok(AssignResponse::Fail); // Out of alternate registers
                    }
                    break;
                }
                &entries[self.alt_tiles[iter_alt]]
            };
            let trial_size = entry.size();
            let grp = entry.group() as usize;
            let Some(addr) = entry.addr_by_slot(ctx.spaces, &mut tmp_status[grp], trial_size, 1)? else {
                return Ok(AssignResponse::Fail);
            };
            tmp_status[grp] = -1; // Consume the register
            pieces.push(piece_of(addr, trial_size));
            size_left -= trial_size;
        }
        if size_left > 0 {
            if !self.consume_from_stack {
                return Ok(AssignResponse::Fail);
            }
            let stack = &entries[self.stack_entry.expect("checked on decode")];
            let grp = stack.group() as usize;
            // Consume all the space we need
            let Some(addr) =
                stack.addr_by_slot_justified(ctx.spaces, &mut tmp_status[grp], size_left, align, self.justify_right)?
            else {
                return Ok(AssignResponse::Fail);
            };
            pieces.push(piece_of(addr, size_left));
        }
        if size_left < 0 {
            // Have odd data-type size
            justify_pieces(&mut pieces, -size_left, self.is_big_endian, self.consume_most_sig, self.justify_right);
        }
        status.copy_from_slice(&tmp_status); // Commit resource usage for all the pieces
        res.flags = 0;
        res.ty = Some(dt);
        res.assign_address_from_pieces(&mut pieces, self.consume_most_sig, ctx.spaces, ctx.regs)?;
        Ok(AssignResponse::Success)
    }
}

impl ConsumeExtra {
    fn decode(decoder: &dyn Decoder, list: &ParamList) -> CoreResult<ConsumeExtra> {
        let mut res = ConsumeExtra { resource_type: TypeClass::General, match_size: true, tiles: Vec::new() };
        let elem = decoder.open_element_with_id(ELEM_CONSUME_EXTRA)?;
        loop {
            let attrib = decoder.get_next_attribute_id()?;
            if attrib == 0 {
                break;
            } else if attrib == ATTRIB_STORAGE.id {
                res.resource_type = TypeClass::from_name(&decoder.read_string()?)?;
            } else if attrib == ATTRIB_MATCHSIZE.id {
                res.match_size = decoder.read_bool()?;
            }
        }
        decoder.close_element(elem)?;
        res.tiles = tiles_of(list, res.resource_type);
        if res.tiles.is_empty() {
            return Err(CoreError::low("Could not find matching resources for action: consume_extra"));
        }
        Ok(res)
    }

    fn assign_address(
        &self,
        list: &ParamList,
        dt: TypeId,
        ctx: &AssignContext<'_>,
        status: &mut [i32],
    ) -> AssignResponse {
        let mut iter = 0usize;
        let mut size_left = ctx.size_of(dt);
        while size_left > 0 && iter != self.tiles.len() {
            let entry = &list.entries()[self.tiles[iter]];
            iter += 1;
            let grp = entry.group() as usize;
            if status[grp] != 0 {
                continue; // Already consumed
            }
            status[grp] = -1; // Consume the slot/register
            size_left -= entry.size();
            if !self.match_size {
                break; // Only consume a single register
            }
        }
        AssignResponse::Success
    }
}

impl ConsumeRemaining {
    fn decode(decoder: &dyn Decoder, list: &ParamList) -> CoreResult<ConsumeRemaining> {
        let elem = decoder.open_element_with_id(ELEM_CONSUME_REMAINING)?;
        let resource_type = TypeClass::from_name(&decoder.read_string_with_id(ATTRIB_STORAGE)?)?;
        decoder.close_element(elem)?;
        let tiles = tiles_of(list, resource_type);
        if tiles.is_empty() {
            return Err(CoreError::low("Could not find matching resources for action: consume_remaining"));
        }
        Ok(ConsumeRemaining { resource_type, tiles })
    }

    fn assign_address(&self, list: &ParamList, status: &mut [i32]) -> AssignResponse {
        for &t in &self.tiles {
            let grp = list.entries()[t].group() as usize;
            if status[grp] != 0 {
                continue; // Already consumed
            }
            status[grp] = -1; // Consume the slot/register
        }
        AssignResponse::Success
    }
}

impl ExtraStack {
    fn decode(decoder: &dyn Decoder, list: &ParamList) -> CoreResult<ExtraStack> {
        let mut after_bytes = -1;
        let mut after_storage = TypeClass::General;
        let elem = decoder.open_element_with_id(ELEM_EXTRA_STACK)?;
        loop {
            let attrib = decoder.get_next_attribute_id()?;
            if attrib == 0 {
                break;
            } else if attrib == ATTRIB_AFTER_BYTES.id {
                after_bytes = decoder.read_unsigned_integer()? as i32;
            } else if attrib == ATTRIB_AFTER_STORAGE.id {
                after_storage = TypeClass::from_name(&decoder.read_string()?)?;
            }
        }
        decoder.close_element(elem)?;
        let stack_entry = list
            .stack_entry_index()
            .ok_or_else(|| CoreError::low("Cannot find matching <pentry> for action: extra_stack"))?;
        Ok(ExtraStack { after_bytes, after_storage, stack_entry })
    }

    fn assign_address(
        &self,
        list: &ParamList,
        dt: TypeId,
        ctx: &mut AssignContext<'_>,
        status: &mut [i32],
        res: &ParameterPieces,
    ) -> CoreResult<AssignResponse> {
        let entries = list.entries();
        let stack = &entries[self.stack_entry];
        if res.addr.space == stack.space() {
            return Ok(AssignResponse::Success); // Parameter was already assigned to the stack
        }
        let grp = stack.group();
        // Check whether we have consumed enough storage to need to adjust the stack yet
        if self.after_bytes > 0 {
            let mut bytes_consumed = 0;
            for entry in entries {
                if entry.group() == grp || entry.type_class() != self.after_storage {
                    continue;
                }
                if status[entry.group() as usize] != 0 {
                    bytes_consumed += entry.size();
                }
            }
            if bytes_consumed < self.after_bytes {
                return Ok(AssignResponse::Success);
            }
        }
        // We assign the stack address (but ignore the actual address) updating the status for
        // the stack, which consumes the stack resources.
        let (_, align) = ctx.align_info(dt);
        let size = ctx.size_of(dt);
        stack.slot_address(ctx.spaces, &mut status[grp as usize], size, align);
        Ok(AssignResponse::Success)
    }
}

// ---------------------------------------------------------------------------------------------
// Rules
// ---------------------------------------------------------------------------------------------

/// A rule for assigning storage to a data-type (`ModelRule`): a data-type filter, optional
/// qualifier, a main action, and extra actions that run before (discarded on failure) and
/// after (on success).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelRule {
    filter: DatatypeFilter,
    qualifier: Option<QualifierFilter>,
    assign: AssignAction,
    preconditions: Vec<AssignAction>,
    sideeffects: Vec<AssignAction>,
}

impl ModelRule {
    /// A rule from components, with no qualifier or extra actions (the C++ constructor taking
    /// a filter and an action).
    pub fn from_components(filter: DatatypeFilter, assign: AssignAction) -> ModelRule {
        ModelRule { filter, qualifier: None, assign, preconditions: Vec::new(), sideeffects: Vec::new() }
    }

    /// The main action.
    pub fn action(&self) -> &AssignAction {
        &self.assign
    }

    /// Assign storage to `dt` if the rule applies (`assignAddress`); [`AssignResponse::Fail`]
    /// if it does not apply or the action fails.
    ///
    /// # Errors
    /// Fails if a join record cannot be created, or a pointer type cannot be built.
    pub fn assign_address(
        &self,
        list: &ParamList,
        dt: TypeId,
        proto: &PrototypePieces,
        pos: i32,
        ctx: &mut AssignContext<'_>,
        status: &mut [i32],
        res: &mut ParameterPieces,
    ) -> CoreResult<AssignResponse> {
        if !self.filter.filter(ctx.types, dt) {
            return Ok(AssignResponse::Fail);
        }
        if let Some(q) = &self.qualifier {
            if !q.filter(ctx.types, proto, pos) {
                return Ok(AssignResponse::Fail);
            }
        }
        let mut tmp_status: Vec<i32> = status.to_vec();
        for pre in &self.preconditions {
            pre.assign_address(list, dt, proto, pos, ctx, &mut tmp_status, res)?;
        }
        let response = self.assign.assign_address(list, dt, proto, pos, ctx, &mut tmp_status, res)?;
        if response != AssignResponse::Fail {
            status.copy_from_slice(&tmp_status);
            for side in &self.sideeffects {
                side.assign_address(list, dt, proto, pos, ctx, status, res)?;
            }
        }
        Ok(response)
    }

    /// Test and mark the trial(s) that can be a valid return value (`fillinOutputMap`).
    pub fn fillin_output_map(&self, list: &ParamList, active: &mut ParamActive) -> bool {
        self.assign.fillin_output_map(list, active)
    }

    /// `true` if [`fillin_output_map`](Self::fillin_output_map) is active for the rule
    /// (`canAffectFillinOutput`).
    pub fn can_affect_fillin_output(&self) -> bool {
        self.assign.can_affect_fillin_output()
    }

    /// Decode a rule from a `<rule>` element (`decode`). `list` supplies the entries the
    /// actions refer to; they must all have been decoded already.
    ///
    /// # Errors
    /// Fails on a malformed rule, or one naming resources the list does not have.
    pub fn decode(decoder: &dyn Decoder, list: &ParamList) -> CoreResult<ModelRule> {
        let mut qualifiers: Vec<QualifierFilter> = Vec::new();
        let elem = decoder.open_element_with_id(ELEM_RULE)?;
        let filter = DatatypeFilter::decode_filter(decoder)?;
        while let Some(qual) = QualifierFilter::decode_filter(decoder)? {
            qualifiers.push(qual);
        }
        let qualifier = match qualifiers.len() {
            0 => None,
            1 => qualifiers.pop(),
            _ => Some(QualifierFilter::And(qualifiers)),
        };
        let mut preconditions = Vec::new();
        while let Some(precond) = AssignAction::decode_precondition(decoder, list)? {
            preconditions.push(precond);
        }
        let assign = AssignAction::decode_action(decoder, list)?;
        let mut sideeffects = Vec::new();
        while decoder.peek_element()? != 0 {
            sideeffects.push(AssignAction::decode_sideeffect(decoder, list)?);
        }
        decoder.close_element(elem)?;
        Ok(ModelRule { filter, qualifier, assign, preconditions, sideeffects })
    }
}
