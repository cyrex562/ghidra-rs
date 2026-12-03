//! Hints about the layout of a local address space and the analyses that gather them
//! (`varmap.hh` / `varmap.cc`, everything except [`ScopeLocal`](super::local_scope)).
//!
//! * [`RangeHint`]: a partial data-type for a range of bytes (typically in the stack space), with the
//!   rules for merging overlapping hints.
//! * [`AliasChecker`]: finds the pointers into the space and so which locals may be aliased.
//! * [`MapState`]: collects hints from varnodes, pointers, guarded accesses and existing symbols, and
//!   hands them out sorted, ready for [`Database::restructure`](super::Database::restructure).
//!
//! The IR walks take the varnode bank and an [`OpView`] by reference, never a `Funcdata`; see
//! `docs/decompiler-shapes.md` (D12).

use std::collections::HashSet;

use crate::decompiler::core::address::{calc_mask, sign_extend, Address, Range, RangeList};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::ir::{OpView, VarnodeBank, VarnodeId};
use crate::decompiler::core::space::{AddrSpace, SpaceId};
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::core::types::{Metatype, TypeFactory, TypeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::db::Database;
use super::scope::EntryMap;

/// `RangeHint` boolean properties.
pub mod range_hint_flags {
    /// The data-type for the range is locked (`typelock`).
    pub const TYPELOCK: u32 = 1;
    /// Only a constant is `COPY`ed into the range (`copy_constant`).
    pub const COPY_CONSTANT: u32 = 2;
    /// The reference is at the end of the array, try to backfill (`backfill`).
    pub const BACKFILL: u32 = 4;
}

/// The basic categorization of a [`RangeHint`] (`RangeHint::RangeType`). The derived order is the
/// numeric order [`RangeHint::compare`] uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RangeType {
    /// A data-type with a fixed size.
    Fixed = 0,
    /// An array with a (possibly unknown) number of elements.
    Open = 1,
    /// An (artificial) boundary to the range of bytes being analysed.
    Endpoint = 2,
}

/// The parts of the function prototype that the local-variable analysis reads (`FuncProto`'s
/// `hasModel`, `isStackGrowsNegative`, `getLocalRange` and `getParamRange`). `FuncProto` is not
/// ported yet; whoever owns it builds one of these.
#[derive(Clone, Copy, Debug)]
pub struct LocalLayout<'a> {
    /// Does the prototype have a model (`hasModel`)?
    pub has_model: bool,
    /// Does the stack grow towards smaller offsets (`isStackGrowsNegative`)?
    pub stack_grows_negative: bool,
    /// Addresses that can hold local variables (`getLocalRange`).
    pub local_range: &'a RangeList,
    /// Addresses that can hold parameters of the function (`getParamRange`).
    pub param_range: &'a RangeList,
}

/// What [`MapState::add_guard`] reads of a `LoadGuard` (heritage; not ported yet): a `LOAD` or `STORE`
/// whose pointer may reach an array in the space, with the range of the array index it was
/// recovered for. Heritage's `LoadGuard` implements this.
pub trait GuardView {
    /// Is the guard valid for this op-code, `LOAD` or `STORE` (`isValid`)?
    fn is_valid(&self, opc: OpCode) -> bool;
    /// The step of the index, i.e. the element size, 0 if there is no sign of array access (`getStep`).
    fn step(&self) -> i32;
    /// The lowest address the access reaches (`getMinimum`).
    fn minimum(&self) -> u64;
    /// The highest address the access reaches (`getMaximum`).
    fn maximum(&self) -> u64;
    /// Is the range known to be exact (`isRangeLocked`)?
    fn is_range_locked(&self) -> bool;
    /// The data-type of the pointer input of the guarded op as the op reads it
    /// (`getOp()->getIn(1)->getTypeReadFacing(getOp())`).
    fn pointer_type(&self) -> TypeId;
    /// The size of the value the op stores or loads: input 2 of a `STORE`, the output of a `LOAD`.
    fn accessed_size(&self, opc: OpCode) -> i32;
}

/// Partial data-type information mapped to a range of bytes (`RangeHint`): where the data-type
/// starts, what it might be, and how far it extends (possibly as an array).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RangeHint {
    /// Starting offset of the range of bytes (`start`).
    pub start: u64,
    /// Number of bytes in a single element of the range (`size`).
    pub size: i32,
    /// A signed version of the starting offset (`sstart`).
    pub sstart: i64,
    /// Putative data-type for a single element (`type`).
    pub ty: TypeId,
    /// Additional boolean properties, see [`range_hint_flags`] (`flags`).
    pub flags: u32,
    /// The type of range (`rangeType`).
    pub range_type: RangeType,
    /// Minimum upper bound on the array index, if the range is [`Open`](RangeType::Open) (`highind`).
    pub highind: i32,
}

impl RangeHint {
    /// A hint with all its fields (the initialising constructor).
    pub fn new(start: u64, size: i32, sstart: i64, ty: TypeId, flags: u32, range_type: RangeType, highind: i32) -> Self {
        RangeHint { start, size, sstart, ty, flags, range_type, highind }
    }

    /// Is the data-type for the range locked (`isTypeLock`)?
    pub fn is_type_lock(&self) -> bool {
        self.flags & range_hint_flags::TYPELOCK != 0
    }

    /// Does this hint want to back fill its data-type (`isBackfill`)?
    pub fn is_backfill(&self) -> bool {
        self.flags & range_hint_flags::BACKFILL != 0
    }

    /// Can the other range be absorbed into this one as a constant (`isConstAbsorbable`)? This is
    /// assumed to be open. If this is a primitive integer or float and the other range is just a
    /// constant being copied, even a bigger constant is absorbed.
    pub fn is_const_absorbable(&self, b: &RangeHint, types: &TypeFactory) -> bool {
        if b.flags & range_hint_flags::COPY_CONSTANT == 0 {
            return false;
        }
        if b.is_type_lock() {
            return false;
        }
        if b.size < self.size {
            return false;
        }
        let ty = types.get(self.ty);
        if !matches!(ty.metatype(), Metatype::Int | Metatype::Uint | Metatype::Bool | Metatype::Float) {
            return false;
        }
        if !matches!(types.get(b.ty).metatype(), Metatype::Unknown | Metatype::Int | Metatype::Uint) {
            return false;
        }
        let mut end = self.sstart;
        if self.highind > 0 {
            end = end.wrapping_add(self.highind.wrapping_mul(ty.align_size()) as i64);
        } else {
            end = end.wrapping_add(self.size as i64);
        }
        b.sstart <= end
    }

    /// Can the intersecting range coexist with this one at their offsets (`reconcile`)? That is, do
    /// the data-type layouts line up so their union loses no data-type information.
    ///
    /// # Errors
    /// A component lookup in a spacebase data-type.
    pub fn reconcile(&self, b: &RangeHint, types: &mut TypeFactory) -> CoreResult<bool> {
        let (a, b) = if types.get(self.ty).align_size() < types.get(b.ty).align_size() {
            (b, self) // Make sure b is smallest
        } else {
            (self, b)
        };
        if b.is_type_lock() {
            return Ok(false);
        }
        let a_align = types.get(a.ty).align_size() as i64;
        let mut modv = (b.sstart - a.sstart)
            .checked_rem(a_align)
            .ok_or_else(|| CoreError::low("Data-type with zero alignment size in a range hint"))?;
        if modv < 0 {
            modv += a_align;
        }

        let b_align = types.get(b.ty).align_size();
        let mut sub = Some(a.ty);
        while let Some(s) = sub {
            if types.get(s).align_size() <= b_align {
                break;
            }
            match types.get_sub_type(s, modv)? {
                Some((t, m)) => {
                    sub = Some(t);
                    modv = m;
                }
                None => sub = None,
            }
        }

        if let Some(s) = sub {
            if types.get(s).align_size() == b_align {
                return Ok(true);
            }
            // If we reach here, b overlaps multiple components of a
        }

        // If we reach here, component sizes do not match. Check for data-types we want to protect more

        if b.range_type == RangeType::Open && b.is_const_absorbable(a, types) {
            return Ok(true);
        }
        let ameta = types.get(a.ty).metatype();
        if ameta != Metatype::Struct && ameta != Metatype::Union {
            if ameta != Metatype::Array {
                return Ok(false);
            }
            let base = types.get(a.ty).as_array().map(|d| d.arrayof);
            if base.map(|t| types.get(t).metatype()) != Some(Metatype::Unknown) {
                return Ok(false);
            }
        }
        // For structures, unions, and arrays, test if b looks like a partial/combined data-type
        let bmeta = types.get(b.ty).metatype();
        if matches!(bmeta, Metatype::Unknown | Metatype::Int | Metatype::Uint) {
            return Ok(true);
        }
        if bmeta == Metatype::Array {
            let base = types.get(b.ty).as_array().map(|d| d.arrayof);
            if base.map(|t| types.get(t).metatype()) == Some(Metatype::Unknown) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Does this range or the other contain the other (`contain`)? Assumes this range starts at
    /// least as early as the other and that they intersect.
    pub fn contain(&self, b: &RangeHint) -> bool {
        if self.sstart == b.sstart {
            return true;
        }
        b.sstart + b.size as i64 - 1 <= self.sstart + self.size as i64 - 1
    }

    /// Is this range's data-type preferred over the other's (`preferred`)? A locked data-type beats
    /// an unlocked one, a fixed size beats an open one, otherwise the data-type order decides.
    /// `reconcile` is true if the two ranges have reconciled data-types.
    pub fn preferred(&self, b: &RangeHint, reconcile: bool, types: &TypeFactory) -> bool {
        if self.start != b.start {
            return true; // Something must occupy a->start to b->start
        }
        // Prefer the locked type
        if b.is_type_lock() {
            if !self.is_type_lock() {
                return false;
            }
        } else if self.is_type_lock() {
            return true;
        }

        if self.range_type == RangeType::Open && b.range_type != RangeType::Open {
            if !reconcile {
                return false; // Throw out open range
            }
            if self.is_const_absorbable(b, types) {
                return true;
            }
        } else if b.range_type == RangeType::Open && self.range_type != RangeType::Open {
            if !reconcile {
                return true; // Throw out open range
            }
            if b.is_const_absorbable(self, types) {
                return false;
            }
        } else if self.range_type == RangeType::Fixed
            && b.range_type == RangeType::Fixed
            && self.size != b.size
            && !reconcile
        {
            return self.size > b.size;
        }

        types.type_order(self.ty, b.ty) < 0 // Prefer the more specific
    }

    /// Try to concatenate another range onto this one (`attemptJoin`): if this is an array and the
    /// next range has the same element size, a close data-type, lines up with the array step, is not
    /// locked and does not push the array past what is known of its limits, absorb it.
    ///
    /// # Errors
    /// A data-type with zero alignment size.
    pub fn attempt_join(&mut self, b: &mut RangeHint, types: &TypeFactory) -> CoreResult<bool> {
        if b.is_backfill() && self.attempt_backfill(b, types)? {
            return Ok(true);
        }
        if self.range_type != RangeType::Open {
            return Ok(false);
        }
        if b.range_type == RangeType::Endpoint {
            return Ok(false); // Don't merge with bounding range
        }
        if self.is_const_absorbable(b, types) {
            self.absorb(b, types);
            return Ok(true);
        }
        if self.highind < 0 {
            return Ok(false);
        }
        let mut settype = self.ty; // Assume we will keep this data-type
        if types.get(settype).align_size() != types.get(b.ty).align_size() {
            return Ok(false);
        }
        if settype != b.ty {
            let mut a_test = self.ty;
            let mut b_test = b.ty;
            while types.get(a_test).metatype() == Metatype::Ptr {
                if types.get(b_test).metatype() != Metatype::Ptr {
                    break;
                }
                let (Some(ap), Some(bp)) = (types.get(a_test).as_pointer(), types.get(b_test).as_pointer()) else {
                    break;
                };
                a_test = ap.ptrto;
                b_test = bp.ptrto;
            }
            let am = types.get(a_test).metatype();
            let bm = types.get(b_test).metatype();
            if am == Metatype::Unknown {
                settype = b.ty;
            } else if bm == Metatype::Unknown
                || (am == Metatype::Int && bm == Metatype::Uint)
                || (am == Metatype::Uint && bm == Metatype::Int)
            {
                // keep this data-type
            } else if a_test != b_test {
                // If they are both not unknown, they must be the same
                return Ok(false);
            }
        }
        if self.is_type_lock() {
            return Ok(false);
        }
        if b.is_type_lock() {
            return Ok(false);
        }
        let align = types.get(settype).align_size() as i64;
        let mut diffsz = b.sstart - self.sstart;
        let rem = diffsz
            .checked_rem(align)
            .ok_or_else(|| CoreError::low("Data-type with zero alignment size in a range hint"))?;
        if rem != 0 {
            return Ok(false);
        }
        diffsz /= align;
        if diffsz > self.highind as i64 {
            return Ok(false);
        }
        self.ty = settype;
        self.absorb(b, types);
        Ok(true)
    }

    /// Move the start of this hint backward in increments of the data-type's aligned size, as close
    /// as possible to `point` (`backfillToPoint`).
    fn backfill_to_point(&mut self, point: i64, types: &TypeFactory) -> CoreResult<()> {
        let align = types.get(self.ty).align_size() as i64;
        let diff = self.sstart - point;
        let num = diff
            .checked_div(align)
            .ok_or_else(|| CoreError::low("Data-type with zero alignment size in a range hint"))?;
        let amount = num * align;
        self.sstart -= amount;
        self.start = self.start.wrapping_sub(amount as u64);
        Ok(())
    }

    /// Backfill another hint into the space after this one (`attemptBackfill`): `true` if `b` is
    /// treated as having been absorbed into this hint.
    fn attempt_backfill(&mut self, b: &mut RangeHint, types: &TypeFactory) -> CoreResult<bool> {
        let rightedge = self.sstart + self.size as i64;
        if b.sstart < rightedge {
            return Ok(true);
        }
        if self.range_type != RangeType::Open {
            b.backfill_to_point(rightedge, types)?; // If not open, backfill all the way to right edge
            return Ok(false);
        }
        if self.is_backfill() {
            return Ok(true); // Throw out second backfill if there are two in a row
        }
        b.backfill_to_point((b.sstart - rightedge) / 2, types)?; // Backfill half way into open space
        Ok(true)
    }

    /// Move the start of this hint backward by element sizes, up to `max_elements`, to the start of
    /// `range`; no change is made if no start lies inside the range (`backfillOpen`).
    fn backfill_open(&mut self, range: &Range, max_elements: u64, types: &TypeFactory) {
        if self.start < range.first {
            return;
        }
        let diff = self.start - range.first;
        let align = types.get(self.ty).align_size() as u64;
        if align == 0 {
            return;
        }
        let num = (diff / align).min(max_elements);
        let amount = num * align;
        let tmp_start = self.start - amount;
        if !range.contains(&Address::new(range.space, tmp_start)) {
            return;
        }
        self.start = tmp_start;
        self.sstart -= amount as i64;
    }

    /// Absorb the details of the other range into this one, except the data-type (`absorb`): inherit
    /// an open range type and its indexing information. This range's data-type is assumed to be
    /// compatible with the other's and preferred, and is not changed.
    pub fn absorb(&mut self, b: &RangeHint, types: &TypeFactory) {
        let my_align = types.get(self.ty).align_size();
        if b.range_type == RangeType::Open {
            if my_align == types.get(b.ty).align_size() {
                // Compatible element data-type
                self.range_type = RangeType::Open;
                if 0 <= b.highind {
                    // If b has array indexing
                    let mut diffsz = b.sstart - self.sstart;
                    diffsz /= my_align as i64;
                    let trialhi = (b.highind as i64 + diffsz) as i32;
                    if self.highind < trialhi {
                        self.highind = trialhi;
                    }
                }
            } else if self.start == b.start {
                let meta = types.get(self.ty).metatype();
                if meta != Metatype::Struct && meta != Metatype::Union {
                    self.range_type = RangeType::Open;
                }
            }
        } else if b.flags & range_hint_flags::COPY_CONSTANT != 0 && self.range_type == RangeType::Open {
            let diffsz = b.sstart - self.sstart + b.size as i64;
            if diffsz > self.size as i64 {
                let trialhi = (diffsz / my_align as i64) as i32;
                if self.highind < trialhi {
                    self.highind = trialhi;
                }
            }
        }
        if self.flags & range_hint_flags::COPY_CONSTANT != 0 && b.flags & range_hint_flags::COPY_CONSTANT == 0 {
            self.flags ^= range_hint_flags::COPY_CONSTANT;
        }
    }

    /// Make this range the union of itself and an intersecting range (`merge`). The union must succeed
    /// in some form; the data-type information of both is kept if possible, otherwise changed.
    ///
    /// The C++ method returns `false` on every path (its documentation says `true` if the overlap was
    /// reconciled), so [`Database::restructure`](super::Database::restructure) never reports overlap
    /// problems; kept as is.
    ///
    /// # Errors
    /// Both data-types are locked and cannot be reconciled.
    pub fn merge(&mut self, b: &RangeHint, types: &mut TypeFactory) -> CoreResult<bool> {
        let did_reconcile;
        let res_type; // 0=this, 1=b, 2=confuse

        if b.range_type == RangeType::Endpoint {
            return Err(CoreError::low("RangeHint overlaps endpoint"));
        }
        if self.contain(b) {
            // Does one range contain the other
            did_reconcile = self.reconcile(b, types)?; // Can the data-type layout be reconciled
            if !did_reconcile && self.start != b.start {
                res_type = 2;
            } else {
                res_type = if self.preferred(b, did_reconcile, types) { 0 } else { 1 };
            }
        } else {
            did_reconcile = false;
            res_type = if self.is_type_lock() { 0 } else { 2 };
        }
        // Check for really problematic cases
        if !did_reconcile && self.is_type_lock() {
            if b.is_type_lock() {
                return Err(CoreError::low(format!(
                    "Overlapping forced variable types : {}   {}",
                    types.get(self.ty).name(),
                    types.get(b.ty).name()
                )));
            }
            if self.start != b.start {
                return Ok(false); // Discard b entirely
            }
        }

        match res_type {
            0 => self.absorb(b, types),
            1 => {
                let copy_range = *self;
                self.ty = b.ty;
                self.flags = b.flags;
                self.range_type = b.range_type;
                self.highind = b.highind;
                self.size = b.size;
                self.absorb(&copy_range, types);
            }
            _ => {
                // Concede confusion about types, set unknown type rather than this or b's type
                self.flags = 0;
                self.range_type = RangeType::Fixed;
                let diff = (b.sstart - self.sstart) as i32;
                if diff + b.size > self.size {
                    self.size = diff + b.size;
                }
                if !matches!(self.size, 1 | 2 | 4 | 8) {
                    self.size = 1;
                    self.range_type = RangeType::Open;
                }
                self.ty = types.get_base(self.size, Metatype::Unknown)?;
                self.flags = 0;
                self.highind = -1;
                return Ok(false);
            }
        }
        Ok(false)
    }

    /// Order this hint against another (`compare`): by signed offset, size (smaller first), range
    /// type, flags and high index. The data-type is not compared. Returns -1, 0 or 1.
    pub fn compare(&self, op2: &RangeHint) -> i32 {
        if self.sstart != op2.sstart {
            return if self.sstart < op2.sstart { -1 } else { 1 };
        }
        if self.size != op2.size {
            return if self.size < op2.size { -1 } else { 1 }; // Small sizes come first
        }
        if self.range_type != op2.range_type {
            return if self.range_type < op2.range_type { -1 } else { 1 };
        }
        if self.flags != op2.flags {
            return if self.flags < op2.flags { -1 } else { 1 };
        }
        if self.highind != op2.highind {
            return if self.highind < op2.highind { -1 } else { 1 };
        }
        0
    }
}

/// A varnode holding a pointer, and an index added to it, if any (`AliasChecker::AddBase`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddBase {
    /// The varnode holding the base pointer.
    pub base: VarnodeId,
    /// The index value, if one was added.
    pub index: Option<VarnodeId>,
}

/// The input varnode of the base register of a spacebase space (`Funcdata::findSpacebaseInput`).
///
/// # Errors
/// The space has no base register.
pub fn find_spacebase_input(
    vbank: &VarnodeBank,
    spaces: &AddrSpaceManager,
    space: SpaceId,
) -> CoreResult<Option<VarnodeId>> {
    let point = spaces.space(space).spacebase(0)?;
    Ok(vbank.find_input(point.size as i32, &Address::new(point.space, point.offset)))
}

/// Light-weight analysis of pointers and aliasing in an address space, usually the stack
/// (`AliasChecker`).
///
/// [`gather`](Self::gather) looks for pointer references into the space; then
/// [`has_local_alias`](Self::has_local_alias) asks whether a varnode in the space is (possibly)
/// aliased by one of them.
#[derive(Clone, Debug)]
pub struct AliasChecker {
    space: Option<SpaceId>,
    word_size: u32,
    spacebase: Option<VarnodeId>,
    add_base: Vec<AddBase>,
    alias: Vec<u64>,
    calculated: bool,
    local_extreme: u64,
    local_boundary: u64,
    alias_boundary: u64,
    direction: i32,
}

impl Default for AliasChecker {
    fn default() -> Self {
        AliasChecker::new()
    }
}

impl AliasChecker {
    /// A checker that has gathered nothing.
    pub fn new() -> Self {
        AliasChecker {
            space: None,
            word_size: 1,
            spacebase: None,
            add_base: Vec::new(),
            alias: Vec::new(),
            calculated: false,
            local_extreme: 0,
            local_boundary: 0,
            alias_boundary: 0,
            direction: 1,
        }
    }

    /// Set up the basic boundaries of the stack layout, informed by the prototype model if present
    /// (`deriveBoundaries`).
    fn derive_boundaries(&mut self, layout: &LocalLayout<'_>) {
        self.local_extreme = !0u64; // Default settings
        self.local_boundary = 0x100_0000;
        if self.direction == -1 {
            self.local_extreme = self.local_boundary;
        }
        if layout.has_model {
            let local = layout.local_range.first_range();
            let param = layout.param_range.last_range();
            if local.is_some() && param.is_some() {
                self.local_boundary = param.map(|p| p.last).unwrap_or(0);
                if self.direction == -1 {
                    self.local_boundary = layout.param_range.first_range().map(|r| r.first).unwrap_or(0);
                    self.local_extreme = self.local_boundary;
                }
            }
        }
    }

    /// Look through the additive uses of the space's base pointer and calculate the offsets where an
    /// aliased region starts (`gatherInternal`).
    fn gather_internal<O: OpView + ?Sized>(&mut self, vbank: &VarnodeBank, ops: &O) {
        self.calculated = true;
        self.alias_boundary = self.local_extreme;
        let Some(spacebase) = self.spacebase else { return }; // No possible alias

        self.add_base = Self::gather_additive_base(vbank, ops, spacebase);
        for i in 0..self.add_base.len() {
            let mut offset = Self::gather_offset(vbank, ops, self.add_base[i].base);
            offset = AddrSpace::address_to_byte(offset, self.word_size); // Convert to byte offset
            self.alias.push(offset);
            if self.direction == 1 {
                if offset < self.local_boundary {
                    continue; // Parameter ref
                }
            } else if offset > self.local_boundary {
                continue; // Parameter ref
            }
            // Always consider anything AFTER a pointer reference as aliased, regardless of the stack direction
            if offset < self.alias_boundary {
                self.alias_boundary = offset;
            }
        }
    }

    /// Gather the pointers into a space (`gather`). `spacebase` is the input varnode of the space's
    /// base register ([`find_spacebase_input`]). With `defer` the calculation waits for the first
    /// [`has_local_alias`](Self::has_local_alias).
    pub fn gather<O: OpView + ?Sized>(
        &mut self,
        spaces: &AddrSpaceManager,
        space: SpaceId,
        spacebase: Option<VarnodeId>,
        layout: &LocalLayout<'_>,
        defer: bool,
        vbank: &VarnodeBank,
        ops: &O,
    ) {
        let spc = spaces.space(space);
        self.space = Some(space);
        self.word_size = spc.word_size();
        self.spacebase = spacebase;
        self.calculated = false; // Defer calculation
        self.add_base.clear();
        self.alias.clear();
        self.direction = if spc.stack_grows_negative() { 1 } else { -1 }; // 1 for normal negative stack growth
        self.derive_boundaries(layout);
        if !defer {
            self.gather_internal(vbank, ops);
        }
    }

    /// Might the varnode be aliased by a pointer (`hasLocalAlias`)? A rough analysis: `false` means
    /// the varnode is unlikely to have an alias, `true` that it might.
    pub fn has_local_alias<O: OpView + ?Sized>(&mut self, vbank: &VarnodeBank, ops: &O, vn: VarnodeId) -> bool {
        if !self.calculated {
            self.gather_internal(vbank, ops);
        }
        let v = &vbank[vn];
        if Some(v.space()) != self.space {
            return false;
        }
        // For positive stack growth, this is not a good test because values being queued on the
        // stack to be passed to a subfunction always have offsets a little bit bigger than ALL
        // local variables on the stack
        if self.direction == -1 {
            return false;
        }
        v.offset() >= self.alias_boundary
    }

    /// Sort the alias starting offsets (`sortAlias`).
    pub fn sort_alias(&mut self) {
        self.alias.sort_unstable();
    }

    /// The collection of pointer varnodes (`getAddBase`).
    pub fn add_base(&self) -> &[AddBase] {
        &self.add_base
    }

    /// The alias starting offsets (`getAlias`).
    pub fn alias(&self) -> &[u64] {
        &self.alias
    }

    /// For every sum the starting varnode is involved in, collect the final result varnode of the sum
    /// (`gatherAdditiveBase`). A sum uses only `INT_ADD`, `INT_SUB`, `PTRADD`, `PTRSUB` and
    /// `SEGMENTOP`; the walk goes forward through the additive descendants and collects the roots.
    pub fn gather_additive_base<O: OpView + ?Sized>(
        vbank: &VarnodeBank,
        ops: &O,
        startvn: VarnodeId,
    ) -> Vec<AddBase> {
        let mut addbase = Vec::new();
        let mut vnqueue: Vec<AddBase> = Vec::new(); // varnodes involved in addition with original vn
        let mut marks: HashSet<VarnodeId> = HashSet::new();
        marks.insert(startvn);
        vnqueue.push(AddBase { base: startvn, index: None });
        let mut i = 0;
        while i < vnqueue.len() {
            let vn = vnqueue[i].base;
            let mut indexvn = vnqueue[i].index; // shared by every use of vn, as in C++
            i += 1;
            let mut nonadduse = false;
            for &op in vbank[vn].descend() {
                match ops.code(op) {
                    OpCode::CpuiCopy => {
                        nonadduse = true; // Treat COPY as both non-add use and part of ADD expression
                        if let Some(subvn) = ops.output(op) {
                            if marks.insert(subvn) {
                                vnqueue.push(AddBase { base: subvn, index: indexvn });
                            }
                        }
                    }
                    OpCode::CpuiIntSub => {
                        if ops.input(op, 1) == Some(vn) {
                            // Subtracting the pointer
                            nonadduse = true;
                            continue;
                        }
                        if let Some(othervn) = ops.input(op, 1) {
                            if !vbank[othervn].is_constant() {
                                indexvn = Some(othervn);
                            }
                        }
                        if let Some(subvn) = ops.output(op) {
                            if marks.insert(subvn) {
                                vnqueue.push(AddBase { base: subvn, index: indexvn });
                            }
                        }
                    }
                    code @ (OpCode::CpuiIntAdd
                    | OpCode::CpuiPtradd
                    | OpCode::CpuiPtrsub
                    | OpCode::CpuiSegmentop) => {
                        if matches!(code, OpCode::CpuiIntAdd | OpCode::CpuiPtradd) {
                            // Check if something else is being added in besides a constant
                            let mut othervn = ops.input(op, 1);
                            if othervn == Some(vn) {
                                othervn = ops.input(op, 0);
                            }
                            if let Some(o) = othervn {
                                if !vbank[o].is_constant() {
                                    indexvn = Some(o);
                                }
                            }
                        }
                        if let Some(subvn) = ops.output(op) {
                            if marks.insert(subvn) {
                                vnqueue.push(AddBase { base: subvn, index: indexvn });
                            }
                        }
                    }
                    _ => nonadduse = true, // Used in non-additive expression
                }
            }
            if nonadduse {
                addbase.push(AddBase { base: vn, index: indexvn });
            }
        }
        addbase
    }

    /// If the varnode is a sum result, the constant part of the sum (`gatherOffset`): the constant
    /// terms found by traversing the syntax tree backwards through additive operations only.
    pub fn gather_offset<O: OpView + ?Sized>(vbank: &VarnodeBank, ops: &O, vn: VarnodeId) -> u64 {
        let v = &vbank[vn];
        if v.is_constant() {
            return v.offset();
        }
        let Some(def) = v.def() else { return 0 };
        let sub = |slot: usize| ops.input(def, slot).map_or(0, |i| Self::gather_offset(vbank, ops, i));
        let retval = match ops.code(def) {
            OpCode::CpuiCopy => sub(0),
            OpCode::CpuiPtrsub | OpCode::CpuiIntAdd => sub(0).wrapping_add(sub(1)),
            OpCode::CpuiIntSub => sub(0).wrapping_sub(sub(1)),
            OpCode::CpuiPtradd => {
                let othervn = ops.input(def, 2);
                let mut r = sub(0);
                let other_off = othervn.map_or(0, |o| vbank[o].offset());
                match ops.input(def, 1) {
                    Some(i1) if vbank[i1].is_constant() => {
                        r = r.wrapping_add(vbank[i1].offset().wrapping_mul(other_off));
                    }
                    Some(_) if other_off == 1 => {
                        // We need to treat PTRADD exactly as if it were encoded as an ADD and MULT
                        // Because a plain MULT truncates the ADD tree
                        // We only follow getIn(1) if the PTRADD multiply is by 1
                        r = r.wrapping_add(sub(1));
                    }
                    _ => {}
                }
                r
            }
            OpCode::CpuiSegmentop => sub(2),
            _ => 0,
        };
        retval & calc_mask(v.size())
    }
}

/// A container of data-type hints about the layout of an address space (`MapState`).
///
/// Hints come from varnodes ([`gather_varnodes`](Self::gather_varnodes)), pointers
/// ([`gather_open`](Self::gather_open)) and existing symbols ([`gather_symbols`](Self::gather_symbols));
/// after [`initialize`](Self::initialize) they are sorted and walked with [`next`](Self::next) and
/// [`get_next`](Self::get_next).
#[derive(Clone, Debug)]
pub struct MapState {
    spaceid: SpaceId,
    range: RangeList,
    maplist: Vec<RangeHint>,
    iter: usize,
    default_type: TypeId,
    checker: AliasChecker,
    /// The addresses of the stack region reserved for parameters (`paramRange`).
    param_range: RangeList,
    /// An open reference into the region reserved for parameters was seen (`paramRangeHit`).
    param_range_hit: bool,
}

impl MapState {
    /// A collection for `spc`. `rn` is the subset of addresses to analyse, `pm` the subset considered
    /// parameters, which is removed from the range (`MapState`).
    pub fn new(spc: SpaceId, rn: &RangeList, pm: &RangeList, default_type: TypeId) -> Self {
        let mut range = rn.clone();
        for r in pm.iter() {
            range.remove_range(r.space, r.first, r.last); // Clear possible input symbols
        }
        MapState {
            spaceid: spc,
            range,
            maplist: Vec::new(),
            iter: 0,
            default_type,
            checker: AliasChecker::new(),
            param_range: pm.clone(),
            param_range_hit: false,
        }
    }

    /// Was an open reference into the region reserved for parameters seen (`hasParamRangeHit`)?
    pub fn has_param_range_hit(&self) -> bool {
        self.param_range_hit
    }

    /// Try to adjust a hint that is out of range (`adjustOutOfRange`): truncate its data-type so it
    /// fits, or, assuming it is out of bounds because of array slack, shift it into the nearest legal
    /// range, as a backfill hint if it is shifted backward. `false` if the hint cannot be used.
    fn adjust_out_of_range(&mut self, types: &TypeFactory, st: &mut u64, ct: &mut TypeId, fl: &mut u32) -> bool {
        let ct_size = types.get(*ct).size();
        if self.param_range.in_range(&Address::new(self.spaceid, *st), ct_size) {
            self.param_range_hit = true;
            return false;
        }
        let default_size = types.get(self.default_type).size();
        if default_size < ct_size && self.range.in_range(&Address::new(self.spaceid, *st), default_size) {
            // Range starts valid but crosses over out of bounds
            *ct = self.default_type; // Convert to unknown array extending to boundary
            return true;
        }
        if *st == 0 {
            return false; // Let annotateRawStackPtr handle this offset
        }
        // Assume this is an array reference with a constant offset folded in
        // Try to shift the reference into the valid range
        let Some(near) = self.range.get_nearest_range(self.spaceid, *st) else { return false };
        let align = types.get(*ct).align_size() as u64;
        if align == 0 {
            return false;
        }
        let size = ct_size as u64;
        if near.last < *st {
            let num = (*st - near.last - 1) / align;
            *st = st.wrapping_sub(align * (num + 1));
            if !near.contains(&Address::new(self.spaceid, st.wrapping_add(size).wrapping_sub(1))) {
                *st = st.wrapping_sub(align);
            }
            if !near.contains(&Address::new(self.spaceid, *st)) {
                return false;
            }
            *fl |= range_hint_flags::BACKFILL;
        } else {
            let num = (near.first - *st + 1) / align;
            *st = st.wrapping_add(align * (num + 1));
            if !near.contains(&Address::new(self.spaceid, *st)) {
                return false;
            }
            if !near.contains(&Address::new(self.spaceid, st.wrapping_add(size).wrapping_sub(1))) {
                return false;
            }
        }
        true
    }

    /// The hints collected so far, in collection order until [`initialize`](Self::initialize) sorts them.
    pub fn hints(&self) -> &[RangeHint] {
        &self.maplist
    }

    /// Add a hint for a range of bytes (`addRange`). A missing or zero-size data-type is replaced by
    /// the default. A range not wholly inside the analysed subset is dropped.
    pub fn add_range(
        &mut self,
        spaces: &AddrSpaceManager,
        types: &TypeFactory,
        st: u64,
        ct: Option<TypeId>,
        fl: u32,
        rt: RangeType,
        hi: i32,
    ) {
        let mut st = st;
        let mut fl = fl;
        let mut ct = match ct {
            Some(c) if types.get(c).size() != 0 => c, // Must have a real type
            _ => self.default_type,
        };
        let mut sz = types.get(ct).size();
        if !self.range.in_range(&Address::new(self.spaceid, st), sz) {
            if rt != RangeType::Open {
                return;
            }
            if !self.adjust_out_of_range(types, &mut st, &mut ct, &mut fl) {
                return;
            }
            sz = types.get(ct).size();
        }
        let spc = spaces.space(self.spaceid);
        let sst = AddrSpace::byte_to_address(st, spc.word_size()) as i64;
        let sst = sign_extend(sst, spc.addr_size() as i32 * 8 - 1);
        let sst = AddrSpace::address_to_byte(sst as u64, spc.word_size()) as i64;
        self.maplist.push(RangeHint::new(st, sz, sst, ct, fl, rt, hi));
    }

    /// Add a reference to a specific data-type (`addFixedType`). An array, partial structure or partial
    /// union may be added as an open range.
    ///
    /// # Errors
    /// No unknown data-type of the needed size.
    pub fn add_fixed_type(
        &mut self,
        spaces: &AddrSpaceManager,
        types: &mut TypeFactory,
        start: u64,
        ct: TypeId,
        flags: u32,
    ) -> CoreResult<()> {
        let dt = types.get(ct);
        match dt.metatype() {
            Metatype::PartialStruct => {
                let size = dt.size();
                let Some(tps) = dt.as_partial_struct().cloned() else {
                    return Err(CoreError::low("Partial structure without its fields"));
                };
                let parent = tps.container;
                let pmeta = types.get(parent).metatype();
                if pmeta == Metatype::Struct && tps.offset == 0 {
                    // If initial fields of TYPE_STRUCT are moved here
                    self.add_range(spaces, types, start, Some(parent), 0, RangeType::Open, -1); // Treat as an open reference
                } else if pmeta == Metatype::Array {
                    // If elements of an array are moved here
                    let base = types.get(parent).as_array().map(|a| a.arrayof);
                    if let Some(base) = base {
                        if types.get(base).metatype() != Metatype::Unknown {
                            self.add_range(spaces, types, start, Some(base), 0, RangeType::Open, -1);
                        }
                    }
                }
                // If the Varnode is a constant COPY, generate a fixed reference as well
                if flags != 0 {
                    let unk = types.get_base(size, Metatype::Unknown)?;
                    self.add_range(spaces, types, start, Some(unk), flags, RangeType::Fixed, -1);
                }
            }
            Metatype::PartialUnion => {
                if let Some(tpu) = dt.as_partial_union() {
                    if tpu.offset == 0 {
                        // If the initial fields of TYPE_UNION are moved here
                        let parent = tpu.container;
                        self.add_range(spaces, types, start, Some(parent), 0, RangeType::Open, -1); // Treat as an open reference
                    }
                }
            }
            _ => self.add_range(spaces, types, start, Some(ct), flags, RangeType::Fixed, -1),
        }
        Ok(())
    }

    /// Among a sequence of hints with the same start and size, select the most specific data-type,
    /// give every element that data-type and drop duplicates (`reconcileDatatypes`). Assumes the list
    /// is sorted and not empty.
    fn reconcile_datatypes(&mut self, types: &TypeFactory) {
        let mut new_list: Vec<RangeHint> = Vec::with_capacity(self.maplist.len());
        let mut start_pos = 0usize;
        let mut start_hint = self.maplist[0];
        let mut start_datatype = start_hint.ty;
        new_list.push(start_hint);
        let mut cur_pos = 1;
        while cur_pos < self.maplist.len() {
            let cur_hint = self.maplist[cur_pos];
            cur_pos += 1;
            if cur_hint.start == start_hint.start && cur_hint.size == start_hint.size && cur_hint.flags == start_hint.flags {
                let cur_datatype = cur_hint.ty;
                if types.type_order(cur_datatype, start_datatype) < 0 {
                    // Take the most specific variant of data-type
                    start_datatype = cur_datatype;
                }
                if new_list.last().map_or(true, |last| cur_hint.compare(last) != 0) {
                    new_list.push(cur_hint); // Keep the current hint if it is otherwise different
                }
            } else {
                while start_pos < new_list.len() {
                    new_list[start_pos].ty = start_datatype;
                    start_pos += 1;
                }
                start_hint = cur_hint;
                start_datatype = start_hint.ty;
                new_list.push(start_hint);
            }
        }
        while start_pos < new_list.len() {
            new_list[start_pos].ty = start_datatype;
            start_pos += 1;
        }
        self.maplist = new_list;
    }

    /// Turn a `LOAD` or `STORE` guard into a hint, using any data-type or index information
    /// (`addGuard`).
    ///
    /// # Errors
    /// No unknown data-type of the needed size.
    pub fn add_guard<G: GuardView + ?Sized>(
        &mut self,
        spaces: &AddrSpaceManager,
        types: &mut TypeFactory,
        guard: &G,
        opc: OpCode,
    ) -> CoreResult<()> {
        if !guard.is_valid(opc) {
            return Ok(());
        }
        let mut step = guard.step();
        if step == 0 {
            return Ok(()); // No definitive sign of array access
        }
        let mut ct = guard.pointer_type();
        if types.get(ct).metatype() == Metatype::Ptr {
            if let Some(p) = types.get(ct).as_pointer() {
                ct = p.ptrto;
            }
            while types.get(ct).metatype() == Metatype::Array {
                match types.get(ct).as_array() {
                    Some(a) => ct = a.arrayof,
                    None => break,
                }
            }
        }
        let out_size = guard.accessed_size(opc);
        if out_size != step {
            // LOAD size doesn't match step: field in array of structures or something more unusual
            if out_size > step || out_size == 0 || step % out_size != 0 {
                return Ok(());
            }
            // Since the LOAD size divides the step and we want to preserve the arrayness
            // we pretend we have an array of LOAD's size
            step = out_size;
        }
        if types.get(ct).align_size() != step {
            // Make sure data-type matches our step size
            if step > 8 {
                return Ok(()); // Don't manufacture primitives bigger than 8-bytes
            }
            ct = types.get_base(step, Metatype::Unknown)?;
        }
        if guard.is_range_locked() {
            let min_items = ((guard.maximum().wrapping_sub(guard.minimum()) as i64).wrapping_add(1) / step as i64) as i32;
            self.add_range(spaces, types, guard.minimum(), Some(ct), 0, RangeType::Open, min_items - 1);
        } else {
            self.add_range(spaces, types, guard.minimum(), Some(ct), 0, RangeType::Open, 3);
        }
        Ok(())
    }

    /// Add a hint for each symbol of an address map (`gatherSymbols`).
    pub fn gather_symbols(
        &mut self,
        db: &Database,
        spaces: &AddrSpaceManager,
        types: &TypeFactory,
        rangemap: Option<&EntryMap>,
    ) {
        let Some(rangemap) = rangemap else { return };
        for eid in rangemap.records() {
            let entry = db.entry(eid);
            let sym = db.symbol(entry.symbol());
            let start = entry.addr().offset;
            let flags = if sym.is_type_locked() { range_hint_flags::TYPELOCK } else { 0 };
            self.add_range(spaces, types, start, Some(sym.type_id()), flags, RangeType::Fixed, -1);
        }
    }

    /// Sort the collection and add the terminating hint (`initialize`). Returns `true` if the
    /// collection is not empty and iteration can begin.
    pub fn initialize(&mut self, spaces: &AddrSpaceManager, types: &TypeFactory) -> bool {
        // Enforce boundaries of local variables
        let Some(lastrange) = self.range.last_signed_range(spaces, self.spaceid) else {
            return false;
        };
        if self.maplist.is_empty() {
            return false;
        }
        let spc = spaces.space(self.spaceid);
        let high = spc.wrap_offset(lastrange.last.wrapping_add(1));
        let sst = AddrSpace::byte_to_address(high, spc.word_size()) as i64;
        let sst = sign_extend(sst, spc.addr_size() as i32 * 8 - 1);
        let sst = AddrSpace::address_to_byte(sst as u64, spc.word_size()) as i64;
        // Add extra range to bound any final open entry
        self.maplist.push(RangeHint::new(high, 1, sst, self.default_type, 0, RangeType::Endpoint, -2));

        self.maplist.sort_by(|a, b| a.compare(b).cmp(&0)); // stable, as `stable_sort`
        self.reconcile_datatypes(types);
        self.iter = 0;
        if self.maplist[0].is_backfill() {
            // If there is an initial backfill into open space
            if let Some(sub) = self.range.get_range(self.spaceid, self.maplist[0].start) {
                self.maplist[0].backfill_open(&sub, 127, types); // go ahead and fill it now
            }
        }
        true
    }

    /// Sort the alias starting offsets (`sortAlias`).
    pub fn sort_alias(&mut self) {
        self.checker.sort_alias();
    }

    /// The alias starting offsets (`getAlias`).
    pub fn alias(&self) -> &[u64] {
        self.checker.alias()
    }

    /// The pointer analysis of the space.
    pub fn checker(&self) -> &AliasChecker {
        &self.checker
    }

    /// Is the varnode read by an operation that is more than a copy between its own storage
    /// (`isReadActive`)? `INDIRECT`, `MULTIEQUAL` and `PIECE` ops that just move it between the same
    /// storage do not count.
    fn is_read_active<O: OpView + ?Sized>(
        vbank: &VarnodeBank,
        ops: &O,
        spaces: &AddrSpaceManager,
        vn: VarnodeId,
    ) -> bool {
        let vaddr = vbank[vn].addr();
        for &op in vbank[vn].descend() {
            let out_addr = ops.output(op).map(|o| vbank[o].addr());
            if ops.is_marker(op) {
                if out_addr != Some(vaddr) {
                    return true;
                }
            } else {
                match ops.code(op) {
                    OpCode::CpuiPiece => {
                        let Some(mut addr) = out_addr else { return true };
                        let slot = if addr.is_big_endian(spaces) { 0 } else { 1 };
                        if ops.input(op, slot) != Some(vn) {
                            let sz = ops.input(op, slot).map_or(0, |i| vbank[i].size());
                            addr = addr.add(spaces, sz as i64);
                        }
                        if vaddr != addr {
                            return true;
                        }
                    }
                    OpCode::CpuiSubpiece => {
                        // Any data-type information comes from the output Varnode, so we ignore input
                    }
                    _ => return true,
                }
            }
        }
        false
    }

    /// Add a hint for each varnode stored in the space (`gatherVarnodes`), with its current data-type.
    ///
    /// # Errors
    /// No unknown data-type of the needed size.
    pub fn gather_varnodes<O: OpView + ?Sized>(
        &mut self,
        vbank: &VarnodeBank,
        ops: &O,
        spaces: &AddrSpaceManager,
        types: &mut TypeFactory,
    ) -> CoreResult<()> {
        let vns: Vec<VarnodeId> = vbank
            .loc_iter(vbank.begin_loc_space(self.spaceid), vbank.end_loc_space(self.spaceid, spaces))
            .collect();
        for vn in vns {
            let v = &vbank[vn];
            if v.is_free() {
                continue;
            }
            // Do not force Varnode flags on the entry as the flags were inherited from the previous
            // (now obsolete) entry
            let (offset, ty) = (v.offset(), v.ty());
            if !v.is_written() {
                if Self::is_read_active(vbank, ops, spaces, vn) {
                    self.add_fixed_type(spaces, types, offset, ty, 0)?;
                }
                continue;
            }
            let Some(op) = v.def() else { continue };
            match ops.code(op) {
                OpCode::CpuiIndirect => {
                    let invn = ops.input(op, 0).map(|i| vbank[i].addr());
                    if Some(v.addr()) != invn || Self::is_read_active(vbank, ops, spaces, vn) {
                        self.add_fixed_type(spaces, types, offset, ty, 0)?;
                    }
                }
                OpCode::CpuiMultiequal => {
                    let n = ops.num_input(op);
                    let all_same = (0..n).all(|i| ops.input(op, i).map(|x| vbank[x].addr()) == Some(v.addr()));
                    if !all_same || Self::is_read_active(vbank, ops, spaces, vn) {
                        self.add_fixed_type(spaces, types, offset, ty, 0)?;
                    }
                }
                OpCode::CpuiPiece => {
                    // Treat PIECE as two COPYs
                    let mut addr = v.addr();
                    let slot = if addr.is_big_endian(spaces) { 0 } else { 1 };
                    if let Some(in_first) = ops.input(op, slot) {
                        let f = &vbank[in_first];
                        if f.addr() != addr {
                            self.add_fixed_type(spaces, types, addr.offset, f.ty(), 0)?;
                        }
                        addr = addr.add(spaces, f.size() as i64);
                    }
                    if let Some(in_second) = ops.input(op, 1 - slot) {
                        let s = &vbank[in_second];
                        if s.addr() != addr {
                            self.add_fixed_type(spaces, types, addr.offset, s.ty(), 0)?;
                        }
                    }
                    if Self::is_read_active(vbank, ops, spaces, vn) {
                        self.add_fixed_type(spaces, types, offset, ty, 0)?;
                    }
                }
                OpCode::CpuiSubpiece => {
                    // Don't treat SUBPIECE as an active write if it is just copying to the same storage location
                    let (Some(in0), Some(in1)) = (ops.input(op, 0), ops.input(op, 1)) else { continue };
                    let mut addr = vbank[in0].addr();
                    let trunc = if addr.is_big_endian(spaces) {
                        vbank[in0].size() - v.size() - vbank[in1].offset() as i32
                    } else {
                        vbank[in1].offset() as i32
                    };
                    addr = addr.add(spaces, trunc as i64);
                    if addr != v.addr() || Self::is_read_active(vbank, ops, spaces, vn) {
                        self.add_fixed_type(spaces, types, offset, ty, 0)?;
                    }
                }
                OpCode::CpuiCopy => {
                    let konst = ops.input(op, 0).is_some_and(|i| vbank[i].is_constant());
                    let fl = if konst { range_hint_flags::COPY_CONSTANT } else { 0 };
                    self.add_fixed_type(spaces, types, offset, ty, fl)?;
                }
                _ => self.add_fixed_type(spaces, types, offset, ty, 0)?,
            }
        }
        Ok(())
    }

    /// For each varnode that looks like a pointer into the space, add an open hint, and one for each
    /// `LOAD` and `STORE` guard (`gatherOpen`). `spacebase` is the base register's input varnode
    /// ([`find_spacebase_input`]).
    ///
    /// # Errors
    /// No unknown data-type of the needed size.
    #[allow(clippy::too_many_arguments)]
    pub fn gather_open<O: OpView + ?Sized, G: GuardView>(
        &mut self,
        vbank: &VarnodeBank,
        ops: &O,
        spaces: &AddrSpaceManager,
        types: &mut TypeFactory,
        layout: &LocalLayout<'_>,
        spacebase: Option<VarnodeId>,
        load_guards: &[G],
        store_guards: &[G],
    ) -> CoreResult<()> {
        self.checker.gather(spaces, self.spaceid, spacebase, layout, false, vbank, ops);

        let addbase: Vec<AddBase> = self.checker.add_base().to_vec();
        let alias: Vec<u64> = self.checker.alias().to_vec();
        for (i, ab) in addbase.iter().enumerate() {
            let offset = alias[i];
            let mut ct = Some(vbank[ab.base].ty());
            if let Some(t) = ct {
                if types.get(t).metatype() == Metatype::Ptr {
                    let mut p = types.get(t).as_pointer().map(|p| p.ptrto);
                    while let Some(x) = p {
                        if types.get(x).metatype() != Metatype::Array {
                            break;
                        }
                        p = types.get(x).as_array().map(|a| a.arrayof);
                    }
                    ct = p;
                } else {
                    ct = None; // Do unknown array
                }
            }
            let min_items = if ab.index.is_some() { 3 } else { -1 }; // If there is an index, assume it takes on at least the 4 values [0,3]
            self.add_range(spaces, types, offset, ct, 0, RangeType::Open, min_items);
        }

        for g in load_guards {
            self.add_guard(spaces, types, g, OpCode::CpuiLoad)?;
        }
        for g in store_guards {
            self.add_guard(spaces, types, g, OpCode::CpuiStore)?;
        }
        Ok(())
    }

    /// The current hint (`next`). Valid after a successful [`initialize`](Self::initialize).
    pub fn next(&self) -> &RangeHint {
        &self.maplist[self.iter]
    }

    /// The current hint, for the joins that backfill it (`next`).
    pub fn next_mut(&mut self) -> &mut RangeHint {
        &mut self.maplist[self.iter]
    }

    /// Advance to the next hint; `false` when there is none (`getNext`).
    pub fn get_next(&mut self) -> bool {
        self.iter += 1;
        self.iter < self.maplist.len()
    }
}
