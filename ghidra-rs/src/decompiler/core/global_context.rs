//! Address-based context for the disassembler and decompiler (`globalcontext.hh` /
//! `globalcontext.cc`).
//!
//! *Context* is a set of named variables that hold concrete values at specific addresses of the
//! binary: *low-level* variables (packed bit-fields in a *blob* of `u32` words, which can change
//! how instructions decode) and *tracked* registers (ordinary storage treated as a constant over
//! a code range). [`ContextDatabase`] is the interface; [`ContextInternal`] is the in-memory
//! implementation, a [`PartMap`] on addresses. The second implementation, `ContextGhidra`, that
//! asks the Ghidra client, belongs to the program seam (task D4) and implements the same trait.
//!
//! # Shape
//!
//! `ContextDatabase` is a trait: the decompiler holds exactly one database whose implementation
//! is chosen at start-up, which is a genuine extension point. C++ hands out raw `uintm *` blob
//! pointers from `getRegionForSet`/`getRegionToChangePoint`; here those protected hooks take a
//! visitor closure over `&mut [u32]` instead ([`ContextDatabase::for_region_set`],
//! [`ContextDatabase::for_region_to_change_point`]). Blobs are read as `&[u32]` slices.
//!
//! Operations that need address spaces take the [`AddrSpaceManager`].
//!
//! # Faithfully preserved quirks
//!
//! * Decoding a `<context_pointset>` with no address clears the whole default blob for *each*
//!   `<set>` child, so only the last child's value survives. The encoder never produces that
//!   element (it does not write the defaults), so this only matters for hand-written input.
//! * [`ContextCache::set_context_range`] invalidates on the three C++ overlap tests, the last
//!   two of which ignore the address space.

use std::collections::BTreeMap;

use super::address::{calc_mask, Address, Range, VarnodeData};
use super::error::{CoreError, CoreResult};
use super::part_map::PartMap;
use super::space::SpaceId;
use super::space_manager::{AddrSpaceManager, RegisterLookup};
use crate::program::model::pcode::decoder::Decoder;
use crate::program::model::pcode::encoder::Encoder;
use crate::program::model::pcode::ids::{
    ATTRIB_NAME, ATTRIB_VAL, ELEM_CONTEXT_DATA, ELEM_CONTEXT_POINTS, ELEM_CONTEXT_POINTSET,
    ELEM_CONTEXT_SET, ELEM_SET, ELEM_TRACKED_POINTSET, ELEM_TRACKED_SET,
};

/// Number of bits in one context word (`8*sizeof(uintm)`).
const WORD_BITS: i32 = 32;

/// Description of a context variable within the disassembly context blob
/// (`ContextBitRange`).
///
/// Context is stored as individual integer values packed into a sequence of 32-bit words. A
/// value is a contiguous range of bits within one word; its size ranges from 1 bit to a whole
/// word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContextBitRange {
    word: usize,
    startbit: i32,
    endbit: i32,
    shift: i32,
    mask: u32,
}

impl ContextBitRange {
    /// Define a context value from an absolute bit range (`ContextBitRange(sbit,ebit)`).
    ///
    /// Bits within the whole blob are labeled from 0 as the *most* significant bit of the first
    /// word. The value must lie inside a single word ([`ContextInternal::register_variable`]
    /// checks that).
    pub fn new(sbit: i32, ebit: i32) -> ContextBitRange {
        let word = (sbit / WORD_BITS) as usize;
        let startbit = sbit - word as i32 * WORD_BITS;
        let endbit = ebit - word as i32 * WORD_BITS;
        let shift = WORD_BITS - endbit - 1;
        let mask = (!0u32).checked_shr((startbit + shift) as u32).unwrap_or(0);
        ContextBitRange { word, startbit, endbit, shift, mask }
    }

    /// The right-shift to apply when unpacking the value from its word (`getShift`).
    pub fn shift(&self) -> i32 {
        self.shift
    }

    /// The mask to apply (after shifting) when unpacking the value (`getMask`).
    pub fn mask(&self) -> u32 {
        self.mask
    }

    /// The index of the word that holds the value (`getWord`).
    pub fn word(&self) -> usize {
        self.word
    }

    /// The first (most significant) bit of the value within its word.
    pub fn start_bit(&self) -> i32 {
        self.startbit
    }

    /// The last (least significant) bit of the value within its word.
    pub fn end_bit(&self) -> i32 {
        self.endbit
    }

    /// Set this value within a context blob (`setValue`).
    pub fn set_value(&self, vec: &mut [u32], val: u32) {
        let mut newval = vec[self.word];
        newval &= !(self.mask << self.shift);
        newval |= (val & self.mask) << self.shift;
        vec[self.word] = newval;
    }

    /// Retrieve this value from a context blob (`getValue`).
    pub fn get_value(&self, vec: &[u32]) -> u32 {
        (vec[self.word] >> self.shift) & self.mask
    }
}

/// A tracked register and the value it contains (`TrackedContext`), as returned when querying
/// [`ContextDatabase::tracked_set`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrackedContext {
    /// Storage details of the register being tracked.
    pub loc: VarnodeData,
    /// The value of the register.
    pub val: u64,
}

/// A set of tracked registers and their values at one code point (`TrackedSet`).
pub type TrackedSet = Vec<TrackedContext>;

impl TrackedContext {
    /// Encode as a `<set>` element: the register storage and its value.
    pub fn encode(&self, encoder: &mut dyn Encoder, mgr: &AddrSpaceManager) -> CoreResult<()> {
        encoder.open_element(ELEM_SET)?;
        mgr.encode_attributes(encoder, self.loc.space, self.loc.offset, Some(self.loc.size as i32))?;
        encoder.write_unsigned_integer(ATTRIB_VAL, self.val)?;
        encoder.close_element(ELEM_SET)?;
        Ok(())
    }

    /// Decode from a `<set>` element.
    pub fn decode(
        decoder: &dyn Decoder,
        mgr: &mut AddrSpaceManager,
        regs: &dyn RegisterLookup,
    ) -> CoreResult<TrackedContext> {
        let elem = decoder.open_element_with_id(ELEM_SET)?;
        let loc = VarnodeData::decode_from_attributes(decoder, mgr, regs)?;
        let val = decoder.read_unsigned_integer_with_id(ATTRIB_VAL)?;
        decoder.close_element(elem)?;
        Ok(TrackedContext { loc, val })
    }
}

/// Encode all tracked register values for one address as a `<tracked_pointset>` element
/// (`ContextDatabase::encodeTracked`). Nothing is written for an empty set.
pub fn encode_tracked(
    encoder: &mut dyn Encoder,
    mgr: &AddrSpaceManager,
    addr: &Address,
    vec: &TrackedSet,
) -> CoreResult<()> {
    if vec.is_empty() {
        return Ok(());
    }
    encoder.open_element(ELEM_TRACKED_POINTSET)?;
    mgr.encode_attributes(encoder, addr.space, addr.offset, None)?;
    for t in vec {
        t.encode(encoder, mgr)?;
    }
    encoder.close_element(ELEM_TRACKED_POINTSET)?;
    Ok(())
}

/// Restore a sequence of tracked register values from the `<set>` children of the open element
/// (`ContextDatabase::decodeTracked`).
pub fn decode_tracked(
    decoder: &dyn Decoder,
    mgr: &mut AddrSpaceManager,
    regs: &dyn RegisterLookup,
) -> CoreResult<TrackedSet> {
    let mut vec = TrackedSet::new();
    while decoder.peek_element()? != 0 {
        vec.push(TrackedContext::decode(decoder, mgr, regs)?);
    }
    Ok(vec)
}

/// An interface to a database of disassembly/decompiler context information
/// (`ContextDatabase`).
///
/// Low-level context variables are queried and set by name ([`variable_value`],
/// [`set_variable`], [`set_variable_region`]) but the disassembler accesses all the variables at
/// an address as one group through [`get_context`], [`set_context_change_point`] and
/// [`set_context_region`]. Tracked variables are queried as a group through [`tracked_set`] and
/// [`create_set`].
///
/// [`variable_value`]: ContextDatabase::variable_value
/// [`set_variable`]: ContextDatabase::set_variable
/// [`set_variable_region`]: ContextDatabase::set_variable_region
/// [`get_context`]: ContextDatabase::get_context
/// [`set_context_change_point`]: ContextDatabase::set_context_change_point
/// [`set_context_region`]: ContextDatabase::set_context_region
/// [`tracked_set`]: ContextDatabase::tracked_set
/// [`create_set`]: ContextDatabase::create_set
pub trait ContextDatabase {
    // ---- the protected virtual hooks of C++ ----

    /// The description of the context variable called `nm` (`getVariable`).
    ///
    /// # Errors
    /// If the variable does not exist.
    fn variable(&self, nm: &str) -> CoreResult<ContextBitRange>;

    /// Visit the context blob(s) for the address range `[addr1, addr2)`, marking the bits that
    /// are about to be set (`getRegionForSet`).
    ///
    /// A split is forced at `addr1`, and at least one blob is visited. `addr2` may be
    /// [`Address::invalid`], in which case the blob is valid from `addr1` to the next split
    /// point. `num` is the word index and `mask` the (shifted) mask of the value being set.
    fn for_region_set(
        &mut self,
        addr1: &Address,
        addr2: &Address,
        num: usize,
        mask: u32,
        f: &mut dyn FnMut(&mut [u32]),
    );

    /// Visit the context blobs starting at `addr` up to the first address where the value
    /// described by `num`/`mask` was explicitly set before (`getRegionToChangePoint`).
    fn for_region_to_change_point(
        &mut self,
        addr: &Address,
        num: usize,
        mask: u32,
        f: &mut dyn FnMut(&mut [u32]),
    );

    /// The blob holding all default context values, on top of which all other values are
    /// overlaid (`getDefaultValue()`).
    fn default_blob(&self) -> &[u32];

    /// Mutable access to the default blob.
    fn default_blob_mut(&mut self) -> &mut [u32];

    // ---- the public virtual methods ----

    /// The number of words in a context blob (`getContextSize`).
    fn context_size(&self) -> usize;

    /// Register a new named context variable as a bit range of the blob (`registerVariable`).
    /// The blob grows if necessary. The variable must lie inside one word and all variables
    /// must be registered before any value is set.
    fn register_variable(&mut self, nm: &str, sbit: i32, ebit: i32) -> CoreResult<()>;

    /// The context blob that applies at `addr` (`getContext(addr)`).
    fn get_context(&self, addr: &Address) -> &[u32];

    /// The context blob that applies at `addr` plus the first and last offsets (in `addr`'s
    /// space) between which it is valid (`getContext(addr,first,last)`).
    fn get_context_bounds(&self, mgr: &AddrSpaceManager, addr: &Address) -> (&[u32], u64, u64);

    /// The default values of all tracked registers (`getTrackedDefault`).
    fn tracked_default_mut(&mut self) -> &mut TrackedSet;

    /// The tracked register values that apply at `addr` (`getTrackedSet`).
    fn tracked_set(&self, addr: &Address) -> &TrackedSet;

    /// Create an empty tracked register set valid over `[addr1, addr2)`, blowing away old
    /// values (`createSet`). Callers that want to keep old or default values copy them in.
    fn create_set(&mut self, addr1: &Address, addr2: &Address) -> &mut TrackedSet;

    /// Encode the entire database (`encode`).
    fn encode(&self, encoder: &mut dyn Encoder, mgr: &AddrSpaceManager) -> CoreResult<()>;

    /// Restore the state of this database from a `<context_points>` element (`decode`).
    fn decode(
        &mut self,
        decoder: &dyn Decoder,
        mgr: &mut AddrSpaceManager,
        regs: &dyn RegisterLookup,
    ) -> CoreResult<()>;

    /// Add initial context state from a `<context_data>` element of the compiler or processor
    /// specification (`decodeFromSpec`).
    fn decode_from_spec(
        &mut self,
        decoder: &dyn Decoder,
        mgr: &mut AddrSpaceManager,
        regs: &dyn RegisterLookup,
    ) -> CoreResult<()>;

    // ---- provided methods (non-virtual in C++) ----

    /// Provide a default value for a context variable (`setVariableDefault`). The default is
    /// returned for addresses not overlaid with other values.
    fn set_variable_default(&mut self, nm: &str, val: u32) -> CoreResult<()> {
        let var = self.variable(nm)?;
        var.set_value(self.default_blob_mut(), val);
        Ok(())
    }

    /// The default value of a context variable (`getDefaultValue(nm)`).
    fn variable_default(&self, nm: &str) -> CoreResult<u32> {
        let var = self.variable(nm)?;
        Ok(var.get_value(self.default_blob()))
    }

    /// Set a context value starting at `addr` up to the next point of change (`setVariable`).
    fn set_variable(&mut self, nm: &str, addr: &Address, value: u32) -> CoreResult<()> {
        let bitrange = self.variable(nm)?;
        let num = bitrange.word();
        let mask = bitrange.mask() << bitrange.shift();
        self.for_region_to_change_point(addr, num, mask, &mut |blob| {
            bitrange.set_value(blob, value);
        });
        Ok(())
    }

    /// The value of a context variable at `addr`; the default if no value was set for a range
    /// containing it (`getVariable(nm,addr)`).
    fn variable_value(&self, nm: &str, addr: &Address) -> CoreResult<u32> {
        let bitrange = self.variable(nm)?;
        Ok(bitrange.get_value(self.get_context(addr)))
    }

    /// Set a specific context value starting at `addr`, *painting* it across the range up to the
    /// point where another change for the variable was specified (`setContextChangePoint`). No
    /// other variable changes. `num` is the word index, `mask` delimits the variable within the
    /// word, and `value` is already shifted.
    fn set_context_change_point(&mut self, addr: &Address, num: usize, mask: u32, value: u32) {
        self.for_region_to_change_point(addr, num, mask, &mut |blob| {
            let mut val = blob[num];
            val &= !mask; // Clear range to zero
            val |= value;
            blob[num] = val;
        });
    }

    /// Set a context value over an explicit address range `[addr1, addr2)`
    /// (`setContextRegion`); `value` is already shifted.
    fn set_context_region(
        &mut self,
        addr1: &Address,
        addr2: &Address,
        num: usize,
        mask: u32,
        value: u32,
    ) {
        self.for_region_set(addr1, addr2, num, mask, &mut |blob| {
            blob[num] = (blob[num] & !mask) | value;
        });
    }

    /// Set a context variable by name over an address range (`setVariableRegion`).
    fn set_variable_region(
        &mut self,
        nm: &str,
        begad: &Address,
        endad: &Address,
        value: u32,
    ) -> CoreResult<()> {
        let bitrange = self.variable(nm)?;
        self.for_region_set(
            begad,
            endad,
            bitrange.word(),
            bitrange.mask() << bitrange.shift(),
            &mut |blob| bitrange.set_value(blob, value),
        );
        Ok(())
    }

    /// The value of a tracked register at a code address (`getTrackedValue`).
    ///
    /// If `mem` is tracked, the value at `point` is returned; if it lies inside a tracked
    /// region the value is trimmed to the contained bytes. An untracked region yields 0.
    fn tracked_value(&self, mgr: &AddrSpaceManager, mem: &VarnodeData, point: &Address) -> u64 {
        tracked_value_in(self.tracked_set(point), mgr, mem)
    }
}

/// The value of a tracked register within an already fetched [`TrackedSet`]
/// (the body of `ContextDatabase::getTrackedValue`).
///
/// If `mem` lies inside a tracked region the value is trimmed to the contained bytes. A region
/// that is not tracked yields 0. This is the part of [`ContextDatabase::tracked_value`] that
/// does not depend on where the set came from, so a context that cannot hand out a borrowed
/// set (the program-backed `ContextGhidra`) can share it.
pub fn tracked_value_in(tset: &TrackedSet, mgr: &AddrSpaceManager, mem: &VarnodeData) -> u64 {
    let endoff = mem.offset.wrapping_add(mem.size as u64).wrapping_sub(1);
    for tcont in tset {
        // tcont must contain -mem-
        if tcont.loc.space != mem.space || tcont.loc.offset > mem.offset {
            continue;
        }
        let tendoff = tcont
            .loc
            .offset
            .wrapping_add(tcont.loc.size as u64)
            .wrapping_sub(1);
        if tendoff < endoff {
            continue;
        }
        let mut res = tcont.val;
        // With proper containment, trim the value based on endianness
        if mgr.space(tcont.loc.space).is_big_endian() {
            if endoff != tendoff {
                res = shift_right(res, 8 * tendoff.wrapping_sub(mem.offset));
            }
        } else if mem.offset != tcont.loc.offset {
            res = shift_right(res, 8 * (mem.offset - tcont.loc.offset));
        }
        res &= calc_mask(mem.size as i32); // Final trim based on size
        return res;
    }
    0
}

fn shift_right(val: u64, sa: u64) -> u64 {
    if sa >= 64 {
        0
    } else {
        val >> sa
    }
}

/// A context blob holding values across some range of code addresses, with a mask array marking
/// the values explicitly set at this split point (`ContextInternal::FreeArray`).
///
/// `clone` is the C++ assignment operator: the values are copied but the mask is *not* (a new
/// split point inherits the value, not the fact that it was set there).
#[derive(Debug, Default)]
struct FreeArray {
    array: Vec<u32>,
    mask: Vec<u32>,
}

impl FreeArray {
    /// Resize, preserving old values and padding with zero (`reset`).
    fn reset(&mut self, sz: usize) {
        self.array.resize(sz, 0);
        self.mask.resize(sz, 0);
    }
}

impl Clone for FreeArray {
    fn clone(&self) -> Self {
        FreeArray { array: self.array.clone(), mask: vec![0; self.array.len()] }
    }
}

/// An in-memory implementation of [`ContextDatabase`] (`ContextInternal`).
///
/// Context blobs are held in a partition map on addresses; any address in the map is a *split
/// point* where the value of some context variable was explicitly changed. Sets of tracked
/// registers are held in a second partition map.
#[derive(Debug)]
pub struct ContextInternal {
    size: usize,
    variables: BTreeMap<String, ContextBitRange>,
    database: PartMap<Address, FreeArray>,
    trackbase: PartMap<Address, TrackedSet>,
}

impl Default for ContextInternal {
    fn default() -> Self {
        Self::new()
    }
}

impl ContextInternal {
    /// An empty database with no variables.
    pub fn new() -> ContextInternal {
        ContextInternal {
            size: 0,
            variables: BTreeMap::new(),
            database: PartMap::new(FreeArray::default()),
            trackbase: PartMap::new(TrackedSet::new()),
        }
    }

    /// The number of context split points (addresses where a blob changes).
    pub fn num_context_points(&self) -> usize {
        self.database.len()
    }

    /// The number of tracked-register split points.
    pub fn num_tracked_points(&self) -> usize {
        self.trackbase.len()
    }

    /// Encode one context blob as a `<context_pointset>` of `<set>` elements
    /// (`encodeContext`).
    fn encode_context(
        &self,
        encoder: &mut dyn Encoder,
        mgr: &AddrSpaceManager,
        addr: &Address,
        vec: &[u32],
    ) -> CoreResult<()> {
        encoder.open_element(ELEM_CONTEXT_POINTSET)?;
        mgr.encode_attributes(encoder, addr.space, addr.offset, None)?;
        for (name, range) in &self.variables {
            let val = range.get_value(vec);
            encoder.open_element(ELEM_SET)?;
            encoder.write_string(ATTRIB_NAME, name)?;
            encoder.write_unsigned_integer(ATTRIB_VAL, val as u64)?;
            encoder.close_element(ELEM_SET)?;
        }
        encoder.close_element(ELEM_CONTEXT_POINTSET)?;
        Ok(())
    }

    /// Restore a context blob for an address range from the `<set>` children of the open
    /// `<context_pointset>` or `<context_set>` element (`decodeContext`).
    ///
    /// An invalid `addr1` paints the default values; an invalid `addr2` means only a split
    /// point is known.
    fn decode_context(
        &mut self,
        decoder: &dyn Decoder,
        addr1: &Address,
        addr2: &Address,
    ) -> CoreResult<()> {
        loop {
            let sub_id = decoder.open_element()?;
            if sub_id != ELEM_SET.id {
                break;
            }
            let val = decoder.read_unsigned_integer_with_id(ATTRIB_VAL)? as u32;
            let name = decoder.read_string_with_id(ATTRIB_NAME)?;
            let var = self.variable(&name)?;
            if addr1.is_invalid() {
                // Invalid addr1 indicates we should set the default value
                let default_buffer = self.default_blob_mut();
                default_buffer.fill(0);
                var.set_value(default_buffer, val);
            } else {
                self.for_region_set(addr1, addr2, var.word(), var.mask() << var.shift(), &mut |blob| {
                    var.set_value(blob, val);
                });
            }
            decoder.close_element(sub_id)?;
        }
        Ok(())
    }
}

impl ContextDatabase for ContextInternal {
    fn variable(&self, nm: &str) -> CoreResult<ContextBitRange> {
        self.variables
            .get(nm)
            .copied()
            .ok_or_else(|| CoreError::low(format!("Non-existent context variable: {nm}")))
    }

    fn for_region_set(
        &mut self,
        addr1: &Address,
        addr2: &Address,
        num: usize,
        mask: u32,
        f: &mut dyn FnMut(&mut [u32]),
    ) {
        self.database.split(addr1);
        let end = if addr2.is_invalid() {
            None
        } else {
            self.database.split(addr2);
            Some(addr2)
        };
        for (_, blob) in self.database.iter_range_mut(addr1, end) {
            blob.mask[num] |= mask; // Mark that this value is being definitely set
            f(&mut blob.array);
        }
    }

    fn for_region_to_change_point(
        &mut self,
        addr: &Address,
        num: usize,
        mask: u32,
        f: &mut dyn FnMut(&mut [u32]),
    ) {
        self.database.split(addr);
        let mut first = true;
        for (_, blob) in self.database.iter_from_mut(addr) {
            if first {
                first = false;
            } else if (blob.mask[num] & mask) != 0 {
                // Reached the point where this value was definitively set before
                break;
            }
            blob.mask[num] |= mask;
            f(&mut blob.array);
        }
    }

    fn default_blob(&self) -> &[u32] {
        &self.database.default_value().array
    }

    fn default_blob_mut(&mut self) -> &mut [u32] {
        &mut self.database.default_value_mut().array
    }

    fn context_size(&self) -> usize {
        self.size
    }

    fn register_variable(&mut self, nm: &str, sbit: i32, ebit: i32) -> CoreResult<()> {
        if !self.database.is_empty() {
            return Err(CoreError::low(
                "Cannot register new context variables after database is initialized",
            ));
        }
        let word_bits = WORD_BITS as usize;
        if sbit < 0 || ebit < sbit {
            return Err(CoreError::low("Context variable has an invalid bit range"));
        }
        let bitrange = ContextBitRange::new(sbit, ebit);
        let sz = sbit as usize / word_bits + 1;
        if (ebit as usize / word_bits + 1) != sz {
            return Err(CoreError::low("Context variable does not fit in one word"));
        }
        if sz > self.size {
            self.size = sz;
            self.database.default_value_mut().reset(sz);
        }
        self.variables.insert(nm.to_string(), bitrange);
        Ok(())
    }

    fn get_context(&self, addr: &Address) -> &[u32] {
        &self.database.get_value(addr).array
    }

    fn get_context_bounds(&self, mgr: &AddrSpaceManager, addr: &Address) -> (&[u32], u64, u64) {
        let b = self.database.bounds(addr);
        let first = match b.before {
            Some(before) if before.space == addr.space => before.offset,
            _ => 0,
        };
        let last = match b.after {
            Some(after) if after.space == addr.space => after.offset.wrapping_sub(1),
            _ => mgr.space(addr.space).highest(),
        };
        (&b.value.array, first, last)
    }

    fn tracked_default_mut(&mut self) -> &mut TrackedSet {
        self.trackbase.default_value_mut()
    }

    fn tracked_set(&self, addr: &Address) -> &TrackedSet {
        self.trackbase.get_value(addr)
    }

    fn create_set(&mut self, addr1: &Address, addr2: &Address) -> &mut TrackedSet {
        let res = self.trackbase.clear_range(addr1, addr2);
        res.clear();
        res
    }

    fn encode(&self, encoder: &mut dyn Encoder, mgr: &AddrSpaceManager) -> CoreResult<()> {
        if self.database.is_empty() && self.trackbase.is_empty() {
            return Ok(());
        }
        encoder.open_element(ELEM_CONTEXT_POINTS)?;
        for (addr, blob) in self.database.iter() {
            // Save context at each changepoint
            self.encode_context(encoder, mgr, addr, &blob.array)?;
        }
        for (addr, set) in self.trackbase.iter() {
            encode_tracked(encoder, mgr, addr, set)?;
        }
        encoder.close_element(ELEM_CONTEXT_POINTS)?;
        Ok(())
    }

    fn decode(
        &mut self,
        decoder: &dyn Decoder,
        mgr: &mut AddrSpaceManager,
        regs: &dyn RegisterLookup,
    ) -> CoreResult<()> {
        let elem = decoder.open_element_with_id(ELEM_CONTEXT_POINTS)?;
        loop {
            let sub_id = decoder.open_element()?;
            if sub_id == 0 {
                break;
            }
            if sub_id == ELEM_CONTEXT_POINTSET.id {
                let attrib_id = decoder.get_next_attribute_id()?;
                decoder.rewind_attributes();
                if attrib_id == 0 {
                    // Restore the default value
                    self.decode_context(decoder, &Address::invalid(), &Address::invalid())?;
                } else {
                    let vdata = VarnodeData::decode_from_attributes(decoder, mgr, regs)?;
                    self.decode_context(decoder, &vdata.addr(), &Address::invalid())?;
                }
            } else if sub_id == ELEM_TRACKED_POINTSET.id {
                let vdata = VarnodeData::decode_from_attributes(decoder, mgr, regs)?;
                let set = decode_tracked(decoder, mgr, regs)?;
                *self.trackbase.split(&vdata.addr()) = set;
            } else {
                return Err(CoreError::low("Bad <context_points> tag"));
            }
            decoder.close_element(sub_id)?;
        }
        decoder.close_element(elem)?;
        Ok(())
    }

    fn decode_from_spec(
        &mut self,
        decoder: &dyn Decoder,
        mgr: &mut AddrSpaceManager,
        regs: &dyn RegisterLookup,
    ) -> CoreResult<()> {
        let elem = decoder.open_element_with_id(ELEM_CONTEXT_DATA)?;
        loop {
            let sub_id = decoder.open_element()?;
            if sub_id == 0 {
                break;
            }
            // There MUST be a range
            let range = Range::decode_from_attributes(decoder, mgr, regs)?;
            let addr1 = range.first_addr();
            let addr2 = range.last_addr_open(mgr);
            if sub_id == ELEM_CONTEXT_SET.id {
                self.decode_context(decoder, &addr1, &addr2)?;
            } else if sub_id == ELEM_TRACKED_SET.id {
                let set = decode_tracked(decoder, mgr, regs)?;
                *self.create_set(&addr1, &addr2) = set;
            } else {
                return Err(CoreError::low("Bad <context_data> tag"));
            }
            decoder.close_element(sub_id)?;
        }
        decoder.close_element(elem)?;
        Ok(())
    }
}

/// A helper that caches the active context blob and the range of addresses over which it is
/// valid, to minimise database lookups (`ContextCache`).
///
/// C++ stores the database pointer in the cache. Here the owner of the database passes it to each
/// call, so the cache holds no borrow. The cache keeps a *copy* of the blob, so a change made to
/// the database by any route other than [`ContextCache::set_context`] /
/// [`ContextCache::set_context_range`] must be followed by [`ContextCache::invalidate`].
#[derive(Clone, Debug)]
pub struct ContextCache {
    allowset: bool,
    curspace: Option<SpaceId>,
    first: u64,
    last: u64,
    context: Vec<u32>,
}

impl Default for ContextCache {
    fn default() -> Self {
        Self::new()
    }
}

impl ContextCache {
    /// A cache with nothing cached; `set_context` calls are allowed.
    pub fn new() -> ContextCache {
        ContextCache { allowset: true, curspace: None, first: 0, last: 0, context: Vec::new() }
    }

    /// Toggle whether `set_context` calls are ignored (`allowSet`).
    pub fn allow_set(&mut self, val: bool) {
        self.allowset = val;
    }

    /// Forget the cached blob.
    pub fn invalidate(&mut self) {
        self.curspace = None;
    }

    /// Copy the context blob for `addr` into `buf` (`getContext`). If `addr` is inside the
    /// cached range the cached blob is used, otherwise the database is consulted and the new
    /// blob and its valid range are cached.
    ///
    /// # Panics
    /// If `buf` is shorter than the blob.
    pub fn get_context(
        &mut self,
        db: &dyn ContextDatabase,
        mgr: &AddrSpaceManager,
        addr: &Address,
        buf: &mut [u32],
    ) {
        if self.curspace != Some(addr.space) || self.first > addr.offset || self.last < addr.offset
        {
            self.curspace = Some(addr.space);
            let (blob, first, last) = db.get_context_bounds(mgr, addr);
            self.context.clear();
            self.context.extend_from_slice(blob);
            self.first = first;
            self.last = last;
        }
        let n = db.context_size();
        buf[..n].copy_from_slice(&self.context[..n]);
    }

    /// Change the value of a context variable at `addr` with no bound, painting memory up to the
    /// next explicit change point (`setContext(addr,num,mask,value)`); `value` is already shifted.
    pub fn set_context(
        &mut self,
        db: &mut dyn ContextDatabase,
        addr: &Address,
        num: usize,
        mask: u32,
        value: u32,
    ) {
        if !self.allowset {
            return;
        }
        db.set_context_change_point(addr, num, mask, value);
        if self.curspace == Some(addr.space) && self.first <= addr.offset && self.last >= addr.offset
        {
            self.curspace = None; // Invalidate cache
        }
    }

    /// Change the value of a context variable across `[addr1, addr2]`, marking it as explicitly
    /// changing at the start of the range (`setContext(addr1,addr2,num,mask,value)`).
    pub fn set_context_range(
        &mut self,
        db: &mut dyn ContextDatabase,
        addr1: &Address,
        addr2: &Address,
        num: usize,
        mask: u32,
        value: u32,
    ) {
        if !self.allowset {
            return;
        }
        db.set_context_region(addr1, addr2, num, mask, value);
        if self.curspace == Some(addr1.space) && self.first <= addr1.offset && self.last >= addr1.offset
        {
            self.curspace = None;
        }
        if self.first <= addr2.offset && self.last >= addr2.offset {
            self.curspace = None;
        }
        if self.first >= addr1.offset && self.first <= addr2.offset {
            self.curspace = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decompiler::core::space::{space_flags, AddrSpace};
    use crate::decompiler::core::space_manager::NoRegisters;
    use crate::program::model::pcode::packed::{PackedDecode, PackedEncode};

    const RAM: SpaceId = SpaceId(2);
    const REG: SpaceId = SpaceId(3);
    const ROM: SpaceId = SpaceId(4);

    fn manager() -> AddrSpaceManager {
        let mut m = AddrSpaceManager::new();
        m.insert_space(AddrSpace::constant()).unwrap();
        m.insert_space(AddrSpace::other()).unwrap();
        m.insert_space(AddrSpace::processor("ram", false, 4, 1, RAM, space_flags::HAS_PHYSICAL, 1, 1))
            .unwrap();
        m.insert_space(AddrSpace::processor("register", false, 4, 1, REG, space_flags::HAS_PHYSICAL, 0, 0))
            .unwrap();
        m.insert_space(AddrSpace::processor("rom", true, 4, 1, ROM, space_flags::HAS_PHYSICAL, 1, 1))
            .unwrap();
        m.set_default_code_space(RAM).unwrap();
        m
    }

    fn ram(off: u64) -> Address {
        Address::new(RAM, off)
    }

    /// Context variables: `a` = bits 0..=3, `b` = bits 4..=7, `c` = bit 31 (all in word 0),
    /// `d` = bits 32..=47 (word 1).
    fn database() -> ContextInternal {
        let mut db = ContextInternal::new();
        db.register_variable("a", 0, 3).unwrap();
        db.register_variable("b", 4, 7).unwrap();
        db.register_variable("c", 31, 31).unwrap();
        db.register_variable("d", 32, 47).unwrap();
        db
    }

    #[test]
    fn bit_range_layout() {
        // msb-first numbering: bits 0..=3 are the top nibble of word 0.
        let r = ContextBitRange::new(0, 3);
        assert_eq!((r.word(), r.shift(), r.mask()), (0, 28, 0xf));
        assert_eq!((r.start_bit(), r.end_bit()), (0, 3));
        let r = ContextBitRange::new(31, 31);
        assert_eq!((r.word(), r.shift(), r.mask()), (0, 0, 1));
        let r = ContextBitRange::new(0, 31);
        assert_eq!((r.word(), r.shift(), r.mask()), (0, 0, 0xffff_ffff));
        let r = ContextBitRange::new(40, 43);
        assert_eq!((r.word(), r.start_bit(), r.end_bit(), r.shift(), r.mask()), (1, 8, 11, 20, 0xf));

        let mut blob = [0u32; 2];
        let r = ContextBitRange::new(4, 7);
        r.set_value(&mut blob, 0x5);
        assert_eq!(blob[0], 0x0500_0000);
        assert_eq!(r.get_value(&blob), 5);
        r.set_value(&mut blob, 0x1f); // too wide: masked
        assert_eq!(blob[0], 0x0f00_0000);
        let other = ContextBitRange::new(0, 3);
        other.set_value(&mut blob, 0xa);
        assert_eq!(blob[0], 0xaf00_0000);
        r.set_value(&mut blob, 0);
        assert_eq!(blob[0], 0xa000_0000);
    }

    #[test]
    fn registration() {
        let mut db = ContextInternal::new();
        assert_eq!(db.context_size(), 0);
        db.register_variable("x", 0, 7).unwrap();
        assert_eq!(db.context_size(), 1);
        db.register_variable("y", 70, 71).unwrap();
        assert_eq!(db.context_size(), 3);
        assert_eq!(db.default_blob().len(), 3);
        // does not fit in one word
        assert!(db.register_variable("z", 30, 33).is_err());
        assert!(db.register_variable("z", 5, 2).is_err());
        assert!(db.variable("nope").is_err());
        assert_eq!(
            db.variable("nope").unwrap_err().to_string(),
            "Non-existent context variable: nope"
        );
        // no new variables once a value is set anywhere
        db.set_variable("x", &ram(0x10), 1).unwrap();
        assert!(db.register_variable("w", 8, 9).is_err());
    }

    #[test]
    fn defaults() {
        let mut db = database();
        assert_eq!(db.context_size(), 2);
        db.set_variable_default("a", 0xc).unwrap();
        db.set_variable_default("d", 0xbeef).unwrap();
        assert_eq!(db.variable_default("a").unwrap(), 0xc);
        assert_eq!(db.variable_default("b").unwrap(), 0);
        assert_eq!(db.variable_default("d").unwrap(), 0xbeef);
        // every address sees the defaults until a split point is created
        assert_eq!(db.variable_value("a", &ram(0)).unwrap(), 0xc);
        assert_eq!(db.variable_value("d", &ram(0xffff_0000)).unwrap(), 0xbeef);
        assert!(db.set_variable_default("nope", 1).is_err());
    }

    #[test]
    fn set_variable_paints_to_next_explicit_change() {
        let mut db = database();
        db.set_variable_default("a", 1).unwrap();
        db.set_variable("a", &ram(0x100), 2).unwrap();
        db.set_variable("a", &ram(0x200), 3).unwrap();
        assert_eq!(db.variable_value("a", &ram(0xff)).unwrap(), 1);
        assert_eq!(db.variable_value("a", &ram(0x100)).unwrap(), 2);
        assert_eq!(db.variable_value("a", &ram(0x1ff)).unwrap(), 2);
        assert_eq!(db.variable_value("a", &ram(0x200)).unwrap(), 3);
        assert_eq!(db.variable_value("a", &ram(0x9999)).unwrap(), 3);
        // Re-setting at an earlier address paints up to the first explicit change of the
        // variable only.
        db.set_variable("a", &ram(0x80), 4).unwrap();
        assert_eq!(db.variable_value("a", &ram(0x80)).unwrap(), 4);
        assert_eq!(db.variable_value("a", &ram(0xff)).unwrap(), 4);
        assert_eq!(db.variable_value("a", &ram(0x100)).unwrap(), 2);
        // Other variables were copied along when the splits were made.
        db.set_variable("b", &ram(0x150), 9).unwrap();
        assert_eq!(db.variable_value("b", &ram(0x150)).unwrap(), 9);
        assert_eq!(db.variable_value("b", &ram(0x1ff)).unwrap(), 9);
        // 0x200 was an explicit split for "a" only, so "b" is painted through it.
        assert_eq!(db.variable_value("b", &ram(0x200)).unwrap(), 9);
        assert_eq!(db.variable_value("a", &ram(0x200)).unwrap(), 3);
        assert_eq!(db.variable_value("b", &ram(0x100)).unwrap(), 0);
        // other spaces are unaffected before their own split points
        assert_eq!(db.variable_value("a", &Address::new(REG, 0)).unwrap(), 3);
    }

    #[test]
    fn set_variable_region_splits_both_ends() {
        let mut db = database();
        db.set_variable_default("c", 1).unwrap();
        db.set_variable_region("a", &ram(0x100), &ram(0x200), 7).unwrap();
        assert_eq!(db.variable_value("a", &ram(0xff)).unwrap(), 0);
        assert_eq!(db.variable_value("a", &ram(0x100)).unwrap(), 7);
        assert_eq!(db.variable_value("a", &ram(0x1ff)).unwrap(), 7);
        assert_eq!(db.variable_value("a", &ram(0x200)).unwrap(), 0); // [first, last) exclusive
        assert_eq!(db.num_context_points(), 2);
        // untouched variables keep their defaults inside the region
        assert_eq!(db.variable_value("c", &ram(0x150)).unwrap(), 1);
        // An invalid end forces a split only at the start, and (as in the C++ code) paints every
        // later split point too.
        db.set_variable_region("b", &ram(0x180), &Address::invalid(), 5).unwrap();
        assert_eq!(db.variable_value("b", &ram(0x180)).unwrap(), 5);
        assert_eq!(db.variable_value("b", &ram(0x1ff)).unwrap(), 5);
        assert_eq!(db.variable_value("b", &ram(0x200)).unwrap(), 5);
        assert_eq!(db.variable_value("b", &ram(0x17f)).unwrap(), 0);
        assert_eq!(db.variable_value("a", &ram(0x190)).unwrap(), 7);
        assert!(db.set_variable_region("nope", &ram(0), &ram(1), 0).is_err());
    }

    #[test]
    fn region_set_overrides_earlier_explicit_values() {
        let mut db = database();
        db.set_variable("a", &ram(0x100), 2).unwrap();
        db.set_variable("a", &ram(0x300), 3).unwrap();
        // a region covering [0x80, 0x400) overwrites both earlier explicit settings
        db.set_variable_region("a", &ram(0x80), &ram(0x400), 6).unwrap();
        for off in [0x80, 0x100, 0x2ff, 0x300, 0x3ff] {
            assert_eq!(db.variable_value("a", &ram(off)).unwrap(), 6, "{off:#x}");
        }
        assert_eq!(db.variable_value("a", &ram(0x400)).unwrap(), 3);
    }

    #[test]
    fn low_level_change_point_and_region() {
        let mut db = database();
        let r = db.variable("b").unwrap();
        let mask = r.mask() << r.shift();
        db.set_context_change_point(&ram(0x40), r.word(), mask, 0x3 << r.shift());
        assert_eq!(db.variable_value("b", &ram(0x40)).unwrap(), 3);
        assert_eq!(db.variable_value("b", &ram(0x3f)).unwrap(), 0);
        db.set_context_region(&ram(0x50), &ram(0x60), r.word(), mask, 0x9 << r.shift());
        assert_eq!(db.variable_value("b", &ram(0x50)).unwrap(), 9);
        assert_eq!(db.variable_value("b", &ram(0x5f)).unwrap(), 9);
        assert_eq!(db.variable_value("b", &ram(0x60)).unwrap(), 3);
        assert_eq!(db.get_context(&ram(0x50))[0], 0x9 << r.shift());
    }

    #[test]
    fn context_bounds() {
        let mgr = manager();
        let mut db = database();
        // empty database: valid everywhere in the space
        let (_, first, last) = db.get_context_bounds(&mgr, &ram(0x500));
        assert_eq!((first, last), (0, 0xffff_ffff));
        db.set_variable_region("a", &ram(0x100), &ram(0x200), 7).unwrap();
        let (blob, first, last) = db.get_context_bounds(&mgr, &ram(0x150));
        assert_eq!((first, last), (0x100, 0x1ff));
        assert_eq!(ContextBitRange::new(0, 3).get_value(blob), 7);
        let (blob, first, last) = db.get_context_bounds(&mgr, &ram(0x50)); // before all points
        assert_eq!((first, last), (0, 0xff));
        assert_eq!(ContextBitRange::new(0, 3).get_value(blob), 0);
        let (_, first, last) = db.get_context_bounds(&mgr, &ram(0x200));
        assert_eq!((first, last), (0x200, 0xffff_ffff));
        // a point in a space with no split points of its own
        let (_, first, last) = db.get_context_bounds(&mgr, &Address::new(ROM, 0x10));
        assert_eq!((first, last), (0, 0xffff_ffff));
        let (_, first, last) = db.get_context_bounds(&mgr, &Address::new(REG, 0x10));
        assert_eq!((first, last), (0, 0xffff_ffff));
    }

    #[test]
    fn tracked_sets() {
        let mgr = manager();
        let mut db = ContextInternal::new();
        let r0 = VarnodeData::new(REG, 0, 4);
        let tc = TrackedContext { loc: r0, val: 0x1122_3344 };
        db.tracked_default_mut().push(tc);
        assert_eq!(db.tracked_set(&ram(0x10)), &vec![tc]);
        // exact, contained (little endian), and uncontained lookups
        assert_eq!(db.tracked_value(&mgr, &r0, &ram(0x10)), 0x1122_3344);
        assert_eq!(db.tracked_value(&mgr, &VarnodeData::new(REG, 1, 2), &ram(0x10)), 0x2233);
        assert_eq!(db.tracked_value(&mgr, &VarnodeData::new(REG, 3, 1), &ram(0x10)), 0x11);
        assert_eq!(db.tracked_value(&mgr, &VarnodeData::new(REG, 2, 4), &ram(0x10)), 0);
        assert_eq!(db.tracked_value(&mgr, &VarnodeData::new(REG, 8, 4), &ram(0x10)), 0);
        assert_eq!(db.tracked_value(&mgr, &VarnodeData::new(RAM, 0, 4), &ram(0x10)), 0);

        // createSet blows away the defaults for the range
        let new_tc = TrackedContext { loc: r0, val: 7 };
        db.create_set(&ram(0x100), &ram(0x200)).push(new_tc);
        assert_eq!(db.tracked_value(&mgr, &r0, &ram(0xff)), 0x1122_3344);
        assert_eq!(db.tracked_value(&mgr, &r0, &ram(0x100)), 7);
        assert_eq!(db.tracked_value(&mgr, &r0, &ram(0x1ff)), 7);
        assert_eq!(db.tracked_value(&mgr, &r0, &ram(0x200)), 0x1122_3344);
        // a second createSet over the same range replaces it, with no leftover contents
        assert!(db.create_set(&ram(0x100), &ram(0x200)).is_empty());
        assert_eq!(db.tracked_value(&mgr, &r0, &ram(0x150)), 0);
        // an empty set in the middle of a bigger one
        db.create_set(&ram(0x120), &ram(0x130)).push(tc);
        assert_eq!(db.num_tracked_points(), 4);
        assert_eq!(db.tracked_value(&mgr, &r0, &ram(0x125)), 0x1122_3344);
        assert_eq!(db.tracked_value(&mgr, &r0, &ram(0x135)), 0);
    }

    #[test]
    fn tracked_value_big_endian() {
        let mgr = manager();
        let mut db = ContextInternal::new();
        // ROM is big endian
        let loc = VarnodeData::new(ROM, 0x10, 4);
        db.tracked_default_mut().push(TrackedContext { loc, val: 0x1122_3344 });
        assert_eq!(db.tracked_value(&mgr, &loc, &ram(0)), 0x1122_3344);
        // The C++ trims by `tendoff - mem.offset` (not `tendoff - endoff`), which is only the
        // right amount for one-byte pieces; ported as is.
        assert_eq!(db.tracked_value(&mgr, &VarnodeData::new(ROM, 0x10, 2), &ram(0)), 0x11);
        assert_eq!(db.tracked_value(&mgr, &VarnodeData::new(ROM, 0x11, 2), &ram(0)), 0x1122);
        assert_eq!(db.tracked_value(&mgr, &VarnodeData::new(ROM, 0x10, 1), &ram(0)), 0x11);
        assert_eq!(db.tracked_value(&mgr, &VarnodeData::new(ROM, 0x13, 1), &ram(0)), 0x44);
        assert_eq!(db.tracked_value(&mgr, &VarnodeData::new(ROM, 0x12, 4), &ram(0)), 0);
    }

    fn encode_with<F: FnOnce(&mut PackedEncode<Vec<u8>>)>(f: F) -> Vec<u8> {
        let mut enc = PackedEncode::new(Vec::<u8>::new());
        f(&mut enc);
        enc.into_inner()
    }

    #[test]
    fn encode_decode_round_trip() {
        let mut mgr = manager();
        let regs = NoRegisters;
        let mut db = database();
        db.set_variable_region("a", &ram(0x100), &ram(0x200), 7).unwrap();
        db.set_variable("d", &ram(0x300), 0x1234).unwrap();
        db.set_variable_region("c", &Address::new(ROM, 0x10), &Address::new(ROM, 0x20), 1).unwrap();
        let tc = TrackedContext { loc: VarnodeData::new(REG, 4, 4), val: 99 };
        db.create_set(&ram(0x500), &ram(0x600)).push(tc);

        let bytes = encode_with(|e| db.encode(e, &mgr).unwrap());
        let dec = PackedDecode::new(mgr.marshal_factory(), bytes);
        let mut db2 = database();
        db2.decode(&dec, &mut mgr, &regs).unwrap();

        for off in [0x0, 0xff, 0x100, 0x1ff, 0x200, 0x300, 0x4ff, 0x500, 0x5ff, 0x600, 0x9999] {
            for nm in ["a", "b", "c", "d"] {
                assert_eq!(
                    db.variable_value(nm, &ram(off)).unwrap(),
                    db2.variable_value(nm, &ram(off)).unwrap(),
                    "{nm} at {off:#x}"
                );
            }
            if off < 0x600 {
                assert_eq!(db.tracked_set(&ram(off)), db2.tracked_set(&ram(off)), "tracked at {off:#x}");
            }
        }
        // The empty set that ends the tracked range is not written, so it reads back extended.
        assert_eq!(db2.tracked_set(&ram(0x9999)), &vec![tc]);
        assert_eq!(db2.variable_value("c", &Address::new(ROM, 0x15)).unwrap(), 1);
        assert_eq!(db2.variable_value("c", &Address::new(ROM, 0x25)).unwrap(), 0);
        assert_eq!(db.num_context_points(), db2.num_context_points());
        // The empty set at the end of the tracked range is not written, so one point is lost.
        assert_eq!(db.num_tracked_points(), 2);
        assert_eq!(db2.num_tracked_points(), 1);
    }

    #[test]
    fn empty_database_encodes_nothing() {
        let mgr = manager();
        let db = database();
        let bytes = encode_with(|e| db.encode(e, &mgr).unwrap());
        assert!(bytes.is_empty());
    }

    #[test]
    fn decode_rejects_bad_elements_and_unknown_variables() {
        let mut mgr = manager();
        let regs = NoRegisters;
        // an element that does not belong inside <context_points>
        let bytes = encode_with(|e| {
            e.open_element(ELEM_CONTEXT_POINTS).unwrap();
            e.open_element(ELEM_CONTEXT_SET).unwrap();
            e.close_element(ELEM_CONTEXT_SET).unwrap();
            e.close_element(ELEM_CONTEXT_POINTS).unwrap();
        });
        let dec = PackedDecode::new(mgr.marshal_factory(), bytes);
        let err = database().decode(&dec, &mut mgr, &regs).unwrap_err();
        assert_eq!(err.to_string(), "Bad <context_points> tag");

        // a <set> naming a variable that does not exist
        let bytes = {
            let mgr2 = manager();
            encode_with(|e| {
                e.open_element(ELEM_CONTEXT_POINTS).unwrap();
                e.open_element(ELEM_CONTEXT_POINTSET).unwrap();
                mgr2.encode_attributes(e, RAM, 0x10, None).unwrap();
                e.open_element(ELEM_SET).unwrap();
                e.write_string(ATTRIB_NAME, "ghost").unwrap();
                e.write_unsigned_integer(ATTRIB_VAL, 1).unwrap();
                e.close_element(ELEM_SET).unwrap();
                e.close_element(ELEM_CONTEXT_POINTSET).unwrap();
                e.close_element(ELEM_CONTEXT_POINTS).unwrap();
            })
        };
        let dec = PackedDecode::new(mgr.marshal_factory(), bytes);
        let err = database().decode(&dec, &mut mgr, &regs).unwrap_err();
        assert_eq!(err.to_string(), "Non-existent context variable: ghost");
    }

    #[test]
    fn decode_default_pointset_with_no_address() {
        let mut mgr = manager();
        let regs = NoRegisters;
        let bytes = encode_with(|e| {
            e.open_element(ELEM_CONTEXT_POINTS).unwrap();
            e.open_element(ELEM_CONTEXT_POINTSET).unwrap();
            e.open_element(ELEM_SET).unwrap();
            e.write_string(ATTRIB_NAME, "a").unwrap();
            e.write_unsigned_integer(ATTRIB_VAL, 5).unwrap();
            e.close_element(ELEM_SET).unwrap();
            e.close_element(ELEM_CONTEXT_POINTSET).unwrap();
            e.close_element(ELEM_CONTEXT_POINTS).unwrap();
        });
        let dec = PackedDecode::new(mgr.marshal_factory(), bytes);
        let mut db = database();
        db.set_variable_default("b", 3).unwrap();
        db.decode(&dec, &mut mgr, &regs).unwrap();
        assert_eq!(db.variable_default("a").unwrap(), 5);
        // the default blob is cleared for each <set> (C++ behaviour): b did not survive
        assert_eq!(db.variable_default("b").unwrap(), 0);
        assert_eq!(db.num_context_points(), 0);
    }

    #[test]
    fn decode_from_spec_context_and_tracked() {
        use crate::program::model::pcode::ids::{ATTRIB_FIRST, ATTRIB_LAST, ATTRIB_SPACE};
        let mut mgr = manager();
        let regs = NoRegisters;
        let tc = TrackedContext { loc: VarnodeData::new(REG, 8, 4), val: 1 };
        let bytes = encode_with(|e| {
            e.open_element(ELEM_CONTEXT_DATA).unwrap();
            // <context_set space=ram first=0x1000 last=0x1fff><set name=a val=9/></context_set>
            e.open_element(ELEM_CONTEXT_SET).unwrap();
            e.write_space_indexed(ATTRIB_SPACE, RAM.0 as i32, "ram").unwrap();
            e.write_unsigned_integer(ATTRIB_FIRST, 0x1000).unwrap();
            e.write_unsigned_integer(ATTRIB_LAST, 0x1fff).unwrap();
            e.open_element(ELEM_SET).unwrap();
            e.write_string(ATTRIB_NAME, "a").unwrap();
            e.write_unsigned_integer(ATTRIB_VAL, 9).unwrap();
            e.close_element(ELEM_SET).unwrap();
            e.close_element(ELEM_CONTEXT_SET).unwrap();
            // <tracked_set space=ram first=0x2000 last=0x2fff><set space=register offset=8 size=4 val=1/></..>
            e.open_element(ELEM_TRACKED_SET).unwrap();
            e.write_space_indexed(ATTRIB_SPACE, RAM.0 as i32, "ram").unwrap();
            e.write_unsigned_integer(ATTRIB_FIRST, 0x2000).unwrap();
            e.write_unsigned_integer(ATTRIB_LAST, 0x2fff).unwrap();
            tc.encode(e, &manager()).unwrap();
            e.close_element(ELEM_TRACKED_SET).unwrap();
            e.close_element(ELEM_CONTEXT_DATA).unwrap();
        });
        let dec = PackedDecode::new(mgr.marshal_factory(), bytes);
        let mut db = database();
        db.decode_from_spec(&dec, &mut mgr, &regs).unwrap();
        assert_eq!(db.variable_value("a", &ram(0xfff)).unwrap(), 0);
        assert_eq!(db.variable_value("a", &ram(0x1000)).unwrap(), 9);
        assert_eq!(db.variable_value("a", &ram(0x1fff)).unwrap(), 9);
        assert_eq!(db.variable_value("a", &ram(0x2000)).unwrap(), 0);
        assert_eq!(db.tracked_set(&ram(0x1fff)), &TrackedSet::new());
        assert_eq!(db.tracked_set(&ram(0x2000)), &vec![tc]);
        assert_eq!(db.tracked_set(&ram(0x2fff)), &vec![tc]);
        assert_eq!(db.tracked_set(&ram(0x3000)), &TrackedSet::new());
    }

    #[test]
    fn cache_returns_current_values_and_invalidates_on_set() {
        let mgr = manager();
        let mut db = database();
        let mut cache = ContextCache::new();
        db.set_variable_region("a", &ram(0x100), &ram(0x200), 7).unwrap();
        let a = ContextBitRange::new(0, 3);
        let mut buf = vec![0u32; db.context_size()];

        cache.get_context(&db, &mgr, &ram(0x150), &mut buf);
        assert_eq!(a.get_value(&buf), 7);
        // a point in the same valid range comes from the cache even if the db changed behind it
        db.set_variable("a", &ram(0x150), 8).unwrap();
        cache.get_context(&db, &mgr, &ram(0x160), &mut buf);
        assert_eq!(a.get_value(&buf), 7); // stale: documented
        cache.invalidate();
        cache.get_context(&db, &mgr, &ram(0x160), &mut buf);
        assert_eq!(a.get_value(&buf), 8);

        // sets through the cache invalidate it
        let mask = a.mask() << a.shift();
        cache.set_context(&mut db, &ram(0x160), a.word(), mask, 5 << a.shift());
        cache.get_context(&db, &mgr, &ram(0x170), &mut buf);
        assert_eq!(a.get_value(&buf), 5);
        cache.set_context_range(&mut db, &ram(0x300), &ram(0x400), a.word(), mask, 6 << a.shift());
        cache.get_context(&db, &mgr, &ram(0x350), &mut buf);
        assert_eq!(a.get_value(&buf), 6);
        cache.get_context(&db, &mgr, &ram(0x400), &mut buf);
        assert_eq!(a.get_value(&buf), db.variable_value("a", &ram(0x400)).unwrap());
        assert_ne!(a.get_value(&buf), 6); // [first, last) is exclusive of the end

        // allow_set(false) drops the writes
        cache.allow_set(false);
        let before = db.num_context_points();
        cache.set_context(&mut db, &ram(0x500), a.word(), mask, 1 << a.shift());
        cache.set_context_range(&mut db, &ram(0x600), &ram(0x700), a.word(), mask, 1 << a.shift());
        assert_eq!(db.num_context_points(), before);
        assert_ne!(db.variable_value("a", &ram(0x650)).unwrap(), 1);
    }

    #[test]
    fn free_array_clone_clears_the_mask() {
        let mut a = FreeArray::default();
        a.reset(2);
        a.array[0] = 5;
        a.mask[0] = 0xf;
        let b = a.clone();
        assert_eq!(b.array, vec![5, 0]);
        assert_eq!(b.mask, vec![0, 0]);
        a.reset(1);
        assert_eq!(a.array, vec![5]);
        a.reset(3);
        assert_eq!(a.array, vec![5, 0, 0]);
    }
}
