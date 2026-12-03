//! Addresses, ranges and low-level integer helpers (`address.hh` / `address.cc`, plus
//! `VarnodeData` from `pcoderaw.hh`).
//!
//! Every function that needs a property of an address space (word size, endianness, name) takes
//! the [`AddrSpaceManager`] that owns the space, because [`Address`] stores only a [`SpaceId`].
//!
//! # Integer conventions
//!
//! `uintb` is [`u64`] and `intb` is [`i64`]. Byte sizes that C++ declares as `int4` stay [`i32`]
//! (they take part in signed arithmetic and negative sentinel values); a C++ result of `-1`
//! meaning "no" becomes [`None`].

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;
use std::ops::Bound;

use crate::program::model::pcode::decoder::{Decoder, DecoderError};
use crate::program::model::pcode::encoder::Encoder;
use crate::program::model::pcode::ids::{
    ATTRIB_FIRST, ATTRIB_LAST, ATTRIB_NAME, ATTRIB_SPACE, ATTRIB_UNIQ, ELEM_ADDR, ELEM_RANGE,
    ELEM_RANGELIST, ELEM_REGISTER, ELEM_SEQNUM,
};

use super::error::{CoreError, CoreResult};
use super::space::{SpaceId, SpaceType};
use super::space_manager::{AddrSpaceManager, RegisterLookup};

// ---------------------------------------------------------------------------------------------
// Integer helper functions
// ---------------------------------------------------------------------------------------------

/// Precalculated masks indexed by size in bytes (`uintbmasks`).
const UINTB_MASKS: [u64; 9] = [
    0,
    0xff,
    0xffff,
    0xff_ffff,
    0xffff_ffff,
    0xff_ffff_ffff,
    0xffff_ffff_ffff,
    0xff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
];

/// Mask covering the first `size` bytes; sizes of 8 or more (or negative) give all ones
/// (`calc_mask`). Size 0 gives 0.
#[inline]
pub fn calc_mask(size: i32) -> u64 {
    UINTB_MASKS[if (size as u32) < 8 { size as usize } else { 8 }]
}

/// Largest unsigned integer of the given byte size (`calc_uint_max`).
#[inline]
pub fn calc_uint_max(size: i32) -> u64 {
    calc_mask(size)
}

/// Largest signed integer of the given byte size (`calc_int_max`).
#[inline]
pub fn calc_int_max(size: i32) -> u64 {
    calc_mask(size) >> 1
}

/// Smallest signed integer of the given byte size, as its bit pattern (`calc_int_min`).
#[inline]
pub fn calc_int_min(size: i32) -> u64 {
    1u64.wrapping_shl((size.wrapping_mul(8).wrapping_sub(1)) as u32)
}

/// Perform a `CPUI_INT_RIGHT`: shifts of 64 or more (or negative) give 0 (`pcode_right`).
#[inline]
pub fn pcode_right(val: u64, sa: i32) -> u64 {
    if (sa as u32) >= 64 {
        0
    } else {
        val >> sa
    }
}

/// Perform a `CPUI_INT_LEFT`: shifts of 64 or more (or negative) give 0 (`pcode_left`).
#[inline]
pub fn pcode_left(val: u64, sa: i32) -> u64 {
    if (sa as u32) >= 64 {
        0
    } else {
        val << sa
    }
}

/// Smallest of the masks `0xff`, `0xffff`, `0xffff_ffff`, all-ones that covers `val`
/// (`minimalmask`).
#[inline]
pub fn minimalmask(val: u64) -> u64 {
    if val > 0xffff_ffff {
        u64::MAX
    } else if val > 0xffff {
        0xffff_ffff
    } else if val > 0xff {
        0xffff
    } else {
        0xff
    }
}

/// Sign extend `val` from `bit` (0 is the least significant bit) (`sign_extend(intb,int4)`).
#[inline]
pub fn sign_extend(val: i64, bit: i32) -> i64 {
    let sa = (64i32 - (bit + 1)) as u32;
    (val.wrapping_shl(sa)).wrapping_shr(sa)
}

/// Clear all bits above `bit` (`zero_extend`).
#[inline]
pub fn zero_extend(val: i64, bit: i32) -> i64 {
    let sa = (64i32 - (bit + 1)) as u32;
    ((val as u64).wrapping_shl(sa).wrapping_shr(sa)) as i64
}

/// `true` if the sign bit of `val`, viewed as a `size`-byte constant, is set
/// (`signbit_negative`).
#[inline]
pub fn signbit_negative(val: u64, size: i32) -> bool {
    let mask = 0x80u64.wrapping_shl((8 * (size - 1)) as u32);
    (val & mask) != 0
}

/// Negate (bitwise invert) the `size`-byte constant `val`, keeping upper bytes zero
/// (`uintb_negate`).
#[inline]
pub fn uintb_negate(val: u64, size: i32) -> u64 {
    (!val) & calc_mask(size)
}

/// Sign-extend the low `sizein` bytes of `val` to `sizeout` bytes, keeping more significant bytes
/// zero (`sign_extend(uintb,int4,int4)`).
pub fn sign_extend_sized(val: u64, sizein: i32, sizeout: i32) -> u64 {
    let sizein = if (sizein as u32) < 8 { sizein } else { 8 };
    let sizeout = if (sizeout as u32) < 8 { sizeout } else { 8 };
    let sval = (val as i64).wrapping_shl(((8 - sizein) * 8) as u32);
    let mut res = sval.wrapping_shr(((sizeout - sizein) * 8) as u32) as u64;
    res = res.wrapping_shr(((8 - sizeout) * 8) as u32);
    res
}

/// Extend a signed value of `numbits` bits to a `size`-byte integer (`extend_signbit`).
pub fn extend_signbit(val: u64, numbits: i32, size: i32) -> u64 {
    if numbits < size * 8 {
        let sa = (64 - numbits) as u32;
        let ext = ((val as i64).wrapping_shl(sa)).wrapping_shr(sa) as u64;
        ext & calc_mask(size)
    } else {
        val
    }
}

/// Swap the least significant `size` bytes of a signed value (`byte_swap(intb &,int4)`).
pub fn byte_swap_signed(val: i64, size: i32) -> i64 {
    byte_swap(val as u64, size) as i64
}

/// Swap the least significant `size` bytes of `val`; higher bytes are dropped (`byte_swap`).
pub fn byte_swap(mut val: u64, mut size: i32) -> u64 {
    let mut res = 0u64;
    while size > 0 {
        res = res.wrapping_shl(8);
        res |= val & 0xff;
        val >>= 8;
        size -= 1;
    }
    res
}

/// Index of the least significant set bit, or `-1` if `val == 0` (`leastsigbit_set`).
#[inline]
pub fn leastsigbit_set(val: u64) -> i32 {
    if val == 0 {
        -1
    } else {
        val.trailing_zeros() as i32
    }
}

/// Index of the most significant set bit, or `-1` if `val == 0` (`mostsigbit_set`).
#[inline]
pub fn mostsigbit_set(val: u64) -> i32 {
    if val == 0 {
        -1
    } else {
        63 - val.leading_zeros() as i32
    }
}

/// Number of one bits (`popcount`).
#[inline]
pub fn popcount(val: u64) -> i32 {
    val.count_ones() as i32
}

/// Number of zero bits above the most significant one bit; 64 for zero (`count_leading_zeros`).
#[inline]
pub fn count_leading_zeros(val: u64) -> i32 {
    val.leading_zeros() as i32
}

/// Smallest number of the form `2^n - 1` that is at least `val` (`coveringmask`).
pub fn coveringmask(val: u64) -> u64 {
    let mut res = val;
    let mut sz = 1u32;
    while sz < 64 {
        res |= res >> sz;
        sz <<= 1;
    }
    res
}

/// Number of 0-to-1 / 1-to-0 transitions in the low `sz` bytes of `val` (`bit_transitions`).
/// Two or fewer indicates a bit flag or mask.
pub fn bit_transitions(mut val: u64, sz: i32) -> i32 {
    let mut res = 0;
    let mut last = (val & 1) as i32;
    let mut i = 1;
    while i < 8 * sz {
        val >>= 1;
        let cur = (val & 1) as i32;
        if cur != last {
            res += 1;
            last = cur;
        }
        if val == 0 {
            break;
        }
        i += 1;
    }
    res
}

/// `offset + delta` with C++ unsigned wraparound, where `delta` is a signed `int4`.
#[inline]
fn add_i32(offset: u64, delta: i32) -> u64 {
    offset.wrapping_add(delta as i64 as u64)
}

// ---------------------------------------------------------------------------------------------
// VarnodeData
// ---------------------------------------------------------------------------------------------

/// A low-level variable or contiguous range of bytes: space, offset and size (`VarnodeData`).
///
/// Ordering is by space index, then offset, then *larger sizes first* (as in C++). Further
/// behaviour of the C++ struct that belongs to p-code ingestion (task D2) is added to this type
/// by that task from its own module.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VarnodeData {
    /// Space containing the range.
    pub space: SpaceId,
    /// Offset of the first byte.
    pub offset: u64,
    /// Number of bytes.
    pub size: u32,
}

impl VarnodeData {
    /// Create a range.
    pub const fn new(space: SpaceId, offset: u64, size: u32) -> Self {
        VarnodeData { space, offset, size }
    }

    /// The first address of the range (`getAddr`).
    pub const fn addr(&self) -> Address {
        Address::new(self.space, self.offset)
    }

    /// For a range in the constant space that encodes a *reference to a space*
    /// (see [`AddrSpaceManager::create_const_from_space`]), the space it names
    /// (`getSpaceFromConst`).
    pub fn space_from_const(&self) -> SpaceId {
        SpaceId(self.offset as u8)
    }

    /// `true` if `self`, as an address range, contains `op2` (`contains`).
    pub fn contains(&self, op2: &VarnodeData) -> bool {
        if self.space != op2.space || op2.offset < self.offset {
            return false;
        }
        let end1 = self.offset.wrapping_add((self.size as u64).wrapping_sub(1));
        let end2 = op2.offset.wrapping_add((op2.size as u64).wrapping_sub(1));
        end1 >= end2
    }

    /// `true` if `self` (the more significant piece) and `lo` form one contiguous run of bytes
    /// (`isContiguous`).
    pub fn is_contiguous(&self, mgr: &AddrSpaceManager, lo: &VarnodeData) -> bool {
        if self.space != lo.space {
            return false;
        }
        let spc = mgr.space(self.space);
        if spc.is_big_endian() {
            spc.wrap_offset(self.offset.wrapping_add(self.size as u64)) == lo.offset
        } else {
            spc.wrap_offset(lo.offset.wrapping_add(lo.size as u64)) == self.offset
        }
    }

    /// Build from an `<addr>`, `<register>` or `<varnode>` element (`decode`).
    pub fn decode(
        decoder: &dyn Decoder,
        mgr: &mut AddrSpaceManager,
        regs: &dyn RegisterLookup,
    ) -> CoreResult<VarnodeData> {
        let elem = decoder.open_element()?;
        let var = Self::decode_from_attributes(decoder, mgr, regs)?;
        decoder.close_element(elem)?;
        Ok(var)
    }

    /// Collect the attributes of an already open element (`decodeFromAttributes`). Either a
    /// `space` attribute (followed by whatever the space kind defines) or a register `name`
    /// selects the location. If neither is present the result has [`SpaceId::INVALID`] and size 0.
    pub fn decode_from_attributes(
        decoder: &dyn Decoder,
        mgr: &mut AddrSpaceManager,
        regs: &dyn RegisterLookup,
    ) -> CoreResult<VarnodeData> {
        let mut var = VarnodeData::new(SpaceId::INVALID, 0, 0);
        loop {
            let id = decoder.get_next_attribute_id()?;
            if id == 0 {
                break;
            }
            if id == ATTRIB_SPACE.id {
                var.space = mgr.decode_space_ref(decoder)?;
                decoder.rewind_attributes();
                let (offset, size) = mgr.decode_attributes(decoder, var.space, regs)?;
                var.offset = offset;
                var.size = size;
                break;
            } else if id == ATTRIB_NAME.id {
                let name = decoder.read_string()?;
                var = regs.get_register(&name).ok_or_else(|| {
                    CoreError::low(format!("Unknown register name: {name}"))
                })?;
                break;
            }
        }
        Ok(var)
    }
}

impl PartialOrd for VarnodeData {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for VarnodeData {
    fn cmp(&self, other: &Self) -> Ordering {
        self.space
            .cmp(&other.space)
            .then(self.offset.cmp(&other.offset))
            .then(other.size.cmp(&self.size)) // BIG sizes come first
    }
}

// ---------------------------------------------------------------------------------------------
// Address
// ---------------------------------------------------------------------------------------------

/// A low-level machine address: an address space plus an offset in bytes (`Address`).
///
/// An address represents an offset *only*, not an offset and length.
///
/// # Ordering
///
/// Addresses sort first by space and then by offset, where spaces compare by index, with the two
/// extremal sentinels at the ends: [`Address::invalid`] (also the minimal address, C++
/// `Address::m_minimal`) sorts before everything and [`Address::maximal`] after everything. The
/// derived `Ord` implements this because [`SpaceId`]'s ordering already places `INVALID` first and
/// `MAXIMAL` last.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Address {
    /// The space containing the address.
    pub space: SpaceId,
    /// Offset in bytes within the space.
    pub offset: u64,
}

impl Default for Address {
    /// The invalid address (`Address()`).
    fn default() -> Self {
        Address::invalid()
    }
}

impl Address {
    /// Construct an address from a space/offset pair.
    #[inline]
    pub const fn new(space: SpaceId, offset: u64) -> Self {
        Address { space, offset }
    }

    /// The invalid address. Equal to [`Address::minimal`]: the C++ default-constructed `Address`
    /// and `Address(m_minimal)` differ only in an uninitialised offset.
    #[inline]
    pub const fn invalid() -> Self {
        Address {
            space: SpaceId::INVALID,
            offset: 0,
        }
    }

    /// The smallest possible address (`Address(m_minimal)`); sorts before every other address.
    #[inline]
    pub const fn minimal() -> Self {
        Self::invalid()
    }

    /// The biggest possible address (`Address(m_maximal)`); sorts after every other address.
    #[inline]
    pub const fn maximal() -> Self {
        Address {
            space: SpaceId::MAXIMAL,
            offset: u64::MAX,
        }
    }

    /// Is this the (deliberately) invalid address (`isInvalid`)?
    #[inline]
    pub const fn is_invalid(&self) -> bool {
        self.space.0 == SpaceId::INVALID.0
    }

    /// Number of bytes needed to encode the offset (`getAddrSize`).
    pub fn addr_size(&self, mgr: &AddrSpaceManager) -> u32 {
        mgr.space(self.space).addr_size()
    }

    /// Is data at this address big endian encoded (`isBigEndian`)?
    pub fn is_big_endian(&self, mgr: &AddrSpaceManager) -> bool {
        mgr.space(self.space).is_big_endian()
    }

    /// The shortcut character of the address's space (`getShortcut`).
    pub fn shortcut(&self, mgr: &AddrSpaceManager) -> char {
        mgr.space(self.space).shortcut()
    }

    /// Is this a constant value, i.e. in the constant space (`isConstant`)?
    pub fn is_constant(&self, mgr: &AddrSpaceManager) -> bool {
        mgr.space(self.space).space_type() == SpaceType::Constant
    }

    /// Does this address represent a set of joined locations (`isJoin`)?
    pub fn is_join(&self, mgr: &AddrSpaceManager) -> bool {
        mgr.space(self.space).space_type() == SpaceType::Join
    }

    /// Add `off` bytes, wrapping within the space (`operator+`).
    pub fn add(&self, mgr: &AddrSpaceManager, off: i64) -> Address {
        let spc = mgr.space(self.space);
        Address::new(self.space, spc.wrap_offset(self.offset.wrapping_add(off as u64)))
    }

    /// Subtract `off` bytes, wrapping within the space (`operator-`).
    pub fn sub(&self, mgr: &AddrSpaceManager, off: i64) -> Address {
        let spc = mgr.space(self.space);
        Address::new(self.space, spc.wrap_offset(self.offset.wrapping_sub(off as u64)))
    }

    /// Is the range of `size` bytes starting here wholly inside the space (`isValidRange`)?
    /// `size` must be non-zero.
    pub fn is_valid_range(&self, mgr: &AddrSpaceManager, size: u64) -> bool {
        size.wrapping_sub(1) <= mgr.space(self.space).highest().wrapping_sub(self.offset)
    }

    /// `true` if the range `(self, sz)` is contained by the range `(op2, sz2)` (`containedBy`).
    pub fn contained_by(&self, sz: i32, op2: &Address, sz2: i32) -> bool {
        if self.space != op2.space || op2.offset > self.offset {
            return false;
        }
        let off1 = add_i32(self.offset, sz - 1);
        let off2 = add_i32(op2.offset, sz2 - 1);
        off2 >= off1
    }

    /// Where does the range `(op2, sz2)` fall inside `(self, sz)`, counting from the least
    /// significant byte (`justifiedContain`)?
    ///
    /// Returns `None` if it is not contained. `Some(0)` means the least significant bytes line
    /// up, `Some(1)` the second least significant, etc. `force_left` forces a little endian
    /// interpretation (measure from the lowest address) even in a big endian space.
    pub fn justified_contain(
        &self,
        mgr: &AddrSpaceManager,
        sz: i32,
        op2: &Address,
        sz2: i32,
        force_left: bool,
    ) -> Option<i32> {
        if self.space != op2.space || op2.offset < self.offset {
            return None;
        }
        let off1 = add_i32(self.offset, sz - 1);
        let off2 = add_i32(op2.offset, sz2 - 1);
        if off2 > off1 {
            return None;
        }
        if mgr.space(self.space).is_big_endian() && !force_left {
            return Some(off1.wrapping_sub(off2) as i32);
        }
        Some(op2.offset.wrapping_sub(self.offset) as i32)
    }

    /// If `self + skip` falls in the range `op .. op + size`, return its position in that range
    /// (0 for the first byte); otherwise `None` (`overlap`). Constants never overlap.
    pub fn overlap(
        &self,
        mgr: &AddrSpaceManager,
        skip: i32,
        op: &Address,
        size: i32,
    ) -> Option<i32> {
        if self.space != op.space {
            return None;
        }
        let spc = mgr.space(self.space);
        if spc.space_type() == SpaceType::Constant {
            return None;
        }
        let dist = spc.wrap_offset(add_i32(self.offset, skip).wrapping_sub(op.offset));
        if dist >= size as i64 as u64 {
            return None;
        }
        Some(dist as i32)
    }

    /// Like [`Address::overlap`], but `op` may be in the join space, in which case `self` can
    /// overlap one of the join's constituent pieces (`overlapJoin`).
    ///
    /// # Errors
    /// Fails if `op` is a join address with no record (`Unlinked join address`).
    pub fn overlap_join(
        &self,
        mgr: &AddrSpaceManager,
        skip: i32,
        op: &Address,
        size: i32,
    ) -> CoreResult<Option<i32>> {
        mgr.overlap_join(op.space, op.offset, size, self.space, self.offset, skip)
    }

    /// Does `self` (of size `sz`, the *most significant* piece) form a contiguous region with
    /// `loaddr` (of size `losz`) (`isContiguous`)?
    pub fn is_contiguous(
        &self,
        mgr: &AddrSpaceManager,
        sz: i32,
        loaddr: &Address,
        losz: i32,
    ) -> bool {
        if self.space != loaddr.space {
            return false;
        }
        let spc = mgr.space(self.space);
        if spc.is_big_endian() {
            spc.wrap_offset(add_i32(self.offset, sz)) == loaddr.offset
        } else {
            spc.wrap_offset(add_i32(loaddr.offset, losz)) == self.offset
        }
    }

    /// If `self` is in the join space, re-evaluate it for a new `size`, changing the space and
    /// offset if the new extent is better described by a different join record or by one of
    /// the pieces (`renormalize`). A no-op for non-join addresses.
    pub fn renormalize(&mut self, mgr: &mut AddrSpaceManager, size: i32) -> CoreResult<()> {
        if mgr.space(self.space).space_type() == SpaceType::Join {
            mgr.renormalize_join_address(self, size)?;
        }
        Ok(())
    }

    /// Write a short-hand/debug form of the address (`printRaw`). The invalid address prints as
    /// `invalid_addr`, the maximal one as `max_addr`.
    pub fn print_raw(&self, mgr: &AddrSpaceManager, w: &mut dyn fmt::Write) -> fmt::Result {
        match self.space {
            SpaceId::INVALID => w.write_str("invalid_addr"),
            SpaceId::MAXIMAL => w.write_str("max_addr"),
            _ => mgr.print_raw(w, self.space, self.offset),
        }
    }

    /// A value that formats as [`Address::print_raw`] does (the C++ `operator<<`).
    pub fn display<'a>(&'a self, mgr: &'a AddrSpaceManager) -> AddressDisplay<'a> {
        AddressDisplay { addr: self, mgr }
    }

    /// Parse the address from `s` in the notation of its space, replacing the offset and
    /// returning any size encoded in the string (`read`).
    pub fn read(
        &mut self,
        mgr: &mut AddrSpaceManager,
        regs: &dyn RegisterLookup,
        s: &str,
    ) -> CoreResult<i32> {
        let (offset, size) = mgr.read_offset(regs, self.space, s)?;
        self.offset = offset;
        Ok(size)
    }

    /// Encode an `<addr>` element. An invalid address yields an empty element.
    pub fn encode(&self, encoder: &mut dyn Encoder, mgr: &AddrSpaceManager) -> CoreResult<()> {
        encoder.open_element(ELEM_ADDR)?;
        if !self.is_invalid() {
            mgr.encode_attributes(encoder, self.space, self.offset, None)?;
        }
        encoder.close_element(ELEM_ADDR)?;
        Ok(())
    }

    /// Encode an `<addr>` element carrying an extra `size` attribute, describing a range.
    pub fn encode_with_size(
        &self,
        encoder: &mut dyn Encoder,
        mgr: &AddrSpaceManager,
        size: i32,
    ) -> CoreResult<()> {
        encoder.open_element(ELEM_ADDR)?;
        if !self.is_invalid() {
            mgr.encode_attributes(encoder, self.space, self.offset, Some(size))?;
        }
        encoder.close_element(ELEM_ADDR)?;
        Ok(())
    }

    /// Decode an address from an `<addr>` element (or any element with the same attributes: a
    /// `space` and `offset`, or a register `name`).
    pub fn decode(
        decoder: &dyn Decoder,
        mgr: &mut AddrSpaceManager,
        regs: &dyn RegisterLookup,
    ) -> CoreResult<Address> {
        Ok(VarnodeData::decode(decoder, mgr, regs)?.addr())
    }

    /// Decode an address and the size attribute that accompanies it (0 if absent).
    pub fn decode_with_size(
        decoder: &dyn Decoder,
        mgr: &mut AddrSpaceManager,
        regs: &dyn RegisterLookup,
    ) -> CoreResult<(Address, u32)> {
        let var = VarnodeData::decode(decoder, mgr, regs)?;
        Ok((var.addr(), var.size))
    }
}

/// Adapter returned by [`Address::display`].
pub struct AddressDisplay<'a> {
    addr: &'a Address,
    mgr: &'a AddrSpaceManager,
}

impl fmt::Display for AddressDisplay<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.addr.print_raw(self.mgr, f)
    }
}

// ---------------------------------------------------------------------------------------------
// SeqNum
// ---------------------------------------------------------------------------------------------

/// Unique label for a p-code op: the address of the instruction plus a *time* (`uniq`) field
/// (`SeqNum`).
///
/// * `uniq` is assigned when the op is created and is unique for the life of the op.
/// * `order` is comparable only within one basic block and may change as the syntax tree is
///   edited. It does not take part in equality or ordering.
///
/// C++ `operator==` compares `uniq` alone while `operator<` compares the address first. Here
/// equality compares address *and* `uniq` so that `Eq` agrees with `Ord` (which keeps
/// `BTreeMap<SeqNum, _>` sound); the two differ only for two sequence numbers with the same
/// `uniq` at different addresses, which the engine never creates.
#[derive(Clone, Copy, Debug)]
pub struct SeqNum {
    pc: Address,
    uniq: u32,
    order: u32,
}

impl SeqNum {
    /// Create a sequence number with a specific *time* field (the `SeqNum(a, b)` constructor).
    pub const fn new(pc: Address, uniq: u32) -> Self {
        SeqNum { pc, uniq, order: 0 }
    }

    /// The smallest possible sequence number (`SeqNum(m_minimal)`).
    pub const fn minimal() -> Self {
        SeqNum::new(Address::minimal(), 0)
    }

    /// The biggest possible sequence number (`SeqNum(m_maximal)`).
    pub const fn maximal() -> Self {
        SeqNum::new(Address::maximal(), u32::MAX)
    }

    /// An invalid sequence number (the default constructor).
    pub const fn invalid() -> Self {
        SeqNum::new(Address::invalid(), 0)
    }

    /// The address of the instruction (`getAddr`).
    pub const fn addr(&self) -> Address {
        self.pc
    }

    /// The *time* field (`getTime`).
    pub const fn time(&self) -> u32 {
        self.uniq
    }

    /// The *order* field (`getOrder`).
    pub const fn order(&self) -> u32 {
        self.order
    }

    /// Set the *order* field (`setOrder`).
    pub fn set_order(&mut self, ord: u32) {
        self.order = ord;
    }

    /// Write as `address:uniq` (the C++ `operator<<`).
    pub fn print(&self, mgr: &AddrSpaceManager, w: &mut dyn fmt::Write) -> fmt::Result {
        self.pc.print_raw(mgr, w)?;
        write!(w, ":{}", self.uniq)
    }

    /// A value that formats as [`SeqNum::print`] does.
    pub fn display<'a>(&'a self, mgr: &'a AddrSpaceManager) -> SeqNumDisplay<'a> {
        SeqNumDisplay { seq: self, mgr }
    }

    /// Encode a `<seqnum>` element.
    pub fn encode(&self, encoder: &mut dyn Encoder, mgr: &AddrSpaceManager) -> CoreResult<()> {
        if self.pc.is_invalid() {
            return Err(CoreError::low("Cannot encode a sequence number with no address"));
        }
        encoder.open_element(ELEM_SEQNUM)?;
        mgr.encode_attributes(encoder, self.pc.space, self.pc.offset, None)?;
        encoder.write_unsigned_integer(ATTRIB_UNIQ, self.uniq as u64)?;
        encoder.close_element(ELEM_SEQNUM)?;
        Ok(())
    }

    /// Decode a `<seqnum>` element as written by [`SeqNum::encode`]. A missing `uniq` attribute
    /// decodes as `u32::MAX`.
    pub fn decode(
        decoder: &dyn Decoder,
        mgr: &mut AddrSpaceManager,
        regs: &dyn RegisterLookup,
    ) -> CoreResult<SeqNum> {
        let mut uniq = u32::MAX;
        let elem = decoder.open_element_with_id(ELEM_SEQNUM)?;
        let pc = Address::decode_in_open_element(decoder, mgr, regs)?;
        loop {
            let id = decoder.get_next_attribute_id()?;
            if id == 0 {
                break;
            }
            if id == ATTRIB_UNIQ.id {
                uniq = decoder.read_unsigned_integer()? as u32;
                break;
            }
        }
        decoder.close_element(elem)?;
        Ok(SeqNum::new(pc, uniq))
    }
}

impl Address {
    /// Decode from the attributes of an element that is already open, then rewind so the caller
    /// can scan the same attributes again.
    ///
    /// C++ `SeqNum::decode` calls `Address::decode`, which would open a *nested* element, although
    /// `SeqNum::encode` writes the address attributes on the `<seqnum>` element itself (the C++
    /// decode path is never used). This port decodes what its own encoder writes.
    fn decode_in_open_element(
        decoder: &dyn Decoder,
        mgr: &mut AddrSpaceManager,
        regs: &dyn RegisterLookup,
    ) -> CoreResult<Address> {
        let var = VarnodeData::decode_from_attributes(decoder, mgr, regs)?;
        decoder.rewind_attributes();
        Ok(var.addr())
    }
}

impl PartialEq for SeqNum {
    fn eq(&self, other: &Self) -> bool {
        self.pc == other.pc && self.uniq == other.uniq
    }
}

impl Eq for SeqNum {}

impl std::hash::Hash for SeqNum {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.pc.hash(state);
        self.uniq.hash(state);
    }
}

impl PartialOrd for SeqNum {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SeqNum {
    fn cmp(&self, other: &Self) -> Ordering {
        self.pc.cmp(&other.pc).then(self.uniq.cmp(&other.uniq))
    }
}

/// Adapter returned by [`SeqNum::display`].
pub struct SeqNumDisplay<'a> {
    seq: &'a SeqNum,
    mgr: &'a AddrSpaceManager,
}

impl fmt::Display for SeqNumDisplay<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.seq.print(self.mgr, f)
    }
}

// ---------------------------------------------------------------------------------------------
// Range, RangeProperties, RangeList
// ---------------------------------------------------------------------------------------------

/// A contiguous range of bytes in one address space (`Range`). Both ends are inclusive and
/// expressed in bytes, not addressable words.
///
/// Ordering is by space and then starting offset, then end offset (C++ compares only the first
/// two, which is equivalent inside a [`RangeList`] since its ranges are disjoint).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Range {
    /// Space containing the range.
    pub space: SpaceId,
    /// Offset of the first byte.
    pub first: u64,
    /// Offset of the last byte.
    pub last: u64,
}

impl Range {
    /// Construct a range from offsets in bytes.
    pub const fn new(space: SpaceId, first: u64, last: u64) -> Self {
        Range { space, first, last }
    }

    /// Construct a range from the parsed form of a `<range>` tag (`Range(properties, manage)`).
    ///
    /// # Errors
    /// Fails for an unknown space or register, or for bounds outside the space.
    pub fn from_properties(
        props: &RangeProperties,
        mgr: &AddrSpaceManager,
        regs: &dyn RegisterLookup,
    ) -> CoreResult<Range> {
        if props.is_register {
            let point = regs.get_register(&props.space_name).ok_or_else(|| {
                CoreError::low(format!("Unknown register name: {}", props.space_name))
            })?;
            return Ok(Range::new(
                point.space,
                point.offset,
                point.offset.wrapping_sub(1).wrapping_add(point.size as u64),
            ));
        }
        let space = mgr
            .space_by_name(&props.space_name)
            .ok_or_else(|| CoreError::low(format!("Undefined space: {}", props.space_name)))?;
        let highest = mgr.space(space).highest();
        let first = props.first;
        let last = if props.seen_last { props.last } else { highest };
        if first > highest || last > highest || last < first {
            return Err(CoreError::low("Illegal range tag"));
        }
        Ok(Range::new(space, first, last))
    }

    /// The address of the first byte (`getFirstAddr`).
    pub const fn first_addr(&self) -> Address {
        Address::new(self.space, self.first)
    }

    /// The address of the last byte (`getLastAddr`).
    pub const fn last_addr(&self) -> Address {
        Address::new(self.space, self.last)
    }

    /// The address of the first byte *after* this range (`getLastAddrOpen`).
    ///
    /// If the range ends at the end of its space this is offset 0 of the next space in order,
    /// or [`Address::maximal`] if there is none.
    pub fn last_addr_open(&self, mgr: &AddrSpaceManager) -> Address {
        let mut curspc = self.space;
        let mut curlast = self.last;
        if curlast == mgr.space(curspc).highest() {
            curspc = mgr.next_space_in_order(curspc);
            curlast = 0;
        } else {
            curlast += 1;
        }
        if curspc == SpaceId::INVALID {
            return Address::maximal();
        }
        Address::new(curspc, curlast)
    }

    /// Is `addr` inside this range (`contains`)?
    pub const fn contains(&self, addr: &Address) -> bool {
        self.space.0 == addr.space.0 && self.first <= addr.offset && addr.offset <= self.last
    }

    /// Write as `space: first-last` with hexadecimal offsets (`printBounds`).
    pub fn print_bounds(&self, mgr: &AddrSpaceManager, w: &mut dyn fmt::Write) -> fmt::Result {
        write!(w, "{}: {:x}-{:x}", mgr.space(self.space).name(), self.first, self.last)
    }

    /// Encode as a `<range>` element.
    pub fn encode(&self, encoder: &mut dyn Encoder, mgr: &AddrSpaceManager) -> CoreResult<()> {
        let spc = mgr.space(self.space);
        encoder.open_element(ELEM_RANGE)?;
        encoder.write_space_indexed(ATTRIB_SPACE, spc.index().0 as i32, spc.name())?;
        encoder.write_unsigned_integer(ATTRIB_FIRST, self.first)?;
        encoder.write_unsigned_integer(ATTRIB_LAST, self.last)?;
        encoder.close_element(ELEM_RANGE)?;
        Ok(())
    }

    /// Reconstruct from a `<range>` or `<register>` element (`decode`).
    pub fn decode(
        decoder: &dyn Decoder,
        mgr: &AddrSpaceManager,
        regs: &dyn RegisterLookup,
    ) -> CoreResult<Range> {
        let elem = decoder.open_element()?;
        if elem != ELEM_RANGE.id && elem != ELEM_REGISTER.id {
            return Err(DecoderError::Generic("Expecting <range> or <register> element".into()).into());
        }
        let range = Self::decode_from_attributes(decoder, mgr, regs)?;
        decoder.close_element(elem)?;
        Ok(range)
    }

    /// Reconstruct from attributes that may sit on another tag (`decodeFromAttributes`).
    pub fn decode_from_attributes(
        decoder: &dyn Decoder,
        mgr: &AddrSpaceManager,
        regs: &dyn RegisterLookup,
    ) -> CoreResult<Range> {
        let mut space = SpaceId::INVALID;
        let mut seen_last = false;
        let mut first = 0u64;
        let mut last = 0u64;
        loop {
            let id = decoder.get_next_attribute_id()?;
            if id == 0 {
                break;
            }
            if id == ATTRIB_SPACE.id {
                space = mgr.decode_space_ref(decoder)?;
            } else if id == ATTRIB_FIRST.id {
                first = decoder.read_unsigned_integer()?;
            } else if id == ATTRIB_LAST.id {
                last = decoder.read_unsigned_integer()?;
                seen_last = true;
            } else if id == ATTRIB_NAME.id {
                let name = decoder.read_string()?;
                let point = regs.get_register(&name).ok_or_else(|| {
                    CoreError::low(format!("Unknown register name: {name}"))
                })?;
                // No (space, first, last) attributes accompany a register name.
                return Ok(Range::new(
                    point.space,
                    point.offset,
                    point.offset.wrapping_sub(1).wrapping_add(point.size as u64),
                ));
            }
        }
        if space == SpaceId::INVALID {
            return Err(CoreError::low("No address space indicated in range tag"));
        }
        let highest = mgr.space(space).highest();
        if !seen_last {
            last = highest;
        }
        if first > highest || last > highest || last < first {
            return Err(CoreError::low("Illegal range tag"));
        }
        Ok(Range::new(space, first, last))
    }
}

/// A partially parsed `<range>` tag, usable before the address space it names exists
/// (`RangeProperties`). Turn it into a [`Range`] with [`Range::from_properties`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RangeProperties {
    space_name: String,
    first: u64,
    last: u64,
    is_register: bool,
    seen_last: bool,
}

impl RangeProperties {
    /// Parse a `<range>` or `<register>` element.
    pub fn decode(decoder: &dyn Decoder) -> CoreResult<RangeProperties> {
        let mut p = RangeProperties::default();
        let elem = decoder.open_element()?;
        if elem != ELEM_RANGE.id && elem != ELEM_REGISTER.id {
            return Err(DecoderError::Generic("Expecting <range> or <register> element".into()).into());
        }
        loop {
            let id = decoder.get_next_attribute_id()?;
            if id == 0 {
                break;
            }
            if id == ATTRIB_SPACE.id {
                p.space_name = decoder.read_string()?;
            } else if id == ATTRIB_FIRST.id {
                p.first = decoder.read_unsigned_integer()?;
            } else if id == ATTRIB_LAST.id {
                p.last = decoder.read_unsigned_integer()?;
                p.seen_last = true;
            } else if id == ATTRIB_NAME.id {
                p.space_name = decoder.read_string()?;
                p.is_register = true;
            }
        }
        decoder.close_element(elem)?;
        Ok(p)
    }

    /// Name of the space (or of the register when [`RangeProperties::is_register`]).
    pub fn space_name(&self) -> &str {
        &self.space_name
    }

    /// `true` if the range was given as a register name.
    pub fn is_register(&self) -> bool {
        self.is_register
    }
}

/// A disjoint set of [`Range`]s, possibly across several spaces (`RangeList`).
///
/// Inserted ranges that *overlap* existing ranges are merged. Ranges that are merely adjacent
/// (one ends at `n`, the next starts at `n + 1`) are kept separate: the C++ code only coalesces
/// when `last >= first` of the neighbour, despite its documentation, and this port preserves
/// that.
///
/// Stored as a `BTreeMap` keyed by `(space, first)`, replacing the C++ `std::set<Range>`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RangeList {
    tree: BTreeMap<(SpaceId, u64), u64>,
}

impl RangeList {
    /// An empty list.
    pub fn new() -> Self {
        Self::default()
    }

    /// Remove all ranges (`clear`).
    pub fn clear(&mut self) {
        self.tree.clear();
    }

    /// Is the list empty (`empty`)?
    pub fn is_empty(&self) -> bool {
        self.tree.is_empty()
    }

    /// Number of disjoint ranges (`numRanges`).
    pub fn num_ranges(&self) -> usize {
        self.tree.len()
    }

    /// Iterate the disjoint ranges in order (`begin`/`end`).
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = Range> + '_ {
        self.tree.iter().map(|(k, &last)| Range::new(k.0, k.1, last))
    }

    /// The first range, or `None` if empty (`getFirstRange`).
    pub fn first_range(&self) -> Option<Range> {
        self.iter().next()
    }

    /// The last range, or `None` if empty (`getLastRange`).
    pub fn last_range(&self) -> Option<Range> {
        self.iter().next_back()
    }

    /// Entry with the greatest key not after `key` (the element before `upper_bound(key)`).
    fn floor_entry(&self, key: (SpaceId, u64)) -> Option<((SpaceId, u64), u64)> {
        self.tree.range(..=key).next_back().map(|(k, v)| (*k, *v))
    }

    /// First entry with a key strictly greater than `key` (`upper_bound`).
    fn upper_bound(&self, key: (SpaceId, u64)) -> Option<(SpaceId, u64)> {
        self.tree
            .range((Bound::Excluded(key), Bound::Unbounded))
            .next()
            .map(|(k, _)| *k)
    }

    /// Keys of the existing ranges that overlap `[first, last]` in `spc`: the shared preamble of
    /// `insertRange` and `removeRange`.
    fn overlapping(&self, spc: SpaceId, first: u64, last: u64) -> Vec<((SpaceId, u64), u64)> {
        let key = (spc, first);
        let mut start = self.upper_bound(key);
        if let Some((k, l)) = self.floor_entry(key) {
            if k.0 == spc && l >= first {
                start = Some(k);
            }
        }
        let end = (spc, last);
        match start {
            Some(s) if s <= end => self.tree.range(s..=end).map(|(k, v)| (*k, *v)).collect(),
            _ => Vec::new(),
        }
    }

    /// Insert a range, merging with every range it overlaps (`insertRange`).
    pub fn insert_range(&mut self, spc: SpaceId, mut first: u64, mut last: u64) {
        for (k, l) in self.overlapping(spc, first, last) {
            self.tree.remove(&k);
            first = first.min(k.1);
            last = last.max(l);
        }
        self.tree.insert((spc, first), last);
    }

    /// Remove an address range, narrowing or splitting existing ranges (`removeRange`).
    pub fn remove_range(&mut self, spc: SpaceId, first: u64, last: u64) {
        if self.tree.is_empty() {
            return;
        }
        for (k, b) in self.overlapping(spc, first, last) {
            self.tree.remove(&k);
            let a = k.1;
            if a < first {
                self.tree.insert((spc, a), first - 1);
            }
            if b > last {
                self.tree.insert((spc, last + 1), b);
            }
        }
    }

    /// Merge every range of `op2` into `self` (`merge`).
    pub fn merge(&mut self, op2: &RangeList) {
        for r in op2.iter() {
            self.insert_range(r.space, r.first, r.last);
        }
    }

    /// Is the byte range `[addr, addr + size)` entirely inside one range (`inRange`)? An invalid
    /// address is "in range" (the caller does not care). A size that makes the end of the region
    /// wrap around the end of the offsets is never in range (12.2: `size` is a `uintb`, so a
    /// negative `int4` is a huge size).
    pub fn in_range(&self, addr: &Address, size: i32) -> bool {
        self.in_range_sized(addr, size as i64 as u64)
    }

    /// [`in_range`](Self::in_range) with the size as the unsigned 64-bit value of the 12.2
    /// `inRange(const Address &,uintb)`.
    pub fn in_range_sized(&self, addr: &Address, size: u64) -> bool {
        if addr.is_invalid() {
            return true;
        }
        match self.floor_entry((addr.space, addr.offset)) {
            None => false,
            Some((k, last)) => {
                if k.0 != addr.space {
                    return false;
                }
                let end = addr.offset.wrapping_add(size).wrapping_sub(1);
                if end < addr.offset {
                    return false; // size causes overflow
                }
                last >= end
            }
        }
    }

    /// Is the whole of `rng` inside one range of the list (`inRange(const Range &)`)?
    pub fn in_range_of(&self, rng: &Range) -> bool {
        match self.floor_entry((rng.space, rng.first)) {
            Some((k, last)) => k.0 == rng.space && last >= rng.last,
            None => false,
        }
    }

    /// Insert a [`Range`] (`insertRange(const Range &)`).
    pub fn insert_range_of(&mut self, rng: &Range) {
        self.insert_range(rng.space, rng.first, rng.last);
    }

    /// Remove a [`Range`] (`removeRange(const Range &)`).
    pub fn remove_range_of(&mut self, rng: &Range) {
        self.remove_range(rng.space, rng.first, rng.last);
    }

    /// The range of the list in `spaceid` nearest to the byte `offset` (`getNearestRange`).
    ///
    /// `None` if the list has no range in the space. A range containing `offset` is returned; else
    /// the range with a boundary closest to `offset`, the earlier one when two are equally far.
    pub fn get_nearest_range(&self, spaceid: SpaceId, offset: u64) -> Option<Range> {
        let after = self
            .upper_bound((spaceid, offset))
            .filter(|k| k.0 == spaceid)
            .map(|k| Range::new(k.0, k.1, self.tree[&k]));
        let Some((bk, blast)) = self.floor_entry((spaceid, offset)) else {
            return after; // nothing earlier, after is closest
        };
        if bk.0 != spaceid {
            return after;
        }
        let before = Range::new(bk.0, bk.1, blast);
        let Some(after) = after else { return Some(before) };
        if before.last >= offset {
            return Some(before); // the range contains offset
        }
        let distafter = after.first.wrapping_sub(offset);
        let distbefore = offset.wrapping_sub(before.last);
        Some(if distafter < distbefore { after } else { before })
    }

    /// The range containing the byte at `(spaceid, offset)` (`getRange`).
    pub fn get_range(&self, spaceid: SpaceId, offset: u64) -> Option<Range> {
        match self.floor_entry((spaceid, offset)) {
            Some((k, last)) if k.0 == spaceid && last >= offset => {
                Some(Range::new(k.0, k.1, last))
            }
            _ => None,
        }
    }

    /// Size of the longest run of consecutive ranges containing `addr`, counted from `addr`, up
    /// to roughly `maxsize` (`longestFit`).
    pub fn longest_fit(&self, addr: &Address, maxsize: u64) -> u64 {
        if addr.is_invalid() || self.tree.is_empty() {
            return 0;
        }
        let mut offset = addr.offset;
        let (start, start_last) = match self.floor_entry((addr.space, offset)) {
            None => return 0,
            Some(e) => e,
        };
        if start_last < offset {
            return 0;
        }
        let mut sizeres = 0u64;
        for (k, &last) in self.tree.range(start..) {
            if k.0 != addr.space || k.1 > offset {
                break;
            }
            sizeres = sizeres.wrapping_add(last.wrapping_add(1).wrapping_sub(offset));
            offset = last.wrapping_add(1);
            if sizeres >= maxsize {
                break;
            }
        }
        sizeres
    }

    /// The last range in `spaceid` when offsets with their high bit set count as coming *before*
    /// offsets with it clear (`getLastSignedRange`).
    pub fn last_signed_range(&self, mgr: &AddrSpaceManager, spaceid: SpaceId) -> Option<Range> {
        let highest = mgr.space(spaceid).highest();
        let midway = highest / 2;
        // upper_bound(midway) then step back == the floor entry at `midway`.
        if let Some((k, l)) = self.floor_entry((spaceid, midway)) {
            if k.0 == spaceid {
                return Some(Range::new(k.0, k.1, l));
            }
        }
        if let Some((k, l)) = self.floor_entry((spaceid, highest)) {
            if k.0 == spaceid {
                return Some(Range::new(k.0, k.1, l));
            }
        }
        None
    }

    /// Print one line per range, or `all` for an empty list (`printBounds`).
    pub fn print_bounds(&self, mgr: &AddrSpaceManager, w: &mut dyn fmt::Write) -> fmt::Result {
        if self.tree.is_empty() {
            w.write_str("all\n")
        } else {
            for r in self.iter() {
                r.print_bounds(mgr, w)?;
                w.write_char('\n')?;
            }
            Ok(())
        }
    }

    /// Encode as a `<rangelist>` element.
    pub fn encode(&self, encoder: &mut dyn Encoder, mgr: &AddrSpaceManager) -> CoreResult<()> {
        encoder.open_element(ELEM_RANGELIST)?;
        for r in self.iter() {
            r.encode(encoder, mgr)?;
        }
        encoder.close_element(ELEM_RANGELIST)?;
        Ok(())
    }

    /// Decode a `<rangelist>` element, adding each range as-is without merging (`decode`).
    pub fn decode(
        &mut self,
        decoder: &dyn Decoder,
        mgr: &AddrSpaceManager,
        regs: &dyn RegisterLookup,
    ) -> CoreResult<()> {
        let elem = decoder.open_element_with_id(ELEM_RANGELIST)?;
        while decoder.peek_element()? != 0 {
            let r = Range::decode(decoder, mgr, regs)?;
            self.tree.entry((r.space, r.first)).or_insert(r.last);
        }
        decoder.close_element(elem)?;
        Ok(())
    }
}

impl<'a> IntoIterator for &'a RangeList {
    type Item = Range;
    type IntoIter = Box<dyn DoubleEndedIterator<Item = Range> + 'a>;

    fn into_iter(self) -> Self::IntoIter {
        Box::new(self.iter())
    }
}

// ---------------------------------------------------------------------------------------------
// BitRange
// ---------------------------------------------------------------------------------------------

/// An endian aware range of bits contained in a contiguous set of bytes (`BitRange`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BitRange {
    /// Byte offset of the region containing the range.
    pub byte_offset: i32,
    /// Size of the region in bytes.
    pub byte_size: i32,
    /// Least significant bit of the bit range within its region.
    pub least_sig_bit: i32,
    /// Number of bits in the range.
    pub num_bits: i32,
    /// Is the underlying encoding big endian?
    pub is_big_endian: bool,
}

impl Default for BitRange {
    /// An *undefined* range (all fields `-1`).
    fn default() -> Self {
        BitRange {
            byte_offset: -1,
            byte_size: -1,
            least_sig_bit: -1,
            num_bits: -1,
            is_big_endian: false,
        }
    }
}

impl BitRange {
    /// A range covering all of a byte region.
    pub fn from_bytes(b_off: i32, b_size: i32, big_endian: bool) -> Self {
        BitRange {
            byte_offset: b_off,
            byte_size: b_size,
            least_sig_bit: 0,
            num_bits: b_size * 8,
            is_big_endian: big_endian,
        }
    }

    /// A range of `num` bits starting at bit `least` of a byte region.
    pub fn new(b_off: i32, b_size: i32, least: i32, num: i32, big_endian: bool) -> Self {
        BitRange {
            byte_offset: b_off,
            byte_size: b_size,
            least_sig_bit: least,
            num_bits: num,
            is_big_endian: big_endian,
        }
    }

    /// Copy the bits of `op2` into a new container at `off` with `sz` bytes.
    pub fn in_container(op2: &BitRange, off: i32, sz: i32) -> Self {
        let mut res = BitRange {
            byte_offset: off,
            byte_size: sz,
            least_sig_bit: 0,
            num_bits: op2.num_bits,
            is_big_endian: op2.is_big_endian,
        };
        res.least_sig_bit = res.translate_lsb(op2);
        res
    }

    /// Is this an empty (zero bit) range (`empty`)?
    pub fn is_empty(&self) -> bool {
        self.num_bits <= 0
    }

    /// Compare as containers, then bit ranges: `-1`, `0` or `1` (`compare`).
    pub fn compare(&self, op2: &BitRange) -> i32 {
        let ord = self
            .byte_offset
            .cmp(&op2.byte_offset)
            .then(self.byte_size.cmp(&op2.byte_size))
            .then(self.least_sig_bit.cmp(&op2.least_sig_bit))
            .then(self.num_bits.cmp(&op2.num_bits));
        match ord {
            Ordering::Less => -1,
            Ordering::Equal => 0,
            Ordering::Greater => 1,
        }
    }

    /// Translate the `least_sig_bit` of `op2` into the reference frame of `self`
    /// (`translateLSB`).
    pub fn translate_lsb(&self, op2: &BitRange) -> i32 {
        let mut op2_sig = op2.least_sig_bit;
        if self.is_big_endian {
            let this_pos = self.byte_offset + self.byte_size;
            let op2_pos = op2.byte_offset + op2.byte_size;
            op2_sig += 8 * (this_pos - op2_pos);
        } else {
            op2_sig += 8 * (op2.byte_offset - self.byte_offset);
        }
        op2_sig
    }

    /// Characterise the overlap of `self` with `op2` (`overlapTest`):
    ///
    /// * `-1` `self` comes before, no intersection
    /// * `0` same bit range
    /// * `1` `self` comes after, no intersection
    /// * `2` `self` is contained in `op2`
    /// * `3` `op2` is contained in `self`
    /// * `4` partial overlap
    pub fn overlap_test(&self, op2: &BitRange) -> i32 {
        let op2_sig = self.translate_lsb(op2);
        let this_most = self.least_sig_bit + self.num_bits;
        let op2_most = op2_sig + op2.num_bits;
        if self.is_big_endian {
            if self.least_sig_bit >= op2_most {
                return -1;
            }
            if op2_sig >= this_most {
                return 1;
            }
        } else {
            if this_most <= op2_sig {
                return -1;
            }
            if op2_most <= self.least_sig_bit {
                return 1;
            }
        }
        if self.least_sig_bit == op2_sig && this_most == op2_most {
            return 0;
        }
        if op2_sig <= self.least_sig_bit && op2_most >= this_most {
            return 2;
        }
        if self.least_sig_bit <= op2_sig && this_most >= op2_most {
            return 3;
        }
        4
    }

    /// Replace `self` with its intersection with `op2`, keeping the container
    /// (`intersection`). An empty intersection gives `num_bits == 0`.
    pub fn intersection(&mut self, op2: &BitRange) {
        let op2_sig = self.translate_lsb(op2);
        let op2_most = op2_sig + op2.num_bits;
        let this_most = self.least_sig_bit + self.num_bits;
        if op2_sig > self.least_sig_bit {
            self.num_bits -= op2_sig - self.least_sig_bit;
            self.least_sig_bit = op2_sig;
        }
        if op2_most < this_most {
            self.num_bits -= this_most - op2_most;
        }
        if self.num_bits < 0 {
            self.least_sig_bit = 0;
            self.num_bits = 0;
        }
    }

    /// Restrict the range to the minimal cover of the 1-bits of `mask`, which lines up with the
    /// container (`intersectMask`).
    pub fn intersect_mask(&mut self, mut mask: u64) {
        mask &= self.mask();
        if mask == 0 {
            self.least_sig_bit = 0;
            self.num_bits = 0;
            return;
        }
        let new_least = leastsigbit_set(mask);
        let new_most = mostsigbit_set(mask) + 1;
        let this_most = self.least_sig_bit + self.num_bits;
        if new_least > self.least_sig_bit {
            self.num_bits -= new_least - self.least_sig_bit;
            self.least_sig_bit = new_least;
        }
        if new_most < this_most {
            self.num_bits -= this_most - new_most;
        }
    }

    /// Shift the range left by `left_shift_amount` bits, clipping to the container (`shift`).
    pub fn shift(&mut self, left_shift_amount: i32) {
        self.least_sig_bit += left_shift_amount;
        let most = self.least_sig_bit + self.num_bits;
        if self.least_sig_bit < 0 {
            self.num_bits += self.least_sig_bit;
            self.least_sig_bit = 0;
        } else if most > self.byte_size * 8 {
            self.num_bits -= most - self.byte_size * 8;
        }
        if self.num_bits < 0 {
            self.least_sig_bit = 0;
            self.num_bits = 0;
        }
    }

    /// Truncate the `num` most significant bytes of the container (`truncateMostSigBytes`).
    pub fn truncate_most_sig_bytes(&mut self, num: i32) {
        if self.is_big_endian {
            self.byte_offset += num;
        }
        self.byte_size -= num;
        let max_offset = self.least_sig_bit + self.num_bits;
        if max_offset > self.byte_size * 8 {
            self.num_bits -= max_offset - self.byte_size * 8;
        }
        if self.num_bits < 0 {
            self.num_bits = 0;
        }
    }

    /// Truncate the `num` least significant bytes of the container (`truncateLeastSigBytes`).
    pub fn truncate_least_sig_bytes(&mut self, num: i32) {
        if !self.is_big_endian {
            self.byte_offset += num;
        }
        self.byte_size -= num;
        self.least_sig_bit -= num * 8;
        if self.least_sig_bit < 0 {
            self.num_bits += self.least_sig_bit;
            self.least_sig_bit = 0;
            if self.num_bits < 0 {
                self.num_bits = 0;
            }
        }
    }

    /// Add `num` most significant bytes to the container (`extendBytes`).
    pub fn extend_bytes(&mut self, num: i32) {
        if self.is_big_endian {
            self.byte_offset -= num;
        }
        self.byte_size += num;
    }

    /// The bit mask of the range, aligned with the container (`getMask`).
    pub fn mask(&self) -> u64 {
        let mut res: u64 = if self.num_bits >= 64 {
            0
        } else {
            1u64.wrapping_shl(self.num_bits as u32)
        };
        res = res.wrapping_sub(1);
        res.wrapping_shl(self.least_sig_bit as u32)
    }

    /// Do both ends of the range fall on byte boundaries (`isByteRange`)?
    pub fn is_byte_range(&self) -> bool {
        (self.num_bits & 7) == 0 && (self.least_sig_bit & 7) == 0
    }

    /// Does the range reach the most significant bit of the container (`isMostSignificant`)?
    pub fn is_most_significant(&self) -> bool {
        8 * self.byte_size == self.least_sig_bit + self.num_bits
    }

    /// Shrink the container to the smallest bytes covering the range (`minimizeContainer`).
    pub fn minimize_container(&mut self) {
        let trunc = self.least_sig_bit / 8;
        if self.is_big_endian {
            self.byte_size -= trunc;
        } else {
            self.byte_offset += trunc;
        }
        self.least_sig_bit &= 7;
        let num = self.byte_size - ((self.least_sig_bit + self.num_bits + 7) / 8);
        if num > 0 {
            if self.is_big_endian {
                self.byte_offset += num;
            }
            self.byte_size -= num;
        }
    }

    /// Grow the range to include the most significant bits of the container (`expandToMost`).
    pub fn expand_to_most(&mut self) {
        self.num_bits = 8 * self.byte_size - self.least_sig_bit;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decompiler::core::space::AddrSpace;

    // ---- integer helpers ----

    #[test]
    fn calc_mask_sizes_1_to_8() {
        assert_eq!(calc_mask(0), 0);
        assert_eq!(calc_mask(1), 0xff);
        assert_eq!(calc_mask(2), 0xffff);
        assert_eq!(calc_mask(3), 0xff_ffff);
        assert_eq!(calc_mask(4), 0xffff_ffff);
        assert_eq!(calc_mask(5), 0xff_ffff_ffff);
        assert_eq!(calc_mask(6), 0xffff_ffff_ffff);
        assert_eq!(calc_mask(7), 0xff_ffff_ffff_ffff);
        assert_eq!(calc_mask(8), u64::MAX);
        assert_eq!(calc_mask(9), u64::MAX);
        assert_eq!(calc_mask(16), u64::MAX);
        assert_eq!(calc_mask(-1), u64::MAX);
    }

    #[test]
    fn int_min_max_helpers() {
        for size in 1..=8 {
            assert_eq!(calc_uint_max(size), calc_mask(size));
            assert_eq!(calc_int_max(size), calc_mask(size) >> 1);
            assert_eq!(calc_int_min(size), 1u64 << (size * 8 - 1));
            assert_eq!(calc_int_min(size) | calc_int_max(size), calc_mask(size));
        }
        assert_eq!(calc_int_max(1), 0x7f);
        assert_eq!(calc_int_min(1), 0x80);
        assert_eq!(calc_int_min(8), 0x8000_0000_0000_0000);
    }

    #[test]
    fn pcode_shifts_saturate() {
        assert_eq!(pcode_right(0x80, 3), 0x10);
        assert_eq!(pcode_left(1, 63), 1 << 63);
        assert_eq!(pcode_right(u64::MAX, 64), 0);
        assert_eq!(pcode_left(u64::MAX, 64), 0);
        assert_eq!(pcode_left(u64::MAX, 100), 0);
        assert_eq!(pcode_right(u64::MAX, -1), 0); // negative count converts to a huge unsigned
        assert_eq!(pcode_right(5, 0), 5);
    }

    #[test]
    fn minimal_mask_thresholds() {
        assert_eq!(minimalmask(0), 0xff);
        assert_eq!(minimalmask(0xff), 0xff);
        assert_eq!(minimalmask(0x100), 0xffff);
        assert_eq!(minimalmask(0xffff), 0xffff);
        assert_eq!(minimalmask(0x1_0000), 0xffff_ffff);
        assert_eq!(minimalmask(0xffff_ffff), 0xffff_ffff);
        assert_eq!(minimalmask(0x1_0000_0000), u64::MAX);
    }

    #[test]
    fn sign_and_zero_extend_edges() {
        assert_eq!(sign_extend(0x80, 7), -128);
        assert_eq!(sign_extend(0x7f, 7), 127);
        assert_eq!(sign_extend(0xff, 7), -1);
        assert_eq!(sign_extend(0x1ff, 7), -1); // bits above `bit` are replaced
        assert_eq!(sign_extend(0x8000, 15), -32768);
        assert_eq!(sign_extend(1, 0), -1);
        assert_eq!(sign_extend(i64::MIN, 63), i64::MIN);
        assert_eq!(zero_extend(-1, 7), 0xff);
        assert_eq!(zero_extend(-1, 15), 0xffff);
        assert_eq!(zero_extend(0x1234_5678, 15), 0x5678);
        assert_eq!(zero_extend(-1, 63), -1);
        assert_eq!(zero_extend(-1, 0), 1);
    }

    #[test]
    fn sized_sign_extension() {
        assert_eq!(sign_extend_sized(0x80, 1, 4), 0xffff_ff80);
        assert_eq!(sign_extend_sized(0x7f, 1, 4), 0x7f);
        assert_eq!(sign_extend_sized(0x8000, 2, 8), 0xffff_ffff_ffff_8000);
        assert_eq!(sign_extend_sized(0x80, 1, 1), 0x80);
        assert_eq!(sign_extend_sized(0x8000_0000, 4, 8), 0xffff_ffff_8000_0000);
        assert_eq!(sign_extend_sized(0xdead_beef, 8, 8), 0xdead_beef);
        // Sizes above 8 are capped.
        assert_eq!(sign_extend_sized(0x80, 1, 20), 0xffff_ffff_ffff_ff80);
        assert_eq!(extend_signbit(0x7, 3, 4), 0xffff_ffff);
        assert_eq!(extend_signbit(0x3, 3, 4), 0x3);
        assert_eq!(extend_signbit(0x1ff, 9, 2), 0xffff);
        assert_eq!(extend_signbit(0xabcd, 16, 2), 0xabcd);
    }

    #[test]
    fn signbit_and_negate() {
        assert!(signbit_negative(0x80, 1));
        assert!(!signbit_negative(0x7f, 1));
        assert!(signbit_negative(0x8000, 2));
        assert!(!signbit_negative(0x80, 2));
        assert!(signbit_negative(1 << 63, 8));
        assert_eq!(uintb_negate(0x0f, 1), 0xf0);
        assert_eq!(uintb_negate(0, 4), 0xffff_ffff);
        assert_eq!(uintb_negate(u64::MAX, 8), 0);
    }

    #[test]
    fn byte_swapping() {
        assert_eq!(byte_swap(0x1122_3344, 4), 0x4433_2211);
        assert_eq!(byte_swap(0x1122, 2), 0x2211);
        assert_eq!(byte_swap(0x11_2233, 3), 0x33_2211);
        assert_eq!(byte_swap(0x1122_3344, 2), 0x4433); // upper bytes dropped
        assert_eq!(byte_swap(0x1122_3344_5566_7788, 8), 0x8877_6655_4433_2211);
        assert_eq!(byte_swap(0xab, 1), 0xab);
        assert_eq!(byte_swap(0xab, 0), 0);
        assert_eq!(byte_swap_signed(0x0102, 2), 0x0201);
        assert_eq!(byte_swap_signed(-2, 2), 0xfeffu16 as i64);
        for size in 1..=8 {
            let v = 0x0102_0304_0506_0708u64 & calc_mask(size);
            assert_eq!(byte_swap(byte_swap(v, size), size), v);
        }
    }

    #[test]
    fn bit_scanning() {
        assert_eq!(leastsigbit_set(0), -1);
        assert_eq!(mostsigbit_set(0), -1);
        assert_eq!(leastsigbit_set(1), 0);
        assert_eq!(mostsigbit_set(1), 0);
        assert_eq!(leastsigbit_set(0x80), 7);
        assert_eq!(mostsigbit_set(0x80), 7);
        assert_eq!(leastsigbit_set(0xf0), 4);
        assert_eq!(mostsigbit_set(0xf0), 7);
        assert_eq!(leastsigbit_set(1 << 63), 63);
        assert_eq!(mostsigbit_set(u64::MAX), 63);
        assert_eq!(popcount(0), 0);
        assert_eq!(popcount(u64::MAX), 64);
        assert_eq!(popcount(0xf0f0), 8);
        assert_eq!(count_leading_zeros(0), 64);
        assert_eq!(count_leading_zeros(1), 63);
        assert_eq!(count_leading_zeros(1 << 63), 0);
        assert_eq!(count_leading_zeros(0xff), 56);
    }

    #[test]
    fn covering_mask_and_transitions() {
        assert_eq!(coveringmask(0), 0);
        assert_eq!(coveringmask(1), 1);
        assert_eq!(coveringmask(2), 3);
        assert_eq!(coveringmask(0x80), 0xff);
        assert_eq!(coveringmask(0x100), 0x1ff);
        assert_eq!(coveringmask(0x1234), 0x1fff);
        assert_eq!(coveringmask(1 << 63), u64::MAX);
        assert_eq!(bit_transitions(0, 4), 0);
        assert_eq!(bit_transitions(0xff, 1), 0);
        assert_eq!(bit_transitions(0x0f, 1), 1);
        assert_eq!(bit_transitions(0x3c, 1), 2);
        assert_eq!(bit_transitions(0xaa, 1), 7);
        assert_eq!(bit_transitions(0x10, 4), 2);
    }

    // ---- Address with a manager ----

    fn test_manager() -> AddrSpaceManager {
        let mut m = AddrSpaceManager::new();
        m.insert_space(AddrSpace::constant()).unwrap();
        m.insert_space(AddrSpace::other()).unwrap();
        m.insert_space(AddrSpace::processor("ram", false, 4, 1, SpaceId(2), crate::decompiler::core::space::space_flags::HAS_PHYSICAL, 1, 1)).unwrap();
        m.insert_space(AddrSpace::processor("rom", true, 4, 1, SpaceId(3), 0, 1, 1)).unwrap();
        m.insert_space(AddrSpace::unique(SpaceId(4), false, 0)).unwrap();
        m.set_default_code_space(SpaceId(2)).unwrap();
        m
    }

    const RAM: SpaceId = SpaceId(2);
    const ROM: SpaceId = SpaceId(3);

    #[test]
    fn address_ordering() {
        let a = Address::new(RAM, 0x10);
        let b = Address::new(RAM, 0x20);
        let c = Address::new(ROM, 0x00);
        assert!(a < b);
        assert!(b < c); // space index first
        assert!(Address::invalid() < a);
        assert!(Address::minimal() == Address::invalid());
        assert!(Address::invalid() < Address::new(SpaceId::CONSTANT, 0));
        assert!(c < Address::maximal());
        assert!(Address::new(SpaceId(253), u64::MAX) < Address::maximal());
        assert!(Address::invalid() < Address::maximal());
        assert!(a <= a && a <= b && !(b <= a));
        let mut v = vec![c, Address::maximal(), a, Address::invalid(), b];
        v.sort();
        assert_eq!(v, vec![Address::invalid(), a, b, c, Address::maximal()]);
        assert!(Address::default().is_invalid());
        assert!(!a.is_invalid());
    }

    #[test]
    fn address_arithmetic_wraps() {
        let m = test_manager();
        let a = Address::new(RAM, 0xffff_fff0);
        assert_eq!(a.add(&m, 0x20), Address::new(RAM, 0x10));
        assert_eq!(a.add(&m, 1), Address::new(RAM, 0xffff_fff1));
        assert_eq!(Address::new(RAM, 0x10).sub(&m, 0x20), Address::new(RAM, 0xffff_fff0));
        assert_eq!(Address::new(RAM, 0x10).add(&m, -0x20), Address::new(RAM, 0xffff_fff0));
        assert_eq!(Address::new(RAM, 0x10).sub(&m, 0x10), Address::new(RAM, 0));
    }

    #[test]
    fn address_properties() {
        let m = test_manager();
        let a = Address::new(RAM, 0x10);
        assert_eq!(a.addr_size(&m), 4);
        assert!(!a.is_big_endian(&m));
        assert!(Address::new(ROM, 0).is_big_endian(&m));
        assert!(Address::new(SpaceId::CONSTANT, 5).is_constant(&m));
        assert!(!a.is_constant(&m));
        assert!(!a.is_join(&m));
        assert_eq!(a.shortcut(&m), 'r');
        assert_eq!(Address::new(ROM, 0).shortcut(&m), 's'); // 'r' taken by ram
        assert_eq!(Address::new(SpaceId::CONSTANT, 0).shortcut(&m), '#');
        assert_eq!(Address::new(SpaceId(4), 0).shortcut(&m), 'u');
    }

    #[test]
    fn valid_range() {
        let m = test_manager();
        assert!(Address::new(RAM, 0xffff_fff0).is_valid_range(&m, 0x10));
        assert!(!Address::new(RAM, 0xffff_fff0).is_valid_range(&m, 0x11));
        assert!(Address::new(RAM, 0).is_valid_range(&m, 1));
        assert!(Address::new(RAM, 0).is_valid_range(&m, 0x1_0000_0000));
        assert!(!Address::new(RAM, 0).is_valid_range(&m, 0x1_0000_0001));
    }

    #[test]
    fn contained_by_cases() {
        let a = Address::new(RAM, 0x102);
        let outer = Address::new(RAM, 0x100);
        assert!(a.contained_by(2, &outer, 8));
        assert!(a.contained_by(6, &outer, 8)); // exactly flush with the end
        assert!(!a.contained_by(7, &outer, 8)); // runs past the end
        assert!(!outer.contained_by(8, &a, 6)); // starts before
        assert!(a.contained_by(4, &a, 4)); // identical
        assert!(!a.contained_by(2, &Address::new(ROM, 0x100), 8)); // different space
    }

    #[test]
    fn justified_contain_little_and_big() {
        let m = test_manager();
        // little endian: offset from the lowest address
        let base = Address::new(RAM, 0x100);
        assert_eq!(base.justified_contain(&m, 8, &Address::new(RAM, 0x100), 4, false), Some(0));
        assert_eq!(base.justified_contain(&m, 8, &Address::new(RAM, 0x104), 4, false), Some(4));
        assert_eq!(base.justified_contain(&m, 8, &Address::new(RAM, 0x105), 4, false), None);
        assert_eq!(base.justified_contain(&m, 8, &Address::new(RAM, 0xff), 2, false), None);
        assert_eq!(base.justified_contain(&m, 8, &Address::new(ROM, 0x100), 2, false), None);
        // big endian: measured from the least significant (highest address) byte
        let bbase = Address::new(ROM, 0x100);
        assert_eq!(bbase.justified_contain(&m, 8, &Address::new(ROM, 0x104), 4, false), Some(0));
        assert_eq!(bbase.justified_contain(&m, 8, &Address::new(ROM, 0x100), 4, false), Some(4));
        assert_eq!(bbase.justified_contain(&m, 8, &Address::new(ROM, 0x100), 4, true), Some(0));
        assert_eq!(bbase.justified_contain(&m, 8, &Address::new(ROM, 0x104), 4, true), Some(4));
    }

    #[test]
    fn overlap_cases() {
        let m = test_manager();
        let op = Address::new(RAM, 0x100);
        assert_eq!(Address::new(RAM, 0x100).overlap(&m, 0, &op, 4), Some(0));
        assert_eq!(Address::new(RAM, 0x100).overlap(&m, 3, &op, 4), Some(3));
        assert_eq!(Address::new(RAM, 0x100).overlap(&m, 4, &op, 4), None);
        assert_eq!(Address::new(RAM, 0x0ff).overlap(&m, 0, &op, 4), None);
        assert_eq!(Address::new(RAM, 0x0ff).overlap(&m, 1, &op, 4), Some(0));
        assert_eq!(Address::new(RAM, 0x103).overlap(&m, -3, &op, 4), Some(0));
        assert_eq!(Address::new(ROM, 0x100).overlap(&m, 0, &op, 4), None);
        let c = Address::new(SpaceId::CONSTANT, 5);
        assert_eq!(c.overlap(&m, 0, &c, 4), None); // constants never overlap
        // wrap-around: an address just before the top overlaps a range starting at the top
        let top = Address::new(RAM, 0xffff_fffe);
        assert_eq!(Address::new(RAM, 0).overlap(&m, 0, &top, 4), Some(2));
        assert_eq!(Address::new(RAM, 0x100).overlap_join(&m, 2, &op, 4).unwrap(), Some(2));
        assert_eq!(Address::new(RAM, 0x100).overlap_join(&m, 4, &op, 4).unwrap(), None);
    }

    #[test]
    fn contiguity() {
        let m = test_manager();
        // little endian: hi at the higher address
        let hi = Address::new(RAM, 0x104);
        assert!(hi.is_contiguous(&m, 4, &Address::new(RAM, 0x100), 4));
        assert!(!hi.is_contiguous(&m, 4, &Address::new(RAM, 0x108), 4));
        assert!(!hi.is_contiguous(&m, 4, &Address::new(RAM, 0x100), 3));
        assert!(!hi.is_contiguous(&m, 4, &Address::new(ROM, 0x100), 4));
        // big endian: hi at the lower address
        let bhi = Address::new(ROM, 0x100);
        assert!(bhi.is_contiguous(&m, 4, &Address::new(ROM, 0x104), 4));
        assert!(!bhi.is_contiguous(&m, 4, &Address::new(ROM, 0x100), 4));
        // wrap-around
        let w = Address::new(RAM, 0x10);
        assert!(w.is_contiguous(&m, 4, &Address::new(RAM, 0xffff_fff0 + 0x0), 0x20));
    }

    #[test]
    fn varnode_data_ordering_and_contains() {
        let m = test_manager();
        let a = VarnodeData::new(RAM, 0x10, 4);
        let b = VarnodeData::new(RAM, 0x10, 2);
        let c = VarnodeData::new(RAM, 0x20, 1);
        let d = VarnodeData::new(ROM, 0, 1);
        assert!(a < b); // bigger sizes first
        assert!(b < c);
        assert!(c < d);
        assert!(a.contains(&b));
        assert!(!b.contains(&a));
        assert!(a.contains(&VarnodeData::new(RAM, 0x12, 2)));
        assert!(!a.contains(&VarnodeData::new(RAM, 0x12, 3)));
        assert!(!a.contains(&VarnodeData::new(ROM, 0x10, 1)));
        assert_eq!(a.addr(), Address::new(RAM, 0x10));
        // little endian: `hi` must sit directly above `lo`
        assert!(VarnodeData::new(RAM, 0x14, 4).is_contiguous(&m, &VarnodeData::new(RAM, 0x10, 4)));
        assert!(!VarnodeData::new(RAM, 0x10, 4).is_contiguous(&m, &VarnodeData::new(RAM, 0x14, 4)));
        assert!(VarnodeData::new(ROM, 0x10, 4).is_contiguous(&m, &VarnodeData::new(ROM, 0x14, 4)));
    }

    #[test]
    fn address_display() {
        let m = test_manager();
        assert_eq!(Address::new(RAM, 0x1234).display(&m).to_string(), "0x00001234");
        assert_eq!(Address::new(SpaceId::CONSTANT, 0x20).display(&m).to_string(), "0x20");
        assert_eq!(Address::invalid().display(&m).to_string(), "invalid_addr");
        assert_eq!(Address::maximal().display(&m).to_string(), "max_addr");
        let sq = SeqNum::new(Address::new(RAM, 0x1234), 7);
        assert_eq!(sq.display(&m).to_string(), "0x00001234:7");
    }

    // ---- SeqNum ----

    #[test]
    fn seqnum_ordering_and_eq() {
        let a = SeqNum::new(Address::new(RAM, 0x10), 5);
        let b = SeqNum::new(Address::new(RAM, 0x10), 6);
        let c = SeqNum::new(Address::new(RAM, 0x20), 1);
        assert!(a < b);
        assert!(b < c); // pc first, then uniq
        assert!(SeqNum::minimal() < a);
        assert!(c < SeqNum::maximal());
        assert_eq!(a, SeqNum::new(Address::new(RAM, 0x10), 5));
        assert_ne!(a, b);
        let mut with_order = a;
        with_order.set_order(99);
        assert_eq!(with_order, a); // order is not part of identity
        assert_eq!(with_order.order(), 99);
        assert_eq!(a.time(), 5);
        assert_eq!(a.addr(), Address::new(RAM, 0x10));
        assert_eq!(SeqNum::minimal().time(), 0);
        assert_eq!(SeqNum::maximal().time(), u32::MAX);
        assert!(SeqNum::invalid().addr().is_invalid());
    }

    // ---- RangeList ----

    fn ranges(l: &RangeList) -> Vec<(u8, u64, u64)> {
        l.iter().map(|r| (r.space.0, r.first, r.last)).collect()
    }

    #[test]
    fn range_list_insert_merge_overlaps() {
        let mut l = RangeList::new();
        assert!(l.is_empty());
        l.insert_range(RAM, 0x10, 0x1f);
        l.insert_range(RAM, 0x40, 0x4f);
        assert_eq!(ranges(&l), vec![(2, 0x10, 0x1f), (2, 0x40, 0x4f)]);
        // overlapping the first
        l.insert_range(RAM, 0x18, 0x25);
        assert_eq!(ranges(&l), vec![(2, 0x10, 0x25), (2, 0x40, 0x4f)]);
        // bridging both
        l.insert_range(RAM, 0x20, 0x45);
        assert_eq!(ranges(&l), vec![(2, 0x10, 0x4f)]);
        // contained: no change
        l.insert_range(RAM, 0x20, 0x30);
        assert_eq!(ranges(&l), vec![(2, 0x10, 0x4f)]);
        // other spaces stay independent
        l.insert_range(ROM, 0x0, 0xff);
        assert_eq!(ranges(&l), vec![(2, 0x10, 0x4f), (3, 0, 0xff)]);
        assert_eq!(l.num_ranges(), 2);
        // touching a range of another space must not merge
        l.insert_range(RAM, 0x50, 0x60);
        assert_eq!(ranges(&l), vec![(2, 0x10, 0x4f), (2, 0x50, 0x60), (3, 0, 0xff)]);
    }

    #[test]
    fn range_list_adjacent_ranges_are_not_merged() {
        // Mirrors the C++ behaviour (only overlap merges), despite the C++ doc comment.
        let mut l = RangeList::new();
        l.insert_range(RAM, 0x10, 0x1f);
        l.insert_range(RAM, 0x20, 0x2f);
        assert_eq!(ranges(&l), vec![(2, 0x10, 0x1f), (2, 0x20, 0x2f)]);
        // ... but a single byte of overlap merges.
        l.insert_range(RAM, 0x1f, 0x20);
        assert_eq!(ranges(&l), vec![(2, 0x10, 0x2f)]);
    }

    #[test]
    fn range_list_insert_across_earlier_space() {
        let mut l = RangeList::new();
        l.insert_range(SpaceId(1), 0, 0xffff_ffff);
        l.insert_range(RAM, 0, 0x10);
        assert_eq!(ranges(&l), vec![(1, 0, 0xffff_ffff), (2, 0, 0x10)]);
        l.insert_range(RAM, 0, 0x20);
        assert_eq!(ranges(&l), vec![(1, 0, 0xffff_ffff), (2, 0, 0x20)]);
    }

    #[test]
    fn range_list_remove() {
        let mut l = RangeList::new();
        l.insert_range(RAM, 0x10, 0x4f);
        // split
        l.remove_range(RAM, 0x20, 0x2f);
        assert_eq!(ranges(&l), vec![(2, 0x10, 0x1f), (2, 0x30, 0x4f)]);
        // trim the left of the second and the right of the first
        l.remove_range(RAM, 0x1c, 0x33);
        assert_eq!(ranges(&l), vec![(2, 0x10, 0x1b), (2, 0x34, 0x4f)]);
        // remove spanning everything
        l.remove_range(RAM, 0, 0xff);
        assert!(l.is_empty());
        // removing from an empty list, or from a different space, is a no-op
        l.remove_range(RAM, 0, 0xff);
        l.insert_range(RAM, 0x10, 0x1f);
        l.remove_range(ROM, 0, 0xff);
        assert_eq!(ranges(&l), vec![(2, 0x10, 0x1f)]);
        // remove a single byte at each edge
        l.remove_range(RAM, 0x10, 0x10);
        l.remove_range(RAM, 0x1f, 0x1f);
        assert_eq!(ranges(&l), vec![(2, 0x11, 0x1e)]);
        // remove one that doesn't intersect
        l.remove_range(RAM, 0x20, 0x30);
        l.remove_range(RAM, 0x0, 0x10);
        assert_eq!(ranges(&l), vec![(2, 0x11, 0x1e)]);
    }

    #[test]
    fn range_list_remove_to_edges_of_space() {
        let mut l = RangeList::new();
        l.insert_range(RAM, 0, u64::MAX);
        l.remove_range(RAM, 0, 0);
        l.remove_range(RAM, u64::MAX, u64::MAX);
        assert_eq!(ranges(&l), vec![(2, 1, u64::MAX - 1)]);
    }

    #[test]
    fn range_list_merge_lists() {
        let mut a = RangeList::new();
        a.insert_range(RAM, 0x10, 0x20);
        a.insert_range(ROM, 0x0, 0x5);
        let mut b = RangeList::new();
        b.insert_range(RAM, 0x18, 0x30);
        b.insert_range(RAM, 0x100, 0x110);
        a.merge(&b);
        assert_eq!(ranges(&a), vec![(2, 0x10, 0x30), (2, 0x100, 0x110), (3, 0, 5)]);
        assert_eq!(ranges(&b), vec![(2, 0x18, 0x30), (2, 0x100, 0x110)]); // unchanged
    }

    #[test]
    fn range_list_queries() {
        let mut l = RangeList::new();
        l.insert_range(RAM, 0x10, 0x1f);
        l.insert_range(RAM, 0x20, 0x2f); // adjacent, separate
        l.insert_range(RAM, 0x100, 0x1ff);
        assert!(l.in_range(&Address::new(RAM, 0x10), 16));
        assert!(!l.in_range(&Address::new(RAM, 0x10), 17)); // crosses into the next range
        assert!(l.in_range(&Address::new(RAM, 0x1f), 1));
        assert!(!l.in_range(&Address::new(RAM, 0x0f), 1));
        assert!(!l.in_range(&Address::new(RAM, 0x30), 1));
        assert!(!l.in_range(&Address::new(ROM, 0x10), 1));
        assert!(l.in_range(&Address::invalid(), 4));
        assert!(!RangeList::new().in_range(&Address::new(RAM, 0), 1));

        assert_eq!(l.get_range(RAM, 0x18), Some(Range::new(RAM, 0x10, 0x1f)));
        assert_eq!(l.get_range(RAM, 0x20), Some(Range::new(RAM, 0x20, 0x2f)));
        assert_eq!(l.get_range(RAM, 0x30), None);
        assert_eq!(l.get_range(RAM, 0x0), None);
        assert_eq!(l.get_range(ROM, 0x18), None);

        assert_eq!(l.first_range(), Some(Range::new(RAM, 0x10, 0x1f)));
        assert_eq!(l.last_range(), Some(Range::new(RAM, 0x100, 0x1ff)));
        assert_eq!(RangeList::new().first_range(), None);
        assert_eq!(RangeList::new().last_range(), None);
    }

    #[test]
    fn range_list_in_range_overflow_and_range_forms() {
        // 12.2: a size that wraps the end of the offsets is never in range
        let mut l = RangeList::new();
        l.insert_range(RAM, 0xffff_ffff_ffff_fff0, u64::MAX);
        assert!(l.in_range(&Address::new(RAM, 0xffff_ffff_ffff_fff0), 16));
        assert!(!l.in_range(&Address::new(RAM, 0xffff_ffff_ffff_fff0), 17));
        assert!(!l.in_range(&Address::new(RAM, 0xffff_ffff_ffff_fff8), 0x20));
        assert!(!l.in_range_sized(&Address::new(RAM, 0xffff_ffff_ffff_fff8), u64::MAX));
        assert!(!l.in_range(&Address::new(RAM, 0xffff_ffff_ffff_fff8), -1)); // a negative int4 is a huge uintb

        let mut m = RangeList::new();
        m.insert_range(RAM, 0x10, 0x1f);
        assert!(m.in_range_of(&Range::new(RAM, 0x12, 0x1f)));
        assert!(!m.in_range_of(&Range::new(RAM, 0x12, 0x20)));
        assert!(!m.in_range_of(&Range::new(RAM, 0x0, 0x10)));
        assert!(!m.in_range_of(&Range::new(ROM, 0x12, 0x14)));
        m.insert_range_of(&Range::new(RAM, 0x40, 0x4f));
        assert_eq!(m.num_ranges(), 2);
        m.remove_range_of(&Range::new(RAM, 0x40, 0x4f));
        assert_eq!(ranges(&m), vec![(RAM.0, 0x10, 0x1f)]);
    }

    #[test]
    fn range_list_nearest_range() {
        let mut l = RangeList::new();
        l.insert_range(RAM, 0x10, 0x1f);
        l.insert_range(RAM, 0x41, 0x4f);
        assert_eq!(l.get_nearest_range(RAM, 0x15), Some(Range::new(RAM, 0x10, 0x1f))); // contained
        assert_eq!(l.get_nearest_range(RAM, 0x0), Some(Range::new(RAM, 0x10, 0x1f))); // nothing earlier
        assert_eq!(l.get_nearest_range(RAM, 0x100), Some(Range::new(RAM, 0x41, 0x4f))); // nothing later
        assert_eq!(l.get_nearest_range(RAM, 0x22), Some(Range::new(RAM, 0x10, 0x1f))); // closer to before
        assert_eq!(l.get_nearest_range(RAM, 0x38), Some(Range::new(RAM, 0x41, 0x4f))); // closer to after
        // equidistant (0x30 is 0x11 from both): the earlier one
        assert_eq!(l.get_nearest_range(RAM, 0x30), Some(Range::new(RAM, 0x10, 0x1f)));
        assert_eq!(l.get_nearest_range(RAM, 0x31), Some(Range::new(RAM, 0x41, 0x4f)));
        assert_eq!(l.get_nearest_range(ROM, 0x30), None);
        assert_eq!(RangeList::new().get_nearest_range(RAM, 0), None);
    }

    #[test]
    fn range_list_longest_fit() {
        let mut l = RangeList::new();
        l.insert_range(RAM, 0x10, 0x1f);
        l.insert_range(RAM, 0x20, 0x2f); // chains with the previous
        l.insert_range(RAM, 0x40, 0x4f); // gap before it
        l.insert_range(ROM, 0x30, 0x3f);
        assert_eq!(l.longest_fit(&Address::new(RAM, 0x10), u64::MAX), 0x20);
        assert_eq!(l.longest_fit(&Address::new(RAM, 0x18), u64::MAX), 0x18);
        assert_eq!(l.longest_fit(&Address::new(RAM, 0x25), u64::MAX), 0xb);
        assert_eq!(l.longest_fit(&Address::new(RAM, 0x10), 0x8), 0x10); // stops once past maxsize
        assert_eq!(l.longest_fit(&Address::new(RAM, 0x30), u64::MAX), 0);
        assert_eq!(l.longest_fit(&Address::new(RAM, 0x0), u64::MAX), 0);
        assert_eq!(l.longest_fit(&Address::new(RAM, 0x40), u64::MAX), 0x10);
        assert_eq!(l.longest_fit(&Address::new(ROM, 0x30), u64::MAX), 0x10);
        assert_eq!(l.longest_fit(&Address::invalid(), 10), 0);
        assert_eq!(RangeList::new().longest_fit(&Address::new(RAM, 0), 10), 0);
    }

    #[test]
    fn range_list_last_signed_range() {
        let m = test_manager();
        let mut l = RangeList::new();
        assert_eq!(l.last_signed_range(&m, RAM), None);
        l.insert_range(RAM, 0xffff_0000, 0xffff_ffff); // "negative"
        // Only a negative range: found by the second probe
        assert_eq!(l.last_signed_range(&m, RAM), Some(Range::new(RAM, 0xffff_0000, 0xffff_ffff)));
        l.insert_range(RAM, 0x1000, 0x1fff); // a "positive" one wins
        assert_eq!(l.last_signed_range(&m, RAM), Some(Range::new(RAM, 0x1000, 0x1fff)));
        assert_eq!(l.last_signed_range(&m, ROM), None);
    }

    #[test]
    fn range_contains_and_addresses() {
        let m = test_manager();
        let r = Range::new(RAM, 0x10, 0x1f);
        assert!(r.contains(&Address::new(RAM, 0x10)));
        assert!(r.contains(&Address::new(RAM, 0x1f)));
        assert!(!r.contains(&Address::new(RAM, 0x20)));
        assert!(!r.contains(&Address::new(RAM, 0x0f)));
        assert!(!r.contains(&Address::new(ROM, 0x10)));
        assert_eq!(r.first_addr(), Address::new(RAM, 0x10));
        assert_eq!(r.last_addr(), Address::new(RAM, 0x1f));
        assert_eq!(r.last_addr_open(&m), Address::new(RAM, 0x20));
        // End of the space moves to the next space in order.
        let top = Range::new(RAM, 0x0, 0xffff_ffff);
        assert_eq!(top.last_addr_open(&m), Address::new(ROM, 0));
        // End of the last space gives the maximal sentinel-space address.
        let last = Range::new(SpaceId(4), 0, 0xffff_ffff);
        assert_eq!(last.last_addr_open(&m).space, SpaceId::MAXIMAL);
        let mut s = String::new();
        r.print_bounds(&m, &mut s).unwrap();
        assert_eq!(s, "ram: 10-1f");
    }

    #[test]
    fn range_ordering() {
        let a = Range::new(RAM, 0x10, 0x20);
        let b = Range::new(RAM, 0x30, 0x40);
        let c = Range::new(ROM, 0x00, 0x05);
        assert!(a < b && b < c);
    }

    #[test]
    fn range_list_print_bounds() {
        let m = test_manager();
        let mut l = RangeList::new();
        let mut s = String::new();
        l.print_bounds(&m, &mut s).unwrap();
        assert_eq!(s, "all\n");
        l.insert_range(RAM, 0x10, 0x1f);
        l.insert_range(ROM, 0x0, 0xff);
        s.clear();
        l.print_bounds(&m, &mut s).unwrap();
        assert_eq!(s, "ram: 10-1f\nrom: 0-ff\n");
    }

    // ---- BitRange ----

    #[test]
    fn bit_range_basics() {
        let r = BitRange::from_bytes(4, 4, false);
        assert_eq!((r.least_sig_bit, r.num_bits), (0, 32));
        assert_eq!(r.mask(), 0xffff_ffff);
        assert!(r.is_byte_range() && r.is_most_significant() && !r.is_empty());
        let f = BitRange::new(0, 4, 4, 8, false);
        assert_eq!(f.mask(), 0xff0);
        assert!(!f.is_byte_range());
        assert!(!f.is_most_significant());
        assert!(BitRange::new(0, 4, 24, 8, false).is_most_significant());
        assert!(BitRange::default().is_empty());
        assert_eq!(BitRange::new(0, 8, 0, 64, false).mask(), u64::MAX);
        assert_eq!(BitRange::new(0, 8, 8, 56, false).mask(), 0xffff_ffff_ffff_ff00);
    }

    #[test]
    fn bit_range_compare_and_overlap() {
        let a = BitRange::new(0, 4, 0, 8, false);
        let b = BitRange::new(0, 4, 8, 8, false);
        assert_eq!(a.compare(&a), 0);
        assert_eq!(a.compare(&b), -1);
        assert_eq!(b.compare(&a), 1);
        assert_eq!(BitRange::new(1, 4, 0, 8, false).compare(&a), 1);
        // little endian overlap tests
        assert_eq!(a.overlap_test(&b), -1);
        assert_eq!(b.overlap_test(&a), 1);
        assert_eq!(a.overlap_test(&a), 0);
        let wide = BitRange::new(0, 4, 0, 16, false);
        assert_eq!(a.overlap_test(&wide), 2); // a contained in wide
        assert_eq!(wide.overlap_test(&a), 3);
        let mid = BitRange::new(0, 4, 4, 8, false);
        assert_eq!(a.overlap_test(&mid), 4);
        // big endian: bit order flips (higher bits come first)
        let ba = BitRange::new(0, 4, 0, 8, true);
        let bb = BitRange::new(0, 4, 8, 8, true);
        assert_eq!(ba.overlap_test(&bb), 1);
        assert_eq!(bb.overlap_test(&ba), -1);
        assert_eq!(ba.overlap_test(&ba), 0);
    }

    #[test]
    fn bit_range_lsb_translation() {
        // 4-byte container at 0 vs. a 2-byte container at byte offset 2 (little endian)
        let container = BitRange::from_bytes(0, 4, false);
        let inner = BitRange::new(2, 2, 3, 5, false);
        assert_eq!(container.translate_lsb(&inner), 3 + 16);
        let moved = BitRange::in_container(&inner, 0, 4);
        assert_eq!((moved.byte_offset, moved.byte_size, moved.least_sig_bit, moved.num_bits), (0, 4, 19, 5));
        // big endian: measured from the end of the container
        let bcont = BitRange::from_bytes(0, 4, true);
        let binner = BitRange::new(0, 2, 3, 5, true);
        assert_eq!(bcont.translate_lsb(&binner), 3 + 16);
    }

    #[test]
    fn bit_range_intersection_and_mask() {
        let mut a = BitRange::new(0, 4, 0, 16, false);
        a.intersection(&BitRange::new(0, 4, 8, 16, false));
        assert_eq!((a.least_sig_bit, a.num_bits), (8, 8));
        let mut b = BitRange::new(0, 4, 0, 8, false);
        b.intersection(&BitRange::new(0, 4, 16, 8, false));
        assert_eq!(b.num_bits, 0);
        assert_eq!(b.least_sig_bit, 0);
        let mut m = BitRange::new(0, 4, 0, 32, false);
        m.intersect_mask(0x00ff_ff00);
        assert_eq!((m.least_sig_bit, m.num_bits), (8, 16));
        let mut z = BitRange::new(0, 4, 0, 8, false);
        z.intersect_mask(0xff00);
        assert_eq!(z.num_bits, 0);
    }

    #[test]
    fn bit_range_shift_truncate_extend() {
        let mut r = BitRange::new(0, 4, 8, 8, false);
        r.shift(-4);
        assert_eq!((r.least_sig_bit, r.num_bits), (4, 8));
        r.shift(-8); // falls off the bottom
        assert_eq!((r.least_sig_bit, r.num_bits), (0, 4));
        let mut r = BitRange::new(0, 4, 20, 8, false);
        r.shift(8); // clipped at the top: 28 + 8 > 32
        assert_eq!((r.least_sig_bit, r.num_bits), (28, 4));
        let mut gone = BitRange::new(0, 4, 0, 4, false);
        gone.shift(-8);
        assert_eq!(gone.num_bits, 0);

        let mut t = BitRange::new(0, 4, 8, 24, false);
        t.truncate_most_sig_bytes(1);
        assert_eq!((t.byte_offset, t.byte_size, t.least_sig_bit, t.num_bits), (0, 3, 8, 16));
        let mut tb = BitRange::new(0, 4, 8, 24, true);
        tb.truncate_most_sig_bytes(1);
        assert_eq!((tb.byte_offset, tb.byte_size), (1, 3));
        let mut tl = BitRange::new(0, 4, 8, 16, false);
        tl.truncate_least_sig_bytes(2);
        assert_eq!((tl.byte_offset, tl.byte_size, tl.least_sig_bit, tl.num_bits), (2, 2, 0, 8));
        let mut e = BitRange::from_bytes(4, 2, true);
        e.extend_bytes(2);
        assert_eq!((e.byte_offset, e.byte_size), (2, 4));
        let mut e = BitRange::from_bytes(4, 2, false);
        e.extend_bytes(2);
        assert_eq!((e.byte_offset, e.byte_size), (4, 4));
    }

    #[test]
    fn bit_range_minimize_and_expand() {
        let mut r = BitRange::new(0, 8, 19, 5, false);
        r.minimize_container();
        assert_eq!((r.byte_offset, r.byte_size, r.least_sig_bit, r.num_bits), (2, 1, 3, 5));
        let mut r = BitRange::new(0, 8, 19, 5, true);
        r.minimize_container();
        // big endian: dropping low bytes shrinks the size, trailing bytes bump the offset
        assert_eq!(r.least_sig_bit, 3);
        assert_eq!(r.byte_size, 1);
        let mut x = BitRange::new(0, 4, 8, 4, false);
        x.expand_to_most();
        assert_eq!(x.num_bits, 24);
        assert!(x.is_most_significant());
    }
}
