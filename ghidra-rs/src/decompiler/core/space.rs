//! Address spaces of the decompiler (`space.hh` / `space.cc`, plus the `SpacebaseSpace`,
//! `FspecSpace` and `IopSpace` classes that C++ declares elsewhere).
//!
//! # Shape
//!
//! C++ models the kinds of space as a class hierarchy (`ConstantSpace`, `OtherSpace`,
//! `UniqueSpace`, `JoinSpace`, `OverlaySpace`, `SpacebaseSpace`, `FspecSpace`, `IopSpace`) and
//! passes `AddrSpace *` everywhere. The hierarchy is closed and every member is constructed by the
//! engine itself, so here it is one [`AddrSpace`] struct with a [`SpaceKind`] enum for the
//! per-kind data, owned by an [`AddrSpaceManager`](super::space_manager::AddrSpaceManager) and
//! referred to by the `Copy` index [`SpaceId`].
//!
//! Behaviour that needs more than one space (join records, `printRaw` of a join address, address
//! encoding of a join) lives on the manager; everything that only needs the space itself is a
//! method of [`AddrSpace`].

use std::cmp::Ordering;
use std::fmt;

use crate::program::model::pcode::decoder::Decoder;
use crate::program::model::pcode::ids::{
    AttributeId, ATTRIB_BASE, ATTRIB_BIGENDIAN, ATTRIB_CONTAIN, ATTRIB_DELAY, ATTRIB_INDEX,
    ATTRIB_NAME, ATTRIB_PHYSICAL, ATTRIB_SIZE, ATTRIB_WORDSIZE, ELEM_SPACE_BASE, ELEM_SPACE_OTHER,
    ELEM_SPACE_OVERLAY, ELEM_SPACE_UNIQUE, ELEM_SPACE,
};

use super::address::{calc_mask, VarnodeData};
use super::error::{CoreError, CoreResult};

/// Marshaling attribute `deadcodedelay` (C++ `ATTRIB_DEADCODEDELAY`).
///
/// The shared id table in `program::model::pcode::ids` has only the *element* of that name, so
/// the attribute is declared here with an id outside the table's range.
pub const ATTRIB_DEADCODEDELAY: AttributeId = AttributeId::new("deadcodedelay", 1000);

/// Reserved name of the constant space.
pub const CONSTANT_SPACE_NAME: &str = "const";
/// Reserved index of the constant space.
pub const CONSTANT_SPACE_INDEX: u8 = 0;
/// Reserved name of the `OTHER` space.
pub const OTHER_SPACE_NAME: &str = "OTHER";
/// Reserved index of the `OTHER` space.
pub const OTHER_SPACE_INDEX: u8 = 1;
/// Reserved name of the unique (temporary register) space.
pub const UNIQUE_SPACE_NAME: &str = "unique";
/// Fixed size in bytes of offsets in the unique space (`UniqueSpace::SIZE`).
pub const UNIQUE_SPACE_SIZE: u32 = 4;
/// Reserved name of the join space.
pub const JOIN_SPACE_NAME: &str = "join";
/// Reserved name of the `fspec` space.
pub const FSPEC_SPACE_NAME: &str = "fspec";
/// Reserved name of the `iop` space.
pub const IOP_SPACE_NAME: &str = "iop";
/// Name under which a stack space is recognised by the manager.
pub const STACK_SPACE_NAME: &str = "stack";
/// Maximum number of pieces that can be marshaled in one join address (`JoinSpace::MAX_PIECES`).
pub const MAX_JOIN_PIECES: usize = 64;

/// Attribute bits of an [`AddrSpace`] (the anonymous enum in `AddrSpace`).
///
/// Values match the C++ constants. `OVERLAY` and `IS_OTHERSPACE` are kept for parity even though
/// they duplicate [`SpaceKind::Overlay`] / [`SpaceKind::Other`]; the constructors keep them
/// consistent with the kind.
pub mod space_flags {
    /// Space is big endian if set, little endian otherwise.
    pub const BIG_ENDIAN: u32 = 1;
    /// This space is heritaged.
    pub const HERITAGED: u32 = 2;
    /// Dead-code analysis is done on this space.
    pub const DOES_DEADCODE: u32 = 4;
    /// Space is specific to a particular load image.
    pub const PROGRAM_SPECIFIC: u32 = 8;
    /// Justification within an aligned word is opposite of endianness.
    pub const REVERSE_JUSTIFICATION: u32 = 16;
    /// Space attached to the formal stack pointer.
    pub const FORMAL_STACKSPACE: u32 = 0x20;
    /// This space is an overlay of another space.
    pub const OVERLAY: u32 = 0x40;
    /// This is the base space for overlay space(s).
    pub const OVERLAY_BASE: u32 = 0x80;
    /// Space is truncated from its original size; expect pointers larger than this size.
    pub const TRUNCATED: u32 = 0x100;
    /// Has physical memory associated with it.
    pub const HAS_PHYSICAL: u32 = 0x200;
    /// Quick check for the `OTHER` space.
    pub const IS_OTHERSPACE: u32 = 0x400;
    /// Near pointers into this space exist.
    pub const HAS_NEARPOINTERS: u32 = 0x800;
    /// A memory range in this space can wrap from high addresses to low.
    pub const ALLOWS_WRAPPED_RANGE: u32 = 0x1000;
    /// Pointers can address the entire space (12.2).
    pub const ADDRESSABLE_ALL: u32 = 0x2000;
    /// Pointers do not exist into this space (12.2).
    pub const ADDRESSABLE_NONE: u32 = 0x4000;
}

use space_flags as fl;

/// Index of an [`AddrSpace`] inside its [`AddrSpaceManager`](super::space_manager::AddrSpaceManager).
///
/// Replaces the C++ `AddrSpace *`. Two values are reserved to reproduce the sentinel pointers
/// that C++ `Address` uses for its extremal values: [`SpaceId::INVALID`] (the null pointer, the
/// smallest space) and [`SpaceId::MAXIMAL`] (`~0`, the largest space). Ordering follows the
/// C++ `Address::operator<` rules: `INVALID` first, then real spaces by index, then `MAXIMAL`.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct SpaceId(pub u8);

impl SpaceId {
    /// The constant space, always index 0.
    pub const CONSTANT: SpaceId = SpaceId(CONSTANT_SPACE_INDEX);
    /// The `OTHER` space, always index 1 when present.
    pub const OTHER: SpaceId = SpaceId(OTHER_SPACE_INDEX);
    /// Largest index a real space may have.
    pub const MAX_INDEX: u8 = 253;
    /// Sentinel standing for the "biggest possible" space (C++ `(AddrSpace *)~0`).
    pub const MAXIMAL: SpaceId = SpaceId(254);
    /// Sentinel standing for "no space" (C++ null `AddrSpace *`).
    pub const INVALID: SpaceId = SpaceId(255);

    /// Index of the space within its manager's table.
    #[inline]
    pub const fn index(self) -> usize {
        self.0 as usize
    }

    /// `true` for a real space index (neither sentinel).
    #[inline]
    pub const fn is_real(self) -> bool {
        self.0 <= Self::MAX_INDEX
    }

    #[inline]
    const fn order_key(self) -> i16 {
        match self.0 {
            255 => -1,
            n => n as i16,
        }
    }
}

impl PartialOrd for SpaceId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for SpaceId {
    fn cmp(&self, other: &Self) -> Ordering {
        self.order_key().cmp(&other.order_key())
    }
}

impl fmt::Debug for SpaceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            SpaceId::INVALID => f.write_str("SpaceId::INVALID"),
            SpaceId::MAXIMAL => f.write_str("SpaceId::MAXIMAL"),
            SpaceId(n) => write!(f, "SpaceId({n})"),
        }
    }
}

/// The fundamental type of a space (C++ `spacetype`, the `IPTR_*` constants).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SpaceType {
    /// Special space to represent constants (`IPTR_CONSTANT`).
    Constant,
    /// Normal spaces modelled by the processor (`IPTR_PROCESSOR`).
    Processor,
    /// Addresses are offsets off of a base register (`IPTR_SPACEBASE`).
    SpaceBase,
    /// Internally managed temporary space (`IPTR_INTERNAL`).
    Internal,
    /// Special internal `FuncCallSpecs` reference (`IPTR_FSPEC`).
    Fspec,
    /// Special internal `PcodeOp` reference (`IPTR_IOP`).
    Iop,
    /// Special virtual space to represent split variables (`IPTR_JOIN`).
    Join,
}

/// Location of the base register of a [`SpaceKind::SpaceBase`] space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpacebaseRegister {
    /// Register as it is used by the space; truncated to the size of the space's offsets.
    pub location: VarnodeData,
    /// The register before any truncation (`baseOrig`).
    pub original: VarnodeData,
}

/// Per-kind data of an [`AddrSpace`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpaceKind {
    /// The constant space (`ConstantSpace`): offsets *are* the values.
    Constant,
    /// An ordinary processor space such as `ram` or `register` (`AddrSpace` itself).
    Processor,
    /// A virtual space whose addresses are offsets from a base register, e.g. `stack`
    /// (`SpacebaseSpace`).
    SpaceBase {
        /// The space this space is a window into.
        contain: SpaceId,
        /// The base register, once attached with
        /// [`AddrSpaceManager::add_spacebase_pointer`](super::space_manager::AddrSpaceManager::add_spacebase_pointer).
        base_register: Option<SpacebaseRegister>,
        /// `true` if a stack in this space grows toward lower offsets.
        stack_grows_negative: bool,
    },
    /// The pool of temporary registers (`UniqueSpace`).
    Unique,
    /// The `OTHER` space for user-defined/special spaces (`OtherSpace`).
    Other,
    /// A different code and data layout occupying the same memory as `base` (`OverlaySpace`).
    Overlay {
        /// The space being overlaid.
        base: SpaceId,
    },
    /// The pool of logically joined variables (`JoinSpace`); offsets are keys into the
    /// manager's [`JoinRecord`](super::space_manager::JoinRecord)s.
    Join,
    /// Internal space whose offsets identify a `FuncCallSpecs` (`FspecSpace`). The offset is an
    /// id into the owning function's call-spec arena; that arena is ported with fspec (task
    /// D10).
    Fspec,
    /// Internal space whose offsets identify a `PcodeOp` (`IopSpace`). The offset is an id into
    /// the owning function's op arena; that arena is ported with the p-code op bank (task D6).
    Iop,
}

/// A region where processor data is stored (`AddrSpace`).
///
/// Instances are created through the kind-specific constructors ([`AddrSpace::processor`],
/// [`AddrSpace::unique`], ...) and registered with an
/// [`AddrSpaceManager`](super::space_manager::AddrSpaceManager). Properties that the C++ code
/// mutates through the manager (shortcut, deadcode delay, truncation, near pointers, ...) are
/// only settable through it, so that its indexes stay consistent.
#[derive(Clone, Debug)]
pub struct AddrSpace {
    kind: SpaceKind,
    name: String,
    index: SpaceId,
    flags: u32,
    address_size: u32,
    word_size: u32,
    highest: u64,
    pointer_lower_bound: u64,
    pointer_upper_bound: u64,
    minimum_pointer_size: i32,
    delay: i32,
    deadcode_delay: i32,
    shortcut: u8,
}

const HOST_BIG_ENDIAN: bool = cfg!(target_endian = "big");

impl AddrSpace {
    /// The general constructor of `AddrSpace`.
    #[allow(clippy::too_many_arguments)]
    fn with_kind(
        kind: SpaceKind,
        name: &str,
        big_endian: bool,
        size: u32,
        word_size: u32,
        index: SpaceId,
        extra_flags: u32,
        delay: i32,
        deadcode_delay: i32,
    ) -> Self {
        let mut flags = extra_flags & fl::HAS_PHYSICAL;
        if big_endian {
            flags |= fl::BIG_ENDIAN;
        }
        flags |= fl::HERITAGED | fl::DOES_DEADCODE;
        let mut s = AddrSpace {
            kind,
            name: name.to_string(),
            index,
            flags,
            address_size: size,
            word_size,
            highest: 0,
            pointer_lower_bound: 0,
            pointer_upper_bound: 0,
            minimum_pointer_size: 0,
            delay,
            deadcode_delay,
            shortcut: b' ',
        };
        s.calc_scale_mask();
        // A space with no delay is not a place a pointer can refer to (registers, internal temporaries)
        s.flags |= if delay == 0 { fl::ADDRESSABLE_NONE } else { fl::ADDRESSABLE_ALL };
        s
    }

    /// The partial constructor used when a space is about to be filled in by `decode`.
    fn partial(kind: SpaceKind) -> Self {
        AddrSpace {
            kind,
            name: String::new(),
            index: SpaceId::CONSTANT,
            flags: fl::HERITAGED | fl::DOES_DEADCODE,
            address_size: 0,
            word_size: 1,
            highest: 0,
            pointer_lower_bound: 0,
            pointer_upper_bound: 0,
            minimum_pointer_size: 0,
            delay: 0,
            deadcode_delay: 0,
            shortcut: b' ',
        }
    }

    /// Create an ordinary processor space (`ram`, `register`, ...).
    ///
    /// * `size` is the number of bytes needed to encode an offset in the space
    /// * `word_size` is the number of bytes in an addressable unit
    /// * `flags` may contain [`space_flags::HAS_PHYSICAL`]; any other bit is ignored
    /// * `delay` / `deadcode_delay` are the heritage and dead-code delays in passes
    #[allow(clippy::too_many_arguments)]
    pub fn processor(
        name: &str,
        big_endian: bool,
        size: u32,
        word_size: u32,
        index: SpaceId,
        flags: u32,
        delay: i32,
        deadcode_delay: i32,
    ) -> Self {
        Self::with_kind(
            SpaceKind::Processor,
            name,
            big_endian,
            size,
            word_size,
            index,
            flags,
            delay,
            deadcode_delay,
        )
    }

    /// Create the constant space: name `const`, index 0, endianness of the host.
    pub fn constant() -> Self {
        let mut s = Self::with_kind(
            SpaceKind::Constant,
            CONSTANT_SPACE_NAME,
            false,
            8,
            1,
            SpaceId::CONSTANT,
            0,
            0,
            0,
        );
        s.flags &= !(fl::HERITAGED | fl::DOES_DEADCODE | fl::BIG_ENDIAN);
        if HOST_BIG_ENDIAN {
            s.flags |= fl::BIG_ENDIAN;
        }
        s
    }

    /// Create the `OTHER` space (name `OTHER`, index 1).
    pub fn other() -> Self {
        let mut s = Self::with_kind(
            SpaceKind::Other,
            OTHER_SPACE_NAME,
            false,
            8,
            1,
            SpaceId::OTHER,
            0,
            0,
            0,
        );
        s.flags &= !(fl::HERITAGED | fl::DOES_DEADCODE);
        s.flags |= fl::IS_OTHERSPACE;
        s
    }

    /// Create the unique space (name `unique`, 4-byte offsets, physical).
    pub fn unique(index: SpaceId, big_endian: bool, flags: u32) -> Self {
        let mut s = Self::with_kind(
            SpaceKind::Unique,
            UNIQUE_SPACE_NAME,
            big_endian,
            UNIQUE_SPACE_SIZE,
            1,
            index,
            flags,
            0,
            0,
        );
        s.flags |= fl::HAS_PHYSICAL;
        s
    }

    /// Create the join space (name `join`, 4-byte offsets). It is never heritaged.
    pub fn join(index: SpaceId, big_endian: bool) -> Self {
        let mut s = Self::with_kind(
            SpaceKind::Join,
            JOIN_SPACE_NAME,
            big_endian,
            4,
            1,
            index,
            0,
            0,
            0,
        );
        s.flags &= !fl::HERITAGED;
        s
    }

    /// Create the `fspec` space. Offsets in it are pointer-sized (8 bytes), never heritaged and
    /// never subject to dead-code removal.
    pub fn fspec(index: SpaceId) -> Self {
        Self::internal_pointer_space(SpaceKind::Fspec, FSPEC_SPACE_NAME, index)
    }

    /// Create the `iop` space. Same layout as [`AddrSpace::fspec`].
    pub fn iop(index: SpaceId) -> Self {
        Self::internal_pointer_space(SpaceKind::Iop, IOP_SPACE_NAME, index)
    }

    fn internal_pointer_space(kind: SpaceKind, name: &str, index: SpaceId) -> Self {
        let mut s = Self::with_kind(kind, name, false, 8, 1, index, 0, 1, 1);
        s.flags &= !(fl::HERITAGED | fl::DOES_DEADCODE | fl::BIG_ENDIAN);
        if HOST_BIG_ENDIAN {
            s.flags |= fl::BIG_ENDIAN;
        }
        s
    }

    /// Create a virtual space whose addresses are offsets from a base register (`stack`).
    ///
    /// * `contain` is the space being windowed; its word size is inherited
    /// * `is_formal` marks the space attached to the formal stack pointer
    ///
    /// The base register is attached afterwards with
    /// [`AddrSpaceManager::add_spacebase_pointer`](super::space_manager::AddrSpaceManager::add_spacebase_pointer).
    #[allow(clippy::too_many_arguments)]
    pub fn space_base(
        name: &str,
        index: SpaceId,
        size: u32,
        contain: &AddrSpace,
        delay: i32,
        is_formal: bool,
        big_endian: bool,
    ) -> Self {
        let mut s = Self::with_kind(
            SpaceKind::SpaceBase {
                contain: contain.index,
                base_register: None,
                stack_grows_negative: true,
            },
            name,
            big_endian,
            size,
            contain.word_size,
            index,
            0,
            delay,
            delay,
        );
        s.flags |= fl::ALLOWS_WRAPPED_RANGE;
        if is_formal {
            s.flags |= fl::FORMAL_STACKSPACE;
        }
        s
    }

    /// Create an overlay of `base`. Size, word size, delays, endianness and the physical flag are
    /// all inherited from the base space.
    pub fn overlay(name: &str, index: SpaceId, base: &AddrSpace) -> Self {
        let mut s = Self::partial(SpaceKind::Overlay { base: base.index });
        s.finish_overlay(name, index, base);
        s
    }

    fn finish_overlay(&mut self, name: &str, index: SpaceId, base: &AddrSpace) {
        self.name = name.to_string();
        self.index = index;
        self.flags |= fl::OVERLAY;
        self.address_size = base.address_size;
        self.word_size = base.word_size;
        self.delay = base.delay;
        self.deadcode_delay = base.deadcode_delay;
        self.calc_scale_mask();
        if base.is_big_endian() {
            self.flags |= fl::BIG_ENDIAN;
        }
        if base.has_physical() {
            self.flags |= fl::HAS_PHYSICAL;
        }
    }

    /// Calculate `highest` and the default pointer bounds from the address and word sizes.
    fn calc_scale_mask(&mut self) {
        let mut highest = calc_mask(self.address_size as i32);
        highest = highest
            .wrapping_mul(self.word_size as u64)
            .wrapping_add((self.word_size as u64).wrapping_sub(1));
        self.highest = highest;
        let buffer: u64 = if self.address_size < 3 { 0x100 } else { 0x1000 };
        self.pointer_lower_bound = buffer;
        self.pointer_upper_bound = highest.wrapping_sub(buffer);
    }

    // ---- crate-internal mutators (used by the manager) ----

    pub(super) fn set_flags(&mut self, f: u32) {
        self.flags |= f;
    }

    pub(super) fn clear_flags(&mut self, f: u32) {
        self.flags &= !f;
    }

    pub(super) fn set_shortcut(&mut self, c: u8) {
        self.shortcut = c;
    }

    pub(super) fn set_deadcode_delay(&mut self, d: i32) {
        self.deadcode_delay = d;
    }

    pub(super) fn set_pointer_bounds(&mut self, lower: u64, upper: u64) {
        self.pointer_lower_bound = lower;
        self.pointer_upper_bound = upper;
    }

    pub(super) fn set_minimum_pointer_size_if_unset(&mut self, size: i32) {
        if self.minimum_pointer_size == 0 && self.address_size as i32 != size {
            self.minimum_pointer_size = size;
        }
    }

    /// Mark the logical form of the space as truncated to `new_size` bytes.
    pub(super) fn truncate(&mut self, new_size: u32) {
        self.flags |= fl::TRUNCATED;
        self.address_size = new_size;
        self.minimum_pointer_size = new_size as i32;
        self.calc_scale_mask();
    }

    /// Attach (or re-attach the same) base register to a spacebase space.
    pub(super) fn set_base_register(
        &mut self,
        data: VarnodeData,
        trunc_size: u32,
        stack_growth: bool,
        base_is_big_endian: bool,
    ) -> CoreResult<()> {
        let name = self.name.clone();
        match &mut self.kind {
            SpaceKind::SpaceBase {
                base_register,
                stack_grows_negative,
                ..
            } => {
                if let Some(existing) = base_register {
                    if existing.location != data || *stack_grows_negative != stack_growth {
                        return Err(CoreError::low(format!(
                            "Attempt to assign more than one base register to space: {name}"
                        )));
                    }
                }
                *stack_grows_negative = stack_growth;
                let mut loc = data;
                if trunc_size != loc.size {
                    if base_is_big_endian {
                        loc.offset = loc.offset.wrapping_add((loc.size as u64).wrapping_sub(trunc_size as u64));
                    }
                    loc.size = trunc_size;
                }
                *base_register = Some(SpacebaseRegister {
                    location: loc,
                    original: data,
                });
                Ok(())
            }
            _ => Err(CoreError::low(format!(
                "{name} space is not virtual and has no associated base register"
            ))),
        }
    }

    // ---- accessors ----

    /// Per-kind data of the space.
    pub fn kind(&self) -> &SpaceKind {
        &self.kind
    }

    /// The fundamental type of the space (`getType`).
    pub fn space_type(&self) -> SpaceType {
        match self.kind {
            SpaceKind::Constant => SpaceType::Constant,
            SpaceKind::Processor | SpaceKind::Other | SpaceKind::Overlay { .. } => {
                SpaceType::Processor
            }
            SpaceKind::SpaceBase { .. } => SpaceType::SpaceBase,
            SpaceKind::Unique => SpaceType::Internal,
            SpaceKind::Join => SpaceType::Join,
            SpaceKind::Fspec => SpaceType::Fspec,
            SpaceKind::Iop => SpaceType::Iop,
        }
    }

    /// Unique name of the space.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Index of the space in its manager (`getIndex`).
    pub fn index(&self) -> SpaceId {
        self.index
    }

    /// Number of heritage passes to delay for this space (`getDelay`).
    pub fn delay(&self) -> i32 {
        self.delay
    }

    /// Number of passes before dead-code removal is allowed (`getDeadcodeDelay`).
    pub fn deadcode_delay(&self) -> i32 {
        self.deadcode_delay
    }

    /// Number of bytes in an addressable unit (`getWordSize`).
    pub fn word_size(&self) -> u32 {
        self.word_size
    }

    /// Number of bytes needed to encode an offset into the space (`getAddrSize`).
    pub fn addr_size(&self) -> u32 {
        self.address_size
    }

    /// Highest byte offset of the space (`getHighest`).
    pub fn highest(&self) -> u64 {
        self.highest
    }

    /// Lower bound below which a constant is not inferred to be a pointer into this space.
    pub fn pointer_lower_bound(&self) -> u64 {
        self.pointer_lower_bound
    }

    /// Upper bound above which a constant is not inferred to be a pointer into this space.
    pub fn pointer_upper_bound(&self) -> u64 {
        self.pointer_upper_bound
    }

    /// Smallest size of a pointer into this space, or 0 if pointers must match exactly.
    pub fn minimum_pointer_size(&self) -> i32 {
        self.minimum_pointer_size
    }

    /// Raw attribute bits (see [`space_flags`]).
    pub fn flags(&self) -> u32 {
        self.flags
    }

    /// Shortcut character used when printing/reading addresses, or `' '` before registration.
    pub fn shortcut(&self) -> char {
        self.shortcut as char
    }

    /// Wrap `off` to the equivalent offset that fits in this space (`wrapOffset`).
    ///
    /// The remainder is computed on *signed* values exactly like C++, so the result for offsets
    /// beyond `2^63` matches the original.
    pub fn wrap_offset(&self, off: u64) -> u64 {
        if off <= self.highest {
            return off;
        }
        let modulus = self.highest.wrapping_add(1) as i64;
        let mut res = (off as i64).wrapping_rem(modulus);
        if res < 0 {
            res = res.wrapping_add(modulus);
        }
        res as u64
    }

    /// Dataflow is traced in this space (`isHeritaged`).
    pub fn is_heritaged(&self) -> bool {
        self.flags & fl::HERITAGED != 0
    }

    /// Dead-code analysis is performed on this space (`doesDeadcode`).
    pub fn does_deadcode(&self) -> bool {
        self.flags & fl::DOES_DEADCODE != 0
    }

    /// Bytes are physically stored in this space (`hasPhysical`).
    pub fn has_physical(&self) -> bool {
        self.flags & fl::HAS_PHYSICAL != 0
    }

    /// Integer values in this space are big endian.
    pub fn is_big_endian(&self) -> bool {
        self.flags & fl::BIG_ENDIAN != 0
    }

    /// Justification of small variables within an aligned word is opposite to the endianness.
    pub fn is_reverse_justified(&self) -> bool {
        self.flags & fl::REVERSE_JUSTIFICATION != 0
    }

    /// This is the space attached to the formal stack pointer.
    pub fn is_formal_stack_space(&self) -> bool {
        self.flags & fl::FORMAL_STACKSPACE != 0
    }

    /// This is an overlay space.
    pub fn is_overlay(&self) -> bool {
        self.flags & fl::OVERLAY != 0
    }

    /// Other spaces overlay this one.
    pub fn is_overlay_base(&self) -> bool {
        self.flags & fl::OVERLAY_BASE != 0
    }

    /// This is the `OTHER` space.
    pub fn is_other_space(&self) -> bool {
        self.flags & fl::IS_OTHERSPACE != 0
    }

    /// The logical form of this space is truncated from its original size.
    pub fn is_truncated(&self) -> bool {
        self.flags & fl::TRUNCATED != 0
    }

    /// Near (truncated) pointers into this space exist.
    pub fn has_near_pointers(&self) -> bool {
        self.flags & fl::HAS_NEARPOINTERS != 0
    }

    /// A range in this space may wrap from the highest to the lowest addresses.
    pub fn allows_wrapped_range(&self) -> bool {
        self.flags & fl::ALLOWS_WRAPPED_RANGE != 0
    }

    /// Can there be no pointers into this space (`noHighPtrPossible`)?
    pub fn no_high_ptr_possible(&self) -> bool {
        self.flags & fl::ADDRESSABLE_NONE != 0
    }

    /// Number of base registers associated with this (virtual) space (`numSpacebase`).
    pub fn num_spacebase(&self) -> usize {
        match self.kind {
            SpaceKind::SpaceBase {
                base_register: Some(_),
                ..
            } => 1,
            _ => 0,
        }
    }

    fn no_base_register(&self) -> CoreError {
        CoreError::low(format!(
            "No base register specified for space: {}",
            self.name
        ))
    }

    /// The `i`-th base register (truncated form) of a virtual space (`getSpacebase`).
    ///
    /// # Errors
    /// Fails if the space is not virtual, has no base register yet, or `i != 0`.
    pub fn spacebase(&self, i: usize) -> CoreResult<&VarnodeData> {
        match &self.kind {
            SpaceKind::SpaceBase {
                base_register: Some(reg),
                ..
            } if i == 0 => Ok(&reg.location),
            SpaceKind::SpaceBase { .. } => Err(self.no_base_register()),
            _ => Err(CoreError::low(format!(
                "{} space is not virtual and has no associated base register",
                self.name
            ))),
        }
    }

    /// The `i`-th base register as originally declared, before truncation
    /// (`getSpacebaseFull`).
    ///
    /// # Errors
    /// Fails if the space has no base register or `i != 0`.
    pub fn spacebase_full(&self, i: usize) -> CoreResult<&VarnodeData> {
        match &self.kind {
            SpaceKind::SpaceBase {
                base_register: Some(reg),
                ..
            } if i == 0 => Ok(&reg.original),
            SpaceKind::SpaceBase { .. } => Err(self.no_base_register()),
            _ => Err(CoreError::low(format!("{} has no truncated registers", self.name))),
        }
    }

    /// `true` if a stack in this space grows toward negative offsets (`stackGrowsNegative`).
    /// Non-virtual spaces answer `true`, as in C++.
    pub fn stack_grows_negative(&self) -> bool {
        match self.kind {
            SpaceKind::SpaceBase {
                stack_grows_negative,
                ..
            } => stack_grows_negative,
            _ => true,
        }
    }

    /// The containing space of a virtual (spacebase) or overlay space (`getContain`).
    pub fn contain(&self) -> Option<SpaceId> {
        match self.kind {
            SpaceKind::SpaceBase { contain, .. } => Some(contain),
            SpaceKind::Overlay { base } => Some(base),
            _ => None,
        }
    }

    // ---- printing ----

    /// Write `offset` as `0x` followed by lowercase hex digits (`printOffset`).
    pub fn print_offset(&self, w: &mut dyn fmt::Write, offset: u64) -> fmt::Result {
        write!(w, "0x{offset:x}")
    }

    /// Print an offset using only the information in this space.
    ///
    /// Processor-like spaces print zero padded to the natural width of the space, divided down by
    /// the word size, with a `+n` suffix for a non-aligned byte; constant, other, fspec and iop
    /// spaces print plain hex. Join addresses are *not* handled here (their pieces live in the
    /// manager): use [`AddrSpaceManager::print_raw`](super::space_manager::AddrSpaceManager::print_raw).
    pub(super) fn print_raw_local(&self, w: &mut dyn fmt::Write, offset: u64) -> fmt::Result {
        match self.kind {
            SpaceKind::Constant
            | SpaceKind::Other
            | SpaceKind::Fspec
            | SpaceKind::Iop
            | SpaceKind::Join => self.print_offset(w, offset),
            _ => {
                let mut sz = self.address_size as usize;
                if sz > 4 {
                    if (offset >> 32) == 0 {
                        sz = 4;
                    } else if (offset >> 48) == 0 {
                        sz = 6;
                    }
                }
                let ws = self.word_size as u64;
                write!(w, "0x{:0width$x}", Self::byte_to_address(offset, self.word_size), width = 2 * sz)?;
                if ws > 1 {
                    let cut = offset % ws;
                    if cut != 0 {
                        write!(w, "+{cut}")?;
                    }
                }
                Ok(())
            }
        }
    }

    // ---- unit conversion (static in C++) ----

    /// Scale an offset from addressable units to bytes (`addressToByte`).
    #[inline]
    pub fn address_to_byte(val: u64, word_size: u32) -> u64 {
        val.wrapping_mul(word_size as u64)
    }

    /// Scale an offset from bytes to addressable units (`byteToAddress`).
    #[inline]
    pub fn byte_to_address(val: u64, word_size: u32) -> u64 {
        val / word_size as u64
    }

    /// Scale a signed offset from addressable units to bytes (`addressToByteInt`).
    #[inline]
    pub fn address_to_byte_int(val: i64, word_size: u32) -> i64 {
        val.wrapping_mul(word_size as i64)
    }

    /// Scale a signed offset from bytes to addressable units (`byteToAddressInt`).
    #[inline]
    pub fn byte_to_address_int(val: i64, word_size: u32) -> i64 {
        val / word_size as i64
    }

    // ---- decoding of the space definition ----

    /// Read the attributes common to every `<space...>` element
    /// (`decodeBasicAttributes`). The element must already be open.
    fn decode_basic_attributes(&mut self, decoder: &dyn Decoder) -> CoreResult<()> {
        self.deadcode_delay = -1;
        loop {
            let id = decoder.get_next_attribute_id()?;
            if id == 0 {
                break;
            }
            if id == ATTRIB_NAME.id {
                self.name = decoder.read_string()?;
            } else if id == ATTRIB_INDEX.id {
                let v = decoder.read_signed_integer()?;
                if !(0..=SpaceId::MAX_INDEX as i64).contains(&v) {
                    return Err(CoreError::low(format!("Address space index out of range: {v}")));
                }
                self.index = SpaceId(v as u8);
            } else if id == ATTRIB_SIZE.id {
                self.address_size = decoder.read_signed_integer()? as u32;
            } else if id == ATTRIB_WORDSIZE.id {
                self.word_size = decoder.read_unsigned_integer()? as u32;
                if self.word_size == 0 {
                    return Err(CoreError::low("Address space word size must be positive"));
                }
            } else if id == ATTRIB_BIGENDIAN.id {
                if decoder.read_bool()? {
                    self.flags |= fl::BIG_ENDIAN;
                }
            } else if id == ATTRIB_DELAY.id {
                self.delay = decoder.read_signed_integer()? as i32;
            } else if id == ATTRIB_DEADCODEDELAY.id {
                self.deadcode_delay = decoder.read_signed_integer()? as i32;
            } else if id == ATTRIB_PHYSICAL.id {
                if decoder.read_bool()? {
                    self.flags |= fl::HAS_PHYSICAL;
                }
            }
        }
        if self.deadcode_delay == -1 {
            self.deadcode_delay = self.delay;
        }
        self.calc_scale_mask();
        Ok(())
    }

    /// Decode one `<space>`, `<space_unique>`, `<space_other>`, `<space_base>` or
    /// `<space_overlay>` element from `decoder`
    /// (`AddrSpaceManager::decodeSpace` plus the per-class `decode`).
    ///
    /// `lookup` resolves a space *name* to an already registered space; it is used for the
    /// `contain` attribute of a `<space_base>` and the `base` attribute of a `<space_overlay>`,
    /// which this port reads as space names (the sleigh space table is decoded before any
    /// factory of marshal spaces exists).
    pub(super) fn decode_definition(
        decoder: &dyn Decoder,
        lookup: &dyn Fn(&str) -> Option<AddrSpace>,
    ) -> CoreResult<AddrSpace> {
        let elem = decoder.peek_element()?;
        if elem == ELEM_SPACE_BASE.id {
            let mut s = AddrSpace::partial(SpaceKind::SpaceBase {
                contain: SpaceId::INVALID,
                base_register: None,
                stack_grows_negative: true,
            });
            s.flags |= fl::PROGRAM_SPECIFIC | fl::ALLOWS_WRAPPED_RANGE;
            let id = decoder.open_element_with_id(ELEM_SPACE_BASE)?;
            s.decode_basic_attributes(decoder)?;
            let contain_name = decoder.read_string_with_id(ATTRIB_CONTAIN)?;
            decoder.close_element(id)?;
            let contain = lookup(&contain_name).ok_or_else(|| {
                CoreError::low(format!("Unknown containing space: {contain_name}"))
            })?;
            if let SpaceKind::SpaceBase { contain: c, .. } = &mut s.kind {
                *c = contain.index;
            }
            Ok(s)
        } else if elem == ELEM_SPACE_OVERLAY.id {
            let mut s = AddrSpace::partial(SpaceKind::Overlay {
                base: SpaceId::INVALID,
            });
            let id = decoder.open_element_with_id(ELEM_SPACE_OVERLAY)?;
            let name = decoder.read_string_with_id(ATTRIB_NAME)?;
            let index = decoder.read_signed_integer_with_id(ATTRIB_INDEX)?;
            let base_name = decoder.read_string_with_id(ATTRIB_BASE)?;
            decoder.close_element(id)?;
            if !(0..=SpaceId::MAX_INDEX as i64).contains(&index) {
                return Err(CoreError::low(format!("Address space index out of range: {index}")));
            }
            let base = lookup(&base_name)
                .ok_or_else(|| CoreError::low(format!("Unknown overlay base space: {base_name}")))?;
            if let SpaceKind::Overlay { base: b } = &mut s.kind {
                *b = base.index;
            }
            s.finish_overlay(&name, SpaceId(index as u8), &base);
            Ok(s)
        } else {
            let mut s = if elem == ELEM_SPACE_UNIQUE.id {
                let mut s = AddrSpace::partial(SpaceKind::Unique);
                s.flags |= fl::HAS_PHYSICAL;
                s
            } else if elem == ELEM_SPACE_OTHER.id {
                let mut s = AddrSpace::partial(SpaceKind::Other);
                s.flags &= !(fl::HERITAGED | fl::DOES_DEADCODE);
                s.flags |= fl::IS_OTHERSPACE;
                s
            } else if elem == ELEM_SPACE.id {
                AddrSpace::partial(SpaceKind::Processor)
            } else {
                return Err(CoreError::low("Invalid address space element"));
            };
            let id = decoder.open_element()?;
            s.decode_basic_attributes(decoder)?;
            decoder.close_element(id)?;
            Ok(s)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn space_id_ordering_matches_address_lt() {
        assert!(SpaceId::INVALID < SpaceId(0));
        assert!(SpaceId(0) < SpaceId(1));
        assert!(SpaceId(253) < SpaceId::MAXIMAL);
        assert!(SpaceId::INVALID < SpaceId::MAXIMAL);
        let mut v = vec![SpaceId::MAXIMAL, SpaceId(3), SpaceId::INVALID, SpaceId(0)];
        v.sort();
        assert_eq!(v, vec![SpaceId::INVALID, SpaceId(0), SpaceId(3), SpaceId::MAXIMAL]);
    }

    #[test]
    fn a_constructed_space_is_flagged_by_its_delay_and_a_decoded_one_is_not() {
        let any = fl::ADDRESSABLE_ALL | fl::ADDRESSABLE_NONE;
        let ram = AddrSpace::processor("ram", false, 4, 1, SpaceId(2), 0, 1, 1);
        assert_eq!(ram.flags() & any, fl::ADDRESSABLE_ALL);
        assert!(!ram.no_high_ptr_possible());
        let reg = AddrSpace::processor("register", false, 4, 1, SpaceId(3), 0, 0, 0);
        assert_eq!(reg.flags() & any, fl::ADDRESSABLE_NONE);
        assert!(reg.no_high_ptr_possible());
        assert!(AddrSpace::unique(SpaceId(4), false, 0).no_high_ptr_possible());
        // the partial constructor that a `decode` fills in leaves the question to `<nohighptr>`
        assert_eq!(AddrSpace::partial(SpaceKind::Processor).flags() & any, 0);
    }

    #[test]
    fn highest_and_pointer_bounds() {
        let ram = AddrSpace::processor("ram", false, 4, 1, SpaceId(2), fl::HAS_PHYSICAL, 1, 1);
        assert_eq!(ram.highest(), 0xffff_ffff);
        assert_eq!(ram.pointer_lower_bound(), 0x1000);
        assert_eq!(ram.pointer_upper_bound(), 0xffff_efff);
        let small = AddrSpace::processor("io", false, 2, 1, SpaceId(3), 0, 0, 0);
        assert_eq!(small.highest(), 0xffff);
        assert_eq!(small.pointer_lower_bound(), 0x100);
        let words = AddrSpace::processor("code", false, 2, 2, SpaceId(4), 0, 0, 0);
        // highest = 0xffff * 2 + 1
        assert_eq!(words.highest(), 0x1_ffff);
        let wide = AddrSpace::processor("wide", false, 8, 1, SpaceId(5), 0, 0, 0);
        assert_eq!(wide.highest(), u64::MAX);
    }

    #[test]
    fn wrap_offset_matches_cxx() {
        let ram = AddrSpace::processor("ram", false, 4, 1, SpaceId(2), 0, 0, 0);
        assert_eq!(ram.wrap_offset(0x1234), 0x1234);
        assert_eq!(ram.wrap_offset(0xffff_ffff), 0xffff_ffff);
        assert_eq!(ram.wrap_offset(0x1_0000_0000), 0);
        assert_eq!(ram.wrap_offset(0x1_0000_0010), 0x10);
        // A negative 64-bit value (a small subtraction that underflowed) wraps up from the top.
        assert_eq!(ram.wrap_offset((-1i64) as u64), 0xffff_ffff);
        assert_eq!(ram.wrap_offset((-0x10i64) as u64), 0xffff_fff0);
        let wide = AddrSpace::processor("wide", false, 8, 1, SpaceId(5), 0, 0, 0);
        assert_eq!(wide.wrap_offset(u64::MAX), u64::MAX);
    }

    #[test]
    fn special_space_flags_and_types() {
        let c = AddrSpace::constant();
        assert_eq!(c.space_type(), SpaceType::Constant);
        assert_eq!(c.name(), "const");
        assert_eq!(c.index(), SpaceId::CONSTANT);
        assert!(!c.is_heritaged() && !c.does_deadcode());
        assert_eq!(c.is_big_endian(), cfg!(target_endian = "big"));

        let o = AddrSpace::other();
        assert!(o.is_other_space());
        assert!(!o.is_heritaged() && !o.does_deadcode());
        assert_eq!(o.index(), SpaceId::OTHER);
        assert_eq!(o.space_type(), SpaceType::Processor);

        let u = AddrSpace::unique(SpaceId(2), true, 0);
        assert_eq!(u.space_type(), SpaceType::Internal);
        assert!(u.has_physical() && u.is_big_endian() && u.is_heritaged());
        assert_eq!(u.addr_size(), 4);

        let j = AddrSpace::join(SpaceId(7), false);
        assert_eq!(j.space_type(), SpaceType::Join);
        assert!(!j.is_heritaged() && j.does_deadcode());

        let f = AddrSpace::fspec(SpaceId(5));
        let i = AddrSpace::iop(SpaceId(6));
        for s in [&f, &i] {
            assert!(!s.is_heritaged() && !s.does_deadcode());
            assert_eq!(s.delay(), 1);
            assert_eq!(s.deadcode_delay(), 1);
            assert_eq!(s.addr_size(), 8);
        }
        assert_eq!(f.space_type(), SpaceType::Fspec);
        assert_eq!(i.space_type(), SpaceType::Iop);
    }

    #[test]
    fn overlay_inherits_from_base() {
        let ram = AddrSpace::processor("ram", true, 4, 2, SpaceId(2), fl::HAS_PHYSICAL, 3, 4);
        let ov = AddrSpace::overlay("ov", SpaceId(9), &ram);
        assert!(ov.is_overlay());
        assert_eq!(ov.contain(), Some(SpaceId(2)));
        assert_eq!(ov.addr_size(), 4);
        assert_eq!(ov.word_size(), 2);
        assert_eq!(ov.delay(), 3);
        assert_eq!(ov.deadcode_delay(), 4);
        assert!(ov.is_big_endian() && ov.has_physical());
        assert_eq!(ov.highest(), ram.highest());
    }

    #[test]
    fn print_raw_local_formats() {
        let ram = AddrSpace::processor("ram", false, 4, 1, SpaceId(2), 0, 0, 0);
        let mut s = String::new();
        ram.print_raw_local(&mut s, 0x1234).unwrap();
        assert_eq!(s, "0x00001234");
        let wide = AddrSpace::processor("wide", false, 8, 1, SpaceId(5), 0, 0, 0);
        s.clear();
        wide.print_raw_local(&mut s, 0x1234).unwrap();
        assert_eq!(s, "0x00001234"); // high bits zero -> 4 bytes
        s.clear();
        wide.print_raw_local(&mut s, 0x1_0000_1234).unwrap();
        assert_eq!(s, "0x000100001234"); // high bits in 32..48 -> 6 bytes
        s.clear();
        wide.print_raw_local(&mut s, 0x1_0000_0000_1234).unwrap();
        assert_eq!(s, "0x0001000000001234"); // full 8 bytes
        let words = AddrSpace::processor("code", false, 2, 2, SpaceId(4), 0, 0, 0);
        s.clear();
        words.print_raw_local(&mut s, 0x21).unwrap();
        assert_eq!(s, "0x0010+1");
        s.clear();
        AddrSpace::constant().print_raw_local(&mut s, 0x20).unwrap();
        assert_eq!(s, "0x20");
    }

    #[test]
    fn unit_conversions() {
        assert_eq!(AddrSpace::address_to_byte(0x10, 4), 0x40);
        assert_eq!(AddrSpace::byte_to_address(0x41, 4), 0x10);
        assert_eq!(AddrSpace::address_to_byte_int(-3, 2), -6);
        assert_eq!(AddrSpace::byte_to_address_int(-6, 2), -3);
    }

    #[test]
    fn spacebase_accessors_error_without_register() {
        let ram = AddrSpace::processor("ram", false, 4, 1, SpaceId(2), 0, 0, 0);
        let stack = AddrSpace::space_base("stack", SpaceId(3), 4, &ram, 0, true, false);
        assert!(stack.is_formal_stack_space() && stack.allows_wrapped_range());
        assert_eq!(stack.num_spacebase(), 0);
        assert!(stack.spacebase(0).is_err());
        assert!(stack.spacebase_full(0).is_err());
        assert!(ram.spacebase(0).is_err());
        assert!(stack.stack_grows_negative());
        assert_eq!(stack.contain(), Some(SpaceId(2)));
        assert_eq!(stack.word_size(), 1);
    }
}
