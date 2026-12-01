//! `ParamEntry` and the interval map over entries (`ParamEntryRange`, `ParamEntryResolver`).

use crate::decompiler::core::address::{Address, VarnodeData};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::space::{SpaceId, SpaceType};
use crate::decompiler::core::space_manager::{AddrSpaceManager, JoinRecord, RegisterLookup};
use crate::decompiler::core::types::TypeClass;
use crate::decompiler::opcodes::op_code::OpCode;
use crate::program::model::pcode::decoder::Decoder;
use crate::program::model::pcode::ids::{
    ATTRIB_ALIGN, ATTRIB_EXTENSION, ATTRIB_MAXSIZE, ATTRIB_METATYPE, ATTRIB_MINSIZE, ATTRIB_SIZE,
    ATTRIB_STORAGE, ELEM_PENTRY,
};

/// How a range relates to the entries of a parameter list (`ParamEntry::no_containment` ...).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Containment {
    /// Range neither contains nor is contained by a [`ParamEntry`].
    None,
    /// A [`ParamEntry`] contains the range, but the range does not cover the least significant bytes.
    ContainsUnjustified,
    /// A [`ParamEntry`] contains the range, which covers the least significant bytes.
    ContainsJustified,
    /// A [`ParamEntry`] is contained by the range.
    ContainedBy,
}

/// Flags of a [`ParamEntry`] (the C++ anonymous enumeration).
pub mod entry_flags {
    /// Big endian values are left justified within their slot.
    pub const FORCE_LEFT_JUSTIFY: u32 = 1;
    /// Slots (for *non-exclusion* entries) are allocated in reverse order.
    pub const REVERSE_STACK: u32 = 2;
    /// Assume values below the max size are zero extended into this container.
    pub const SMALLSIZE_ZEXT: u32 = 4;
    /// Assume values below the max size are sign extended into this container.
    pub const SMALLSIZE_SEXT: u32 = 8;
    /// Assume values below the max size are sign OR zero extended based on integer type.
    pub const SMALLSIZE_INTTYPE: u32 = 0x20;
    /// Assume values smaller than the max size are floating-point extended to full size.
    pub const SMALLSIZE_FLOATEXT: u32 = 0x40;
    /// Perform extra checks during parameter recovery on the most significant portion of the double.
    pub const EXTRACHECK_HIGH: u32 = 0x80;
    /// Perform extra checks during parameter recovery on the least significant portion of the double.
    pub const EXTRACHECK_LOW: u32 = 0x100;
    /// This entry is grouped with other entries.
    pub const IS_GROUPED: u32 = 0x200;
    /// Overlaps an earlier entry (and doesn't consume additional resource slots).
    pub const OVERLAPPING: u32 = 0x400;
    /// Entry is first in its storage class.
    pub const FIRST_STORAGE: u32 = 0x800;
}

use entry_flags as fl;

/// The result of [`ParamEntry::slot_address`]: a storage address, or a request to widen it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotAddress {
    /// Not enough room, or the size is too small: an invalid address (`Address()`).
    Invalid,
    /// The address of the new parameter.
    Plain(Address),
    /// A small floating-point value held in a bigger register. `real` and `real_size` describe
    /// the register; the logical address is a *join* address built from it
    /// (`constructFloatExtensionAddress`), which needs a mutable space manager.
    FloatExtension {
        /// Address of the whole register.
        real: Address,
        /// Size of the whole register.
        real_size: i32,
    },
}

/// A contiguous range of memory that can be used to pass parameters.
///
/// This range can be used to pass a single parameter ([`is_exclusion`](Self::is_exclusion)),
/// which models a parameter passed in a register: the logical value does not have to fill the
/// range; its size ranges from [`min_size`](Self::min_size) to [`size`](Self::size).
/// Alternatively the range is a resource for several parameters allocated sequentially from the
/// front, each consuming a multiple of the *alignment*.
///
/// An entry is associated with a class of data-types ([`TypeClass`]).
#[derive(Clone, Debug)]
pub struct ParamEntry {
    flags: u32,
    type_class: TypeClass,
    group_set: Vec<i32>,
    space: SpaceId,
    big_endian: bool,
    space_type: SpaceType,
    addressbase: u64,
    size: i32,
    minsize: i32,
    alignment: i32,
    numslots: i32,
    join: Option<JoinRecord>,
}

impl ParamEntry {
    /// The entry's group, the lowest of its groups (`getGroup`).
    pub fn group(&self) -> i32 {
        self.group_set[0]
    }

    /// All groups this entry overlaps, sorted (`getAllGroups`).
    pub fn all_groups(&self) -> &[i32] {
        &self.group_set
    }

    /// `true` if `self` and `op2` occupy any of the same groups (`groupOverlap`).
    pub fn group_overlap(&self, op2: &ParamEntry) -> bool {
        let mut i = 0;
        let mut j = 0;
        let mut val_this = self.group_set[i];
        let mut val_other = op2.group_set[j];
        while val_this != val_other {
            if val_this < val_other {
                i += 1;
                if i >= self.group_set.len() {
                    return false;
                }
                val_this = self.group_set[i];
            } else {
                j += 1;
                if j >= op2.group_set.len() {
                    return false;
                }
                val_other = op2.group_set[j];
            }
        }
        true
    }

    /// The size of the memory range in bytes (`getSize`).
    pub fn size(&self) -> i32 {
        self.size
    }

    /// The minimum size of a logical value contained in `self` (`getMinSize`).
    pub fn min_size(&self) -> i32 {
        self.minsize
    }

    /// The alignment of `self` (`getAlign`); 0 for an exclusion entry.
    pub fn align(&self) -> i32 {
        self.alignment
    }

    /// The record describing the joined pieces, if this is a logical value built from several
    /// pieces (`getJoinRecord`).
    pub fn join_record(&self) -> Option<&JoinRecord> {
        self.join.as_ref()
    }

    /// The data-type storage class this entry must match (`getType`).
    pub fn type_class(&self) -> TypeClass {
        self.type_class
    }

    /// `true` if `self` holds a single parameter exclusively (`isExclusion`).
    pub fn is_exclusion(&self) -> bool {
        self.alignment == 0
    }

    /// `true` if parameters are allocated in reverse order (`isReverseStack`).
    pub fn is_reverse_stack(&self) -> bool {
        self.flags & fl::REVERSE_STACK != 0
    }

    /// `true` if `self` is grouped with other entries (`isGrouped`).
    pub fn is_grouped(&self) -> bool {
        self.flags & fl::IS_GROUPED != 0
    }

    /// `true` if `self` overlaps another entry (`isOverlap`).
    pub fn is_overlap(&self) -> bool {
        self.flags & fl::OVERLAPPING != 0
    }

    /// `true` if `self` is the first entry in its storage class (`isFirstInClass`).
    pub fn is_first_in_class(&self) -> bool {
        self.flags & fl::FIRST_STORAGE != 0
    }

    /// `true` if there is a high overlap (`isParamCheckHigh`).
    pub fn is_param_check_high(&self) -> bool {
        self.flags & fl::EXTRACHECK_HIGH != 0
    }

    /// `true` if there is a low overlap (`isParamCheckLow`).
    pub fn is_param_check_low(&self) -> bool {
        self.flags & fl::EXTRACHECK_LOW != 0
    }

    /// The address space containing the range (`getSpace`). For a join entry this is the join space.
    pub fn space(&self) -> SpaceId {
        self.space
    }

    /// The starting offset of the range (`getBase`).
    pub fn base(&self) -> u64 {
        self.addressbase
    }

    /// `true` if the entry lives in a spacebase (stack-like) space.
    pub fn is_spacebase(&self) -> bool {
        self.space_type == SpaceType::SpaceBase
    }

    /// `true` if the entry is a join of several pieces.
    pub fn is_join(&self) -> bool {
        self.space_type == SpaceType::Join
    }

    /// `true` if the entry's space is big endian.
    pub fn is_big_endian(&self) -> bool {
        self.big_endian
    }

    /// The type of space of the entry.
    pub fn space_type(&self) -> SpaceType {
        self.space_type
    }

    fn is_left_justified(&self) -> bool {
        (self.flags & fl::FORCE_LEFT_JUSTIFY) != 0 || !self.big_endian
    }

    /// Does `self` subsume the definition of `op2` (`subsumesDefinition`)? The memory range of
    /// `op2` must lie inside `self` and the properties be compatible.
    pub fn subsumes_definition(&self, op2: &ParamEntry) -> bool {
        if self.type_class != TypeClass::General && op2.type_class != self.type_class {
            return false;
        }
        if self.space != op2.space {
            return false;
        }
        if op2.addressbase < self.addressbase {
            return false;
        }
        if op2.addressbase.wrapping_add(op2.size as i64 as u64).wrapping_sub(1)
            > self.addressbase.wrapping_add(self.size as i64 as u64).wrapping_sub(1)
        {
            return false;
        }
        if self.alignment != op2.alignment {
            return false;
        }
        true
    }

    /// Is the whole entry contained by the range `(addr, sz)` (`containedBy`)? A join entry is
    /// assumed never to be contained by one contiguous range.
    pub fn contained_by(&self, addr: &Address, sz: i32) -> bool {
        if self.space != addr.space {
            return false;
        }
        if self.addressbase < addr.offset {
            return false;
        }
        let entryoff = self.addressbase.wrapping_add(self.size as i64 as u64).wrapping_sub(1);
        let rangeoff = addr.offset.wrapping_add(sz as i64 as u64).wrapping_sub(1);
        entryoff <= rangeoff
    }

    /// Does `self` intersect the range `(addr, sz)` in some way (`intersects`)? A join entry
    /// tests each piece.
    pub fn intersects(&self, addr: &Address, sz: i32) -> bool {
        let rangeend;
        if let Some(join) = &self.join {
            rangeend = addr.offset.wrapping_add(sz as i64 as u64).wrapping_sub(1);
            for vdata in join.pieces() {
                if addr.space != vdata.space {
                    continue;
                }
                let vdataend = vdata.offset.wrapping_add(vdata.size as u64).wrapping_sub(1);
                if addr.offset < vdata.offset && rangeend < vdataend {
                    continue;
                }
                if addr.offset > vdata.offset && rangeend > vdataend {
                    continue;
                }
                return true;
            }
        }
        if self.space != addr.space {
            return false;
        }
        let rangeend = addr.offset.wrapping_add(sz as i64 as u64).wrapping_sub(1);
        let thisend = self.addressbase.wrapping_add(self.size as i64 as u64).wrapping_sub(1);
        if addr.offset < self.addressbase && rangeend < thisend {
            return false;
        }
        if addr.offset > self.addressbase && rangeend > thisend {
            return false;
        }
        true
    }

    /// Endian aware containment of `(addr, sz)` in `self` (`justifiedContain`): 0 if the least
    /// significant bytes line up, 1 for the second least significant, and so on; -1 if the range
    /// is not contained.
    pub fn justified_contain(&self, spaces: &AddrSpaceManager, addr: &Address, sz: i32) -> i32 {
        if let Some(join) = &self.join {
            let mut res = 0;
            for vdata in join.pieces().iter().rev() {
                // Move from least significant to most
                match vdata.addr().justified_contain(spaces, vdata.size as i32, addr, sz, false) {
                    None => res += vdata.size as i32, // We skipped this many less significant bytes
                    Some(cur) => return res + cur,
                }
            }
            return -1; // Not contained at all
        }
        if self.alignment == 0 {
            // Ordinary endian containment
            let entry = Address::new(self.space, self.addressbase);
            return entry
                .justified_contain(spaces, self.size, addr, sz, (self.flags & fl::FORCE_LEFT_JUSTIFY) != 0)
                .unwrap_or(-1);
        }
        if self.space != addr.space {
            return -1;
        }
        let mut startaddr = addr.offset;
        if startaddr < self.addressbase {
            return -1;
        }
        let mut endaddr = startaddr.wrapping_add(sz as i64 as u64).wrapping_sub(1);
        if endaddr < startaddr {
            return -1; // Don't allow wrap around
        }
        if endaddr > self.addressbase.wrapping_add(self.size as i64 as u64).wrapping_sub(1) {
            return -1;
        }
        startaddr -= self.addressbase;
        endaddr -= self.addressbase;
        if !self.is_left_justified() {
            // For right justified (big endian), endaddr must be aligned
            let res = (endaddr.wrapping_add(1) % self.alignment as u64) as i32;
            if res == 0 {
                return 0;
            }
            return self.alignment - res;
        }
        (startaddr % self.alignment as u64) as i32
    }

    /// The parameter container of `(addr, sz)` (`getContainer`): the range that would hold the
    /// given range, or `None` if the range is not contained at all. An exclusion entry is its own
    /// container; otherwise the container depends on the alignment.
    pub fn container(&self, spaces: &AddrSpaceManager, addr: &Address, sz: i32) -> Option<VarnodeData> {
        let endaddr = addr.add(spaces, (sz - 1) as i64);
        if let Some(join) = &self.join {
            for vdata in join.pieces().iter().rev() {
                // Move from least significant to most
                if addr.overlap(spaces, 0, &vdata.addr(), vdata.size as i32).is_some()
                    && endaddr.overlap(spaces, 0, &vdata.addr(), vdata.size as i32).is_some()
                {
                    return Some(*vdata);
                }
            }
            return None; // Not contained at all
        }
        let entry = Address::new(self.space, self.addressbase);
        addr.overlap(spaces, 0, &entry, self.size)?;
        endaddr.overlap(spaces, 0, &entry, self.size)?;
        if self.alignment == 0 {
            // Ordinary endian containment
            return Some(VarnodeData::new(self.space, self.addressbase, self.size as u32));
        }
        let al = addr.offset.wrapping_sub(self.addressbase) % self.alignment as u64;
        let offset = addr.offset.wrapping_sub(al);
        let mut size = (endaddr.offset.wrapping_sub(offset) as i64 as i32).wrapping_add(1);
        let al2 = size % self.alignment;
        if al2 != 0 {
            size += self.alignment - al2; // Bump up size to nearest alignment
        }
        Some(VarnodeData::new(self.space, offset, size as u32))
    }

    /// Does `self`, as one or more memory ranges, contain the other entry's range (`contains`)?
    /// A join entry cannot be contained by another entry, but it can contain an entry in one of
    /// its pieces.
    pub fn contains(&self, op2: &ParamEntry) -> bool {
        if op2.join.is_some() {
            return false; // Assume a join entry cannot be contained
        }
        match &self.join {
            None => op2.contained_by(&Address::new(self.space, self.addressbase), self.size),
            Some(join) => join.pieces().iter().any(|vdata| op2.contained_by(&vdata.addr(), vdata.size as i32)),
        }
    }

    /// The kind of *extension* to expect for the logical value `(addr, sz)` (`assumedExtension`):
    /// [`OpCode::CpuiCopy`] if no extension is assumed, [`OpCode::CpuiIntSext`],
    /// [`OpCode::CpuiIntZext`], or [`OpCode::CpuiPiece`] (an integer extension chosen by the
    /// type of the parameter). With an extension, the container being extended is also returned.
    pub fn assumed_extension(
        &self,
        spaces: &AddrSpaceManager,
        addr: &Address,
        sz: i32,
    ) -> (OpCode, Option<VarnodeData>) {
        let no_ext = (OpCode::CpuiCopy, None);
        if (self.flags & (fl::SMALLSIZE_ZEXT | fl::SMALLSIZE_SEXT | fl::SMALLSIZE_INTTYPE)) == 0 {
            return no_ext;
        }
        if self.alignment != 0 {
            if sz >= self.alignment {
                return no_ext;
            }
        } else if sz >= self.size {
            return no_ext;
        }
        if self.join.is_some() {
            return no_ext;
        }
        if self.justified_contain(spaces, addr, sz) != 0 {
            return no_ext; // (addr,sz) is not justified properly to allow an extension
        }
        let res = if self.alignment == 0 {
            // If exclusion, take up the whole entry
            VarnodeData::new(self.space, self.addressbase, self.size as u32)
        } else {
            // Otherwise take up whole alignment
            let align_adjust = addr.offset.wrapping_sub(self.addressbase) % self.alignment as u64;
            VarnodeData::new(self.space, addr.offset.wrapping_sub(align_adjust), self.alignment as u32)
        };
        let op = if (self.flags & fl::SMALLSIZE_ZEXT) != 0 {
            OpCode::CpuiIntZext
        } else if (self.flags & fl::SMALLSIZE_INTTYPE) != 0 {
            OpCode::CpuiPiece
        } else {
            OpCode::CpuiIntSext
        };
        (op, Some(res))
    }

    /// The *slot* occupied by the address `addr`, after skipping ahead `skip` bytes (`getSlot`).
    ///
    /// For *non-exclusive* entries the range is divided into slots, each a full alignment. The
    /// address must already have been checked for containment.
    pub fn slot(&self, addr: &Address, skip: i32) -> i32 {
        let mut res = self.group_set[0];
        if self.alignment != 0 {
            let diff = addr.offset.wrapping_add(skip as i64 as u64).wrapping_sub(self.addressbase);
            let baseslot = (diff as i64 as i32) / self.alignment; // C++: (int4)diff / alignment
            if self.is_reverse_stack() {
                res += (self.numslots - 1) - baseslot;
            } else {
                res += baseslot;
            }
        } else if skip != 0 {
            res = *self.group_set.last().expect("a group set is never empty");
        }
        res
    }

    /// The storage address assigned when allocating a parameter of size `sz` after `*slotnum`
    /// slots have been used, justified as the entry's endianness dictates (`getAddrBySlot`, 3
    /// arguments). `slotnum` is advanced by the number of slots used.
    ///
    /// A small floating-point value in a bigger register comes back as
    /// [`SlotAddress::FloatExtension`]; use [`addr_by_slot`](Self::addr_by_slot) to resolve it.
    pub fn slot_address(
        &self,
        spaces: &AddrSpaceManager,
        slotnum: &mut i32,
        sz: i32,
        type_align: i32,
    ) -> SlotAddress {
        self.slot_address_justified(spaces, slotnum, sz, type_align, !self.is_left_justified())
    }

    /// As [`slot_address`](Self::slot_address) with `justify_right` given (`getAddrBySlot`, 4
    /// arguments): `true` if initial bytes are padding for odd data-type sizes.
    pub fn slot_address_justified(
        &self,
        spaces: &AddrSpaceManager,
        slotnum: &mut i32,
        sz: i32,
        type_align: i32,
        justify_right: bool,
    ) -> SlotAddress {
        if sz < self.minsize {
            return SlotAddress::Invalid;
        }
        let spaceused;
        let mut res;
        if self.alignment == 0 {
            // If not an aligned entry (allowing multiple slots)
            if *slotnum != 0 {
                return SlotAddress::Invalid; // Can only allocate slot 0
            }
            if sz > self.size {
                return SlotAddress::Invalid; // Check on maximum size
            }
            res = Address::new(self.space, self.addressbase); // Get base address of the slot
            spaceused = self.size;
            if (self.flags & fl::SMALLSIZE_FLOATEXT) != 0 && sz != self.size {
                // Do we have an implied floating-point extension
                return SlotAddress::FloatExtension { real: res, real_size: self.size };
            }
        } else {
            if type_align > self.alignment {
                let tmp = (*slotnum * self.alignment) % type_align;
                if tmp != 0 {
                    *slotnum += (type_align - tmp) / self.alignment; // Waste slots to achieve typeAlign
                }
            }
            let mut slotsused = sz / self.alignment; // How many slots does a -sz- byte object need
            if (sz % self.alignment) != 0 {
                slotsused += 1;
            }
            if *slotnum + slotsused > self.numslots {
                // Check if there are enough slots left
                return SlotAddress::Invalid;
            }
            spaceused = slotsused * self.alignment;
            let index = if self.is_reverse_stack() {
                self.numslots - *slotnum - slotsused
            } else {
                *slotnum
            };
            res = Address::new(
                self.space,
                self.addressbase.wrapping_add((index as i64).wrapping_mul(self.alignment as i64) as u64),
            );
            *slotnum += slotsused; // Inform caller of number of slots used
        }
        if justify_right {
            // Adjust for right justified (big endian)
            res = res.add(spaces, (spaceused - sz) as i64);
        }
        SlotAddress::Plain(res)
    }

    /// As [`slot_address_justified`](Self::slot_address_justified), but resolve a floating-point
    /// extension into a join address. Returns `None` for the invalid address (`getAddrBySlot`).
    ///
    /// # Errors
    /// Fails if the join record for a floating-point extension cannot be created.
    pub fn addr_by_slot_justified(
        &self,
        spaces: &mut AddrSpaceManager,
        slotnum: &mut i32,
        sz: i32,
        type_align: i32,
        justify_right: bool,
    ) -> CoreResult<Option<Address>> {
        match self.slot_address_justified(spaces, slotnum, sz, type_align, justify_right) {
            SlotAddress::Invalid => Ok(None),
            SlotAddress::Plain(a) => Ok(Some(a)),
            SlotAddress::FloatExtension { real, real_size } => {
                Ok(Some(spaces.construct_float_extension_address(&real, real_size, sz)?))
            }
        }
    }

    /// `getAddrBySlot` with the endian-default justification (see [`slot_address`](Self::slot_address)).
    ///
    /// # Errors
    /// As [`addr_by_slot_justified`](Self::addr_by_slot_justified).
    pub fn addr_by_slot(
        &self,
        spaces: &mut AddrSpaceManager,
        slotnum: &mut i32,
        sz: i32,
        type_align: i32,
    ) -> CoreResult<Option<Address>> {
        let right = !self.is_left_justified();
        self.addr_by_slot_justified(spaces, slotnum, sz, type_align, right)
    }

    /// Decode a `<pentry>` element (`decode`).
    ///
    /// * `group` is the group id the entry is assigned unless it overlaps earlier entries
    /// * `normalstack` is `true` if the parameters are allocated from the front of the range
    /// * `grouped` is `true` if the entry will be grouped with other entries
    /// * `cur_list` is the entries defined up to this point
    ///
    /// # Errors
    /// Fails on a malformed element, or an entry that is not fully specified, or that overlaps
    /// earlier entries illegally.
    pub fn decode(
        decoder: &dyn Decoder,
        group: i32,
        normalstack: bool,
        grouped: bool,
        cur_list: &[ParamEntry],
        spaces: &mut AddrSpaceManager,
        regs: &dyn RegisterLookup,
    ) -> CoreResult<ParamEntry> {
        let mut flags = 0u32;
        let mut type_class = TypeClass::General;
        let mut size = -1i32;
        let mut minsize = -1i32;
        let mut alignment = 0i32;
        let mut numslots = 1i32;

        let elem = decoder.open_element_with_id(ELEM_PENTRY)?;
        loop {
            let attrib = decoder.get_next_attribute_id()?;
            if attrib == 0 {
                break;
            }
            if attrib == ATTRIB_MINSIZE.id {
                minsize = decoder.read_signed_integer()? as i32;
            } else if attrib == ATTRIB_SIZE.id || attrib == ATTRIB_ALIGN.id {
                // "size" is the old style attribute, "align" the new style
                alignment = decoder.read_signed_integer()? as i32;
            } else if attrib == ATTRIB_MAXSIZE.id {
                size = decoder.read_signed_integer()? as i32;
            } else if attrib == ATTRIB_STORAGE.id || attrib == ATTRIB_METATYPE.id {
                type_class = TypeClass::from_name(&decoder.read_string()?)?;
            } else if attrib == ATTRIB_EXTENSION.id {
                flags &= !(fl::SMALLSIZE_ZEXT | fl::SMALLSIZE_SEXT | fl::SMALLSIZE_INTTYPE);
                let ext = decoder.read_string()?;
                match ext.as_str() {
                    "sign" => flags |= fl::SMALLSIZE_SEXT,
                    "zero" => flags |= fl::SMALLSIZE_ZEXT,
                    "inttype" => flags |= fl::SMALLSIZE_INTTYPE,
                    "float" => flags |= fl::SMALLSIZE_FLOATEXT,
                    "none" => {}
                    _ => return Err(CoreError::low("Bad extension attribute")),
                }
            } else {
                return Err(CoreError::low("Unknown <pentry> attribute"));
            }
        }
        if size == -1 || minsize == -1 {
            return Err(CoreError::low("ParamEntry not fully specified"));
        }
        if alignment == size {
            alignment = 0;
        }
        let addr = Address::decode(decoder, spaces, regs)?;
        decoder.close_element(elem)?;
        let space = addr.space;
        let addressbase = addr.offset;
        if space == SpaceId::INVALID {
            return Err(CoreError::low("<pentry> has no storage location"));
        }
        if alignment != 0 {
            numslots = size / alignment;
        }
        let spc = spaces.space(space);
        let big_endian = spc.is_big_endian();
        let space_type = spc.space_type();
        if spc.is_reverse_justified() {
            if big_endian {
                flags |= fl::FORCE_LEFT_JUSTIFY;
            } else {
                return Err(CoreError::low("No support for right justification in little endian encoding"));
            }
        }
        if !normalstack {
            flags |= fl::REVERSE_STACK;
            if alignment != 0 && (size % alignment) != 0 {
                return Err(CoreError::low("For positive stack growth, <pentry> size must match alignment"));
            }
        }
        if grouped {
            flags |= fl::IS_GROUPED;
        }
        let mut entry = ParamEntry {
            flags,
            type_class,
            group_set: vec![group],
            space,
            big_endian,
            space_type,
            addressbase,
            size,
            minsize,
            alignment,
            numslots,
            join: None,
        };
        entry.resolve_first(cur_list);
        entry.resolve_join(cur_list, spaces)?;
        entry.resolve_overlap(cur_list)?;
        Ok(entry)
    }

    /// Find the entry whose storage is exactly `vn`, searching the list backward
    /// (`findEntryByStorage`).
    fn find_entry_by_storage<'a>(entry_list: &'a [ParamEntry], vn: &VarnodeData) -> Option<&'a ParamEntry> {
        entry_list
            .iter()
            .rev()
            .find(|e| e.space == vn.space && e.addressbase == vn.offset && e.size == vn.size as i32)
    }

    /// Mark if `self` is the first entry in its storage class (`resolveFirst`).
    fn resolve_first(&mut self, cur_list: &[ParamEntry]) {
        match cur_list.last() {
            None => self.flags |= fl::FIRST_STORAGE,
            Some(prev) => {
                if self.type_class != prev.type_class {
                    self.flags |= fl::FIRST_STORAGE;
                }
            }
        }
    }

    /// Make adjustments for a *join* entry: cache the join record and adjust the group set
    /// based on the entries being overlapped (`resolveJoin`).
    fn resolve_join(&mut self, cur_list: &[ParamEntry], spaces: &AddrSpaceManager) -> CoreResult<()> {
        if self.space_type != SpaceType::Join {
            self.join = None;
            return Ok(());
        }
        let join = spaces.find_join(self.addressbase)?.clone();
        self.group_set.clear();
        for (i, piece) in join.pieces().iter().enumerate() {
            if let Some(entry) = Self::find_entry_by_storage(cur_list, piece) {
                self.group_set.extend_from_slice(&entry.group_set);
                // For output <pentry>, if the most significant part overlaps with an earlier
                // <pentry> the least significant part is marked for extra checks, and vice versa.
                self.flags |= if i == 0 { fl::EXTRACHECK_LOW } else { fl::EXTRACHECK_HIGH };
            }
        }
        if self.group_set.is_empty() {
            return Err(CoreError::low("<pentry> join must overlap at least one previous entry"));
        }
        self.group_set.sort_unstable();
        self.flags |= fl::OVERLAPPING;
        self.join = Some(join);
        Ok(())
    }

    /// Search for overlaps of `self` with any previous entry; if one is found, verify the form is
    /// correct for the entries to share group slots and reassign the group (`resolveOverlap`).
    fn resolve_overlap(&mut self, cur_list: &[ParamEntry]) -> CoreResult<()> {
        if self.join.is_some() {
            return Ok(()); // Overlaps with join records dealt with in resolveJoin
        }
        let mut overlap_set: Vec<i32> = Vec::new();
        let addr = Address::new(self.space, self.addressbase);
        for entry in cur_list {
            if !entry.intersects(&addr, self.size) {
                continue;
            }
            if self.contains(entry) {
                // If this contains the intersecting entry
                if entry.is_overlap() {
                    continue; // Don't count resources (already counted overlapped entry)
                }
                overlap_set.extend_from_slice(&entry.group_set);
                // For output <pentry>, if the most significant part overlaps with an earlier
                // <pentry> the least significant part is marked for extra checks, and vice versa.
                if self.addressbase == entry.addressbase {
                    self.flags |= if self.big_endian { fl::EXTRACHECK_LOW } else { fl::EXTRACHECK_HIGH };
                } else {
                    self.flags |= if self.big_endian { fl::EXTRACHECK_HIGH } else { fl::EXTRACHECK_LOW };
                }
            } else {
                return Err(CoreError::low("Illegal overlap of <pentry> in compiler spec"));
            }
        }
        if overlap_set.is_empty() {
            return Ok(()); // No overlaps
        }
        overlap_set.sort_unstable();
        self.group_set = overlap_set;
        self.flags |= fl::OVERLAPPING;
        Ok(())
    }

    /// Entries within a group must be distinguishable by size or by type
    /// (`orderWithinGroup`).
    ///
    /// # Errors
    /// Fails if the entries cannot be told apart, or a general entry precedes a specific one.
    pub fn order_within_group(entry1: &ParamEntry, entry2: &ParamEntry) -> CoreResult<()> {
        if entry2.minsize > entry1.size || entry1.minsize > entry2.size {
            return Ok(());
        }
        if entry1.type_class != entry2.type_class {
            if entry1.type_class == TypeClass::General {
                return Err(CoreError::low("<pentry> tags with a specific type must come before the general type"));
            }
            return Ok(());
        }
        Err(CoreError::low("<pentry> tags within a group must be distinguished by size or type"))
    }
}

/// One record of the interval map over entries (`ParamEntryRange`): a range of offsets in one
/// space, the position of the entry within the whole list, and the entry (an index into the
/// list's entries).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParamEntryRange {
    /// Starting offset of the entry's range.
    pub first: u64,
    /// Ending offset of the entry's range.
    pub last: u64,
    /// Position of the entry within the entire prototype list.
    pub position: i32,
    /// Index of the entry in the owning list.
    pub entry: usize,
}

/// A map from offset to the entries covering it (`ParamEntryResolver`, a `rangemap`).
///
/// The C++ container splits the ranges into disjoint pieces and iterates pieces; every query
/// the parameter lists make only depends on which *records* intersect, so records are kept
/// whole and queries return them sorted the way iteration visits them: by position at a single
/// point (`find`), and by start then position over a span.
#[derive(Clone, Debug, Default)]
pub struct ParamEntryResolver {
    records: Vec<ParamEntryRange>,
}

impl ParamEntryResolver {
    /// Insert a record (`insert`).
    pub fn insert(&mut self, record: ParamEntryRange) {
        self.records.push(record);
    }

    /// The records whose range contains `point`, ordered by position (`find`).
    pub fn find(&self, point: u64) -> Vec<ParamEntryRange> {
        let mut res: Vec<ParamEntryRange> =
            self.records.iter().filter(|r| r.first <= point && point <= r.last).copied().collect();
        res.sort_by_key(|r| r.position);
        res
    }

    /// The records intersecting `[first, last]`, in the order a walk from `find_begin(first)` to
    /// `find_end(last)` first visits them: by start of range, then position.
    pub fn find_overlapping(&self, first: u64, last: u64) -> Vec<ParamEntryRange> {
        let mut res: Vec<ParamEntryRange> =
            self.records.iter().filter(|r| r.first <= last && first <= r.last).copied().collect();
        res.sort_by_key(|r| (r.first, r.position));
        res
    }
}
