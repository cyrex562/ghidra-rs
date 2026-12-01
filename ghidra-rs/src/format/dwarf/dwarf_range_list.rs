//! Port of `ghidra.app.util.bin.format.dwarf.DWARFRangeList`: a list of [`DWARFRange`]s, read from
//! a `.debug_ranges` (DWARF 2-4) or `.debug_rnglists` (DWARF 5) stream.

use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::bin::leb128_info::LEB128Info;
use crate::format::dwarf::attribs::dwarf_form::DWARFForm;
use crate::format::dwarf::dwarf_range::DWARFRange;
use crate::format::dwarf::dwarf_range_list_entry::DWARFRangeListEntry;
use crate::format::seam_stubs::DWARFCompilationUnit;

/// A list of [`DWARFRange`]s.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DWARFRangeList {
    ranges: Vec<DWARFRange>,
}

impl DWARFRangeList {
    /// `DWARFRangeList.EMTPY`.
    pub fn empty() -> DWARFRangeList {
        DWARFRangeList::default()
    }

    /// `DWARFRangeList(List<DWARFRange>)`.
    pub fn new(ranges: Vec<DWARFRange>) -> Self {
        DWARFRangeList { ranges }
    }

    /// `DWARFRangeList(DWARFRange)`: a list of the one range.
    pub fn from_range(range: DWARFRange) -> Self {
        DWARFRangeList { ranges: vec![range] }
    }

    /// Reads a v4 range list from the `.debug_ranges` stream.
    ///
    /// `reader` is positioned at the start of a range list; `cu` is the compilation unit that
    /// refers to it. Mirrors `readV4(BinaryReader, DWARFCompilationUnit)`.
    pub fn read_v4(reader: &mut BinaryReader, cu: &dyn DWARFCompilationUnit) -> io::Result<DWARFRangeList> {
        let pointer_size = cu.get_pointer_size();
        let mut ranges = Vec::new();
        let mut base_address = cu.get_pc_range().from();
        let max_addr_val: u64 = if pointer_size == 4 { 0xFFFF_FFFF } else { u64::MAX };

        while reader.has_next() {
            // Read the beginning and ending addresses
            let beginning = reader.read_next_unsigned_value(pointer_size as usize)?;
            let ending = reader.read_next_unsigned_value(pointer_size as usize)?; // dwarf end addrs are exclusive

            // End of the list
            if beginning == 0 && ending == 0 {
                break;
            }

            // Check to see if this is a base address entry
            if beginning == max_addr_val {
                base_address = ending;
                continue;
            }

            // Add the range to the list
            ranges.push(DWARFRange::new(
                base_address.wrapping_add(beginning),
                base_address.wrapping_add(ending),
            ));
        }
        Ok(DWARFRangeList::new(ranges))
    }

    /// Reads a v5 range list from the `.debug_rnglists` stream.
    ///
    /// `reader` is positioned at the start of a range list; `cu` is the compilation unit that
    /// refers to it. Mirrors `readV5(BinaryReader, DWARFCompilationUnit)`.
    pub fn read_v5(reader: &mut BinaryReader, cu: &dyn DWARFCompilationUnit) -> io::Result<DWARFRangeList> {
        let mut list = Vec::new();
        let die_container = cu.get_die_container().ok_or_else(|| {
            io::Error::new(io::ErrorKind::Unsupported, "DWARFCompilationUnit has no DIE container")
        })?;
        let mut base_addr = cu.get_pc_range().from();

        while reader.has_next() {
            let rle_id = reader.read_next_unsigned_byte()? as u64;
            let entry = DWARFRangeListEntry::find(rle_id).map_err(|id| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Unsupported DWARF Range List Entry type: {id}"),
                )
            })?;
            match entry {
                DWARFRangeListEntry::EndOfList => break,
                DWARFRangeListEntry::BaseAddressx => {
                    let addr_index = LEB128Info::unsigned(reader)?.as_u_int32()?;
                    base_addr = die_container.get_address(DWARFForm::DwFormAddrx, addr_index as i64, cu)? as u64;
                }
                DWARFRangeListEntry::StartxEndx => {
                    let start_index = LEB128Info::unsigned(reader)?.as_u_int32()?;
                    let end_index = LEB128Info::unsigned(reader)?.as_u_int32()?;
                    let start = die_container.get_address(DWARFForm::DwFormAddrx, start_index as i64, cu)? as u64;
                    let end = die_container.get_address(DWARFForm::DwFormAddrx, end_index as i64, cu)? as u64;
                    list.push(DWARFRange::new(start, end));
                }
                DWARFRangeListEntry::StartxLength => {
                    let start_index = LEB128Info::unsigned(reader)?.as_u_int32()?;
                    let len = LEB128Info::unsigned(reader)?.as_u_int32()?;
                    let start = die_container.get_address(DWARFForm::DwFormAddrx, start_index as i64, cu)? as u64;
                    list.push(DWARFRange::new(start, start.wrapping_add(len as u64)));
                }
                DWARFRangeListEntry::OffsetPair => {
                    let start_ofs = LEB128Info::unsigned(reader)?.as_u_int32()?;
                    let end_ofs = LEB128Info::unsigned(reader)?.as_u_int32()?;
                    list.push(DWARFRange::new(
                        base_addr.wrapping_add(start_ofs as u64),
                        base_addr.wrapping_add(end_ofs as u64),
                    ));
                }
                DWARFRangeListEntry::BaseAddress => {
                    base_addr = reader.read_next_unsigned_value(cu.get_pointer_size() as usize)?;
                }
                DWARFRangeListEntry::StartEnd => {
                    let start = reader.read_next_unsigned_value(cu.get_pointer_size() as usize)?;
                    let end = reader.read_next_unsigned_value(cu.get_pointer_size() as usize)?;
                    list.push(DWARFRange::new(start, end));
                }
                DWARFRangeListEntry::StartLength => {
                    let start = reader.read_next_unsigned_value(cu.get_pointer_size() as usize)?;
                    let len = LEB128Info::unsigned(reader)?.as_u_int32()?;
                    list.push(DWARFRange::new(start, start.wrapping_add(len as u64)));
                }
            }
        }
        Ok(DWARFRangeList::new(list))
    }

    /// `isEmpty()`.
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// `getFirstAddress()`: the start of the first range.
    ///
    /// # Panics
    /// On an empty list, as Java's `ranges.get(0)` throws.
    pub fn get_first_address(&self) -> u64 {
        self.ranges[0].from()
    }

    /// `getFirst()`, `None` for an empty list.
    pub fn get_first(&self) -> Option<&DWARFRange> {
        self.ranges.first()
    }

    /// `get(int)`, `None` where Java throws `IndexOutOfBoundsException`.
    pub fn get(&self, index: usize) -> Option<&DWARFRange> {
        self.ranges.get(index)
    }

    /// `ranges()`.
    pub fn ranges(&self) -> &[DWARFRange] {
        &self.ranges
    }

    /// `getListCount()`.
    pub fn get_list_count(&self) -> usize {
        self.ranges.len()
    }

    /// `getLast()`, `None` for an empty list.
    pub fn get_last(&self) -> Option<&DWARFRange> {
        self.ranges.last()
    }

    /// `getFlattenedRange()`: the span from the lowest range start to the highest range end, or
    /// `None` (Java's `null`) for an empty list.
    pub fn get_flattened_range(&self) -> Option<DWARFRange> {
        match self.ranges.len() {
            0 => None,
            1 => Some(self.ranges[0]),
            _ => {
                let mut sorted = self.ranges.clone();
                sorted.sort();
                Some(DWARFRange::new(sorted[0].from(), sorted[sorted.len() - 1].to()))
            }
        }
    }
}

impl std::fmt::Display for DWARFRangeList {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "DWARFRangeList: [")?;
        for (i, range) in self.ranges.iter().enumerate() {
            if i > 0 {
                write!(f, ", ")?;
            }
            write!(f, "{range}")?;
        }
        write!(f, "]")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Cu {
        pointer_size: i8,
        pc: DWARFRange,
    }

    impl DWARFCompilationUnit for Cu {
        fn get_dwarf_version(&self) -> i16 {
            4
        }
        fn get_pointer_size(&self) -> i8 {
            self.pointer_size
        }
        fn get_pc_range(&self) -> DWARFRange {
            self.pc
        }
    }

    fn range(from: u64, to: u64) -> DWARFRange {
        DWARFRange::new(from, to)
    }

    #[test]
    fn v4_lists_are_relative_to_the_compile_units_base_and_follow_base_address_entries() {
        let cu = Cu { pointer_size: 8, pc: range(0x1000, 0x2000) };
        let mut bytes = Vec::new();
        let mut put = |v: u64| bytes.extend_from_slice(&v.to_le_bytes());
        put(0x10);
        put(0x20); // 0x1010..0x1020
        put(u64::MAX);
        put(0x5000); // base address entry
        put(0x4);
        put(0x8); // 0x5004..0x5008
        put(0);
        put(0); // end of list
        put(0x99); // not read
        let mut reader = BinaryReader::from_bytes(bytes, true);
        let list = DWARFRangeList::read_v4(&mut reader, &cu).unwrap();
        assert_eq!(list.ranges(), &[range(0x1010, 0x1020), range(0x5004, 0x5008)]);
        assert_eq!(list.get_first_address(), 0x1010);
        assert_eq!(list.get_list_count(), 2);
    }

    #[test]
    fn v4_lists_with_four_byte_pointers_use_the_32_bit_base_address_marker() {
        let cu = Cu { pointer_size: 4, pc: DWARFRange::EMPTY };
        let mut bytes = Vec::new();
        for v in [0xffff_ffffu32, 0x4000, 0x10, 0x18, 0, 0] {
            bytes.extend_from_slice(&v.to_le_bytes());
        }
        let list = DWARFRangeList::read_v4(&mut BinaryReader::from_bytes(bytes, true), &cu).unwrap();
        assert_eq!(list.ranges(), &[range(0x4010, 0x4018)]);
    }

    #[test]
    fn accessors_flatten_and_print_the_list() {
        let list = DWARFRangeList::new(vec![range(0x30, 0x40), range(0x10, 0x20)]);
        assert_eq!(list.get_first(), Some(&range(0x30, 0x40)));
        assert_eq!(list.get_last(), Some(&range(0x10, 0x20)));
        assert_eq!(list.get_flattened_range(), Some(range(0x10, 0x40)));
        assert_eq!(list.to_string(), "DWARFRangeList: [[30,40), [10,20)]");
        assert!(DWARFRangeList::empty().is_empty());
        assert_eq!(DWARFRangeList::empty().get_flattened_range(), None);
        assert_eq!(DWARFRangeList::from_range(range(1, 2)).get_flattened_range(), Some(range(1, 2)));
    }
}
