//! Port of `ghidra.app.util.bin.format.dwarf.DWARFRangeListHeader`: the header found at the start
//! of a set of range lists stored sequentially in the `.debug_rnglists` section.
//!
//! As with the other indirect table headers
//! ([`DWARFAddressListHeader`](super::dwarf_address_list_header::DWARFAddressListHeader)), the
//! three offset fields of Java's abstract base class `DWARFIndirectTableHeader` are inlined.

use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::format::dwarf::dwarf_exception::DWARFException;
use crate::format::dwarf::dwarf_length_value::DWARFLengthValue;

/// Header at the beginning of a `.debug_rnglists` range list table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DWARFRangeListHeader {
    start_offset: u64,
    end_offset: u64,
    first_element_offset: u64,
    offset_int_size: i32,
    offset_entry_count: i32,
    address_size: i32,
    segment_selector_size: i32,
}

impl DWARFRangeListHeader {
    /// `DWARFRangeListHeader(long, long, long, int, int, int, int)`.
    pub fn new(
        start_offset: u64,
        end_offset: u64,
        first_element_offset: u64,
        offset_int_size: i32,
        offset_entry_count: i32,
        address_size: i32,
        segment_selector_size: i32,
    ) -> Self {
        DWARFRangeListHeader {
            start_offset,
            end_offset,
            first_element_offset,
            offset_int_size,
            offset_entry_count,
            address_size,
            segment_selector_size,
        }
    }

    /// `DWARFRangeListHeader.read(BinaryReader, int)`: reads a header, leaving the reader at the
    /// end of the table, or returns `Ok(None)` at the end of the section.
    ///
    /// # Errors
    /// An error for a DWARF version other than 5 or a non-zero segment selector size.
    pub fn read(reader: &mut BinaryReader, default_int_size: i32) -> io::Result<Option<DWARFRangeListHeader>> {
        // length : dwarf_length
        // version : 2 bytes
        // address_size : 1 byte
        // segment_selector_size : 1 byte
        // offset entry count: 4 bytes
        // offsets : array of elements that are dwarf_format_int sized
        let start_offset = reader.get_pointer_index();
        let Some(length_info) = DWARFLengthValue::read(reader, default_int_size)? else {
            return Ok(None);
        };
        let end_offset = reader.get_pointer_index() + length_info.length() as u64;
        let version = reader.read_next_short()?;
        if version != 5 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                DWARFException::with_message(format!(
                    "DWARFRangeList ({start_offset:x}): unsupported DWARF version [{version}]"
                )),
            ));
        }
        let address_size = reader.read_next_unsigned_byte()? as i32;
        let segment_selector_size = reader.read_next_unsigned_byte()? as i32;
        let offset_entry_count = reader.read_next_unsigned_int_exact().map_err(io::Error::other)? as i32;
        let offset_list_position = reader.get_pointer_index();
        reader.set_pointer_index(end_offset);

        if segment_selector_size != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Unsupported segmentSelectorSize: {segment_selector_size}"),
            ));
        }
        Ok(Some(DWARFRangeListHeader::new(
            start_offset,
            end_offset,
            offset_list_position,
            length_info.int_size(),
            offset_entry_count,
            address_size,
            segment_selector_size,
        )))
    }

    /// `getStartOffset()`.
    pub fn get_start_offset(&self) -> u64 {
        self.start_offset
    }

    /// `getEndOffset()`.
    pub fn get_end_offset(&self) -> u64 {
        self.end_offset
    }

    /// `getFirstElementOffset()`.
    pub fn get_first_element_offset(&self) -> u64 {
        self.first_element_offset
    }

    /// The size of the addresses in the lists this header covers.
    pub fn get_address_size(&self) -> i32 {
        self.address_size
    }

    /// `getOffset(int, BinaryReader)`: the section offset of the range list with the given index.
    ///
    /// # Errors
    /// An error for an index outside the table.
    pub fn get_offset(&self, index: i32, base_offset: u64, reader: &BinaryReader) -> io::Result<i64> {
        if base_offset != self.first_element_offset {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Unexpected baseOffset [0x{base_offset:x}] for rnglist index: {index} [0x{index:x}]"),
            ));
        }
        if index < 0 || self.offset_entry_count <= index {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Invalid range list index: {index}"),
            ));
        }
        let entry = reader.read_unsigned_value(
            self.first_element_offset + (index * self.offset_int_size) as u64,
            self.offset_int_size as usize,
        )?;
        Ok(self.first_element_offset as i64 + entry as i64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A v5 header with two 4-byte offsets (`0x8` and `0xc` past the offset table's start).
    fn header_bytes() -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&5u16.to_le_bytes());
        body.push(8); // address size
        body.push(0); // segment selector size
        body.extend_from_slice(&2u32.to_le_bytes()); // offset entry count
        body.extend_from_slice(&8u32.to_le_bytes());
        body.extend_from_slice(&0xcu32.to_le_bytes());
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(body.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&body);
        bytes
    }

    #[test]
    fn a_header_is_read_and_its_offsets_are_relative_to_the_offset_table() {
        let bytes = header_bytes();
        let end = bytes.len() as u64;
        let mut reader = BinaryReader::from_bytes(bytes, true);
        let header = DWARFRangeListHeader::read(&mut reader, 4).unwrap().unwrap();
        assert_eq!(header.get_start_offset(), 0);
        assert_eq!(header.get_end_offset(), end);
        assert_eq!(header.get_first_element_offset(), 12);
        assert_eq!(header.get_address_size(), 8);
        assert_eq!(reader.get_pointer_index(), end);
        assert_eq!(header.get_offset(0, header.get_first_element_offset(), &reader).unwrap(), 12 + 8);
        assert_eq!(header.get_offset(1, header.get_first_element_offset(), &reader).unwrap(), 12 + 0xc);
        assert!(header.get_offset(2, header.get_first_element_offset(), &reader).is_err());
        assert!(header.get_offset(-1, header.get_first_element_offset(), &reader).is_err());
    }

    #[test]
    fn the_end_of_the_section_reads_as_no_header() {
        let mut reader = BinaryReader::from_bytes(vec![0u8; 4], true);
        assert!(DWARFRangeListHeader::read(&mut reader, 4).unwrap().is_none());
    }

    #[test]
    fn other_versions_and_segment_selectors_are_rejected() {
        let mut v4 = header_bytes();
        v4[4] = 4;
        let err = DWARFRangeListHeader::read(&mut BinaryReader::from_bytes(v4, true), 4).unwrap_err();
        assert!(err.to_string().contains("unsupported DWARF version [4]"), "{err}");
        let mut selector = header_bytes();
        selector[7] = 2;
        let err = DWARFRangeListHeader::read(&mut BinaryReader::from_bytes(selector, true), 4).unwrap_err();
        assert!(err.to_string().contains("segmentSelectorSize"), "{err}");
    }
}
