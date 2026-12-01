//! Port of `ghidra.app.util.bin.format.mz.MzRelocation`: one entry of an MZ executable's
//! relocation table.

use std::fmt;
use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::bin::struct_converter::{StructConverter, ToDataTypeError};
use crate::format::pe::pe_type_builder as tb;
use crate::program::model::data::data_type::DataType;

/// Port of `MzRelocation.NAME`.
pub const NAME: &str = "OLD_IMAGE_DOS_RELOC";

/// Port of `ghidra.app.util.bin.format.mz.MzRelocation`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MzRelocation {
    segment: i32,
    offset: i32,
}

impl MzRelocation {
    /// Port of `MzRelocation(BinaryReader)`: reads the offset then the segment, both as
    /// unsigned 16-bit values, from the reader's current position.
    pub fn new(reader: &mut BinaryReader) -> io::Result<Self> {
        let offset = reader.read_next_short()? as u16 as i32;
        let segment = reader.read_next_short()? as u16 as i32;
        Ok(MzRelocation { segment, offset })
    }

    /// Port of `getSegment()`.
    pub fn get_segment(&self) -> i32 {
        self.segment
    }

    /// Port of `getOffset()`.
    pub fn get_offset(&self) -> i32 {
        self.offset
    }
}

impl StructConverter for MzRelocation {
    /// Port of `toDataType()`.
    fn to_data_type(&self) -> Result<Box<dyn DataType>, ToDataTypeError> {
        use crate::program::model::data::category_path::CategoryPath;
        use crate::program::model::data::data_type::DataType as _;
        let mut s = tb::new_struct(NAME);
        tb::add(&mut s, tb::word(), "offset", None)?;
        tb::add(&mut s, tb::word(), "segment", None)?;
        s.set_category_path(CategoryPath::parse("/DOS").map_err(tb::invalid)?)?;
        Ok(Box::new(s))
    }
}

impl fmt::Display for MzRelocation {
    /// Port of `toString()`: `ssss:oooo`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04x}:{:04x}", self.segment, self.offset)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_offset_then_segment_unsigned() {
        let mut reader = BinaryReader::from_bytes(vec![0x34, 0x12, 0xFF, 0xFF], true);
        let r = MzRelocation::new(&mut reader).unwrap();
        assert_eq!(r.get_offset(), 0x1234);
        assert_eq!(r.get_segment(), 0xFFFF);
        assert_eq!(r.to_string(), "ffff:1234");
        assert_eq!(reader.get_pointer_index(), 4);
    }

    #[test]
    fn truncated_entry_is_an_error() {
        let mut reader = BinaryReader::from_bytes(vec![1, 2, 3], true);
        assert!(MzRelocation::new(&mut reader).is_err());
    }

    #[test]
    fn data_type_is_two_words() {
        let mut reader = BinaryReader::from_bytes(vec![0, 0, 0, 0], true);
        let dt = MzRelocation::new(&mut reader).unwrap().to_data_type().unwrap();
        assert_eq!(dt.get_name(), NAME);
        assert_eq!(dt.get_length(), 4);
    }
}
