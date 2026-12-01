//! Port of `ghidra.app.util.bin.format.pe.ImportByName`.
//!
//! ```text
//! typedef struct _IMAGE_IMPORT_BY_NAME {
//!     WORD    Hint;
//!     BYTE    Name[1];
//! } IMAGE_IMPORT_BY_NAME, *PIMAGE_IMPORT_BY_NAME;
//! ```

use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::bin::byte_array_converter::ByteArrayConverter;
use crate::app::util::bin::struct_converter::{StructConverter, ToDataTypeError};
use crate::format::pe::pe_type_builder as tb;
use crate::program::model::data::composite::Composite;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::string_data_type::StringDataType;
use crate::util::DataConverter;

/// Port of `ImportByName.NAME`.
pub const NAME: &str = "IMAGE_IMPORT_BY_NAME";

/// Port of `ghidra.app.util.bin.format.pe.ImportByName`: a hint/name pair describing a function
/// imported by name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportByName {
    hint: i16,
    name: String,
}

impl ImportByName {
    /// Port of the package-private `ImportByName(BinaryReader, int)`: reads the hint at `index`
    /// and the NUL-terminated ASCII name right after it.
    pub fn read(reader: &BinaryReader, index: u64) -> io::Result<Self> {
        let hint = reader.read_short(index)?;
        let name = reader.read_ascii_string(index + 2)?;
        Ok(ImportByName { hint, name })
    }

    /// Port of the public `ImportByName(short, String)`.
    pub fn new(hint: i16, name: impl Into<String>) -> Self {
        ImportByName { hint, name: name.into() }
    }

    /// Port of `getHint()`: the index into the export name pointer table where the loader should
    /// start looking.
    pub fn get_hint(&self) -> i16 {
        self.hint
    }

    /// Port of `getName()`: the imported function's name.
    pub fn get_name(&self) -> &str {
        &self.name
    }

    /// Port of `getSizeOf()`: hint, name and the NUL terminator.
    pub fn get_size_of(&self) -> i32 {
        2 + self.name.len() as i32 + 1
    }
}

impl StructConverter for ImportByName {
    /// Port of `toDataType()`.
    fn to_data_type(&self) -> Result<Box<dyn DataType>, ToDataTypeError> {
        let len = self.name.len() as i32 + 1;
        let mut s = tb::new_struct(&format!("{NAME}_{len}"));
        tb::add(&mut s, tb::word(), "Hint", None)?;
        s.add_with_length_and_name(
            Box::new(StringDataType::new(None)),
            len,
            Some("Name".to_string()),
            None,
        )
        .map_err(tb::invalid)?;
        tb::finish_struct(s)
    }
}

impl ByteArrayConverter for ImportByName {
    /// Port of `toBytes(DataConverter)`.
    fn to_bytes(&self, dc: &dyn DataConverter) -> io::Result<Vec<u8>> {
        let mut bytes = vec![0u8; self.get_size_of() as usize];
        dc.put_short_at(&mut bytes, 0, self.hint);
        bytes[2..2 + self.name.len()].copy_from_slice(self.name.as_bytes());
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::little_endian_data_converter::INSTANCE;

    #[test]
    fn reads_hint_and_name() {
        let mut bytes = vec![0x34, 0x12];
        bytes.extend_from_slice(b"CreateFileW\0junk");
        let reader = BinaryReader::from_bytes(bytes, true);
        let ibn = ImportByName::read(&reader, 0).unwrap();
        assert_eq!(ibn.get_hint(), 0x1234);
        assert_eq!(ibn.get_name(), "CreateFileW");
        assert_eq!(ibn.get_size_of(), 2 + 11 + 1);
    }

    #[test]
    fn read_past_end_is_an_error() {
        let reader = BinaryReader::from_bytes(vec![1u8], true);
        assert!(ImportByName::read(&reader, 0).is_err());
    }

    #[test]
    fn to_bytes_round_trips_through_read() {
        let ibn = ImportByName::new(7, "puts");
        let bytes = ibn.to_bytes(&INSTANCE).unwrap();
        assert_eq!(bytes, vec![7, 0, b'p', b'u', b't', b's', 0]);
        let reader = BinaryReader::from_bytes(bytes, true);
        assert_eq!(ImportByName::read(&reader, 0).unwrap(), ibn);
    }

    #[test]
    fn data_type_name_includes_the_string_length() {
        let ibn = ImportByName::new(0, "abc");
        let dt = ibn.to_data_type().unwrap();
        assert_eq!(dt.get_name(), "IMAGE_IMPORT_BY_NAME_4");
        assert_eq!(dt.get_length(), 2 + 4);
    }
}
