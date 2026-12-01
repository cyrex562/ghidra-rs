//! Port of `ghidra.app.util.bin.format.pe.ThunkData`.
//!
//! ```text
//! typedef struct _IMAGE_THUNK_DATA32 {
//!     union {
//!         DWORD ForwarderString;      // PBYTE
//!         DWORD Function;             // PDWORD
//!         DWORD Ordinal;
//!         DWORD AddressOfData;        // PIMAGE_IMPORT_BY_NAME
//!     } u1;
//! } IMAGE_THUNK_DATA32;
//! ```
//! The 64-bit form widens the union to a `ULONGLONG`.

use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::bin::byte_array_converter::ByteArrayConverter;
use crate::app::util::bin::struct_converter::{StructConverter, ToDataTypeError};
use crate::format::pe::constants::{IMAGE_ORDINAL_FLAG32, IMAGE_ORDINAL_FLAG64};
use crate::format::pe::import_by_name::ImportByName;
use crate::format::pe::pe_type_builder as tb;
use crate::program::model::data::data_type::DataType;
use crate::util::DataConverter;

/// Port of `ghidra.app.util.bin.format.pe.ThunkData`: one entry of an import name table or import
/// address table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThunkData {
    is64bit: bool,
    value: i64,
    ibn: Option<ImportByName>,
}

impl ThunkData {
    /// Port of the package-private `ThunkData(BinaryReader, int, boolean)`: reads a 4- or 8-byte
    /// thunk at `index`. A 32-bit thunk is zero-extended.
    pub fn read(reader: &BinaryReader, index: u64, is64bit: bool) -> io::Result<Self> {
        let value = if is64bit {
            reader.read_long(index)?
        } else {
            reader.read_unsigned_int(index)? as i64
        };
        Ok(ThunkData { is64bit, value, ibn: None })
    }

    /// Port of the public `ThunkData(int)`: a 32-bit thunk holding `value` (zero-extended).
    pub fn new(value: i32) -> Self {
        ThunkData { is64bit: false, value: value as u32 as i64, ibn: None }
    }

    /// Port of `getStructSize()`: 8 for a 64-bit thunk, else 4.
    pub fn get_struct_size(&self) -> i32 {
        if self.is64bit {
            8
        } else {
            4
        }
    }

    /// Port of `getStructName()`.
    pub fn get_struct_name(&self) -> String {
        format!("IMAGE_THUNK_DATA{}", if self.is64bit { "64" } else { "32" })
    }

    /// Port of `setValue(int)`: sets the thunk value to the zero-extended `value`.
    pub fn set_value(&mut self, value: i32) {
        self.value = value as u32 as i64;
    }

    /// Port of `getForwarderString()`.
    pub fn get_forwarder_string(&self) -> i64 {
        self.value
    }

    /// Port of `getFunction()`.
    pub fn get_function(&self) -> i64 {
        self.value
    }

    /// Port of `getOrdinal()`: the low 16 bits of the value.
    pub fn get_ordinal(&self) -> i64 {
        self.value & 0xffff
    }

    /// Port of `isOrdinal()`: whether the high bit of the value (bit 63 / bit 31) is set.
    pub fn is_ordinal(&self) -> bool {
        if self.is64bit {
            return (self.value as u64 & IMAGE_ORDINAL_FLAG64) != 0;
        }
        (self.value as u64 & IMAGE_ORDINAL_FLAG32 as u64) != 0
    }

    /// Port of `getAddressOfData()`.
    pub fn get_address_of_data(&self) -> i64 {
        self.value
    }

    /// Port of the package-private `setImportByName(ImportByName)`.
    pub fn set_import_by_name(&mut self, ibn: ImportByName) {
        self.ibn = Some(ibn);
    }

    /// Port of `getImportByName()`: the named import this thunk points at, if one was resolved.
    pub fn get_import_by_name(&self) -> Option<&ImportByName> {
        self.ibn.as_ref()
    }
}

impl StructConverter for ThunkData {
    /// Port of `toDataType()`.
    fn to_data_type(&self) -> Result<Box<dyn DataType>, ToDataTypeError> {
        let width: fn() -> Box<dyn DataType> = if self.is64bit { tb::qword } else { tb::dword };
        let mut union = tb::new_union("u1");
        tb::add(&mut union, width(), "ForwarderString", None)?;
        tb::add(&mut union, width(), "Function", None)?;
        tb::add(&mut union, width(), "Ordinal", None)?;
        tb::add(&mut union, width(), "AddressOfData", None)?;
        let union = tb::finish_union(union)?;

        let mut s = tb::new_struct(&self.get_struct_name());
        tb::add(&mut s, union, "u1", None)?;
        tb::finish_struct(s)
    }
}

impl ByteArrayConverter for ThunkData {
    /// Port of `toBytes(DataConverter)`.
    fn to_bytes(&self, dc: &dyn DataConverter) -> io::Result<Vec<u8>> {
        if self.is64bit {
            return Ok(dc.long_to_bytes(self.value));
        }
        Ok(dc.int_to_bytes(self.value as i32))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::little_endian_data_converter::INSTANCE;

    #[test]
    fn reads_a_32_bit_thunk_zero_extended() {
        let reader = BinaryReader::from_bytes(0xdead_beefu32.to_le_bytes().to_vec(), true);
        let t = ThunkData::read(&reader, 0, false).unwrap();
        assert_eq!(t.get_address_of_data(), 0xdead_beef);
        assert_eq!(t.get_struct_size(), 4);
        assert_eq!(t.get_struct_name(), "IMAGE_THUNK_DATA32");
        assert!(t.is_ordinal(), "bit 31 set means import by ordinal");
        assert_eq!(t.get_ordinal(), 0xbeef);
    }

    #[test]
    fn reads_a_64_bit_thunk() {
        let reader = BinaryReader::from_bytes(0x8000_0000_0000_0012u64.to_le_bytes().to_vec(), true);
        let t = ThunkData::read(&reader, 0, true).unwrap();
        assert!(t.is_ordinal());
        assert_eq!(t.get_ordinal(), 0x12);
        assert_eq!(t.get_struct_size(), 8);
        assert_eq!(t.get_struct_name(), "IMAGE_THUNK_DATA64");

        let reader = BinaryReader::from_bytes(0x0000_0000_8000_0000u64.to_le_bytes().to_vec(), true);
        let t = ThunkData::read(&reader, 0, true).unwrap();
        assert!(!t.is_ordinal(), "bit 31 is just an RVA bit in a 64-bit thunk");
    }

    #[test]
    fn name_import_is_not_an_ordinal() {
        let t = ThunkData::new(0x2000);
        assert!(!t.is_ordinal());
        assert_eq!(t.get_function(), 0x2000);
        assert_eq!(t.get_forwarder_string(), 0x2000);
    }

    #[test]
    fn set_value_and_new_zero_extend_negative_ints() {
        let mut t = ThunkData::new(-1);
        assert_eq!(t.get_address_of_data(), 0xffff_ffff);
        t.set_value(0x10);
        assert_eq!(t.get_address_of_data(), 0x10);
    }

    #[test]
    fn truncated_thunk_is_an_error() {
        let reader = BinaryReader::from_bytes(vec![1u8, 2], true);
        assert!(ThunkData::read(&reader, 0, false).is_err());
        assert!(ThunkData::read(&reader, 0, true).is_err());
    }

    #[test]
    fn to_bytes_round_trips() {
        let t = ThunkData::new(0x1234_5678);
        assert_eq!(t.to_bytes(&INSTANCE).unwrap(), 0x1234_5678u32.to_le_bytes().to_vec());
        let reader = BinaryReader::from_bytes(0x1122_3344_5566_7788u64.to_le_bytes().to_vec(), true);
        let t = ThunkData::read(&reader, 0, true).unwrap();
        assert_eq!(t.to_bytes(&INSTANCE).unwrap(), 0x1122_3344_5566_7788u64.to_le_bytes().to_vec());
    }

    #[test]
    fn import_by_name_can_be_attached() {
        let mut t = ThunkData::new(0x2000);
        assert!(t.get_import_by_name().is_none());
        t.set_import_by_name(ImportByName::new(1, "x"));
        assert_eq!(t.get_import_by_name().unwrap().get_name(), "x");
    }

    #[test]
    fn data_type_matches_thunk_width() {
        assert_eq!(ThunkData::new(0).to_data_type().unwrap().get_length(), 4);
        let reader = BinaryReader::from_bytes(vec![0u8; 8], true);
        assert_eq!(ThunkData::read(&reader, 0, true).unwrap().to_data_type().unwrap().get_length(), 8);
    }
}
