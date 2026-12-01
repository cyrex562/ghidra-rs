//! Port of `ghidra.app.util.bin.format.pe.TLSDirectory`.
//!
//! ```text
//! typedef struct _IMAGE_TLS_DIRECTORY32 {
//!     DWORD   StartAddressOfRawData;
//!     DWORD   EndAddressOfRawData;
//!     DWORD   AddressOfIndex;             // PDWORD
//!     DWORD   AddressOfCallBacks;         // PIMAGE_TLS_CALLBACK *
//!     DWORD   SizeOfZeroFill;
//!     DWORD   Characteristics;
//! } IMAGE_TLS_DIRECTORY32;
//! ```
//! The 64-bit form widens the four address fields to `ULONGLONG`.

use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::bin::struct_converter::{StructConverter, ToDataTypeError};
use crate::format::pe::pe_type_builder as tb;
use crate::program::model::data::data_type::DataType;
use crate::util::msg::Msg;

/// Port of `ghidra.app.util.bin.format.pe.TLSDirectory`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TLSDirectory {
    is64bit: bool,
    start_address_of_raw_data: i64,
    end_address_of_raw_data: i64,
    address_of_index: i64,
    address_of_call_backs: i64,
    size_of_zero_fill: i32,
    characteristics: i32,
}

impl TLSDirectory {
    /// Port of the package-private `TLSDirectory(BinaryReader, int, boolean)`: reads the
    /// directory at `index`. The four address fields are 8 bytes wide for a 64-bit image and are
    /// zero-extended 4-byte values otherwise.
    pub fn read(reader: &BinaryReader, mut index: u64, is64bit: bool) -> io::Result<Self> {
        let (start, end, address_of_index, call_backs);
        if is64bit {
            start = reader.read_long(index)?;
            index += 8;
            end = reader.read_long(index)?;
            index += 8;
            address_of_index = reader.read_long(index)?;
            index += 8;
            call_backs = reader.read_long(index)?;
            index += 8;
        } else {
            start = reader.read_unsigned_int(index)? as i64;
            index += 4;
            end = reader.read_unsigned_int(index)? as i64;
            index += 4;
            address_of_index = reader.read_unsigned_int(index)? as i64;
            index += 4;
            call_backs = reader.read_unsigned_int(index)? as i64;
            index += 4;
        }
        Msg::info("TLSDirectory", &format!("TLS callbacks at {call_backs:x}"));
        let size_of_zero_fill = reader.read_int(index)?;
        index += 4;
        let characteristics = reader.read_int(index)?;

        Ok(TLSDirectory {
            is64bit,
            start_address_of_raw_data: start,
            end_address_of_raw_data: end,
            address_of_index,
            address_of_call_backs: call_backs,
            size_of_zero_fill,
            characteristics,
        })
    }

    /// Port of `getStartAddressOfRawData()`.
    pub fn get_start_address_of_raw_data(&self) -> i64 {
        self.start_address_of_raw_data
    }

    /// Port of `getEndAddressOfRawData()`.
    pub fn get_end_address_of_raw_data(&self) -> i64 {
        self.end_address_of_raw_data
    }

    /// Port of `getAddressOfIndex()`.
    pub fn get_address_of_index(&self) -> i64 {
        self.address_of_index
    }

    /// Port of `getAddressOfCallBacks()`.
    pub fn get_address_of_call_backs(&self) -> i64 {
        self.address_of_call_backs
    }

    /// Port of `getSizeOfZeroFill()`.
    pub fn get_size_of_zero_fill(&self) -> i32 {
        self.size_of_zero_fill
    }

    /// Port of `getCharacteristics()`.
    pub fn get_characteristics(&self) -> i32 {
        self.characteristics
    }

    /// Port of `getName()`. (Sic: Java names the TLS structure `IMAGE_THUNK_DATA32/64`.)
    pub fn get_name(&self) -> String {
        format!("IMAGE_THUNK_DATA{}", if self.is64bit { "64" } else { "32" })
    }
}

impl StructConverter for TLSDirectory {
    /// Port of `toDataType()`.
    fn to_data_type(&self) -> Result<Box<dyn DataType>, ToDataTypeError> {
        let width: fn() -> Box<dyn DataType> = if self.is64bit { tb::qword } else { tb::dword };
        let mut s = tb::new_struct(&self.get_name());
        tb::add(&mut s, width(), "StartAddressOfRawData", None)?;
        tb::add(&mut s, width(), "EndAddressOfRawData", None)?;
        tb::add(&mut s, width(), "AddressOfIndex", None)?;
        tb::add(&mut s, width(), "AddressOfCallBacks", None)?;
        tb::add(&mut s, tb::dword(), "SizeOfZeroFill", None)?;
        tb::add(&mut s, tb::dword(), "Characteristics", None)?;
        tb::finish_struct(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_32_bit_layout() {
        let mut b = Vec::new();
        for v in [0x40_1000u32, 0x40_1100, 0x40_2000, 0x40_3000, 0x10, 0x00100000] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        let reader = BinaryReader::from_bytes(b, true);
        let t = TLSDirectory::read(&reader, 0, false).unwrap();
        assert_eq!(t.get_start_address_of_raw_data(), 0x40_1000);
        assert_eq!(t.get_end_address_of_raw_data(), 0x40_1100);
        assert_eq!(t.get_address_of_index(), 0x40_2000);
        assert_eq!(t.get_address_of_call_backs(), 0x40_3000);
        assert_eq!(t.get_size_of_zero_fill(), 0x10);
        assert_eq!(t.get_characteristics(), 0x100000);
        assert_eq!(t.get_name(), "IMAGE_THUNK_DATA32");
        assert_eq!(t.to_data_type().unwrap().get_length(), 24);
    }

    #[test]
    fn reads_the_64_bit_layout() {
        let mut b = Vec::new();
        for v in [0x1_4000_1000u64, 0x1_4000_1100, 0x1_4000_2000, 0x1_4000_3000] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(&0x20i32.to_le_bytes());
        b.extend_from_slice(&0x300000i32.to_le_bytes());
        let reader = BinaryReader::from_bytes(b, true);
        let t = TLSDirectory::read(&reader, 0, true).unwrap();
        assert_eq!(t.get_start_address_of_raw_data(), 0x1_4000_1000);
        assert_eq!(t.get_address_of_call_backs(), 0x1_4000_3000);
        assert_eq!(t.get_size_of_zero_fill(), 0x20);
        assert_eq!(t.get_name(), "IMAGE_THUNK_DATA64");
        assert_eq!(t.to_data_type().unwrap().get_length(), 40);
    }

    #[test]
    fn truncated_directory_is_an_error() {
        let reader = BinaryReader::from_bytes(vec![0u8; 20], true);
        assert!(TLSDirectory::read(&reader, 0, false).is_err());
    }
}
