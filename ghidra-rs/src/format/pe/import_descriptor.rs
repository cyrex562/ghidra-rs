//! Port of `ghidra.app.util.bin.format.pe.ImportDescriptor`.
//!
//! ```text
//! typedef struct _IMAGE_IMPORT_DESCRIPTOR {
//!     union {
//!         DWORD   Characteristics;            // 0 for terminating null import descriptor
//!         DWORD   OriginalFirstThunk;         // RVA to original unbound IAT (PIMAGE_THUNK_DATA)
//!     };
//!     DWORD   TimeDateStamp;
//!     DWORD   ForwarderChain;                 // -1 if no forwarders
//!     DWORD   Name;
//!     DWORD   FirstThunk;                     // RVA to IAT (if bound this IAT has actual addresses)
//! } IMAGE_IMPORT_DESCRIPTOR;
//! ```

use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::bin::byte_array_converter::ByteArrayConverter;
use crate::app::util::bin::struct_converter::{StructConverter, ToDataTypeError};
use crate::format::pe::pe_type_builder as tb;
use crate::format::pe::thunk_data::ThunkData;
use crate::program::model::data::data_type::DataType;
use crate::util::DataConverter;

/// Port of `ImportDescriptor.NAME`.
pub const NAME: &str = "IMAGE_IMPORT_DESCRIPTOR";
/// Port of `ImportDescriptor.SIZEOF`: the size, in bytes, of one descriptor.
pub const SIZEOF: i32 = 20;
/// Port of `ImportDescriptor.NOT_BOUND`.
pub const NOT_BOUND: i32 = 0;

/// Port of `ghidra.app.util.bin.format.pe.ImportDescriptor`: one imported DLL.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ImportDescriptor {
    characteristics: i32,
    original_first_thunk: i32,
    time_date_stamp: i32,
    forwarder_chain: i32,
    name: i32,
    first_thunk: i32,
    dll: Option<String>,
    int_list: Vec<ThunkData>,
    iat_list: Vec<ThunkData>,
}

impl ImportDescriptor {
    /// Port of the package-private `ImportDescriptor(BinaryReader, int)`: reads the 20-byte
    /// descriptor at `index`.
    pub fn read(reader: &BinaryReader, index: u64) -> io::Result<Self> {
        let characteristics = reader.read_int(index)?;
        let time_date_stamp = reader.read_int(index + 4)?;
        let forwarder_chain = reader.read_int(index + 8)?;
        let name = reader.read_int(index + 12)?;
        let first_thunk = reader.read_int(index + 16)?;
        Ok(ImportDescriptor {
            characteristics,
            original_first_thunk: characteristics,
            time_date_stamp,
            forwarder_chain,
            name,
            first_thunk,
            ..Default::default()
        })
    }

    /// Port of the public no-argument constructor: an all-zero (terminator) descriptor.
    pub fn new() -> Self {
        ImportDescriptor::default()
    }

    /// Port of the package-private `setDLL(String)`.
    pub fn set_dll(&mut self, dll: impl Into<String>) {
        self.dll = Some(dll.into());
    }

    /// Port of `getDLL()`: the name of the imported DLL, once it has been resolved.
    pub fn get_dll(&self) -> Option<&str> {
        self.dll.as_deref()
    }

    /// Port of the package-private `addImportNameTableThunkData(ThunkData)`.
    pub fn add_import_name_table_thunk_data(&mut self, thunk: ThunkData) {
        self.int_list.push(thunk);
    }

    /// Port of the package-private `addImportAddressTableThunkData(ThunkData)`.
    pub fn add_import_address_table_thunk_data(&mut self, thunk: ThunkData) {
        self.iat_list.push(thunk);
    }

    /// Port of `getImportNameTableThunkData()`.
    pub fn get_import_name_table_thunk_data(&self) -> &[ThunkData] {
        &self.int_list
    }

    /// Port of `getImportAddressTableThunkData()`.
    pub fn get_import_address_table_thunk_data(&self) -> &[ThunkData] {
        &self.iat_list
    }

    /// Port of `getCharacteristics()`.
    pub fn get_characteristics(&self) -> i32 {
        self.characteristics
    }

    /// Port of `getOriginalFirstThunk()`: the RVA of the import name table.
    pub fn get_original_first_thunk(&self) -> i32 {
        self.original_first_thunk
    }

    /// Port of `getFirstThunk()`: the RVA of the import address table.
    pub fn get_first_thunk(&self) -> i32 {
        self.first_thunk
    }

    /// Port of `getForwarderChain()`.
    pub fn get_forwarder_chain(&self) -> i32 {
        self.forwarder_chain
    }

    /// Port of `getName()`: the RVA of the DLL name string.
    pub fn get_name(&self) -> i32 {
        self.name
    }

    /// Port of `getTimeDateStamp()`.
    pub fn get_time_date_stamp(&self) -> i32 {
        self.time_date_stamp
    }

    /// Port of `isBound()`: a non-zero time/date stamp means the IAT holds bound addresses.
    pub fn is_bound(&self) -> bool {
        self.time_date_stamp != NOT_BOUND
    }

    /// Port of `setOriginalFirstThunk(int)`.
    pub fn set_original_first_thunk(&mut self, i: i32) {
        self.original_first_thunk = i;
    }

    /// Port of `setTimeDateStamp(int)`.
    pub fn set_time_date_stamp(&mut self, i: i32) {
        self.time_date_stamp = i;
    }

    /// Port of `setForwarderChain(int)`.
    pub fn set_forwarder_chain(&mut self, i: i32) {
        self.forwarder_chain = i;
    }

    /// Port of `setName(int)`.
    pub fn set_name(&mut self, i: i32) {
        self.name = i;
    }

    /// Port of `setFirstThunk(int)`.
    pub fn set_first_thunk(&mut self, i: i32) {
        self.first_thunk = i;
    }

    /// Port of `isNullEntry()`: the all-zero descriptor that terminates the table.
    pub fn is_null_entry(&self) -> bool {
        self.characteristics == 0
            && self.time_date_stamp == 0
            && self.forwarder_chain == 0
            && self.name == 0
            && self.first_thunk == 0
    }
}

impl StructConverter for ImportDescriptor {
    /// Port of `toDataType()`.
    fn to_data_type(&self) -> Result<Box<dyn DataType>, ToDataTypeError> {
        let mut union = tb::new_union("union");
        tb::add(&mut union, tb::dword(), "Characteristics", None)?;
        tb::add(&mut union, tb::dword(), "OriginalFirstThunk", None)?;
        let union = tb::finish_union(union)?;

        let mut s = tb::new_struct(NAME);
        tb::add(&mut s, union, "union", None)?;
        tb::add(&mut s, tb::dword(), "TimeDateStamp", None)?;
        tb::add(&mut s, tb::dword(), "ForwarderChain", None)?;
        tb::add(&mut s, tb::dword(), "Name", None)?;
        tb::add(&mut s, tb::dword(), "FirstThunk", None)?;
        tb::finish_struct(s)
    }
}

impl ByteArrayConverter for ImportDescriptor {
    /// Port of `toBytes(DataConverter)`.
    fn to_bytes(&self, dc: &dyn DataConverter) -> io::Result<Vec<u8>> {
        let mut bytes = vec![0u8; SIZEOF as usize];
        dc.put_int_at(&mut bytes, 0, self.original_first_thunk);
        dc.put_int_at(&mut bytes, 4, self.time_date_stamp);
        dc.put_int_at(&mut bytes, 8, self.forwarder_chain);
        dc.put_int_at(&mut bytes, 12, self.name);
        dc.put_int_at(&mut bytes, 16, self.first_thunk);
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::little_endian_data_converter::INSTANCE;

    fn descriptor_bytes(fields: [i32; 5]) -> Vec<u8> {
        fields.iter().flat_map(|v| v.to_le_bytes()).collect()
    }

    #[test]
    fn reads_the_five_dwords() {
        let reader = BinaryReader::from_bytes(descriptor_bytes([0x3000, 0x5555, -1, 0x4000, 0x2000]), true);
        let d = ImportDescriptor::read(&reader, 0).unwrap();
        assert_eq!(d.get_characteristics(), 0x3000);
        assert_eq!(d.get_original_first_thunk(), 0x3000);
        assert_eq!(d.get_time_date_stamp(), 0x5555);
        assert_eq!(d.get_forwarder_chain(), -1);
        assert_eq!(d.get_name(), 0x4000);
        assert_eq!(d.get_first_thunk(), 0x2000);
        assert!(d.is_bound());
        assert!(!d.is_null_entry());
        assert!(d.get_dll().is_none());
    }

    #[test]
    fn all_zero_descriptor_is_the_terminator() {
        let reader = BinaryReader::from_bytes(descriptor_bytes([0; 5]), true);
        let d = ImportDescriptor::read(&reader, 0).unwrap();
        assert!(d.is_null_entry());
        assert!(!d.is_bound());
        assert_eq!(d, ImportDescriptor::new());
    }

    #[test]
    fn truncated_descriptor_is_an_error() {
        let mut bytes = descriptor_bytes([1, 2, 3, 4, 5]);
        bytes.truncate(19);
        let reader = BinaryReader::from_bytes(bytes, true);
        assert!(ImportDescriptor::read(&reader, 0).is_err());
    }

    #[test]
    fn thunk_lists_and_dll_name_accumulate() {
        let mut d = ImportDescriptor::new();
        d.set_dll("KERNEL32.dll");
        d.add_import_name_table_thunk_data(ThunkData::new(1));
        d.add_import_address_table_thunk_data(ThunkData::new(2));
        d.add_import_address_table_thunk_data(ThunkData::new(3));
        assert_eq!(d.get_dll(), Some("KERNEL32.dll"));
        assert_eq!(d.get_import_name_table_thunk_data().len(), 1);
        assert_eq!(d.get_import_address_table_thunk_data().len(), 2);
    }

    #[test]
    fn to_bytes_uses_the_original_first_thunk_and_setters() {
        let reader = BinaryReader::from_bytes(descriptor_bytes([0x3000, 1, 2, 3, 4]), true);
        let mut d = ImportDescriptor::read(&reader, 0).unwrap();
        d.set_original_first_thunk(0x3100);
        d.set_first_thunk(0x2100);
        d.set_name(0x4100);
        d.set_time_date_stamp(9);
        d.set_forwarder_chain(8);
        assert_eq!(
            d.to_bytes(&INSTANCE).unwrap(),
            descriptor_bytes([0x3100, 9, 8, 0x4100, 0x2100])
        );
    }

    #[test]
    fn data_type_is_twenty_bytes() {
        assert_eq!(ImportDescriptor::new().to_data_type().unwrap().get_length(), SIZEOF);
    }
}
