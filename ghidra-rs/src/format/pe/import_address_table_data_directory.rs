//! Port of `ghidra.app.util.bin.format.pe.ImportAddressTableDataDirectory`.
//!
//! **Markup not ported** (Java only bookmarks the directory start); `parse` is complete.

use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::format::pe::data_directory::DataDirectoryBase;
use crate::format::pe::nt_header::{NTHeader, MAX_SANE_COUNT};
use crate::format::pe::thunk_data::ThunkData;
use crate::util::msg::Msg;

const NAME: &str = "IMAGE_DIRECTORY_ENTRY_IAT";

/// Port of `ghidra.app.util.bin.format.pe.ImportAddressTableDataDirectory`: the import address
/// table, split into one thunk array per null terminator.
#[derive(Debug, Clone)]
pub struct ImportAddressTableDataDirectory {
    base: DataDirectoryBase,
    thunk_data_set_list: Vec<Vec<ThunkData>>,
}

impl ImportAddressTableDataDirectory {
    /// Port of `ImportAddressTableDataDirectory(NTHeader, BinaryReader)`, which also runs
    /// `DataDirectory.processDataDirectory`.
    pub fn new(nt: &NTHeader, reader: &mut BinaryReader) -> io::Result<Self> {
        let base = DataDirectoryBase::read(reader)?;
        let mut directory = ImportAddressTableDataDirectory { base, thunk_data_set_list: Vec::new() };
        if directory.base.should_parse(nt, NAME, true) {
            directory.base.has_parsed = directory.parse(nt, reader)?;
        }
        Ok(directory)
    }

    /// Port of `getThunkDataSet(int)`. Panics on an out-of-range index, as Java throws.
    pub fn get_thunk_data_set(&self, index: usize) -> &[ThunkData] {
        &self.thunk_data_set_list[index]
    }

    /// The number of null-terminated thunk arrays found.
    pub fn get_thunk_data_set_count(&self) -> usize {
        self.thunk_data_set_list.len()
    }

    /// Port of `getDirectoryName()`.
    pub fn get_directory_name(&self) -> String {
        NAME.to_string()
    }

    /// Port of `DataDirectory.getVirtualAddress()`.
    pub fn get_virtual_address(&self) -> i32 {
        self.base.virtual_address
    }

    /// Port of `DataDirectory.setVirtualAddress(int)`.
    pub fn set_virtual_address(&mut self, addr: i32) {
        self.base.virtual_address = addr;
    }

    /// Port of `DataDirectory.getSize()`.
    pub fn get_size(&self) -> i32 {
        self.base.size
    }

    /// Port of `DataDirectory.setSize(int)`.
    pub fn set_size(&mut self, size: i32) {
        self.base.size = size;
    }

    /// Port of `DataDirectory.hasParsedCorrectly()`.
    pub fn has_parsed_correctly(&self) -> bool {
        self.base.has_parsed
    }

    /// Port of `DataDirectory.getPointer()`.
    pub fn get_pointer(&self, nt: &NTHeader) -> i32 {
        self.base.get_pointer(nt)
    }

    /// Port of `ImportAddressTableDataDirectory.parse()`.
    pub fn parse(&mut self, nt: &NTHeader, reader: &BinaryReader) -> io::Result<bool> {
        self.thunk_data_set_list = Vec::new();

        let mut ptr = self.base.get_pointer(nt);
        if ptr < 0 {
            return Ok(false);
        }

        let mut thunk_list: Vec<ThunkData> = Vec::new();

        if self.base.size > MAX_SANE_COUNT * 8 {
            Msg::error(
                "ImportAddressTableDataDirectory",
                &format!("Large ImportAddressTable not parsed, size = {}", self.base.size),
            );
            return Ok(false);
        }

        let is64 = nt.get_optional_header().is64bit();
        let mut tmp = self.base.size;
        while tmp > 0 {
            let thunk = ThunkData::read(reader, ptr as u64, is64)?;
            let struct_size = thunk.get_struct_size();
            if thunk.get_address_of_data() == 0 {
                self.thunk_data_set_list.push(std::mem::take(&mut thunk_list));
            } else {
                thunk_list.push(thunk);
            }
            ptr += struct_size;
            tmp -= struct_size;
        }
        Ok(true)
    }
}
