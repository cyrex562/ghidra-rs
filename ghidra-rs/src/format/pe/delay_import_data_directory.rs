//! Port of `ghidra.app.util.bin.format.pe.DelayImportDataDirectory`.
//!
//! **Markup not ported** (descriptors, thunk tables, `_IAT`/`_INT` labels and hint/name entries
//! as listing data and symbols); `parse` is complete.

use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::format::pe::data_directory::{directory_accessors, DataDirectoryBase};
use crate::format::pe::delay_import_descriptor::DelayImportDescriptor;
use crate::format::pe::nt_header::NTHeader;

const NAME: &str = "IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT";

/// Port of `ghidra.app.util.bin.format.pe.DelayImportDataDirectory`.
#[derive(Debug, Clone)]
pub struct DelayImportDataDirectory {
    base: DataDirectoryBase,
    descriptors: Vec<DelayImportDescriptor>,
}

directory_accessors!(DelayImportDataDirectory, NAME);

impl DelayImportDataDirectory {
    /// Port of `DelayImportDataDirectory(NTHeader, BinaryReader)`, which also runs
    /// `DataDirectory.processDataDirectory`.
    pub fn new(nt: &NTHeader, reader: &mut BinaryReader) -> io::Result<Self> {
        let base = DataDirectoryBase::read(reader)?;
        let mut directory = DelayImportDataDirectory { base, descriptors: Vec::new() };
        if directory.base.should_parse(nt, NAME, true) {
            directory.base.has_parsed = directory.parse(nt, reader)?;
        }
        Ok(directory)
    }

    /// Port of `getDelayImportDescriptors()`.
    pub fn get_delay_import_descriptors(&self) -> &[DelayImportDescriptor] {
        &self.descriptors
    }

    /// Port of `DelayImportDataDirectory.parse()`: reads descriptors until an invalid one or one
    /// with no DLL name.
    pub fn parse(&mut self, nt: &NTHeader, reader: &BinaryReader) -> io::Result<bool> {
        let mut ptr = self.base.get_pointer(nt);
        if ptr < 0 {
            return Ok(false);
        }

        let mut list = Vec::new();
        loop {
            let did = DelayImportDescriptor::read(nt, reader, ptr)?;
            if !did.is_valid() || did.get_pointer_to_dll_name() == 0 {
                break;
            }
            ptr = ptr.wrapping_add(did.sizeof());
            list.push(did);
        }
        self.descriptors = list;
        Ok(true)
    }
}
