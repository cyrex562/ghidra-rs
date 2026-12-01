//! Port of `ghidra.app.util.bin.format.pe.GlobalPointerDataDirectory`.
//!
//! **Markup not ported** (Java only bookmarks the directory start); `parse` is complete.

use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::format::pe::data_directory::{directory_accessors, DataDirectoryBase};
use crate::format::pe::nt_header::NTHeader;

const NAME: &str = "IMAGE_DIRECTORY_ENTRY_GLOBALPTR";

/// Port of `ghidra.app.util.bin.format.pe.GlobalPointerDataDirectory`: the RVA of the global
/// pointer register value (IA-64/MIPS images).
#[derive(Debug, Clone)]
pub struct GlobalPointerDataDirectory {
    base: DataDirectoryBase,
}

directory_accessors!(GlobalPointerDataDirectory, NAME);

impl GlobalPointerDataDirectory {
    /// Port of `GlobalPointerDataDirectory(NTHeader, BinaryReader)`, which also runs
    /// `DataDirectory.processDataDirectory`.
    pub fn new(nt: &NTHeader, reader: &mut BinaryReader) -> io::Result<Self> {
        let base = DataDirectoryBase::read(reader)?;
        let mut directory = GlobalPointerDataDirectory { base };
        if directory.base.should_parse(nt, NAME, true) {
            directory.base.has_parsed = directory.parse(nt);
        }
        Ok(directory)
    }

    /// Port of `GlobalPointerDataDirectory.parse()`: succeeds when the RVA resolves.
    pub fn parse(&self, nt: &NTHeader) -> bool {
        self.base.get_pointer(nt) >= 0
    }
}
