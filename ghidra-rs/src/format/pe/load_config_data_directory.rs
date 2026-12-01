//! Port of `ghidra.app.util.bin.format.pe.LoadConfigDataDirectory`.
//!
//! **Markup not ported.** Java's `markup(...)` lays the load-config structure, the SEH handler
//! table, the control-flow-guard tables and the CHPE/ARM64EC/dynamic-relocation tables down as
//! listing data (the table-level pieces exist as
//! [`ControlFlowGuard`](crate::format::pe::control_flow_guard) markup, but the directory-level
//! driver does not). `parse` is complete.

use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::format::pe::data_directory::{directory_accessors, DataDirectoryBase};
use crate::format::pe::load_config_directory::LoadConfigDirectory;
use crate::format::pe::nt_header::NTHeader;

const NAME: &str = "IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG";

/// Port of `ghidra.app.util.bin.format.pe.LoadConfigDataDirectory`.
pub struct LoadConfigDataDirectory {
    base: DataDirectoryBase,
    lcd: Option<LoadConfigDirectory>,
}

directory_accessors!(LoadConfigDataDirectory, NAME);

impl LoadConfigDataDirectory {
    /// Port of `LoadConfigDataDirectory(NTHeader, BinaryReader)`, which also runs
    /// `DataDirectory.processDataDirectory`.
    pub fn new(nt: &NTHeader, reader: &mut BinaryReader) -> io::Result<Self> {
        let base = DataDirectoryBase::read(reader)?;
        let mut directory = LoadConfigDataDirectory { base, lcd: None };
        if directory.base.should_parse(nt, NAME, true) {
            directory.base.has_parsed = directory.parse(nt, reader)?;
        }
        Ok(directory)
    }

    /// Port of `getLoadConfigDirectory()`.
    pub fn get_load_config_directory(&self) -> Option<&LoadConfigDirectory> {
        self.lcd.as_ref()
    }

    /// Consumes the directory, returning the parsed load-config structure (what
    /// `OptionalHeader.processLoadConfig` does with `getLoadConfigDirectory()`).
    pub fn into_load_config_directory(self) -> Option<LoadConfigDirectory> {
        self.lcd
    }

    /// Port of `LoadConfigDataDirectory.parse()`.
    pub fn parse(&mut self, nt: &NTHeader, reader: &mut BinaryReader) -> io::Result<bool> {
        let ptr = self.base.get_pointer(nt);
        if ptr < 0 {
            return Ok(false);
        }
        self.lcd = Some(LoadConfigDirectory::new(reader, ptr as u64, nt)?);
        Ok(true)
    }
}
