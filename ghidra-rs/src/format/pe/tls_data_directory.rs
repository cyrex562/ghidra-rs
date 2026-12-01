//! Port of `ghidra.app.util.bin.format.pe.TLSDataDirectory`.
//!
//! **Markup not ported** (Java lays the TLS structure and callback pointers down as listing data
//! and creates `tls_callback_N`/`_tls_index` symbols and an external entry point per callback);
//! `parse` is complete.

use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::format::pe::data_directory::{directory_accessors, DataDirectoryBase};
use crate::format::pe::nt_header::NTHeader;
use crate::format::pe::tls_directory::TLSDirectory;

const NAME: &str = "IMAGE_DIRECTORY_ENTRY_TLS";

/// Port of `ghidra.app.util.bin.format.pe.TLSDataDirectory`.
#[derive(Debug, Clone)]
pub struct TLSDataDirectory {
    base: DataDirectoryBase,
    tls: Option<TLSDirectory>,
}

directory_accessors!(TLSDataDirectory, NAME);

impl TLSDataDirectory {
    /// Port of `TLSDataDirectory(NTHeader, BinaryReader)`, which also runs
    /// `DataDirectory.processDataDirectory`.
    pub fn new(nt: &NTHeader, reader: &mut BinaryReader) -> io::Result<Self> {
        let base = DataDirectoryBase::read(reader)?;
        let mut directory = TLSDataDirectory { base, tls: None };
        if directory.base.should_parse(nt, NAME, true) {
            directory.base.has_parsed = directory.parse(nt, reader)?;
        }
        Ok(directory)
    }

    /// Port of `getTLSDirectory()`: the parsed TLS directory, if there is one.
    pub fn get_tls_directory(&self) -> Option<&TLSDirectory> {
        self.tls.as_ref()
    }

    /// Port of `TLSDataDirectory.parse()`.
    pub fn parse(&mut self, nt: &NTHeader, reader: &BinaryReader) -> io::Result<bool> {
        let ptr = self.base.get_pointer(nt);
        if ptr < 0 {
            return Ok(false);
        }
        self.tls = Some(TLSDirectory::read(reader, ptr as u64, nt.get_optional_header().is64bit())?);
        Ok(true)
    }
}
