//! Port of `ghidra.app.util.bin.format.pe.ArchitectureDataDirectory`.
//!
//! **Markup not ported** (Java bookmarks the start and lays the structure down as listing data);
//! `parse` and `toDataType` are complete.

use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::bin::struct_converter::{StructConverter, ToDataTypeError};
use crate::format::pe::data_directory::{directory_accessors, DataDirectoryBase};
use crate::format::pe::nt_header::NTHeader;
use crate::format::pe::pe_type_builder as tb;
use crate::program::model::data::composite::Composite;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::string_data_type::StringDataType;
use crate::util::msg::Msg;

const NAME: &str = "IMAGE_DIRECTORY_ENTRY_ARCHITECTURE";

/// Port of `ghidra.app.util.bin.format.pe.ArchitectureDataDirectory`: a copyright string.
#[derive(Debug, Clone)]
pub struct ArchitectureDataDirectory {
    base: DataDirectoryBase,
    copyright: Option<String>,
}

directory_accessors!(ArchitectureDataDirectory, NAME);

impl ArchitectureDataDirectory {
    /// Port of `ArchitectureDataDirectory(NTHeader, BinaryReader)`, which also runs
    /// `DataDirectory.processDataDirectory`.
    pub fn new(nt: &NTHeader, reader: &mut BinaryReader) -> io::Result<Self> {
        let base = DataDirectoryBase::read(reader)?;
        let mut directory = ArchitectureDataDirectory { base, copyright: None };
        if directory.base.should_parse(nt, NAME, true) {
            directory.base.has_parsed = directory.parse(nt, reader)?;
        }
        Ok(directory)
    }

    /// Port of `ArchitectureDataDirectory.parse()`: reads the (trimmed) copyright string of at
    /// most 1000 bytes.
    pub fn parse(&mut self, nt: &NTHeader, reader: &BinaryReader) -> io::Result<bool> {
        let ptr = self.base.get_pointer(nt);
        if ptr < 0 {
            return Ok(false);
        }
        if self.base.size > 1000 {
            Msg::info(
                "ArchitectureDataDirectory",
                &format!("Requesting ASCII string of size {}", self.base.size),
            );
            return Ok(false);
        }
        let text = reader.read_ascii_string_fixed(ptr as u64, self.base.size as usize)?;
        self.copyright = Some(text.trim_matches(|c: char| c <= ' ').to_string());
        Ok(true)
    }

    /// Port of `getCopyright()`.
    pub fn get_copyright(&self) -> Option<&str> {
        self.copyright.as_deref()
    }
}

impl StructConverter for ArchitectureDataDirectory {
    /// Port of `toDataType()`.
    fn to_data_type(&self) -> Result<Box<dyn DataType>, ToDataTypeError> {
        let mut s = tb::new_struct(NAME);
        if self.base.size > 0 {
            s.add_with_length_and_name(
                Box::new(StringDataType::new(None)),
                self.base.size,
                Some("Copyright".to_string()),
                None,
            )
            .map_err(tb::invalid)?;
        }
        tb::finish_struct(s)
    }
}

impl ArchitectureDataDirectory {
    /// Port of `ArchitectureDataDirectory.markup(...)`: the architecture data as listing data.
    /// **Not ported:** the directory bookmark, which `Program` cannot set.
    pub fn markup(
        &self,
        program: &dyn crate::program::model::listing::program::Program,
        is_binary: bool,
        monitor: &dyn crate::util::task::TaskMonitor,
        log: &crate::app::util::importer::message_log::MessageLog,
        nt: &NTHeader,
    ) -> Result<(), Box<dyn std::error::Error>> {
        monitor.set_message(&format!("{}: architecture...", crate::program::model::listing::program::Program::get_name(program)));
        let Some(addr) = crate::format::pe::pe_utils::get_markup_address(program, is_binary, nt, self.base.virtual_address) else {
            return Ok(());
        };
        if !program.get_memory().is_some_and(|m| m.contains(&addr)) {
            return Ok(());
        }
        crate::format::pe::pe_utils::create_data(program, &addr, std::sync::Arc::from(self.to_data_type()?), log);
        Ok(())
    }
}
