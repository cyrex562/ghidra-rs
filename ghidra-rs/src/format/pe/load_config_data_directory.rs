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

impl LoadConfigDataDirectory {
    /// Port of `LoadConfigDataDirectory.markup(...)`: the `IMAGE_LOAD_CONFIG_DIRECTORY`, the
    /// structured-exception-handler table and the control-flow-guard tables.
    ///
    /// **Not ported:** the plate comment on the SE handler table and the directory bookmark
    /// (`Program` cannot set either), and the CHPE/ARM64EC metadata and dynamic value relocation
    /// table markup, whose classes are not ported past their pointers.
    pub fn markup(
        &self,
        program: &dyn crate::program::model::listing::program::Program,
        is_binary: bool,
        monitor: &dyn crate::util::task::TaskMonitor,
        log: &crate::app::util::importer::message_log::MessageLog,
        nt: &NTHeader,
    ) -> Result<(), Box<dyn std::error::Error>> {
        use crate::app::util::bin::struct_converter::StructConverter;
        use crate::format::pe::nt_header::MAX_SANE_COUNT;
        use crate::format::pe::pe_utils;
        use crate::program::model::address::Address;
        use crate::program::model::data::ibo32_data_type::IBO32DataType;
        use crate::program::model::data::ibo64_data_type::IBO64DataType;
        use std::sync::Arc;

        monitor.set_message(&format!("{}: load config directory...", crate::program::model::listing::program::Program::get_name(program)));
        let Some(addr) = pe_utils::get_markup_address(program, is_binary, nt, self.base.virtual_address) else {
            return Ok(());
        };
        if !program.get_memory().is_some_and(|m| m.contains(&addr)) {
            return Ok(());
        }
        let Some(lcd) = &self.lcd else { return Ok(()) };
        pe_utils::create_data(program, &addr, Arc::from(lcd.to_data_type()?), log);

        // markupSeHandler
        let exception_count = lcd.get_se_handler_count();
        let exception_table = lcd.get_se_handler_table().wrapping_sub(nt.get_optional_header().get_image_base());
        if exception_count <= i64::from(MAX_SANE_COUNT) {
            if let Some(space) = pe_utils::default_space(program) {
                let mut table_addr = Address::new(space, self.base.va(nt, exception_table, is_binary));
                for _ in 0..exception_count {
                    if monitor.is_cancelled() {
                        return Ok(());
                    }
                    let data_type: Arc<dyn crate::program::model::data::data_type::DataType> =
                        if nt.get_optional_header().is64bit() { Arc::new(IBO64DataType::new()) } else { Arc::new(IBO32DataType::new()) };
                    let length = i64::from(data_type.get_length());
                    pe_utils::create_data(program, &table_addr, data_type, log);
                    table_addr = table_addr.add_wrap(length);
                }
            }
        }

        crate::format::pe::control_flow_guard::markup(lcd, program, log, nt);
        Ok(())
    }
}
