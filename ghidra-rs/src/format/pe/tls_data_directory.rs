//! Port of `ghidra.app.util.bin.format.pe.TLSDataDirectory`.
//!
//! [`markup`](TLSDataDirectory::markup) lays the TLS structure and callback pointers down as
//! listing data and creates the `tls_callback_N`/`_tls_index` symbols and an external entry point
//! per callback. **Not ported:** the directory bookmark, which `Program` cannot set.

use std::io;
use std::sync::Arc;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::bin::struct_converter::StructConverter;
use crate::app::util::importer::message_log::MessageLog;
use crate::format::pe::data_directory::{directory_accessors, DataDirectoryBase};
use crate::format::pe::nt_header::NTHeader;
use crate::format::pe::pe_utils;
use crate::format::pe::tls_directory::TLSDirectory;
use crate::program::model::address::Address;
use crate::program::model::listing::program::Program;
use crate::program::model::symbol::{SourceType, SymbolTable};
use crate::util::task::TaskMonitor;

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

/// The most TLS callbacks `TLSDataDirectory.markup` follows ("cap # of TLS callbacks as a
/// precaution (1 is the norm)").
const MAX_TLS_CALLBACKS: i64 = 20;

impl TLSDataDirectory {
    /// Port of `TLSDataDirectory.markup(...)`: the `IMAGE_TLS_DIRECTORY`, a pointer and a
    /// `tls_callback_N` label (and external entry point) per callback, and the `_tls_index` label.
    pub fn markup(
        &self,
        program: &dyn Program,
        is_binary: bool,
        monitor: &dyn TaskMonitor,
        log: &MessageLog,
        nt: &NTHeader,
    ) -> Result<(), Box<dyn std::error::Error>> {
        monitor.set_message(&format!("{}: TLS...", Program::get_name(program)));
        let Some(addr) = pe_utils::get_markup_address(program, is_binary, nt, self.base.virtual_address) else {
            return Ok(());
        };
        if !program.get_memory().is_some_and(|m| m.contains(&addr)) {
            return Ok(());
        }
        let Some(tls) = &self.tls else { return Ok(()) };
        pe_utils::create_data(program, &addr, Arc::from(tls.to_data_type()?), log);

        let Some(image_base) = program.get_image_base() else { return Ok(()) };
        let space = image_base.space().clone();
        if tls.get_address_of_call_backs() != 0 {
            let Some(pointer) = pe_utils::default_pointer_data_type(program) else { return Ok(()) };
            let pointer_length = program.get_default_pointer_size();
            for i in 0..MAX_TLS_CALLBACKS {
                let next_callback_ptr_addr = Address::new(
                    space.clone(),
                    tls.get_address_of_call_backs().wrapping_add(i * i64::from(pointer_length)),
                );
                let callback = pe_utils::read_unsigned(program, &next_callback_ptr_addr, pointer_length as usize);
                let Some(callback) = callback.filter(|offset| *offset != 0) else { break };
                let next_callback_addr = Address::new(space.clone(), callback as i64);
                pe_utils::create_data(program, &next_callback_ptr_addr, pointer.clone(), log);
                if let Some(mut symbols) = program.get_symbol_table() {
                    let outcome = symbols
                        .create_label(&next_callback_addr, &format!("tls_callback_{i}"), SourceType::Imported)
                        .map(|_| ())
                        .and_then(|()| symbols.add_external_entry_point(&next_callback_addr));
                    if let Err(e) = outcome {
                        log.append_msg(format!("TLS: Failed to markup TLS callback functions: {e}"));
                        break;
                    }
                }
            }
        }
        if tls.get_address_of_index() != 0 {
            let index_ptr_addr = Address::new(space, tls.get_address_of_index());
            if let Some(mut symbols) = program.get_symbol_table() {
                if let Err(e) = symbols.create_label(&index_ptr_addr, "_tls_index", SourceType::Imported) {
                    log.append_msg(format!("TLS: Failed to markup TLS index: {e}"));
                }
            }
        }
        Ok(())
    }
}
