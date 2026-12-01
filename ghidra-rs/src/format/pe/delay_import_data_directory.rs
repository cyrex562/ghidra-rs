//! Port of `ghidra.app.util.bin.format.pe.DelayImportDataDirectory`.
//!
//! [`markup`](DelayImportDataDirectory::markup) lays down the descriptors, the thunk tables
//! (with `_IAT`/`_INT` labels) and the hint/name entries. **Not ported:** the EOL comments and the
//! directory bookmark, which `Program` cannot set.

use std::io;
use std::sync::Arc;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::bin::struct_converter::StructConverter;
use crate::app::util::importer::message_log::MessageLog;
use crate::format::pe::delay_import_descriptor::{DelayImportDescriptor, NAME as DELAY_DESCRIPTOR_NAME};
use crate::format::pe::pe_utils;
use crate::format::pe::thunk_data::ThunkData;
use crate::program::model::address::Address;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::dword_data_type::DWordDataType;
use crate::program::model::data::ibo32_data_type::IBO32DataType;
use crate::program::model::data::ibo64_data_type::IBO64DataType;
use crate::program::model::data::pointer32_data_type::Pointer32DataType;
use crate::program::model::data::pointer64_data_type::Pointer64DataType;
use crate::program::model::data::qword_data_type::QWordDataType;
use crate::program::model::listing::program::Program;
use crate::program::model::symbol::symbol_utilities::SymbolUtilities;
use crate::program::model::symbol::{SourceType, SymbolTable};
use crate::util::task::TaskMonitor;
use crate::format::pe::data_directory::{directory_accessors, DataDirectoryBase};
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

/// `SymbolUtilities` with its provided methods (`getAddressAppendedName`).
struct Utilities;
impl SymbolUtilities for Utilities {}

impl DelayImportDataDirectory {
    /// Port of `DelayImportDataDirectory.markup(...)`: each descriptor, its DLL name, the
    /// module-handle slot, the IAT, INT and (optional) bound and unload tables, and the
    /// hint/name entries.
    pub fn markup(
        &self,
        program: &dyn Program,
        is_binary: bool,
        monitor: &dyn TaskMonitor,
        log: &MessageLog,
        nt: &NTHeader,
    ) -> Result<(), Box<dyn std::error::Error>> {
        monitor.set_message(&format!("{}: delay import(s)...", Program::get_name(program)));
        let Some(mut addr) = pe_utils::get_markup_address(program, is_binary, nt, self.base.virtual_address) else {
            return Ok(());
        };
        if !program.get_memory().is_some_and(|m| m.contains(&addr)) {
            return Ok(());
        }
        let Some(space) = pe_utils::default_space(program) else { return Ok(()) };
        let image_base = nt.get_optional_header().get_image_base();
        for descriptor in &self.descriptors {
            if monitor.is_cancelled() {
                return Ok(());
            }
            // apply descriptor structure
            pe_utils::create_data(program, &addr, Arc::from(descriptor.to_data_type()?), log);
            Self::create_symbol(program, &addr, &Utilities.get_address_appended_name(DELAY_DESCRIPTOR_NAME, &addr));
            if !program.has_defined_data_at(&addr) {
                continue;
            }

            let at = |value: i64| -> Address { Self::delay_address(&self.base, nt, &space, is_binary, descriptor, value) };

            // create string for descriptor dll name
            let dll_name = at(descriptor.get_pointer_to_dll_name());
            pe_utils::create_terminated_string(program, &dll_name, log);

            let module_handle = at(descriptor.get_address_of_module_handle());
            Self::create_symbol(
                program,
                &module_handle,
                &Utilities.get_address_appended_name(&format!("{DELAY_DESCRIPTOR_NAME}_Module_Handle"), &module_handle),
            );

            let iat = at(descriptor.get_address_of_iat());
            Self::create_symbol(program, &iat, &Utilities.get_address_appended_name(&format!("{DELAY_DESCRIPTOR_NAME}_IAT"), &iat));
            self.markup_thunk(program, nt, is_binary, descriptor, descriptor.get_address_of_iat(), descriptor.get_thunks_iat(), true, monitor, log);

            let int = at(descriptor.get_address_of_int());
            Self::create_symbol(program, &int, &Utilities.get_address_appended_name(&format!("{DELAY_DESCRIPTOR_NAME}_INT"), &int));
            self.markup_thunk(program, nt, is_binary, descriptor, descriptor.get_address_of_int(), descriptor.get_thunks_int(), false, monitor, log);

            // This table is optional
            if descriptor.get_address_of_bound_iat() != 0 {
                let bound = at(descriptor.get_address_of_bound_iat());
                Self::create_symbol(
                    program,
                    &bound,
                    &Utilities.get_address_appended_name(&format!("{DELAY_DESCRIPTOR_NAME}_Bound_IAT"), &bound),
                );
                self.markup_thunk(program, nt, is_binary, descriptor, descriptor.get_address_of_bound_iat(), descriptor.get_thunks_bound_iat(), false, monitor, log);
            }

            // This table is optional
            if descriptor.get_address_of_original_iat() != 0 {
                let unload = at(descriptor.get_address_of_original_iat());
                Self::create_symbol(
                    program,
                    &unload,
                    &Utilities.get_address_appended_name(&format!("{DELAY_DESCRIPTOR_NAME}_Unload_IAT"), &unload),
                );
                self.markup_thunk(program, nt, is_binary, descriptor, descriptor.get_address_of_original_iat(), descriptor.get_thunks_unload_iat(), false, monitor, log);
            }

            // the hint/name entries
            for (thunk, ibn) in descriptor.get_import_by_name_map() {
                if monitor.is_cancelled() {
                    return Ok(());
                }
                let mut thunk_ptr = self.base.va(nt, thunk.get_address_of_data(), is_binary);
                if !descriptor.is_using_rva() {
                    thunk_ptr -= image_base;
                }
                pe_utils::create_data(program, &Address::new(space.clone(), thunk_ptr), Arc::from(ibn.to_data_type()?), log);
            }

            addr = addr.add_wrap(i64::from(descriptor.sizeof()));
        }
        Ok(())
    }

    /// `DelayImportDataDirectory.addr(AddressSpace, boolean, DelayImportDescriptor, long)`: the
    /// address a descriptor field (an RVA or, without the RVA attribute, a virtual address) names.
    fn delay_address(
        base: &DataDirectoryBase,
        nt: &NTHeader,
        space: &Arc<crate::program::model::address::AddressSpace>,
        is_binary: bool,
        descriptor: &DelayImportDescriptor,
        mut value: i64,
    ) -> Address {
        let image_base = nt.get_optional_header().get_image_base();
        if !is_binary {
            return Address::new(space.clone(), if descriptor.is_using_rva() { value.wrapping_add(image_base) } else { value });
        }
        if !descriptor.is_using_rva() {
            value = value.wrapping_sub(image_base);
        }
        Address::new(space.clone(), base.va(nt, value, is_binary))
    }

    /// `DelayImportDataDirectory.createSymbol(Program, Address, String)`: failures are ignored.
    fn create_symbol(program: &dyn Program, addr: &Address, name: &str) {
        if let Some(mut symbols) = program.get_symbol_table() {
            let _ = symbols.create_label(addr, name, SourceType::Imported);
        }
    }

    /// `DelayImportDataDirectory.markupThunk(...)`: the thunks of one table at `ptr`. A by-ordinal
    /// or empty thunk is an integer, an IAT entry a pointer, any other an image-base offset.
    #[allow(clippy::too_many_arguments)]
    fn markup_thunk(
        &self,
        program: &dyn Program,
        nt: &NTHeader,
        is_binary: bool,
        descriptor: &DelayImportDescriptor,
        ptr: i64,
        thunks: &[ThunkData],
        is_iat: bool,
        monitor: &dyn TaskMonitor,
        log: &MessageLog,
    ) {
        let Some(space) = pe_utils::default_space(program) else { return };
        let is64 = nt.get_optional_header().is64bit();
        let mut thunk_ptr = self.base.va(nt, ptr, is_binary);
        if !descriptor.is_using_rva() {
            thunk_ptr -= nt.get_optional_header().get_image_base();
        }
        for thunk in thunks {
            if monitor.is_cancelled() {
                return;
            }
            let data_type: Arc<dyn DataType> = if thunk.is_ordinal() || thunk.get_address_of_data() == 0 {
                if is64 { QWordDataType::data_type() } else { DWordDataType::data_type() }
            } else if is_iat {
                if is64 { Pointer64DataType::data_type() } else { Pointer32DataType::data_type() }
            } else if is64 {
                Arc::new(IBO64DataType::new()) as Arc<dyn DataType>
            } else {
                Arc::new(IBO32DataType::new()) as Arc<dyn DataType>
            };
            pe_utils::create_data(program, &Address::new(space.clone(), thunk_ptr), data_type, log);
            thunk_ptr += i64::from(thunk.get_struct_size());
        }
    }
}
