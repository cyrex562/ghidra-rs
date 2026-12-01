//! Port of `ghidra.app.util.bin.format.pe.ImportDataDirectory`.
//!
//! [`markup`](ImportDataDirectory::markup) lays down the descriptor array, the DLL-name and
//! hint/name strings and the import name/address tables as listing data, and (for self-importing
//! images) rewrites the thunk bytes in memory, as Java's does. **Not ported:** the plate and EOL
//! comments and the directory bookmark, which `Program` has no way to set.

use std::fmt;
use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::format::pe::data_directory::DataDirectoryBase;
use crate::format::pe::import_by_name::ImportByName;
use crate::format::pe::import_descriptor::{self, ImportDescriptor};
use crate::format::pe::import_info::ImportInfo;
use crate::app::util::importer::message_log::MessageLog;
use crate::format::pe::nt_header::{NTHeader, MAX_SANE_COUNT};
use crate::format::pe::optional_header::IMAGE_DIRECTORY_ENTRY_EXPORT;
use crate::format::pe::pe_utils;
use crate::format::pe::thunk_data::ThunkData;
use crate::program::model::address::Address;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::dword_data_type::DWordDataType;
use crate::program::model::data::qword_data_type::QWordDataType;
use crate::program::model::data::word_data_type::WordDataType;
use crate::program::model::listing::program::Program;
use crate::util::msg::Msg;
use crate::util::task::TaskMonitor;
use std::sync::Arc;

const NAME: &str = "IMAGE_DIRECTORY_ENTRY_IMPORT";

/// Port of `ghidra.app.util.bin.format.pe.ImportDataDirectory`: the table of imported DLLs and,
/// per DLL, the functions imported from it.
#[derive(Debug, Clone)]
pub struct ImportDataDirectory {
    base: DataDirectoryBase,
    descriptors: Vec<ImportDescriptor>,
    imports: Vec<ImportInfo>,
}

impl ImportDataDirectory {
    /// Port of `ImportDataDirectory(NTHeader, BinaryReader)`, which also runs
    /// `DataDirectory.processDataDirectory`. `validateSize()` is `false` for this directory.
    pub fn new(nt: &NTHeader, reader: &mut BinaryReader) -> io::Result<Self> {
        let base = DataDirectoryBase::read(reader)?;
        let mut directory = ImportDataDirectory { base, descriptors: Vec::new(), imports: Vec::new() };
        if directory.base.should_parse(nt, NAME, false) {
            directory.base.has_parsed = directory.parse(nt, reader)?;
        }
        Ok(directory)
    }

    /// Port of `getImports()`: one entry per imported function.
    pub fn get_imports(&self) -> &[ImportInfo] {
        &self.imports
    }

    /// Port of `getImportDescriptors()`: one entry per imported DLL.
    pub fn get_import_descriptors(&self) -> &[ImportDescriptor] {
        &self.descriptors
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

    /// Port of `ImportDataDirectory.parse()`.
    ///
    /// Like Java, a structural failure (`return false`) discards everything read so far, leaving
    /// the directory with no descriptors and no imports; an I/O failure reading a descriptor,
    /// DLL name or hint/name entry is returned as an error.
    pub fn parse(&mut self, nt: &NTHeader, reader: &BinaryReader) -> io::Result<bool> {
        let mut import_list: Vec<ImportInfo> = Vec::new();
        let mut descriptors_list: Vec<ImportDescriptor> = Vec::new();

        let mut ptr = self.base.get_pointer(nt);
        if ptr < 0 {
            return Ok(false);
        }

        let is64 = nt.get_optional_header().is64bit();
        let mut id = ImportDescriptor::read(reader, ptr as u64)?;
        while !id.is_null_entry() {
            ptr += import_descriptor::SIZEOF;

            if descriptors_list.len() as i32 > MAX_SANE_COUNT {
                Msg::error("ImportDataDirectory", &"Too many import descriptors");
                return Ok(false);
            }

            if id.get_name() == 0 && id.get_time_date_stamp() == 0 {
                descriptors_list.push(id);
                break;
            }

            let tmp_ptr = nt.rva_to_pointer(id.get_name());
            if tmp_ptr < 0 {
                descriptors_list.push(id);
                id = ImportDescriptor::read(reader, ptr as u64)?;
                continue;
            }

            let dll_name = reader.read_ascii_string(tmp_ptr as u64)?;
            id.set_dll(dll_name.clone());

            if id.get_original_first_thunk() == 0 && id.get_first_thunk() == 0 {
                return Ok(false);
            }

            let mut intptr: i32 = -1;
            if id.get_original_first_thunk() != 0 {
                intptr = nt.rva_to_pointer(id.get_original_first_thunk());
            }
            if intptr < 0 {
                intptr = nt.rva_to_pointer(id.get_first_thunk());
            }
            if intptr < 0 {
                Msg::error(
                    "ImportDataDirectory",
                    &format!("Invalid RVA {:x} : {:x}", id.get_original_first_thunk(), id.get_first_thunk()),
                );
                return Ok(false);
            }

            let mut iatptr = nt.rva_to_pointer(id.get_first_thunk());
            let mut next_pos_to_create_external_ref: i32 = 0;

            loop {
                if !nt.check_pointer(intptr as i64) {
                    Msg::error("ImportDataDirectory", &format!("Invalid file index {intptr:x}"));
                    break;
                }
                if !nt.check_pointer(iatptr as i64) {
                    Msg::error("ImportDataDirectory", &format!("Invalid file index {iatptr:x}"));
                    break;
                }

                let mut int_thunk = ThunkData::read(reader, intptr as u64, is64)?;
                intptr += int_thunk.get_struct_size();
                let iat_thunk = ThunkData::read(reader, iatptr as u64, is64)?;
                iatptr += iat_thunk.get_struct_size();

                if int_thunk.get_address_of_data() == 0 {
                    break;
                }

                let addr = id.get_first_thunk().wrapping_add(next_pos_to_create_external_ref);
                next_pos_to_create_external_ref += int_thunk.get_struct_size();

                let bound_name: String;
                let ordinal: i64;
                if int_thunk.is_ordinal() {
                    ordinal = int_thunk.get_ordinal();
                    bound_name = format!("Ordinal_{ordinal}");
                } else {
                    let ptr_to_data = nt.rva_to_pointer(int_thunk.get_address_of_data() as i32);
                    if ptr_to_data < 0 {
                        Msg::error(
                            "ImportDataDirectory",
                            &format!("Invalid RVA {:x}", int_thunk.get_address_of_data()),
                        );
                        id.add_import_name_table_thunk_data(int_thunk);
                        id.add_import_address_table_thunk_data(iat_thunk);
                        break;
                    }
                    let ibn = ImportByName::read(reader, ptr_to_data as u64)?;
                    bound_name = ibn.get_name().to_string();
                    ordinal = ibn.get_hint() as i64;
                    int_thunk.set_import_by_name(ibn);
                }

                let mut cmt = String::new();
                if ordinal != -1 {
                    cmt.push_str(&format!("{ordinal}  "));
                }
                cmt.push_str(&format!("{bound_name}  "));
                if id.is_bound() {
                    cmt.push_str(&format!("[Bound to: 0x{:x}]", iat_thunk.get_address_of_data()));
                } else {
                    cmt.push_str("<<not bound>>");
                }

                if import_list.len() as i32 > MAX_SANE_COUNT {
                    Msg::error("ImportDataDirectory", &"Too many imports");
                    return Ok(false);
                }

                id.add_import_name_table_thunk_data(int_thunk);
                id.add_import_address_table_thunk_data(iat_thunk);
                import_list.push(ImportInfo::new(
                    addr as u32,
                    cmt,
                    dll_name.clone(),
                    bound_name,
                    id.is_bound(),
                ));
            }

            descriptors_list.push(id);
            match ImportDescriptor::read(reader, ptr as u64) {
                Ok(next) => id = next,
                Err(_) => {
                    self.imports = import_list;
                    self.descriptors = descriptors_list;
                    return Ok(true);
                }
            }
        }

        self.imports = import_list;
        self.descriptors = descriptors_list;
        Ok(true)
    }
}

impl ImportDataDirectory {
    /// Port of `ImportDataDirectory.markup(...)`: the import descriptors (five `DWORD`s each), the
    /// DLL names, the import name table, the import address table and the hint/name entries.
    ///
    /// The IAT slots become pointer data in a program (what `PeLoader.processImports` then gives
    /// external references), `QWORD`/`DWORD` data in a binary.
    pub fn markup(
        &self,
        program: &dyn Program,
        is_binary: bool,
        monitor: &dyn TaskMonitor,
        log: &MessageLog,
        nt: &NTHeader,
    ) -> Result<(), Box<dyn std::error::Error>> {
        if !self.base.has_parsed {
            return Ok(());
        }
        monitor.set_message(&format!("[{}]: import(s)...", Program::get_name(program)));
        let Some(mut addr) = pe_utils::get_markup_address(program, is_binary, nt, self.base.virtual_address) else {
            return Ok(());
        };
        if !program.get_memory().is_some_and(|m| m.contains(&addr)) {
            return Ok(());
        }
        let Some(space) = pe_utils::default_space(program) else { return Ok(()) };
        let at = |offset: i64| Address::new(space.clone(), offset);
        let is64 = nt.get_optional_header().is64bit();
        let dword: Arc<dyn DataType> = DWordDataType::data_type();
        let word: Arc<dyn DataType> = WordDataType::data_type();
        let pointer_sized: Arc<dyn DataType> = if is64 { QWordDataType::data_type() } else { dword.clone() };

        for descriptor in &self.descriptors {
            if monitor.is_cancelled() {
                break;
            }
            for _ in 0..5 {
                pe_utils::create_data(program, &addr, dword.clone(), log);
                addr = addr.add_wrap(4);
            }
            if descriptor.get_name() == 0 && descriptor.get_time_date_stamp() == 0 {
                continue;
            }

            let dll = descriptor.get_dll().unwrap_or_default();
            let self_import = dll.starts_with(&Program::get_name(program));
            if self_import {
                Msg::warn(
                    "ImportDataDirectory",
                    &format!("{} potentially modified via import of local exports", Program::get_name(program)),
                );
            }

            let name_address = at(self.base.va(nt, i64::from(descriptor.get_name()), is_binary));
            pe_utils::create_terminated_string(program, &name_address, log);

            let mut intptr = if descriptor.get_original_first_thunk() != 0 {
                descriptor.get_original_first_thunk()
            } else {
                descriptor.get_first_thunk()
            };
            let mut iatptr = descriptor.get_first_thunk();

            let thunks = descriptor.get_import_name_table_thunk_data();
            for (j, thunk) in thunks.iter().enumerate() {
                if monitor.is_cancelled() {
                    break;
                }

                // markupINT
                let int_address = at(self.base.va(nt, i64::from(intptr), is_binary));
                let int_type = if intptr == iatptr && !is_binary {
                    pe_utils::default_pointer_data_type(program).unwrap_or_else(|| pointer_sized.clone())
                } else {
                    pointer_sized.clone()
                };
                pe_utils::create_data(program, &int_address, int_type, log);

                // markupIAT
                let iat_address = at(self.base.va(nt, i64::from(iatptr), is_binary));
                match pe_utils::read_unsigned(program, &iat_address, 4) {
                    Some(value) => {
                        if value != 0 {
                            let iat_type = if is_binary {
                                pointer_sized.clone()
                            } else {
                                pe_utils::default_pointer_data_type(program).unwrap_or_else(|| pointer_sized.clone())
                            };
                            pe_utils::create_data(program, &iat_address, iat_type, log);
                        }
                    }
                    None => {
                        Msg::error(
                            "ImportDataDirectory",
                            &format!("Invalid memory access for iaptr {iatptr:x}"),
                        );
                        break;
                    }
                }

                // the import-of-export case: point the thunk at the export it names
                if self_import {
                    self.point_thunk_at_export(program, nt, j, intptr, is_binary, &at);
                }

                intptr = intptr.wrapping_add(thunk.get_struct_size());
                iatptr = iatptr.wrapping_add(thunk.get_struct_size());

                if !thunk.is_ordinal() && thunk.get_import_by_name().is_some() {
                    let ibn_address = at(self.base.va(nt, thunk.get_address_of_data(), is_binary));
                    pe_utils::create_data(program, &ibn_address, word.clone(), log);
                    if let Ok(name_address) = ibn_address.add(2) {
                        pe_utils::create_terminated_string(program, &name_address, log);
                    }
                }
            }
        }
        Ok(())
    }

    /// The "import-of-export" hack of `markup`: writes the address of the `j`th export of this
    /// image's own export directory over the thunk at `intptr`.
    fn point_thunk_at_export(
        &self,
        program: &dyn Program,
        nt: &NTHeader,
        j: usize,
        intptr: i32,
        is_binary: bool,
        at: &dyn Fn(i64) -> Address,
    ) {
        let export = nt
            .get_optional_header()
            .get_data_directories()
            .get(IMAGE_DIRECTORY_ENTRY_EXPORT)
            .and_then(Option::as_ref)
            .and_then(|d| d.as_export())
            .and_then(|e| e.get_exports().get(j));
        let Some(export) = export else { return };
        let thunk_address = at(self.base.va(nt, i64::from(intptr), is_binary));
        let bytes: Vec<u8> = if nt.get_optional_header().is64bit() {
            (export.address() as i64).to_le_bytes().to_vec()
        } else {
            (export.address() as i32).to_le_bytes().to_vec()
        };
        match program.get_memory_mut() {
            Some(mut memory) => {
                if memory.set_bytes(&thunk_address, &bytes).is_err() {
                    Msg::warn("ImportDataDirectory", &format!("Unable to convert {thunk_address}"));
                }
            }
            None => Msg::warn("ImportDataDirectory", &format!("Unable to convert {thunk_address}")),
        }
    }
}

impl fmt::Display for ImportDataDirectory {
    /// Port of `toString()`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "\t\tImport Directory: [{}]", self.base.summary())?;
        for info in &self.imports {
            writeln!(f, "\t\t\t0x{:x}  {} {}", info.address(), info.dll(), info.name())?;
        }
        Ok(())
    }
}
