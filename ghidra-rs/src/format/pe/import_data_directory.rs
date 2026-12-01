//! Port of `ghidra.app.util.bin.format.pe.ImportDataDirectory`.
//!
//! **Markup not ported.** Java's `markup(...)` lays down the descriptor array, the DLL-name and
//! hint/name strings and the import name/address tables as listing data with plate/EOL comments,
//! and (for self-importing images) rewrites bytes in memory. [`parse`](ImportDataDirectory::parse)
//! -- everything the loader needs to create external symbols -- is complete; the listing markup
//! is not.

use std::fmt;
use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::format::pe::data_directory::DataDirectoryBase;
use crate::format::pe::import_by_name::ImportByName;
use crate::format::pe::import_descriptor::{self, ImportDescriptor};
use crate::format::pe::import_info::ImportInfo;
use crate::format::pe::nt_header::{NTHeader, MAX_SANE_COUNT};
use crate::format::pe::thunk_data::ThunkData;
use crate::util::msg::Msg;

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
