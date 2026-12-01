//! Port of `ghidra.app.util.bin.format.pe.BaseRelocationDataDirectory`.
//!
//! **Markup not ported** (it lays each relocation block down as listing data); `parse`, the
//! block accessors and the (PE-writer) mutators are complete.

use std::io;

use crate::app::util::bin::binary_reader::BinaryReader;
use crate::app::util::bin::byte_array_converter::ByteArrayConverter;
use crate::format::pe::base_relocation::BaseRelocation;
use crate::format::pe::data_directory::DataDirectoryBase;
use crate::format::pe::nt_header::NTHeader;
use crate::util::DataConverter;

const NAME: &str = "IMAGE_DIRECTORY_ENTRY_BASERELOC";

/// Port of `ghidra.app.util.bin.format.pe.BaseRelocationDataDirectory`.
#[derive(Debug, Clone)]
pub struct BaseRelocationDataDirectory {
    base: DataDirectoryBase,
    relocs: Vec<BaseRelocation>,
}

impl BaseRelocationDataDirectory {
    /// Port of `BaseRelocationDataDirectory(NTHeader, BinaryReader)`, which also runs
    /// `DataDirectory.processDataDirectory`.
    pub fn new(nt: &NTHeader, reader: &mut BinaryReader) -> io::Result<Self> {
        let base = DataDirectoryBase::read(reader)?;
        let mut directory = BaseRelocationDataDirectory { base, relocs: Vec::new() };
        if directory.base.should_parse(nt, NAME, true) {
            directory.base.has_parsed = directory.parse(nt, reader)?;
        }
        Ok(directory)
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

    /// Port of `BaseRelocationDataDirectory.parse()`: reads relocation blocks until the
    /// directory's `Size` is exhausted, or a block with a zero page address or an undersized
    /// block header is met.
    pub fn parse(&mut self, nt: &NTHeader, reader: &BinaryReader) -> io::Result<bool> {
        let mut addr = self.base.get_pointer(nt);
        if addr < 0 {
            return Ok(false);
        }

        let stop = addr.wrapping_add(self.base.size);
        let mut relocs_list = Vec::new();
        loop {
            if addr >= stop {
                break;
            }
            let br = BaseRelocation::read(reader, addr as u64)?;
            if br.get_virtual_address() == 0 {
                break;
            }
            if br.get_size_of_block() < crate::format::pe::base_relocation::IMAGE_SIZEOF_BASE_RELOCATION {
                break;
            }
            if br.get_size_of_block() == 0 {
                break;
            }
            addr = addr.wrapping_add(br.get_size_of_block());
            relocs_list.push(br);
        }
        self.relocs = relocs_list;
        Ok(true)
    }

    /// Port of `getBaseRelocations()`.
    pub fn get_base_relocations(&self) -> &[BaseRelocation] {
        &self.relocs
    }

    /// Port of `removeAllRelocations()`.
    pub fn remove_all_relocations(&mut self) {
        self.relocs.clear();
        self.base.size = 0;
    }

    /// Port of `createBaseRelocation(int)`.
    pub fn create_base_relocation(&self, va: i32) -> BaseRelocation {
        BaseRelocation::new(va)
    }

    /// Port of `addBaseRelocation(BaseRelocation)`.
    pub fn add_base_relocation(&mut self, reloc: BaseRelocation) {
        self.base.size += reloc.get_size_of_block();
        self.relocs.push(reloc);
    }
}

impl ByteArrayConverter for BaseRelocationDataDirectory {
    /// Port of `toBytes(DataConverter)`: every block, back to back.
    fn to_bytes(&self, dc: &dyn DataConverter) -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        for reloc in &self.relocs {
            bytes.extend(reloc.to_bytes(dc)?);
        }
        Ok(bytes)
    }
}

impl BaseRelocationDataDirectory {
    /// Port of `BaseRelocationDataDirectory.markup(...)` with `BaseRelocation.markup(...)`: each
    /// block's header and type/offset entries as listing data. **Not ported:** the directory
    /// bookmark, which `Program` cannot set.
    pub fn markup(
        &self,
        program: &dyn crate::program::model::listing::program::Program,
        is_binary: bool,
        monitor: &dyn crate::util::task::TaskMonitor,
        log: &crate::app::util::importer::message_log::MessageLog,
        nt: &NTHeader,
    ) -> Result<(), Box<dyn std::error::Error>> {
        use crate::app::util::bin::struct_converter::StructConverter;
        use crate::format::pe::pe_utils;
        use std::sync::Arc;

        monitor.set_message(&format!("{}: base relocation(s)...", crate::program::model::listing::program::Program::get_name(program)));
        let Some(mut addr) = pe_utils::get_markup_address(program, is_binary, nt, self.base.virtual_address) else {
            return Ok(());
        };
        if !program.get_memory().is_some_and(|m| m.contains(&addr)) {
            return Ok(());
        }
        for reloc in &self.relocs {
            if monitor.is_cancelled() {
                return Ok(());
            }
            // BaseRelocation.markup
            let header = reloc.to_data_type()?;
            let header_length = i64::from(header.get_length());
            pe_utils::create_data(program, &addr, Arc::from(header), log);
            let mut entry_addr = addr.add_wrap(header_length);
            for type_offset in reloc.get_type_offsets() {
                if monitor.is_cancelled() {
                    return Ok(());
                }
                let entry = type_offset.to_data_type()?;
                let entry_length = i64::from(entry.get_length());
                pe_utils::create_data(program, &entry_addr, Arc::from(entry), log);
                entry_addr = entry_addr.add_wrap(entry_length);
            }
            addr = addr.add_wrap(i64::from(reloc.get_size_of_block()));
        }
        Ok(())
    }
}
