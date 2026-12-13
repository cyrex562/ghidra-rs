//! `ElfProgramBuilder` listing markup: the data Ghidra lays over the ELF structures it loads.
//!
//! # What is ported
//!
//! `markupElfHeader`, `markupProgramHeaders`, `markupSectionHeaders`, `markupDynamicTable`
//! (with `addDynamicMemoryReference`: the DATA reference and `__DT_*` label of an address-valued
//! entry), `markupInterpreter`, `processStringTables` / `markupStringTable`, `markupSymbolTable`,
//! `markupRelocationTable`, `markupHashTable`, `markupGnuHashTable`, `markupGnuXHashTable`,
//! `processGNU` (the `.gnu.version` words), and the `createData` they all go through. Also the
//! IMPORTED DATA operand references from the header structure fields to the addresses they hold
//! (`addElfHeaderReferenceMarkup` for `e_phoff`, `e_shoff` and, from `processEntryPoints`,
//! `e_entry`; each loaded program header's `p_vaddr`; each section header's `sh_addr`). They
//! matter downstream: `OperandReferenceAnalyzer` follows the `p_vaddr` reference to make a
//! pointer at the segment start, and the `sh_addr` reference of `.debug_str` makes a string at
//! its start.
//!
//! # Not yet ported
//!
//! * The end-of-line comments Java puts on the created data and its components: the ported
//!   listing has no comment store.

use std::sync::Arc;

use super::{ElfLoadError, ElfProgramBuilder};
use crate::app::util::bin::struct_converter::StructConverter;
use crate::app::util::opinion::elf_loader_options_factory as options_factory;
use crate::format::elf::elf_dynamic_type::{dt_gnu_hash, dt_gnu_xhash, dt_hash, dt_versym, ElfDynamicValueType};
use crate::format::elf::elf_file_section::ElfFileSection;
use crate::format::elf::elf_load_helper::ElfLoadHelper;
use crate::format::elf::elf_program_header_constants::{PT_INTERP, PT_LOAD, PT_NULL};
use crate::format::elf::elf_section_header::ElfSectionHeader;
use crate::format::elf::elf_section_header_constants::{DOT_INTERP, SHT_GNU_VERSYM, SHT_NOBITS, SHT_SYMTAB_SHNDX};
use crate::program::model::address::Address;
use crate::program::model::data::array_data_type::ArrayDataType;
use crate::program::model::data::structure::Structure;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::dword_data_type::DWordDataType;
use crate::program::model::data::qword_data_type::QWordDataType;
use crate::program::model::data::string_utf8_data_type::StringUTF8DataType;
use crate::program::model::data::terminated_string_data_type::TerminatedStringDataType;
use crate::program::model::data::word_data_type::WordDataType;
use crate::program::model::symbol::{RefType, SourceType};
use crate::util::task::{DummyMonitor, TaskMonitor};
use crate::app::util::opinion::memory_section_resolver::MemorySectionResolver;
use crate::program::model::mem::MemoryBlock;
use super::ElfLoadable;

/// `ELF_HEADER_BLOCK_NAME`.
const ELF_HEADER_BLOCK_NAME: &str = "_elfHeader";
/// `ELF_PROGRAM_HEADERS_BLOCK_NAME`.
const ELF_PROGRAM_HEADERS_BLOCK_NAME: &str = "_elfProgramHeaders";
/// `ELF_SECTION_HEADERS_BLOCK_NAME`.
const ELF_SECTION_HEADERS_BLOCK_NAME: &str = "_elfSectionHeaders";

impl ElfProgramBuilder<'_> {
    /// Mirrors `findLoadAddress(long fileOffset, long headerSize)`: the load address of the file
    /// range `[file_offset, file_offset + header_size)` if one section (first) or segment holds
    /// it wholly and is loaded, `None` otherwise.
    pub(super) fn find_load_address_at_offset(&self, file_offset: i64, header_size: i64) -> std::option::Option<Address> {
        let header_end = file_offset + header_size - 1;
        for section in self.elf.get_sections() {
            if section.get_type() == SHT_NOBITS as i32 || section.is_invalid_offset() {
                continue;
            }
            let start = section.get_offset();
            let end = start + section.get_size() - 1;
            if file_offset >= start && header_end <= end {
                if let Some(addr) = self.find_load_address(section, file_offset - start) {
                    return Some(addr);
                }
            }
        }
        let mut found = None;
        for segment in self.elf.get_program_headers() {
            if segment.get_type() == PT_NULL as i32 || segment.is_invalid_offset() {
                continue;
            }
            let start = segment.get_offset();
            let end = start + segment.get_file_size() - 1;
            if file_offset >= start && header_end <= end {
                found = self.find_load_address(segment, file_offset - start);
                if found.is_some() && segment.get_type() == PT_LOAD as i32 {
                    return found;
                }
            }
        }
        found
    }

    /// Mirrors `createData(Address, DataType)`: defines `data_type` at `address` unless data of an
    /// equivalent type is already there. Returns whether data of that type is defined at
    /// `address` afterwards; a conflict is logged, as Java does.
    pub(super) fn create_markup_data(&self, address: &Address, data_type: Arc<dyn DataType>) -> bool {
        let Some(db) = self.program.as_program_db() else {
            self.phase2_unavailable("data creation");
            return false;
        };
        {
            let listing = db.get_listing_store();
            let listing = listing.read().unwrap_or_else(|p| p.into_inner());
            if let Some(existing) = listing.defined_data_at(address) {
                if data_type.is_equivalent(existing.data_type().as_ref()) {
                    return true;
                }
            }
        }
        match db.create_data_clearing_undefined(address, Arc::clone(&data_type)) {
            Ok(_) => true,
            Err(_) => {
                self.log(&format!(
                    "ELF data markup conflict while applying {} at {address}",
                    data_type.get_name()
                ));
                false
            }
        }
    }

    /// Defines `data_type` at `address` without the conflict log: Java's bare
    /// `listing.createData(address, dt)`, whose failure each caller handles itself.
    fn define_data(&self, address: &Address, data_type: Arc<dyn DataType>) -> Result<usize, String> {
        let db = self.program.as_program_db().ok_or_else(|| "program has no listing".to_string())?;
        db.create_data(address, data_type).map(|d| d.length()).map_err(|e| e.message().to_string())
    }

    /// Mirrors `getMarkupMemoryRangeConstraint`: `address` to the end of its memory block.
    fn markup_range_end(&self, address: &Address) -> std::option::Option<Address> {
        let memory = self.program.get_memory()?;
        Some(memory.get_block(address)?.get_end())
    }

    /// The "create block for header if failed to locate load" step of the three header markups:
    /// an initialized, unpermissioned overlay block in the OTHER space (named `name`, holding
    /// `length` bytes of the file from `file_offset`), returning its start address.
    fn create_header_block(&self, name: &str, file_offset: i64, length: i64, comment: &str) -> Result<Address, String> {
        let header_addr = super::other_space().address(0);
        let block = <Self as MemorySectionResolver<ElfLoadable>>::create_initialized_block(
            self,
            None,
            true,
            name,
            &header_addr,
            file_offset,
            length,
            Some(comment),
            false,
            false,
            false,
            &DummyMonitor,
        )
        .map_err(|e| e.to_string())?;
        match block {
            Some(block) => Ok(block.read().unwrap().get_start()),
            None => Err(format!("no memory block was created for {name}")),
        }
    }

    /// Mirrors `markupElfHeader`.
    pub(super) fn markup_elf_header(&self) {
        let dt = match self.elf.to_data_type() {
            Ok(dt) => dt,
            Err(e) => {
                self.log(&format!("Failed to markup Elf header: {e}"));
                return;
            }
        };
        let addr = match self.find_load_address_at_offset(0, i64::from(dt.get_length())) {
            Some(addr) => addr,
            None => {
                if !options_factory::include_other_blocks(self.options) {
                    return;
                }
                match self.create_header_block(ELF_HEADER_BLOCK_NAME, 0, i64::from(self.elf.e_ehsize()), "Elf File Header") {
                    Ok(addr) => addr,
                    Err(e) => {
                        self.log(&format!("Failed to markup Elf header: {e}"));
                        return;
                    }
                }
            }
        };
        self.create_markup_data(&addr, Arc::from(dt));
    }

    /// Mirrors `markupProgramHeaders`.
    pub(super) fn markup_program_headers(&self) {
        let count = self.elf.get_program_header_count();
        let size = i64::from(self.elf.e_phentsize()) * i64::from(count);
        if size == 0 {
            return;
        }
        let Some(first) = self.elf.get_program_headers().first() else { return };
        // The `p_vaddr` component's offset in an element and the element length, for the
        // per-header operand references below.
        let mut vaddr_layout = None;
        let array = first
            .to_data_type(&self.elf)
            .map_err(|e| e.to_string())
            .and_then(|element| {
                let vaddr_field_index = if self.elf.is64_bit() { 3 } else { 2 };
                vaddr_layout = Self::component_offset(element.as_ref(), vaddr_field_index).map(|off| (off, element.get_length()));
                ArrayDataType::with_element_length(element, count, size as i32)
            });
        let array = match array {
            Ok(a) => a,
            Err(e) => {
                self.log(&format!("Failed to markup Elf program/segment headers: {e}"));
                return;
            }
        };
        let addr = match self.find_load_address_at_offset(self.elf.e_phoff(), size) {
            Some(addr) => addr,
            None => {
                if !options_factory::include_other_blocks(self.options) {
                    return;
                }
                match self.create_header_block(ELF_PROGRAM_HEADERS_BLOCK_NAME, self.elf.e_phoff(), size, "Elf Program Headers") {
                    Ok(addr) => addr,
                    Err(e) => {
                        self.log(&format!("Failed to markup Elf program/segment headers: {e}"));
                        return;
                    }
                }
            }
        };
        self.add_elf_header_reference_markup(self.elf.get_phoff_component_ordinal(), &addr);
        if !self.create_markup_data(&addr, Arc::new(array)) {
            return;
        }
        let Some((vaddr_offset, element_length)) = vaddr_layout else { return };
        for (i, header) in self.elf.get_program_headers().iter().enumerate() {
            if header.get_type() == PT_NULL as i32 {
                continue;
            }
            if header.get_offset() == 0 {
                continue; // has been stripped
            }
            if let Some(segment_addr) = self.find_load_address(header, 0) {
                // add reference to the p_vaddr component
                if let Ok(from) = addr.add(i as i64 * i64::from(element_length) + i64::from(vaddr_offset)) {
                    self.add_header_operand_reference(from, segment_addr);
                }
            }
        }
    }

    /// The offset of component `ordinal` within `data_type` if it is a structure with one.
    fn component_offset(data_type: &dyn DataType, ordinal: i32) -> std::option::Option<i32> {
        let component = Structure::get_component(data_type.as_structure()?, ordinal).ok()?;
        Some(component.get_offset())
    }

    /// `component.addOperandReference(0, to, RefType.DATA, SourceType.IMPORTED)`: the DATA
    /// reference from a header structure field to the address it holds.
    fn add_header_operand_reference(&self, from: Address, to: Address) {
        if let Some(mut references) = self.program.get_reference_manager() {
            references.add_memory_reference(from, to, RefType::Data, SourceType::Imported, 0);
        }
    }

    /// Mirrors `addElfHeaderReferenceMarkup(componentOrdinal, refAddr)`: adds a reference from
    /// the component of the already-applied ELF header structure to `ref_addr`. Nothing is added
    /// when the header was not loaded or its markup is not the header structure.
    pub(super) fn add_elf_header_reference_markup(&self, component_ordinal: i32, ref_addr: &Address) {
        let Ok(header) = self.elf.to_data_type() else { return };
        let header_addr = match self.find_load_address_at_offset(0, i64::from(header.get_length())) {
            Some(addr) => addr,
            None => {
                let Some(block) = self.program.get_memory().and_then(|m| m.get_block_by_name(ELF_HEADER_BLOCK_NAME)) else {
                    return; // ELF header not loaded
                };
                block.get_start()
            }
        };
        let Some(db) = self.program.as_program_db() else { return };
        {
            let listing = db.get_listing_store();
            let listing = listing.read().unwrap_or_else(|p| p.into_inner());
            match listing.defined_data_at(&header_addr) {
                Some(data) if header.is_equivalent(data.data_type().as_ref()) => {}
                _ => return,
            }
        }
        if let Some(offset) = Self::component_offset(header.as_ref(), component_ordinal) {
            if let Ok(from) = header_addr.add(i64::from(offset)) {
                self.add_header_operand_reference(from, ref_addr.clone());
            }
        }
    }

    /// Mirrors `markupSectionHeaders`.
    pub(super) fn markup_section_headers(&self) {
        let count = self.elf.get_section_header_count();
        let size = i64::from(self.elf.e_shentsize()) * i64::from(count);
        if size == 0 {
            return;
        }
        let Some(first) = self.elf.get_sections().first() else { return };
        // The `sh_addr` component's offset in an element and the element length.
        let mut addr_layout = None;
        let array = first
            .to_data_type(&self.elf)
            .map_err(|e| e.to_string())
            .and_then(|element| {
                addr_layout = Self::component_offset(element.as_ref(), 3).map(|off| (off, element.get_length()));
                ArrayDataType::with_element_length(element, count, i32::from(self.elf.e_shentsize()))
            });
        let array = match array {
            Ok(a) => a,
            Err(e) => {
                self.log(&format!("Failed to markup Elf section headers: {e}"));
                return;
            }
        };
        let addr = match self.find_load_address_at_offset(self.elf.e_shoff(), size) {
            Some(addr) => addr,
            None => {
                if !options_factory::include_other_blocks(self.options) {
                    return;
                }
                match self.create_header_block(ELF_SECTION_HEADERS_BLOCK_NAME, self.elf.e_shoff(), size, "Elf Section Headers") {
                    Ok(addr) => addr,
                    Err(e) => {
                        self.log(&format!("Failed to markup Elf section headers: {e}"));
                        return;
                    }
                }
            }
        };
        self.add_elf_header_reference_markup(self.elf.get_shoff_component_ordinal(), &addr);
        if self.create_markup_data(&addr, Arc::new(array)) {
            for (i, section) in self.elf.get_sections().iter().enumerate() {
                if let (Some((addr_offset, element_length)), Some(section_addr)) =
                    (addr_layout, self.find_load_address(section, 0))
                {
                    // add reference to the sh_addr component
                    if let Ok(from) = addr.add(i as i64 * i64::from(element_length) + i64::from(addr_offset)) {
                        self.add_header_operand_reference(from, section_addr);
                    }
                }
                if section.get_type() == SHT_SYMTAB_SHNDX as i32 {
                    self.markup_symbol_section_header_index(section);
                }
            }
        }
    }

    /// Mirrors `markupSymbolSectionHeaderIndex`.
    fn markup_symbol_section_header_index(&self, section: &ElfSectionHeader) {
        let Some(addr) = self.find_load_address(section, 0) else { return };
        let count = (section.get_size() / 4) as i32;
        if let Ok(array) = ArrayDataType::with_element_length(Box::new(DWordDataType::new(None)), count, -1) {
            self.create_markup_data(&addr, Arc::new(array));
        }
    }

    /// Mirrors `markupDynamicTable`.
    pub(super) fn markup_dynamic_table(&self) {
        let Some(table) = self.elf.get_dynamic_table() else { return };
        let Some(table_addr) = self.find_load_address_at_offset(table.get_file_offset(), 1) else {
            self.log(&format!("Failed to locate dynamic table at file offset 0x{:x}", table.get_file_offset()));
            return;
        };
        if let Err(e) = self.create_symbol(table_addr.clone(), "_DYNAMIC", false, false, None) {
            self.log(&format!("Failed to process dynamic section: {e}"));
            return;
        }
        let dt = match table.to_data_type(&self.elf) {
            Ok(dt) => dt,
            Err(e) => {
                self.log(&format!("Failed to process dynamic section: {e}"));
                return;
            }
        };
        let entry_size = i64::from(table.get_entry_size());
        if !self.create_markup_data(&table_addr, Arc::from(dt)) {
            return;
        }
        for (i, dynamic) in table.get_dynamics().iter().enumerate() {
            let Some(dynamic_type) = self.elf.get_dynamic_type(dynamic.get_tag() as i32) else { continue };
            if dynamic_type.value_type == ElfDynamicValueType::Address {
                let value_addr = table_addr.add_wrap(i as i64 * entry_size + entry_size / 2);
                self.add_dynamic_memory_reference(&value_addr, dynamic.get_value() as i64, &format!("_{}", dynamic_type.name));
            }
        }
    }

    /// Mirrors `addDynamicMemoryReference(valueData, false, label)`: a DATA reference from the
    /// dynamic entry's value to the address it holds, with a `_<label>` symbol there unless the
    /// address already has a symbol of its own.
    fn add_dynamic_memory_reference(&self, value_addr: &Address, value: i64, label: &str) {
        if value == 0 {
            return;
        }
        let ref_addr = self.get_default_address(self.elf.adjust_address_for_prelink(value));
        if let Some(mut references) = self.program.get_reference_manager() {
            references.add_memory_reference(value_addr.clone(), ref_addr.clone(), RefType::Data, SourceType::Analysis, 0);
        }
        if !label.trim().is_empty() {
            let primary = self
                .program
                .get_symbol_table()
                .and_then(|table| table.get_primary_symbol(&ref_addr).ok().flatten());
            if primary.is_none_or(|s| s.get_source() == SourceType::Default) {
                let _ = self.create_symbol(ref_addr, &format!("_{label}"), false, false, None);
            }
        }
    }

    /// Mirrors `markupInterpreter`.
    pub(super) fn markup_interpreter(&self) {
        let mut interp_addr = None;
        if let Some(interp) = self.elf.get_program_headers_of_type(PT_INTERP as i32).first() {
            if interp.get_offset() == 0 {
                self.log("ELF PT_INTERP appears to have been stripped from binary");
                return;
            }
            interp_addr = self.find_load_address_at_offset(interp.get_offset(), 1);
        }
        if interp_addr.is_none() {
            if let Ok(Some(section)) = self.elf.get_section(DOT_INTERP) {
                interp_addr = self.find_load_address(section, 0);
            }
        }
        let Some(addr) = interp_addr else { return };
        self.create_markup_data(&addr, Arc::new(TerminatedStringDataType::new(None)));
    }

    /// Mirrors `processStringTables`.
    pub(super) fn process_string_tables(&self, monitor: &dyn TaskMonitor) -> Result<(), ElfLoadError> {
        monitor.set_message("Processing string tables...");
        for table in self.elf.get_string_tables() {
            monitor.check_cancelled()?;
            let table_addr = match table.get_table_section_header() {
                Some(index) => self.find_load_address(&self.elf.get_sections()[index], 0),
                None => self.find_load_address_at_offset(table.get_file_offset(), 1),
            };
            let Some(table_addr) = table_addr else { continue };
            let Some(block_end) = self.markup_range_end(&table_addr) else { continue };
            let limit = table.get_length().min(block_end.subtract(&table_addr) + 1);
            self.markup_string_table(&table_addr, limit, monitor);
        }
        Ok(())
    }

    /// Mirrors `markupStringTable`: a UTF-8 string at each entry after the table's leading NUL.
    fn markup_string_table(&self, address: &Address, table_length: i64, monitor: &dyn TaskMonitor) {
        let Some(memory) = self.program.get_memory() else { return };
        let Some(block) = memory.get_block(address) else { return };
        if table_length <= 0 {
            return;
        }
        let Ok(mut end) = address.add_no_wrap(table_length - 1) else { return };
        if end > block.get_end() {
            end = block.get_end();
        }
        let Ok(mut next) = address.add_no_wrap(1) else { return };
        let Some(db) = self.program.as_program_db() else { return };
        let string_type: Arc<dyn DataType> = Arc::new(StringUTF8DataType::new(None));
        while !monitor.is_cancelled() && next < end {
            let existing = {
                let listing = db.get_listing_store();
                let listing = listing.read().unwrap_or_else(|p| p.into_inner());
                listing
                    .defined_data_at(&next)
                    .filter(|d| string_type.is_equivalent(d.data_type().as_ref()))
                    .map(|d| d.length())
            };
            let length = match existing {
                Some(length) => length,
                None => match self.define_data(&next, Arc::clone(&string_type)) {
                    Ok(length) => length,
                    Err(_) => return, // end of space or a collision with earlier markup
                },
            };
            monitor.increment_progress(length as i64);
            match next.add_no_wrap(length as i64) {
                Ok(a) => next = a,
                Err(_) => return,
            }
        }
    }

    /// Mirrors `markupSymbolTable`.
    pub(super) fn markup_symbol_table(&self, address: &Address, table: &crate::format::elf::elf_symbol_table::ElfSymbolTable) {
        let result = table
            .to_data_type()
            .map_err(|e| e.to_string())
            .and_then(|dt| self.define_data(address, Arc::from(dt)));
        if let Err(e) = result {
            self.log(&format!("Failed to properly markup symbol table at {address}: {e}"));
        }
    }

    /// Mirrors `markupRelocationTable`.
    pub(super) fn markup_relocation_table(
        &self,
        address: &Address,
        table: &crate::format::elf::elf_relocation_table::ElfRelocationTable,
    ) {
        let result = table
            .to_data_type(&self.elf)
            .map_err(|e| e.to_string())
            .and_then(|dt| self.define_data(address, Arc::from(dt)));
        if let Err(e) = result {
            self.log(&format!("Failed to properly markup relocation table: {e}"));
        }
    }

    /// The table-markup half of `processRelocationTable`, for every table: a table whose
    /// section to be relocated is not loaded is skipped (Java logs it and returns before the
    /// markup).
    pub(super) fn markup_relocation_tables(&self) {
        for table in self.elf.get_relocation_tables() {
            let address = match table.get_table_section_header_index() {
                Some(index) => self.find_load_address(&self.elf.get_sections()[index], 0),
                None => self.find_load_address_at_offset(table.get_file_offset(), 1),
            };
            let Some(address) = address else { continue };
            if let Some(section) = table.get_section_to_be_relocated(&self.elf) {
                if self.find_load_address(section, 0).is_none() {
                    self.log(&format!(
                        "Failed to identify relocation base address for relocation table 0x{:x} [section: {}]",
                        table.get_address_offset(),
                        section.get_name_as_string()
                    ));
                    continue;
                }
            }
            self.markup_relocation_table(&address, table);
        }
    }

    /// An unsigned dword of memory at `address`.
    fn read_dword(&self, address: &Address) -> Result<u64, String> {
        let memory = self.program.get_memory().ok_or_else(|| "program has no memory".to_string())?;
        let mut bytes = [0u8; 4];
        if memory.get_bytes(address, &mut bytes) != bytes.len() {
            return Err(format!("Unable to read bytes at {address}"));
        }
        Ok(u64::from(if memory.is_big_endian() { u32::from_be_bytes(bytes) } else { u32::from_le_bytes(bytes) }))
    }

    /// Defines a dword at `*addr`, returns its value, and advances `*addr` past it (the common
    /// step of the hash table markups).
    fn define_dword_field(&self, addr: &mut Address) -> Result<u64, String> {
        let dword: Arc<dyn DataType> = Arc::new(DWordDataType::new(None));
        let length = self.define_data(addr, dword)?;
        let value = self.read_dword(addr)?;
        *addr = addr.add_no_wrap(length as i64).map_err(|e| e.to_string())?;
        Ok(value)
    }

    /// Defines `count` elements of `element` at `*addr` and advances `*addr` past them.
    fn define_array_field(&self, addr: &mut Address, element: Box<dyn DataType>, count: i64) -> Result<(), String> {
        let element_length = element.get_length();
        let array = ArrayDataType::with_element_length(element, count as i32, element_length)?;
        let length = self.define_data(addr, Arc::new(array))?;
        *addr = addr.add_no_wrap(length as i64).map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Mirrors `markupHashTable`.
    pub(super) fn markup_hash_table(&self) {
        let Some(table) = self.elf.get_dynamic_table() else { return };
        let Ok(value) = table.get_dynamic_value_of_type(&dt_hash()) else { return };
        if value == 0 {
            return; // table has been stripped
        }
        let start = self.get_default_address(self.elf.adjust_address_for_prelink(value));
        let result = (|| -> Result<(), String> {
            let mut addr = start.clone();
            let nbucket = self.define_dword_field(&mut addr)? as i64;
            let nchain = self.define_dword_field(&mut addr)? as i64;
            self.define_array_field(&mut addr, Box::new(DWordDataType::new(None)), nbucket)?;
            self.define_array_field(&mut addr, Box::new(DWordDataType::new(None)), nchain)
        })();
        if let Err(e) = result {
            self.log(&format!("Failed to properly markup Hash table at {start}: {e}"));
        }
    }

    /// Mirrors `markupGnuHashTable`.
    pub(super) fn markup_gnu_hash_table(&self) {
        let Some(table) = self.elf.get_dynamic_table() else { return };
        let Ok(value) = table.get_dynamic_value_of_type(&dt_gnu_hash()) else { return };
        if value == 0 {
            return; // table has been stripped
        }
        let start = self.get_default_address(self.elf.adjust_address_for_prelink(value));
        let result = (|| -> Result<(), String> {
            let mut addr = start.clone();
            let nbucket = self.define_dword_field(&mut addr)? as i64;
            let symbol_base = self.define_dword_field(&mut addr)? as i64;
            let bloom_size = self.define_dword_field(&mut addr)? as i64;
            self.define_dword_field(&mut addr)?; // bloom_shift
            self.define_array_field(&mut addr, self.bloom_element(), bloom_size)?;
            self.define_array_field(&mut addr, Box::new(DWordDataType::new(None)), nbucket)?;
            // Rely on dynamic symbol table for number of symbols
            let Some(symbols) = self.elf.get_dynamic_symbol_table() else {
                self.log("Failed to markup GNU Hash Table chain data - missing dynamic symbol table");
                return Ok(());
            };
            let chain_size = i64::from(symbols.get_symbol_count()) - symbol_base;
            self.define_array_field(&mut addr, Box::new(DWordDataType::new(None)), chain_size)
        })();
        if let Err(e) = result {
            self.log(&format!("Failed to properly markup GNU Hash table at {start}: {e}"));
        }
    }

    /// Mirrors `markupGnuXHashTable`.
    pub(super) fn markup_gnu_xhash_table(&self) {
        let Some(table) = self.elf.get_dynamic_table() else { return };
        let Ok(value) = table.get_dynamic_value_of_type(&dt_gnu_xhash()) else { return };
        if value == 0 {
            return; // table has been stripped
        }
        let start = self.get_default_address(self.elf.adjust_address_for_prelink(value));
        let result = (|| -> Result<(), String> {
            let mut addr = start.clone();
            let ngnusyms = self.define_dword_field(&mut addr)? as i64;
            let nbuckets = self.define_dword_field(&mut addr)? as i64;
            self.define_dword_field(&mut addr)?; // symndx
            let maskwords = self.define_dword_field(&mut addr)? as i64;
            self.define_dword_field(&mut addr)?; // shift2
            self.define_array_field(&mut addr, self.bloom_element(), maskwords)?;
            self.define_array_field(&mut addr, Box::new(DWordDataType::new(None)), nbuckets)?;
            self.define_array_field(&mut addr, Box::new(DWordDataType::new(None)), ngnusyms)?; // chains
            self.define_array_field(&mut addr, Box::new(DWordDataType::new(None)), ngnusyms) // xlat
        })();
        if let Err(e) = result {
            self.log(&format!("Failed to properly markup GNU Hash table at {start}: {e}"));
        }
    }

    /// The Bloom filter word of the GNU hash tables: a qword for 64-bit images, else a dword.
    fn bloom_element(&self) -> Box<dyn DataType> {
        if self.elf.is64_bit() {
            Box::new(QWordDataType::new(None))
        } else {
            Box::new(DWordDataType::new(None))
        }
    }

    /// Mirrors `processGNU`: a word for each dynamic symbol at the `DT_VERSYM` table (or the
    /// first `SHT_GNU_versym` section).
    pub(super) fn process_gnu(&self, monitor: &dyn TaskMonitor) -> Result<(), ElfLoadError> {
        monitor.check_cancelled()?;
        let mut version_addr = None;
        if let Some(table) = self.elf.get_dynamic_table() {
            if let Ok(offset) = table.get_dynamic_value_of_type(&dt_versym()) {
                version_addr = Some(self.get_default_address(offset));
            }
        }
        if version_addr.is_none() {
            let Some(section) = self.elf.get_sections_of_type(SHT_GNU_VERSYM as i32).first().copied() else {
                return Ok(());
            };
            version_addr = self.find_load_address(section, 0);
        }
        let Some(version_addr) = version_addr else { return Ok(()) };
        let Some(range_end) = self.markup_range_end(&version_addr) else { return Ok(()) };
        let Some(symbols) = self.elf.get_dynamic_symbol_table() else { return Ok(()) };
        let max_count = ((range_end.subtract(&version_addr) + 1) / 2).min(i64::from(symbols.get_symbol_count()));
        let word: Arc<dyn DataType> = Arc::new(WordDataType::new(None));
        let mut next = version_addr;
        for _ in 0..max_count {
            let _ = self.define_data(&next, Arc::clone(&word));
            match next.add_no_wrap(2) {
                Ok(a) => next = a,
                Err(_) => break, // no more room
            }
        }
        Ok(())
    }
}
