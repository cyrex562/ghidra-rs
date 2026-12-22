//! Port of `ghidra.app.util.bin.format.elf.extend.PowerPC64_ElfExtension` (12.2), for the ELFv2 ABI.
//!
//! ELFv2 (what little-endian PowerPC 64 images use) has no function descriptors: a function symbol's
//! `st_other` top three bits give the distance in instructions from its global entry (which sets up the
//! TOC pointer `r2` from `r12`) to its local entry. [`evaluate_elf_symbol`](ElfExtension::evaluate_elf_symbol)
//! creates a `.name` function at the local entry and makes the global entry a thunk to it. The extension
//! also creates the `TOC_BASE` label the relocations use, assumes `r12` is the entry address at every
//! global entry, paints `TOC_BASE` over the executable blocks as the value of `r2`, and marks up a
//! non-executable `.plt` (or the `DT_PLTGOT` table) as pointers.
//!
//! ELFv1 (the big-endian PowerPC 64 ABI) has function descriptors: each function symbol points at a descriptor in
//! `.opd` (the code address, the TOC pointer and, for three-pointer descriptors, an environment pointer).
//! `processOPDSection` marks every descriptor up as pointers, creates a function at the code address with `r2`
//! set to the descriptor's TOC, removes the function the symbol made on the descriptor itself and moves the
//! descriptor's labels to the code; a non-executable `.plt` is marked up the same way (`markupELFv1PltPointerTable`).
//! Java remembers whether the descriptors have two or three pointers in an equate (`_ELFv1_PPC64_FN_DESCR_TYPE_`);
//! the program here has no equate table to write, so the `.plt` markup derives the same answer from the same
//! `.opd` entries again.

use crate::format::elf::elf_constants::EM_PPC64;
use crate::format::elf::elf_dynamic_type::{add_dynamic_type, dt_pltgot, dt_pltrel, dt_pltrelsz, dt_rela, ElfDynamicType, ElfDynamicValueType};
use crate::format::elf::elf_header::ElfHeader;
use crate::format::elf::elf_load_helper::ElfLoadHelper;
use crate::format::elf::elf_symbol::ElfSymbol;
use crate::format::elf::relocation::power_pc64_elf_relocation_type::PowerPc64ElfRelocationType;
use crate::program::model::data::mutability_settings_definition;
use crate::program::model::listing::Program;
use crate::program::model::mem::memory_block::EXTERNAL_BLOCK_NAME;
use crate::program::model::symbol::{SourceType, SymbolType};
use crate::format::elf::extend::elf_extension::ElfExtension;
use crate::program::model::address::Address;
use crate::program::model::data::pointer_data_type::PointerDataType;
use crate::program::model::lang::language::Language;
use crate::program::model::lang::register_value::RegisterValue;
use crate::program::model::listing::CommentType;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// `PLT_HEAD_SIZE`.
const PLT_HEAD_SIZE: i64 = 16;
/// `EF_PPC64_ABI`: the ABI version bits of `e_flags`.
const EF_PPC64_ABI: i32 = 3;
/// `TOC_BASE`: the injected symbol that marks the global TOC base.
pub const TOC_BASE: &str = "TOC_BASE";
/// `OPD_SECTION_NAME`.
pub const OPD_SECTION_NAME: &str = ".opd";
/// `PPC64_ABIV2_GLOBAL_ENTRY_OFFSET`: instructions between the global and local entry, by `st_other >> 5`.
const PPC64_ABIV2_GLOBAL_ENTRY_OFFSET: [i64; 8] = [0, 0, 1, 2, 4, 8, 16, 0];

/// `getPpc64ElfABIVersion`: 1 for function descriptors (a `.opd` section), 2 for the revised ABI, 0 when unspecified.
pub fn get_ppc64_elf_abi_version(elf: &ElfHeader) -> i32 {
    if elf.e_machine() as u16 != EM_PPC64 {
        return 0;
    }
    if matches!(elf.get_section(OPD_SECTION_NAME), Ok(Some(_))) {
        return 1;
    }
    elf.e_flags() & EF_PPC64_ABI
}

/// The decision of `hasELFv1ThreePointerFnDescriptor`: an `.opd` entry is three pointers (code, TOC, environment)
/// unless looking forward assuming two-pointer descriptors finds the same TOC value `3` pointers on (`next`), or, for
/// an entry that is not the first, one pointer back (`prev`: the TOC of a two-pointer predecessor). A neighbour that
/// could not be read is ignored.
fn three_pointer_descriptor(toc: u64, next: Option<u64>, prev: Option<u64>) -> bool {
    if let Some(next) = next {
        if next == toc {
            return false;
        }
        if prev == Some(toc) {
            return false;
        }
    }
    true
}

/// The PowerPC 64 ELF extension.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct PowerPc64ElfExtension;

impl PowerPc64ElfExtension {
    /// A new extension.
    pub fn new() -> Self {
        PowerPc64ElfExtension
    }

    /// `findTocBase`: `TOC_BASE` is the start of `.toc`, else `.got` + 0x8000.
    fn find_toc_base(elf_load_helper: &dyn ElfLoadHelper) {
        let program = elf_load_helper.get_program();
        let Some(memory) = program.get_memory() else { return };
        let toc_addr = match memory.get_block_by_name(".toc") {
            Some(block) => Some(block.get_start()),
            None => memory.get_block_by_name(".got").and_then(|got| got.get_start().add_no_wrap(0x8000).ok()),
        };
        drop(memory);
        if let Some(toc_addr) = toc_addr {
            let _ = elf_load_helper.create_symbol(toc_addr, TOC_BASE, false, false, None);
        }
    }

    /// `setPPC64v2GlobalFunctionR12Context`: `r12` holds the function's address at its global entry.
    fn set_global_function_r12_context(elf_load_helper: &dyn ElfLoadHelper, function_addr: &Address) {
        let program = elf_load_helper.get_program();
        let Some(r12) = program.get_register("r12") else { return };
        let value = RegisterValue::with_value(r12, function_addr.offset() as u64 as u128);
        let context = program.get_program_context();
        if let Some(mut context) = context {
            let _ = context.set_register_value(function_addr, function_addr, value);
        }
    }

    /// `setEntryPointContext`: for ELFv2, `r12` is the function address at every global function and at `entry`.
    fn set_entry_point_context(elf_load_helper: &dyn ElfLoadHelper, monitor: &dyn TaskMonitor) -> Result<(), CancelledException> {
        if get_ppc64_elf_abi_version(elf_load_helper.get_elf_header()) != 2 {
            return Ok(());
        }
        monitor.set_message("Assuming r12 for global functions...");
        let program = elf_load_helper.get_program();
        let entries: Vec<Address> = match program.get_symbol_table() {
            Some(table) => table.get_external_entry_point_iterator().collect(),
            None => Vec::new(),
        };
        let functions_at: Vec<bool> = {
            let Some(db) = program.as_program_db() else { return Ok(()) };
            let store = db.get_function_store();
            let store = store.read().unwrap_or_else(|p| p.into_inner());
            entries.iter().map(|a| store.function_at(a).is_some()).collect()
        };
        for (addr, is_function) in entries.iter().zip(functions_at) {
            monitor.check_cancelled()?;
            if is_function {
                Self::set_global_function_r12_context(elf_load_helper, addr);
            }
        }
        // ensure that r12 context has been set on the global entry function
        let entry = crate::app::util::opinion::elf_loader::ELF_ENTRY_FUNCTION_NAME;
        let entry_symbols = program
            .get_symbol_table()
            .and_then(|table| table.get_label_or_function_symbols(entry).ok())
            .unwrap_or_default();
        if let [symbol] = entry_symbols.as_slice() {
            if symbol.get_symbol_type() == crate::program::model::symbol::SymbolType::Function {
                Self::set_global_function_r12_context(elf_load_helper, &symbol.get_address());
            }
        }
        Ok(())
    }

    /// `setPpc64ELFv2TocBase` / `paintTocAsR2value`: `TOC_BASE` is `r2` over every executable block.
    fn set_toc_base(elf_load_helper: &dyn ElfLoadHelper) {
        let program = elf_load_helper.get_program();
        let toc = program
            .get_symbol_table()
            .and_then(|table| table.get_label_or_function_symbols(TOC_BASE).ok())
            .unwrap_or_default();
        let [toc] = toc.as_slice() else { return };
        let Some(r2) = program.get_register("r2") else { return };
        let value = RegisterValue::with_value(r2, toc.get_address().offset() as u64 as u128);
        let Some(memory) = program.get_memory() else { return };
        let ranges: Vec<(Address, Address)> =
            memory.get_blocks().iter().filter(|b| b.is_execute()).map(|b| (b.get_start(), b.get_end())).collect();
        drop(memory);
        let context = program.get_program_context();
        if let Some(mut context) = context {
            for (start, end) in ranges {
                if context.set_register_value(&start, &end, value.clone()).is_err() {
                    elf_load_helper.log("Failed to set r2 as TOC_BASE on an executable memory block");
                }
            }
        }
    }

    /// `getUnsignedValue`: the pointer-sized value at `addr`, `None` on a memory access failure.
    fn unsigned_value(program: &dyn Program, addr: &Address, uses_32_bit_ptr: bool, big_endian: bool) -> Option<u64> {
        let size = if uses_32_bit_ptr { 4 } else { 8 };
        let memory = program.get_memory()?;
        let mut bytes = [0u8; 8];
        if memory.get_bytes(addr, &mut bytes[..size]) != size {
            return None;
        }
        let mut value = 0u64;
        for i in 0..size {
            let byte = if big_endian { bytes[i] } else { bytes[size - 1 - i] };
            value = (value << 8) | u64::from(byte);
        }
        Some(value)
    }

    /// `hasELFv1ThreePointerFnDescriptor(Address, boolean, Memory, boolean)`: whether the `.opd` entries consist of
    /// three pointers, judged from the TOC values (second pointer) of the first two entries. `None` on a memory
    /// access failure or address overflow of the first read.
    fn has_three_pointer_fn_descriptor(program: &dyn Program, opd_addr: &Address, uses_32_bit_ptr: bool, big_endian: bool, is_first_entry: bool) -> Option<bool> {
        // NOTE: assumes the first two entries within the .opd region have the same TOC value (2nd pointer)
        let pointer_size: i64 = if uses_32_bit_ptr { 4 } else { 8 };
        let value_at = |addr: Result<Address, _>| -> Option<u64> { Self::unsigned_value(program, &addr.ok()?, uses_32_bit_ptr, big_endian) };
        let toc_value = value_at(opd_addr.add_no_wrap(pointer_size))?;
        let next_toc_value = value_at(opd_addr.add_no_wrap(3 * pointer_size));
        let prev_toc_value = if is_first_entry { None } else { value_at(opd_addr.subtract_no_wrap(pointer_size)) };
        Some(three_pointer_descriptor(toc_value, next_toc_value, prev_toc_value))
    }

    /// The `.opd` block of `processOPDSection`: the block named `.opd`, else (section names stripped) the block of an
    /// executable or shared object's entry point, in which case the label `.opd` is created when `create_label`.
    /// `None` when there is no such block, or it is uninitialized or executable.
    fn find_opd_block(elf_load_helper: &dyn ElfLoadHelper, create_label: bool) -> Option<(Address, Address)> {
        let program = elf_load_helper.get_program();
        let memory = program.get_memory()?;
        let mut make_symbol = false;
        let mut block = memory.get_block_by_name(OPD_SECTION_NAME);
        if block.is_none() {
            // Handle case where section names have been stripped - find .opd section
            let elf = elf_load_helper.get_elf_header();
            if elf.get_section_header_count() == 0 || !(elf.is_executable() || elf.is_shared_object()) {
                return None;
            }
            // Determine entry address which should point into .opd block
            let entry = elf.e_entry();
            if entry == 0 {
                return None;
            }
            let entry_address = elf_load_helper.get_default_address(entry + elf_load_helper.get_image_base_word_adjustment_offset());
            block = memory.get_block(&entry_address);
            make_symbol = true;
        }
        let block = block?;
        if !block.is_initialized() || block.is_execute() {
            return None;
        }
        let range = (block.get_start(), block.get_end());
        drop(memory);
        if make_symbol && create_label {
            // Create .opd symbol if section lacked this name
            let _ = elf_load_helper.create_symbol(range.0.clone(), OPD_SECTION_NAME, false, false, None);
        }
        Some(range)
    }

    /// `ElfDefaultGotPltMarkup.setConstant`: the data at `addr` becomes constant when it is in a writable block that
    /// is not a `.got*` block.
    fn set_constant(program: &dyn Program, addr: &Address) {
        let writable = program
            .get_memory()
            .and_then(|memory| memory.get_block(addr))
            .is_some_and(|block| block.is_write() && !block.get_name().starts_with(".got"));
        if writable {
            if let Some(db) = program.as_program_db() {
                db.set_data_mutability(addr, mutability_settings_definition::CONSTANT);
            }
        }
    }

    /// `Memory.getBlock(name).setWrite(false)`.
    fn set_block_read_only(program: &dyn Program, start: &Address) {
        if let Some(mut memory) = program.get_memory_mut() {
            for handle in memory.get_block_handles() {
                let mut b = handle.write().unwrap_or_else(|p| p.into_inner());
                if &b.get_start() == start {
                    b.set_write(false);
                }
            }
        }
    }

    /// `markupDescriptorEntry`: the descriptor at `entry_addr` as pointers (code, TOC and, for three-pointer
    /// descriptors, environment), a function at the code address with `r2` set to the descriptor's TOC. Returns the
    /// address of the symbol Java returns: the function symbol at the code address, or (for a relocated pointer
    /// table) the primary symbol there; `None` when the entry is no usable descriptor.
    fn markup_descriptor_entry(
        elf_load_helper: &dyn ElfLoadHelper,
        entry_addr: &Address,
        is_global: bool,
        has_three_pointer_fn_descriptor: bool,
    ) -> Option<Address> {
        let program = elf_load_helper.get_program();
        let pointer_size = program.get_default_pointer_size() as i64;
        let big_endian = elf_load_helper.get_elf_header().is_big_endian();
        let uses_32_bit_ptr = pointer_size == 4;
        let toc_slot = entry_addr.add(pointer_size).ok()?;
        elf_load_helper.create_data(entry_addr.clone(), Box::new(PointerDataType::new(None))); // function *
        elf_load_helper.create_data(toc_slot.clone(), Box::new(PointerDataType::new(None))); // toc *
        if !program.has_defined_data_at(entry_addr) || !program.has_defined_data_at(&toc_slot) {
            elf_load_helper.log(&format!("Failed to process PPC64 function descriptor at {entry_addr}"));
            return None;
        }
        // FIXME (Java): how to determine if an env* is present - the descriptor may only have two pointers
        if has_three_pointer_fn_descriptor {
            if let Ok(env_slot) = entry_addr.add(2 * pointer_size) {
                elf_load_helper.create_data(env_slot, Box::new(PointerDataType::new(None))); // env *
            }
        }
        let ref_offset = Self::unsigned_value(program.as_ref(), entry_addr, uses_32_bit_ptr, big_endian)?;
        let ref_addr = entry_addr.space().address(ref_offset as i64);
        if ref_offset == 0 || !program.get_memory().is_some_and(|m| m.get_block(&ref_addr).is_some()) {
            return None;
        }
        let toc_offset = Self::unsigned_value(program.as_ref(), &toc_slot, uses_32_bit_ptr, big_endian)?;
        if toc_offset == 0 {
            return None;
        }
        Self::set_constant(program.as_ref(), entry_addr);
        Self::set_constant(program.as_ref(), &toc_slot);

        let db = program.as_program_db()?;
        let function_exists = |addr: &Address| db.get_function_store().read().unwrap_or_else(|p| p.into_inner()).function_at(addr).is_some();
        if !function_exists(&ref_addr) {
            // Check for potential pointer table (unsure a non-function would be referenced by OPD section)
            let relocations = program.get_relocation_table().map(|table| table.get_relocations(&ref_addr)).unwrap_or_default();
            if relocations.first().is_some_and(|r| r.type_() == PowerPc64ElfRelocationType::R_PPC64_RELATIVE.type_id_value()) {
                return program.get_symbol_table().and_then(|table| table.get_primary_symbol(&ref_addr).ok().flatten()).map(|s| s.get_address());
            }
            // Otherwise, create function at OPD referenced location
            elf_load_helper.create_one_byte_function(None, ref_addr.clone(), is_global);
            if !function_exists(&ref_addr) {
                return None;
            }
        }
        // set r2 to TOC base for each function
        if let Some(r2) = program.get_register("r2") {
            let value = RegisterValue::with_value(r2, u128::from(toc_offset));
            if let Some(mut context) = program.get_program_context() {
                let _ = context.set_register_value(&ref_addr, &ref_addr, value);
            }
        }
        Some(ref_addr)
    }

    /// The function symbol at `addr` when it is a DEFAULT-source function symbol outside the EXTERNAL block: its id
    /// and the name Java's `Symbol.getName` reads (the function's name).
    fn default_function_symbol(program: &dyn Program, addr: &Address) -> Option<i64> {
        let db = program.as_program_db()?;
        if db.is_external_block_address(addr) {
            return None;
        }
        let symbols = program.get_symbol_table()?.get_symbols(addr).ok()?;
        symbols
            .iter()
            .find(|s| s.get_symbol_type() == SymbolType::Function && s.get_source() == SourceType::Default)
            .map(|s| s.get_id())
    }

    /// Rename a DEFAULT function symbol with an IMPORTED name (`prefix` + its default name) to prevent its removal by
    /// clear-flow.
    fn rename_default_function(program: &dyn Program, addr: &Address, prefix: &str) {
        let (Some(id), Some(db)) = (Self::default_function_symbol(program, addr), program.as_program_db()) else { return };
        let Some(name) = db.function_name_at(addr) else { return };
        if let Some(mut table) = program.get_symbol_table() {
            let _ = table.set_symbol_name(id, &format!("{prefix}{name}"), SourceType::Imported);
        }
    }

    /// `processOPDEntry`.
    fn process_opd_entry(elf_load_helper: &dyn ElfLoadHelper, opd_addr: &Address, has_three_pointer_fn_descriptor: bool) {
        let program = elf_load_helper.get_program();
        let is_global = program.get_symbol_table().and_then(|table| table.is_external_entry_point(opd_addr).ok()).unwrap_or(false);
        let Some(ref_addr) = Self::markup_descriptor_entry(elf_load_helper, opd_addr, is_global, has_three_pointer_fn_descriptor) else { return };
        let Some(db) = program.as_program_db() else { return };
        // Remove OPD function if one was created - a function symbol in the OPD section should not be a function as
        // it is a descriptor entry only.
        let has_function = db.get_function_store().read().unwrap_or_else(|p| p.into_inner()).function_at(opd_addr).is_some();
        if !has_function {
            // no OPD function symbol - rename referenced Function to non-default name to help preserve it if it gets in
            // the path of a future clear-flow command.
            Self::rename_default_function(program.as_ref(), &ref_addr, &format!("{OPD_SECTION_NAME}."));
            return; // assume it was already handled
        }
        // eliminate function on descriptor
        db.remove_function(opd_addr);
        let symbols = program.get_symbol_table().and_then(|table| table.get_symbols(opd_addr).ok()).unwrap_or_default();
        for symbol in symbols {
            if symbol.is_dynamic() {
                continue;
            }
            let name = symbol.get_name().to_string(); // primary should be first
            if let Some(mut table) = program.get_symbol_table() {
                table.remove_symbol_special(symbol.as_ref());
            }
            if elf_load_helper.create_symbol(ref_addr.clone(), &name, false, false, None).is_err() {
                elf_load_helper.log(&format!("Failed to move function descriptor symbol properly: {name}"));
            }
        }
    }

    /// `processOPDSection`: every ELFv1 function descriptor of `.opd`.
    fn process_opd_section(elf_load_helper: &dyn ElfLoadHelper, monitor: &dyn TaskMonitor) -> Result<(), CancelledException> {
        let Some((start, end)) = Self::find_opd_block(elf_load_helper, true) else { return Ok(()) };
        monitor.set_message("Processing Function Descriptor Symbols...");
        let program = elf_load_helper.get_program();
        let pointer_size = program.get_default_pointer_size() as i64;
        let big_endian = elf_load_helper.get_elf_header().is_big_endian();
        // failure to detect the descriptor size ends the processing (MemoryAccessException in Java)
        if let Some(three) = Self::has_three_pointer_fn_descriptor(program.as_ref(), &start, pointer_size == 4, big_endian, true) {
            let entry_size = if three { 3 } else { 2 } * pointer_size;
            let mut addr = start.clone();
            while addr < end {
                monitor.check_cancelled()?;
                Self::process_opd_entry(elf_load_helper, &addr, three);
                match addr.add_no_wrap(entry_size) {
                    Ok(next) => addr = next,
                    Err(_) => break, // AddressOverflowException
                }
            }
        }
        // allow .opd section contents to be treated as constant values
        Self::set_block_read_only(program.as_ref(), &start);
        Ok(())
    }

    /// `markupELFv1PltPointerTable`: a table of function descriptors (the first entry is skipped intentionally).
    fn markup_elf_v1_plt_pointer_table(elf_load_helper: &dyn ElfLoadHelper, plt_addr: &Address, plt_entry_count: i64, monitor: &dyn TaskMonitor) -> Result<(), CancelledException> {
        let program = elf_load_helper.get_program();
        // Recover the ELFv1 function descriptor type (Java: the stored equate; here recomputed from the same entries)
        let pointer_size = program.get_default_pointer_size() as i64;
        let big_endian = elf_load_helper.get_elf_header().is_big_endian();
        let Some((opd_start, _)) = Self::find_opd_block(elf_load_helper, false) else { return Ok(()) };
        let Some(three) = Self::has_three_pointer_fn_descriptor(program.as_ref(), &opd_start, pointer_size == 4, big_endian, true) else { return Ok(()) };
        let entry_size = if three { 3 } else { 2 } * pointer_size;
        let mut count = plt_entry_count;
        if count <= 0 {
            // compute based upon block size
            let Some(size) = program.get_memory().and_then(|m| m.get_block(plt_addr)).map(|b| b.get_size() as i64) else { return Ok(()) };
            count = size / entry_size;
        }
        let mut addr = plt_addr.clone();
        for _ in 0..count {
            monitor.check_cancelled()?;
            // NOTE: First entry is skipped intentionally
            match addr.add_no_wrap(entry_size) {
                Ok(next) => addr = next,
                Err(e) => {
                    elf_load_helper.log(&format!("Failed to process PltGot entries: {e}"));
                    break;
                }
            }
            if let Some(ref_addr) = Self::markup_descriptor_entry(elf_load_helper, &addr, false, three) {
                // Rename default symbol with non-default source to prevent potential removal by clear-flow.
                Self::rename_default_function(program.as_ref(), &ref_addr, ".plt.");
            }
        }
        Ok(())
    }

    /// `markupELFv2PltGot`: the pointers after the 16-byte head of the table.
    fn markup_elf_v2_plt_got(elf_load_helper: &dyn ElfLoadHelper, plt_addr: &Address, plt_entry_count: i64) {
        let program = elf_load_helper.get_program();
        let pointer_size = program.get_default_pointer_size() as i64;
        let mut count = plt_entry_count;
        if count <= 0 {
            let Some(size) = program.get_memory().and_then(|m| m.get_block(plt_addr)).map(|b| b.get_size() as i64) else { return };
            count = (size - PLT_HEAD_SIZE) / pointer_size;
        }
        let Ok(mut addr) = plt_addr.add_no_wrap(PLT_HEAD_SIZE) else { return };
        for _ in 0..count {
            elf_load_helper.create_data(addr.clone(), Box::new(PointerDataType::new(None)));
            match addr.add_no_wrap(pointer_size) {
                Ok(next) => addr = next,
                Err(_) => break,
            }
        }
    }

    /// `processPpc64DynamicPltPointerTable`: the `DT_PLTGOT` table, when it is not executable.
    fn process_dynamic_plt_pointer_table(elf_load_helper: &dyn ElfLoadHelper, monitor: &dyn TaskMonitor) -> Result<bool, CancelledException> {
        let elf = elf_load_helper.get_elf_header();
        let Some(dynamic_table) = elf.get_dynamic_table() else { return Ok(false) };
        let (pltgot, pltrelsz, pltrel) = (dt_pltgot(), dt_pltrelsz(), dt_pltrel());
        if !dynamic_table.contains_dynamic_value_of_type(&pltgot)
            || !dynamic_table.contains_dynamic_value_of_type(&pltrelsz)
            || !dynamic_table.contains_dynamic_value_of_type(&pltrel)
        {
            return Ok(false);
        }
        let (Ok(pltgot_offset), Ok(rel_size), Ok(rel_type)) = (
            dynamic_table.get_dynamic_value_of_type(&pltgot),
            dynamic_table.get_dynamic_value_of_type(&pltrelsz),
            dynamic_table.get_dynamic_value_of_type(&pltrel),
        ) else {
            return Ok(false);
        };
        let plt_addr = elf_load_helper.get_default_address(elf.adjust_address_for_prelink(pltgot_offset));
        let program = elf_load_helper.get_program();
        let executable = match program.get_memory().and_then(|m| m.get_block(&plt_addr)) {
            Some(block) => block.is_execute(),
            None => return Ok(false),
        };
        if executable {
            return Ok(false); // PLT block is executable
        }
        let rel_entry_size = if rel_type == dt_rela().value as i64 { 24 } else { 16 };
        let entry_count = rel_size / rel_entry_size;
        if get_ppc64_elf_abi_version(elf) == 2 {
            Self::markup_elf_v2_plt_got(elf_load_helper, &plt_addr, entry_count);
        } else {
            Self::markup_elf_v1_plt_pointer_table(elf_load_helper, &plt_addr, entry_count, monitor)?;
        }
        Ok(true)
    }

    /// `processPpc64PltSectionPointerTable`: a non-executable `.plt` section becomes read-only pointers.
    fn process_plt_section_pointer_table(elf_load_helper: &dyn ElfLoadHelper, monitor: &dyn TaskMonitor) -> Result<(), CancelledException> {
        let elf = elf_load_helper.get_elf_header();
        let Ok(Some(section)) = elf.get_section(".plt") else { return Ok(()) };
        if section.is_executable() {
            return Ok(());
        }
        let program = elf_load_helper.get_program();
        let Some(memory) = program.get_memory() else { return Ok(()) };
        let Some(block) = memory.get_block_by_name(&section.get_name_as_string()) else { return Ok(()) };
        let start = block.get_start();
        drop(memory);
        // set pltBlock read-only to permit decompiler simplification
        if let Some(mut memory) = program.get_memory_mut() {
            for handle in memory.get_block_handles() {
                let mut b = handle.write().unwrap_or_else(|p| p.into_inner());
                if b.get_start() == start {
                    b.set_write(false);
                }
            }
        }
        if get_ppc64_elf_abi_version(elf) == 2 {
            Self::markup_elf_v2_plt_got(elf_load_helper, &start, -1);
        } else {
            Self::markup_elf_v1_plt_pointer_table(elf_load_helper, &start, -1, monitor)?;
        }
        Ok(())
    }
}

impl ElfExtension for PowerPc64ElfExtension {
    /// `canHandle(ElfHeader)`: the image's machine is PowerPC 64.
    fn can_handle_header(&self, elf: &ElfHeader) -> bool {
        elf.e_machine() as u16 == EM_PPC64
    }

    /// `canHandle(ElfLoadHelper)`: the image is PowerPC 64 *and* the program's language is of the `PowerPC` processor.
    fn can_handle_load_helper(&self, elf_load_helper: &dyn ElfLoadHelper) -> bool {
        self.can_handle_header(elf_load_helper.get_elf_header())
            && elf_load_helper
                .get_program()
                .as_program_db()
                .is_some_and(|db| db.get_language().processor_name().is_some_and(|name| name == "PowerPC"))
    }

    /// `getDataTypeSuffix`.
    fn get_data_type_suffix(&self) -> Option<&'static str> {
        Some("_PPC64")
    }

    /// `addDynamicTypes`: `DT_PPC64_GLINK`, `DT_PPC64_OPD`, `DT_PPC64_OPDSZ` and `DT_PPC64_OPT`.
    fn add_dynamic_types(&self, dynamic_type_map: &mut std::collections::HashMap<i32, ElfDynamicType>) {
        const TYPES: [(i32, &str, &str, ElfDynamicValueType); 4] = [
            (0x7000_0000, "DT_PPC64_GLINK", "Specify the start of the .glink section", ElfDynamicValueType::Address),
            (0x7000_0001, "DT_PPC64_OPD", "Specify the start of the .opd section", ElfDynamicValueType::Address),
            (0x7000_0002, "DT_PPC64_OPDSZ", "Specify the size of the .opd section", ElfDynamicValueType::Address),
            (0x7000_0003, "DT_PPC64_OPT", "Specify whether various optimizations are possible", ElfDynamicValueType::Value),
        ];
        for (value, name, description, value_type) in TYPES {
            let _ = add_dynamic_type(ElfDynamicType::new(value, name, description, value_type), dynamic_type_map);
        }
    }

    /// `processElf`: the `TOC_BASE` label the relocations use.
    fn process_elf(&self, elf_load_helper: &dyn ElfLoadHelper, _monitor: &dyn TaskMonitor) -> Result<(), CancelledException> {
        if !self.can_handle_load_helper(elf_load_helper) {
            return Ok(());
        }
        Self::find_toc_base(elf_load_helper);
        Ok(())
    }

    /// The part of `processGotPlt` before `super.processGotPlt` (the default markup): `setEntryPointContext`, then
    /// for ELFv1 `processOPDSection`.
    fn process_got_plt(&self, elf_load_helper: &dyn ElfLoadHelper, monitor: &dyn TaskMonitor) -> Result<(), CancelledException> {
        if !self.can_handle_load_helper(elf_load_helper) {
            return Ok(());
        }
        Self::set_entry_point_context(elf_load_helper, monitor)?;
        if get_ppc64_elf_abi_version(elf_load_helper.get_elf_header()) != 2 {
            Self::process_opd_section(elf_load_helper, monitor)?;
        }
        Ok(())
    }

    /// The part of `processGotPlt` after `super.processGotPlt`: `TOC_BASE` as `r2`, then the PLT pointer table.
    fn process_got_plt_after_default_markup(
        &self,
        elf_load_helper: &dyn ElfLoadHelper,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        if !self.can_handle_load_helper(elf_load_helper) {
            return Ok(());
        }
        if get_ppc64_elf_abi_version(elf_load_helper.get_elf_header()) == 2 {
            Self::set_toc_base(elf_load_helper);
        }
        if !Self::process_dynamic_plt_pointer_table(elf_load_helper, monitor)? {
            Self::process_plt_section_pointer_table(elf_load_helper, monitor)?;
        }
        Ok(())
    }

    /// `evaluateElfSymbol`: an ELFv2 function with a local entry gets a `.name` function there and its global
    /// entry becomes a thunk to it.
    fn evaluate_elf_symbol(
        &self,
        elf_load_helper: &dyn ElfLoadHelper,
        elf_symbol: &ElfSymbol,
        address: Address,
        is_external: bool,
    ) -> Option<Address> {
        let elf = elf_load_helper.get_elf_header();
        if is_external || !elf_symbol.is_function() || get_ppc64_elf_abi_version(elf) != 2 {
            return Some(address);
        }
        let program = elf_load_helper.get_program();
        let Some(db) = program.as_program_db() else { return Some(address) };
        if !self.can_handle_load_helper(elf_load_helper) || db.get_language().get_language_description().get_size() != 64 {
            return Some(address);
        }
        let name = elf_symbol.get_name_as_string().unwrap_or_default().to_string();
        let local_offset = PPC64_ABIV2_GLOBAL_ENTRY_OFFSET[((elf_symbol.get_other() & 0xe0) >> 5) as usize] * 4;
        let mut local_address = None;
        if local_offset != 0 {
            let local_name = if name.trim().is_empty() { String::new() } else { format!(".{name}") };
            match address.add_no_wrap(local_offset) {
                Ok(local) => {
                    elf_load_helper.create_one_byte_function(Some(&local_name), local.clone(), false);
                    let comment = format!("local function entry for global function {name} at {{@address {}}}", address.format(false, 8));
                    db.set_comment(&local, CommentType::Pre, Some(&comment));
                    local_address = Some(local);
                }
                Err(_) => elf_load_helper.log(&format!("Failed to generate local function symbol {local_name} at {address}+{local_offset}")),
            }
        }
        elf_load_helper.create_one_byte_function(Some(&name), address.clone(), false);
        if let Some(local) = local_address {
            let store = db.get_function_store();
            let mut store = store.write().unwrap_or_else(|p| p.into_inner());
            let ids = (store.function_at(&address).map(|f| f.id()), store.function_at(&local).map(|f| f.id()));
            if let (Some(global), Some(local)) = ids {
                if store.set_thunked_function(global, Some(local)).is_ok() {
                    drop(store);
                    elf_load_helper.set_elf_symbol_address(elf_symbol, Some(address));
                    return None; // symbol creation handled
                }
            }
        }
        Some(address)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_suffix_and_machine_are_the_javas() {
        assert_eq!(PowerPc64ElfExtension::new().get_data_type_suffix(), Some("_PPC64"));
        assert_eq!(EM_PPC64, 21);
    }

    #[test]
    fn the_local_entry_offsets_are_the_elfv2_table() {
        // st_other bits 5..7 give 0, 0, 1, 2, 4, 8, 16 instructions; the value 7 is reserved
        let bytes: Vec<i64> = PPC64_ABIV2_GLOBAL_ENTRY_OFFSET.iter().map(|n| n * 4).collect();
        assert_eq!(bytes, vec![0, 0, 4, 8, 16, 32, 64, 0]);
    }

    #[test]
    fn dynamic_types_are_added() {
        let mut map = std::collections::HashMap::new();
        crate::format::elf::elf_dynamic_type::add_default_types(&mut map);
        let before = map.len();
        PowerPc64ElfExtension::new().add_dynamic_types(&mut map);
        assert_eq!(map.len() - before, 4);
        assert_eq!(map[&0x7000_0003].name, "DT_PPC64_OPT");
        assert_eq!(map[&0x7000_0001].value_type, ElfDynamicValueType::Address);
    }

    #[test]
    fn descriptors_are_three_pointers_unless_the_toc_repeats_at_two_pointers() {
        // two-pointer entries: the TOC (second pointer) of the entry after next repeats at +3 pointers
        assert!(!three_pointer_descriptor(0x5000, Some(0x5000), None));
        // three-pointer entries: +3 pointers is the next entry's code address, not the TOC
        assert!(three_pointer_descriptor(0x5000, Some(0x1_0000), None));
        // a later entry is also two pointers when the word before it (the previous entry's TOC) matches
        assert!(!three_pointer_descriptor(0x5000, Some(0x1_0000), Some(0x5000)));
        // the previous word is only consulted after the forward look succeeded, as in Java
        assert!(three_pointer_descriptor(0x5000, None, Some(0x5000)));
        // nothing readable around: three pointers assumed
        assert!(three_pointer_descriptor(0x5000, None, None));
    }
}
