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
//! The ELFv1 function-descriptor handling (`.opd`) is not ported: ELFv1 is the big-endian PowerPC 64 ABI
//! and the importer does not accept big-endian PowerPC 64 images, so it cannot be reached.

use crate::format::elf::elf_constants::EM_PPC64;
use crate::format::elf::elf_dynamic_type::{add_dynamic_type, dt_pltgot, dt_pltrel, dt_pltrelsz, dt_rela, ElfDynamicType, ElfDynamicValueType};
use crate::format::elf::elf_header::ElfHeader;
use crate::format::elf::elf_load_helper::ElfLoadHelper;
use crate::format::elf::elf_symbol::ElfSymbol;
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
    fn process_dynamic_plt_pointer_table(elf_load_helper: &dyn ElfLoadHelper) -> bool {
        let elf = elf_load_helper.get_elf_header();
        let Some(dynamic_table) = elf.get_dynamic_table() else { return false };
        let (pltgot, pltrelsz, pltrel) = (dt_pltgot(), dt_pltrelsz(), dt_pltrel());
        if !dynamic_table.contains_dynamic_value_of_type(&pltgot)
            || !dynamic_table.contains_dynamic_value_of_type(&pltrelsz)
            || !dynamic_table.contains_dynamic_value_of_type(&pltrel)
        {
            return false;
        }
        let (Ok(pltgot_offset), Ok(rel_size), Ok(rel_type)) = (
            dynamic_table.get_dynamic_value_of_type(&pltgot),
            dynamic_table.get_dynamic_value_of_type(&pltrelsz),
            dynamic_table.get_dynamic_value_of_type(&pltrel),
        ) else {
            return false;
        };
        let plt_addr = elf_load_helper.get_default_address(elf.adjust_address_for_prelink(pltgot_offset));
        let program = elf_load_helper.get_program();
        let executable = match program.get_memory().and_then(|m| m.get_block(&plt_addr)) {
            Some(block) => block.is_execute(),
            None => return false,
        };
        if executable {
            return false; // PLT block is executable
        }
        let rel_entry_size = if rel_type == dt_rela().value as i64 { 24 } else { 16 };
        Self::markup_elf_v2_plt_got(elf_load_helper, &plt_addr, rel_size / rel_entry_size);
        true
    }

    /// `processPpc64PltSectionPointerTable`: a non-executable `.plt` section becomes read-only pointers.
    fn process_plt_section_pointer_table(elf_load_helper: &dyn ElfLoadHelper) {
        let elf = elf_load_helper.get_elf_header();
        let Ok(Some(section)) = elf.get_section(".plt") else { return };
        if section.is_executable() {
            return;
        }
        let program = elf_load_helper.get_program();
        let Some(memory) = program.get_memory() else { return };
        let Some(block) = memory.get_block_by_name(&section.get_name_as_string()) else { return };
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
        Self::markup_elf_v2_plt_got(elf_load_helper, &start, -1);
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

    /// The part of `processGotPlt` before `super.processGotPlt` (the default markup): `setEntryPointContext`.
    fn process_got_plt(&self, elf_load_helper: &dyn ElfLoadHelper, monitor: &dyn TaskMonitor) -> Result<(), CancelledException> {
        if !self.can_handle_load_helper(elf_load_helper) {
            return Ok(());
        }
        Self::set_entry_point_context(elf_load_helper, monitor)
    }

    /// The part of `processGotPlt` after `super.processGotPlt`: `TOC_BASE` as `r2`, then the PLT pointer table.
    fn process_got_plt_after_default_markup(
        &self,
        elf_load_helper: &dyn ElfLoadHelper,
        _monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        if !self.can_handle_load_helper(elf_load_helper) || get_ppc64_elf_abi_version(elf_load_helper.get_elf_header()) != 2 {
            return Ok(());
        }
        Self::set_toc_base(elf_load_helper);
        if !Self::process_dynamic_plt_pointer_table(elf_load_helper) {
            Self::process_plt_section_pointer_table(elf_load_helper);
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
}
