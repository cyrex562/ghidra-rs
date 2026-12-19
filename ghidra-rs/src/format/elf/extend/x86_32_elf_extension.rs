//! Port of `ghidra.app.util.bin.format.elf.extend.X86_32_ElfExtension`.
//!
//! The 32-bit x86 ELF extension: it names the types derived from the image's data with the `_x86`
//! suffix (`Elf32_Dyn_x86`) and, after the default GOT/PLT markup, paints the `DT_PLTGOT` address
//! over every executable `.plt` / `.plt.*` block as the value of `EBX`, so that the PLT thunks of
//! position-independent code (which address their GOT slots through `EBX`) resolve during analysis.
//! x86-64 has no extension in Java.

use crate::format::elf::elf_constants::EM_386;
use crate::format::elf::elf_dynamic_type::dt_pltgot;
use crate::format::elf::elf_header::ElfHeader;
use crate::format::elf::elf_load_helper::ElfLoadHelper;
use crate::format::elf::elf_section_header_constants::DOT_PLT;
use crate::format::elf::extend::elf_extension::ElfExtension;
use crate::program::model::lang::register_value::RegisterValue;
use crate::program::model::lang::language::Language;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// `getDataTypeSuffix`: the suffix of the data types the extension names.
pub const X86_SUFFIX: &str = "_x86";

/// The 32-bit x86 ELF extension.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct X86_32ElfExtension;

impl X86_32ElfExtension {
    /// A new extension.
    pub fn new() -> Self {
        X86_32ElfExtension
    }

    /// `processX86PltSections`: the GOT base is the value of `EBX` over every executable PLT section.
    fn process_x86_plt_sections(
        elf_load_helper: &dyn ElfLoadHelper,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        let elf = elf_load_helper.get_elf_header();
        let Some(dynamic_table) = elf.get_dynamic_table() else { return Ok(()) };
        let pltgot = dt_pltgot();
        if !dynamic_table.contains_dynamic_value(pltgot.value as i64) {
            return Ok(()); // avoid NotFoundException which causes issues for importer
        }
        let Ok(value) = dynamic_table.get_dynamic_value_of_type(&pltgot) else { return Ok(()) };
        // adjusted for image base
        let pltgot_offset = elf_load_helper
            .get_default_address(elf.adjust_address_for_prelink(value))
            .addressable_word_offset();
        let program = elf_load_helper.get_program();
        let Some(ebx) = program.get_register("EBX") else { return Ok(()) };
        let Some(memory) = program.get_memory() else { return Ok(()) };
        let plt_prefix = format!("{DOT_PLT}.");
        for section in elf.get_sections() {
            monitor.check_cancelled()?;
            let name = section.get_name_as_string();
            if !section.is_executable() {
                continue;
            }
            if name == DOT_PLT || name.starts_with(&plt_prefix) {
                let Some(block) = memory.get_block_by_name(&name) else {
                    elf_load_helper.log(&format!("Skipped processing of {name}: memory block not found"));
                    continue;
                };
                // Paint pltgot base over .plt section as EBX value to allow thunks to be resolved during analysis
                let value = RegisterValue::with_value(ebx.clone(), pltgot_offset as u64 as u128);
                if let Some(mut context) = program.get_program_context() {
                    let _ = context.set_register_value(&block.get_start(), &block.get_end(), value);
                }
            }
        }
        Ok(())
    }
}

impl ElfExtension for X86_32ElfExtension {
    /// `canHandle(ElfHeader)`: the image's machine is x86 and it is 32-bit.
    fn can_handle_header(&self, elf: &ElfHeader) -> bool {
        elf.e_machine() as u16 == EM_386 && elf.is32_bit()
    }

    /// `canHandle(ElfLoadHelper)`: the image is 32-bit x86 *and* the program's language is of the
    /// `x86` processor and 32 bits wide.
    fn can_handle_load_helper(&self, elf_load_helper: &dyn ElfLoadHelper) -> bool {
        self.can_handle_header(elf_load_helper.get_elf_header())
            && elf_load_helper.get_program().as_program_db().is_some_and(|db| {
                let language = db.get_language();
                language.processor_name().is_some_and(|name| name == "x86")
                    && language.get_language_description().get_size() == 32
            })
    }

    /// `getDataTypeSuffix`.
    fn get_data_type_suffix(&self) -> Option<&'static str> {
        Some(X86_SUFFIX)
    }

    /// `processGotPlt`: the default markup has run (the builder does it); then the `EBX` painting.
    fn process_got_plt(
        &self,
        elf_load_helper: &dyn ElfLoadHelper,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        if !self.can_handle_load_helper(elf_load_helper) {
            return Ok(());
        }
        Self::process_x86_plt_sections(elf_load_helper, monitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_suffix_and_machine_are_the_javas() {
        assert_eq!(X86_32ElfExtension::new().get_data_type_suffix(), Some("_x86"));
        assert_eq!(EM_386, 3);
    }
}
