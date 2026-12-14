//! Port of `ghidra.app.util.bin.format.elf.extend.RISCV_ElfExtension` (12.2).
//!
//! The RISC-V ELF extension has no behaviour beyond recognising an image (machine `EM_RISCV` with a
//! `RISCV` language of 32 or 64 bits) and naming its data-type suffix, `_RISCV`.
//!
//! # Shape
//!
//! As [`Aarch64ElfExtension`](crate::format::elf::extend::aarch64_elf_extension::Aarch64ElfExtension):
//! the trait [`ElfExtension`] listed in
//! [`ElfExtensionFactory`](crate::format::elf::extend::elf_extension_factory::ElfExtensionFactory).

use crate::format::elf::elf_constants::EM_RISCV;
use crate::format::elf::elf_header::ElfHeader;
use crate::format::elf::elf_load_helper::ElfLoadHelper;
use crate::format::elf::extend::elf_extension::ElfExtension;
use crate::program::model::lang::language::Language;

/// `RISCV_PROC`: the name of the RISC-V processor.
pub const RISCV_PROC: &str = "RISCV";
/// `RISCV_SUFFIX`: the suffix of the data types the extension names.
pub const RISCV_SUFFIX: &str = "_RISCV";

/// The RISC-V ELF extension.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RiscvElfExtension;

impl RiscvElfExtension {
    /// A new extension.
    pub fn new() -> Self {
        RiscvElfExtension
    }
}

impl ElfExtension for RiscvElfExtension {
    /// `canHandle(ElfHeader)`: the image's machine is RISC-V.
    fn can_handle_header(&self, elf: &ElfHeader) -> bool {
        elf.e_machine() as u16 == EM_RISCV
    }

    /// `canHandle(ElfLoadHelper)`: the image is RISC-V *and* the program's language is of the
    /// `RISCV` processor and 32 or 64 bits wide.
    fn can_handle_load_helper(&self, elf_load_helper: &dyn ElfLoadHelper) -> bool {
        self.can_handle_header(elf_load_helper.get_elf_header())
            && elf_load_helper.get_program().as_program_db().is_some_and(|db| {
                let language = db.get_language();
                let size = language.get_language_description().get_size();
                (size == 32 || size == 64) && language.processor_name().is_some_and(|name| name == RISCV_PROC)
            })
    }

    /// `getDataTypeSuffix`.
    fn get_data_type_suffix(&self) -> Option<&'static str> {
        Some(RISCV_SUFFIX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_suffix_and_processor_are_the_javas() {
        assert_eq!(RiscvElfExtension::new().get_data_type_suffix(), Some("_RISCV"));
        assert_eq!(RISCV_PROC, "RISCV");
        assert_eq!(EM_RISCV, 243);
    }
}
