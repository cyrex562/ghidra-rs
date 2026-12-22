//! Port of `ghidra.app.util.bin.format.elf.extend.ElfExtensionFactory`.
//!
//! Java's factory asks `ClassSearcher` for every `ElfExtension` on the classpath and returns the
//! first whose `canHandle` accepts the image. Rust has no classpath scan, so the extensions that
//! have been ported are listed explicitly in one static registry; the lookup semantics (first
//! accepting extension wins, `None` meaning "use the default `ElfLoadAdapter`") are unchanged.
//! Java has an x86 extension for 32-bit images only (x86-64 images load with the default adapter).

use crate::format::elf::elf_header::ElfHeader;
use crate::format::elf::elf_load_helper::ElfLoadHelper;
use crate::format::elf::extend::aarch64_elf_extension::Aarch64ElfExtension;
use crate::format::elf::extend::arm_elf_extension::ArmElfExtension;
use crate::format::elf::extend::elf_extension::ElfExtension;
use crate::format::elf::extend::mips_elf_extension::MipsElfExtension;
use crate::format::elf::extend::power_pc64_elf_extension::PowerPc64ElfExtension;
use crate::format::elf::extend::riscv_elf_extension::RiscvElfExtension;
use crate::format::elf::extend::x86_32_elf_extension::X86_32ElfExtension;

static AARCH64: Aarch64ElfExtension = Aarch64ElfExtension;
static ARM: ArmElfExtension = ArmElfExtension;
static MIPS: MipsElfExtension = MipsElfExtension;
static PPC64: PowerPc64ElfExtension = PowerPc64ElfExtension;
static RISCV: RiscvElfExtension = RiscvElfExtension;
static X86_32: X86_32ElfExtension = X86_32ElfExtension;

/// Every ported `ElfExtension`, in lookup order.
static EXTENSIONS: [&(dyn ElfExtension); 6] = [&AARCH64, &ARM, &MIPS, &PPC64, &RISCV, &X86_32];

/// Lookup of the processor-specific ELF extension for an image.
pub struct ElfExtensionFactory;

impl ElfExtensionFactory {
    /// All registered extensions.
    pub fn get_all_extensions() -> &'static [&'static dyn ElfExtension] {
        &EXTENSIONS
    }

    /// `getLoadAdapter(ElfHeader)`: the first extension whose `canHandle(ElfHeader)` accepts the
    /// image, or `None` for the default adapter.
    pub fn get_load_adapter(elf: &ElfHeader) -> Option<&'static dyn ElfExtension> {
        EXTENSIONS.iter().copied().find(|ext| ext.can_handle_header(elf))
    }

    /// The first extension whose `canHandle(ElfLoadHelper)` accepts the image being loaded (which
    /// also checks the program's language), or `None` for the default adapter.
    pub fn get_extension_for_load(elf_load_helper: &dyn ElfLoadHelper) -> Option<&'static dyn ElfExtension> {
        EXTENSIONS.iter().copied().find(|ext| ext.can_handle_load_helper(elf_load_helper))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_lists_the_ported_extensions_in_lookup_order() {
        let suffixes: Vec<_> = ElfExtensionFactory::get_all_extensions()
            .iter()
            .map(|e| e.get_data_type_suffix())
            .collect();
        assert_eq!(suffixes, vec![Some("_AARCH64"), Some("_ARM"), Some("_MIPS"), Some("_PPC64"), Some("_RISCV"), Some("_x86")]);
    }
}
