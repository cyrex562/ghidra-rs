//! Port of `ghidra.app.util.bin.format.elf.extend.AARCH64_ElfExtension`.
//!
//! The AArch64 ELF extension: it names the architecture's extension program-header and
//! section-header types, and handles the ARM ABI's mapping symbols -- `$x` (code starts here) and
//! `$d` (data starts here), optionally followed by `.<suffix>` -- which the loader must not keep as
//! program symbols.
//!
//! # Shape
//!
//! Java's class extends `ElfExtension` (an `ElfLoadAdapter` subclass) and the loader finds it
//! through `ClassSearcher`. The Rust load adapter is a stateless struct without a registry (see
//! [`ElfLoadAdapter`](crate::format::elf::extend::elf_load_adapter::ElfLoadAdapter)), so this
//! extension is a stateless struct the ELF program builder consults when
//! [`can_handle_load_helper`](Aarch64ElfExtension::can_handle_load_helper) says it applies.
//! Java's overloaded `canHandle` becomes `can_handle_header` / `can_handle_load_helper`.

use crate::format::elf::elf_constants::EM_AARCH64;
use crate::format::elf::elf_header::ElfHeader;
use crate::format::elf::elf_load_helper::ElfLoadHelper;
use crate::format::elf::elf_program_header_type::ElfProgramHeaderType;
use crate::format::elf::elf_section_header_type::ElfSectionHeaderType;
use crate::format::elf::elf_symbol::ElfSymbol;
use crate::program::model::address::Address;

/// `PT_AARCH64_ARCHEXT`: AARCH64 extension program header type value.
pub const PT_AARCH64_ARCHEXT_VALUE: i32 = 0x7000_0000;
/// `SHT_AARCH64_ATTRIBUTES`: attribute section type value.
pub const SHT_AARCH64_ATTRIBUTES_VALUE: i32 = 0x7000_0003;
/// Section header flag: section contains the entry point (`SHF_ENTRYSECT`).
pub const SHF_ENTRYSECT: u32 = 0x1000_0000;
/// Section header flag: section may be multiply defined (`SHF_COMDEF`).
pub const SHF_COMDEF: u32 = 0x8000_0000;

/// The AArch64 ELF extension.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Aarch64ElfExtension;

impl Aarch64ElfExtension {
    /// A new extension.
    pub fn new() -> Self {
        Aarch64ElfExtension
    }

    /// `PT_AARCH64_ARCHEXT`.
    pub fn pt_aarch64_archext() -> ElfProgramHeaderType {
        ElfProgramHeaderType::new(PT_AARCH64_ARCHEXT_VALUE, "PT_AARCH64_ARCHEXT", "AARCH64 extension")
    }

    /// `SHT_AARCH64_ATTRIBUTES`.
    pub fn sht_aarch64_attributes() -> ElfSectionHeaderType {
        ElfSectionHeaderType::new(SHT_AARCH64_ATTRIBUTES_VALUE, "SHT_AARCH64_ATTRIBUTES", "Attribute section")
    }

    /// `canHandle(ElfHeader)`: the image's machine is AArch64.
    pub fn can_handle_header(&self, elf: &ElfHeader) -> bool {
        elf.e_machine() as u16 == EM_AARCH64
    }

    /// `canHandle(ElfLoadHelper)`: the image is AArch64 *and* the program's language is of the
    /// `AARCH64` processor (an AArch64 image may be loaded with another language).
    pub fn can_handle_load_helper(&self, elf_load_helper: &dyn ElfLoadHelper) -> bool {
        self.can_handle_header(elf_load_helper.get_elf_header())
            && elf_load_helper
                .get_program()
                .as_program_db()
                .and_then(|db| db.get_language().processor_name())
                .is_some_and(|name| name == "AARCH64")
    }

    /// `getDataTypeSuffix`.
    pub fn get_data_type_suffix(&self) -> Option<&'static str> {
        Some("_AARCH64")
    }

    /// `evaluateElfSymbol`: `$x` symbols mark their address as code and `$d` symbols protect their
    /// bytes as data; neither is retained as a program symbol (`None`), though the loader's symbol
    /// map still learns where they were placed. Everything else keeps `address`.
    pub fn evaluate_elf_symbol(
        &self,
        elf_load_helper: &dyn ElfLoadHelper,
        elf_symbol: &ElfSymbol,
        address: Address,
        is_external: bool,
    ) -> Option<Address> {
        if is_external {
            return Some(address);
        }
        let name = match elf_symbol.get_name_as_string() {
            Some(name) if !name.trim().is_empty() => name,
            _ => return Some(address),
        };
        if is_mapping_symbol(name, "$x") {
            elf_load_helper.mark_as_code(address.clone());
            // do not retain $x symbols in program due to potential function/thunk naming
            // interference
            elf_load_helper.set_elf_symbol_address(elf_symbol, Some(address));
            return None;
        }
        if is_mapping_symbol(name, "$d") {
            // is data, need to protect as data
            elf_load_helper.create_undefined_data(address.clone(), elf_symbol.get_size() as i32);
            // do not retain $d symbols in program due to excessive duplicate symbols
            elf_load_helper.set_elf_symbol_address(elf_symbol, Some(address));
            return None;
        }
        Some(address)
    }
}

/// `name` is `mapping` itself or `mapping` followed by `.` and a suffix (`$x`, `$x.12`).
fn is_mapping_symbol(name: &str, mapping: &str) -> bool {
    name == mapping || name.strip_prefix(mapping).is_some_and(|rest| rest.starts_with('.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mapping_symbols_are_the_marker_alone_or_with_a_dotted_suffix() {
        assert!(is_mapping_symbol("$x", "$x"));
        assert!(is_mapping_symbol("$x.12", "$x"));
        assert!(is_mapping_symbol("$d.rodata", "$d"));
        assert!(!is_mapping_symbol("$xx", "$x"));
        assert!(!is_mapping_symbol("$d", "$x"));
        assert!(!is_mapping_symbol("x", "$x"));
    }

    #[test]
    fn the_extension_types_carry_the_aarch64_values() {
        assert_eq!(Aarch64ElfExtension::pt_aarch64_archext().value, 0x7000_0000);
        assert_eq!(Aarch64ElfExtension::sht_aarch64_attributes().value, 0x7000_0003);
        assert_eq!(Aarch64ElfExtension::new().get_data_type_suffix(), Some("_AARCH64"));
        assert_eq!(SHF_ENTRYSECT, 0x1000_0000);
        assert_eq!(SHF_COMDEF, 0x8000_0000);
    }
}
