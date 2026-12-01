//! Port of `ghidra.app.util.bin.format.elf.extend.ARM_ElfExtension`.
//!
//! The 32-bit ARM ELF extension: it names the architecture's extension program-header and
//! section-header types, records Thumb mode in the program's `TMode` context register where the
//! ARM ABI says code is Thumb, and handles the ABI's mapping symbols -- `$a` (ARM code starts
//! here), `$t` (Thumb code starts here) and `$d` (data starts here), each optionally followed by
//! `.<suffix>` -- which the loader must not keep as program symbols.
//!
//! # Shape
//!
//! Java's class extends `ElfExtension` (an `ElfLoadAdapter` subclass) and the loader finds it
//! through `ClassSearcher`. Here it implements the
//! [`ElfExtension`](crate::format::elf::extend::elf_extension::ElfExtension) trait and is listed in
//! [`ElfExtensionFactory`](crate::format::elf::extend::elf_extension_factory::ElfExtensionFactory).
//!
//! # Not ported
//!
//! * `addLoadOptions` (the `Apply PC Bias to relative relocations` option and its `.ghsinfo`
//!   probe): the loader's option builder is a seam placeholder, so the option keeps the default
//!   [`ArmElfRelocationContext`](crate::format::elf::relocation::arm_elf_relocation_context)
//!   reads when none is given.

use crate::format::elf::extend::elf_extension::ElfExtension;
use crate::format::elf::elf_constants::EM_ARM;
use crate::format::elf::elf_header::ElfHeader;
use crate::format::elf::elf_load_helper::ElfLoadHelper;
use crate::format::elf::elf_program_header_type::ElfProgramHeaderType;
use crate::format::elf::elf_section_header_type::ElfSectionHeaderType;
use crate::format::elf::elf_symbol::{ElfSymbol, STT_FUNC};
use crate::program::model::address::Address;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// `PT_ARM_EXIDX`: frame unwind information program header type value.
pub const PT_ARM_EXIDX_VALUE: i32 = 0x7000_0000;
/// `SHT_ARM_EXIDX` value.
pub const SHT_ARM_EXIDX_VALUE: i32 = 0x7000_0001;
/// `SHT_ARM_PREEMPTMAP` value.
pub const SHT_ARM_PREEMPTMAP_VALUE: i32 = 0x7000_0002;
/// `SHT_ARM_ATTRIBUTES` value.
pub const SHT_ARM_ATTRIBUTES_VALUE: i32 = 0x7000_0003;
/// `SHT_ARM_DEBUGOVERLAY` value.
pub const SHT_ARM_DEBUGOVERLAY_VALUE: i32 = 0x7000_0004;
/// `SHT_ARM_OVERLAYSECTION` value.
pub const SHT_ARM_OVERLAYSECTION_VALUE: i32 = 0x7000_0005;

/// `APPLY_PC_BIAS_TO_RELATIVE_RELOCATIONS_OPTION_NAME`: the option affecting all relative
/// relocations (when the PC bias is already in the relocation addend it is off).
pub const APPLY_PC_BIAS_TO_RELATIVE_RELOCATIONS_OPTION_NAME: &str = "Apply PC Bias to relative relocations";
/// `APPLY_PC_BIAS_TO_RELATIVE_RELOCATIONS_DEFAULT` (reflects binutils).
pub const APPLY_PC_BIAS_TO_RELATIVE_RELOCATIONS_DEFAULT: bool = false;

/// The name of the Thumb-mode context register of the `ARM` languages.
const TMODE_REGISTER: &str = "TMode";

/// The ARM ELF extension.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ArmElfExtension;

impl ArmElfExtension {
    /// A new extension.
    pub fn new() -> Self {
        ArmElfExtension
    }

    /// `PT_ARM_EXIDX`.
    pub fn pt_arm_exidx() -> ElfProgramHeaderType {
        ElfProgramHeaderType::new(PT_ARM_EXIDX_VALUE, "PT_ARM_EXIDX", "Frame unwind information")
    }

    /// `SHT_ARM_EXIDX`.
    pub fn sht_arm_exidx() -> ElfSectionHeaderType {
        ElfSectionHeaderType::new(SHT_ARM_EXIDX_VALUE, "SHT_ARM_EXIDX", "Exception Index table")
    }

    /// `SHT_ARM_PREEMPTMAP`.
    pub fn sht_arm_preemptmap() -> ElfSectionHeaderType {
        ElfSectionHeaderType::new(
            SHT_ARM_PREEMPTMAP_VALUE,
            "SHT_ARM_PREEMPTMAP",
            "BPABI DLL dynamic linking preemption map",
        )
    }

    /// `SHT_ARM_ATTRIBUTES`.
    pub fn sht_arm_attributes() -> ElfSectionHeaderType {
        ElfSectionHeaderType::new(SHT_ARM_ATTRIBUTES_VALUE, "SHT_ARM_ATTRIBUTES", "Object file compatibility attributes")
    }

    /// `SHT_ARM_DEBUGOVERLAY`.
    pub fn sht_arm_debugoverlay() -> ElfSectionHeaderType {
        ElfSectionHeaderType::new(SHT_ARM_DEBUGOVERLAY_VALUE, "SHT_ARM_DEBUGOVERLAY", "See DBGOVL for details")
    }

    /// `SHT_ARM_OVERLAYSECTION`.
    pub fn sht_arm_overlaysection() -> ElfSectionHeaderType {
        ElfSectionHeaderType::new(
            SHT_ARM_OVERLAYSECTION_VALUE,
            "SHT_ARM_OVERLAYSECTION",
            "See Debugging Overlaid Programs (DBGOVL) for details",
        )
    }
}

impl ElfExtension for ArmElfExtension {
    /// `canHandle(ElfHeader)`: the image's machine is ARM.
    fn can_handle_header(&self, elf: &ElfHeader) -> bool {
        elf.e_machine() as u16 == EM_ARM
    }

    /// `canHandle(ElfLoadHelper)`: the image is ARM *and* the program's language is of the `ARM`
    /// processor (an ARM image may be loaded with another language).
    fn can_handle_load_helper(&self, elf_load_helper: &dyn ElfLoadHelper) -> bool {
        self.can_handle_header(elf_load_helper.get_elf_header())
            && elf_load_helper
                .get_program()
                .as_program_db()
                .and_then(|db| db.get_language().processor_name())
                .is_some_and(|name| name == "ARM")
    }

    /// `getDataTypeSuffix`.
    fn get_data_type_suffix(&self) -> Option<&'static str> {
        Some("_ARM")
    }

    /// `processElf`: warns when the language has no `TMode` register (Java's `markup PT_ARM_EXIDX`
    /// is a comment there, not behaviour).
    fn process_elf(
        &self,
        elf_load_helper: &dyn ElfLoadHelper,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        let _ = monitor;
        if !has_tmode_register(elf_load_helper) {
            elf_load_helper.log("WARNING: TMode register not found - Thumb mode not supported");
        }
        Ok(())
    }

    /// `creatingFunction`: a function address with its low bit set is a Thumb entry; the address
    /// is aligned down and `TMode` is set to 1 there. An address that is two-byte aligned but not
    /// four is reserved by the ARM manual and is logged.
    fn creating_function(&self, elf_load_helper: &dyn ElfLoadHelper, function_address: Address) -> Address {
        let mut function_address = function_address;
        if function_address.offset() & 1 != 0 {
            if !has_tmode_register(elf_load_helper) {
                elf_load_helper
                    .log(&format!("TMode mode not supported, unable to mark address as Thumb: {function_address}"));
                return function_address;
            }
            // align address
            if let Ok(previous) = function_address.previous() {
                function_address = previous;
            }
            set_tmode(elf_load_helper, &function_address, 1);
        }
        if function_address.offset() % 4 == 2 {
            // The combination bit[1:0] = 0b10 is reserved.
            elf_load_helper.log(&format!("Function address is two bit aligned (reserved per ARM manual): {function_address}"));
        }
        function_address
    }

    /// `evaluateElfSymbol`: `$t` symbols set `TMode` to 1 and `$a` symbols to 0 at their address
    /// and both mark it as code; `$d` symbols protect their bytes as data; none of the three is
    /// retained as a program symbol (`None`), though the loader's symbol map still learns where
    /// they were placed. A function symbol whose value has its low bit set is Thumb: its address
    /// is aligned down and `TMode` set to 1 there. Everything else keeps `address`.
    fn evaluate_elf_symbol(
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
        let tmode_supported = has_tmode_register(elf_load_helper);
        // ELF ARM - tags ARM code with $a and Thumb code with $t
        if !tmode_supported {
            // Thumb Mode not supported by language
        } else if is_mapping_symbol(name, "$t") {
            set_tmode(elf_load_helper, &address, 1);
            elf_load_helper.mark_as_code(address.clone());
            // do not retain $t symbols in program due to potential function/thunk naming interference
            elf_load_helper.set_elf_symbol_address(elf_symbol, Some(address));
            return None;
        } else if is_mapping_symbol(name, "$a") {
            set_tmode(elf_load_helper, &address, 0);
            elf_load_helper.mark_as_code(address.clone());
            // do not retain $a symbols in program due to potential function/thunk naming interference
            elf_load_helper.set_elf_symbol_address(elf_symbol, Some(address));
            return None;
        } else if name == "$b" {
            // don't do anything this is data
        } else if is_mapping_symbol(name, "$d") {
            // is data, need to protect as data
            elf_load_helper.create_undefined_data(address.clone(), elf_symbol.get_size() as i32);
            // do not retain $d symbols in program due to excessive duplicate symbols
            elf_load_helper.set_elf_symbol_address(elf_symbol, Some(address));
            return None;
        }
        let mut address = address;
        if elf_symbol.get_type() == STT_FUNC && address.offset() & 1 != 0 && tmode_supported {
            if let Ok(previous) = address.previous() {
                address = previous;
            }
            set_tmode(elf_load_helper, &address, 1);
        }
        Some(address)
    }
}

/// `name` is `mapping` itself or `mapping` followed by `.` and a suffix (`$t`, `$a.12`).
fn is_mapping_symbol(name: &str, mapping: &str) -> bool {
    name == mapping || name.strip_prefix(mapping).is_some_and(|rest| rest.starts_with('.'))
}

/// Whether the program's language has a `TMode` context register.
fn has_tmode_register(elf_load_helper: &dyn ElfLoadHelper) -> bool {
    let program = elf_load_helper.get_program();
    let context = program.get_program_context();
    context.is_some_and(|context| context.get_register(TMODE_REGISTER).is_some())
}

/// `getProgramContext().setValue(tmodeRegister, address, address, value)`; a context change
/// exception is ignored, since there should be no instructions at the time of import.
fn set_tmode(elf_load_helper: &dyn ElfLoadHelper, address: &Address, value: i128) {
    let program = elf_load_helper.get_program();
    let Some(mut context) = program.get_program_context() else { return };
    let Some(tmode) = context.get_register(TMODE_REGISTER) else { return };
    let _ = context.set_value(&tmode, address, address, Some(value));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mapping_symbols_are_the_marker_alone_or_with_a_dotted_suffix() {
        assert!(is_mapping_symbol("$t", "$t"));
        assert!(is_mapping_symbol("$a.12", "$a"));
        assert!(is_mapping_symbol("$d.rodata", "$d"));
        assert!(!is_mapping_symbol("$ta", "$t"));
        assert!(!is_mapping_symbol("$d", "$a"));
        assert!(!is_mapping_symbol("t", "$t"));
    }

    #[test]
    fn the_extension_types_carry_the_arm_values() {
        assert_eq!(ArmElfExtension::pt_arm_exidx().value, 0x7000_0000);
        assert_eq!(ArmElfExtension::sht_arm_exidx().value, 0x7000_0001);
        assert_eq!(ArmElfExtension::sht_arm_preemptmap().value, 0x7000_0002);
        assert_eq!(ArmElfExtension::sht_arm_attributes().value, 0x7000_0003);
        assert_eq!(ArmElfExtension::sht_arm_debugoverlay().value, 0x7000_0004);
        assert_eq!(ArmElfExtension::sht_arm_overlaysection().value, 0x7000_0005);
        assert_eq!(ArmElfExtension::new().get_data_type_suffix(), Some("_ARM"));
    }
}
