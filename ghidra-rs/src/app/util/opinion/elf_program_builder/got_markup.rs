//! `ElfProgramBuilder` phase 3, scoped to what an x86-64, AArch64 or ARM executable or shared object needs for
//! its GOT to read as Ghidra shows it: the dynamic relocations that fill GOT slots
//! (`processRelocations` with the `X86_64_ElfRelocationHandler` cases below), and the default
//! GOT markup (`ElfLoadAdapter.processGotPlt` -> `ElfDefaultGotPltMarkup.processGOTSections`),
//! which types every GOT slot as a pointer -- so a slot filled with an import's EXTERNAL block
//! address gets a DATA reference to that import's symbol.
//!
//! # What is ported
//!
//! * `processRelocations` / `processRelocationTable` / `processRelocationTableEntries` for a
//!   non-relocatable x86-64 image (`ET_EXEC` / `ET_DYN`), RELR tables included, applying
//!   `X86_64_ElfRelocationHandler.relocate`'s `R_X86_64_RELATIVE`, `RELATIVE64`, `IRELATIVE`,
//!   `64`, `GLOB_DAT` and `JUMP_SLOT` cases (symbol value: the symbol's program address, as
//!   `ElfRelocationContext.getSymbolValue`).
//! * `ElfDefaultGotPltMarkup.processGOTSections` / `processGOT` (first-entry `_DYNAMIC` fixup
//!   included) / `createPointer` / `isValidPointer` / `removeMemRefs`.
//!
//! * The data relocations of `AARCH64_ElfRelocationHandler.relocate` for a linked AArch64 image:
//!   `RELATIVE`, `ABS64/32/16`, `PREL64/32/16`, `GLOB_DAT` and `JUMP_SLOT` (with their `P32`
//!   twins; a `JUMP_SLOT` to an EXTERNAL or `.plt` symbol also makes the import's external
//!   function linkage), and `COPY` reported as unsupported. The instruction-patching types of
//!   object files (`MOVW_UABS_*`, `ADR_PREL_PG_HI21`, `*_LO12_NC`, `CALL26`/`JUMP26`, GOT-page
//!   relocations) are applied for relocatable objects (below); the rest are counted in the log.
//!
//! * The data relocations of `ARM_ElfRelocationHandler.relocate` for a linked 32-bit ARM image
//!   (`REL` tables: the addend is read back from the relocated word): `RELATIVE`, `ABS32`,
//!   `ABS16`, `ABS_8`, `REL32`, `PREL31`, `GLOB_DAT` and `JUMP_SLOT` (which, as for AArch64, makes
//!   the import's external function linkage), and `COPY` reported as unsupported. The
//!   instruction-patching types (`PC24`, `CALL`, `JUMP24`, `PLT32`, `MOVW`/`MOVT`, `THM_*`) are
//!   in `arm_relocations.rs`; other types are `markAsUnhandled` and counted in the log.
//! * 32-bit MIPS (`mips_relocations.rs`): `MIPS_ElfRelocationHandler.relocate` with
//!   `MIPS_ElfRelocationContext` (deferred HI16/GOT16 pairing with LO16, compound relocations,
//!   the per-section `%got<section>` GOT, JALR to `jal` for imports), for objects and linked images.
//! * The data relocations of `RISCV_ElfRelocationHandler.relocate` for a linked RISC-V image
//!   (`RELA` tables): `RELATIVE`, `32`, `64` and `JUMP_SLOT`, and `COPY` reported as unsupported.
//!
//! # Not yet ported
//!
//! * Other machines' relocation handlers, the remaining x86-64 relocation types (each unhandled kind is logged once with its
//!   count), and the object-module relocations of the other machines. A relocation of a type not
//!   ported here is recorded `UNSUPPORTED` (Java's handler would apply it) and, unlike Java's,
//!   bookmarked only by the log line above.
//!
//! # Relocatable objects (`ET_REL`)
//!
//! `GOTPCRELX`/`REX_GOTPCRELX` are relaxed as `X86_64_ElfRelocationHandler` does (MOV -> LEA, indirect
//! JMP -> JMP + NOP, indirect CALL -> addr32 CALL), each logging a 2-byte artificial relocation entry
//! (`addArtificialRelocTableEntry`); any other instruction falls through to the `GOTPCREL` handling.
//!
//! Each relocation table is applied at its target section's load address (`processRelocationTable`),
//! x86-64 with `PC32`/`PLT32`/`32`/`32S`/`64`/`16`/`8`/`SIZE*`/`GOT*` types and AArch64 with the
//! instruction-patching types (`MOVW_UABS_*`, `ADR_PREL_PG_HI21`, `*_LO12_NC`, `CALL26`/`JUMP26`,
//! the GOT-page types). GOT-relative types allocate a `%got` block (`got_context.rs`).
//! `processDynamicPLTGOT` (no section headers), `processPLTSection` (PLT disassembly and
//! external-function conversion), marking `.got` blocks read-only, `setConstant` (a no-op for
//! `.got` blocks anyway), and the ARM pre-link image-base heuristic are not ported.
//!
//! # The relocation table
//!
//! As `processRelocationTableEntries` does, every relocation (types `NONE` aside) is recorded in
//! the program's relocation table with its status (`SKIPPED` when relocations are not performed,
//! `FAILURE` for a missing symbol table, block or symbol, `UNSUPPORTED` for `COPY`/TLS, else the
//! handler's `APPLIED` with its byte length), type, `[symbol index]`, symbol name and original
//! file bytes, and failures are bookmarked ("Relocation" category, `ERROR`/`WARNING`) with the
//! `markupErrorOrWarning` text. Divergences: an uninitialized block is reported as a failure
//! rather than converted to initialized (`Memory.convertToInitialized` has no implementation to
//! call), and relocation-type names in the markup are given for the types this loader names.
//! * `processDynamicPLTGOT` (no section headers), `processPLTSection` (PLT disassembly and
//!   external-function conversion), marking `.got` blocks read-only, `setConstant` (a no-op for
//!   `.got` blocks anyway), and the ARM pre-link image-base heuristic.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::{ElfLoadError, ElfProgramBuilder};
use crate::app::util::opinion::elf_loader_options_factory as options_factory;
use crate::format::elf::elf_constants::{EM_386, EM_AARCH64, EM_ARM, EM_MIPS, EM_PPC, EM_LOONGARCH, EM_PPC64, EM_RISCV, EM_SPARC, EM_SPARC32PLUS, EM_SPARCV9, EM_X86_64};
use crate::format::elf::elf_load_helper::ElfLoadHelper;
use crate::format::elf::extend::elf_extension_factory::ElfExtensionFactory;
use crate::format::elf::elf_relocation::ElfRelocation;
use crate::format::elf::elf_relocation_table::ElfRelocationTable;
use crate::format::elf::elf_section_header_constants::{DOT_GOT, DOT_PLT};
use crate::program::model::address::Address;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::mutability_settings_definition;
use crate::program::model::data::pointer_data_type::PointerDataType;
use crate::program::model::data::pointer_typedef::PointerTypedef;
use crate::util::msg::Msg;
use crate::program::model::symbol::SourceType;
use crate::app::util::pseudo_disassembler::has_low_bit_code_mode_in_addr_values;
use crate::program::disassemble::disassembler::Disassembler;
use crate::program::model::address::{AddressSet, AddressSetView};
use crate::format::elf::elf_symbol::FORMATTED_NO_NAME;
use crate::format::elf::elf_symbol_name_utils;
use crate::program::model::listing::bookmark_type;
use crate::program::model::reloc::{RelocationResult, RelocationStatus};
use crate::util::task::{DummyMonitor, TaskMonitor};
use crate::format::elf::relocation::aarch64_elf_relocation_type::Aarch64ElfRelocationType as A64;
use crate::format::elf::relocation::x86_64_elf_relocation_type::X86_64ElfRelocationType as X64;

// AARCH64_ElfRelocationType ids applied here.
const R_AARCH64_P32_ABS32: i32 = 1;
const R_AARCH64_P32_ABS16: i32 = 2;
const R_AARCH64_P32_PREL32: i32 = 3;
const R_AARCH64_P32_PREL16: i32 = 4;
const R_AARCH64_P32_COPY: i32 = 180;
const R_AARCH64_P32_GLOB_DAT: i32 = 181;
const R_AARCH64_P32_JUMP_SLOT: i32 = 182;
const R_AARCH64_P32_RELATIVE: i32 = 183;
const R_AARCH64_ABS64: i32 = 257;
const R_AARCH64_ABS32: i32 = 258;
const R_AARCH64_ABS16: i32 = 259;
const R_AARCH64_PREL64: i32 = 260;
const R_AARCH64_PREL32: i32 = 261;
const R_AARCH64_PREL16: i32 = 262;
const R_AARCH64_COPY: i32 = 1024;
const R_AARCH64_GLOB_DAT: i32 = 1025;
const R_AARCH64_JUMP_SLOT: i32 = 1026;
const R_AARCH64_RELATIVE: i32 = 1027;

// ARM_ElfRelocationType ids applied here.
const R_ARM_ABS32: i32 = 2;
const R_ARM_REL32: i32 = 3;
const R_ARM_ABS16: i32 = 5;
const R_ARM_ABS_8: i32 = 8;
const R_ARM_COPY: i32 = 20;
const R_ARM_GLOB_DAT: i32 = 21;
const R_ARM_JUMP_SLOT: i32 = 22;
const R_ARM_RELATIVE: i32 = 23;
const R_ARM_PREL31: i32 = 42;

// RISCV_ElfRelocationType ids applied here.
const R_PPC_RELATIVE: i32 = 22;
const R_SPARC_RELATIVE: i32 = 22;
const R_PPC64_RELATIVE: i32 = 22;
const R_RISCV_32: i32 = 1;
const R_RISCV_64: i32 = 2;
const R_RISCV_RELATIVE: i32 = 3;
const R_RISCV_COPY: i32 = 4;
const R_RISCV_JUMP_SLOT: i32 = 5;

// X86_32_ElfRelocationType ids applied here.
const R_386_32: i32 = 1;
const R_386_PC32: i32 = 2;
const R_386_GOT32: i32 = 3;
const R_386_PLT32: i32 = 4;
const R_386_COPY: i32 = 5;
const R_386_GLOB_DAT: i32 = 6;
const R_386_JMP_SLOT: i32 = 7;
const R_386_RELATIVE: i32 = 8;
const R_386_GOTOFF: i32 = 9;
const R_386_GOTPC: i32 = 10;
const R_386_TLS_TPOFF: i32 = 14;
const R_386_TLS_DTPMOD32: i32 = 35;
const R_386_TLS_DTPOFF32: i32 = 36;
const R_386_TLS_TPOFF32: i32 = 37;
const R_386_IRELATIVE: i32 = 42;

// X86_64_ElfRelocationType ids applied here.
const R_X86_64_64: i32 = 1;
const R_X86_64_PC32: i32 = 2;
const R_X86_64_GOT32: i32 = 3;
const R_X86_64_PLT32: i32 = 4;
const R_X86_64_32: i32 = 10;
const R_X86_64_32S: i32 = 11;
const R_X86_64_16: i32 = 12;
const R_X86_64_PC16: i32 = 13;
const R_X86_64_8: i32 = 14;
const R_X86_64_PC8: i32 = 15;
const R_X86_64_GOTOFF64: i32 = 25;
const R_X86_64_GOTPC32: i32 = 26;
const R_X86_64_SIZE32: i32 = 32;
const R_X86_64_SIZE64: i32 = 33;
const R_X86_64_COPY: i32 = 5;
const R_X86_64_DTPMOD64: i32 = 16;
const R_X86_64_DTPOFF64: i32 = 17;
const R_X86_64_TPOFF64: i32 = 18;
const R_X86_64_TLSDESC: i32 = 36;
const R_X86_64_GLOB_DAT: i32 = 6;
const R_X86_64_JUMP_SLOT: i32 = 7;
const R_X86_64_RELATIVE: i32 = 8;
const R_X86_64_IRELATIVE: i32 = 37;
const R_X86_64_RELATIVE64: i32 = 38;

// AARCH64_ElfRelocationType ids of the instruction-patching relocations of object modules.
macro_rules! a64_ids {
    ($($name:ident),* $(,)?) => {
        $(const $name: i32 = A64::$name.type_id_value();)*
    };
}
a64_ids!(
    R_AARCH64_MOVW_UABS_G0,
    R_AARCH64_MOVW_UABS_G0_NC,
    R_AARCH64_MOVW_UABS_G1,
    R_AARCH64_MOVW_UABS_G1_NC,
    R_AARCH64_MOVW_UABS_G2,
    R_AARCH64_MOVW_UABS_G2_NC,
    R_AARCH64_MOVW_UABS_G3,
    R_AARCH64_ADR_PREL_PG_HI21,
    R_AARCH64_P32_ADR_PREL_PG_HI21,
    R_AARCH64_ADD_ABS_LO12_NC,
    R_AARCH64_P32_ADD_ABS_LO12_NC,
    R_AARCH64_LDST8_ABS_LO12_NC,
    R_AARCH64_P32_LDST8_ABS_LO12_NC,
    R_AARCH64_LDST16_ABS_LO12_NC,
    R_AARCH64_P32_LDST16_ABS_LO12_NC,
    R_AARCH64_LDST32_ABS_LO12_NC,
    R_AARCH64_P32_LDST32_ABS_LO12_NC,
    R_AARCH64_LDST64_ABS_LO12_NC,
    R_AARCH64_P32_LDST64_ABS_LO12_NC,
    R_AARCH64_LDST128_ABS_LO12_NC,
    R_AARCH64_JUMP26,
    R_AARCH64_P32_JUMP26,
    R_AARCH64_CALL26,
    R_AARCH64_P32_CALL26,
    R_AARCH64_ADR_GOT_PAGE,
    R_AARCH64_P32_ADR_GOT_PAGE,
    R_AARCH64_LD64_GOT_LO12_NC,
    R_AARCH64_P32_LD32_GOT_LO12_NC,
);

// X86_64_ElfRelocationType ids of the GOT-relative relocations.
const R_X86_64_GOTPCREL: i32 = X64::R_X86_64_GOTPCREL.type_id_value();
const R_X86_64_GOTPCREL64: i32 = X64::R_X86_64_GOTPCREL64.type_id_value();
const R_X86_64_GOTPCRELX: i32 = X64::R_X86_64_GOTPCRELX.type_id_value();
const R_X86_64_REX_GOTPCRELX: i32 = X64::R_X86_64_REX_GOTPCRELX.type_id_value();

/// Why a relocation handler could not apply a relocation.
pub(super) enum RelocFailure {
    /// `handleUnresolvedSymbol`: the relocation's symbol was not placed by the loader.
    Unresolved,
    /// A `MemoryAccessException` (or an error reported in its place) with its message.
    Memory(String),
}

impl From<String> for RelocFailure {
    fn from(message: String) -> Self {
        RelocFailure::Memory(message)
    }
}

impl From<&str> for RelocFailure {
    fn from(message: &str) -> Self {
        RelocFailure::Memory(message.to_string())
    }
}

mod loongarch;
mod ppc64;
mod sparc;
pub(super) mod riscv_ppc;

impl ElfProgramBuilder<'_> {
    /// Port of `processRelocations` for x86-64 images; see the module docs.
    pub(super) fn process_relocations(&self, monitor: &dyn TaskMonitor) -> Result<(), ElfLoadError> {
        let tables = self.elf.get_relocation_tables();
        if tables.is_empty() {
            return Ok(());
        }
        monitor.set_message("Processing relocation tables...");
        self.markup_relocation_tables();
        let perform = options_factory::perform_relocations(self.options);
        let machine = self.elf.e_machine() as u16;
        let supported = machine == EM_X86_64
            || machine == EM_386
            || machine == EM_AARCH64
            || machine == EM_ARM
            || machine == EM_RISCV
            || machine == EM_LOONGARCH
            || (machine == EM_PPC && self.elf.is32_bit())
            || (machine == EM_PPC64 && self.elf.is64_bit())
            || (machine == EM_SPARCV9 && self.elf.is64_bit())
            || (matches!(machine, EM_SPARC | EM_SPARC32PLUS) && self.elf.is32_bit())
            || self.handles_mips_relocations();
        if perform && !supported {
            self.log("ELF relocation handler extension not found!  Unable to process relocations.");
            return Ok(());
        }
        let mut unhandled: BTreeMap<i32, usize> = BTreeMap::new();
        for table in tables {
            monitor.check_cancelled()?;
            self.process_relocation_table(table, perform, &mut unhandled, monitor)?;
        }
        // ElfRelocationContext.dispose: flush an object module's GOT
        self.create_got();
        for (ty, count) in unhandled {
            let arch = match machine {
                EM_AARCH64 => "AArch64",
                EM_ARM => "ARM",
                EM_RISCV => "RISC-V",
                EM_LOONGARCH => "LoongArch",
                EM_PPC | EM_PPC64 => "PowerPC",
                EM_SPARC | EM_SPARC32PLUS | EM_SPARCV9 => "SPARC",
                EM_MIPS => "MIPS",
                EM_386 => "x86-32",
                _ => "x86-64",
            };
            self.log(&format!("ELF {arch} relocation type {ty} is not applied by this loader yet ({count} relocations)"));
        }
        Ok(())
    }

    /// `processRelocationTable` + `processRelocationTableEntries` for a non-relocatable image:
    /// every relocation entry is applied (when `perform`) and then recorded in the program's
    /// relocation table with its status, type, symbol index, symbol name and original bytes.
    fn process_relocation_table(
        &self,
        table: &Arc<ElfRelocationTable>,
        perform: bool,
        unhandled: &mut BTreeMap<i32, usize>,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), ElfLoadError> {
        let mut base = self.get_default_address(self.elf.adjust_address_for_prelink(0));
        if let Some(section) = table.get_section_to_be_relocated(&self.elf) {
            // relocation offsets are relative to the start of the section's load address
            match self.find_load_address(section, 0) {
                Some(load_address) => {
                    if self.elf.is_relocatable() {
                        base = load_address;
                    }
                }
                None => {
                    self.log(&format!(
                        "Failed to identify relocation base address for relocation table 0x{:x} [section: {}]",
                        table.get_address_offset(),
                        section.get_name_as_string()
                    ));
                    return Ok(());
                }
            }
        }
        let symbol_table = table.get_associated_symbol_table();
        let missing_symbol_table = table.is_missing_required_symbol_table();
        let mips = self.handles_mips_relocations();
        if mips {
            self.mips_start_table(table);
        }
        if missing_symbol_table && perform {
            self.log("Unable to apply dynamic relocations due to missing symbol table");
        }
        for reloc in table.get_relocations() {
            monitor.check_cancelled()?;
            let ty = if table.is_relr_table() { self.relr_relocation_type() } else { reloc.get_type() };
            if ty == 0 {
                continue; // R_X86_64_NONE / R_AARCH64_NONE
            }
            let reloc_addr = base.add_wrap(reloc.get_offset());
            self.relocated.borrow_mut().insert(reloc_addr.clone());
            let symbol_index = reloc.get_symbol_index();
            let symbol = symbol_table.and_then(|t| t.get_symbol(symbol_index));
            let symbol_name: Option<String> = match symbol_table {
                Some(t) => t.get_symbol_name(symbol_index).map(|n| elf_symbol_name_utils::replace_invalid_chars(&n)),
                None => Some(String::new()),
            };
            let mut result = RelocationResult::SKIPPED;
            if perform {
                result = if missing_symbol_table {
                    self.mark_as_error_with_type_id(&reloc_addr, ty, -1, symbol_name.as_deref(), "Missing symbol table");
                    RelocationResult::FAILURE
                } else {
                    self.process_relocation(
                        table,
                        reloc,
                        ty,
                        &reloc_addr,
                        symbol_table.is_some(),
                        symbol,
                        symbol_name.as_deref(),
                        unhandled,
                    )
                };
            }
            // Save relocation data - uses original FileBytes
            if let Some(mut relocations) = self.program.get_relocation_table() {
                relocations.add_with_byte_length(
                    reloc_addr,
                    result.status(),
                    reloc.get_type(),
                    vec![i64::from(symbol_index)],
                    result.byte_length(),
                    symbol_name,
                );
            }
        }
        if mips {
            self.mips_end_table();
        }
        Ok(())
    }

    /// The block checks of `processRelocationTableEntries` and `ElfRelocationContext
    /// .processRelocation`, then the machine's handler.
    #[allow(clippy::too_many_arguments)]
    fn process_relocation(
        &self,
        table: &ElfRelocationTable,
        reloc: &ElfRelocation,
        ty: i32,
        reloc_addr: &Address,
        has_symbol_table: bool,
        symbol: Option<&crate::format::elf::elf_symbol::ElfSymbol>,
        symbol_name: Option<&str>,
        unhandled: &mut BTreeMap<i32, usize>,
    ) -> RelocationResult {
        let symbol_index = reloc.get_symbol_index();
        let block_initialized = self
            .program
            .get_memory()
            .and_then(|m| m.get_block(reloc_addr).map(|b| b.is_initialized()));
        match block_initialized {
            None => {
                self.log(&format!(
                    "Unable to perform relocation: Type = {ty} (0x{ty:x}) at {reloc_addr} (Symbol = {}) - Block is non-existent",
                    symbol_name.unwrap_or_default()
                ));
                return RelocationResult::FAILURE;
            }
            Some(false) => {
                // Java converts the block to initialized; a failure to do so is what is reported
                self.mark_as_error_with_type_id(reloc_addr, ty, -1, symbol_name, "Uninitialized memory");
                return RelocationResult::FAILURE;
            }
            Some(true) => {}
        }
        // ElfRelocationContext.processRelocation: the context's own checks
        if has_symbol_table && symbol.is_none() {
            self.mark_as_error_with_type_id(reloc_addr, ty, -1, None, &format!("Invalid symbol index ({symbol_index})"));
            return RelocationResult::FAILURE;
        }
        if symbol.is_some_and(|s| s.is_tls()) {
            self.markup(
                "ELF Relocation Warning",
                Some("Relocation for TLS Symbol not supported"),
                reloc_addr,
                &Self::default_type_detail(ty),
                symbol_index,
                symbol_name,
                bookmark_type::WARNING,
            );
            return RelocationResult::UNSUPPORTED;
        }
        match self.apply_relocation(table, reloc, ty, reloc_addr, symbol_index, symbol, unhandled) {
            Ok(result) => result,
            Err(RelocFailure::Unresolved) => {
                // handleUnresolvedSymbol
                self.mark_as_unhandled(reloc_addr, ty, symbol_index, symbol_name);
                self.mark_as_error(reloc_addr, ty, symbol_index, symbol_name, "Failed to resolve relocation symbol");
                RelocationResult::FAILURE
            }
            Err(RelocFailure::Memory(message)) => {
                self.log(&message);
                self.mark_as_error_with_type_id(
                    reloc_addr,
                    ty,
                    symbol_index,
                    symbol_name,
                    &format!("Processing Failure - {message}"),
                );
                RelocationResult::FAILURE
            }
        }
    }

    /// `ElfRelocationHandler.getDefaultRelocationTypeDetail`.
    pub(super) fn default_type_detail(ty: i32) -> String {
        format!("Type = {} (0x{:x})", ty as u32, ty as u32)
    }

    /// `AbstractElfRelocationHandler.getRelocationTypeDetail` for the types this loader names,
    /// else the default detail.
    fn type_detail(&self, ty: i32) -> String {
        let name = match (self.elf.e_machine() as u16, ty) {
            (EM_X86_64, R_X86_64_64) => "R_X86_64_64",
            (EM_X86_64, R_X86_64_PC32) => "R_X86_64_PC32",
            (EM_X86_64, R_X86_64_GOT32) => "R_X86_64_GOT32",
            (EM_X86_64, R_X86_64_PLT32) => "R_X86_64_PLT32",
            (EM_X86_64, R_X86_64_32) => "R_X86_64_32",
            (EM_X86_64, R_X86_64_32S) => "R_X86_64_32S",
            (EM_X86_64, R_X86_64_16) => "R_X86_64_16",
            (EM_X86_64, R_X86_64_PC16) => "R_X86_64_PC16",
            (EM_X86_64, R_X86_64_8) => "R_X86_64_8",
            (EM_X86_64, R_X86_64_PC8) => "R_X86_64_PC8",
            (EM_X86_64, R_X86_64_GOTOFF64) => "R_X86_64_GOTOFF64",
            (EM_X86_64, R_X86_64_GOTPC32) => "R_X86_64_GOTPC32",
            (EM_X86_64, R_X86_64_SIZE32) => "R_X86_64_SIZE32",
            (EM_X86_64, R_X86_64_SIZE64) => "R_X86_64_SIZE64",
            (EM_X86_64, R_X86_64_COPY) => "R_X86_64_COPY",
            (EM_X86_64, R_X86_64_GLOB_DAT) => "R_X86_64_GLOB_DAT",
            (EM_X86_64, R_X86_64_JUMP_SLOT) => "R_X86_64_JUMP_SLOT",
            (EM_X86_64, R_X86_64_RELATIVE) => "R_X86_64_RELATIVE",
            (EM_X86_64, R_X86_64_DTPMOD64) => "R_X86_64_DTPMOD64",
            (EM_X86_64, R_X86_64_DTPOFF64) => "R_X86_64_DTPOFF64",
            (EM_X86_64, R_X86_64_TPOFF64) => "R_X86_64_TPOFF64",
            (EM_X86_64, R_X86_64_TLSDESC) => "R_X86_64_TLSDESC",
            (EM_X86_64, R_X86_64_IRELATIVE) => "R_X86_64_IRELATIVE",
            (EM_X86_64, R_X86_64_RELATIVE64) => "R_X86_64_RELATIVE64",
            (EM_AARCH64, R_AARCH64_ABS64) => "R_AARCH64_ABS64",
            (EM_AARCH64, R_AARCH64_ABS32) => "R_AARCH64_ABS32",
            (EM_AARCH64, R_AARCH64_ABS16) => "R_AARCH64_ABS16",
            (EM_AARCH64, R_AARCH64_PREL64) => "R_AARCH64_PREL64",
            (EM_AARCH64, R_AARCH64_PREL32) => "R_AARCH64_PREL32",
            (EM_AARCH64, R_AARCH64_PREL16) => "R_AARCH64_PREL16",
            (EM_AARCH64, R_AARCH64_COPY) => "R_AARCH64_COPY",
            (EM_AARCH64, R_AARCH64_GLOB_DAT) => "R_AARCH64_GLOB_DAT",
            (EM_AARCH64, R_AARCH64_JUMP_SLOT) => "R_AARCH64_JUMP_SLOT",
            (EM_AARCH64, R_AARCH64_RELATIVE) => "R_AARCH64_RELATIVE",
            (EM_ARM, R_ARM_ABS32) => "R_ARM_ABS32",
            (EM_ARM, R_ARM_REL32) => "R_ARM_REL32",
            (EM_ARM, R_ARM_ABS16) => "R_ARM_ABS16",
            (EM_ARM, R_ARM_ABS_8) => "R_ARM_ABS_8",
            (EM_ARM, R_ARM_COPY) => "R_ARM_COPY",
            (EM_ARM, R_ARM_GLOB_DAT) => "R_ARM_GLOB_DAT",
            (EM_ARM, R_ARM_JUMP_SLOT) => "R_ARM_JUMP_SLOT",
            (EM_ARM, R_ARM_RELATIVE) => "R_ARM_RELATIVE",
            (EM_ARM, R_ARM_PREL31) => "R_ARM_PREL31",
            (EM_386, R_386_32) => "R_386_32",
            (EM_386, R_386_PC32) => "R_386_PC32",
            (EM_386, R_386_GOT32) => "R_386_GOT32",
            (EM_386, R_386_PLT32) => "R_386_PLT32",
            (EM_386, R_386_COPY) => "R_386_COPY",
            (EM_386, R_386_GLOB_DAT) => "R_386_GLOB_DAT",
            (EM_386, R_386_JMP_SLOT) => "R_386_JMP_SLOT",
            (EM_386, R_386_RELATIVE) => "R_386_RELATIVE",
            (EM_386, R_386_GOTOFF) => "R_386_GOTOFF",
            (EM_386, R_386_GOTPC) => "R_386_GOTPC",
            (EM_386, R_386_IRELATIVE) => "R_386_IRELATIVE",
            (EM_RISCV, _) if riscv_ppc::riscv_type_name(ty).is_some() => riscv_ppc::riscv_type_name(ty).unwrap_or_default(),
            (EM_LOONGARCH, _) if loongarch::loongarch_type_name(ty).is_some() => loongarch::loongarch_type_name(ty).unwrap_or_default(),
            (EM_SPARC | EM_SPARC32PLUS | EM_SPARCV9, _) if sparc::sparc_type_name(ty).is_some() => sparc::sparc_type_name(ty).unwrap_or_default(),
            (EM_PPC64, _) if ppc64::ppc64_type_name(ty).is_some() => ppc64::ppc64_type_name(ty).unwrap_or_default(),
            (EM_PPC, _) if riscv_ppc::ppc_type_name(ty).is_some() => riscv_ppc::ppc_type_name(ty).unwrap_or_default(),
            (EM_ARM, _) => match super::arm_relocations::arm_instruction_type_name(ty) {
                Some(name) => name,
                None => return Self::default_type_detail(ty),
            },
            (EM_MIPS, _) => match super::mips_relocations::mips_type_name(ty) {
                Some(name) => name,
                None => return Self::default_type_detail(ty),
            },
            _ => return Self::default_type_detail(ty),
        };
        format!("{name} ({ty}, 0x{ty:x})")
    }

    /// `ElfRelocationHandler.markupErrorOrWarning`: the import-log line and the "Relocation"
    /// bookmark at the relocation address.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn markup(
        &self,
        main_msg: &str,
        tail_msg: Option<&str>,
        addr: &Address,
        type_detail: &str,
        symbol_index: i32,
        symbol_name: Option<&str>,
        bookmark: &str,
    ) {
        let tail = tail_msg.filter(|t| !t.is_empty()).map(|t| format!(" - {t}")).unwrap_or_default();
        let name = symbol_name.filter(|n| !n.is_empty()).unwrap_or(FORMATTED_NO_NAME);
        let index = if symbol_index < 0 { String::new() } else { format!(" (0x{symbol_index:x})") };
        self.log(&format!("{main_msg}: {type_detail} at {addr} (Symbol = {name}){tail}"));
        if let Some(db) = self.program.as_program_db() {
            db.get_bookmark_store().write().unwrap_or_else(|p| p.into_inner()).set_bookmark(
                addr,
                bookmark,
                "Relocation",
                &format!("{main_msg}: {type_detail} Symbol = {name}{index}{tail}"),
            );
        }
    }

    /// `ElfRelocationHandler.markAsError(Program, Address, int, String, int, String, MessageLog)`
    /// (the type-ID overload, used by the relocation context).
    fn mark_as_error_with_type_id(
        &self,
        addr: &Address,
        ty: i32,
        symbol_index: i32,
        symbol_name: Option<&str>,
        msg: &str,
    ) {
        self.markup(
            "ELF Relocation Error",
            Some(msg),
            addr,
            &Self::default_type_detail(ty),
            symbol_index,
            symbol_name,
            bookmark_type::ERROR,
        );
    }

    /// `AbstractElfRelocationHandler.markAsError`.
    pub(super) fn mark_as_error(&self, addr: &Address, ty: i32, symbol_index: i32, symbol_name: Option<&str>, msg: &str) {
        self.markup("Elf Relocation Failure", Some(msg), addr, &self.type_detail(ty), symbol_index, symbol_name, bookmark_type::ERROR);
    }

    /// `AbstractElfRelocationHandler.markAsWarning`.
    pub(super) fn mark_as_warning(&self, addr: &Address, ty: i32, symbol_index: i32, symbol_name: &str, msg: &str) {
        self.markup(
            "ELF Relocation Failure",
            Some(msg),
            addr,
            &self.type_detail(ty),
            symbol_index,
            Some(symbol_name),
            bookmark_type::WARNING,
        );
    }

    /// `AbstractElfRelocationHandler.markAsUnhandled`.
    pub(super) fn mark_as_unhandled(&self, addr: &Address, ty: i32, symbol_index: i32, symbol_name: Option<&str>) {
        self.markup("Unhandled ELF Relocation", None, addr, &self.type_detail(ty), symbol_index, symbol_name, bookmark_type::ERROR);
    }

    /// `ElfRelocationHandler.getRelrRelocationType`: the machine's `*_RELATIVE` type.
    fn relr_relocation_type(&self) -> i32 {
        let machine = self.elf.e_machine() as u16;
        if machine == EM_AARCH64 {
            R_AARCH64_RELATIVE
        } else if machine == EM_ARM {
            R_ARM_RELATIVE
        } else if matches!(machine, EM_SPARC | EM_SPARC32PLUS | EM_SPARCV9) {
            R_SPARC_RELATIVE
        } else if machine == EM_PPC64 {
            R_PPC64_RELATIVE
        } else if machine == EM_PPC {
            R_PPC_RELATIVE
        } else if machine == EM_RISCV {
            R_RISCV_RELATIVE
        } else if machine == EM_LOONGARCH {
            Self::loongarch_relr_type()
        } else if machine == EM_386 {
            R_386_RELATIVE
        } else {
            R_X86_64_RELATIVE
        }
    }

    /// `X86_64_ElfRelocationHandler.relocate` for the types this loader applies.
    fn apply_relocation(
        &self,
        table: &ElfRelocationTable,
        reloc: &ElfRelocation,
        ty: i32,
        reloc_addr: &Address,
        symbol_index: i32,
        symbol: Option<&crate::format::elf::elf_symbol::ElfSymbol>,
        unhandled: &mut BTreeMap<i32, usize>,
    ) -> Result<RelocationResult, RelocFailure> {
        if self.elf.e_machine() as u16 == EM_AARCH64 {
            return self.apply_aarch64_relocation(reloc, ty, reloc_addr, symbol_index, symbol, unhandled);
        }
        if self.elf.e_machine() as u16 == EM_ARM {
            return self.apply_arm_relocation(reloc, ty, reloc_addr, symbol_index, symbol, unhandled);
        }
        if self.handles_mips_relocations() {
            return self.apply_mips_relocation(table, reloc, ty, reloc_addr, symbol);
        }
        if self.elf.e_machine() as u16 == EM_RISCV {
            return self.apply_riscv_relocation(table, reloc, ty, reloc_addr, symbol_index, symbol, unhandled);
        }
        if self.elf.e_machine() as u16 == EM_LOONGARCH {
            return self.apply_loongarch_relocation(reloc, ty, reloc_addr, symbol_index, symbol, unhandled);
        }
        if self.elf.e_machine() as u16 == EM_SPARCV9 {
            return self.apply_sparc64_relocation(reloc, ty, reloc_addr, symbol_index, symbol, unhandled);
        }
        if matches!(self.elf.e_machine() as u16, EM_SPARC | EM_SPARC32PLUS) {
            return self.apply_sparc32_relocation(reloc, ty, reloc_addr, symbol_index, symbol);
        }
        if self.elf.e_machine() as u16 == EM_PPC64 {
            return self.apply_ppc64_relocation(reloc, ty, reloc_addr, symbol_index, symbol, unhandled);
        }
        if self.elf.e_machine() as u16 == EM_PPC {
            return self.apply_ppc_relocation(reloc, ty, reloc_addr, symbol_index, symbol, unhandled);
        }
        if self.elf.e_machine() as u16 == EM_386 {
            return self.apply_x86_32_relocation(reloc, ty, reloc_addr, symbol_index, symbol);
        }
        let symbol_name = symbol
            .and_then(|s| s.get_name_as_string())
            .map(elf_symbol_name_utils::replace_invalid_chars)
            .unwrap_or_default();
        match ty {
            R_X86_64_COPY => {
                // markAsUnsupportedCopy
                self.mark_as_warning(
                    reloc_addr,
                    ty,
                    symbol_index,
                    &symbol_name,
                    &format!("Runtime copy not supported ({}-bytes)", symbol.map_or(0, |s| s.get_size())),
                );
                return Ok(RelocationResult::UNSUPPORTED);
            }
            R_X86_64_DTPMOD64 | R_X86_64_DTPOFF64 | R_X86_64_TPOFF64 | R_X86_64_TLSDESC => {
                self.mark_as_warning(reloc_addr, ty, symbol_index, &symbol_name, "Thread Local Symbol relocation not supported");
                return Ok(RelocationResult::UNSUPPORTED);
            }
            _ => {}
        }
        if !matches!(
            ty,
            R_X86_64_64
                | R_X86_64_GLOB_DAT
                | R_X86_64_JUMP_SLOT
                | R_X86_64_RELATIVE
                | R_X86_64_RELATIVE64
                | R_X86_64_IRELATIVE
                | R_X86_64_PC32
                | R_X86_64_PLT32
                | R_X86_64_32
                | R_X86_64_32S
                | R_X86_64_16
                | R_X86_64_PC16
                | R_X86_64_8
                | R_X86_64_PC8
                | R_X86_64_GOT32
                | R_X86_64_SIZE32
                | R_X86_64_SIZE64
                | R_X86_64_GOTOFF64
                | R_X86_64_GOTPC32
                | R_X86_64_GOTPCREL
                | R_X86_64_GOTPCREL64
                | R_X86_64_GOTPCRELX
                | R_X86_64_REX_GOTPCRELX
        ) {
            *unhandled.entry(ty).or_default() += 1;
            return Ok(RelocationResult::UNSUPPORTED);
        }
        let memory = self.program.get_memory().ok_or("program has no memory")?;
        let block = memory.get_block(reloc_addr).ok_or("Block is non-existent")?;
        if !block.is_initialized() {
            return Err("Uninitialized memory".into());
        }
        let current = || -> Result<i64, String> {
            let mut bytes = [0u8; 8];
            if memory.get_bytes(reloc_addr, &mut bytes) != 8 {
                return Err(format!("Unable to read bytes at {reloc_addr}").into());
            }
            Ok(if self.elf.is_big_endian() { i64::from_be_bytes(bytes) } else { i64::from_le_bytes(bytes) })
        };
        let mut addend = if reloc.has_addend() { reloc.get_addend() } else { current()? };
        let mut byte_length = 8usize; // most relocations affect 8 bytes
        // Where the value is stored (the relaxed JMP stores it one byte before the relocation address), and the
        // instruction bytes a relaxation rewrites.
        let mut write_addr = reloc_addr.clone();
        let mut patches: Vec<(Address, u8)> = Vec::new();
        let value = match ty {
            R_X86_64_RELATIVE | R_X86_64_RELATIVE64 => {
                let adjustment = self.get_image_base_word_adjustment_offset();
                if self.elf.is_pre_linked() {
                    current()?.wrapping_add(adjustment)
                } else {
                    addend.wrapping_add(adjustment)
                }
            }
            R_X86_64_IRELATIVE => addend.wrapping_add(self.get_image_base_word_adjustment_offset()),
            _ => {
                // handleUnresolvedSymbol: a symbol the loader did not place cannot be applied
                let symbol_value = match symbol {
                    _ if symbol_index == 0 => 0,
                    Some(symbol) => self
                        .get_elf_symbol_address(symbol)
                        .map(|a| a.addressable_word_offset())
                        .ok_or(RelocFailure::Unresolved)?,
                    None => return Err(RelocFailure::Unresolved),
                };
                let offset = reloc_addr.addressable_word_offset();
                let symbol_size = symbol.map_or(0, |s| s.get_size()) as i64;
                match ty {
                    R_X86_64_PC32 | R_X86_64_PLT32 => {
                        byte_length = 4;
                        symbol_value.wrapping_add(addend).wrapping_sub(offset)
                    }
                    R_X86_64_PC16 => {
                        byte_length = 2;
                        symbol_value.wrapping_add(addend).wrapping_sub(offset)
                    }
                    R_X86_64_PC8 => {
                        byte_length = 1;
                        symbol_value.wrapping_add(addend).wrapping_sub(offset)
                    }
                    R_X86_64_32 | R_X86_64_32S | R_X86_64_GOT32 => {
                        byte_length = 4;
                        symbol_value.wrapping_add(addend)
                    }
                    R_X86_64_16 => {
                        byte_length = 2;
                        symbol_value.wrapping_add(addend)
                    }
                    R_X86_64_8 => {
                        byte_length = 1;
                        symbol_value.wrapping_add(addend)
                    }
                    R_X86_64_SIZE32 => {
                        byte_length = 4;
                        symbol_size.wrapping_add(addend)
                    }
                    R_X86_64_SIZE64 => symbol_size.wrapping_add(addend),
                    R_X86_64_GOTPCRELX | R_X86_64_REX_GOTPCRELX
                        if {
                            // Check for supported relax cases (assumes non-PIC): an attempt at the
                            // indirect-to-direct instruction transformation.
                            let (Ok(op_addr), Ok(mod_rm_addr)) = (reloc_addr.subtract_no_wrap(2), reloc_addr.subtract_no_wrap(1)) else {
                                return Err("Unable to read bytes".to_string().into());
                            };
                            let (mut op, mut mod_rm) = ([0u8; 1], [0u8; 1]);
                            if memory.get_bytes(&op_addr, &mut op) != 1 || memory.get_bytes(&mod_rm_addr, &mut mod_rm) != 1 {
                                return Err(format!("Unable to read bytes at {op_addr}").into());
                            }
                            let (op, mod_rm) = (op[0], mod_rm[0]);
                            // STT_NOTYPE..=STT_COMMON only: OS-specific symbol types are not transformed
                            let transformable = symbol.is_some_and(|s| (0..=5).contains(&(s.get_type() as i32)));
                            let mut direct: Option<Address> = None;
                            if !transformable {
                            } else if op == 0x8b {
                                // MOV -> LEA
                                self.add_artificial_reloc_table_entry(op_addr.clone(), 2);
                                patches.push((op_addr.clone(), 0x8d));
                                direct = Some(reloc_addr.clone());
                            } else if op == 0xff && mod_rm == 0x25 {
                                // indirect JMP -> direct JMP, padded with a NOP
                                self.add_artificial_reloc_table_entry(op_addr.clone(), 2);
                                patches.push((op_addr.clone(), 0xe9));
                                patches.push((reloc_addr.add_wrap(3), 0x90));
                                direct = Some(mod_rm_addr.clone());
                                addend += 1;
                            } else if op == 0xff && mod_rm == 0x15 {
                                // indirect CALL -> addr32-prefixed direct CALL
                                self.add_artificial_reloc_table_entry(op_addr.clone(), 2);
                                patches.push((op_addr.clone(), 0x67));
                                patches.push((mod_rm_addr.clone(), 0xe8));
                                direct = Some(reloc_addr.clone());
                            }
                            match direct {
                                Some(addr) => {
                                    write_addr = addr;
                                    true
                                }
                                None => false,
                            }
                        } =>
                    {
                        byte_length = 4;
                        symbol_value.wrapping_add(addend).wrapping_sub(offset)
                    }
                    R_X86_64_GOTPCREL | R_X86_64_GOTPCREL64 | R_X86_64_GOTPCRELX | R_X86_64_REX_GOTPCRELX => {
                        let Some(entry) = symbol.and_then(|s| self.get_got_entry_address(s)) else {
                            self.mark_as_error(reloc_addr, ty, symbol_index, Some(&symbol_name), "GOT allocation failure");
                            return Ok(RelocationResult::FAILURE);
                        };
                        if ty != R_X86_64_GOTPCREL64 {
                            byte_length = 4;
                        }
                        entry.offset().wrapping_add(addend).wrapping_sub(offset)
                    }
                    R_X86_64_GOTOFF64 => match self.got_value_or_allocate() {
                        Some(got) => symbol_value.wrapping_add(addend).wrapping_sub(got),
                        None => {
                            self.mark_as_error(reloc_addr, ty, symbol_index, Some(&symbol_name), "GOT allocation failure");
                            return Ok(RelocationResult::FAILURE);
                        }
                    },
                    R_X86_64_GOTPC32 => match self.got_value_or_allocate() {
                        Some(got) => {
                            byte_length = 4;
                            got.wrapping_add(addend).wrapping_sub(offset)
                        }
                        None => {
                            self.mark_as_error(reloc_addr, ty, symbol_index, Some(&symbol_name), "Failed to identify _GLOBAL_OFFSET_TABLE_");
                            return Ok(RelocationResult::FAILURE);
                        }
                    },
                    _ => symbol_value.wrapping_add(addend), // 64, GLOB_DAT, JUMP_SLOT
                }
            }
        };
        drop(block);
        drop(memory);
        let all = if self.elf.is_big_endian() { value.to_be_bytes() } else { value.to_le_bytes() };
        let bytes: &[u8] = if self.elf.is_big_endian() { &all[8 - byte_length..] } else { &all[..byte_length] };
        let mut memory = self.program.get_memory_mut().ok_or("program has no memory")?;
        for (addr, byte) in &patches {
            memory.set_bytes(addr, &[*byte]).map_err(|e| RelocFailure::Memory(e.to_string()))?;
        }
        memory.set_bytes(&write_addr, bytes).map_err(|e| RelocFailure::Memory(e.to_string()))?;
        drop(memory);
        if ty == R_X86_64_64 && symbol_index != 0 && addend != 0 && !symbol.is_some_and(|s| s.is_section()) {
            let symbol_addr = symbol.and_then(|s| self.get_elf_symbol_address(s));
            self.warn_external_offset_relocation(reloc_addr, symbol_addr.as_ref(), &symbol_name, addend);
            self.apply_component_offset_pointer(reloc_addr, addend);
        }
        Ok(RelocationResult::new(RelocationStatus::Applied, byte_length as i32))
    }

    /// `ElfRelocationHandler.applyComponentOffsetPointer`: a pointer-typedef (`pointer
    /// __((offset(N)))`) with the component offset `component_offset` at `addr`, unless `addr` is
    /// not in a memory block or is in an execute block (where an instruction may reside). The
    /// data replaces any undefined data it conflicts with.
    pub(super) fn apply_component_offset_pointer(&self, addr: &Address, component_offset: i64) {
        let is_data_block = self
            .program
            .get_memory()
            .and_then(|memory| memory.get_block(addr).map(|block| !block.is_execute()))
            .unwrap_or(false);
        if !is_data_block {
            return; // avoid pointer creation where instruction may reside
        }
        let Some(db) = self.program.as_program_db() else { return };
        let typedef = match PointerTypedef::new_with_component_offset(None, None, -1, component_offset) {
            Ok(typedef) => typedef,
            Err(e) => {
                Msg::error("ElfRelocationHandler", &format!("Failed to apply component-offset pointer at {addr}: {e}"));
                return;
            }
        };
        if db.create_data_clearing_undefined(addr, Arc::new(typedef)).is_err() {
            Msg::error("ElfRelocationHandler", &format!("Failed to apply component-offset pointer at {addr}"));
        }
    }

    /// `ElfRelocationHandler.warnExternalOffsetRelocation`: a relocation that adds a non-zero
    /// `adjustment` to a symbol in the `EXTERNAL` block is logged, and bookmarked at `addr`
    /// when `addr` is in a memory block (an error when that block is an execute block).
    pub(super) fn warn_external_offset_relocation(
        &self,
        addr: &Address,
        symbol_addr: Option<&Address>,
        symbol_name: &str,
        adjustment: i64,
    ) {
        let Some(symbol_addr) = symbol_addr else { return };
        let Some(db) = self.program.as_program_db() else { return };
        if adjustment == 0 || !db.is_external_block_address(symbol_addr) {
            return;
        }
        let block = self.program.get_memory().and_then(|memory| memory.get_block(addr).map(|block| block.is_execute()));
        let show_as_error = block.unwrap_or(true);
        let sign = if adjustment < 0 { "-" } else { "+" };
        let adj = format!("{sign}0x{:x}", adjustment.unsigned_abs());
        let name = if symbol_name.is_empty() { FORMATTED_NO_NAME } else { symbol_name };
        let msg = format!("EXTERNAL Data ELF Relocation with offset: at {addr} (External Location = {name}{adj})");
        if show_as_error {
            Msg::error("ElfRelocationHandler", &msg);
        } else {
            Msg::warn("ElfRelocationHandler", &msg);
        }
        if block.is_some() {
            db.get_bookmark_store().write().unwrap_or_else(|p| p.into_inner()).set_bookmark(
                addr,
                bookmark_type::WARNING,
                "EXTERNAL Relocation",
                &format!("EXTERNAL Data ELF Relocation with offset: External Location = {name}{adj}"),
            );
        }
    }

    /// `X86_32_ElfRelocationHandler.relocate`. Every type it applies writes a 32-bit word; the
    /// addend is the relocation's, or (`REL` tables) the word already in memory. `R_386_IRELATIVE`
    /// and the TLS types are unsupported, `R_386_COPY` is the runtime-copy warning, and a type
    /// outside the handler's switch is `markAsUnhandled`.
    fn apply_x86_32_relocation(
        &self,
        reloc: &ElfRelocation,
        ty: i32,
        reloc_addr: &Address,
        symbol_index: i32,
        symbol: Option<&crate::format::elf::elf_symbol::ElfSymbol>,
    ) -> Result<RelocationResult, RelocFailure> {
        let symbol_name = symbol
            .and_then(|s| s.get_name_as_string())
            .map(elf_symbol_name_utils::replace_invalid_chars)
            .unwrap_or_default();
        let memory = self.program.get_memory().ok_or("program has no memory")?;
        let block = memory.get_block(reloc_addr).ok_or("Block is non-existent")?;
        if !block.is_initialized() {
            return Err("Uninitialized memory".into());
        }
        drop(block);
        let big_endian = self.elf.is_big_endian();
        let current = || -> Result<i64, String> {
            let mut bytes = [0u8; 4];
            if memory.get_bytes(reloc_addr, &mut bytes) != 4 {
                return Err(format!("Unable to read bytes at {reloc_addr}"));
            }
            Ok(i64::from(if big_endian { i32::from_be_bytes(bytes) } else { i32::from_le_bytes(bytes) }))
        };
        let offset = i64::from(reloc_addr.addressable_word_offset() as i32);
        let addend = if reloc.has_addend() { reloc.get_addend() } else { current()? };
        let value: i32 = match ty {
            R_386_RELATIVE => {
                if self.elf.is_pre_linked() {
                    (current()?.wrapping_add(self.get_image_base_word_adjustment_offset())) as i32
                } else {
                    let base = self.program.get_image_base().map_or(0, |a| a.addressable_word_offset());
                    base.wrapping_add(addend) as i32
                }
            }
            R_386_IRELATIVE => {
                self.mark_as_error(reloc_addr, ty, symbol_index, Some(&symbol_name), "Indirect computed relocation not supported");
                return Ok(RelocationResult::UNSUPPORTED);
            }
            R_386_GOTPC => match self.get_got_value() {
                // similar to R_386_PC32 but uses .got address instead of symbol address
                Some(got) => got.wrapping_add(addend).wrapping_sub(offset) as i32,
                None => {
                    self.mark_as_error(reloc_addr, ty, symbol_index, Some(&symbol_name), "Unable to locate GOT");
                    return Ok(RelocationResult::FAILURE);
                }
            },
            R_386_COPY => {
                self.mark_as_warning(
                    reloc_addr,
                    ty,
                    symbol_index,
                    &symbol_name,
                    &format!("Runtime copy not supported ({}-bytes)", symbol.map_or(0, |s| s.get_size())),
                );
                return Ok(RelocationResult::UNSUPPORTED);
            }
            R_386_TLS_DTPMOD32 | R_386_TLS_DTPOFF32 | R_386_TLS_TPOFF32 | R_386_TLS_TPOFF => {
                self.mark_as_warning(reloc_addr, ty, symbol_index, &symbol_name, "Thread Local Symbol relocation not supported");
                return Ok(RelocationResult::UNSUPPORTED);
            }
            R_386_32 | R_386_PC32 | R_386_GOT32 | R_386_PLT32 | R_386_GLOB_DAT | R_386_JMP_SLOT | R_386_GOTOFF => {
                // handleUnresolvedSymbol: a symbol the loader did not place cannot be applied
                let symbol_address = match symbol {
                    _ if symbol_index == 0 => None,
                    Some(symbol) => Some(self.get_elf_symbol_address(symbol).ok_or(RelocFailure::Unresolved)?),
                    None => return Err(RelocFailure::Unresolved),
                };
                let symbol_value = symbol_address.as_ref().map_or(0, |a| a.addressable_word_offset());
                match ty {
                    R_386_32 => {
                        if symbol_index != 0 && addend != 0 && !symbol.is_some_and(|s| s.is_section()) {
                            self.warn_external_offset_relocation(reloc_addr, symbol_address.as_ref(), &symbol_name, addend);
                            self.apply_component_offset_pointer(reloc_addr, addend);
                        }
                        symbol_value.wrapping_add(addend) as i32
                    }
                    R_386_PC32 | R_386_PLT32 => symbol_value.wrapping_add(addend).wrapping_sub(offset) as i32,
                    R_386_GOT32 => symbol_value.wrapping_add(addend) as i32,
                    R_386_GOTOFF => match self.get_got_value() {
                        Some(got) => (symbol_value as i32).wrapping_add(addend as i32).wrapping_sub(got as i32),
                        None => {
                            self.mark_as_error(reloc_addr, ty, symbol_index, Some(&symbol_name), "Unable to locate GOT");
                            return Ok(RelocationResult::FAILURE);
                        }
                    },
                    _ => symbol_value as i32, // GLOB_DAT, JMP_SLOT: S
                }
            }
            _ => {
                self.mark_as_unhandled(reloc_addr, ty, symbol_index, Some(&symbol_name));
                return Ok(RelocationResult::UNSUPPORTED);
            }
        };
        drop(memory);
        let bytes = if big_endian { value.to_be_bytes() } else { value.to_le_bytes() };
        let mut memory = self.program.get_memory_mut().ok_or("program has no memory")?;
        memory.set_bytes(reloc_addr, &bytes).map_err(|e| RelocFailure::Memory(e.to_string()))?;
        Ok(RelocationResult::new(RelocationStatus::Applied, 4))
    }

    /// `AARCH64_ElfRelocationHandler.relocate` for the relocation types a linked (`ET_EXEC` /
    /// `ET_DYN`) image's dynamic tables carry: `RELATIVE`, `ABS64/32/16`, `PREL64/32/16`,
    /// `GLOB_DAT`, `JUMP_SLOT` (each with its ILP32 `P32` twin where Java has one) and the
    /// unsupported `COPY`, plus the instruction-patching types of relocatable objects (`MOVW_UABS_*`,
    /// `ADR_PREL_PG_HI21`, `*_LO12_NC`, `CALL26`/`JUMP26`, the GOT-page types: instructions are
    /// patched little-endian). Any other type is counted in `unhandled`.
    fn apply_aarch64_relocation(
        &self,
        reloc: &ElfRelocation,
        ty: i32,
        reloc_addr: &Address,
        symbol_index: i32,
        symbol: Option<&crate::format::elf::elf_symbol::ElfSymbol>,
        unhandled: &mut BTreeMap<i32, usize>,
    ) -> Result<RelocationResult, RelocFailure> {
        let is32_type = matches!(ty, R_AARCH64_P32_RELATIVE | R_AARCH64_P32_GLOB_DAT | R_AARCH64_P32_JUMP_SLOT);
        let handled = matches!(
            ty,
            R_AARCH64_RELATIVE
                | R_AARCH64_P32_RELATIVE
                | R_AARCH64_COPY
                | R_AARCH64_P32_COPY
                | R_AARCH64_ABS64
                | R_AARCH64_ABS32
                | R_AARCH64_P32_ABS32
                | R_AARCH64_ABS16
                | R_AARCH64_P32_ABS16
                | R_AARCH64_PREL64
                | R_AARCH64_PREL32
                | R_AARCH64_P32_PREL32
                | R_AARCH64_PREL16
                | R_AARCH64_P32_PREL16
                | R_AARCH64_GLOB_DAT
                | R_AARCH64_P32_GLOB_DAT
                | R_AARCH64_JUMP_SLOT
                | R_AARCH64_P32_JUMP_SLOT
        ) || Self::is_aarch64_instruction_relocation(ty);
        if !handled {
            *unhandled.entry(ty).or_default() += 1;
            return Ok(RelocationResult::UNSUPPORTED);
        }
        let symbol_name = symbol.and_then(|s| s.get_name_as_string()).unwrap_or_default().to_string();
        if matches!(ty, R_AARCH64_COPY | R_AARCH64_P32_COPY) {
            // markAsUnsupportedCopy
            self.mark_as_warning(
                reloc_addr,
                ty,
                symbol_index,
                &symbol_name,
                &format!("Runtime copy not supported ({}-bytes)", symbol.map_or(0, |s| s.get_size())),
            );
            return Ok(RelocationResult::UNSUPPORTED);
        }
        let big_endian = self.elf.is_big_endian();
        // a GOT-relative relocation allocates (or finds) the symbol's GOT entry first
        let got_entry = if matches!(
            ty,
            R_AARCH64_ADR_GOT_PAGE | R_AARCH64_P32_ADR_GOT_PAGE | R_AARCH64_LD64_GOT_LO12_NC | R_AARCH64_P32_LD32_GOT_LO12_NC
        ) {
            symbol.and_then(|s| self.get_got_entry_address(s))
        } else {
            None
        };
        let mut overflow_error = false;
        let memory = self.program.get_memory().ok_or("program has no memory")?;
        let block = memory.get_block(reloc_addr).ok_or("Block is non-existent")?;
        if !block.is_initialized() {
            return Err("Uninitialized memory".into());
        }
        drop(block);
        let read = |len: usize| -> Result<i64, String> {
            let mut bytes = [0u8; 8];
            if memory.get_bytes(reloc_addr, &mut bytes[..len]) != len {
                return Err(format!("Unable to read bytes at {reloc_addr}").into());
            }
            Ok(match (len, big_endian) {
                (8, false) => i64::from_le_bytes(bytes),
                (8, true) => i64::from_be_bytes(bytes),
                (4, false) => i64::from(i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])),
                (4, true) => i64::from(i32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])),
                _ => 0,
            })
        };
        // relocations that need neither the symbol's address nor its value
        let extract_addend = !reloc.has_addend();
        let mut addend = reloc.get_addend();
        let word = if is32_type { 4 } else { 8 };
        let (value, length): (i64, usize) = match ty {
            R_AARCH64_RELATIVE | R_AARCH64_P32_RELATIVE => {
                if extract_addend {
                    addend = read(word)?;
                }
                (self.get_image_base_word_adjustment_offset().wrapping_add(addend), word)
            }
            _ => {
                // handleUnresolvedSymbol: a symbol the loader did not place cannot be applied
                let symbol_address = match symbol {
                    _ if symbol_index == 0 => None,
                    Some(symbol) => Some(self.get_elf_symbol_address(symbol).ok_or(RelocFailure::Unresolved)?),
                    None => return Err(RelocFailure::Unresolved),
                };
                let symbol_value = symbol_address.as_ref().map_or(0, |a| a.addressable_word_offset());
                let offset = reloc_addr.offset();
                let symbol_plus_addend = symbol_value.wrapping_add(addend);
                if Self::is_aarch64_instruction_relocation(ty) {
                    // the instruction word at the relocation, patched in place (instructions are little-endian)
                    let mut word = [0u8; 4];
                    if memory.get_bytes(reloc_addr, &mut word) != 4 {
                        return Err(format!("Unable to read bytes at {reloc_addr}").into());
                    }
                    let old = u32::from_le_bytes(word);
                    let page = |value: i64| value & !0xfff;
                    let patched: u32 = match ty {
                        R_AARCH64_MOVW_UABS_G0 | R_AARCH64_MOVW_UABS_G0_NC => Self::movw_immediate(old, symbol_plus_addend, 0),
                        R_AARCH64_MOVW_UABS_G1 | R_AARCH64_MOVW_UABS_G1_NC => Self::movw_immediate(old, symbol_plus_addend, 16),
                        R_AARCH64_MOVW_UABS_G2 | R_AARCH64_MOVW_UABS_G2_NC => Self::movw_immediate(old, symbol_plus_addend, 32),
                        R_AARCH64_MOVW_UABS_G3 => Self::movw_immediate(old, symbol_plus_addend, 48),
                        R_AARCH64_ADR_PREL_PG_HI21 | R_AARCH64_P32_ADR_PREL_PG_HI21 => {
                            let v = (page(symbol_plus_addend).wrapping_sub(page(offset)) >> 12) & 0x1f_ffff;
                            (old & 0x9f00_001f) | (((v << 3) & 0xff_ffe0) as u32) | (((v & 0x3) << 29) as u32)
                        }
                        R_AARCH64_ADD_ABS_LO12_NC
                        | R_AARCH64_P32_ADD_ABS_LO12_NC
                        | R_AARCH64_LDST8_ABS_LO12_NC
                        | R_AARCH64_P32_LDST8_ABS_LO12_NC => old | ((((symbol_plus_addend & 0xfff) as u32)) << 10),
                        R_AARCH64_JUMP26 | R_AARCH64_P32_JUMP26 | R_AARCH64_CALL26 | R_AARCH64_P32_CALL26 => {
                            old | (((symbol_plus_addend.wrapping_sub(offset) >> 2) & 0x03ff_ffff) as u32)
                        }
                        R_AARCH64_LDST16_ABS_LO12_NC | R_AARCH64_P32_LDST16_ABS_LO12_NC => {
                            old | ((((symbol_plus_addend & 0xffe) >> 1) as u32) << 10)
                        }
                        R_AARCH64_LDST32_ABS_LO12_NC | R_AARCH64_P32_LDST32_ABS_LO12_NC => {
                            old | ((((symbol_plus_addend & 0xffc) >> 2) as u32) << 10)
                        }
                        R_AARCH64_LDST64_ABS_LO12_NC | R_AARCH64_P32_LDST64_ABS_LO12_NC => {
                            old | ((((symbol_plus_addend & 0xff8) >> 3) as u32) << 10)
                        }
                        R_AARCH64_LDST128_ABS_LO12_NC => old | ((((symbol_plus_addend & 0xff0) >> 4) as u32) << 10),
                        _ => {
                            // R_AARCH64_[P32_]ADR_GOT_PAGE and R_AARCH64_LD64_GOT_LO12_NC / P32_LD32_GOT_LO12_NC
                            let Some(entry) = got_entry.clone() else {
                                self.mark_as_error(reloc_addr, ty, symbol_index, Some(&symbol_name), "GOT allocation failure");
                                return Ok(RelocationResult::FAILURE);
                            };
                            if matches!(ty, R_AARCH64_ADR_GOT_PAGE | R_AARCH64_P32_ADR_GOT_PAGE) {
                                // ADRP: Page(G(GDAT(S))) - Page(P), bits [32:12]
                                let v = (page(entry.offset()).wrapping_sub(page(offset)) & 0x1_ffff_f000) >> 12;
                                let lo_bits = (v & 0x3) as u32;
                                let hi_bits = (v as u32) >> 2;
                                (old & 0x9f00_001f) | (lo_bits << 29) | (hi_bits << 5)
                            } else {
                                // LD/ST immediate field: bits [11:3] (bits [11:2] for the ILP32 type)
                                let mut lo12 = (entry.offset() & 0xfff) as u32;
                                lo12 &= if ty == R_AARCH64_P32_LD32_GOT_LO12_NC { !0x3 } else { !0x7 };
                                (old & 0xffc0_03ff) | (lo12 << 10)
                            }
                        }
                    };
                    // MOVW_UABS_G0..G2 (without _NC) report an immediate that does not fit, after applying it
                    let (checked, shift) = match ty {
                        R_AARCH64_MOVW_UABS_G0 => (true, 0),
                        R_AARCH64_MOVW_UABS_G1 => (true, 16),
                        R_AARCH64_MOVW_UABS_G2 => (true, 32),
                        _ => (false, 0),
                    };
                    if checked && (symbol_plus_addend >> shift) > 0xffff {
                        overflow_error = true;
                    }
                    (i64::from(patched), 4)
                } else {
                match ty {
                    R_AARCH64_ABS64 => (symbol_value.wrapping_add(addend), 8),
                    R_AARCH64_ABS32 | R_AARCH64_P32_ABS32 => (symbol_value.wrapping_add(addend), 4),
                    R_AARCH64_ABS16 | R_AARCH64_P32_ABS16 => (symbol_value.wrapping_add(addend), 2),
                    R_AARCH64_PREL64 => (symbol_value.wrapping_add(addend).wrapping_sub(offset), 8),
                    R_AARCH64_PREL32 | R_AARCH64_P32_PREL32 => (symbol_value.wrapping_add(addend).wrapping_sub(offset), 4),
                    R_AARCH64_PREL16 | R_AARCH64_P32_PREL16 => (symbol_value.wrapping_add(addend).wrapping_sub(offset), 2),
                    R_AARCH64_GLOB_DAT | R_AARCH64_P32_GLOB_DAT => {
                        // resolved local/EXTERNAL symbols within the GOT
                        if extract_addend {
                            addend = read(word)?;
                        }
                        (symbol_value.wrapping_add(addend), word)
                    }
                    _ => {
                        // R_AARCH64_JUMP_SLOT / P32: lazily linked external symbols in GOT/PLT;
                        // a slot that refers to a .plt block keeps its bytes
                        let block = symbol_address.as_ref().and_then(|a| memory.get_block(a));
                        let is_plt_symbol = block.as_ref().is_some_and(|b| b.get_name().starts_with(".plt"));
                        let is_external_symbol = block.as_ref().is_some_and(|b| b.get_name() == "EXTERNAL");
                        drop(block);
                        if (is_plt_symbol || is_external_symbol) && !symbol_name.trim().is_empty() {
                            if let Some(address) = &symbol_address {
                                self.create_external_function_linkage_impl(&symbol_name, address.clone(), None);
                            }
                        }
                        if is_plt_symbol {
                            // the GOT entry keeps its bytes; `byteLength` stays at its default of 4
                            return Ok(RelocationResult::new(RelocationStatus::Applied, 4));
                        }
                        (symbol_value, word)
                    }
                }
                }
            }
        };
        drop(memory);
        let little_endian_word = !big_endian || Self::is_aarch64_instruction_relocation(ty);
        let bytes = if little_endian_word { value.to_le_bytes()[..length].to_vec() } else { value.to_be_bytes()[8 - length..].to_vec() };
        let mut memory = self.program.get_memory_mut().ok_or("program has no memory")?;
        memory.set_bytes(reloc_addr, &bytes).map_err(|e| RelocFailure::Memory(e.to_string()))?;
        drop(memory);
        if overflow_error {
            // relocation already applied; report overflow condition
            self.mark_as_error(reloc_addr, ty, symbol_index, Some(&symbol_name), "Failed overflow check for immediate value");
        }
        Ok(RelocationResult::new(RelocationStatus::Applied, length as i32))
    }

    /// The instruction-patching relocation types of `AARCH64_ElfRelocationHandler` that an object module carries.
    fn is_aarch64_instruction_relocation(ty: i32) -> bool {
        matches!(
            ty,
            R_AARCH64_MOVW_UABS_G0
                | R_AARCH64_MOVW_UABS_G0_NC
                | R_AARCH64_MOVW_UABS_G1
                | R_AARCH64_MOVW_UABS_G1_NC
                | R_AARCH64_MOVW_UABS_G2
                | R_AARCH64_MOVW_UABS_G2_NC
                | R_AARCH64_MOVW_UABS_G3
                | R_AARCH64_ADR_PREL_PG_HI21
                | R_AARCH64_P32_ADR_PREL_PG_HI21
                | R_AARCH64_ADD_ABS_LO12_NC
                | R_AARCH64_P32_ADD_ABS_LO12_NC
                | R_AARCH64_LDST8_ABS_LO12_NC
                | R_AARCH64_P32_LDST8_ABS_LO12_NC
                | R_AARCH64_LDST16_ABS_LO12_NC
                | R_AARCH64_P32_LDST16_ABS_LO12_NC
                | R_AARCH64_LDST32_ABS_LO12_NC
                | R_AARCH64_P32_LDST32_ABS_LO12_NC
                | R_AARCH64_LDST64_ABS_LO12_NC
                | R_AARCH64_P32_LDST64_ABS_LO12_NC
                | R_AARCH64_LDST128_ABS_LO12_NC
                | R_AARCH64_JUMP26
                | R_AARCH64_P32_JUMP26
                | R_AARCH64_CALL26
                | R_AARCH64_P32_CALL26
                | R_AARCH64_ADR_GOT_PAGE
                | R_AARCH64_P32_ADR_GOT_PAGE
                | R_AARCH64_LD64_GOT_LO12_NC
                | R_AARCH64_P32_LD32_GOT_LO12_NC
        )
    }

    /// `MOV[ZK]` immediate: `((S+A) >> shift) & 0xffff` placed in bits [20:5] of `old`.
    fn movw_immediate(old: u32, symbol_plus_addend: i64, shift: u32) -> u32 {
        let imm = symbol_plus_addend >> shift;
        (old & !(0xffff << 5)) | (((imm & 0xffff) as u32) << 5)
    }

    /// `ARM_ElfRelocationHandler.relocate` for the relocation types a linked (`ET_EXEC` /
    /// `ET_DYN`) image's dynamic tables carry: `RELATIVE`, `ABS32`, `ABS16`, `ABS_8`, `REL32`,
    /// `PREL31`, `GLOB_DAT`, `JUMP_SLOT` and the unsupported `COPY`. The instruction-patching
    /// types of relocatable objects (`PC24`, `CALL`, `JUMP24`, `PLT32`, `MOVW`/`MOVT`, the
    /// `THM_*` family) need relocatable-object loading, which this loader does not have; they are
    /// counted in `unhandled`.
    ///
    /// Java's `isThumb(symbol)` tests `symbol.getValue() % 1 == 1`, which is never true, so no
    /// relocation here sets the Thumb bit; this port does the same. Not ported: the
    /// `warnExternalOffsetRelocation`/`applyComponentOffsetPointer` markup of an `ABS32` with a
    /// non-zero addend against a symbol (the x86-64 `R_X86_64_64` does it, in `apply_relocation`).
    fn apply_arm_relocation(
        &self,
        reloc: &ElfRelocation,
        ty: i32,
        reloc_addr: &Address,
        symbol_index: i32,
        symbol: Option<&crate::format::elf::elf_symbol::ElfSymbol>,
        unhandled: &mut BTreeMap<i32, usize>,
    ) -> Result<RelocationResult, RelocFailure> {
        if !matches!(
            ty,
            R_ARM_RELATIVE
                | R_ARM_COPY
                | R_ARM_ABS32
                | R_ARM_ABS16
                | R_ARM_ABS_8
                | R_ARM_REL32
                | R_ARM_PREL31
                | R_ARM_GLOB_DAT
                | R_ARM_JUMP_SLOT
        ) && !Self::is_arm_instruction_relocation(ty)
        {
            // ARM_ElfRelocationHandler's default case
            let symbol_name = symbol.and_then(|s| s.get_name_as_string()).map(elf_symbol_name_utils::replace_invalid_chars);
            self.mark_as_unhandled(reloc_addr, ty, symbol_index, symbol_name.as_deref());
            *unhandled.entry(ty).or_default() += 1;
            return Ok(RelocationResult::UNSUPPORTED);
        }
        let symbol_name = symbol.and_then(|s| s.get_name_as_string()).unwrap_or_default().to_string();
        if ty == R_ARM_COPY {
            // markAsUnsupportedCopy
            self.mark_as_warning(
                reloc_addr,
                ty,
                symbol_index,
                &symbol_name,
                &format!("Runtime copy not supported ({}-bytes)", symbol.map_or(0, |s| s.get_size())),
            );
            return Ok(RelocationResult::UNSUPPORTED);
        }
        let big_endian = self.elf.is_big_endian();
        let memory = self.program.get_memory().ok_or("program has no memory")?;
        let block = memory.get_block(reloc_addr).ok_or("Block is non-existent")?;
        if !block.is_initialized() {
            return Err("Uninitialized memory".into());
        }
        drop(block);
        let read_int = || -> Result<i32, String> {
            let mut bytes = [0u8; 4];
            if memory.get_bytes(reloc_addr, &mut bytes) != 4 {
                return Err(format!("Unable to read bytes at {reloc_addr}").into());
            }
            Ok(if big_endian { i32::from_be_bytes(bytes) } else { i32::from_le_bytes(bytes) })
        };
        let extract_addend = !reloc.has_addend();
        let mut addend = reloc.get_addend();
        let (value, length): (i32, usize) = if ty == R_ARM_RELATIVE {
            if extract_addend {
                addend = i64::from(read_int()?);
            }
            ((self.get_image_base_word_adjustment_offset() as i32).wrapping_add(addend as i32), 4)
        } else {
            // handleUnresolvedSymbol: a symbol the loader did not place cannot be applied
            let symbol_address = match symbol {
                _ if symbol_index == 0 => None,
                Some(symbol) => Some(self.get_elf_symbol_address(symbol).ok_or(RelocFailure::Unresolved)?),
                None => return Err(RelocFailure::Unresolved),
            };
            let symbol_value = symbol_address.as_ref().map_or(0, |a| a.addressable_word_offset());
            if Self::is_arm_instruction_relocation(ty) {
                drop(memory);
                return self.apply_arm_instruction_relocation(reloc, ty, reloc_addr, symbol_value);
            }
            let offset = i64::from(reloc_addr.offset() as u32);
            match ty {
                R_ARM_ABS32 | R_ARM_GLOB_DAT => {
                    if extract_addend {
                        addend = i64::from(read_int()?);
                    }
                    (symbol_value.wrapping_add(addend) as i32, 4)
                }
                R_ARM_REL32 => {
                    if extract_addend {
                        addend = i64::from(read_int()?);
                    }
                    ((symbol_value.wrapping_add(addend) as i32).wrapping_sub(offset as i32), 4)
                }
                R_ARM_PREL31 => {
                    let old = read_int()?;
                    if extract_addend {
                        addend = i64::from((old << 1) >> 1);
                    }
                    let new = (symbol_value.wrapping_add(addend) as i32).wrapping_sub(offset as i32);
                    (((new & 0x7fff_ffff) as u32).wrapping_add(old as u32 & 0x8000_0000) as i32, 4)
                }
                R_ARM_ABS16 => (symbol_value.wrapping_add(addend) as i16 as i32, 2),
                R_ARM_ABS_8 => (symbol_value.wrapping_add(addend) as i8 as i32, 1),
                _ => {
                    // R_ARM_JUMP_SLOT: lazily linked external symbols in GOT/PLT; a slot that
                    // refers to a .plt block keeps its bytes
                    let block = symbol_address.as_ref().and_then(|a| memory.get_block(a));
                    let is_plt_symbol = block.as_ref().is_some_and(|b| b.get_name().starts_with(".plt"));
                    let is_external_symbol = block.as_ref().is_some_and(|b| b.get_name() == "EXTERNAL");
                    drop(block);
                    if is_plt_symbol || is_external_symbol {
                        if let Some(address) = &symbol_address {
                            self.create_external_function_linkage_impl(&symbol_name, address.clone(), None);
                        }
                    }
                    if is_plt_symbol {
                        return Ok(RelocationResult::new(RelocationStatus::Applied, 4));
                    }
                    (symbol_value as i32, 4)
                }
            }
        };
        drop(memory);
        let bytes = if big_endian { value.to_be_bytes()[4 - length..].to_vec() } else { value.to_le_bytes()[..length].to_vec() };
        let mut memory = self.program.get_memory_mut().ok_or("program has no memory")?;
        memory.set_bytes(reloc_addr, &bytes).map_err(|e| RelocFailure::Memory(e.to_string()))?;
        Ok(RelocationResult::new(RelocationStatus::Applied, length as i32))
    }

    /// Port of `ElfLoadAdapter.processGotPlt`'s default (`ElfDefaultGotPltMarkup.process`) for
    /// an image with section headers: every initialized `.got*` block's slots become pointers.
    pub(super) fn process_got_plt(&self, monitor: &dyn TaskMonitor) -> Result<(), ElfLoadError> {
        monitor.set_message("Processing PLT/GOT ...");
        // `MIPS_ElfExtension.processGotPlt` fixes up its GOT before `super.processGotPlt` (the default markup below)
        if self.elf.e_machine() as u16 == EM_MIPS || self.elf.e_machine() as u16 == EM_PPC64 {
            if let Some(extension) = ElfExtensionFactory::get_extension_for_load(self) {
                extension.process_got_plt(self, monitor)?;
            }
        }
        if self.elf.get_section_header_count() == 0 {
            self.phase2_unavailable("dynamic PLT/GOT markup (no section headers)");
            return Ok(());
        }
        let Some(memory) = self.program.get_memory_mut() else { return Ok(()) };
        let mut got_blocks: Vec<(Address, Address)> = Vec::new();
        for handle in memory.get_block_handles() {
            let mut block = handle.write().unwrap_or_else(|p| p.into_inner());
            if !block.get_name().starts_with(DOT_GOT) || !block.is_initialized() {
                continue;
            }
            // Assume the .got section is read_only.  This is not true, but it helps with analysis
            block.set_write(false);
            got_blocks.push((block.get_start(), block.get_end()));
        }
        drop(memory);
        for (start, end) in got_blocks {
            monitor.check_cancelled()?;
            self.process_got(&start, &end);
        }
        self.process_plt_section(monitor)?;
        // `PowerPC64_ElfExtension.processGotPlt` paints TOC_BASE as r2 and marks up the PLT after the default markup
        if self.elf.e_machine() as u16 == EM_PPC64 {
            if let Some(extension) = ElfExtensionFactory::get_extension_for_load(self) {
                extension.process_got_plt_after_default_markup(self, monitor)?;
            }
        }
        // `X86_32_ElfExtension.processGotPlt` runs the default markup (above), then paints EBX over the PLT
        if self.elf.e_machine() as u16 == EM_386 {
            if let Some(extension) = ElfExtensionFactory::get_extension_for_load(self) {
                extension.process_got_plt(self, monitor)?;
            }
        }
        Ok(())
    }

    /// Port of `ElfDefaultGotPltMarkup.processPLTSection`.
    fn process_plt_section(&self, monitor: &dyn TaskMonitor) -> Result<(), ElfLoadError> {
        // bad assumption about PLT head size (e.g., 16), as in Java
        const ASSUMED_PLT_HEAD_SIZE: u64 = 16;
        if self.elf.is_relocatable() {
            return Ok(()); // relocatable files do not have .PLT sections
        }
        let Some(memory) = self.program.get_memory() else { return Ok(()) };
        let Some(plt_block) = memory.get_block_by_name(DOT_PLT) else { return Ok(()) };
        if !plt_block.is_execute() || !plt_block.is_initialized() || plt_block.get_size() <= ASSUMED_PLT_HEAD_SIZE {
            return Ok(());
        }
        // ARM, AARCH64 and others may not store pointers at start of .plt
        let machine = self.elf.e_machine() as u16;
        let skip_pointers = if machine == EM_ARM || machine == EM_AARCH64 { 0 } else { ASSUMED_PLT_HEAD_SIZE };
        let Ok(min_address) = plt_block.get_start().add_no_wrap(skip_pointers as i64) else { return Ok(()) };
        let max_address = plt_block.get_end();
        drop(memory);
        self.process_linkage_table(DOT_PLT, &min_address, &max_address, monitor)
    }

    /// Port of `ElfDefaultGotPltMarkup.processLinkageTable`: the table is disassembled (flows
    /// are followed, so a PLT entry's jump back to the PLT head is disassembled too), then
    /// symbols defined within it become thunks to external functions. Disassembly is skipped
    /// for processors whose addresses carry an instruction-set mode in the low bit.
    fn process_linkage_table(
        &self,
        plt_name: &str,
        min_address: &Address,
        max_address: &Address,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), ElfLoadError> {
        monitor.check_cancelled()?;
        if !has_low_bit_code_mode_in_addr_values(self.program.as_ref()) {
            self.disassemble_linkage_table(min_address, max_address, monitor)?;
        }
        let count = self.convert_symbols_to_external_functions(min_address, max_address);
        if count > 0 {
            self.log(&format!("Converted {count} {plt_name} section symbols to external thunks"));
        }
        Ok(())
    }

    /// Port of `ElfDefaultGotPltMarkup.disassemble`: disassembles from the lowest undisassembled
    /// address of `[start, end]` until a start yields nothing, then discards the error bookmark
    /// of that failure (some PLT sections are partly empty and rely on flow disassembly during
    /// analysis).
    fn disassemble_linkage_table(
        &self,
        start: &Address,
        end: &Address,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), ElfLoadError> {
        let Some(db) = self.program.as_program_db() else { return Ok(()) };
        let mut set = AddressSet::from_start_end(start.clone(), end.clone());
        let mut disassembler = Disassembler::get_program_disassembler(db, Arc::new(DummyMonitor), None);
        while let Some(min) = set.min_address() {
            monitor.check_cancelled()?;
            let result = disassembler.disassemble_program(db, &min, None, true);
            if result.disassembled.is_empty() {
                db.get_bookmark_store().write().unwrap_or_else(|p| p.into_inner()).remove_bookmarks_in_set(
                    &set,
                    Some(bookmark_type::ERROR),
                    Some(Disassembler::ERROR_BOOKMARK_CATEGORY),
                    monitor,
                )?;
                break; // we did not disassemble anything
            }
            set.delete_set(&result.disassembled);
        }
        Ok(())
    }

    /// Port of `ElfDefaultGotPltMarkup.convertSymbolsToExternalFunctions`: every non-DEFAULT
    /// primary symbol over `[min_address, max_address]` that has no data becomes a thunk to an
    /// external function. Returns the number of addresses converted.
    fn convert_symbols_to_external_functions(&self, min_address: &Address, max_address: &Address) -> usize {
        // collect addresses first to avoid iterating while making changes
        let mut addresses: Vec<Address> = Vec::new();
        if let Some(symbol_table) = self.program.get_symbol_table() {
            let mut it = symbol_table.get_symbol_iterator_from(min_address, true);
            while let Some(s) = it.next_symbol() {
                if !s.is_primary() {
                    continue;
                }
                let sym_addr = s.get_address();
                if sym_addr > *max_address {
                    break;
                }
                if s.get_source() == SourceType::Default {
                    continue; // skip dynamic labels and default thunk functions
                }
                if self.program.has_defined_data_at(&sym_addr) {
                    continue; // skip PLT locations with data
                }
                if addresses.last() != Some(&sym_addr) {
                    addresses.push(sym_addr);
                }
            }
        }
        for addr in &addresses {
            let name = self
                .program
                .get_symbol_table()
                .and_then(|table| table.get_primary_symbol(addr).ok().flatten())
                .map(|s| s.get_name().to_string());
            if let Some(name) = name {
                self.create_external_function_linkage_impl(&name, addr.clone(), None);
            }
        }
        addresses.len()
    }

    /// Port of `ElfDefaultGotPltMarkup.processGOT(Address, Address, TaskMonitor)`.
    fn process_got(&self, got_start: &Address, got_end: &Address) {
        if self.program.has_defined_data_at(got_start) {
            return; // evidence of prior markup - skip GOT processing
        }
        // Fixup first GOT entry which frequently refers to _DYNAMIC but generally lacks
        // relocation (e.g. .got.plt)
        let image_base_adj = self.get_image_base_word_adjustment_offset();
        if let Some(dynamic) = self.elf.get_dynamic_table() {
            if image_base_adj != 0 {
                if let Err(e) = self.fix_first_got_entry(got_start, dynamic.get_address_offset(), image_base_adj) {
                    self.log(&format!("Failed to process first GOT entry at {got_start}: {e}"));
                }
            }
        }
        let pointer_size = self.program.get_default_pointer_size();
        // `PointerDataType.dataType.clone(dtm)`: the unsized pointer, which the listing sizes
        let pointer: Arc<dyn DataType> = Arc::new(PointerDataType::new(None));
        let mut remaining = got_end.subtract(got_start) + 1;
        let mut offset = 0i64;
        while remaining >= i64::from(pointer_size) {
            let Ok(slot) = got_start.add_no_wrap(offset) else { break };
            match self.create_pointer(&slot, &pointer) {
                Ok(true) => {}
                Ok(false) => break,
                Err(e) => {
                    self.log(&format!("Failed to process GOT at {got_start}: {e}"));
                    break;
                }
            }
            remaining -= i64::from(pointer_size);
            offset += i64::from(pointer_size);
        }
    }

    fn fix_first_got_entry(&self, got_start: &Address, dynamic_offset: i64, adjustment: i64) -> Result<(), String> {
        let value = self.get_original_value(got_start.clone(), false).map_err(|e| e.to_string())?;
        if value != dynamic_offset {
            return Ok(());
        }
        let value = value.wrapping_add(adjustment);
        let bytes: Vec<u8> = match (self.elf.is64_bit(), self.elf.is_big_endian()) {
            (true, false) => value.to_le_bytes().to_vec(),
            (true, true) => value.to_be_bytes().to_vec(),
            (false, false) => (value as i32).to_le_bytes().to_vec(),
            (false, true) => (value as i32).to_be_bytes().to_vec(),
        };
        let mut memory = self.program.get_memory_mut().ok_or("program has no memory")?;
        memory.set_bytes(got_start, &bytes).map_err(|e| e.to_string())
    }

    /// Port of `ElfDefaultGotPltMarkup.createPointer(addr, keepRefWhenValid = true)`: `false`
    /// when `addr` is not in initialized memory (Java's `null`).
    fn create_pointer(&self, addr: &Address, pointer: &Arc<dyn DataType>) -> Result<bool, String> {
        let Some(memory) = self.program.get_memory() else { return Ok(false) };
        if !memory.get_block(addr).is_some_and(|b| b.is_initialized()) {
            return Ok(false);
        }
        drop(memory);
        if !self.program.has_defined_data_at(addr) {
            self.program.create_data(addr, Arc::clone(pointer)).map_err(|e| e.message().to_string())?;
        }
        if self.is_valid_pointer(addr, pointer.get_length()) {
            self.set_constant(addr);
        } else {
            // removeMemRefs
            if let Some(mut references) = self.program.get_reference_manager() {
                references.remove_all_references_from(addr.clone());
            }
        }
        Ok(true)
    }

    /// Port of `ElfDefaultGotPltMarkup.setConstant`: the data at `addr` becomes constant when
    /// it is in a writable block that is not a `.got*` block (those are forced read-only by
    /// the GOT markup, which is what makes their pointers constant to the decompiler).
    fn set_constant(&self, addr: &Address) {
        let writable = self
            .program
            .get_memory()
            .and_then(|memory| memory.get_block(addr))
            .is_some_and(|block| block.is_write() && !block.get_name().starts_with(DOT_GOT));
        if !writable {
            return;
        }
        if let Some(db) = self.program.as_program_db() {
            db.set_data_mutability(addr, mutability_settings_definition::CONSTANT);
        }
    }

    /// Port of `ElfDefaultGotPltMarkup.isValidPointer`: the pointer at `addr` refers to memory
    /// or to an address with a non-default primary symbol.
    fn is_valid_pointer(&self, addr: &Address, size: i32) -> bool {
        let Some(memory) = self.program.get_memory() else { return false };
        let mut bytes = vec![0u8; size.max(0) as usize];
        if memory.get_bytes(addr, &mut bytes) != bytes.len() {
            return false;
        }
        let value = bytes
            .iter()
            .enumerate()
            .fold(0u64, |acc, (i, b)| {
                let shift = if self.elf.is_big_endian() { (bytes.len() - 1 - i) * 8 } else { i * 8 };
                acc | (u64::from(*b) << shift)
            });
        let ref_addr = addr.space().address(value as i64);
        if memory.contains(&ref_addr) {
            return true;
        }
        drop(memory);
        self.program
            .get_symbol_table()
            .and_then(|table| table.get_primary_symbol(&ref_addr).ok().flatten())
            .is_some_and(|primary| primary.get_source() != SourceType::Default)
    }
}
