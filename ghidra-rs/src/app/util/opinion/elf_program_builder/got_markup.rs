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
//!   object files (`MOVW_*`, `ADR_PREL_PG_HI21`, `*_LO12_NC`, `CALL26`/`JUMP26`, GOT-page
//!   relocations) need relocatable-object loading and are counted in the log like the x86-64
//!   types below, so `AARCH64_ElfRelocationHandler` itself stays unported.
//!
//! * The data relocations of `ARM_ElfRelocationHandler.relocate` for a linked 32-bit ARM image
//!   (`REL` tables: the addend is read back from the relocated word): `RELATIVE`, `ABS32`,
//!   `ABS16`, `ABS_8`, `REL32`, `PREL31`, `GLOB_DAT` and `JUMP_SLOT` (which, as for AArch64, makes
//!   the import's external function linkage), and `COPY` reported as unsupported. The
//!   instruction-patching types (`PC24`, `CALL`, `JUMP24`, `PLT32`, `MOVW`/`MOVT`, `THM_*`) need
//!   relocatable-object loading and are counted in the log.
//!
//! # Not yet ported
//!
//! * Other machines' relocation handlers, the remaining x86-64 relocation types (each kind
//!   is logged once with its count), relocatable objects (`ET_REL`: section-relative bases and
//!   GOT allocation), the program relocation table (Java records every relocation's status and
//!   original bytes), relocation-table markup and relocation bookmarks.
//! * `processDynamicPLTGOT` (no section headers), `processPLTSection` (PLT disassembly and
//!   external-function conversion), marking `.got` blocks read-only, `setConstant` (a no-op for
//!   `.got` blocks anyway), and the ARM pre-link image-base heuristic.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::{ElfLoadError, ElfProgramBuilder};
use crate::app::util::opinion::elf_loader_options_factory as options_factory;
use crate::format::elf::elf_constants::{EM_AARCH64, EM_ARM, EM_X86_64};
use crate::format::elf::elf_load_helper::ElfLoadHelper;
use crate::format::elf::elf_relocation::ElfRelocation;
use crate::format::elf::elf_relocation_table::ElfRelocationTable;
use crate::format::elf::elf_section_header_constants::{DOT_GOT, DOT_PLT};
use crate::program::model::address::Address;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::pointer_data_type::PointerDataType;
use crate::program::model::symbol::SourceType;
use crate::app::util::pseudo_disassembler::has_low_bit_code_mode_in_addr_values;
use crate::program::disassemble::disassembler::Disassembler;
use crate::program::model::address::{AddressSet, AddressSetView};
use crate::program::model::listing::bookmark_type;
use crate::util::task::{DummyMonitor, TaskMonitor};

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

// X86_64_ElfRelocationType ids applied here.
const R_X86_64_64: i32 = 1;
const R_X86_64_GLOB_DAT: i32 = 6;
const R_X86_64_JUMP_SLOT: i32 = 7;
const R_X86_64_RELATIVE: i32 = 8;
const R_X86_64_IRELATIVE: i32 = 37;
const R_X86_64_RELATIVE64: i32 = 38;

impl ElfProgramBuilder<'_> {
    /// Port of `processRelocations` for x86-64 images; see the module docs.
    pub(super) fn process_relocations(&self, monitor: &dyn TaskMonitor) -> Result<(), ElfLoadError> {
        let tables = self.elf.get_relocation_tables();
        if tables.is_empty() {
            return Ok(());
        }
        monitor.set_message("Processing relocation tables...");
        if !options_factory::perform_relocations(self.options) {
            return Ok(());
        }
        let machine = self.elf.e_machine() as u16;
        if machine != EM_X86_64 && machine != EM_AARCH64 && machine != EM_ARM {
            self.log("ELF relocation handler extension not found!  Unable to process relocations.");
            return Ok(());
        }
        if self.elf.is_relocatable() {
            self.phase2_unavailable("relocatable object relocations");
            return Ok(());
        }
        let mut unhandled: BTreeMap<i32, usize> = BTreeMap::new();
        for table in tables {
            monitor.check_cancelled()?;
            self.process_relocation_table(table, &mut unhandled, monitor)?;
        }
        for (ty, count) in unhandled {
            let arch = match machine {
                EM_AARCH64 => "AArch64",
                EM_ARM => "ARM",
                _ => "x86-64",
            };
            self.log(&format!("ELF {arch} relocation type {ty} is not applied by this loader yet ({count} relocations)"));
        }
        Ok(())
    }

    fn process_relocation_table(
        &self,
        table: &Arc<ElfRelocationTable>,
        unhandled: &mut BTreeMap<i32, usize>,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), ElfLoadError> {
        let base = self.get_default_address(self.elf.adjust_address_for_prelink(0));
        if table.is_missing_required_symbol_table() {
            self.log("Unable to apply dynamic relocations due to missing symbol table");
            return Ok(());
        }
        let symbol_table = table.get_associated_symbol_table();
        for reloc in table.get_relocations() {
            monitor.check_cancelled()?;
            let ty = if table.is_relr_table() { self.relr_relocation_type() } else { reloc.get_type() };
            if ty == 0 {
                continue; // R_X86_64_NONE / R_AARCH64_NONE
            }
            let reloc_addr = base.add_wrap(reloc.get_offset());
            let symbol_index = reloc.get_symbol_index();
            let symbol = symbol_table.and_then(|t| t.get_symbol(symbol_index));
            let symbol_name = symbol.and_then(|s| s.get_name_as_string()).unwrap_or_default();
            if let Err(message) = self.apply_relocation(reloc, ty, &reloc_addr, symbol_index, symbol, unhandled) {
                self.log(&format!(
                    "Unable to perform relocation: Type = {ty} (0x{ty:x}) at {reloc_addr} (Symbol = {symbol_name}) - {message}"
                ));
            }
        }
        Ok(())
    }

    /// `ElfRelocationHandler.getRelrRelocationType`: the machine's `*_RELATIVE` type.
    fn relr_relocation_type(&self) -> i32 {
        let machine = self.elf.e_machine() as u16;
        if machine == EM_AARCH64 {
            R_AARCH64_RELATIVE
        } else if machine == EM_ARM {
            R_ARM_RELATIVE
        } else {
            R_X86_64_RELATIVE
        }
    }

    /// `X86_64_ElfRelocationHandler.relocate` for the types this loader applies.
    fn apply_relocation(
        &self,
        reloc: &ElfRelocation,
        ty: i32,
        reloc_addr: &Address,
        symbol_index: i32,
        symbol: Option<&crate::format::elf::elf_symbol::ElfSymbol>,
        unhandled: &mut BTreeMap<i32, usize>,
    ) -> Result<(), String> {
        if self.elf.e_machine() as u16 == EM_AARCH64 {
            return self.apply_aarch64_relocation(reloc, ty, reloc_addr, symbol_index, symbol, unhandled);
        }
        if self.elf.e_machine() as u16 == EM_ARM {
            return self.apply_arm_relocation(reloc, ty, reloc_addr, symbol_index, symbol, unhandled);
        }
        if !matches!(
            ty,
            R_X86_64_64 | R_X86_64_GLOB_DAT | R_X86_64_JUMP_SLOT | R_X86_64_RELATIVE | R_X86_64_RELATIVE64 | R_X86_64_IRELATIVE
        ) {
            *unhandled.entry(ty).or_default() += 1;
            return Ok(());
        }
        let memory = self.program.get_memory().ok_or("program has no memory")?;
        let block = memory.get_block(reloc_addr).ok_or("Block is non-existent")?;
        if !block.is_initialized() {
            return Err("Uninitialized memory".to_string());
        }
        let current = || -> Result<i64, String> {
            let mut bytes = [0u8; 8];
            if memory.get_bytes(reloc_addr, &mut bytes) != 8 {
                return Err(format!("Unable to read bytes at {reloc_addr}"));
            }
            Ok(if self.elf.is_big_endian() { i64::from_be_bytes(bytes) } else { i64::from_le_bytes(bytes) })
        };
        let addend = if reloc.has_addend() { reloc.get_addend() } else { current()? };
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
                        .ok_or_else(|| "Unresolved symbol".to_string())?,
                    None => return Err(format!("Invalid symbol index ({symbol_index})")),
                };
                symbol_value.wrapping_add(addend)
            }
        };
        drop(block);
        drop(memory);
        let bytes = if self.elf.is_big_endian() { value.to_be_bytes() } else { value.to_le_bytes() };
        let mut memory = self.program.get_memory_mut().ok_or("program has no memory")?;
        memory.set_bytes(reloc_addr, &bytes).map_err(|e| e.to_string())
    }

    /// `AARCH64_ElfRelocationHandler.relocate` for the relocation types a linked (`ET_EXEC` /
    /// `ET_DYN`) image's dynamic tables carry: `RELATIVE`, `ABS64/32/16`, `PREL64/32/16`,
    /// `GLOB_DAT`, `JUMP_SLOT` (each with its ILP32 `P32` twin where Java has one) and the
    /// unsupported `COPY`. The instruction-patching types of relocatable objects (`MOVW_*`,
    /// `ADR_PREL_PG_HI21`, `*_LO12_NC`, `CALL26`, GOT-page relocations) need relocatable-object
    /// loading, which this loader does not have; they are counted in `unhandled`.
    fn apply_aarch64_relocation(
        &self,
        reloc: &ElfRelocation,
        ty: i32,
        reloc_addr: &Address,
        symbol_index: i32,
        symbol: Option<&crate::format::elf::elf_symbol::ElfSymbol>,
        unhandled: &mut BTreeMap<i32, usize>,
    ) -> Result<(), String> {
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
        );
        if !handled {
            *unhandled.entry(ty).or_default() += 1;
            return Ok(());
        }
        let symbol_name = symbol.and_then(|s| s.get_name_as_string()).unwrap_or_default().to_string();
        if matches!(ty, R_AARCH64_COPY | R_AARCH64_P32_COPY) {
            // markAsUnsupportedCopy
            self.log(&format!(
                "Unsupported Copy relocation at {reloc_addr} (symbol {symbol_index}: {symbol_name}): the program's initial value of the symbol's data is not copied"
            ));
            return Ok(());
        }
        let big_endian = self.elf.is_big_endian();
        let memory = self.program.get_memory().ok_or("program has no memory")?;
        let block = memory.get_block(reloc_addr).ok_or("Block is non-existent")?;
        if !block.is_initialized() {
            return Err("Uninitialized memory".to_string());
        }
        drop(block);
        let read = |len: usize| -> Result<i64, String> {
            let mut bytes = [0u8; 8];
            if memory.get_bytes(reloc_addr, &mut bytes[..len]) != len {
                return Err(format!("Unable to read bytes at {reloc_addr}"));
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
                    Some(symbol) => Some(self.get_elf_symbol_address(symbol).ok_or_else(|| "Unresolved symbol".to_string())?),
                    None => return Err(format!("Invalid symbol index ({symbol_index})")),
                };
                let symbol_value = symbol_address.as_ref().map_or(0, |a| a.addressable_word_offset());
                let offset = reloc_addr.offset();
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
                            return Ok(());
                        }
                        (symbol_value, word)
                    }
                }
            }
        };
        drop(memory);
        let bytes = if big_endian { value.to_be_bytes()[8 - length..].to_vec() } else { value.to_le_bytes()[..length].to_vec() };
        let mut memory = self.program.get_memory_mut().ok_or("program has no memory")?;
        memory.set_bytes(reloc_addr, &bytes).map_err(|e| e.to_string())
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
    /// non-zero addend against a symbol.
    fn apply_arm_relocation(
        &self,
        reloc: &ElfRelocation,
        ty: i32,
        reloc_addr: &Address,
        symbol_index: i32,
        symbol: Option<&crate::format::elf::elf_symbol::ElfSymbol>,
        unhandled: &mut BTreeMap<i32, usize>,
    ) -> Result<(), String> {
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
        ) {
            *unhandled.entry(ty).or_default() += 1;
            return Ok(());
        }
        let symbol_name = symbol.and_then(|s| s.get_name_as_string()).unwrap_or_default().to_string();
        if ty == R_ARM_COPY {
            // markAsUnsupportedCopy
            self.log(&format!(
                "Unsupported Copy relocation at {reloc_addr} (symbol {symbol_index}: {symbol_name}): the program's initial value of the symbol's data is not copied"
            ));
            return Ok(());
        }
        let big_endian = self.elf.is_big_endian();
        let memory = self.program.get_memory().ok_or("program has no memory")?;
        let block = memory.get_block(reloc_addr).ok_or("Block is non-existent")?;
        if !block.is_initialized() {
            return Err("Uninitialized memory".to_string());
        }
        drop(block);
        let read_int = || -> Result<i32, String> {
            let mut bytes = [0u8; 4];
            if memory.get_bytes(reloc_addr, &mut bytes) != 4 {
                return Err(format!("Unable to read bytes at {reloc_addr}"));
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
                Some(symbol) => Some(self.get_elf_symbol_address(symbol).ok_or_else(|| "Unresolved symbol".to_string())?),
                None => return Err(format!("Invalid symbol index ({symbol_index})")),
            };
            let symbol_value = symbol_address.as_ref().map_or(0, |a| a.addressable_word_offset());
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
                        return Ok(());
                    }
                    (symbol_value as i32, 4)
                }
            }
        };
        drop(memory);
        let bytes = if big_endian { value.to_be_bytes()[4 - length..].to_vec() } else { value.to_le_bytes()[..length].to_vec() };
        let mut memory = self.program.get_memory_mut().ok_or("program has no memory")?;
        memory.set_bytes(reloc_addr, &bytes).map_err(|e| e.to_string())
    }

    /// Port of `ElfLoadAdapter.processGotPlt`'s default (`ElfDefaultGotPltMarkup.process`) for
    /// an image with section headers: every initialized `.got*` block's slots become pointers.
    pub(super) fn process_got_plt(&self, monitor: &dyn TaskMonitor) -> Result<(), ElfLoadError> {
        monitor.set_message("Processing PLT/GOT ...");
        if self.elf.get_section_header_count() == 0 {
            self.phase2_unavailable("dynamic PLT/GOT markup (no section headers)");
            return Ok(());
        }
        let Some(memory) = self.program.get_memory() else { return Ok(()) };
        let got_blocks: Vec<(Address, Address)> = memory
            .get_blocks()
            .iter()
            .filter(|b| b.get_name().starts_with(DOT_GOT) && b.is_initialized())
            .map(|b| (b.get_start(), b.get_end()))
            .collect();
        drop(memory);
        for (start, end) in got_blocks {
            monitor.check_cancelled()?;
            self.process_got(&start, &end);
        }
        self.process_plt_section(monitor)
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
        let pointer: Arc<dyn DataType> = match PointerDataType::new_with(None::<Arc<dyn DataType>>, pointer_size, None) {
            Ok(p) => Arc::new(p),
            Err(e) => {
                self.log(&format!("Failed to process GOT at {got_start}: {e}"));
                return;
            }
        };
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
        if !self.is_valid_pointer(addr, pointer.get_length()) {
            // removeMemRefs
            if let Some(mut references) = self.program.get_reference_manager() {
                references.remove_all_references_from(addr.clone());
            }
        }
        Ok(true)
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
