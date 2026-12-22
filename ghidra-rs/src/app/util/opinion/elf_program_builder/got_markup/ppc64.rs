//! `PowerPC64_ElfRelocationHandler` (12.2), as applied by [`ElfProgramBuilder`] to the relocation tables of a
//! PowerPC 64 image (`Elf_Rela` only). The handler keeps the 12.2 release's quirks: the TOC-relative types need the
//! `TOC_BASE` label (`PowerPC64_ElfExtension`), the types it does not list (for example `R_PPC64_REL16_HA`/`LO`)
//! are reported as unhandled, and `R_PPC64_TOC16_LO_DS` merges the *upper* half of the old instruction word.

use std::collections::BTreeMap;

use super::{ElfProgramBuilder, RelocFailure};
use crate::format::elf::elf_load_helper::ElfLoadHelper;
use crate::format::elf::elf_relocation::ElfRelocation;
use crate::format::elf::elf_symbol::ElfSymbol;
use crate::format::elf::extend::power_pc64_elf_extension::{get_ppc64_elf_abi_version, TOC_BASE};
use crate::format::elf::relocation::power_pc64_elf_relocation_type::PowerPc64ElfRelocationType as P;
use crate::program::model::address::Address;
use crate::program::model::mem::memory_block::EXTERNAL_BLOCK_NAME;
use crate::program::model::reloc::{RelocationResult, RelocationStatus};

const fn p(t: P) -> i32 {
    t.type_id_value()
}

// Masks for manipulating Power PC relocation targets
const PPC64_LOW24: i32 = 0x03FF_FFFC;
const PPC64_LOW14: i32 = 0x0020_FFFC;

/// The `PowerPC64_ElfRelocationType` name of `ty`, for the bookmark text.
pub(super) fn ppc64_type_name(ty: i32) -> Option<&'static str> {
    P::from_type_id(ty).map(|t| t.name_str())
}

impl<'a> ElfProgramBuilder<'a> {
    /// `PowerPC64_ElfRelocationHandler.relocate`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_ppc64_relocation(
        &self,
        reloc: &ElfRelocation,
        ty: i32,
        reloc_addr: &Address,
        symbol_index: i32,
        symbol: Option<&ElfSymbol>,
        _unhandled: &mut BTreeMap<i32, usize>,
    ) -> Result<RelocationResult, RelocFailure> {
        let symbol_name = symbol.and_then(|s| s.get_name_as_string()).unwrap_or_default().to_string();
        let cell = super::riscv_ppc::Cell { builder: self, big_endian: self.elf.is_big_endian() };
        let addend = reloc.get_addend();
        let offset = reloc_addr.offset() as i64;
        let applied = |len: i32| Ok(RelocationResult::new(RelocationStatus::Applied, len));

        // Obtain TOC base used by certain relocations
        let mut toc: i64 = 0;
        if [P::R_PPC64_TOC16_LO, P::R_PPC64_TOC16_HI, P::R_PPC64_TOC16_HA, P::R_PPC64_TOC16_LO_DS, P::R_PPC64_TOC]
            .iter()
            .any(|t| p(*t) == ty)
        {
            let toc_symbols = self
                .program
                .get_symbol_table()
                .and_then(|table| table.get_label_or_function_symbols(TOC_BASE).ok())
                .unwrap_or_default();
            match toc_symbols.as_slice() {
                [toc_symbol] => toc = toc_symbol.get_address().offset() as i64,
                _ => {
                    self.mark_as_error(reloc_addr, ty, symbol_index, Some(&symbol_name), "TOC_BASE unknown");
                    return Ok(RelocationResult::FAILURE);
                }
            }
        }

        // Handle relative relocations that do not require symbolAddr or symbolValue
        match ty {
            t if t == p(P::R_PPC64_RELATIVE) => {
                cell.put(reloc_addr, 8, self.get_image_base_word_adjustment_offset().wrapping_add(addend) as u64)?;
                return applied(8);
            }
            t if t == p(P::R_PPC64_TOC) => {
                cell.put(reloc_addr, 8, toc as u64)?;
                return applied(8);
            }
            t if t == p(P::R_PPC64_COPY) => {
                self.mark_as_warning(
                    reloc_addr,
                    ty,
                    symbol_index,
                    &symbol_name,
                    &format!("Runtime copy not supported ({}-bytes)", symbol.map_or(0, |s| s.get_size())),
                );
                return Ok(RelocationResult::UNSUPPORTED);
            }
            _ => {}
        }

        // handleUnresolvedSymbol
        let (symbol_addr, symbol_value) = self.resolved_symbol(symbol, symbol_index)?;
        let old_value = cell.get_i32(reloc_addr)?;
        let mut byte_length = 4;
        let sum = symbol_value.wrapping_add(addend);

        let ha = |v: i32| (v >> 16).wrapping_add(if v & 0x8000 != 0 { 1 } else { 0 });
        match ty {
            t if t == p(P::R_PPC64_ADDR32) || t == p(P::R_PPC64_UADDR32) => cell.set_i32(reloc_addr, sum as i32)?,
            t if t == p(P::R_PPC64_ADDR24) => {
                cell.set_i32(reloc_addr, (old_value & !PPC64_LOW24) | (((sum >> 2) as i32) << 2))?;
            }
            t if t == p(P::R_PPC64_ADDR16) || t == p(P::R_PPC64_ADDR16_LO) || t == p(P::R_PPC64_UADDR16) => {
                cell.put(reloc_addr, 2, u64::from(sum as i32 as u16))?;
                byte_length = 2;
            }
            t if t == p(P::R_PPC64_TOC16_LO) => {
                cell.put(reloc_addr, 2, u64::from(sum.wrapping_sub(toc) as i32 as u16))?;
                byte_length = 2;
            }
            t if t == p(P::R_PPC64_TOC16_LO_DS) => {
                let new = (sum.wrapping_sub(toc) >> 2) as i32;
                let new = (((old_value as u32) >> 16) & 0x3) as i32 | (new << 2);
                cell.put(reloc_addr, 2, u64::from(new as u16))?;
                byte_length = 2;
            }
            t if t == p(P::R_PPC64_ADDR16_HI) => {
                cell.put(reloc_addr, 2, u64::from(((sum as i32 >> 16) & 0xffff) as u16))?;
                byte_length = 2;
            }
            t if t == p(P::R_PPC64_TOC16_HI) => {
                cell.put(reloc_addr, 2, u64::from(((sum.wrapping_sub(toc) as i32 >> 16) & 0xffff) as u16))?;
                byte_length = 2;
            }
            t if t == p(P::R_PPC64_ADDR16_HA) => {
                cell.put(reloc_addr, 2, u64::from(ha(sum as i32) as u16))?;
                byte_length = 2;
            }
            t if t == p(P::R_PPC64_TOC16_HA) => {
                cell.put(reloc_addr, 2, u64::from(ha(sum.wrapping_sub(toc) as i32) as u16))?;
                byte_length = 2;
            }
            t if t == p(P::R_PPC64_ADDR14) || t == p(P::R_PPC64_ADDR14_BRTAKEN) || t == p(P::R_PPC64_ADDR14_BRNTAKEN) => {
                let new = (sum >> 2) as i32;
                cell.set_i32(reloc_addr, (old_value & !PPC64_LOW14) | ((new << 2) & PPC64_LOW24))?;
            }
            t if t == p(P::R_PPC64_REL24) => {
                let new = ((sum.wrapping_sub(offset) >> 2) as i32) << 2 & PPC64_LOW24;
                cell.set_i32(reloc_addr, (old_value & !PPC64_LOW24) | new)?;
            }
            t if t == p(P::R_PPC64_REL32) => cell.set_i32(reloc_addr, sum.wrapping_sub(offset) as i32)?,
            t if t == p(P::R_PPC64_REL14) || t == p(P::R_PPC64_REL14_BRTAKEN) || t == p(P::R_PPC64_REL14_BRNTAKEN) => {
                let new = (sum.wrapping_sub(offset) as i32) >> 2;
                cell.set_i32(reloc_addr, (old_value & !PPC64_LOW14) | ((new << 2) & PPC64_LOW14))?;
            }
            t if t == p(P::R_PPC64_JMP_SLOT) => {
                let symbol_addr = symbol_addr.ok_or(RelocFailure::Unresolved)?;
                let block_name = self
                    .program
                    .get_memory()
                    .and_then(|m| m.get_block(&symbol_addr).map(|b| b.get_name().to_string()))
                    .ok_or_else(|| RelocFailure::Memory(format!("Relocation symbol not found in memory: {symbol_addr}")))?;
                if block_name == EXTERNAL_BLOCK_NAME {
                    // no descriptor entry for a symbol in the EXTERNAL block: fill in the first slot with its address
                    cell.put(reloc_addr, 8, symbol_value as u64)?;
                    byte_length = 8;
                } else if get_ppc64_elf_abi_version(&self.elf) == 1 {
                    // ELFv1 copies the full function descriptor into .got.plt
                    let mut bytes = [0u8; 24];
                    {
                        let memory = self.program.get_memory().ok_or("program has no memory")?;
                        if memory.get_bytes(&symbol_addr, &mut bytes) != bytes.len() {
                            return Err(RelocFailure::Memory(format!("Unable to read bytes at {symbol_addr}")));
                        }
                    }
                    let mut memory = self.program.get_memory_mut().ok_or("program has no memory")?;
                    memory.set_bytes(reloc_addr, &bytes).map_err(|e| RelocFailure::Memory(e.to_string()))?;
                    byte_length = bytes.len() as i32;
                } else {
                    cell.put(reloc_addr, 8, symbol_value as u64)?;
                    byte_length = 8;
                }
            }
            t if t == p(P::R_PPC64_UADDR64) || t == p(P::R_PPC64_ADDR64) || t == p(P::R_PPC64_GLOB_DAT) => {
                cell.put(reloc_addr, 8, sum as u64)?;
                byte_length = 8;
                if symbol_index != 0 && addend != 0 && !symbol.is_some_and(|s| s.is_section()) {
                    self.warn_external_offset_relocation(reloc_addr, symbol_addr.as_ref(), &symbol_name, addend);
                    self.apply_component_offset_pointer(reloc_addr, addend);
                }
            }
            _ => {
                self.mark_as_unhandled(reloc_addr, ty, symbol_index, Some(&symbol_name));
                return Ok(RelocationResult::UNSUPPORTED);
            }
        }
        applied(byte_length)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_looked_up_by_type_id() {
        assert_eq!(ppc64_type_name(10), Some("R_PPC64_REL24"));
        assert_eq!(ppc64_type_name(26), Some("R_PPC64_REL32"));
        assert_eq!(ppc64_type_name(50), Some("R_PPC64_TOC16_HA"));
        assert_eq!(ppc64_type_name(100_000), None);
    }
}
