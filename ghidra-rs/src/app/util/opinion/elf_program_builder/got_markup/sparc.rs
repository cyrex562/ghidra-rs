//! `SPARC64_ElfRelocationHandler` and its base `SPARC_ElfRelocationHandler` (12.2), as applied by
//! [`ElfProgramBuilder`] to the relocation tables of a SPARC V9 64-bit image (`Elf_Rela` only, big-endian).
//!
//! The handler keeps the 12.2 release's quirks: `R_SPARC_SIZE64` stores the symbol size and is then reported as
//! unhandled (the second switch has no case for it), `R_SPARC_JMP_SLOT` writes a seven-instruction `sethi`/`jmpl`
//! stub but reports 8 bytes, and the types the base class does not list (`R_SPARC_WPLT30`, `R_SPARC_GOT10`,
//! `R_SPARC_GOT22`, the TLS types, ...) are unhandled.

use std::collections::BTreeMap;

use super::{ElfProgramBuilder, RelocFailure};
use crate::format::elf::elf_load_helper::ElfLoadHelper;
use crate::format::elf::elf_relocation::ElfRelocation;
use crate::format::elf::elf_symbol::ElfSymbol;
use crate::format::elf::relocation::sparc_elf_relocation_type::SparcElfRelocationType as S;
use crate::program::model::address::Address;
use crate::program::model::reloc::{RelocationResult, RelocationStatus};

const fn s(t: S) -> i32 {
    t.type_id_value()
}

/// The `SPARC_ElfRelocationType` name of `ty`, for the bookmark text.
pub(super) fn sparc_type_name(ty: i32) -> Option<&'static str> {
    S::from_type_id(ty).map(|t| t.name_str())
}

// The instruction words of the `R_SPARC_JMP_SLOT` stub.
const SPARC_SETHI_G1: i64 = 0x0300_0000;
const SPARC_SETHI_G5: i64 = 0x0b00_0000;
const SPARC_OR_G5_IMMED_G5: i64 = 0x8a11_6000;
const SPARC_OR_G1_IMMED_G1: i64 = 0x8210_6000;
const SPARC_SLLX_G1_0X20: i32 = 0x8328_7020_u32 as i32;
const SPARC_JMPL_G1_G5: i32 = 0x81c0_4005_u32 as i32;
const SPARC_NOP: i32 = 0x0100_0000;

impl<'a> ElfProgramBuilder<'a> {
    /// `SPARC_ElfRelocationHandler.relocate` for a 32-bit image (`EM_SPARC`, `EM_SPARC32PLUS`): `R_SPARC_RELATIVE` and
    /// `R_SPARC_COPY` first (the relative type stores a 4-byte word), then the unresolved-symbol check and the types
    /// of [`Self::apply_sparc_base_relocation`].
    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_sparc32_relocation(
        &self,
        reloc: &ElfRelocation,
        ty: i32,
        reloc_addr: &Address,
        symbol_index: i32,
        symbol: Option<&ElfSymbol>,
    ) -> Result<RelocationResult, RelocFailure> {
        let cell = super::riscv_ppc::Cell { builder: self, big_endian: self.elf.is_big_endian() };
        let old_int = cell.get_i32(reloc_addr)?;
        if ty == s(S::R_SPARC_RELATIVE) {
            let value = self.get_image_base_word_adjustment_offset().wrapping_add(reloc.get_addend());
            cell.set_i32(reloc_addr, value as i32)?;
            return Ok(RelocationResult::new(RelocationStatus::Applied, 4));
        }
        if ty == s(S::R_SPARC_COPY) {
            let symbol_name = symbol.and_then(|s| s.get_name_as_string()).unwrap_or_default().to_string();
            self.mark_as_warning(
                reloc_addr,
                ty,
                symbol_index,
                &symbol_name,
                &format!("Runtime copy not supported ({}-bytes)", symbol.map_or(0, |s| s.get_size())),
            );
            return Ok(RelocationResult::UNSUPPORTED);
        }
        // handleUnresolvedSymbol
        let (_, symbol_value) = self.resolved_symbol(symbol, symbol_index)?;
        self.apply_sparc_base_relocation(reloc, ty, reloc_addr, symbol_index, symbol, old_int, symbol_value)
    }

    /// `SPARC64_ElfRelocationHandler.relocate`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_sparc64_relocation(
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
        let pc = reloc_addr.offset() as i64;
        let applied = |len: i32| Ok(RelocationResult::new(RelocationStatus::Applied, len));

        let old_int = cell.get_i32(reloc_addr)?;
        // Handle relative relocations that do not require symbolAddr or symbolValue
        match ty {
            t if t == s(S::R_SPARC_RELATIVE) => {
                cell.put(reloc_addr, 8, self.get_image_base_word_adjustment_offset().wrapping_add(addend) as u64)?;
                return applied(8);
            }
            t if t == s(S::R_SPARC_COPY) => {
                self.mark_as_warning(
                    reloc_addr,
                    ty,
                    symbol_index,
                    &symbol_name,
                    &format!("Runtime copy not supported ({}-bytes)", symbol.map_or(0, |s| s.get_size())),
                );
                return Ok(RelocationResult::UNSUPPORTED);
            }
            t if t == s(S::R_SPARC_SIZE64) => {
                cell.put(reloc_addr, 8, (symbol.map_or(0, |s| s.get_size()) as i64).wrapping_add(addend) as u64)?;
            }
            _ => {}
        }

        // handleUnresolvedSymbol
        let (_, symbol_value) = self.resolved_symbol(symbol, symbol_index)?;
        let sum = symbol_value.wrapping_add(addend);
        let patch = |mask: i32, value: i64| -> Result<(), RelocFailure> {
            cell.set_i32(reloc_addr, (old_int & !mask) | ((value & i64::from(mask)) as i32))
        };
        match ty {
            t if t == s(S::R_SPARC_HI22) => {
                patch(0x003f_ffff, i64::from(((sum as u64) >> 10) as i32))?;
                applied(4)
            }
            t if t == s(S::R_SPARC_OLO10) => {
                let info = reloc.get_relocation_info();
                let value = i64::from((sum & 0x3ff) as i32).wrapping_add(i64::from(((info << 32) >> 40) as i32));
                patch(0x0000_1fff, value)?;
                applied(4)
            }
            t if t == s(S::R_SPARC_GLOB_DAT) || t == s(S::R_SPARC_64) => {
                cell.put(reloc_addr, 8, sum as u64)?;
                applied(8)
            }
            t if t == s(S::R_SPARC_DISP64) => {
                cell.put(reloc_addr, 8, sum.wrapping_sub(pc) as u64)?;
                applied(8)
            }
            t if t == s(S::R_SPARC_UA64) || t == s(S::R_SPARC_REGISTER) => {
                cell.put(reloc_addr, 8, sum as u64)?;
                applied(8)
            }
            t if t == s(S::R_SPARC_H34) => {
                patch(0x003f_ffff, i64::from(((sum as u64) >> 12) as i32))?;
                applied(4)
            }
            t if t == s(S::R_SPARC_JMP_SLOT) => {
                // this is not the way JMP_SLOT is always done, but it should work in all cases of a large 64-bit address
                let hh = sum >> 42;
                let hl = (sum >> 32) & 0x3ff;
                let lh = (sum & 0xffff_ffff) >> 10;
                let ll = sum & 0x3ff;
                cell.set_i32(reloc_addr, (SPARC_SETHI_G1 | hh) as i32)?;
                cell.set_i32(&reloc_addr.add_wrap(4), (SPARC_SETHI_G5 | lh) as i32)?;
                cell.set_i32(&reloc_addr.add_wrap(8), (SPARC_OR_G1_IMMED_G1 | hl) as i32)?;
                cell.set_i32(&reloc_addr.add_wrap(12), (SPARC_OR_G5_IMMED_G5 | ll) as i32)?;
                cell.set_i32(&reloc_addr.add_wrap(16), SPARC_SLLX_G1_0X20)?;
                cell.set_i32(&reloc_addr.add_wrap(20), SPARC_JMPL_G1_G5)?;
                cell.set_i32(&reloc_addr.add_wrap(24), SPARC_NOP)?;
                applied(8)
            }
            // R_SPARC_PLT64 and the rest: the base SPARC handler (which marks the unhandled ones)
            _ => self.apply_sparc_base_relocation(reloc, ty, reloc_addr, symbol_index, symbol, old_int, symbol_value),
        }
    }

    /// `SPARC_ElfRelocationHandler.relocate` for the types after the unresolved-symbol check (`RELATIVE` and `COPY`
    /// are the 64-bit handler's, which takes them first).
    #[allow(clippy::too_many_arguments)]
    fn apply_sparc_base_relocation(
        &self,
        reloc: &ElfRelocation,
        ty: i32,
        reloc_addr: &Address,
        symbol_index: i32,
        symbol: Option<&ElfSymbol>,
        old_int: i32,
        symbol_value: i64,
    ) -> Result<RelocationResult, RelocFailure> {
        let cell = super::riscv_ppc::Cell { builder: self, big_endian: self.elf.is_big_endian() };
        let addend = reloc.get_addend();
        let pc = reloc_addr.offset() as i64;
        let sum = symbol_value.wrapping_add(addend);
        let rel = sum.wrapping_sub(pc);
        let patch = |mask: i32, value: i64| -> Result<(), RelocFailure> {
            cell.set_i32(reloc_addr, (old_int & !mask) | ((value & i64::from(mask)) as i32))
        };
        let logical = |v: i64, n: u32| ((v as u64) >> n) as i64;
        match ty {
            t if t == s(S::R_SPARC_8) => patch(0x0000_00ff, sum)?,
            t if t == s(S::R_SPARC_16) => patch(0x0000_ffff, sum)?,
            t if t == s(S::R_SPARC_32) || t == s(S::R_SPARC_UA32) => cell.set_i32(reloc_addr, sum as i32)?,
            t if t == s(S::R_SPARC_DISP8) => patch(0x0000_00ff, rel)?,
            t if t == s(S::R_SPARC_DISP16) => patch(0x0000_ffff, rel)?,
            t if t == s(S::R_SPARC_DISP32) => cell.set_i32(reloc_addr, rel as i32)?,
            t if t == s(S::R_SPARC_WDISP30) => patch(0x3fff_ffff, logical(rel, 2))?,
            t if t == s(S::R_SPARC_WDISP22) => patch(0x003f_ffff, logical(rel, 2))?,
            t if t == s(S::R_SPARC_HI22) => patch(0x003f_ffff, logical(sum, 10))?,
            t if t == s(S::R_SPARC_22) => patch(0x003f_ffff, sum)?,
            t if t == s(S::R_SPARC_13) => patch(0x0000_1fff, sum)?,
            t if t == s(S::R_SPARC_LO10) => patch(0x0000_03ff, sum)?,
            t if t == s(S::R_SPARC_PC10) => patch(0x0000_03ff, rel)?,
            t if t == s(S::R_SPARC_PC22) => patch(0x003f_ffff, rel >> 10)?,
            t if t == s(S::R_SPARC_JMP_SLOT) => {
                // 32-bit stub: sethi %hi(addr),%g1 ; jmpl %g1+%lo(addr) ; nop
                cell.set_i32(reloc_addr, (0x0300_0000_i64 | (sum >> 10)) as i32)?;
                cell.set_i32(&reloc_addr.add_wrap(4), (0x81c0_6000_u32 as i64 | (sum & 0x3ff)) as i32)?;
                cell.set_i32(&reloc_addr.add_wrap(8), SPARC_NOP)?;
            }
            t if t == s(S::R_SPARC_GLOB_DAT) => cell.set_i32(reloc_addr, symbol_value as i32)?,
            t if t == s(S::R_SPARC_10) => patch(0x0000_03ff, sum)?,
            t if t == s(S::R_SPARC_11) => patch(0x0000_07ff, sum)?,
            t if t == s(S::R_SPARC_HH22) => patch(0x003f_ffff, sum >> 42)?,
            t if t == s(S::R_SPARC_HM10) => patch(0x0000_03ff, sum >> 32)?,
            t if t == s(S::R_SPARC_LM22) => patch(0x003f_ffff, logical(sum, 10))?,
            t if t == s(S::R_SPARC_PC_HH22) => patch(0x003f_ffff, rel >> 42)?,
            t if t == s(S::R_SPARC_PC_HM10) => patch(0x0000_03ff, rel >> 32)?,
            t if t == s(S::R_SPARC_PC_LM22) => patch(0x003f_ffff, rel >> 10)?,
            t if t == s(S::R_SPARC_WDISP16) => {
                let v = logical(rel, 2);
                let new = ((v & 0xc000) << 6) | (v & 0x3fff);
                cell.set_i32(reloc_addr, (old_int & 0x0030_3fff) | new as i32)?;
            }
            t if t == s(S::R_SPARC_WDISP19) => patch(0x0007_ffff, logical(rel, 2))?,
            t if t == s(S::R_SPARC_7) => patch(0x0000_007f, sum)?,
            t if t == s(S::R_SPARC_5) => patch(0x0000_001f, sum)?,
            t if t == s(S::R_SPARC_6) => patch(0x0000_003f, sum)?,
            t if t == s(S::R_SPARC_HIX22) => patch(0x003f_ffff, (sum ^ -1) >> 10)?,
            t if t == s(S::R_SPARC_LOX10) => patch(0x0000_1fff, (sum & 0x3ff) | 0x1c00)?,
            t if t == s(S::R_SPARC_H44) => patch(0x003f_ffff, sum >> 22)?,
            t if t == s(S::R_SPARC_M44) => patch(0x0000_03ff, sum >> 12)?,
            t if t == s(S::R_SPARC_L44) => patch(0x0000_0fff, sum)?,
            t if t == s(S::R_SPARC_UA16) => patch(0x0000_ffff, sum)?,
            _ => {
                let name = symbol.and_then(|s| s.get_name_as_string()).map(str::to_string);
                self.mark_as_unhandled(reloc_addr, ty, symbol_index, name.as_deref());
                return Ok(RelocationResult::UNSUPPORTED);
            }
        }
        Ok(RelocationResult::new(RelocationStatus::Applied, 4))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_looked_up_by_type_id() {
        assert_eq!(sparc_type_name(7), Some("R_SPARC_WDISP30"));
        assert_eq!(sparc_type_name(18), Some("R_SPARC_WPLT30"));
        assert_eq!(sparc_type_name(32), Some("R_SPARC_64"));
        assert_eq!(sparc_type_name(252), Some("R_SPARC_REV32"));
        assert_eq!(sparc_type_name(100_000), None);
    }

    #[test]
    fn jmp_slot_stub_words_are_the_java_constants() {
        assert_eq!(SPARC_SLLX_G1_0X20 as u32, 0x8328_7020);
        assert_eq!(SPARC_JMPL_G1_G5 as u32, 0x81c0_4005);
        assert_eq!(SPARC_NOP, 0x0100_0000);
    }
}
