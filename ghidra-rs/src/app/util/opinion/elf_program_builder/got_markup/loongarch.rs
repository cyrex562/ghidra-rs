//! `Loongarch_ElfRelocationHandler.relocate` (12.2), as applied by [`ElfProgramBuilder`] to dynamic relocation
//! tables and to the section relocations of a relocatable (`ET_REL`) object.
//!
//! The Java handler applies only the data relocations (`32`, `64`, `RELATIVE`, `IRELATIVE`, `JUMP_SLOT`, the
//! `ADD*`/`SUB*` in-place arithmetic); every instruction-patching type (`B26`, `PCALA_*`, `GOT_PC_*`, `CALL36`,
//! `32_PCREL`, ...) falls to `markAsUnhandled` and reports `UNSUPPORTED`, and the TLS data types report a warning.
//! That is kept as released, including the precedence quirk of the 24-bit `ADD24`/`SUB24` read
//! (`... << 8 + bytes24[0]` shifts by `8 + bytes24[0]`, masked to five bits).

use std::collections::BTreeMap;

use super::riscv_ppc::Cell;
use super::{ElfProgramBuilder, RelocFailure};
use crate::format::elf::elf_load_helper::ElfLoadHelper;
use crate::format::elf::elf_relocation::ElfRelocation;
use crate::format::elf::elf_symbol::ElfSymbol;
use crate::format::elf::relocation::loongarch_elf_relocation_type::LoongarchElfRelocationType as L;
use crate::program::model::address::Address;
use crate::program::model::reloc::{RelocationResult, RelocationStatus};

const fn l(t: L) -> i32 {
    t.type_id_value()
}

/// Every `Loongarch_ElfRelocationType` whose name the bookmark text can show.
const ALL: [L; 117] = [
    L::R_LARCH_NONE, L::R_LARCH_32, L::R_LARCH_64,
    L::R_LARCH_RELATIVE, L::R_LARCH_COPY, L::R_LARCH_JUMP_SLOT,
    L::R_LARCH_TLS_DTPMOD32, L::R_LARCH_TLS_DTPMOD64, L::R_LARCH_TLS_DTPREL32,
    L::R_LARCH_TLS_DTPREL64, L::R_LARCH_TLS_TPREL32, L::R_LARCH_TLS_TPREL64,
    L::R_LARCH_IRELATIVE, L::R_LARCH_TLS_DESC32, L::R_LARCH_TLS_DESC64,
    L::R_LARCH_MARK_LA, L::R_LARCH_MARK_PCREL, L::R_LARCH_SOP_PUSH_PCREL,
    L::R_LARCH_SOP_PUSH_ABSOLUTE, L::R_LARCH_SOP_PUSH_DUP, L::R_LARCH_SOP_PUSH_GPREL,
    L::R_LARCH_SOP_PUSH_TLS_TPREL, L::R_LARCH_SOP_PUSH_TLS_GOT, L::R_LARCH_SOP_PUSH_TLS_GD,
    L::R_LARCH_SOP_PUSH_PLT_PCREL, L::R_LARCH_SOP_ASSERT, L::R_LARCH_SOP_NOT,
    L::R_LARCH_SOP_SUB, L::R_LARCH_SOP_SL, L::R_LARCH_SOP_SR,
    L::R_LARCH_SOP_ADD, L::R_LARCH_SOP_AND, L::R_LARCH_SOP_IF_ELSE,
    L::R_LARCH_SOP_POP_32_S_10_5, L::R_LARCH_SOP_POP_32_U_10_12, L::R_LARCH_SOP_POP_32_S_10_12,
    L::R_LARCH_SOP_POP_32_S_10_16, L::R_LARCH_SOP_POP_32_S_10_16_S2, L::R_LARCH_SOP_POP_32_S_5_20,
    L::R_LARCH_SOP_POP_32_S_0_5_10_16_S2, L::R_LARCH_SOP_POP_32_S_0_10_10_16_S2, L::R_LARCH_SOP_POP_32_U,
    L::R_LARCH_ADD8, L::R_LARCH_ADD16, L::R_LARCH_ADD24,
    L::R_LARCH_ADD32, L::R_LARCH_ADD64, L::R_LARCH_SUB8,
    L::R_LARCH_SUB16, L::R_LARCH_SUB24, L::R_LARCH_SUB32,
    L::R_LARCH_SUB64, L::R_LARCH_GNU_VTINHERIT, L::R_LARCH_GNU_VTENTRY,
    L::R_LARCH_B16, L::R_LARCH_B21, L::R_LARCH_B26,
    L::R_LARCH_ABS_HI20, L::R_LARCH_ABS_LO12, L::R_LARCH_ABS64_LO20,
    L::R_LARCH_ABS64_HI12, L::R_LARCH_PCALA_HI20, L::R_LARCH_PCALA_LO12,
    L::R_LARCH_PCALA64_LO20, L::R_LARCH_PCALA64_HI12, L::R_LARCH_GOT_PC_HI20,
    L::R_LARCH_GOT_PC_LO12, L::R_LARCH_GOT64_PC_LO20, L::R_LARCH_GOT64_PC_HI12,
    L::R_LARCH_GOT_HI20, L::R_LARCH_GOT_LO12, L::R_LARCH_GOT64_LO20,
    L::R_LARCH_GOT64_HI12, L::R_LARCH_TLS_LE_HI20, L::R_LARCH_TLS_LE_LO12,
    L::R_LARCH_TLS_LE64_LO20, L::R_LARCH_TLS_LE64_HI12, L::R_LARCH_TLS_IE_PC_HI20,
    L::R_LARCH_TLS_IE_PC_LO12, L::R_LARCH_TLS_IE64_PC_LO20, L::R_LARCH_TLS_IE64_PC_HI12,
    L::R_LARCH_TLS_IE_HI20, L::R_LARCH_TLS_IE_LO12, L::R_LARCH_TLS_IE64_LO20,
    L::R_LARCH_TLS_IE64_HI12, L::R_LARCH_TLS_LD_PC_HI20, L::R_LARCH_TLS_LD_HI20,
    L::R_LARCH_TLS_GD_PC_HI20, L::R_LARCH_TLS_GD_HI20, L::R_LARCH_32_PCREL,
    L::R_LARCH_RELAX, L::R_LARCH_DELETE, L::R_LARCH_ALIGN,
    L::R_LARCH_PCREL20_S2, L::R_LARCH_CFA, L::R_LARCH_ADD6,
    L::R_LARCH_SUB6, L::R_LARCH_ADD_ULEB128, L::R_LARCH_SUB_ULEB128,
    L::R_LARCH_64_PCREL, L::R_LARCH_CALL32, L::R_LARCH_TLS_DESC_PC_HI20,
    L::R_LARCH_TLS_DESC_PC_LO12, L::R_LARCH_TLS_DESC64_PC_LO20, L::R_LARCH_TLS_DESC64_PC_HI12,
    L::R_LARCH_TLS_DESC_HI20, L::R_LARCH_TLS_DESC_LO12, L::R_LARCH_TLS_DESC64_LO20,
    L::R_LARCH_TLS_DESC64_HI12, L::R_LARCH_TLS_DESC_LD, L::R_LARCH_TLS_DESC_CALL,
    L::R_LARCH_TLS_TLS_LE_HI20_R, L::R_LARCH_TLS_TLS_LE_ADD_R, L::R_LARCH_TLS_TLS_LE_LO12_R,
    L::R_LARCH_TLS_TLS_LD_PCREL20_S2, L::R_LARCH_TLS_TLS_GD_PCREL20_S2, L::R_LARCH_TLS_TLS_DESC_PCREL20_S2,
];

/// The `Loongarch_ElfRelocationType` name for a type id (the bookmark text), or `None` for an unknown id.
pub(super) fn loongarch_type_name(ty: i32) -> Option<&'static str> {
    ALL.iter().find(|t| t.type_id_value() == ty).map(|t| t.name_str())
}

/// The three bytes at `addr` as Java's `(bytes24[2] << 8) + bytes24[1]) << 8 + bytes24[0]` evaluates them.
fn read24(bytes: [u8; 3]) -> i32 {
    let (b0, b1, b2) = (i32::from(bytes[0] as i8), i32::from(bytes[1] as i8), i32::from(bytes[2] as i8));
    ((b2 << 8).wrapping_add(b1)).wrapping_shl((8 + b0) as u32)
}

impl<'a> ElfProgramBuilder<'a> {
    /// `Loongarch_ElfRelocationHandler.relocate`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_loongarch_relocation(
        &self,
        reloc: &ElfRelocation,
        ty: i32,
        reloc_addr: &Address,
        symbol_index: i32,
        symbol: Option<&ElfSymbol>,
        _unhandled: &mut BTreeMap<i32, usize>,
    ) -> Result<RelocationResult, RelocFailure> {
        let symbol_name = symbol.and_then(|s| s.get_name_as_string()).unwrap_or_default().to_string();
        let cell = Cell { builder: self, big_endian: self.elf.is_big_endian() };
        let is32 = self.elf.is32_bit();
        let applied = |len: i32| Ok(RelocationResult::new(RelocationStatus::Applied, len));
        let addend = if reloc.has_addend() {
            reloc.get_addend()
        } else if is32 {
            i64::from(cell.get_i32(reloc_addr)?)
        } else {
            cell.get(reloc_addr, 8)? as i64
        };
        let base = self.get_image_base_word_adjustment_offset();

        // Relocations that need neither symbolAddr nor symbolValue
        match ty {
            t if t == l(L::R_LARCH_RELATIVE) || t == l(L::R_LARCH_IRELATIVE) => {
                // Runtime fixup for load-address *(void **) PC = B + A
                if is32 {
                    cell.set_i32(reloc_addr, base.wrapping_add(addend) as i32)?;
                    return applied(4);
                }
                cell.put(reloc_addr, 8, base.wrapping_add(addend) as u64)?;
                return applied(8);
            }
            t if t == l(L::R_LARCH_COPY) => {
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
            _ => {}
        }

        // handleUnresolvedSymbol
        let (symbol_addr, symbol_value) = self.resolved_symbol(symbol, symbol_index)?;
        let mut byte_length = 4;
        match ty {
            t if t == l(L::R_LARCH_32) => {
                // Runtime address resolving *(int32_t *) PC = RtAddr + A
                cell.set_i32(reloc_addr, symbol_value.wrapping_add(addend) as i32)?;
                if symbol_index != 0 && addend != 0 && !symbol.is_some_and(|s| s.is_section()) {
                    self.warn_external_offset_relocation(reloc_addr, symbol_addr.as_ref(), &symbol_name, addend);
                    if is32 {
                        self.apply_component_offset_pointer(reloc_addr, addend);
                    }
                }
            }
            t if t == l(L::R_LARCH_64) => {
                // Runtime address resolving *(int64_t *) PC = RtAddr + A
                cell.put(reloc_addr, 8, symbol_value.wrapping_add(addend) as u64)?;
                byte_length = 8;
                if symbol_index != 0 && addend != 0 && !symbol.is_some_and(|s| s.is_section()) {
                    self.warn_external_offset_relocation(reloc_addr, symbol_addr.as_ref(), &symbol_name, addend);
                    if !is32 {
                        self.apply_component_offset_pointer(reloc_addr, addend);
                    }
                }
            }
            t if t == l(L::R_LARCH_JUMP_SLOT) => {
                // Runtime PLT supporting (implementation-defined)
                if is32 {
                    cell.set_i32(reloc_addr, symbol_value as i32)?;
                } else {
                    cell.put(reloc_addr, 8, symbol_value as u64)?;
                    byte_length = 8;
                }
            }
            t if t == l(L::R_LARCH_TLS_DTPMOD32)
                || t == l(L::R_LARCH_TLS_DTPMOD64)
                || t == l(L::R_LARCH_TLS_DTPREL32)
                || t == l(L::R_LARCH_TLS_DTPREL64)
                || t == l(L::R_LARCH_TLS_TPREL32)
                || t == l(L::R_LARCH_TLS_TPREL64) =>
            {
                self.mark_as_warning(reloc_addr, ty, symbol_index, &symbol_name, "Thread Local Symbol relocation not supported");
                return Ok(RelocationResult::UNSUPPORTED);
            }
            t if t == l(L::R_LARCH_ADD8) || t == l(L::R_LARCH_SUB8) => {
                let delta = (symbol_value as u8).wrapping_add(addend as u8);
                let old = cell.get(reloc_addr, 1)? as u8;
                let value = if t == l(L::R_LARCH_ADD8) { old.wrapping_add(delta) } else { old.wrapping_sub(delta) };
                cell.put(reloc_addr, 1, u64::from(value))?;
                byte_length = 1;
            }
            t if t == l(L::R_LARCH_ADD16) || t == l(L::R_LARCH_SUB16) => {
                let delta = (symbol_value as u16).wrapping_add(addend as u16);
                let old = cell.get(reloc_addr, 2)? as u16;
                let value = if t == l(L::R_LARCH_ADD16) { old.wrapping_add(delta) } else { old.wrapping_sub(delta) };
                cell.put(reloc_addr, 2, u64::from(value))?;
                byte_length = 2;
            }
            t if t == l(L::R_LARCH_ADD24) || t == l(L::R_LARCH_SUB24) => {
                let old = cell.get(reloc_addr, 3)? as u32;
                // the bytes in memory order, as Memory.getBytes returns them
                let bytes = if self.elf.is_big_endian() {
                    [(old >> 16) as u8, (old >> 8) as u8, old as u8]
                } else {
                    [old as u8, (old >> 8) as u8, (old >> 16) as u8]
                };
                let delta = (symbol_value as i32).wrapping_add(addend as i32);
                let current = read24(bytes);
                let value = if t == l(L::R_LARCH_ADD24) { current.wrapping_add(delta) } else { current.wrapping_sub(delta) };
                let out = [value as u8, (value >> 8) as u8, (value >> 16) as u8];
                let mut memory = self.program.get_memory_mut().ok_or("program has no memory")?;
                memory.set_bytes(reloc_addr, &out).map_err(|e| RelocFailure::Memory(e.to_string()))?;
                byte_length = 3;
            }
            t if t == l(L::R_LARCH_ADD32) || t == l(L::R_LARCH_SUB32) => {
                let delta = (symbol_value as i32).wrapping_add(addend as i32);
                let old = cell.get_i32(reloc_addr)?;
                let value = if t == l(L::R_LARCH_ADD32) { old.wrapping_add(delta) } else { old.wrapping_sub(delta) };
                cell.set_i32(reloc_addr, value)?;
            }
            t if t == l(L::R_LARCH_ADD64) || t == l(L::R_LARCH_SUB64) => {
                let delta = symbol_value.wrapping_add(addend) as u64;
                let old = cell.get(reloc_addr, 8)?;
                let value = if t == l(L::R_LARCH_ADD64) { old.wrapping_add(delta) } else { old.wrapping_sub(delta) };
                cell.put(reloc_addr, 8, value)?;
                byte_length = 8;
            }
            _ => {
                // the instruction-patching types, ALIGN, RELAX, DELETE, the TLS GOT/LE/IE/GD/LD forms, CFA, ...
                self.mark_as_unhandled(reloc_addr, ty, symbol_index, Some(&symbol_name));
                return Ok(RelocationResult::UNSUPPORTED);
            }
        }
        applied(byte_length)
    }

    /// `ElfRelocationHandler.getRelrRelocationType` for LoongArch.
    pub(super) fn loongarch_relr_type() -> i32 {
        l(L::R_LARCH_RELATIVE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_looked_up_by_type_id() {
        assert_eq!(loongarch_type_name(1), Some("R_LARCH_32"));
        assert_eq!(loongarch_type_name(110), Some("R_LARCH_CALL32"));
        assert_eq!(loongarch_type_name(99), Some("R_LARCH_32_PCREL"));
        assert_eq!(loongarch_type_name(9999), None);
    }

    #[test]
    fn the_24_bit_read_keeps_javas_shift_precedence() {
        // (b2 << 8) + b1 = 0x0201, shifted by 8 + b0: b0 = 0 gives 8 -> 0x020100
        assert_eq!(read24([0, 1, 2]), 0x02_0100);
        // b0 = 0x18 (24): shift by 32, masked to 0 -> unshifted
        assert_eq!(read24([0x18, 1, 2]), 0x0201);
        // a negative byte 0xf8 (-8) shifts by 0
        assert_eq!(read24([0xf8, 1, 2]), 0x0201);
    }
}
