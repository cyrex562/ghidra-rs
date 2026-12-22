//! `RISCV_ElfRelocationHandler` (with `RISCV_ElfRelocationContext.getHi20Relocation`) and
//! `PowerPC_ElfRelocationHandler` (32-bit), as applied by [`ElfProgramBuilder`] to dynamic
//! relocation tables and to the section relocations of a relocatable (`ET_REL`) object.
//!
//! Both handlers patch instruction words in place, so the bytes already in memory (the section's
//! file contents) are read first; the value written, the byte length reported to the relocation
//! table and the quirks of the Java source (for example RISC-V `R_RISCV_32_PCREL` and `SET16`
//! writing a zero because Java stores the unset `value8`) are kept as the 12.2 release has them.
//!
//! `R_PPC_EMB_SDA21` needs the context's `_SDA_BASE_`/`_SDA2_BASE_` establishment
//! (`PowerPC_ElfRelocationContext`: an existing label, else one created over the `.sdata`/`.sbss`
//! (`.sdata2`/`.sbss2`) blocks, and `r13`/`r2` context over every execute block), which
//! [`PpcSdaState`] and the `ppc_sda_base` methods keep.

use std::collections::BTreeMap;

use super::{RelocFailure, ElfProgramBuilder};
use crate::format::elf::elf_load_helper::ElfLoadHelper;
use crate::format::elf::elf_relocation::ElfRelocation;
use crate::format::elf::elf_relocation_table::ElfRelocationTable;
use crate::format::elf::elf_symbol::ElfSymbol;
use crate::format::elf::relocation::power_pc_elf_relocation_type::PowerPcElfRelocationType as P;
use crate::format::elf::relocation::riscv_elf_relocation_type::RiscvElfRelocationType as R;
use crate::program::model::address::Address;
use crate::program::model::mem::memory_block::EXTERNAL_BLOCK_NAME;
use crate::program::model::symbol::source_type::SourceType;
use crate::program::model::reloc::{RelocationResult, RelocationStatus};

const fn r(t: R) -> i32 {
    t.type_id_value()
}
const fn p(t: P) -> i32 {
    t.type_id_value()
}

/// `PowerPC_ElfExtension.DT_PPC_GOT` (`DT_LOPROC`): presence marks the old PowerPC ABI.
const DT_PPC_GOT: i64 = 0x7000_0000;

// Masks for manipulating Power PC relocation targets
const PPC_LOW24: i32 = 0x03FF_FFFC;
const PPC_LOW14: i32 = 0x0020_FFFC;

/// The `RISCV_ElfRelocationType` names this module handles, for the bookmark text.
pub(super) fn riscv_type_name(ty: i32) -> Option<&'static str> {
    ALL_RISCV.iter().find(|t| t.type_id_value() == ty).map(|t| t.name_str())
}

/// The `PowerPC_ElfRelocationType` names this module handles, for the bookmark text.
pub(super) fn ppc_type_name(ty: i32) -> Option<&'static str> {
    ALL_PPC.iter().find(|t| t.type_id_value() == ty).map(|t| t.name_str())
}

const ALL_RISCV: [R; 53] = [
    R::R_RISCV_32, R::R_RISCV_64, R::R_RISCV_RELATIVE, R::R_RISCV_COPY, R::R_RISCV_JUMP_SLOT, R::R_RISCV_BRANCH,
    R::R_RISCV_JAL, R::R_RISCV_CALL, R::R_RISCV_CALL_PLT, R::R_RISCV_GOT_HI20, R::R_RISCV_PCREL_HI20,
    R::R_RISCV_PCREL_LO12_I, R::R_RISCV_PCREL_LO12_S, R::R_RISCV_HI20, R::R_RISCV_LO12_I, R::R_RISCV_LO12_S,
    R::R_RISCV_ADD8, R::R_RISCV_ADD16, R::R_RISCV_ADD32, R::R_RISCV_ADD64, R::R_RISCV_SUB8, R::R_RISCV_SUB16,
    R::R_RISCV_SUB32, R::R_RISCV_SUB64, R::R_RISCV_ALIGN, R::R_RISCV_RVC_BRANCH, R::R_RISCV_RVC_JUMP,
    R::R_RISCV_RELAX, R::R_RISCV_SUB6, R::R_RISCV_SET6, R::R_RISCV_SET8, R::R_RISCV_SET16, R::R_RISCV_SET32,
    R::R_RISCV_32_PCREL, R::R_RISCV_NONE, R::R_RISCV_TLS_DTPMOD32, R::R_RISCV_TLS_DTPMOD64, R::R_RISCV_TLS_DTPREL32,
    R::R_RISCV_TLS_DTPREL64, R::R_RISCV_TLS_TPREL32, R::R_RISCV_TLS_TPREL64, R::R_RISCV_TLS_GOT_HI20,
    R::R_RISCV_TLS_GD_HI20, R::R_RISCV_TPREL_HI20, R::R_RISCV_TPREL_LO12_I, R::R_RISCV_TPREL_LO12_S,
    R::R_RISCV_TPREL_ADD, R::R_RISCV_GNU_VTINHERIT, R::R_RISCV_GNU_VTENTRY, R::R_RISCV_RVC_LUI,
    R::R_RISCV_GPREL_I, R::R_RISCV_GPREL_S, R::R_RISCV_IRELATIVE,
];

const ALL_PPC: [P; 25] = [
    P::R_PPC_ADDR32, P::R_PPC_ADDR24, P::R_PPC_ADDR16, P::R_PPC_ADDR16_LO, P::R_PPC_ADDR16_HI, P::R_PPC_ADDR16_HA,
    P::R_PPC_ADDR14, P::R_PPC_ADDR14_BRTAKEN, P::R_PPC_ADDR14_BRNTAKEN, P::R_PPC_REL24, P::R_PPC_REL14,
    P::R_PPC_REL14_BRTAKEN, P::R_PPC_REL14_BRNTAKEN, P::R_PPC_COPY, P::R_PPC_GLOB_DAT, P::R_PPC_JMP_SLOT,
    P::R_PPC_RELATIVE, P::R_PPC_UADDR32, P::R_PPC_UADDR16, P::R_PPC_REL32, P::R_PPC_EMB_SDA21, P::R_PPC_NONE,
    P::R_PPC_GOT16, P::R_PPC_PLTREL24, P::R_PPC_LOCAL24PC,
];

/// `PowerPC_ElfRelocationContext.sdaBase` / `sda2Base`: each is unset until first asked for, then the
/// base offset, or -1 when it could not be established (and is not tried again).
#[derive(Default)]
pub(crate) struct PpcSdaState {
    sda: Option<i32>,
    sda2: Option<i32>,
}

/// `getBitField`.
fn bit_field(val: i32, shift_right: u32, bit_size: u32) -> i32 {
    (val >> shift_right) & ((1i32 << bit_size) - 1)
}

/// `encodeSBTypeImm`.
fn encode_sb_type_imm(val: i32) -> i32 {
    (bit_field(val, 1, 4) << 8) | (bit_field(val, 5, 6) << 25) | (bit_field(val, 11, 1) << 7) | (bit_field(val, 12, 1) << 31)
}

/// `encodeUJTypeImm`.
fn encode_uj_type_imm(val: i32) -> i32 {
    (bit_field(val, 1, 10) << 21) | (bit_field(val, 11, 1) << 20) | (bit_field(val, 12, 8) << 12) | (bit_field(val, 20, 1) << 31)
}

/// `encodeCBTypeImm`.
fn encode_cb_type_imm(val: i32) -> i32 {
    (bit_field(val, 1, 2) << 3)
        | (bit_field(val, 3, 2) << 10)
        | (bit_field(val, 5, 1) << 2)
        | (bit_field(val, 6, 2) << 5)
        | (bit_field(val, 8, 1) << 12)
}

/// `encodeCJTypeImm`.
fn encode_cj_type_imm(val: i32) -> i32 {
    (bit_field(val, 1, 3) << 3)
        | (bit_field(val, 4, 1) << 11)
        | (bit_field(val, 5, 1) << 2)
        | (bit_field(val, 6, 1) << 7)
        | (bit_field(val, 7, 1) << 6)
        | (bit_field(val, 8, 2) << 9)
        | (bit_field(val, 10, 1) << 8)
        | (bit_field(val, 11, 1) << 12)
}

/// `RISCV_ElfRelocationHandler.getHi20`: the adjusted high 20 bits of a 32-bit target (the low 12
/// bits are added sign-extended by a later instruction).
fn get_hi20(target: i32) -> i32 {
    let mut target_h = target & 0xffff_f000u32 as i32;
    if target & 0x800 == 0x800 {
        target_h = target_h.wrapping_add(0x1000);
    }
    target_h
}

/// `RISCV_ElfRelocationHandler.getLo12`.
fn get_lo12(target: i32) -> i32 {
    target & 0xfff
}

/// Java's `Arrays.binarySearch(relocations, key, OffsetComparator)`: the same probe sequence over
/// the (nominally offset-sorted) relocations, with unsigned offset comparison.
fn binary_search_offset(relocations: &[ElfRelocation], key: i64) -> Option<usize> {
    let mut low: i64 = 0;
    let mut high: i64 = relocations.len() as i64 - 1;
    while low <= high {
        let mid = ((low + high) as u64 >> 1) as i64;
        let rel_offset = relocations[mid as usize].get_offset();
        match (rel_offset as u64).cmp(&(key as u64)) {
            std::cmp::Ordering::Less => low = mid + 1,
            std::cmp::Ordering::Greater => high = mid - 1,
            std::cmp::Ordering::Equal => return Some(mid as usize),
        }
    }
    None
}

/// `RISCV_ElfRelocationContext.getHi20Relocation`: the `PCREL_HI20`/`GOT_HI20` relocation whose
/// offset equals the value of `hi20_symbol`.
fn get_hi20_relocation(table: &ElfRelocationTable, hi20_symbol: &ElfSymbol) -> Option<ElfRelocation> {
    let sym_value = hi20_symbol.get_value() as i64;
    let relocations = table.get_relocations();
    let mut index = binary_search_offset(relocations, sym_value)?;
    // back-up in the event there is more than one matching relocation offset
    while index > 0 && relocations[index - 1].get_offset() == sym_value {
        index -= 1;
    }
    while index < relocations.len() && relocations[index].get_offset() == sym_value {
        let type_id = relocations[index].get_type();
        if type_id == r(R::R_RISCV_PCREL_HI20) || type_id == r(R::R_RISCV_GOT_HI20) {
            return Some(relocations[index].clone());
        }
        index += 1;
    }
    None
}

/// Bytes of memory at the relocation, read and written in the image's byte order.
pub(super) struct Cell<'a> {
    pub(super) builder: &'a ElfProgramBuilder<'a>,
    pub(super) big_endian: bool,
}

impl Cell<'_> {
    pub(super) fn get(&self, addr: &Address, len: usize) -> Result<u64, RelocFailure> {
        let memory = self.builder.program.get_memory().ok_or("program has no memory")?;
        let mut bytes = [0u8; 8];
        if memory.get_bytes(addr, &mut bytes[..len]) != len {
            return Err(format!("Unable to read bytes at {addr}").into());
        }
        let mut value = 0u64;
        for i in 0..len {
            let byte = if self.big_endian { bytes[i] } else { bytes[len - 1 - i] };
            value = (value << 8) | u64::from(byte);
        }
        Ok(value)
    }

    pub(super) fn put(&self, addr: &Address, len: usize, value: u64) -> Result<(), RelocFailure> {
        let mut bytes = Vec::with_capacity(len);
        for i in 0..len {
            let shift = if self.big_endian { (len - 1 - i) * 8 } else { i * 8 };
            bytes.push((value >> shift) as u8);
        }
        let mut memory = self.builder.program.get_memory_mut().ok_or("program has no memory")?;
        memory.set_bytes(addr, &bytes).map_err(|e| RelocFailure::Memory(e.to_string()))
    }

    pub(super) fn get_i32(&self, addr: &Address) -> Result<i32, RelocFailure> {
        self.get(addr, 4).map(|v| v as u32 as i32)
    }

    pub(super) fn set_i32(&self, addr: &Address, value: i32) -> Result<(), RelocFailure> {
        self.put(addr, 4, u64::from(value as u32))
    }
}

impl<'a> ElfProgramBuilder<'a> {
    /// The symbol value Java passes to `relocate` (`ElfRelocationContext.getSymbolValue`): the
    /// addressable word offset of the symbol's program address, or an error (`handleUnresolvedSymbol`)
    /// when a relocation names a symbol the loader did not place. Symbol index 0 is the null symbol.
    pub(super) fn resolved_symbol(&self, symbol: Option<&ElfSymbol>, symbol_index: i32) -> Result<(Option<Address>, i64), RelocFailure> {
        match symbol {
            _ if symbol_index == 0 => Ok((None, 0)),
            Some(symbol) => {
                let address = self.get_elf_symbol_address(symbol).ok_or(RelocFailure::Unresolved)?;
                let value = address.addressable_word_offset();
                Ok((Some(address), value))
            }
            None => Err(RelocFailure::Unresolved),
        }
    }

    /// `RISCV_ElfRelocationHandler.getSymbolValueIndirect`: the 32-bit offset of the `HI20`
    /// relocation that the `PCREL_LO12` relocation's symbol points at, or 0 when there is none.
    fn riscv_symbol_value_indirect(&self, table: &ElfRelocationTable, hi20_symbol: Option<&ElfSymbol>, reloc_addr_offset_adj: i64) -> i32 {
        let Some(hi20_symbol) = hi20_symbol else { return 0 };
        let Some(hi20_reloc) = get_hi20_relocation(table, hi20_symbol) else { return 0 };
        let sym = table.get_associated_symbol_table().and_then(|t| t.get_symbol(hi20_reloc.get_symbol_index()));
        let sym_offset = sym.and_then(|s| self.get_elf_symbol_address(s)).map_or(0, |a| a.addressable_word_offset());
        // must apply HI20 addend to symbol offset
        let target_offset = sym_offset.wrapping_add(hi20_reloc.get_addend());
        // must adjust to account for image-base
        let hi20_reloc_offset = hi20_reloc.get_offset().wrapping_add(reloc_addr_offset_adj);
        target_offset.wrapping_sub(hi20_reloc_offset) as i32
    }

    /// `RISCV_ElfRelocationHandler.relocate` (12.2). Java only supports `Elf_Rela` tables.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_riscv_relocation(
        &self,
        table: &ElfRelocationTable,
        reloc: &ElfRelocation,
        ty: i32,
        reloc_addr: &Address,
        symbol_index: i32,
        symbol: Option<&ElfSymbol>,
        _unhandled: &mut BTreeMap<i32, usize>,
    ) -> Result<RelocationResult, RelocFailure> {
        if !reloc.has_addend() {
            // implementation only supports Elf_Rela relocations for RISCV
            return Ok(RelocationResult::UNSUPPORTED);
        }
        let symbol_name = symbol.and_then(|s| s.get_name_as_string()).unwrap_or_default().to_string();
        let cell = Cell { builder: self, big_endian: self.elf.is_big_endian() };
        let is32 = self.elf.is32_bit();
        let addend = reloc.get_addend();
        let offset = reloc_addr.offset() as i64;
        let applied = |len: i32| Ok(RelocationResult::new(RelocationStatus::Applied, len));

        // Relocations that do not require the symbol's address
        match ty {
            t if t == r(R::R_RISCV_RELATIVE) => {
                // Runtime relocation word32,64 = B + A
                let base = self.get_image_base_word_adjustment_offset();
                if is32 {
                    cell.set_i32(reloc_addr, base.wrapping_add(addend) as i32)?;
                    return applied(4);
                }
                cell.put(reloc_addr, 8, base.wrapping_add(addend) as u64)?;
                return applied(8);
            }
            t if t == r(R::R_RISCV_PCREL_LO12_S) || t == r(R::R_RISCV_PCREL_LO12_I) => {
                // PC-relative reference %pcrel_lo(symbol), relative to the cited pc_rel_hi20
                let target = self.riscv_symbol_value_indirect(table, symbol, offset.wrapping_sub(reloc.get_offset()));
                if target == 0 {
                    self.mark_as_error(reloc_addr, ty, symbol_index, Some(&symbol_name), "Failed to locate HI20 relocation");
                    return Ok(RelocationResult::FAILURE);
                }
                let old = cell.get_i32(reloc_addr)?;
                let value = if t == r(R::R_RISCV_PCREL_LO12_S) {
                    // S-type immediates split the 12 bit value into separate 7 bit and 5 bit fields.
                    ((target & 0x7f) << 25) | (target & 0xf80) | (old & 0x01ff_f07f)
                } else {
                    ((target & 0xfff) << 20) | (old & 0xfffff)
                };
                cell.set_i32(reloc_addr, value)?;
                return applied(4);
            }
            t if t == r(R::R_RISCV_COPY) => {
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
        let sa = symbol_value.wrapping_add(addend); // S + A
        let mut byte_length = 4;
        match ty {
            t if t == r(R::R_RISCV_32) => {
                // Runtime relocation word32 = S + A
                cell.set_i32(reloc_addr, sa as i32)?;
                if symbol_index != 0 && addend != 0 && !symbol.is_some_and(|s| s.is_section()) {
                    self.warn_external_offset_relocation(reloc_addr, symbol_addr.as_ref(), &symbol_name, addend);
                    if is32 {
                        self.apply_component_offset_pointer(reloc_addr, addend);
                    }
                }
            }
            t if t == r(R::R_RISCV_64) => {
                // Runtime relocation word64 = S + A
                cell.put(reloc_addr, 8, sa as u64)?;
                byte_length = 8;
                if symbol_index != 0 && addend != 0 && !symbol.is_some_and(|s| s.is_section()) {
                    self.warn_external_offset_relocation(reloc_addr, symbol_addr.as_ref(), &symbol_name, addend);
                    if !is32 {
                        self.apply_component_offset_pointer(reloc_addr, addend);
                    }
                }
            }
            t if t == r(R::R_RISCV_JUMP_SLOT) => {
                // Runtime relocation word32,64 = S ;handled by PLT unless LD_BIND_NOW
                if is32 {
                    cell.set_i32(reloc_addr, symbol_value as i32)?;
                } else {
                    cell.put(reloc_addr, 8, symbol_value as u64)?;
                    byte_length = 8;
                }
            }
            t if t == r(R::R_RISCV_BRANCH) => {
                // PC-relative branch (SB-Type)
                let target = sa.wrapping_sub(offset) as i32;
                let value = encode_sb_type_imm(target) | (cell.get_i32(reloc_addr)? & !encode_sb_type_imm(-1));
                cell.set_i32(reloc_addr, value)?;
            }
            t if t == r(R::R_RISCV_JAL) => {
                // PC-relative jump (UJ-Type)
                let target = sa.wrapping_sub(offset) as i32;
                let value = encode_uj_type_imm(target) | (cell.get_i32(reloc_addr)? & !encode_uj_type_imm(-1));
                cell.set_i32(reloc_addr, value)?;
            }
            t if t == r(R::R_RISCV_CALL) || t == r(R::R_RISCV_CALL_PLT) => {
                // PC-relative call MACRO call,tail (auipc+jalr pair)
                let target = sa.wrapping_sub(offset) as i32;
                let first = get_hi20(target) | (cell.get_i32(reloc_addr)? & 0xfff);
                cell.set_i32(reloc_addr, first)?;
                let second_addr = reloc_addr.add_wrap(4);
                let second = (get_lo12(target) << 20) | (cell.get_i32(&second_addr)? & 0xfffff);
                cell.set_i32(&second_addr, second)?;
                byte_length = 8;
            }
            t if t == r(R::R_RISCV_GOT_HI20) || t == r(R::R_RISCV_PCREL_HI20) => {
                // PC-relative GOT reference / PC-relative, not tested on 32 bit objects
                let target = sa.wrapping_sub(offset) as i32;
                let value = get_hi20(target) | (cell.get_i32(reloc_addr)? & 0xfff);
                cell.set_i32(reloc_addr, value)?;
            }
            t if t == r(R::R_RISCV_HI20) => {
                // Absolute address %hi(symbol) (U-Type)
                let value = (sa.wrapping_add(0x800) & 0xffff_f000) as i32 | (cell.get_i32(reloc_addr)? & 0xfff);
                cell.set_i32(reloc_addr, value)?;
            }
            t if t == r(R::R_RISCV_LO12_I) => {
                // Absolute address %lo(symbol) (I-Type)
                let value = (((sa & 0xfff) as i32) << 20) | (cell.get_i32(reloc_addr)? & 0xfffff);
                cell.set_i32(reloc_addr, value)?;
            }
            t if t == r(R::R_RISCV_LO12_S) => {
                // Absolute address %lo(symbol) (S-Type)
                let low = (sa & 0xfff) as i32;
                let value = ((low & 0x1f) << 7) | ((low & 0xfe0) << 20) | (cell.get_i32(reloc_addr)? & 0x01ff_f07f);
                cell.set_i32(reloc_addr, value)?;
            }
            t if t == r(R::R_RISCV_ADD8) => {
                let value = (cell.get(reloc_addr, 1)? as u8).wrapping_add(sa as u8);
                cell.put(reloc_addr, 1, u64::from(value))?;
                byte_length = 1;
            }
            t if t == r(R::R_RISCV_ADD16) => {
                let value = (cell.get(reloc_addr, 2)? as u16).wrapping_add(sa as u16);
                cell.put(reloc_addr, 2, u64::from(value))?;
                byte_length = 2;
            }
            t if t == r(R::R_RISCV_ADD32) => {
                let value = cell.get_i32(reloc_addr)?.wrapping_add(sa as i32);
                cell.set_i32(reloc_addr, value)?;
            }
            t if t == r(R::R_RISCV_ADD64) => {
                let value = cell.get(reloc_addr, 8)?.wrapping_add(sa as u64);
                cell.put(reloc_addr, 8, value)?;
                byte_length = 8;
            }
            t if t == r(R::R_RISCV_SUB8) => {
                let value = (cell.get(reloc_addr, 1)? as u8).wrapping_sub(sa as u8);
                cell.put(reloc_addr, 1, u64::from(value))?;
                byte_length = 1;
            }
            t if t == r(R::R_RISCV_SUB16) => {
                let value = (cell.get(reloc_addr, 2)? as u16).wrapping_sub(sa as u16);
                cell.put(reloc_addr, 2, u64::from(value))?;
                byte_length = 2;
            }
            t if t == r(R::R_RISCV_SUB32) => {
                let value = cell.get_i32(reloc_addr)?.wrapping_sub(sa as i32);
                cell.set_i32(reloc_addr, value)?;
            }
            t if t == r(R::R_RISCV_SUB64) => {
                let value = cell.get(reloc_addr, 8)?.wrapping_sub(sa as u64);
                cell.put(reloc_addr, 8, value)?;
                byte_length = 8;
            }
            t if t == r(R::R_RISCV_RVC_BRANCH) => {
                // PC-relative branch offset (CB-Type)
                let target = sa.wrapping_sub(offset) as i16 as i32;
                let old = cell.get(reloc_addr, 2)? as u16 as i16 as i32;
                let value = encode_cb_type_imm(target) | (old & !encode_cb_type_imm(-1));
                cell.put(reloc_addr, 2, u64::from(value as u16))?;
                byte_length = 2;
            }
            t if t == r(R::R_RISCV_RVC_JUMP) => {
                // PC-relative jump offset (CJ-Type)
                let target = sa.wrapping_sub(offset) as i16 as i32;
                let old = cell.get(reloc_addr, 2)? as u16 as i16 as i32;
                let value = encode_cj_type_imm(target) | (old & !encode_cj_type_imm(-1));
                cell.put(reloc_addr, 2, u64::from(value as u16))?;
                byte_length = 2;
            }
            t if t == r(R::R_RISCV_RELAX) => {
                // Instruction pair can be relaxed by the linker/loader- ignore
                return Ok(RelocationResult::SKIPPED);
            }
            t if t == r(R::R_RISCV_SUB6) => {
                let loc8 = cell.get(reloc_addr, 1)? as u8 as i8 as i32;
                let value = sa as u8 as i8 as i32;
                let out = (loc8 & 0xc0) | (((loc8 & 0x3f) - value) & 0x3f);
                cell.put(reloc_addr, 1, u64::from(out as u8))?;
                byte_length = 1;
            }
            t if t == r(R::R_RISCV_SET6) => {
                let loc8 = cell.get(reloc_addr, 1)? as u8 as i8 as i32;
                let value = sa as u8 as i8 as i32;
                let out = (loc8 & 0xc0) | (value & 0x3f);
                cell.put(reloc_addr, 1, u64::from(out as u8))?;
                byte_length = 1;
            }
            t if t == r(R::R_RISCV_SET8) => {
                cell.put(reloc_addr, 1, u64::from(sa as u8))?;
                byte_length = 1;
            }
            // Java stores the (never assigned, zero) `value8` for these two, not the computed value.
            t if t == r(R::R_RISCV_SET16) => {
                cell.put(reloc_addr, 2, 0)?;
                byte_length = 2;
            }
            t if t == r(R::R_RISCV_32_PCREL) || t == r(R::R_RISCV_SET32) => {
                cell.set_i32(reloc_addr, 0)?;
            }
            _ => {
                // R_RISCV_ALIGN, the TLS types and the reserved ranges
                self.mark_as_unhandled(reloc_addr, ty, symbol_index, Some(&symbol_name));
                return Ok(RelocationResult::UNSUPPORTED);
            }
        }
        applied(byte_length)
    }

    /// `PowerPC_ElfRelocationHandler.relocate` (32-bit PowerPC, `Elf_Rela` only).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_ppc_relocation(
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
        let addend = reloc.get_addend() as i32;
        let relocbase = self.get_image_base_word_adjustment_offset();
        let applied = |len: i32| Ok(RelocationResult::new(RelocationStatus::Applied, len));

        match ty {
            t if t == p(P::R_PPC_RELATIVE) => {
                cell.set_i32(reloc_addr, (relocbase as i32).wrapping_add(addend))?;
                return applied(4);
            }
            t if t == p(P::R_PPC_COPY) => {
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
        let (symbol_addr, mut symbol_value) = self.resolved_symbol(symbol, symbol_index)?;
        let offset = reloc_addr.offset() as i32;
        let old_value = cell.get_i32(reloc_addr)?;
        let mut byte_length = 4;
        let is_section_with_value = symbol.is_some_and(|s| s.is_section() && s.get_value() != 0);
        // (freebsd) Addend values are sometimes relative to sections in rela, where in reality they
        // are relative to relocbase.
        let section_relative = |value: i64| {
            is_section_with_value
                && (value as u64) > (relocbase as u64)
                && (value as u64) <= (relocbase.wrapping_add(i64::from(addend)) as u64)
        };
        match ty {
            t if t == p(P::R_PPC_ADDR32) || t == p(P::R_PPC_UADDR32) || t == p(P::R_PPC_GLOB_DAT) => {
                cell.set_i32(reloc_addr, (symbol_value as i32).wrapping_add(addend))?;
                if symbol_index != 0 && addend != 0 && !symbol.is_some_and(|s| s.is_section()) {
                    self.warn_external_offset_relocation(reloc_addr, symbol_addr.as_ref(), &symbol_name, i64::from(addend));
                    self.apply_component_offset_pointer(reloc_addr, i64::from(addend));
                }
            }
            t if t == p(P::R_PPC_ADDR24) => {
                let new = (symbol_value as i32).wrapping_add(addend) >> 2;
                cell.set_i32(reloc_addr, (old_value & !PPC_LOW24) | (new << 2))?;
            }
            t if t == p(P::R_PPC_ADDR16) || t == p(P::R_PPC_UADDR16) => {
                cell.put(reloc_addr, 2, u64::from((symbol_value as i32).wrapping_add(addend) as u16))?;
                byte_length = 2;
            }
            t if t == p(P::R_PPC_ADDR16_LO) => {
                if section_relative(symbol_value) {
                    symbol_value = i64::from(relocbase as i32);
                }
                cell.put(reloc_addr, 2, u64::from(symbol_value.wrapping_add(i64::from(addend)) as i32 as u16))?;
                byte_length = 2;
            }
            t if t == p(P::R_PPC_ADDR16_HI) => {
                let new = (symbol_value as i32).wrapping_add(addend) >> 16;
                cell.put(reloc_addr, 2, u64::from(new as u16))?;
                byte_length = 2;
            }
            t if t == p(P::R_PPC_ADDR16_HA) => {
                if section_relative(symbol_value) {
                    symbol_value = i64::from(relocbase as i32);
                }
                let new = symbol_value.wrapping_add(i64::from(addend)) as i32;
                let new = (new >> 16).wrapping_add(if new & 0x8000 != 0 { 1 } else { 0 });
                cell.put(reloc_addr, 2, u64::from(new as u16))?;
                byte_length = 2;
            }
            t if t == p(P::R_PPC_ADDR14) || t == p(P::R_PPC_ADDR14_BRTAKEN) || t == p(P::R_PPC_ADDR14_BRNTAKEN) => {
                let new = (symbol_value as i32).wrapping_add(addend) >> 2;
                cell.set_i32(reloc_addr, (old_value & !PPC_LOW14) | ((new << 2) & PPC_LOW24))?;
            }
            t if t == p(P::R_PPC_REL24) => {
                let new = (symbol_value as i32).wrapping_add(addend).wrapping_sub(offset) >> 2;
                cell.set_i32(reloc_addr, (old_value & !PPC_LOW24) | ((new << 2) & PPC_LOW24))?;
            }
            t if t == p(P::R_PPC_REL32) => {
                cell.set_i32(reloc_addr, (symbol_value as i32).wrapping_add(addend).wrapping_sub(offset))?;
            }
            t if t == p(P::R_PPC_REL14) || t == p(P::R_PPC_REL14_BRTAKEN) || t == p(P::R_PPC_REL14_BRNTAKEN) => {
                let new = (symbol_value as i32).wrapping_add(addend).wrapping_sub(offset) >> 2;
                cell.set_i32(reloc_addr, (old_value & !PPC_LOW14) | ((new << 2) & PPC_LOW14))?;
            }
            t if t == p(P::R_PPC_JMP_SLOT) => {
                let value = (symbol_value as i32).wrapping_add(addend);
                if self.elf.get_dynamic_table().is_some_and(|d| d.contains_dynamic_value(DT_PPC_GOT)) {
                    // Old ABI - presence of dynamic entry DT_PPC_GOT used as indicator
                    cell.set_i32(reloc_addr, value)?;
                } else {
                    let displacement = value.wrapping_sub(offset);
                    if (displacement << 6 >> 6) == displacement {
                        // inject branch relative instruction
                        cell.set_i32(reloc_addr, 0x4800_0000 | (displacement & 0x03ff_fffc))?;
                    } else if (value > 0 && value <= 0x01ff_fffc) || (value < 0 && value as u32 >= 0xfe00_0000) {
                        // inject branch absolute instruction
                        cell.set_i32(reloc_addr, 0x4800_0002 | (value & 0x03ff_fffc))?;
                    } else {
                        self.mark_as_unhandled(reloc_addr, ty, symbol_index, Some(&symbol_name));
                        return Ok(RelocationResult::FAILURE);
                    }
                }
            }
            t if t == p(P::R_PPC_EMB_SDA21) => {
                // NOTE: PPC EABI V1.0 specifies this relocation on a 24-bit field address while
                // GNU assumes a 32-bit field address.  Cope with this difference by forcing a
                // 32-bit alignment of the relocation address.
                let aligned = reloc_addr.add_wrap(-(reloc_addr.offset() & 3));
                let reloc_addr = &aligned;
                let old_value = cell.get_i32(reloc_addr)?;
                let block_name = symbol_addr
                    .as_ref()
                    .and_then(|a| self.program.get_memory().and_then(|m| m.get_block(a)))
                    .map(|b| b.get_name().to_string());
                let mut base: Option<(i32, i32)> = None; // (sdaBase, gprID)
                if let Some(block_name) = block_name.as_deref() {
                    if block_name == ".sdata" || block_name == ".sbss" {
                        base = self.ppc_sda_base(false).map(|b| (b, 13));
                    } else if block_name == ".sdata2" || block_name == ".sbss2" {
                        base = self.ppc_sda_base(true).map(|b| (b, 2));
                    } else if block_name == ".PPC.EMB.sdata0" || block_name == ".PPC.EMB.sbss0" {
                        base = Some((0, 0));
                    } else if block_name == EXTERNAL_BLOCK_NAME {
                        self.mark_as_error(reloc_addr, ty, symbol_index, Some(&symbol_name), "Unsupported relocation for external symbol");
                        return Ok(RelocationResult::FAILURE);
                    }
                }
                let Some((sda_base, gpr_id)) = base else {
                    self.mark_as_error(reloc_addr, ty, symbol_index, Some(&symbol_name), "Failed to identfy appropriate data block");
                    return Ok(RelocationResult::FAILURE);
                };
                let mut new = ((symbol_value as i32).wrapping_sub(sda_base).wrapping_add(addend)) & 0xffff;
                new |= gpr_id << 16;
                new |= old_value & 0xffe0_0000u32 as i32;
                cell.set_i32(reloc_addr, new)?;
            }
            _ => {
                self.mark_as_unhandled(reloc_addr, ty, symbol_index, Some(&symbol_name));
                return Ok(RelocationResult::UNSUPPORTED);
            }
        }
        applied(byte_length)
    }

    /// `PowerPC_ElfRelocationContext.getSDABase` (`sda2` false) / `getSDA2Base`: the base offset,
    /// established on first use and applied as the `r13` (`r2`) context value of every execute
    /// block; `None` when it could not be established.
    fn ppc_sda_base(&self, sda2: bool) -> Option<i32> {
        let cached = if sda2 { self.ppc_sda.borrow().sda2 } else { self.ppc_sda.borrow().sda };
        if let Some(base) = cached {
            return (base != -1).then_some(base);
        }
        let (symbol, blocks, register): (&str, [&str; 2], &str) =
            if sda2 { ("_SDA2_BASE_", [".sdata2", ".sbss2"], "r2") } else { ("_SDA_BASE_", [".sdata", ".sbss"], "r13") };
        let base = self.ppc_base_offset(symbol, &blocks);
        if sda2 {
            self.ppc_sda.borrow_mut().sda2 = Some(base);
        } else {
            self.ppc_sda.borrow_mut().sda = Some(base);
        }
        if base == -1 {
            self.log(&format!("ERROR: failed to establish {symbol}"));
            return None;
        }
        self.ppc_set_register_context(register, base);
        Some(base)
    }

    /// `PowerPC_ElfRelocationContext.setRegisterContext`: `value` for `register` over every block
    /// with execute permission.
    fn ppc_set_register_context(&self, register: &str, value: i32) {
        let Some(reg) = self.program.get_register(register) else { return };
        let Some(memory) = self.program.get_memory() else { return };
        let Some(mut context) = self.program.get_program_context() else { return };
        for block in memory.get_blocks() {
            if block.is_execute() {
                // no instructions should exist yet, so no context change can be refused
                let _ = context.set_value(&reg, &block.get_start(), &block.get_end(), Some(i128::from(value)));
            }
        }
    }

    /// `PowerPC_ElfRelocationContext.getBaseOffset`: the offset of the label `symbol_name`, else
    /// that of a label created at the start (the aligned middle, when the range is over 32K) of the
    /// range of the named blocks; -1 on failure.
    fn ppc_base_offset(&self, symbol_name: &str, block_names: &[&str]) -> i32 {
        let found = self.program.get_symbol_table().and_then(|t| {
            let symbols = t.get_label_or_function_symbols(symbol_name).ok()?;
            match symbols.len() {
                1 => symbols.into_iter().next(),
                0 => None,
                _ => {
                    self.log(&format!("Multiple {symbol_name} symbols found!"));
                    None
                }
            }
        });
        if let Some(base_symbol) = found {
            let base_offset = base_symbol.get_address().offset() as i32;
            self.log(&format!("Using {symbol_name} of 0x{base_offset:x}"));
            return base_offset;
        }
        let Some(memory) = self.program.get_memory() else { return -1 };
        let default_space = self.program.get_address_factory().and_then(|f| f.get_default_address_space());
        let (mut min, mut max): (Option<Address>, Option<Address>) = (None, None);
        for block_name in block_names {
            let Some(block) = memory.get_block_by_name(block_name) else { continue };
            if Some(block.get_start().space()) != default_space.as_ref() {
                self.log(&format!("ERROR: {block_name} not in default space"));
                return -1;
            }
            if min.as_ref().is_none_or(|m| block.get_start() < *m) {
                min = Some(block.get_start());
            }
            if max.as_ref().is_none_or(|m| block.get_end() > *m) {
                max = Some(block.get_end());
            }
        }
        let (Some(min), Some(max)) = (min, max) else { return -1 };
        let range = max.subtract(&min) + 1;
        let mut base_addr = min;
        if range > i64::from(i16::MAX) {
            // use aligned midpoint of range
            base_addr = base_addr.add_wrap((range / 2) & !0x0f_i64);
        }
        if let Some(mut symbol_table) = self.program.get_symbol_table() {
            let _ = symbol_table.create_label(&base_addr, symbol_name, SourceType::Analysis);
        }
        let base_offset = base_addr.offset() as i32;
        self.log(&format!("Defined {symbol_name} of 0x{base_offset:x}"));
        base_offset
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hi20_lo12_split_carries_the_sign_of_the_low_half() {
        assert_eq!(get_hi20(0x1234_5678), 0x1234_5000);
        assert_eq!(get_hi20(0x1234_5800), 0x1234_6000);
        assert_eq!(get_lo12(0x1234_5800), 0x800);
        assert_eq!(get_hi20(-4), 0);
    }

    #[test]
    fn branch_and_jump_immediates_round_trip_through_the_instruction_formats() {
        // beq x0,x0,+8: B-type imm[4:1]=0b0100 at bits 11:8
        assert_eq!(encode_sb_type_imm(8), 0x400);
        assert_eq!(encode_sb_type_imm(-1) as u32, 0xfe00_0f80);
        // jal x0,+0x800: J-type imm[11]=1 at bit 20
        assert_eq!(encode_uj_type_imm(0x800), 1 << 20);
        // c.j +2 and c.beqz +2: the CJ/CB offset bit 1 sits at instruction bit 3
        assert_eq!(encode_cj_type_imm(2), 1 << 3);
        assert_eq!(encode_cb_type_imm(2), 1 << 3);
    }

    #[test]
    fn names_are_looked_up_by_type_id() {
        assert_eq!(riscv_type_name(19), Some("R_RISCV_CALL_PLT"));
        assert_eq!(riscv_type_name(51), Some("R_RISCV_RELAX"));
        assert_eq!(ppc_type_name(10), Some("R_PPC_REL24"));
        assert_eq!(ppc_type_name(6), Some("R_PPC_ADDR16_HA"));
    }
}
