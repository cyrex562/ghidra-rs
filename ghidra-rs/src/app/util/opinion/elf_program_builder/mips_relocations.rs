//! `MIPS_ElfRelocationHandler.relocate` and `MIPS_ElfRelocationContext` for MIPS images.
//!
//! The context keeps the state of a relocation pass between relocations: the deferred `HI16` and
//! local `GOT16` relocations that wait for a matching `LO16` (matched by relocation type and
//! symbol), the value a relocation saves for the next one at the same offset (compound relocations;
//! `useSavedAddend`), and the per-section GOT (`%got<section>`) that an object module needs for
//! `GOT16`/`CALL16`/`GOT_PAGE`/`GOT_OFST`. `startRelocationTableProcessing` and
//! `endRelocationTableProcessing` are [`ElfProgramBuilder::mips_start_table`] and
//! [`ElfProgramBuilder::mips_end_table`]; the latter reports still-deferred relocations and writes
//! the section GOT.
//!
//! GP is `_mips_gp_value` when the loader made that label (`DT_MIPS_GP_VALUE`), else, for an
//! object module, 0x7ff0 into the section GOT.
//!
//! # Not ported
//!
//! The 64-bit packed relocations (`MIPS_Elf64Relocation`: three types per entry) of MIPS64 images are applied in
//! [`ElfProgramBuilder::apply_mips_relocation`]; the entry itself is decoded by `mips_elf_extension`.

use std::collections::BTreeMap;
use std::io::Cursor;
use std::sync::Arc;

use super::got_markup::RelocFailure;
use super::{ElfProgramBuilder, BLOCK_SOURCE_NAME};
use crate::app::util::memory_block_utils;
use crate::format::elf::elf_load_helper::ElfLoadHelper;
use crate::format::elf::elf_relocation::ElfRelocation;
use crate::format::elf::elf_relocation_table::ElfRelocationTable;
use crate::format::elf::elf_symbol::ElfSymbol;
use crate::format::elf::extend::mips_elf_extension::{MIPS_GP0_VALUE_SYMBOL, MIPS_GP_VALUE_SYMBOL};
use crate::format::elf::relocation::mips_elf_relocation_type::MipsElfRelocationType as MIPS;
use crate::program::model::address::range::AddressRange;
use crate::program::model::address::Address;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::pointer_data_type::PointerDataType;
use crate::program::model::reloc::{RelocationResult, RelocationStatus};
use crate::util::task::DummyMonitor;

/// `MIPS_ElfExtension.MIPS_GP_DISP_SYMBOL_NAME`.
const MIPS_GP_DISP_SYMBOL_NAME: &str = "_gp_disp";
/// `MIPS_ElfExtension.MIPS_GP_GNU_LOCAL_SYMBOL_NAME`.
const MIPS_GP_GNU_LOCAL_SYMBOL_NAME: &str = "__gnu_local_gp";
/// `ElfRelocationHandler.GOT_BLOCK_NAME`.
const GOT_BLOCK_NAME: &str = "%got";
/// Bytes of address space reserved for a section GOT.
const SECTION_GOT_SIZE: i32 = 0x10000;
const MIPS_LOW26: i64 = 0x03ff_ffff;
const MIPS_LOW21: i64 = 0x001f_ffff;

macro_rules! mips_ids {
    ($($name:ident),* $(,)?) => {
        $(#[allow(dead_code)] const $name: i32 = MIPS::$name.type_id_value();)*

        /// The name of a relocation type of `MIPS_ElfRelocationType`, if `ty` is one.
        pub(super) fn mips_type_name(ty: i32) -> Option<&'static str> {
            match ty {
                $(t if t == $name => Some(MIPS::$name.name_str()),)*
                _ => None,
            }
        }
    };
}
mips_ids!(
    R_MIPS_NONE,
    R_MIPS_16,
    R_MIPS_32,
    R_MIPS_REL32,
    R_MIPS_26,
    R_MIPS_HI16,
    R_MIPS_LO16,
    R_MIPS_GPREL16,
    R_MIPS_LITERAL,
    R_MIPS_GOT16,
    R_MIPS_PC16,
    R_MIPS_CALL16,
    R_MIPS_GPREL32,
    R_MIPS_UNUSED1,
    R_MIPS_UNUSED2,
    R_MIPS_UNUSED3,
    R_MIPS_SHIFT5,
    R_MIPS_SHIFT6,
    R_MIPS_64,
    R_MIPS_GOT_DISP,
    R_MIPS_GOT_PAGE,
    R_MIPS_GOT_OFST,
    R_MIPS_GOT_HI16,
    R_MIPS_GOT_LO16,
    R_MIPS_SUB,
    R_MIPS_INSERT_A,
    R_MIPS_INSERT_B,
    R_MIPS_DELETE,
    R_MIPS_HIGHER,
    R_MIPS_HIGHEST,
    R_MIPS_CALL_HI16,
    R_MIPS_CALL_LO16,
    R_MIPS_SCN_DISP,
    R_MIPS_REL16,
    R_MIPS_ADD_IMMEDIATE,
    R_MIPS_PJUMP,
    R_MIPS_RELGOT,
    R_MIPS_JALR,
    R_MIPS_TLS_DTPMOD32,
    R_MIPS_TLS_DTPREL32,
    R_MIPS_TLS_DTPMOD64,
    R_MIPS_TLS_DTPREL64,
    R_MIPS_TLS_GD,
    R_MIPS_TLS_LDM,
    R_MIPS_TLS_DTPREL_HI16,
    R_MIPS_TLS_DTPREL_LO16,
    R_MIPS_TLS_GOTTPREL,
    R_MIPS_TLS_TPREL32,
    R_MIPS_TLS_TPREL64,
    R_MIPS_TLS_TPREL_HI16,
    R_MIPS_TLS_TPREL_LO16,
    R_MIPS_GLOB_DAT,
    R_MIPS_PC21_S2,
    R_MIPS_PC26_S2,
    R_MIPS_PC18_S3,
    R_MIPS_PC19_S2,
    R_MIPS_PCHI16,
    R_MIPS_PCLO16,
    R_MIPS16_26,
    R_MIPS16_GPREL,
    R_MIPS16_GOT16,
    R_MIPS16_CALL16,
    R_MIPS16_HI16,
    R_MIPS16_LO16,
    R_MIPS16_TLS_GD,
    R_MIPS16_TLS_LDM,
    R_MIPS16_TLS_DTPREL_HI16,
    R_MIPS16_TLS_DTPREL_LO16,
    R_MIPS16_TLS_GOTTPREL,
    R_MIPS16_TLS_TPREL_HI16,
    R_MIPS16_TLS_TPREL_LO16,
    R_MIPS16_PC16_S1,
    R_MIPS_COPY,
    R_MIPS_JUMP_SLOT,
    R_MICROMIPS_26_S1,
    R_MICROMIPS_HI16,
    R_MICROMIPS_LO16,
    R_MICROMIPS_GPREL16,
    R_MICROMIPS_LITERAL,
    R_MICROMIPS_GOT16,
    R_MICROMIPS_PC7_S1,
    R_MICROMIPS_PC10_S1,
    R_MICROMIPS_PC16_S1,
    R_MICROMIPS_CALL16,
    R_MICROMIPS_GOT_DISP,
    R_MICROMIPS_GOT_PAGE,
    R_MICROMIPS_GOT_OFST,
    R_MICROMIPS_GOT_HI16,
    R_MICROMIPS_GOT_LO16,
    R_MICROMIPS_SUB,
    R_MICROMIPS_HIGHER,
    R_MICROMIPS_HIGHEST,
    R_MICROMIPS_CALL_HI16,
    R_MICROMIPS_CALL_LO16,
    R_MICROMIPS_SCN_DISP,
    R_MICROMIPS_JALR,
    R_MICROMIPS_HI0_LO16,
    R_MICROMIPS_TLS_GD,
    R_MICROMIPS_TLS_LDM,
    R_MICROMIPS_TLS_DTPREL_HI16,
    R_MICROMIPS_TLS_DTPREL_LO16,
    R_MICROMIPS_TLS_GOTTPREL,
    R_MICROMIPS_TLS_TPREL_HI16,
    R_MICROMIPS_TLS_TPREL_LO16,
    R_MICROMIPS_GPREL7_S2,
    R_MICROMIPS_PC23_S2,
    R_MIPS_PC32,
    R_MIPS_EH,
    R_MIPS_GNU_REL16_S2,
    R_MIPS_GNU_VTINHERIT,
    R_MIPS_GNU_VTENTRY,
);

/// `R_MIPS16_LO`..`R_MIPS16_HI` and `R_MICROMIPS_LO`..`R_MICROMIPS_HI` (range markers of the Java enum).
const R_MIPS16_LO: i32 = 100;
const R_MIPS16_HI: i32 = 112;
const R_MICROMIPS_LO: i32 = 133;
const R_MICROMIPS_HI: i32 = 173;

/// `MIPS_ElfRelocationHandler.MIPS_DeferredRelocation`: a `HI16` or local `GOT16` relocation waiting for its `LO16`.
#[derive(Clone)]
struct DeferredRelocation {
    ty: i32,
    symbol: ElfSymbol,
    reloc_addr: Address,
    old_value: i64,
    addend: i64,
    is_gp_disp: bool,
}

/// The state of `MIPS_ElfRelocationContext`.
#[derive(Default)]
pub(super) struct MipsState {
    /// The relocation table being processed (`relocationTable`).
    table: Option<Arc<ElfRelocationTable>>,
    hi16: Vec<DeferredRelocation>,
    got16: Vec<DeferredRelocation>,
    /// `sectionGotLimits`.
    got_limits: Option<AddressRange>,
    /// `sectionGotAddress`: `None` is Java's null, `Some(None)` is `Address.NO_ADDRESS`.
    got_address: Option<Option<Address>>,
    /// `lastSectionGotEntryAddress`.
    last_got_entry: Option<Address>,
    /// `nextSectionGotEntryAddress` (same encoding as `got_address`).
    next_got_entry: Option<Option<Address>>,
    /// `gotMap`: symbol value -> entry address.
    got_map: Option<BTreeMap<i64, Address>>,
    save_value_for_next_reloc: bool,
    use_saved_addend: bool,
    saved_addend_has_error: bool,
    saved_addend: i64,
    last_elf_symbol: Option<ElfSymbol>,
    last_symbol_addr: Option<Address>,
}

/// Shorthand for a 32-bit sign extension of `val` from `bits` bits (`signExtend`).
fn sign_extend(val: i32, bits: u32) -> i32 {
    let shift = 32 - bits;
    (val << shift) >> shift
}

impl ElfProgramBuilder<'_> {
    /// Whether the machine's relocations are handled by this module (MIPS, 32 and 64 bit).
    pub(super) fn handles_mips_relocations(&self) -> bool {
        self.elf.e_machine() as u16 == crate::format::elf::elf_constants::EM_MIPS
    }

    /// `startRelocationTableProcessing`.
    pub(super) fn mips_start_table(&self, table: &Arc<ElfRelocationTable>) {
        self.mips.borrow_mut().table = Some(table.clone());
    }

    /// `ElfRelocationContext.getSymbolValue` with the MIPS override (`__gnu_local_gp`).
    fn mips_symbol_value(&self, symbol: &ElfSymbol) -> i64 {
        if symbol.get_name_as_string() == Some(MIPS_GP_GNU_LOCAL_SYMBOL_NAME) {
            return self.mips_adjusted_gp_value();
        }
        self.get_elf_symbol_address(symbol).map_or(0, |a| a.addressable_word_offset())
    }

    /// `getAdjustedGPValue`: the address of the `_mips_gp_value` label, else -1.
    fn mips_adjusted_gp_value(&self) -> i64 {
        self.label_offset(MIPS_GP_VALUE_SYMBOL).unwrap_or(-1)
    }

    /// `getGP0Value`: the address of the `_mips_gp0_value` label, else -1.
    fn mips_gp0_value(&self) -> i64 {
        self.label_offset(MIPS_GP0_VALUE_SYMBOL).unwrap_or(-1)
    }

    fn label_offset(&self, name: &str) -> Option<i64> {
        let table = self.program.get_symbol_table()?;
        table.get_symbols_by_name(name).ok()?.into_iter().next().map(|s| s.get_address().offset())
    }

    /// `getSectionGotName`.
    fn mips_section_got_name(&self) -> String {
        let table = self.mips.borrow().table.clone();
        let section = table.as_ref().and_then(|t| t.get_section_to_be_relocated(&self.elf)).map(|s| s.get_name_as_string().to_string());
        format!("{GOT_BLOCK_NAME}{}", section.unwrap_or_default())
    }

    /// `allocateSectionGot`.
    fn mips_allocate_section_got(&self) {
        let alignment = self.elf.get_load_adapter().get_linkage_block_alignment();
        let name = self.mips_section_got_name();
        let limits = self.allocate_linkage_block_impl(alignment, SECTION_GOT_SIZE, &name);
        let address = limits.as_ref().map(|l| l.min_address().clone());
        {
            let mut st = self.mips.borrow_mut();
            st.got_limits = limits;
            st.got_address = Some(address.clone());
            st.next_got_entry = Some(address.clone());
        }
        if address.is_none() {
            self.log(&format!("Failed to allocate {name} block required for relocation processing"));
        } else {
            self.log(&format!(
                "Created {name} block required for relocation processing (gp=0x{:x})",
                self.mips_gp_value() as u64
            ));
        }
    }

    /// `getNextSectionGotEntryAddress`: the next entry's address, or `None` when none can be allocated.
    fn mips_next_section_got_entry_address(&self) -> Option<Address> {
        if self.mips.borrow().next_got_entry.is_none() {
            self.mips_allocate_section_got();
        }
        let mut st = self.mips.borrow_mut();
        let addr = st.next_got_entry.clone()??;
        let limits = st.got_limits.clone()?;
        let pointer_size = self.program.get_default_pointer_size() as i64;
        match addr.add_no_wrap(pointer_size - 1) {
            Ok(last) if limits.contains(&last) => {
                st.last_got_entry = Some(last.clone());
                st.next_got_entry = Some(match last.add_no_wrap(1) {
                    Ok(next) if limits.contains(&next) => Some(next),
                    _ => None,
                });
                Some(addr)
            }
            Ok(_) => {
                // unable to allocate the entry size
                st.next_got_entry = Some(None);
                None
            }
            Err(_) => {
                st.next_got_entry = Some(None);
                Some(addr)
            }
        }
    }

    /// `getSectionGotAddress`: get or allocate the section GOT entry for `symbol_value`.
    fn mips_section_got_address(&self, symbol_value: i64) -> Option<Address> {
        let existing = self.mips.borrow().got_map.as_ref().and_then(|m| m.get(&symbol_value).cloned());
        if let Some(addr) = existing {
            return Some(addr);
        }
        if self.mips.borrow().got_map.is_none() {
            self.mips.borrow_mut().got_map = Some(BTreeMap::new());
        }
        let addr = self.mips_next_section_got_entry_address()?;
        self.mips.borrow_mut().got_map.get_or_insert_with(BTreeMap::new).insert(symbol_value, addr.clone());
        Some(addr)
    }

    /// `getGPValue`: the preferred GP, or -1.
    fn mips_gp_value(&self) -> i64 {
        let gp = self.mips_adjusted_gp_value();
        if gp != -1 {
            return gp;
        }
        // assume GP relative to the fabricated GOT
        if self.mips.borrow().got_address.is_none() {
            self.mips_allocate_section_got();
        }
        match self.mips.borrow().got_address.clone().flatten() {
            // gp is defined as 0x7ff0 bytes into the global offset table
            Some(address) => address.offset() + 0x7ff0,
            None => -1,
        }
    }

    /// `extractAddend` of the MIPS context.
    fn mips_extract_addend(&self) -> bool {
        let st = self.mips.borrow();
        !st.table.as_ref().is_some_and(|t| t.has_addend_relocations()) && !st.use_saved_addend
    }

    /// `nextRelocationHasSameOffset`.
    fn mips_next_relocation_has_same_offset(&self, reloc: &ElfRelocation) -> bool {
        let Some(table) = self.mips.borrow().table.clone() else { return false };
        let relocations = table.get_relocations();
        let index = reloc.get_relocation_index();
        if index < 0 || index as usize >= relocations.len().saturating_sub(1) {
            return false;
        }
        let (this, next) = (&relocations[index as usize], &relocations[index as usize + 1]);
        this.get_offset() == next.get_offset() && next.get_type() != R_MIPS_NONE
    }

    /// `endRelocationTableProcessing`: report the deferred relocations that never found their
    /// `LO16`, write the section GOT, and reset the per-table state.
    pub(super) fn mips_end_table(&self) {
        let (hi16, got16) = {
            let mut st = self.mips.borrow_mut();
            (std::mem::take(&mut st.hi16), std::mem::take(&mut st.got16))
        };
        for reloc in hi16.iter().chain(got16.iter()) {
            self.mark_as_error(
                &reloc.reloc_addr,
                reloc.ty,
                reloc.symbol.get_symbol_table_index() as i32,
                reloc.symbol.get_name_as_string(),
                "Relocation missing required LO16 Relocation",
            );
        }
        self.mips_create_got();
        let mut st = self.mips.borrow_mut();
        st.table = None;
        st.got_limits = None;
        st.got_address = None;
        st.last_got_entry = None;
        st.next_got_entry = None;
        st.got_map = None;
        st.use_saved_addend = false;
        st.saved_addend_has_error = false;
        st.last_symbol_addr = None;
        st.last_elf_symbol = None;
    }

    /// `createGot`: flush the section GOT to a new `%got<section>` block of pointers.
    fn mips_create_got(&self) {
        let (address, last, entries) = {
            let st = self.mips.borrow();
            let Some(last) = st.last_got_entry.clone() else { return };
            let Some(Some(address)) = st.got_address.clone() else { return };
            let entries: Vec<(i64, Address)> = st.got_map.iter().flatten().map(|(v, a)| (*v, a.clone())).collect();
            (address, last, entries)
        };
        let size = last.subtract(&address) + 1;
        let name = self.mips_section_got_name();
        let big_endian = self.elf.is_big_endian();
        let pointer_size = self.program.get_default_pointer_size() as usize;
        let mut bytes = vec![0u8; size as usize];
        for (value, addr) in &entries {
            let at = addr.subtract(&address) as usize;
            let encoded: Vec<u8> = match (pointer_size, big_endian) {
                (4, false) => (*value as i32).to_le_bytes().to_vec(),
                (4, true) => (*value as i32).to_be_bytes().to_vec(),
                (_, false) => value.to_le_bytes().to_vec(),
                (_, true) => value.to_be_bytes().to_vec(),
            };
            bytes[at..at + encoded.len()].copy_from_slice(&encoded);
        }
        let block = memory_block_utils::create_initialized_block_from_stream(
            self.program.as_ref(),
            false,
            &name,
            &address,
            &mut Cursor::new(bytes),
            size,
            Some("NOTE: This block is artificial and allows ELF Relocations to work correctly"),
            Some(BLOCK_SOURCE_NAME),
            true,
            false,
            false,
            &self.log,
            &DummyMonitor,
        );
        match block {
            Ok(Some(block)) => block.write().unwrap_or_else(|p| p.into_inner()).set_artificial(true),
            _ => {
                self.log(&format!("Failed to create GOT at {address}"));
                return;
            }
        }
        for (_, addr) in entries {
            let pointer: Arc<dyn DataType> = Arc::new(PointerDataType::new(None));
            self.create_markup_data(&addr, pointer);
        }
    }

    /// `getGpOffset`: `value` relative to GP, or -1 when there is no GP.
    fn mips_gp_offset(&self, value: i64) -> i64 {
        let gp = self.mips_gp_value();
        if gp == -1 {
            -1
        } else {
            value.wrapping_sub(gp)
        }
    }

    fn mips_is_mips16(ty: i32) -> bool {
        (R_MIPS16_LO..=R_MIPS16_HI).contains(&ty)
    }

    fn mips_is_micro(ty: i32) -> bool {
        (R_MICROMIPS_LO..=R_MICROMIPS_HI).contains(&ty)
    }

    fn mips_shuffle_required(ty: i32) -> bool {
        Self::mips_is_mips16(ty) || (Self::mips_is_micro(ty) && ty != R_MICROMIPS_PC7_S1 && ty != R_MICROMIPS_PC10_S1)
    }

    /// `isMIPS16_26_JAL_Reloc`.
    fn mips_is_mips16_26_jal(&self, ty: i32) -> bool {
        ty == R_MIPS16_26 && self.elf.is_relocatable()
    }

    fn mips_unshuffle(&self, value: i32, ty: i32) -> i32 {
        if !Self::mips_shuffle_required(ty) {
            return value;
        }
        let (first, second) = if self.elf.is_big_endian() {
            (((value as u32) >> 16) as i32, value & 0xffff)
        } else {
            (value & 0xffff, ((value as u32) >> 16) as i32)
        };
        if self.mips_is_mips16_26_jal(ty) {
            ((first & 0xf800) << 16) | ((second & 0xffe0) << 11) | ((first & 0x1f) << 11) | (first & 0x7e0) | (second & 0x1f)
        } else if Self::mips_is_micro(ty) || ty == R_MIPS16_26 {
            (first << 16) | second
        } else {
            ((first & 0xfc00) << 16) | ((first & 0x3e0) << 11) | ((first & 0x1f) << 21) | second
        }
    }

    fn mips_shuffle(&self, value: i32, ty: i32) -> i32 {
        if !Self::mips_shuffle_required(ty) {
            return value;
        }
        let (first, second): (i16, i16) = if self.mips_is_mips16_26_jal(ty) {
            (
                (((value >> 16) & 0xf800) | ((value >> 11) & 0x1f) | (value & 0x7e0)) as i16,
                (((value >> 11) & 0xffe0) | (value & 0x1f)) as i16,
            )
        } else if Self::mips_is_micro(ty) || ty == R_MIPS16_26 {
            ((value >> 16) as i16, value as i16)
        } else {
            ((((value >> 16) & 0xfc00) | ((value >> 11) & 0x3e0) | ((value >> 21) & 0x1f)) as i16, value as i16)
        };
        if self.elf.is_big_endian() {
            (i32::from(first) << 16) | (i32::from(second) & 0xffff)
        } else {
            (i32::from(second) << 16) | (i32::from(first) & 0xffff)
        }
    }

    /// `matchingHiLo16Types`.
    fn mips_matching_hi_lo16_types(hi16_type: i32, lo16_type: i32) -> bool {
        match hi16_type {
            R_MIPS_HI16 | R_MIPS_GOT16 => lo16_type == R_MIPS_LO16,
            R_MIPS16_HI16 | R_MIPS16_GOT16 => lo16_type == R_MIPS16_LO16,
            R_MICROMIPS_HI16 | R_MICROMIPS_GOT16 => lo16_type == R_MICROMIPS_LO16,
            _ => false,
        }
    }

    /// `processHI16Relocations`: complete every pending `HI16` that matches this `LO16`.
    fn mips_process_hi16_relocations(&self, lo16_type: i32, lo16_symbol: &ElfSymbol, lo16_addend: i32) {
        let pending = std::mem::take(&mut self.mips.borrow_mut().hi16);
        let mut keep = Vec::new();
        for reloc in pending {
            if Self::mips_matching_hi_lo16_types(reloc.ty, lo16_type) && reloc.symbol.get_symbol_table_index() == lo16_symbol.get_symbol_table_index() {
                self.mips_process_hi16_relocation(&reloc, i64::from(lo16_addend));
            } else {
                keep.push(reloc);
            }
        }
        self.mips.borrow_mut().hi16 = keep;
    }

    /// `processHI16Relocation`: complete a `HI16` using its `LO16`'s addend.
    fn mips_process_hi16_relocation(&self, hi16: &DeferredRelocation, lo16_addend: i64) {
        let mut new_value: i64;
        if hi16.is_gp_disp {
            new_value = i64::from(self.mips_gp_value() as i32);
            if new_value == -1 {
                self.mark_as_error(
                    &hi16.reloc_addr,
                    hi16.ty,
                    hi16.symbol.get_symbol_table_index() as i32,
                    hi16.symbol.get_name_as_string(),
                    "Failed to perform GP-based relocation",
                );
                return;
            }
            if hi16.ty == R_MIPS16_HI16 {
                new_value -= (hi16.reloc_addr.offset() + 4) & !0x3;
            } else {
                new_value -= hi16.reloc_addr.offset();
            }
        } else {
            new_value = i64::from(self.mips_symbol_value(&hi16.symbol) as i32);
        }
        let addend = if self.mips_extract_addend() { ((hi16.old_value & 0xffff) << 16) + lo16_addend } else { hi16.addend };
        new_value = (new_value + addend + 0x8000) >> 16;
        new_value = (hi16.old_value & !0xffff) | (new_value & 0xffff);
        let shuffled = self.mips_shuffle(new_value as i32, hi16.ty);
        let _ = self.reloc_write_unsigned(&hi16.reloc_addr, shuffled as u32, 4);
    }

    /// `processGOT16Relocations`: complete every pending local `GOT16` that matches this `LO16`.
    fn mips_process_got16_relocations(&self, lo16_type: i32, lo16_symbol: &ElfSymbol, lo16_addend: i32) {
        let pending = std::mem::take(&mut self.mips.borrow_mut().got16);
        let mut keep = Vec::new();
        for reloc in pending {
            if Self::mips_matching_hi_lo16_types(reloc.ty, lo16_type) && reloc.symbol.get_symbol_table_index() == lo16_symbol.get_symbol_table_index() {
                self.mips_process_got16_relocation(&reloc, i64::from(lo16_addend));
            } else {
                keep.push(reloc);
            }
        }
        self.mips.borrow_mut().got16 = keep;
    }

    /// `processGOT16Relocation`: complete a local `GOT16` with a section GOT entry for its page.
    fn mips_process_got16_relocation(&self, got16: &DeferredRelocation, lo16_addend: i64) {
        let addend = if self.mips_extract_addend() { ((got16.old_value & 0xffff) << 16) + lo16_addend } else { got16.addend };
        let symbol_value = i64::from(self.mips_symbol_value(&got16.symbol) as i32);
        let symbol_name = got16.symbol.get_name_as_string();
        let symbol_index = got16.symbol.get_symbol_table_index() as i32;
        let page = (symbol_value + addend + 0x8000) & !0xffff; // page offset
        let Some(got_addr) = self.mips_section_got_address(page) else {
            self.mark_as_error(&got16.reloc_addr, got16.ty, symbol_index, symbol_name, "Unable to allocate GOT entry");
            return;
        };
        let value = self.mips_gp_offset(got_addr.offset());
        if value == -1 {
            self.mark_as_error(&got16.reloc_addr, got16.ty, symbol_index, symbol_name, "Failed to perform GP-based relocation");
            return;
        }
        let new_value = (got16.old_value & !0xffff) | (value as i32 as i64 & 0xffff);
        let shuffled = self.mips_shuffle(new_value as i32, got16.ty);
        let _ = self.reloc_write_unsigned(&got16.reloc_addr, shuffled as u32, 4);
    }

    /// `MIPS_ElfRelocationContext.processRelocation`: a 32-bit entry is one relocation; a 64-bit entry packs up to
    /// three (`r_type1`, `r_type2`, `r_type3`, applied in that order to the same location), the first against the
    /// entry's symbol, the second against its special symbol (`r_ssym`), the third against no symbol. All but the last
    /// save their value as the addend of the next.
    pub(super) fn apply_mips_relocation(
        &self,
        table: &ElfRelocationTable,
        reloc: &ElfRelocation,
        ty: i32,
        reloc_addr: &Address,
        symbol: Option<&ElfSymbol>,
    ) -> Result<RelocationResult, RelocFailure> {
        {
            let mut st = self.mips.borrow_mut();
            st.last_symbol_addr = None;
            st.last_elf_symbol = None;
        }
        if !self.elf.is64_bit() {
            let save_value = self.mips_next_relocation_has_same_offset(reloc);
            return self.mips_do_relocate(reloc, ty, reloc_addr, symbol, save_value);
        }
        let symbol_table = table.get_associated_symbol_table();
        let mut type_id = ty;
        let mut symbol = symbol.cloned();
        let mut last_result = RelocationResult::FAILURE;
        for n in 0..3 {
            if n == 1 {
                // the symbol of the second slot is encoded in the entry's `r_ssym`; it need not match the first's
                symbol = symbol_table.and_then(|t| t.get_symbol(reloc.get_special_symbol_index())).cloned();
            } else if n == 2 {
                // the third slot refers to no symbol
                symbol = symbol_table.and_then(|t| t.get_symbol(0)).cloned();
            }
            let reloc_type = type_id & 0xff;
            type_id >>= 8;
            let next_reloc_type = if n < 2 { type_id & 0xff } else { 0 };
            let save_value = if next_reloc_type == R_MIPS_NONE { self.mips_next_relocation_has_same_offset(reloc) } else { true };
            let result = self.mips_do_relocate(reloc, reloc_type, reloc_addr, symbol.as_ref(), save_value)?;
            if matches!(result.status(), RelocationStatus::Failure | RelocationStatus::Unsupported) {
                return Ok(result);
            }
            last_result = result;
            if next_reloc_type == R_MIPS_NONE {
                break;
            }
        }
        Ok(last_result)
    }

    /// `MIPS_ElfRelocationContext.doRelocate` + `MIPS_ElfRelocationHandler.relocate` for one relocation type.
    fn mips_do_relocate(
        &self,
        reloc: &ElfRelocation,
        ty: i32,
        reloc_addr: &Address,
        symbol: Option<&ElfSymbol>,
        save_value: bool,
    ) -> Result<RelocationResult, RelocFailure> {
        self.mips.borrow_mut().save_value_for_next_reloc = save_value;
        if ty == 0 {
            return Ok(RelocationResult::SKIPPED);
        }
        let symbol = symbol.ok_or(RelocFailure::Unresolved)?;
        let symbol_addr = self.get_elf_symbol_address(symbol);
        let mut symbol_value = self.mips_symbol_value(symbol);
        let symbol_name = symbol.get_name_as_string().map(str::to_string);
        let symbol_name = symbol_name.as_deref();
        let symbol_index = symbol.get_symbol_table_index() as i32;
        if mips_type_name(ty).is_none() {
            // markAsUndefined
            self.markup(
                "Undefined ELF Relocation",
                None,
                reloc_addr,
                &Self::default_type_detail(ty),
                symbol_index,
                symbol_name,
                crate::program::model::listing::bookmark_type::ERROR,
            );
            return Ok(RelocationResult::UNSUPPORTED);
        }
        let mut ty = ty;
        let offset = reloc_addr.addressable_word_offset();

        if symbol_index != 0 {
            let mut st = self.mips.borrow_mut();
            st.last_symbol_addr = symbol_addr.clone();
            st.last_elf_symbol = Some(symbol.clone());
        }

        let mut addend: i64 = 0;
        if self.mips.borrow().use_saved_addend {
            if self.mips.borrow().saved_addend_has_error {
                self.mark_as_error(reloc_addr, ty, symbol_index, symbol_name, "Stacked relocation failure");
                let mut st = self.mips.borrow_mut();
                st.use_saved_addend = save_value;
                st.saved_addend = 0;
                return Ok(RelocationResult::FAILURE);
            }
            addend = self.mips.borrow().saved_addend;
        } else if reloc.has_addend() {
            addend = reloc.get_addend();
        }

        // treat global GOT_PAGE relocations as GOT_DISP
        if !symbol.is_local() {
            if ty == R_MIPS_GOT_PAGE {
                ty = R_MIPS_GOT_DISP;
                addend = 0; // addend handled by GOT_OFST
            } else if ty == R_MICROMIPS_GOT_PAGE {
                ty = R_MICROMIPS_GOT_DISP;
                addend = 0;
            }
        }

        {
            let mut st = self.mips.borrow_mut();
            st.saved_addend_has_error = false;
            st.saved_addend = 0;
        }

        let mut is_gp_disp = false;
        if symbol_name == Some(MIPS_GP_DISP_SYMBOL_NAME) {
            is_gp_disp = true;
        } else if symbol_name == Some(MIPS_GP_GNU_LOCAL_SYMBOL_NAME) {
            // GP based relocation not yet supported by Java either
            self.mark_as_error(reloc_addr, ty, symbol_index, symbol_name, &format!("{MIPS_GP_GNU_LOCAL_SYMBOL_NAME} relocation not yet supported"));
            if save_value {
                self.mips.borrow_mut().saved_addend_has_error = true;
            }
            return Ok(RelocationResult::FAILURE);
        }

        let old_value = i64::from(self.mips_unshuffle(self.reloc_read_unsigned(reloc_addr, 4)? as i32, ty) as u32);

        // intermediate results are longs so they may be used with 64-bit compound relocation processing
        let mut value: i64 = 0;
        let mut new_value: i64 = 0;
        let mut write_new_value = false;
        let mut status = RelocationStatus::Partial;
        let mut byte_length = 4i32;
        let extract = self.mips_extract_addend();

        // the shared failure paths of the GOT/GP cases
        let fail_gp = |this: &Self, ty: i32| -> Result<RelocationResult, RelocFailure> {
            this.mark_as_error(reloc_addr, ty, symbol_index, symbol_name, "Failed to perform GP-based relocation");
            if save_value {
                this.mips.borrow_mut().saved_addend_has_error = true;
            }
            Ok(RelocationResult::FAILURE)
        };
        let fail_got = |this: &Self, ty: i32| -> Result<RelocationResult, RelocFailure> {
            this.mark_as_error(reloc_addr, ty, symbol_index, symbol_name, "Unable to allocate GOT entry");
            Ok(RelocationResult::FAILURE)
        };

        // GOT16 of a local symbol falls through to the CALL16 handling when it is not deferred
        let mut ty_case = ty;
        if matches!(ty, R_MIPS_GOT16 | R_MIPS16_GOT16 | R_MICROMIPS_GOT16) {
            if symbol.is_local() {
                // defer until a suitable LO16 relocation is processed
                self.mips.borrow_mut().got16.push(DeferredRelocation {
                    ty,
                    symbol: symbol.clone(),
                    reloc_addr: reloc_addr.clone(),
                    old_value,
                    addend,
                    is_gp_disp,
                });
                self.mips.borrow_mut().use_saved_addend = save_value;
                return Ok(RelocationResult::new(status, byte_length));
            }
            ty_case = R_MIPS_CALL16;
        }

        match ty_case {
            R_MIPS_GOT_OFST | R_MICROMIPS_GOT_OFST => {
                if extract {
                    addend = old_value & 0xffff;
                }
                let page_offset = (symbol_value + addend + 0x8000) & !0xffff;
                value = symbol_value + addend - page_offset;
                new_value = (old_value & !0xffff) | (value & 0xffff);
                write_new_value = true;
            }
            R_MIPS_GOT_PAGE | R_MICROMIPS_GOT_PAGE => {
                if extract {
                    addend = old_value & 0xffff;
                }
                let page_offset = (symbol_value + addend + 0x8000) & !0xffff;
                // the section GOT entry of a local symbol
                let Some(got_addr) = self.mips_section_got_address(page_offset) else { return fail_got(self, ty) };
                value = self.mips_gp_offset(got_addr.offset());
                if value == -1 {
                    return fail_gp(self, ty);
                }
                new_value = (old_value & !0xffff) | (value & 0xffff);
                write_new_value = true;
            }
            R_MIPS_GOT_DISP | R_MICROMIPS_GOT_DISP | R_MIPS_GOT_HI16 | R_MICROMIPS_GOT_HI16 => {
                let Some(got_addr) = self.mips_section_got_address(symbol_value) else { return fail_got(self, ty) };
                // the address offset within the section GOT is the symbol value
                value = self.mips_gp_offset(got_addr.offset());
                if value == -1 {
                    return fail_gp(self, ty);
                }
                let applied = if ty == R_MIPS_GOT_DISP { value & 0xffff } else { ((value + 0x8000) >> 16) & 0xffff };
                new_value = (old_value & !0xffff) | applied;
                write_new_value = true;
            }
            R_MIPS_CALL16 | R_MIPS16_CALL16 | R_MICROMIPS_CALL16 => {
                let Some(got_addr) = self.mips_section_got_address(symbol_value + addend) else { return fail_got(self, ty) };
                value = self.mips_gp_offset(got_addr.offset());
                if value == -1 {
                    return fail_gp(self, ty);
                }
                new_value = (old_value & !0xffff) | (value & 0xffff);
                write_new_value = true;
            }
            R_MIPS_CALL_HI16 | R_MICROMIPS_CALL_HI16 => {
                let Some(got_addr) = self.mips_section_got_address(symbol_value + addend) else { return fail_got(self, ty) };
                value = self.mips_gp_offset(got_addr.offset());
                if value == -1 {
                    return fail_gp(self, ty);
                }
                new_value = (old_value & !0xffff) | (((value + 0x8000) >> 16) & 0xffff);
                write_new_value = true;
            }
            R_MIPS_HI16 | R_MIPS16_HI16 | R_MICROMIPS_HI16 => {
                // verify that we have GP
                if self.mips_gp_value() == -1 {
                    self.mark_as_error(reloc_addr, ty, symbol_index, symbol_name, "Failed to perform GP-based relocation");
                    return Ok(RelocationResult::FAILURE);
                }
                // defer until a suitable LO16 relocation is processed
                self.mips.borrow_mut().hi16.push(DeferredRelocation {
                    ty,
                    symbol: symbol.clone(),
                    reloc_addr: reloc_addr.clone(),
                    old_value,
                    addend: i64::from(addend as i32),
                    is_gp_disp,
                });
            }
            R_MIPS_LO16 | R_MIPS16_LO16 | R_MICROMIPS_LO16 | R_MICROMIPS_HI0_LO16 => {
                if extract {
                    addend = i64::from((old_value & 0xffff) as u16 as i16); // 16-bit sign extended
                }
                self.mips_process_hi16_relocations(ty, symbol, addend as i32);
                self.mips_process_got16_relocations(ty, symbol, addend as i32);
                if is_gp_disp {
                    value = self.mips_gp_value();
                    if value == -1 {
                        return fail_gp(self, ty);
                    }
                    if ty == R_MIPS16_LO16 {
                        value -= offset & !0x3;
                    } else {
                        value -= offset - 4;
                    }
                } else {
                    value = i64::from(symbol_value as i32);
                }
                value += addend;
                new_value = (old_value & !0xffff) | (value & 0xffff);
                write_new_value = true;
            }
            R_MIPS_REL32 => {
                if symbol_index == 0 {
                    symbol_value = self.get_image_base_word_adjustment_offset();
                }
                value = symbol_value;
                if extract {
                    // extract the addend based upon the pointer size when saving a 64-bit addend for a packed relocation
                    addend = if save_value && self.program.get_default_pointer_size() == 8 {
                        self.mips_read_long(reloc_addr)?
                    } else {
                        i64::from(self.reloc_read_unsigned(reloc_addr, 4)? as i32)
                    };
                }
                new_value = value + addend;
                if save_value {
                    self.mips.borrow_mut().saved_addend = new_value;
                } else {
                    self.reloc_write_unsigned(reloc_addr, new_value as u32, 4)?;
                    status = RelocationStatus::Applied;
                    // possible offset-pointer use
                    if symbol_index != 0 && addend != 0 && !symbol.is_section() {
                        self.warn_external_offset_relocation(reloc_addr, symbol_addr.as_ref(), symbol_name.unwrap_or(""), addend);
                        self.apply_component_offset_pointer(reloc_addr, addend);
                    }
                }
            }
            R_MIPS_32 => {
                value = symbol_value;
                if extract {
                    addend = i64::from(self.reloc_read_unsigned(reloc_addr, 4)? as i32);
                }
                new_value = value + addend;
                if save_value {
                    self.mips.borrow_mut().saved_addend = new_value;
                } else {
                    self.reloc_write_unsigned(reloc_addr, new_value as u32, 4)?;
                    status = RelocationStatus::Applied;
                }
            }
            R_MIPS_26 | R_MIPS16_26 | R_MICROMIPS_26_S1 => {
                let shift = if ty == R_MICROMIPS_26_S1 { 1 } else { 2 };
                if extract {
                    addend = (old_value & MIPS_LOW26) << shift;
                }
                if !symbol.is_local() && !symbol.is_section() {
                    addend = i64::from(sign_extend(addend as i32, 26 + shift));
                }
                // cross-mode jump detection/handling is unsupported (as in Java)
                value = (addend + symbol_value) >> shift;
                new_value = (old_value & !MIPS_LOW26) | (value & MIPS_LOW26);
                write_new_value = true;
            }
            R_MIPS_PC21_S2 => {
                if extract {
                    addend = (old_value & MIPS_LOW21) << 2;
                }
                if !symbol.is_local() && !symbol.is_section() {
                    addend = i64::from(sign_extend(addend as i32, 21 + 2));
                }
                value = (addend + symbol_value - offset) >> 2;
                new_value = (old_value & !MIPS_LOW21) | (value & MIPS_LOW21);
                write_new_value = true;
            }
            R_MIPS_PC26_S2 => {
                if extract {
                    addend = (old_value & MIPS_LOW26) << 2;
                }
                if !symbol.is_local() && !symbol.is_section() {
                    addend = i64::from(sign_extend(addend as i32, 26 + 2));
                }
                value = (addend + symbol_value - offset) >> 2;
                new_value = (old_value & !MIPS_LOW26) | (value & MIPS_LOW26);
                write_new_value = true;
            }
            R_MIPS_PC16 => {
                if extract {
                    addend = (old_value & 0xffff) << 2;
                }
                value = symbol_value - offset + i64::from(sign_extend(addend as i32, 18));
                new_value = (old_value & !0xffff) | ((value >> 2) & 0xffff);
                write_new_value = true;
            }
            R_MIPS_64 => {
                let mut bytes = [0u8; 8];
                {
                    let memory = self.program.get_memory().ok_or("program has no memory")?;
                    if memory.get_bytes(reloc_addr, &mut bytes) != 8 {
                        return Err(format!("Unable to read bytes at {reloc_addr}").into());
                    }
                }
                if extract {
                    addend = if self.elf.is_big_endian() { i64::from_be_bytes(bytes) } else { i64::from_le_bytes(bytes) };
                }
                new_value = symbol_value.wrapping_add(addend);
                if save_value {
                    self.mips.borrow_mut().saved_addend = new_value;
                } else {
                    let out = if self.elf.is_big_endian() { new_value.to_be_bytes() } else { new_value.to_le_bytes() };
                    let mut memory = self.program.get_memory_mut().ok_or("program has no memory")?;
                    memory.set_bytes(reloc_addr, &out).map_err(|e| RelocFailure::Memory(e.to_string()))?;
                    drop(memory);
                    byte_length = 8;
                    status = RelocationStatus::Applied;

                    // possible offset-pointer use
                    let (last_addr, last_symbol) = {
                        let st = self.mips.borrow();
                        (st.last_symbol_addr.clone(), st.last_elf_symbol.clone())
                    };
                    let mut addr = symbol_addr.clone();
                    let mut name = symbol_name.unwrap_or("").to_string();
                    let mut is_section_based = symbol.is_section();
                    if symbol_index == 0 {
                        if let (Some(last_addr), Some(last_symbol)) = (last_addr, last_symbol) {
                            // handle a compound mips64 relocation
                            addr = Some(last_addr);
                            name = last_symbol.get_name_as_string().unwrap_or("").to_string();
                            is_section_based = last_symbol.is_section();
                        }
                    }
                    if let Some(addr) = addr {
                        if !is_section_based {
                            let mut offset_addend = addend;
                            if symbol_index == 0 {
                                // the addend used with a compound relocation and `lastSymbolAddr`
                                offset_addend -= addr.offset();
                            }
                            if offset_addend != 0 {
                                // create an offset-pointer and the resulting offset-reference
                                self.warn_external_offset_relocation(reloc_addr, Some(&addr), &name, offset_addend);
                                if self.elf.is64_bit() {
                                    self.apply_component_offset_pointer(reloc_addr, offset_addend);
                                }
                            }
                        }
                    }
                }
            }
            R_MIPS_HIGHER | R_MICROMIPS_HIGHER => {
                if extract {
                    addend = old_value;
                }
                addend &= 0xffff;
                value = (symbol_value + 0x0_8000_8000 + addend) >> 32 & 0xffff;
                new_value = (old_value & !0xffff) | value;
                write_new_value = true;
            }
            R_MIPS_HIGHEST | R_MICROMIPS_HIGHEST => {
                if extract {
                    addend = old_value;
                }
                addend &= 0xffff;
                value = (symbol_value + 0x0_8000_8000 + addend) >> 48 & 0xffff;
                new_value = (old_value & !0xffff) | value;
                write_new_value = true;
            }
            R_MICROMIPS_PC7_S1 => {
                if extract {
                    addend = (old_value & 0x7f0000) >> 15;
                }
                value = (((symbol_value + addend) - offset) >> 1) & 0x7f;
                new_value = (old_value & !0x7f0000) | (value << 16);
                write_new_value = true;
            }
            R_MICROMIPS_PC10_S1 => {
                if extract {
                    addend = (old_value & 0x3ff0000) >> 15;
                }
                value = (((symbol_value + addend) - offset) >> 1) & 0x3ff;
                new_value = (old_value & !0x3ff0000) | (value << 16);
                write_new_value = true;
            }
            R_MICROMIPS_PC16_S1 => {
                if extract {
                    addend = (old_value & 0xffff) << 1;
                }
                value = (((symbol_value + addend) - offset) >> 1) & 0xffff;
                new_value = (old_value & !0xffff) | value;
                write_new_value = true;
            }
            R_MIPS_GPREL16 | R_MIPS_GPREL32 | R_MIPS16_GPREL | R_MICROMIPS_GPREL16 | R_MICROMIPS_GPREL7_S2 | R_MIPS_LITERAL | R_MICROMIPS_LITERAL => {
                if extract {
                    if ty == R_MIPS_GPREL32 {
                        addend = old_value;
                    } else {
                        addend = old_value & 0xffff;
                        if ty == R_MICROMIPS_GPREL7_S2 {
                            addend <<= 2;
                        }
                        addend = i64::from(sign_extend(addend as i32, 16));
                    }
                }
                let mut gp0 = 0i64;
                if symbol.is_local() && (ty == R_MIPS_GPREL16 || ty == R_MIPS_GPREL32) {
                    gp0 = self.mips_gp0_value();
                    if gp0 == -1 {
                        self.mark_as_error(
                            reloc_addr,
                            ty,
                            symbol_index,
                            symbol_name,
                            "Failed to perform GP0-based relocation (requires .reginfo data)",
                        );
                        if save_value {
                            self.mips.borrow_mut().saved_addend_has_error = true;
                        }
                        return Ok(RelocationResult::FAILURE);
                    }
                    if gp0 == 0 {
                        gp0 = self.get_image_base_word_adjustment_offset();
                    }
                }
                let gp = self.mips_gp_value();
                if gp == -1 {
                    return fail_gp(self, ty);
                }
                value = symbol_value + addend - gp + gp0;
                let mask: i64 = if ty == R_MIPS_GPREL32 { 0xffff_ffff } else { 0xffff };
                new_value = (old_value & !mask) | (value & mask);
                write_new_value = true;
            }
            R_MIPS_SUB | R_MICROMIPS_SUB => {
                if extract {
                    addend = old_value;
                }
                new_value = symbol_value - addend;
                if save_value {
                    self.mips.borrow_mut().saved_addend = new_value;
                } else {
                    let out = if self.elf.is_big_endian() { new_value.to_be_bytes() } else { new_value.to_le_bytes() };
                    let mut memory = self.program.get_memory_mut().ok_or("program has no memory")?;
                    memory.set_bytes(reloc_addr, &out).map_err(|e| RelocFailure::Memory(e.to_string()))?;
                    byte_length = 8;
                    status = RelocationStatus::Applied;
                }
            }
            R_MIPS_COPY => {
                self.mark_as_warning(
                    reloc_addr,
                    ty,
                    symbol_index,
                    symbol_name.unwrap_or(""),
                    &format!("Runtime copy not supported ({}-bytes)", symbol.get_size()),
                );
                if save_value {
                    self.mips.borrow_mut().saved_addend_has_error = true;
                }
                return Ok(RelocationResult::UNSUPPORTED);
            }
            R_MIPS_JUMP_SLOT => {
                if save_value {
                    self.mips.borrow_mut().saved_addend = symbol_value;
                } else if self.elf.is64_bit() {
                    let out = if self.elf.is_big_endian() { symbol_value.to_be_bytes() } else { symbol_value.to_le_bytes() };
                    let mut memory = self.program.get_memory_mut().ok_or("program has no memory")?;
                    memory.set_bytes(reloc_addr, &out).map_err(|e| RelocFailure::Memory(e.to_string()))?;
                    byte_length = 8;
                } else {
                    self.reloc_write_unsigned(reloc_addr, symbol_value as u32, 4)?;
                }
                status = RelocationStatus::Applied;
            }
            R_MIPS_JALR | R_MICROMIPS_JALR => {
                let mut success = false;
                if let Some(target) = symbol_addr.as_ref() {
                    let block_name = self.program.get_memory().and_then(|m| m.get_block(target).map(|b| b.get_name().to_string()));
                    if let Some(block_name) = block_name {
                        if block_name == "EXTERNAL" {
                            self.create_external_function_linkage_impl(symbol_name.unwrap_or(""), target.clone(), None);
                            success = self.is_thunk_at(target);
                            if success {
                                // inject the appropriate JAL instruction
                                if ty == R_MICROMIPS_JALR {
                                    let offset_bits = ((symbol_value >> 1) as i32) & 0x3ff_ffff;
                                    // upper bits should really come from the delay slot (as in Java)
                                    let bits = 0xf400_0000u32 | offset_bits as u32;
                                    self.reloc_write_unsigned(reloc_addr, bits >> 16, 2)?;
                                    self.reloc_write_unsigned(&reloc_addr.add_wrap(2), bits & 0xffff, 2)?;
                                } else {
                                    let offset_bits = ((symbol_value >> 2) as i32) & 0x3ff_ffff;
                                    self.reloc_write_unsigned(reloc_addr, 0x0c00_0000u32 | offset_bits as u32, 4)?;
                                }
                                status = RelocationStatus::Applied;
                            }
                        } else {
                            // assume OK for internal function linkage
                            return Ok(RelocationResult::SKIPPED);
                        }
                    }
                }
                if !success {
                    self.mark_as_error(reloc_addr, ty, symbol_index, symbol_name, "Failed to establish external linkage");
                    return Ok(RelocationResult::FAILURE);
                }
            }
            _ => {
                self.mark_as_unhandled(reloc_addr, ty, symbol_index, symbol_name);
                if save_value {
                    self.mips.borrow_mut().saved_addend_has_error = true;
                }
                return Ok(RelocationResult::UNSUPPORTED);
            }
        }

        if write_new_value {
            if save_value {
                // save "value" as the addend of the next relocation
                self.mips.borrow_mut().saved_addend = value;
            } else {
                // every relocation that sets write_new_value establishes a 32-bit new value
                let shuffled = self.mips_shuffle(new_value as i32, ty);
                self.reloc_write_unsigned(reloc_addr, shuffled as u32, 4)?;
                status = RelocationStatus::Applied;
            }
        }
        self.mips.borrow_mut().use_saved_addend = save_value;
        Ok(RelocationResult::new(status, byte_length))
    }

    /// `memory.getLong(address)` in the image's byte order.
    fn mips_read_long(&self, address: &Address) -> Result<i64, RelocFailure> {
        let memory = self.program.get_memory().ok_or("program has no memory")?;
        let mut bytes = [0u8; 8];
        if memory.get_bytes(address, &mut bytes) != 8 {
            return Err(format!("Unable to read bytes at {address}").into());
        }
        Ok(if self.elf.is_big_endian() { i64::from_be_bytes(bytes) } else { i64::from_le_bytes(bytes) })
    }

    /// Whether the function at `address` is a thunk (the linkage `createExternalFunctionLinkage` made or found).
    fn is_thunk_at(&self, address: &Address) -> bool {
        let Some(db) = self.program.as_program_db() else { return false };
        let functions = db.get_function_store();
        let functions = functions.read().unwrap_or_else(|p| p.into_inner());
        functions.function_at(address).is_some_and(|f| f.is_thunk())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn type_names_cover_the_java_enum() {
        assert_eq!(mips_type_name(R_MIPS_HI16), Some("R_MIPS_HI16"));
        assert_eq!(mips_type_name(R_MIPS_PC32), Some("R_MIPS_PC32"));
        assert_eq!(mips_type_name(9999), None);
    }

    #[test]
    fn hi_lo_pairing_follows_the_instruction_set() {
        assert!(ElfProgramBuilder::mips_matching_hi_lo16_types(R_MIPS_HI16, R_MIPS_LO16));
        assert!(ElfProgramBuilder::mips_matching_hi_lo16_types(R_MIPS_GOT16, R_MIPS_LO16));
        assert!(ElfProgramBuilder::mips_matching_hi_lo16_types(R_MICROMIPS_HI16, R_MICROMIPS_LO16));
        assert!(!ElfProgramBuilder::mips_matching_hi_lo16_types(R_MIPS_HI16, R_MIPS16_LO16));
        assert!(!ElfProgramBuilder::mips_matching_hi_lo16_types(R_MIPS_LO16, R_MIPS_LO16));
    }

    #[test]
    fn sign_extension_matches_java() {
        assert_eq!(sign_extend(0x8000, 16), -0x8000);
        assert_eq!(sign_extend(0x7fff, 16), 0x7fff);
        assert_eq!(sign_extend(0x2000000, 26), -0x2000000);
    }
}
