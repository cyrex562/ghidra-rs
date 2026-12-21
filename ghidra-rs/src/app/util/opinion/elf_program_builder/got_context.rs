//! `ElfGotRelocationContext`: the Global Offset Table an object module (`ET_REL`) needs for its
//! GOT-based relocations (`X86_64_ElfRelocationContext` and `AARCH64_ElfRelocationContext` both
//! extend it). The table is allocated lazily as a linkage block when the first relocation (or
//! `getGOTValue`) asks for it, one 8-byte entry per distinct symbol value, and is written out as a
//! `%got` memory block of pointers once every relocation table has been processed
//! (`ElfRelocationContext.dispose`).

use std::collections::BTreeMap;
use std::io::Cursor;

use super::{ElfProgramBuilder, BLOCK_SOURCE_NAME};
use crate::format::elf::elf_constants::{EM_AARCH64, EM_X86_64, GOT_SYMBOL_NAME};
use crate::format::elf::elf_load_helper::ElfLoadHelper;
use crate::format::elf::elf_relocation::ElfRelocation;
use crate::format::elf::elf_symbol::ElfSymbol;
use crate::format::elf::relocation::aarch64_elf_relocation_type::Aarch64ElfRelocationType as A64;
use crate::format::elf::relocation::x86_64_elf_relocation_type::X86_64ElfRelocationType as X64;
use crate::app::util::memory_block_utils;
use crate::program::model::address::range::AddressRange;
use crate::program::model::address::Address;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::pointer_data_type::PointerDataType;
use crate::util::task::DummyMonitor;
use std::sync::Arc;

/// `ElfRelocationHandler.GOT_BLOCK_NAME`.
const GOT_BLOCK_NAME: &str = "%got";
/// Every GOT entry is an 8-byte pointer in the size calculation, as in Java.
const GOT_ENTRY_SIZE: i64 = 8;

/// The state `ElfGotRelocationContext` keeps between relocations.
#[derive(Default)]
pub(super) struct GotState {
    /// `allocatedGotAddress != null`: an allocation was attempted (Java sets `NO_ADDRESS` first).
    attempted: bool,
    /// `allocatedGotLimits`.
    limits: Option<AddressRange>,
    /// `allocatedGotAddress` (`None` stands for `NO_ADDRESS` once attempted).
    address: Option<Address>,
    /// `nextAllocatedGotEntryAddress` (`None`: exhausted, or not allocated).
    next: Option<Address>,
    /// `lastAllocatedGotEntryAddress`.
    last: Option<Address>,
    /// `gotMap`: symbol value -> entry address (`None` for a failed allocation).
    map: BTreeMap<i64, Option<Address>>,
}

impl ElfProgramBuilder<'_> {
    /// `requiresGotEntry` of `X86_64_ElfRelocationContext` / `AARCH64_ElfRelocationContext`.
    fn requires_got_entry(&self, reloc: &ElfRelocation) -> bool {
        let ty = reloc.get_type();
        match self.elf.e_machine() as u16 {
            EM_X86_64 => [X64::R_X86_64_GOTPCREL, X64::R_X86_64_GOTPCREL64, X64::R_X86_64_GOTPCRELX, X64::R_X86_64_REX_GOTPCRELX]
                .iter()
                .any(|t| t.type_id_value() == ty),
            EM_AARCH64 => [
                A64::R_AARCH64_P32_ADR_GOT_PAGE,
                A64::R_AARCH64_P32_LD32_GOT_LO12_NC,
                A64::R_AARCH64_ADR_GOT_PAGE,
                A64::R_AARCH64_LD64_GOT_LO12_NC,
            ]
            .iter()
            .any(|t| t.type_id_value() == ty),
            _ => false,
        }
    }

    /// `computeRequiredGotSize`.
    fn compute_required_got_size(&self) -> i64 {
        let mut unique: std::collections::BTreeSet<i64> = std::collections::BTreeSet::new();
        for table in self.elf.get_relocation_tables() {
            let Some(symbols) = table.get_associated_symbol_table() else { continue };
            for reloc in table.get_relocations() {
                let index = reloc.get_symbol_index();
                if !self.requires_got_entry(reloc) || index == 0 {
                    continue;
                }
                let Some(symbol) = symbols.get_symbol(index) else { continue };
                unique.insert(self.get_symbol_value(symbol));
            }
        }
        std::cmp::max(GOT_ENTRY_SIZE, unique.len() as i64 * GOT_ENTRY_SIZE)
    }

    /// `ElfRelocationContext.getSymbolValue`: the word offset of the symbol's program address, or 0.
    fn get_symbol_value(&self, symbol: &ElfSymbol) -> i64 {
        self.get_elf_symbol_address(symbol).map_or(0, |a| a.addressable_word_offset())
    }

    /// `findGotElfSymbol`.
    fn find_got_elf_symbol(&self) -> Option<ElfSymbol> {
        for table in self.elf.get_symbol_tables() {
            for symbol in table.get_symbols() {
                if symbol.get_name_as_string() == Some(GOT_SYMBOL_NAME) {
                    return Some(symbol.clone());
                }
            }
        }
        None
    }

    /// `allocateGot`: the address of the allocated GOT, or `None` when it could not be allocated.
    fn allocate_got(&self) -> Option<Address> {
        if self.got.borrow().attempted {
            return self.got.borrow().address.clone();
        }
        self.got.borrow_mut().attempted = true;
        let got_symbol = self.find_got_elf_symbol();
        if got_symbol.is_none() && !self.elf.is_relocatable() {
            self.log(&format!("GOT allocatiom failed. {GOT_SYMBOL_NAME} not defined"));
            return None;
        }
        if got_symbol.as_ref().is_some_and(|s| s.get_value() != 0) {
            self.log(&format!("GOT allocatiom failed. {GOT_SYMBOL_NAME} already defined"));
            return None;
        }
        let alignment = self.elf.get_load_adapter().get_linkage_block_alignment();
        let size = self.compute_required_got_size();
        let limits = self.allocate_linkage_block_impl(alignment, size as i32, GOT_BLOCK_NAME);
        if let Some(limits) = limits.filter(|l| l.min_address().offset() < i64::from(i32::MAX)) {
            // NOTE: GOT must fall within first 32-bit segment
            if let Some(symbol) = got_symbol {
                // remember where GOT was allocated
                let _ = self.create_symbol_impl(limits.min_address().clone(), GOT_SYMBOL_NAME, true, false, None);
                self.symbol_map.borrow_mut().insert(symbol, limits.min_address().clone());
            }
            let address = limits.min_address().clone();
            {
                let mut state = self.got.borrow_mut();
                state.address = Some(address.clone());
                state.next = Some(address.clone());
                state.limits = Some(limits);
            }
            self.log(&format!("Created {GOT_BLOCK_NAME} block required for GOT relocation processing"));
            return Some(address);
        }
        self.log("Failed to allocate GOT block required for relocation processing");
        None
    }

    /// `getGOTValue` of the GOT context: the program's GOT (`DT_PLTGOT` / `_GLOBAL_OFFSET_TABLE_`),
    /// else the GOT allocated for this object module.
    pub(super) fn got_value_or_allocate(&self) -> Option<i64> {
        self.get_got_value().or_else(|| self.allocate_got().map(|a| a.offset()))
    }

    /// `getNextAllocatedGotEntryAddress`: `None` is `Address.NO_ADDRESS`.
    fn next_allocated_got_entry_address(&self) -> Option<Address> {
        if self.got.borrow().next.is_none() && !self.got.borrow().attempted {
            self.allocate_got()?;
        }
        let mut state = self.got.borrow_mut();
        let addr = state.next.clone()?;
        let limits = state.limits.clone()?;
        let pointer_size = self.program.get_default_pointer_size() as i64;
        match addr.add_no_wrap(pointer_size - 1) {
            Ok(last) if limits.contains(&last) => {
                // entry fits in got - update and return entry address
                state.next = match last.add_no_wrap(1) {
                    Ok(next) if limits.contains(&next) => Some(next),
                    _ => None, // allocated got space fully consumed
                };
                state.last = Some(last);
                Some(addr)
            }
            _ => {
                // insufficient space in got - fail future allocation attempts
                state.next = None;
                None
            }
        }
    }

    /// `getGotEntryAddress`: get or allocate the GOT entry for the symbol's value.
    pub(super) fn get_got_entry_address(&self, symbol: &ElfSymbol) -> Option<Address> {
        let mut value = self.get_symbol_value(symbol);
        if value == 0 && symbol.get_name_as_string() == Some(GOT_SYMBOL_NAME) {
            if let Some(got) = self.get_elf_symbol_address(symbol).or_else(|| self.allocate_got()) {
                value = got.offset();
            }
        }
        let cached = self.got.borrow().map.get(&value).cloned();
        let addr = match cached {
            Some(addr) => addr,
            None => {
                let addr = self.next_allocated_got_entry_address();
                if self.got.borrow().limits.is_some() {
                    self.got.borrow_mut().map.insert(value, addr.clone());
                }
                addr
            }
        };
        addr
    }

    /// `ElfGotRelocationContext.createGot` (run from `dispose`): flush the allocated entries to a
    /// new `%got` block of pointers.
    pub(super) fn create_got(&self) {
        let (address, last, entries) = {
            let state = self.got.borrow();
            let (Some(address), Some(last)) = (state.address.clone(), state.last.clone()) else { return };
            let entries: Vec<(i64, Address)> =
                state.map.iter().filter_map(|(value, addr)| addr.clone().map(|a| (*value, a))).collect();
            (address, last, entries)
        };
        let size = last.subtract(&address) + 1;
        let mut bytes = vec![0u8; size as usize];
        let big_endian = self.elf.is_big_endian();
        for (value, addr) in &entries {
            let at = addr.subtract(&address) as usize;
            let encoded = if big_endian { value.to_be_bytes() } else { value.to_le_bytes() };
            bytes[at..at + 8].copy_from_slice(&encoded);
        }
        let block = memory_block_utils::create_initialized_block_from_stream(
            self.program.as_ref(),
            false,
            GOT_BLOCK_NAME,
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
            Ok(Some(block)) => {
                // Mark block as an artificial fabrication
                block.write().unwrap_or_else(|p| p.into_inner()).set_artificial(true);
            }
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
}
