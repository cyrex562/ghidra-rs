//! The program's code and reference stores read together, for the block models and
//! [`FollowFlow`](super::follow_flow::FollowFlow).
//!
//! Java's block models hold `Listing`, `ReferenceManager` and `SymbolTable` and call `Instruction`
//! objects. Here an instruction is a small owned [`Instr`] (its flow facts, resolved once against
//! the [`ListingStore`]) and the stores are read through [`FlowView`], which holds the read locks
//! for one query. Lock order: symbols, listing, references (the dynamic symbol source takes the
//! listing then the references while holding the symbols).

use std::sync::{Arc, RwLock, RwLockReadGuard};

use crate::program::database::code::listing_store::{DefinedData, InstructionId, ListingStore};
use crate::program::database::mem::MemoryMapDB;
use crate::program::database::program_db::ProgramDB;
use crate::program::database::references::reference_store::{ReferenceRecord, ReferenceStore};
use crate::program::database::symbol::symbol_manager::SymbolManagerDB;
use crate::program::model::address::Address;
use crate::program::model::lang::language::Language;
use crate::program::model::listing::instruction_record::InstructionView;
use crate::program::model::mem::Memory;
use crate::program::model::symbol::{RefType, Reference};

/// Shared handles to the stores of one program; cheap to clone and `'static`.
#[derive(Clone)]
pub(crate) struct ProgramHandles {
    listing: Arc<RwLock<ListingStore>>,
    references: Arc<RwLock<ReferenceStore>>,
    symbols: Arc<RwLock<SymbolManagerDB>>,
    memory: Arc<dyn Memory>,
    alignment: i32,
    big_endian: bool,
}

impl ProgramHandles {
    pub(crate) fn of(program: &ProgramDB) -> Self {
        ProgramHandles {
            listing: program.get_listing_store(),
            references: program.get_reference_store(),
            symbols: program.get_symbol_table(),
            memory: MemoryMapDB::as_memory(&program.get_memory()),
            alignment: program.get_language().get_instruction_alignment().max(1),
            big_endian: program.get_language().is_big_endian(),
        }
    }

    /// Read-locks the stores for a query.
    pub(crate) fn lock(&self) -> FlowView<'_> {
        let symbols = self.symbols.read().unwrap_or_else(|p| p.into_inner());
        let listing = self.listing.read().unwrap_or_else(|p| p.into_inner());
        let references = self.references.read().unwrap_or_else(|p| p.into_inner());
        FlowView { symbols, listing, references, memory: self.memory.as_ref(), alignment: self.alignment, big_endian: self.big_endian }
    }

    pub(crate) fn memory(&self) -> &Arc<dyn Memory> {
        &self.memory
    }

    /// The symbol table, for queries that may fall back to dynamic symbols (which lock the
    /// listing themselves, so no [`FlowView`] may be held).
    pub(crate) fn symbols(&self) -> &Arc<RwLock<SymbolManagerDB>> {
        &self.symbols
    }
}

/// An instruction's flow facts, as `Instruction` answers them.
#[derive(Debug, Clone)]
pub(crate) struct Instr {
    pub id: InstructionId,
    pub min: Address,
    pub max: Address,
    pub flow_type: RefType,
    pub fall_through: Option<Address>,
    pub has_fallthrough: bool,
    pub delay_slot_depth: i32,
    pub in_delay_slot: bool,
}

/// The stores, read-locked.
pub(crate) struct FlowView<'g> {
    pub symbols: RwLockReadGuard<'g, SymbolManagerDB>,
    pub listing: RwLockReadGuard<'g, ListingStore>,
    pub references: RwLockReadGuard<'g, ReferenceStore>,
    memory: &'g dyn Memory,
    alignment: i32,
    big_endian: bool,
}

impl FlowView<'_> {
    pub(crate) fn alignment(&self) -> i32 {
        self.alignment
    }

    pub(crate) fn instr(&self, id: InstructionId) -> Instr {
        let record = self.listing.record(id);
        let snapshot = self.listing.snapshot(id, self.memory);
        let view = InstructionView::new(record, &snapshot);
        let min = record.address().clone();
        Instr {
            id,
            max: min.add_wrap(i64::from(record.length()) - 1),
            min,
            flow_type: view.flow_type(),
            fall_through: view.fall_through(),
            has_fallthrough: view.has_fallthrough(),
            delay_slot_depth: view.delay_slot_depth(),
            in_delay_slot: view.is_in_delay_slot(),
        }
    }

    /// Whether program memory has a byte at `addr` (undefined data exists exactly there).
    pub(crate) fn memory_contains(&self, addr: &Address) -> bool {
        self.memory.contains(addr)
    }

    /// A pointer's value, read from program memory now.
    pub(crate) fn pointer_value(&self, data: &DefinedData) -> Option<Address> {
        data.pointer_value(self.memory, self.big_endian)
    }

    pub(crate) fn instruction_at(&self, addr: &Address) -> Option<Instr> {
        self.listing.instruction_at(addr).map(|id| self.instr(id))
    }

    pub(crate) fn instruction_containing(&self, addr: &Address) -> Option<Instr> {
        self.listing.instruction_containing(addr).map(|id| self.instr(id))
    }

    pub(crate) fn instruction_after(&self, addr: &Address) -> Option<Instr> {
        self.listing.instruction_after(addr).map(|id| self.instr(id))
    }

    /// `Instruction.getNext()`.
    pub(crate) fn next_instruction(&self, instr: &Instr) -> Option<Instr> {
        self.instruction_after(&instr.min)
    }

    pub(crate) fn data_at(&self, addr: &Address) -> Option<&DefinedData> {
        self.listing.defined_data_at(addr)
    }

    pub(crate) fn data_containing(&self, addr: &Address) -> Option<&DefinedData> {
        self.listing.defined_data_containing(addr)
    }

    /// `SymbolTable.hasSymbol`: a stored symbol, or (for memory addresses) any reference to it
    /// (which gives it a dynamic label).
    pub(crate) fn has_symbol(&self, addr: &Address) -> bool {
        self.symbols.has_stored_symbol(addr) || (addr.is_memory_address() && self.references.has_references_to(addr))
    }

    /// `ReferenceManager.hasFlowReferencesFrom`.
    pub(crate) fn has_flow_references_from(&self, from: &Address) -> bool {
        self.references.references_from(from).iter().any(|r| r.reference_type().is_flow())
    }

    pub(crate) fn references_from(&self, from: &Address) -> Vec<ReferenceRecord> {
        self.references.references_from(from)
    }

    pub(crate) fn references_to(&self, to: &Address) -> Vec<ReferenceRecord> {
        self.references.references_to(to)
    }

    /// Port of `InstructionDB.getFallFrom()`: the address of the instruction that falls into
    /// `instr` (the delayed instruction, for one in a delay slot), if any.
    pub(crate) fn fall_from(&self, instr: &Instr) -> Option<Address> {
        let mut cur = instr.clone();
        loop {
            let before = cur.min.subtract_no_wrap(i64::from(self.alignment)).ok()?;
            cur = self.instruction_containing(&before)?;
            if !(cur.in_delay_slot && (!cur.has_fallthrough || !self.has_symbol(&cur.min))) {
                break;
            }
        }
        if instr.in_delay_slot {
            if !cur.has_fallthrough && self.has_symbol(&instr.min) {
                return None;
            }
            return Some(cur.min);
        }
        match &cur.fall_through {
            Some(f) if *f == instr.min => Some(cur.min),
            _ => None,
        }
    }

    /// `instr` backed up over delay slots to the delayed instruction (the loop shared by
    /// `getFlowType` and the destination iterator); a delay slot with no fall-from stops there,
    /// as Java does after its warning.
    pub(crate) fn skip_back_over_delay_slots(&self, mut instr: Instr) -> Instr {
        while instr.in_delay_slot {
            let Some(from) = self.fall_from(&instr) else { break };
            match self.instruction_containing(&from) {
                Some(prev) => instr = prev,
                None => break,
            }
        }
        instr
    }
}
