//! A storage location of a symbol (`SymbolEntry` of `database.hh`).

use crate::decompiler::core::address::{Address, RangeList, SeqNum};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::ir::varnode_flags as vf;
use crate::decompiler::core::types::{TypeFactory, TypeId};

use super::ids::SymbolId;
use super::range_map::Subsort;

/// The sub-sort of a [`SymbolEntry`] among entries at the same address (`EntrySubsort`): the
/// first code address of the entry's use limit, so that entries with different use limits at one
/// storage address are distinguished. Entries of address-tied symbols have the minimal sub-sort.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntrySubsort {
    /// Index of the sub-sorting address space.
    pub use_index: i32,
    /// Offset into the sub-sorting address space.
    pub use_offset: u64,
}

impl EntrySubsort {
    /// The sub-sort given by a code address (`EntrySubsort(const Address &)`).
    pub fn from_addr(addr: &Address) -> Self {
        EntrySubsort { use_index: addr.space.index() as i32, use_offset: addr.offset }
    }
}

impl Subsort for EntrySubsort {
    const MIN: Self = EntrySubsort { use_index: 0, use_offset: 0 };
    // Greater than any real value; the offset is irrelevant (C++ leaves it uninitialised).
    const MAX: Self = EntrySubsort { use_index: 0xffff, use_offset: u64::MAX };
}

/// Which of the three 12.2 `SymbolEntry` classes an entry is (`entrytype`).
///
/// Shape: C++ derives `MapEntry`, `MapEntryConflict` (a `MapEntry`) and `DynamicEntry` from
/// `SymbolEntry` and downcasts with `isDynamic()`/`isConflict()`. Every field is held by the one
/// [`SymbolEntry`] (an entry sits in the arena by [`EntryId`](super::ids::EntryId), where a
/// closed hierarchy over one record costs nothing), and this tag says which meaning applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    /// A storage address (`MapEntry`).
    Map,
    /// A storage address that other symbols may also use at the same code point
    /// (`MapEntryConflict`): later converted to a dynamic entry.
    Conflict,
    /// A temporary or constant found by hash (`DynamicEntry`).
    Dynamic,
}

/// Where a [`Symbol`](super::symbol::Symbol) is stored, as a byte address and a size
/// (`SymbolEntry` with its `MapEntry`, `MapEntryConflict` and `DynamicEntry` subclasses).
///
/// A single symbol split across several storage locations is supported by the `offset` and `size`
/// fields. The `hash` supports *dynamic* storage, where a symbol is represented by a constant or
/// a temporary register; then the address is invalid and the storage is tied to the particular
/// p-code operators using the value.
///
/// A memory address does not have to represent the symbol across all code. The use limit
/// ([`use_limit`](Self::use_limit)) is the range of instruction addresses over which the storage
/// does represent the symbol; an empty use limit means *all* code.
#[derive(Clone, Debug)]
pub struct SymbolEntry {
    pub(crate) symbol: SymbolId,
    pub(crate) extraflags: u32,
    pub(crate) addr: Address,
    pub(crate) hash: u64,
    pub(crate) offset: i32,
    pub(crate) size: i32,
    pub(crate) uselimit: RangeList,
    pub(crate) kind: EntryKind,
    /// Is this a proper piece of the whole symbol (a part of a join) (`is_piece`)?
    pub(crate) is_piece: bool,
    /// Unique id of the p-code op defining the mapped varnode of a conflict (`uniq`).
    pub(crate) uniq: u32,
}

impl SymbolEntry {
    /// An uninitialized entry for a symbol, to be filled in by decoding or by the caller
    /// (`MapEntry(Symbol *)`): invalid address, size -1.
    pub fn unplaced(symbol: SymbolId) -> Self {
        SymbolEntry {
            symbol,
            extraflags: 0,
            addr: Address::invalid(),
            hash: 0,
            offset: 0,
            size: -1,
            uselimit: RangeList::new(),
            kind: EntryKind::Map,
            is_piece: false,
            uniq: 0,
        }
    }

    /// An uninitialized dynamic entry, to be filled in by decoding (`DynamicEntry(Symbol *)`).
    pub fn unplaced_dynamic(symbol: SymbolId) -> Self {
        SymbolEntry { kind: EntryKind::Dynamic, ..Self::unplaced(symbol) }
    }

    /// A (non-dynamic) entry covering `size` bytes from `addr`
    /// (`MapEntry(sym, exflags, ad, sz, off, use)`).
    pub fn mapped(
        symbol: SymbolId,
        extraflags: u32,
        addr: Address,
        offset: i32,
        size: i32,
        uselimit: RangeList,
    ) -> Self {
        SymbolEntry { extraflags, addr, offset, size, uselimit, ..Self::unplaced(symbol) }
    }

    /// An entry for a varnode whose storage another symbol may share at the same code point
    /// (`MapEntryConflict(sym, vn)`): the storage and size are the varnode's, the use limit is the
    /// one code address of the op that writes it (`defseq`) and `uniq` is that op's time.
    pub fn conflict(symbol: SymbolId, vn_addr: Address, vn_size: i32, defseq: &SeqNum) -> Self {
        let mut uselimit = RangeList::new();
        let a = defseq.addr();
        uselimit.insert_range(a.space, a.offset, a.offset);
        SymbolEntry {
            addr: vn_addr,
            size: vn_size,
            uselimit,
            kind: EntryKind::Conflict,
            uniq: defseq.time(),
            ..Self::unplaced(symbol)
        }
    }

    /// A dynamic entry: the storage is the temporary or constant identified by `hash`
    /// (`DynamicEntry(sym, exfl, h, off, sz, rnglist)`).
    pub fn dynamic(
        symbol: SymbolId,
        extraflags: u32,
        hash: u64,
        offset: i32,
        size: i32,
        uselimit: RangeList,
    ) -> Self {
        SymbolEntry { extraflags, hash, offset, size, uselimit, ..Self::unplaced_dynamic(symbol) }
    }

    /// Is this a proper piece of the whole symbol, one part of a join (`isPiece`)?
    pub fn is_piece(&self) -> bool {
        self.is_piece
    }

    /// Is the storage dynamic (`isDynamic`)?
    pub fn is_dynamic(&self) -> bool {
        self.kind == EntryKind::Dynamic
    }

    /// Does the storage have potential symbol conflicts (`isConflict`)?
    pub fn is_conflict(&self) -> bool {
        self.kind == EntryKind::Conflict
    }

    /// Which class of entry this is.
    pub fn kind(&self) -> EntryKind {
        self.kind
    }

    /// The id of the p-code op defining the varnode of a conflict (`MapEntryConflict::getUnique`).
    pub fn unique(&self) -> u32 {
        self.uniq
    }

    /// The symbol this is a storage location of (`getSymbol`).
    pub fn symbol(&self) -> SymbolId {
        self.symbol
    }

    /// Varnode flags specific to this storage location.
    pub fn extra_flags(&self) -> u32 {
        self.extraflags
    }

    /// All Varnode flags of this storage, given the flags of its symbol (`getAllFlags`).
    pub fn all_flags(&self, symbol_flags: u32) -> u32 {
        self.extraflags | symbol_flags
    }

    /// The offset of this storage within the symbol (`getOffset`).
    pub fn offset(&self) -> i32 {
        self.offset
    }

    /// The first byte offset of the storage (`getFirst`).
    pub fn first(&self) -> u64 {
        self.addr.offset
    }

    /// The last byte offset of the storage (`getLast`).
    pub fn last(&self) -> u64 {
        self.addr.offset.wrapping_add(self.size as i64 as u64).wrapping_sub(1)
    }

    /// The starting address (`getAddr`); invalid for dynamic storage.
    pub fn addr(&self) -> &Address {
        &self.addr
    }

    /// The hash identifying dynamic storage (`getHash`).
    pub fn hash(&self) -> u64 {
        self.hash
    }

    /// The number of bytes of this (piece of the) storage (`getSize`).
    pub fn size(&self) -> i32 {
        self.size
    }

    /// The code addresses where this storage is valid (`getUseLimit`).
    pub fn use_limit(&self) -> &RangeList {
        &self.uselimit
    }

    /// Replace the use limit (`setUseLimit`). The entry's sub-sort in its scope's map does not
    /// change.
    pub fn set_use_limit(&mut self, uselim: RangeList) {
        self.uselimit = uselim;
    }

    /// The first code address where the storage is valid, or the invalid address if the use
    /// limit is empty (`getFirstUseAddress`).
    pub fn first_use_address(&self) -> Address {
        match self.uselimit.first_range() {
            Some(r) => r.first_addr(),
            None => Address::invalid(),
        }
    }

    /// Is the symbol's storage address tied, given its flags (`isAddrTied`)?
    pub fn is_addr_tied(symbol_flags: u32) -> bool {
        symbol_flags & vf::ADDRTIED != 0
    }

    /// Is this storage valid at the code address `usepoint` (`inUse`)? An address-tied symbol is
    /// valid throughout its scope; otherwise an invalid `usepoint` never matches.
    pub fn in_use(&self, usepoint: &Address, symbol_flags: u32) -> bool {
        if Self::is_addr_tied(symbol_flags) {
            return true;
        }
        if usepoint.is_invalid() {
            return false;
        }
        self.uselimit.in_range(usepoint, 1)
    }

    /// The sub-sort of this entry in its address map (`getSubsort`).
    ///
    /// # Errors
    /// An entry of a symbol that is not address-tied must have a non-empty use limit.
    pub fn subsort(&self, symbol_flags: u32) -> CoreResult<EntrySubsort> {
        let mut res = EntrySubsort::MIN;
        if symbol_flags & vf::ADDRTIED == 0 {
            let range = self
                .uselimit
                .first_range()
                .ok_or_else(|| CoreError::low("Map entry with empty uselimit"))?;
            res.use_index = range.space.index() as i32;
            res.use_offset = range.first;
        }
        Ok(res)
    }

    /// The data-type of the piece of this storage at `inaddr` with `sz` bytes, or `None` if no
    /// valid sub-type matches (`getSizedType`). `symbol_type` is the symbol's data-type.
    pub fn sized_type(
        &self,
        symbol_type: TypeId,
        inaddr: &Address,
        sz: i32,
        types: &mut TypeFactory,
    ) -> CoreResult<Option<TypeId>> {
        let off = if self.is_dynamic() {
            self.offset
        } else {
            inaddr.offset.wrapping_sub(self.addr.offset) as i32 + self.offset
        };
        types.get_exact_piece(symbol_type, off, sz)
    }
}
