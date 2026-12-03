//! Adding, changing and removing symbols and their storage entries (the mutating half of
//! `Scope` / `ScopeInternal`).

use crate::decompiler::core::address::{Address, RangeList, SeqNum};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::ir::varnode_flags as vf;
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::core::types::{Metatype, TypeFactory, TypeId};

use super::db::Database;
use super::ids::{EntryId, FuncId, ScopeId, SymbolId};
use super::scope::NameTree;
use super::scope::ScopeBacking;
use super::symbol::{category, Symbol, SymbolKind, SYMBOL_ID_BASE};
use super::symbol_entry::SymbolEntry;

/// The attributes `setAttribute` and `clearAttribute` may change.
const SETTABLE_ATTRIBUTES: u32 = vf::TYPELOCK
    | vf::NAMELOCK
    | vf::READONLY
    | vf::INCIDENTAL_COPY
    | vf::NOLOCALALIAS
    | vf::VOLATIL
    | vf::INDIRECTSTORAGE
    | vf::HIDDENRETPARM;

/// Insert a symbol into a name tree, assigning the de-duplication id that distinguishes it from
/// symbols with the same name (`insertNameTree`). Returns the id.
pub(crate) fn insert_name_tree(tree: &mut NameTree, name: &str, sym: SymbolId) -> u32 {
    if !tree.contains_key(&(name.to_string(), 0)) {
        tree.insert((name.to_string(), 0), sym);
        return 0;
    }
    // Last symbol with this name
    let last = tree
        .range((name.to_string(), 0)..=(name.to_string(), u32::MAX))
        .next_back()
        .map(|(k, _)| k.1)
        .unwrap_or(0);
    let dedup = last.wrapping_add(1);
    tree.insert((name.to_string(), dedup), sym);
    dedup
}

/// The key of the first symbol with a given name (`findFirstByName`).
pub(crate) fn find_first_by_name(tree: &NameTree, nm: &str) -> Option<(String, u32)> {
    let (k, _) = tree.range((nm.to_string(), 0)..).next()?;
    if k.0 == nm {
        Some(k.clone())
    } else {
        None
    }
}

/// A name for a symbol that has none, unique in the tree: `$$undef` and eight hex digits
/// (`buildUndefinedName`).
pub(crate) fn build_undefined_name(tree: &NameTree) -> CoreResult<String> {
    // Last symbol ordered before "$$undefz"
    let probe = ("$$undefz".to_string(), 0u32);
    let mut cand = tree.range(..probe.clone()).next_back();
    if cand.is_none() {
        // C++ keeps the iterator at begin() if nothing is ordered before the probe
        cand = tree.range(probe..).next();
    }
    if let Some(((symname, _), _)) = cand {
        if symname.len() == 15 && symname.starts_with("$$undef") {
            let digits: String = symname[7..15].chars().take_while(|c| c.is_ascii_hexdigit()).collect();
            let uniq = if digits.is_empty() { 0 } else { u32::from_str_radix(&digits, 16).unwrap_or(0) };
            if uniq == u32::MAX {
                return Err(CoreError::low("Error creating undefined name"));
            }
            return Ok(format!("$$undef{:08x}", uniq + 1));
        }
    }
    Ok("$$undef00000000".to_string())
}

impl Database {
    /// The scope that the symbols created in `scope` report as their owner (`Scope::owner`):
    /// the scope itself unless it is a cache for another.
    pub fn owner_of(&self, scope: ScopeId) -> ScopeId {
        self.scopes[scope].owner.unwrap_or(scope)
    }

    /// Put a pre-built symbol into the name map of a scope (`addSymbolInternal`), assigning it
    /// an id if it has none, an undefined name if it has no name, and its place in its category.
    ///
    /// # Errors
    /// A symbol with a zero-size data-type.
    pub fn add_symbol_internal(
        &mut self,
        scope: ScopeId,
        mut sym: Symbol,
        types: &TypeFactory,
    ) -> CoreResult<SymbolId> {
        let scope = self.table_scope(scope);
        let sc = &mut self.scopes[scope];
        if sym.symbol_id == 0 {
            sym.symbol_id = SYMBOL_ID_BASE + ((sc.unique_id & 0xffff) << 40) + sc.next_unique_id;
            sc.next_unique_id += 1;
        }
        if sym.name.is_empty() {
            sym.name = build_undefined_name(&sc.nametree)?;
            sym.display_name = sym.name.clone();
        }
        if types.get(sym.type_id).size() < 1 {
            return Err(CoreError::low(format!("{} symbol created with zero size type", sym.name)));
        }
        let cat = sym.category;
        let name = sym.name.clone();
        let id = self.symbols.insert(sym);
        let dedup = insert_name_tree(&mut sc.nametree, &name, id);
        let sym = &mut self.symbols[id];
        sym.name_dedup = dedup;
        if cat >= 0 {
            let cat = cat as usize;
            while sc.category.len() <= cat {
                sc.category.push(Vec::new());
            }
            let list = &mut sc.category[cat];
            if cat > 0 {
                sym.catindex = list.len() as u16;
            }
            while list.len() <= sym.catindex as usize {
                list.push(None);
            }
            list[sym.catindex as usize] = Some(id);
        }
        Ok(id)
    }

    /// Create the symbol `nm` of type `ct` in a scope without mapping it to an address
    /// (`Scope::addSymbol(nm, ct)`).
    pub fn add_symbol(
        &mut self,
        scope: ScopeId,
        nm: &str,
        ct: TypeId,
        types: &TypeFactory,
    ) -> CoreResult<SymbolId> {
        let sym = Symbol::new(self.owner_of(scope), nm, ct);
        self.add_symbol_internal(scope, sym, types)
    }

    /// Create a symbol with a single mapping: a storage address and the code address that
    /// accesses the symbol there, which may be invalid (`Scope::addSymbol(nm, ct, addr, usepoint)`).
    pub fn add_symbol_at(
        &mut self,
        scope: ScopeId,
        nm: &str,
        ct: TypeId,
        addr: &Address,
        usepoint: &Address,
        spaces: &AddrSpaceManager,
        types: &TypeFactory,
    ) -> CoreResult<EntryId> {
        let ct = types.stripped(ct).unwrap_or(ct);
        let sym = Symbol::new(self.owner_of(scope), nm, ct);
        let sid = self.add_symbol_internal(scope, sym, types)?;
        self.add_map_point(scope, sid, addr, usepoint, spaces, types)
    }

    /// Map the whole of a symbol to an address, valid at one code address or, if `usepoint` is
    /// invalid, everywhere in the scope (`Scope::addMapPoint`).
    pub fn add_map_point(
        &mut self,
        scope: ScopeId,
        sym: SymbolId,
        addr: &Address,
        usepoint: &Address,
        spaces: &AddrSpaceManager,
        types: &TypeFactory,
    ) -> CoreResult<EntryId> {
        let mut entry = SymbolEntry::unplaced(sym);
        if !usepoint.is_invalid() {
            entry.uselimit.insert_range(usepoint.space, usepoint.offset, usepoint.offset);
        }
        entry.addr = *addr;
        self.add_map(scope, entry, spaces, types)
    }

    /// Integrate an unintegrated storage entry into a scope's maps (`Scope::addMap`).
    ///
    /// The entry's `offset`, `size` and extra flags are filled in: it is taken to map the entire
    /// symbol. Symbol properties follow from the scope: a symbol in a global scope is
    /// persistent, so is one in a local scope whose address the global scope owns; an entry
    /// with an empty use limit makes the symbol address tied and picks up the memory properties
    /// of the address. A join address is unravelled into one extra entry per piece, each marked as
    /// a piece; the pieces carry the high/low precision flags only when the symbol's data-type is
    /// a single primitive.
    ///
    /// # Errors
    /// The entry is dynamic (use [`add_dynamic`](Self::add_dynamic)); the range extends beyond
    /// its address space.
    pub fn add_map(
        &mut self,
        scope: ScopeId,
        mut entry: SymbolEntry,
        spaces: &AddrSpaceManager,
        types: &TypeFactory,
    ) -> CoreResult<EntryId> {
        if entry.is_dynamic() {
            return Err(CoreError::low("Dynamic entry added as a map entry"));
        }
        let sym = entry.symbol;
        if self.scopes[scope].is_global() {
            self.symbols[sym].flags |= vf::PERSIST;
        }
        // If this is not a global scope, but the address is in the global discovery range
        // we still mark the symbol as persistent
        if let Some(glb) = self.global {
            if self.in_scope(glb, &entry.addr, 1, &Address::invalid()) {
                self.symbols[sym].flags |= vf::PERSIST;
                entry.uselimit.clear(); // FIXME in C++: kludge for incorrectly generated XML
            }
        }
        entry.extraflags = vf::MAPPED;
        entry.offset = 0;
        entry.size = self.symbols[sym].bytes_consumed(types);
        if entry.uselimit.is_empty() {
            self.symbols[sym].flags |= vf::ADDRTIED;
            // Global properties (like readonly and volatile) can only happen if use is not limited
            let props = self.get_property(&entry.addr);
            self.symbols[sym].flags |= props;
        }
        let (addr, uselimit) = (entry.addr, entry.uselimit.clone());
        let res = self.add_map_entry_internal(scope, entry, spaces, types)?;
        if addr.is_join(spaces) {
            // Add extra entries for each of the pieces
            let rec = spaces.find_join(addr.offset)?;
            let num = rec.num_pieces();
            let bigendian = addr.is_big_endian(spaces);
            let pieces: Vec<_> = (0..num).map(|i| *rec.piece(i)).collect();
            let primitive = types.is_primitive_whole(self.symbols[sym].type_id);
            let mut off = 0i32;
            for j in 0..num {
                let i = if bigendian { j } else { num - 1 - j }; // Take pieces in endian order
                let vdat = pieces[i];
                let mut exfl = 0;
                if primitive {
                    exfl = if i == 0 {
                        vf::PRECISHI // i==0 is most significant
                    } else if i == num - 1 {
                        vf::PRECISLO
                    } else {
                        vf::PRECISLO | vf::PRECISHI // Middle pieces have both flags set
                    };
                }
                // NOTE: the mapped flag is not turned on for the pieces
                let mut piece = SymbolEntry::mapped(sym, exfl, vdat.addr(), off, vdat.size as i32, uselimit.clone());
                piece.is_piece = true;
                self.add_map_entry_internal(scope, piece, spaces, types)?;
                off += vdat.size as i32;
            }
        }
        Ok(res)
    }

    /// Integrate an unintegrated dynamic entry into a scope (`Scope::addDynamic`): its offset,
    /// size and flags are filled in, and the symbol is persistent in a global scope.
    ///
    /// # Errors
    /// The entry is not dynamic.
    pub fn add_dynamic(&mut self, scope: ScopeId, mut entry: SymbolEntry, types: &TypeFactory) -> CoreResult<EntryId> {
        if !entry.is_dynamic() {
            return Err(CoreError::low("Map entry added as a dynamic entry"));
        }
        let sym = entry.symbol;
        if self.scopes[scope].is_global() {
            self.symbols[sym].flags |= vf::PERSIST;
        }
        entry.size = self.symbols[sym].bytes_consumed(types);
        entry.extraflags = vf::MAPPED;
        entry.offset = 0;
        self.add_dynamic_entry_internal(scope, entry, types)
    }

    /// Create a symbol that maps to a varnode whose storage another symbol may share at the same
    /// code point, with the one entry for the varnode (`Scope::addSymbolWithConflict`). The varnode
    /// must be written; `defseq` is the sequence number of the op that writes it.
    ///
    /// # Errors
    /// The symbol cannot be added.
    #[allow(clippy::too_many_arguments)]
    pub fn add_symbol_with_conflict(
        &mut self,
        scope: ScopeId,
        nm: &str,
        ct: TypeId,
        vn_addr: &Address,
        vn_size: i32,
        defseq: &SeqNum,
        spaces: &AddrSpaceManager,
        types: &TypeFactory,
    ) -> CoreResult<EntryId> {
        let ct = types.stripped(ct).unwrap_or(ct);
        let sym = Symbol::new(self.owner_of(scope), nm, ct);
        let sid = self.add_symbol_internal(scope, sym, types)?;
        self.add_map(scope, SymbolEntry::conflict(sid, *vn_addr, vn_size, defseq), spaces, types)
    }

    /// Create a storage entry for a symbol from a memory range (`addMapInternal`).
    ///
    /// # Errors
    /// The range extends beyond the end of its address space, or the symbol is not
    /// address-tied and the use limit is empty.
    #[allow(clippy::too_many_arguments)]
    pub fn add_map_internal(
        &mut self,
        scope: ScopeId,
        sym: SymbolId,
        exfl: u32,
        addr: &Address,
        off: i32,
        sz: i32,
        uselim: RangeList,
        spaces: &AddrSpaceManager,
        types: &TypeFactory,
    ) -> CoreResult<EntryId> {
        let entry = SymbolEntry::mapped(sym, exfl, *addr, off, sz, uselim);
        self.add_map_entry_internal(scope, entry, spaces, types)
    }

    /// Put a prepared storage entry into the range map of its address space
    /// (`addMapInternal(sym, entry)`).
    fn add_map_entry_internal(
        &mut self,
        scope: ScopeId,
        entry: SymbolEntry,
        spaces: &AddrSpaceManager,
        types: &TypeFactory,
    ) -> CoreResult<EntryId> {
        let table = self.table_scope(scope);
        let (sym, addr, sz) = (entry.symbol, entry.addr, entry.size);
        let lastaddress = addr.add(spaces, sz as i64 - 1);
        if lastaddress.offset < addr.offset {
            return Err(CoreError::low(format!(
                "Symbol {} extends beyond the end of the address space",
                self.symbols[sym].name
            )));
        }
        let subsort = entry.subsort(self.symbols[sym].flags)?;
        let eid = self.entries.insert(entry);
        self.scopes[table]
            .entry_map_mut(addr.space.index())
            .insert(eid, addr.offset, lastaddress.offset, subsort);
        self.note_new_entry(table, sym, eid, sz, types);
        if matches!(self.scopes[scope].backing, ScopeBacking::ProgramNamespace) {
            // `ScopeGhidraNamespace::addMapInternal`: the namespace owns what it maps, so that
            // `mapScope` finds it again
            self.add_range(scope, addr.space, addr.offset, lastaddress.offset);
        }
        Ok(eid)
    }

    /// Create a storage entry for a symbol from a dynamic hash (`addDynamicMapInternal`).
    #[allow(clippy::too_many_arguments)]
    pub fn add_dynamic_map_internal(
        &mut self,
        scope: ScopeId,
        sym: SymbolId,
        exfl: u32,
        hash: u64,
        off: i32,
        sz: i32,
        uselim: RangeList,
        types: &TypeFactory,
    ) -> CoreResult<EntryId> {
        self.add_dynamic_entry_internal(scope, SymbolEntry::dynamic(sym, exfl, hash, off, sz, uselim), types)
    }

    /// Put a prepared dynamic entry into the scope (`addDynamicMapInternal(sym, entry)`).
    fn add_dynamic_entry_internal(
        &mut self,
        scope: ScopeId,
        entry: SymbolEntry,
        types: &TypeFactory,
    ) -> CoreResult<EntryId> {
        let scope = self.table_scope(scope);
        let (sym, sz) = (entry.symbol, entry.size);
        let eid = self.entries.insert(entry);
        self.scopes[scope].dynamicentry.push(eid);
        self.note_new_entry(scope, sym, eid, sz, types);
        Ok(eid)
    }

    /// Record a new entry in its symbol and count it if it maps the whole symbol.
    fn note_new_entry(&mut self, scope: ScopeId, sym: SymbolId, eid: EntryId, sz: i32, types: &TypeFactory) {
        let s = &mut self.symbols[sym];
        s.mapentry.push(eid);
        if sz == types.get(s.type_id).size() {
            s.whole_count += 1;
            if s.whole_count == 2 {
                self.scopes[scope].multi_entry_set.insert((s.name.clone(), s.name_dedup), sym);
            }
        }
    }

    /// Create a function symbol at an address, mapped for the whole scope (`addFunction`). The
    /// `Funcdata` is created later (D13) and attached with
    /// [`set_symbol_function`](Self::set_symbol_function).
    pub fn add_function(
        &mut self,
        scope: ScopeId,
        addr: &Address,
        nm: &str,
        spaces: &AddrSpaceManager,
        types: &mut TypeFactory,
    ) -> CoreResult<SymbolId> {
        if let Some(overlap) = self.query_container(scope, addr, 1, &Address::invalid()) {
            let osym = self.entries[overlap].symbol;
            let msg = format!("Function {nm} overlaps object: {}", self.symbols[osym].name);
            self.warnings.push(msg);
        }
        let sym = Symbol::function(self.owner_of(scope), nm, self.min_funcsymbol_size, types)?;
        let sid = self.add_symbol_internal(scope, sym, types)?;
        // Map symbol to base address of function; there is no limit on the applicability of the map
        self.add_map_point(scope, sid, addr, &Address::invalid(), spaces, types)?;
        Ok(sid)
    }

    /// Create an external reference at an address: a symbol that holds a reference address to
    /// the actual function (`addExternalRef`).
    pub fn add_external_ref(
        &mut self,
        scope: ScopeId,
        addr: &Address,
        refaddr: &Address,
        nm: &str,
        spaces: &AddrSpaceManager,
        types: &mut TypeFactory,
    ) -> CoreResult<SymbolId> {
        let sym = Symbol::extern_ref(self.owner_of(scope), *refaddr, nm, types, spaces)?;
        let sid = self.add_symbol_internal(scope, sym, types)?;
        self.add_map_point(scope, sid, addr, &Address::invalid(), spaces, types)?;
        // Even if the external reference is in a readonly region, treat it as not readonly,
        // as the value in the image probably isn't valid
        self.symbols[sid].flags &= !vf::READONLY;
        Ok(sid)
    }

    /// Create a code label at an address (`addCodeLabel`).
    pub fn add_code_label(
        &mut self,
        scope: ScopeId,
        addr: &Address,
        nm: &str,
        spaces: &AddrSpaceManager,
        types: &mut TypeFactory,
    ) -> CoreResult<SymbolId> {
        if let Some(overlap) = self.query_container(scope, addr, 1, addr) {
            let osym = self.entries[overlap].symbol;
            if !matches!(self.symbols[osym].kind, SymbolKind::Function { .. }) {
                // Overlapping with something that isn't a function body
                let msg = format!("Codelabel {nm} overlaps object: {}", self.symbols[osym].name);
                self.warnings.push(msg);
            }
        }
        let sym = Symbol::label(self.owner_of(scope), nm, types)?;
        let sid = self.add_symbol_internal(scope, sym, types)?;
        self.add_map_point(scope, sid, addr, &Address::invalid(), spaces, types)?;
        Ok(sid)
    }

    /// The use limit holding the one code address `addr`, empty if it is invalid.
    fn single_use_limit(addr: &Address) -> RangeList {
        let mut rnglist = RangeList::new();
        if !addr.is_invalid() {
            rnglist.insert_range(addr.space, addr.offset, addr.offset);
        }
        rnglist
    }

    /// Create a dynamically mapped symbol attached to a specific data-flow: a name and type, the
    /// code address where it is used, and the dynamic hash (`addDynamicSymbol`).
    pub fn add_dynamic_symbol(
        &mut self,
        scope: ScopeId,
        nm: &str,
        ct: TypeId,
        caddr: &Address,
        hash: u64,
        types: &TypeFactory,
    ) -> CoreResult<SymbolId> {
        let sym = Symbol::new(self.owner_of(scope), nm, ct);
        let sid = self.add_symbol_internal(scope, sym, types)?;
        let size = types.get(ct).size();
        self.add_dynamic_map_internal(
            scope,
            sid,
            vf::MAPPED,
            hash,
            0,
            size,
            Self::single_use_limit(caddr),
            types,
        )?;
        Ok(sid)
    }

    /// Create a symbol that forces display conversion on a constant: `nm` may be empty for an
    /// integer conversion, `format` is the conversion, `value` the constant, `addr` the address
    /// of the op reading it and `hash` the dynamic hash identifying it (`addEquateSymbol`).
    pub fn add_equate_symbol(
        &mut self,
        scope: ScopeId,
        nm: &str,
        format: u32,
        value: u64,
        addr: &Address,
        hash: u64,
        types: &mut TypeFactory,
    ) -> CoreResult<SymbolId> {
        let sym = Symbol::equate(self.owner_of(scope), nm, format, value, types)?;
        let sid = self.add_symbol_internal(scope, sym, types)?;
        self.add_dynamic_map_internal(
            scope,
            sid,
            vf::MAPPED,
            hash,
            0,
            1,
            Self::single_use_limit(addr),
            types,
        )?;
        Ok(sid)
    }

    /// Create a symbol forcing field `field_num` (-1 for the whole union) of a union-typed
    /// variable at the op at `addr` that the dynamic `hash` identifies
    /// (`addUnionFacetSymbol`).
    pub fn add_union_facet_symbol(
        &mut self,
        scope: ScopeId,
        nm: &str,
        dt: TypeId,
        field_num: i32,
        addr: &Address,
        hash: u64,
        types: &TypeFactory,
    ) -> CoreResult<SymbolId> {
        let sym = Symbol::union_facet(self.owner_of(scope), nm, dt, field_num, false);
        let sid = self.add_symbol_internal(scope, sym, types)?;
        self.add_dynamic_map_internal(
            scope,
            sid,
            vf::MAPPED,
            hash,
            0,
            1,
            Self::single_use_limit(addr),
            types,
        )?;
        Ok(sid)
    }

    /// Attach the function a function symbol stands for (D13 creates the `Funcdata`).
    ///
    /// # Errors
    /// The symbol is not a function symbol.
    pub fn set_symbol_function(&mut self, sym: SymbolId, func: FuncId) -> CoreResult<()> {
        match &mut self.symbols[sym].kind {
            SymbolKind::Function { function, .. } => {
                *function = Some(func);
                Ok(())
            }
            _ => Err(CoreError::low("Symbol is not a function symbol")),
        }
    }

    // ---- removal and modification ------------------------------------------------------

    /// Remove every storage entry of a symbol, leaving the symbol unmapped
    /// (`removeSymbolMappings`).
    pub fn remove_symbol_mappings(&mut self, scope: ScopeId, sym: SymbolId) {
        let sc = &mut self.scopes[scope];
        let s = &mut self.symbols[sym];
        if s.whole_count > 1 {
            sc.multi_entry_set.remove(&(s.name.clone(), s.name_dedup));
        }
        for eid in std::mem::take(&mut s.mapentry) {
            let Some(e) = self.entries.remove(eid) else { continue };
            if e.is_dynamic() {
                sc.dynamicentry.retain(|d| *d != eid);
            } else if let Some(Some(map)) = sc.maptable.get_mut(e.addr.space.index()) {
                map.erase(eid);
            }
        }
        s.whole_count = 0;
    }

    /// Remove a symbol from a scope, with its storage entries (`removeSymbol`).
    pub fn remove_symbol(&mut self, scope: ScopeId, sym: SymbolId) {
        let (cat, catindex) = {
            let s = &self.symbols[sym];
            (s.category, s.catindex)
        };
        if cat >= 0 {
            if let Some(list) = self.scopes[scope].category.get_mut(cat as usize) {
                if let Some(slot) = list.get_mut(catindex as usize) {
                    *slot = None;
                }
                while matches!(list.last(), Some(None)) {
                    list.pop();
                }
            }
        }
        self.remove_symbol_mappings(scope, sym);
        let s = self.symbols.remove(sym).expect("symbol exists");
        self.scopes[scope].nametree.remove(&(s.name, s.name_dedup));
    }

    /// Remove every symbol of a scope (`clear`).
    pub fn clear_scope(&mut self, scope: ScopeId) {
        let syms: Vec<SymbolId> = self.scopes[scope].nametree.values().copied().collect();
        for s in syms {
            self.remove_symbol(scope, s);
        }
        self.scopes[scope].next_unique_id = 0;
    }

    /// Remove every symbol of a category; category -1 selects symbols in no category
    /// (`clearCategory`).
    pub fn clear_category(&mut self, scope: ScopeId, cat: i32) {
        if cat >= 0 {
            let Some(list) = self.scopes[scope].category.get(cat as usize) else { return };
            let syms: Vec<SymbolId> = list.iter().flatten().copied().collect();
            for s in syms {
                self.remove_symbol(scope, s);
            }
        } else {
            let syms: Vec<SymbolId> = self.scopes[scope].nametree.values().copied().collect();
            for s in syms {
                if self.symbols[s].category >= 0 {
                    continue;
                }
                self.remove_symbol(scope, s);
            }
        }
    }

    /// Rename a symbol and reset its size lock type if needed, the shared step of the
    /// `clearUnlocked` methods.
    fn clear_unlocked_name(&mut self, scope: ScopeId, sym: SymbolId) -> CoreResult<()> {
        let s = &self.symbols[sym];
        if !s.is_name_locked() && !s.is_name_undefined() {
            let nm = build_undefined_name(&self.scopes[scope].nametree)?;
            self.rename_symbol(scope, sym, &nm)?;
        }
        Ok(())
    }

    /// Remove every symbol of the scope that is not locked (`clearUnlocked`): type-locked
    /// symbols stay, with an unlocked name cleared and calculated attributes and size-locked
    /// types reset; equates stay; everything else goes.
    pub fn clear_unlocked_scope(
        &mut self,
        scope: ScopeId,
        types: &mut TypeFactory,
    ) -> CoreResult<()> {
        let syms: Vec<SymbolId> = self.scopes[scope].nametree.values().copied().collect();
        for sym in syms {
            let s = &self.symbols[sym];
            if s.is_type_locked() {
                // Only hold if TYPE locked
                self.clear_unlocked_name(scope, sym)?;
                self.clear_attribute(sym, vf::NOLOCALALIAS, types); // Clear any calculated attributes
                if self.symbols[sym].is_size_type_locked() {
                    self.reset_size_lock_type(sym, types)?;
                }
            } else if s.category == category::EQUATE {
                // EquateSymbols count as locked: a typelock does not make sense for an equate
                continue;
            } else {
                self.remove_symbol(scope, sym);
            }
        }
        Ok(())
    }

    /// Remove the symbols of a category that are not locked (`clearUnlockedCategory`).
    pub fn clear_unlocked_category(
        &mut self,
        scope: ScopeId,
        cat: i32,
        types: &mut TypeFactory,
    ) -> CoreResult<()> {
        if cat >= 0 {
            let Some(list) = self.scopes[scope].category.get(cat as usize) else { return Ok(()) };
            let syms: Vec<SymbolId> = list.iter().flatten().copied().collect();
            for sym in syms {
                if self.symbols[sym].is_type_locked() {
                    self.clear_unlocked_name(scope, sym)?;
                    if self.symbols[sym].is_size_type_locked() {
                        self.reset_size_lock_type(sym, types)?;
                    }
                } else {
                    self.remove_symbol(scope, sym);
                }
            }
        } else {
            let syms: Vec<SymbolId> = self.scopes[scope].nametree.values().copied().collect();
            for sym in syms {
                if self.symbols[sym].category >= 0 {
                    continue;
                }
                if self.symbols[sym].is_type_locked() {
                    self.clear_unlocked_name(scope, sym)?;
                } else {
                    self.remove_symbol(scope, sym);
                }
            }
        }
        Ok(())
    }

    /// Remove the unlocked symbols of a scope and, recursively, its sub-scopes
    /// (`Database::clearUnlocked`).
    pub fn clear_unlocked(&mut self, scope: ScopeId, types: &mut TypeFactory) -> CoreResult<()> {
        let children: Vec<ScopeId> = self.scopes[scope].children.values().copied().collect();
        for c in children {
            self.clear_unlocked(c, types)?;
        }
        self.clear_unlocked_scope(scope, types)
    }

    /// Rename a symbol (`renameSymbol`). The new name is *not* made unique.
    pub fn rename_symbol(&mut self, scope: ScopeId, sym: SymbolId, newname: &str) -> CoreResult<()> {
        let sc = &mut self.scopes[scope];
        let s = &mut self.symbols[sym];
        sc.nametree.remove(&(s.name.clone(), s.name_dedup)); // Erase under old name
        if s.whole_count > 1 {
            sc.multi_entry_set.remove(&(s.name.clone(), s.name_dedup)); // sorted by name
        }
        s.name = newname.to_string();
        s.display_name = newname.to_string();
        s.name_dedup = insert_name_tree(&mut sc.nametree, newname, sym);
        if s.whole_count > 1 {
            sc.multi_entry_set.insert((s.name.clone(), s.name_dedup), sym);
        }
        Ok(())
    }

    /// Change the data-type of a symbol (`retypeSymbol`). If the size changes, a single
    /// address-tied mapping is replaced by one of the new size.
    ///
    /// # Errors
    /// The size changes and the symbol is not a symbol with exactly one address-tied entry.
    pub fn retype_symbol(
        &mut self,
        scope: ScopeId,
        sym: SymbolId,
        ct: TypeId,
        spaces: &AddrSpaceManager,
        types: &TypeFactory,
    ) -> CoreResult<()> {
        let ct = types.stripped(ct).unwrap_or(ct);
        let s = &self.symbols[sym];
        if types.get(s.type_id).size() == types.get(ct).size() || s.mapentry.is_empty() {
            let s = &mut self.symbols[sym];
            s.type_id = ct;
            s.check_size_type_lock(types);
            return Ok(());
        }
        if s.mapentry.len() == 1 {
            let eid = s.mapentry[0];
            let addr = self.entries[eid].addr;
            if SymbolEntry::is_addr_tied(s.flags) && !self.entries[eid].is_dynamic() {
                // Remove the map entry, then re-add it with the new size
                if let Some(Some(map)) = self.scopes[scope].maptable.get_mut(addr.space.index()) {
                    map.erase(eid);
                }
                self.entries.remove(eid);
                let s = &mut self.symbols[sym];
                s.mapentry.pop();
                s.whole_count = 0;
                s.type_id = ct;
                s.check_size_type_lock(types);
                self.add_map_point(scope, sym, &addr, &Address::invalid(), spaces, types)?;
                return Ok(());
            }
        }
        Err(CoreError::low(format!("Unable to retype symbol: {}", s.name)))
    }

    /// Set boolean Varnode properties on a symbol (`setAttribute`). Only the properties a
    /// symbol can carry are accepted.
    pub fn set_attribute(&mut self, sym: SymbolId, attr: u32, types: &TypeFactory) {
        let s = &mut self.symbols[sym];
        s.flags |= attr & SETTABLE_ATTRIBUTES;
        s.check_size_type_lock(types);
    }

    /// Clear boolean Varnode properties on a symbol (`clearAttribute`).
    pub fn clear_attribute(&mut self, sym: SymbolId, attr: u32, types: &TypeFactory) {
        let s = &mut self.symbols[sym];
        s.flags &= !(attr & SETTABLE_ATTRIBUTES);
        s.check_size_type_lock(types);
    }

    /// Force the unique id of a symbol (`setSymbolId`), as when a recommended name restores the id
    /// the symbol had in an earlier decompilation.
    pub fn set_symbol_id(&mut self, sym: SymbolId, id: u64) {
        self.symbols[sym].symbol_id = id;
    }

    /// Set the display format of a symbol (`setDisplayFormat`).
    pub fn set_display_format(&mut self, sym: SymbolId, attr: u32) {
        self.symbols[sym].set_display_format(attr);
    }

    /// Toggle whether a symbol is the `this` pointer of a class method (`setThisPointer`).
    pub fn set_this_pointer(&mut self, sym: SymbolId, val: bool) {
        self.symbols[sym].set_this_pointer(val);
    }

    /// Set the category and index of a symbol (`setCategory`). `ind` is the position for the
    /// function parameter category and is unused for the others, which append.
    pub fn set_category(&mut self, scope: ScopeId, sym: SymbolId, cat: i16, ind: u16) {
        let sc = &mut self.scopes[scope];
        let s = &mut self.symbols[sym];
        if s.category >= 0 {
            if let Some(list) = sc.category.get_mut(s.category as usize) {
                if let Some(slot) = list.get_mut(s.catindex as usize) {
                    *slot = None;
                }
                while matches!(list.last(), Some(None)) {
                    list.pop();
                }
            }
        }
        s.category = cat;
        s.catindex = ind;
        if cat < 0 {
            return;
        }
        while sc.category.len() <= cat as usize {
            sc.category.push(Vec::new());
        }
        let list = &mut sc.category[cat as usize];
        if cat > 0 {
            s.catindex = list.len() as u16;
        }
        while list.len() <= s.catindex as usize {
            list.push(None);
        }
        list[s.catindex as usize] = Some(sym);
    }

    /// Make sure the symbol categories are sane: a category with a hole is cleared entirely,
    /// marking its symbols uncategorised (`categorySanity`).
    pub fn category_sanity(&mut self, scope: ScopeId) {
        let ncat = self.scopes[scope].category.len();
        for i in 0..ncat {
            let list = &self.scopes[scope].category[i];
            if list.is_empty() || !list.iter().any(Option::is_none) {
                continue;
            }
            let syms: Vec<SymbolId> = list.iter().flatten().copied().collect();
            for s in syms {
                self.set_category(scope, s, category::NO_CATEGORY, 0);
            }
        }
    }

    /// Change the data-type of a size-locked symbol, keeping the lock
    /// (`overrideSizeLockType`).
    ///
    /// # Errors
    /// The symbol is not size locked, or the new type has a different size.
    pub fn override_size_lock_type(
        &mut self,
        sym: SymbolId,
        ct: TypeId,
        types: &TypeFactory,
    ) -> CoreResult<()> {
        let s = &mut self.symbols[sym];
        if types.get(s.type_id).size() == types.get(ct).size() {
            if !s.is_size_type_locked() {
                return Err(CoreError::low("Overriding symbol that is not size locked"));
            }
            s.type_id = ct;
            return Ok(());
        }
        Err(CoreError::low("Overriding symbol with different type size"))
    }

    /// Replace an overriding data-type of a size-locked symbol with the locked `unknown` type
    /// of the right size (`resetSizeLockType`).
    pub fn reset_size_lock_type(&mut self, sym: SymbolId, types: &mut TypeFactory) -> CoreResult<()> {
        let s = &self.symbols[sym];
        let t = types.get(s.type_id);
        if t.metatype() == Metatype::Unknown {
            return Ok(()); // Nothing to do
        }
        let size = t.size();
        let unknown = types.get_base(size, Metatype::Unknown)?;
        self.symbols[sym].type_id = unknown;
        Ok(())
    }
}
