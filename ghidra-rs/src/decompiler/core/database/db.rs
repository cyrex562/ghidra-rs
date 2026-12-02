//! The symbol table of a whole executable (`Database`): scope management, the address to
//! namespace map, and the global memory properties.

use std::collections::BTreeMap;

use slotmap::SlotMap;

use crate::decompiler::core::address::{Address, Range, RangeList};
use crate::decompiler::core::crc32::crc_update;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::part_map::PartMap;
use crate::decompiler::core::space::SpaceId;
use crate::decompiler::core::space_manager::AddrSpaceManager;

use super::ids::{EntryId, FuncId, ScopeId, SymbolId};
use super::range_map::RangeMap;
use super::scope::{Scope, ScopeBacking};
use super::symbol::Symbol;
use super::symbol_entry::SymbolEntry;

/// The key of one record of the address to namespace map: a scope and the start of one of its
/// ranges (a scope's ranges are disjoint, so this is unique).
pub(crate) type ResolveKey = (ScopeId, u128);

/// The linear coordinate of an address for the namespace map: space index, then offset.
pub(crate) fn line_of(addr: &Address) -> u128 {
    ((addr.space.0 as u128) << 64) | addr.offset as u128
}

/// A manager for the symbol scopes of a whole executable (`Database`).
///
/// This is the highest level container for anything related to scopes and symbols. It owns
/// every [`Scope`], [`Symbol`] and [`SymbolEntry`] in three arenas, and so a [`ScopeId`],
/// [`SymbolId`] or [`EntryId`] is meaningful with nothing but the database at hand; this is
/// what lets a `Varnode` or a `HighVariable` refer to its symbol or its storage entry by id.
///
/// It maintains the cross-scope search by address, implemented as a map from an address to the
/// *namespace* scope that owns it (the global scope and function scopes are not entered in that
/// map), and a set of boolean properties, such as read-only and volatile, that label memory
/// ranges even when no symbol is known there.
///
/// The `Architecture` pieces the C++ `Database` reaches through `glb` are explicit parameters of
/// the methods that need them: the [`AddrSpaceManager`] for address arithmetic and join
/// records, the `TypeFactory` for symbol data-types, and a register lookup for default names.
/// The two configuration values it reads, the scope delimiter and the minimum function symbol
/// size, are fields set with [`set_scope_delimiter`](Self::set_scope_delimiter) and
/// [`set_min_funcsymbol_size`](Self::set_min_funcsymbol_size).
#[derive(Clone, Debug)]
pub struct Database {
    pub(crate) scopes: SlotMap<ScopeId, Scope>,
    pub(crate) symbols: SlotMap<SymbolId, Symbol>,
    pub(crate) entries: SlotMap<EntryId, SymbolEntry>,
    pub(crate) global: Option<ScopeId>,
    pub(crate) resolvemap: RangeMap<u128, (), ResolveKey>,
    pub(crate) idmap: BTreeMap<u64, ScopeId>,
    pub(crate) flagbase: PartMap<Address, u32>,
    pub(crate) id_by_name_hash: bool,
    pub(crate) scope_delimiter: String,
    pub(crate) min_funcsymbol_size: i32,
    pub(crate) warnings: Vec<String>,
}

impl Database {
    /// An empty symbol table, with no scopes or symbols (`Database(g, idByName)`). `id_by_name`
    /// says that scope ids are calculated as a hash of the scope name.
    pub fn new(id_by_name: bool) -> Self {
        Database {
            scopes: SlotMap::with_key(),
            symbols: SlotMap::with_key(),
            entries: SlotMap::with_key(),
            global: None,
            resolvemap: RangeMap::new(),
            idmap: BTreeMap::new(),
            flagbase: PartMap::new(0),
            id_by_name_hash: id_by_name,
            scope_delimiter: "::".to_string(),
            min_funcsymbol_size: 1,
            warnings: Vec::new(),
        }
    }

    /// Set the delimiter between the names of a qualified symbol name
    /// (`Architecture::getScopeDelimiter`, default `::`).
    pub fn set_scope_delimiter(&mut self, delim: &str) {
        self.scope_delimiter = delim.to_string();
    }

    /// The scope delimiter.
    pub fn scope_delimiter(&self) -> &str {
        &self.scope_delimiter
    }

    /// Set the number of bytes a function symbol's storage entry consumes
    /// (`Architecture::min_funcsymbol_size`, default 1).
    pub fn set_min_funcsymbol_size(&mut self, size: i32) {
        self.min_funcsymbol_size = size;
    }

    /// The number of bytes a function symbol's storage entry consumes.
    pub fn min_funcsymbol_size(&self) -> i32 {
        self.min_funcsymbol_size
    }

    /// Are scope ids a hash of the scope name?
    pub fn id_by_name_hash(&self) -> bool {
        self.id_by_name_hash
    }

    /// The warnings the database has issued (`Architecture::printWarning`) and not yet taken.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// Take the accumulated warnings.
    pub fn take_warnings(&mut self) -> Vec<String> {
        std::mem::take(&mut self.warnings)
    }

    // ---- arena access -----------------------------------------------------------------

    /// The scope with the given handle.
    ///
    /// # Panics
    /// If the scope has been deleted.
    pub fn scope(&self, id: ScopeId) -> &Scope {
        &self.scopes[id]
    }

    /// The scope with the given handle, or `None` if it has been deleted.
    pub fn get_scope(&self, id: ScopeId) -> Option<&Scope> {
        self.scopes.get(id)
    }

    /// The symbol with the given handle.
    ///
    /// # Panics
    /// If the symbol has been removed.
    pub fn symbol(&self, id: SymbolId) -> &Symbol {
        &self.symbols[id]
    }

    /// The symbol with the given handle, or `None` if it has been removed.
    pub fn get_symbol(&self, id: SymbolId) -> Option<&Symbol> {
        self.symbols.get(id)
    }

    /// The storage entry with the given handle.
    ///
    /// # Panics
    /// If the entry has been removed.
    pub fn entry(&self, id: EntryId) -> &SymbolEntry {
        &self.entries[id]
    }

    /// The storage entry with the given handle, or `None` if it has been removed.
    pub fn get_entry(&self, id: EntryId) -> Option<&SymbolEntry> {
        self.entries.get(id)
    }

    /// All Varnode flags of a storage entry: its own and those of its symbol
    /// (`SymbolEntry::getAllFlags`).
    pub fn entry_all_flags(&self, id: EntryId) -> u32 {
        let e = &self.entries[id];
        e.all_flags(self.symbols[e.symbol].flags)
    }

    /// Is the storage entry address tied (`SymbolEntry::isAddrTied`)?
    pub fn entry_is_addr_tied(&self, id: EntryId) -> bool {
        SymbolEntry::is_addr_tied(self.symbols[self.entries[id].symbol].flags)
    }

    /// Is the storage entry valid at a code address (`SymbolEntry::inUse`)?
    pub fn entry_in_use(&self, id: EntryId, usepoint: &Address) -> bool {
        let e = &self.entries[id];
        e.in_use(usepoint, self.symbols[e.symbol].flags)
    }

    /// Replace the use limit of an entry (`SymbolEntry::setUseLimit`).
    pub fn set_entry_use_limit(&mut self, id: EntryId, uselim: RangeList) {
        self.entries[id].set_use_limit(uselim);
    }

    /// The global scope (`getGlobalScope`).
    pub fn global_scope(&self) -> Option<ScopeId> {
        self.global
    }

    /// Look up a scope by its global id (`resolveScope(uint8)`).
    pub fn resolve_scope_id(&self, id: u64) -> Option<ScopeId> {
        self.idmap.get(&id).copied()
    }

    // ---- scopes -----------------------------------------------------------------------

    /// Register a new, initially empty, scope, making the database responsible for it
    /// (`attachScope`). `parent` is `None` to register the global scope, whose name must be
    /// empty.
    ///
    /// # Errors
    /// A second global scope, a non-global scope without a name, or a duplicate scope id.
    pub fn attach_scope(&mut self, newscope: Scope, parent: Option<ScopeId>) -> CoreResult<ScopeId> {
        let Some(parent) = parent else {
            if self.global.is_some() {
                return Err(CoreError::low("Multiple global scopes"));
            }
            if !newscope.name.is_empty() {
                return Err(CoreError::low("Global scope does not have empty name"));
            }
            let uid = newscope.unique_id;
            let id = self.scopes.insert(newscope);
            self.global = Some(id);
            self.idmap.insert(uid, id);
            return Ok(id);
        };
        if newscope.name.is_empty() {
            return Err(CoreError::low("Non-global scope has empty name"));
        }
        if self.idmap.contains_key(&newscope.unique_id) {
            // `getFullName` of a scope with no parent is empty
            return Err(CoreError::low("Duplicate scope id: "));
        }
        let uid = newscope.unique_id;
        let id = self.scopes.insert(newscope);
        self.idmap.insert(uid, id);
        self.scopes[id].parent = Some(parent);
        self.scopes[parent].children.insert(uid, id);
        Ok(id)
    }

    /// Build an unattached scope suitable as a sub-scope of the global scope, the scope
    /// *factory* of `Scope::buildSubScope`. The kind of scope built follows the global scope's
    /// backing.
    pub(crate) fn build_sub_scope(&self, id: u64, name: &str) -> CoreResult<Scope> {
        let global = self.global.ok_or_else(|| CoreError::low("There is no global scope"))?;
        match self.scopes[global].backing {
            ScopeBacking::Internal | ScopeBacking::Local(_) => Ok(Scope::new_internal(id, name)),
            ScopeBacking::Program(_) | ScopeBacking::ProgramNamespace => {
                let mut scope = Scope::new_internal(id, name);
                scope.backing = ScopeBacking::ProgramNamespace;
                Ok(scope)
            }
        }
    }

    /// The scope name hash that makes a scope id (`Scope::hashScopeName`).
    pub fn hash_scope_name(base_id: u64, nm: &str) -> u64 {
        let mut reg1 = (base_id >> 32) as u32;
        let mut reg2 = base_id as u32;
        reg1 = crc_update(reg1, 0xa9);
        reg2 = crc_update(reg2, reg1);
        for &b in nm.as_bytes() {
            // C++ widens a (signed) `char`
            let val = b as i8 as i32 as u32;
            reg1 = crc_update(reg1, val);
            reg2 = crc_update(reg2, reg1);
        }
        ((reg1 as u64) << 32) | reg2 as u64
    }

    /// Mark a scope as the local scope of a function (`Scope::restrictScope`).
    pub fn restrict_scope(&mut self, scope: ScopeId, function: FuncId) {
        self.scopes[scope].function = Some(function);
    }

    /// Change the name a scope displays in output (`Scope::setDisplayName`).
    pub fn set_scope_display_name(&mut self, scope: ScopeId, nm: &str) {
        self.scopes[scope].display_name = nm.to_string();
    }

    /// Let scopes adjust after the configuration is finished (`adjustCaches`).
    pub fn adjust_caches(&mut self, num_spaces: usize) {
        for s in self.scopes.values_mut() {
            s.adjust_caches(num_spaces);
        }
    }

    /// Remove the *ownership* ranges of a namespace scope from the address map
    /// (`clearResolve`). Does not apply to the global scope or function scopes.
    fn clear_resolve(&mut self, scope: ScopeId) {
        if self.global == Some(scope) || self.scopes[scope].function.is_some() {
            return;
        }
        let keys: Vec<ResolveKey> = self.scopes[scope]
            .rangetree
            .iter()
            .map(|r| (scope, line_of(&r.first_addr())))
            .collect();
        for k in keys {
            self.resolvemap.erase(k);
        }
    }

    /// Add the ownership ranges of a namespace scope to the address map (`fillResolve`).
    fn fill_resolve(&mut self, scope: ScopeId) {
        if self.global == Some(scope) || self.scopes[scope].function.is_some() {
            return;
        }
        let ranges: Vec<Range> = self.scopes[scope].rangetree.iter().collect();
        for r in ranges {
            let first = line_of(&r.first_addr());
            self.resolvemap.insert((scope, first), first, line_of(&r.last_addr()), ());
        }
    }

    /// Clear map references to a scope and its children (`clearReferences`).
    fn clear_references(&mut self, scope: ScopeId) {
        let children: Vec<ScopeId> = self.scopes[scope].children.values().copied().collect();
        for c in children {
            self.clear_references(c);
        }
        let uid = self.scopes[scope].unique_id;
        self.idmap.remove(&uid);
        self.clear_resolve(scope);
    }

    /// Free a scope, its symbols and storage entries, and (recursively) its children.
    fn free_scope(&mut self, scope: ScopeId) {
        let children: Vec<ScopeId> = self.scopes[scope].children.values().copied().collect();
        for c in children {
            self.free_scope(c);
        }
        let Some(sc) = self.scopes.remove(scope) else { return };
        if let ScopeBacking::Program(ps) = &sc.backing {
            self.free_scope(ps.cache); // the hidden cache goes with its scope
        }
        for sym in sc.nametree.values() {
            if let Some(s) = self.symbols.remove(*sym) {
                for e in s.mapentry {
                    self.entries.remove(e);
                }
            }
        }
    }

    /// Delete a scope and all its sub-scopes (`deleteScope`).
    ///
    /// # Errors
    /// The parent scope has no record of the child.
    pub fn delete_scope(&mut self, scope: ScopeId) -> CoreResult<()> {
        self.clear_references(scope);
        if self.global == Some(scope) {
            self.global = None;
            self.free_scope(scope);
            return Ok(());
        }
        let (parent, uid, name) = {
            let s = &self.scopes[scope];
            (s.parent, s.unique_id, s.name.clone())
        };
        let parent = parent
            .ok_or_else(|| CoreError::low(format!("Could not remove parent reference to: {name}")))?;
        if self.scopes[parent].children.remove(&uid).is_none() {
            return Err(CoreError::low(format!("Could not remove parent reference to: {name}")));
        }
        self.free_scope(scope);
        Ok(())
    }

    /// Delete all sub-scopes of a scope, keeping the scope (`deleteSubScopes`).
    pub fn delete_sub_scopes(&mut self, scope: ScopeId) {
        let children: Vec<(u64, ScopeId)> =
            self.scopes[scope].children.iter().map(|(k, v)| (*k, *v)).collect();
        for (uid, c) in children {
            self.clear_references(c);
            self.scopes[scope].children.remove(&uid);
            self.free_scope(c);
        }
    }

    /// Set the *ownership* range of a scope, completely replacing any existing ownership
    /// (`setRange`).
    pub fn set_range(&mut self, scope: ScopeId, rlist: &RangeList) {
        self.clear_resolve(scope);
        self.scopes[scope].rangetree = rlist.clone();
        self.fill_resolve(scope);
    }

    /// Merge an address range into the ownership of a scope (`addRange`).
    pub fn add_range(&mut self, scope: ScopeId, spc: SpaceId, first: u64, last: u64) {
        self.clear_resolve(scope);
        self.scopes[scope].rangetree.insert_range(spc, first, last);
        if let ScopeBacking::Program(ps) = &mut self.scopes[scope].backing {
            ps.mark_space(spc); // `ScopeGhidra::addRange`: this space is in the global range
        }
        self.fill_resolve(scope);
    }

    /// Remove an address range from the ownership of a scope (`removeRange`). Addresses owned
    /// by the scope that are disjoint from the range are not affected.
    pub fn remove_range(&mut self, scope: ScopeId, spc: SpaceId, first: u64, last: u64) {
        self.clear_resolve(scope);
        self.scopes[scope].rangetree.remove_range(spc, first, last);
        self.fill_resolve(scope);
    }

    /// Find a scope by id, creating it as a sub-scope of `parent` (named `nm`) if it does not
    /// exist (`findCreateScope`).
    ///
    /// # Errors
    /// There is no global scope to build the new scope from, or it cannot be attached.
    pub fn find_create_scope(
        &mut self,
        id: u64,
        nm: &str,
        parent: Option<ScopeId>,
    ) -> CoreResult<ScopeId> {
        if let Some(res) = self.resolve_scope_id(id) {
            return Ok(res);
        }
        let scope = self.build_sub_scope(id, nm)?;
        self.attach_scope(scope, parent)
    }

    /// Split a qualified symbol name into the scope it refers to and its base name
    /// (`resolveScopeFromSymbolName`). `start` is the scope the name is relative to, or `None`
    /// for the global scope; a name that starts with the delimiter is relative to the global
    /// scope. The scope is `None` if a scope name in the path does not exist.
    pub fn resolve_scope_from_symbol_name(
        &self,
        fullname: &str,
        start: Option<ScopeId>,
    ) -> (Option<ScopeId>, String) {
        let mut start = start.or(self.global);
        let delim = self.scope_delimiter.as_str();
        let templateopen = fullname.find('<');
        let mut mark = 0usize;
        loop {
            let Some(endmark) = fullname[mark..].find(delim).map(|p| p + mark) else { break };
            if matches!(templateopen, Some(t) if endmark > t) {
                break;
            }
            if endmark == 0 {
                start = self.global; // Path is "absolute"
            } else {
                let scopename = &fullname[mark..endmark];
                match start.and_then(|s| self.resolve_scope(s, scopename)) {
                    Some(s) => start = Some(s),
                    None => return (None, String::new()),
                }
            }
            mark = endmark + delim.len();
        }
        (start, fullname[mark..].to_string())
    }

    /// Split a qualified symbol name into the scope it refers to and its base name, creating
    /// any missing scope in the path (`findCreateScopeFromSymbolName`).
    ///
    /// # Errors
    /// The name has a scope path but scope ids are not name hashes.
    pub fn find_create_scope_from_symbol_name(
        &mut self,
        fullname: &str,
        start: Option<ScopeId>,
    ) -> CoreResult<(ScopeId, String)> {
        let mut start = start
            .or(self.global)
            .ok_or_else(|| CoreError::low("There is no global scope"))?;
        let delim = self.scope_delimiter.clone();
        let templateopen = fullname.find('<');
        let mut mark = 0usize;
        loop {
            let Some(endmark) = fullname[mark..].find(delim.as_str()).map(|p| p + mark) else {
                break;
            };
            if matches!(templateopen, Some(t) if endmark > t) {
                break;
            }
            if !self.id_by_name_hash {
                return Err(CoreError::low("Scope name hashes not allowed"));
            }
            let scopename = &fullname[mark..endmark];
            let name_id = Self::hash_scope_name(self.scopes[start].unique_id, scopename);
            start = self.find_create_scope(name_id, scopename, Some(start))?;
            mark = endmark + delim.len();
        }
        Ok((start, fullname[mark..].to_string()))
    }

    /// The lowest-level scope that might contain the address as a symbol (`mapScope`): the
    /// namespace scope that owns the address if there is one, else `qpoint`, the scope the
    /// query was made in. The global scope and function scopes are not in the map, so this can
    /// only find a namespace scope.
    pub fn map_scope(
        &self,
        qpoint: Option<ScopeId>,
        addr: &Address,
        _usepoint: &Address,
    ) -> Option<ScopeId> {
        if self.resolvemap.is_empty() {
            return qpoint;
        }
        match self.resolvemap.find(line_of(addr)).next() {
            Some((scope, _)) => Some(scope),
            None => qpoint,
        }
    }

    // ---- properties -------------------------------------------------------------------

    /// The boolean properties of the memory at an address (`getProperty`).
    pub fn get_property(&self, addr: &Address) -> u32 {
        *self.flagbase.get_value(addr)
    }

    /// Put boolean properties (like read-only and volatile) on a memory range, independent of
    /// whether a symbol is there (`setPropertyRange`). The properties are or-ed in.
    pub fn set_property_range(&mut self, flags: u32, range: &Range, spaces: &AddrSpaceManager) {
        let addr1 = range.first_addr();
        let addr2 = range.last_addr_open(spaces);
        self.flagbase.split(&addr1);
        if !addr2.is_invalid() {
            self.flagbase.split(&addr2);
        }
        let end = if addr2.is_invalid() { None } else { Some(&addr2) };
        for (_, v) in self.flagbase.iter_range_mut(&addr1, end) {
            *v |= flags;
        }
    }

    /// Clear the given boolean properties over a memory range, leaving others alone
    /// (`clearPropertyRange`).
    pub fn clear_property_range(&mut self, flags: u32, range: &Range, spaces: &AddrSpaceManager) {
        let addr1 = range.first_addr();
        let addr2 = range.last_addr_open(spaces);
        self.flagbase.split(&addr1);
        if !addr2.is_invalid() {
            self.flagbase.split(&addr2);
        }
        let end = if addr2.is_invalid() { None } else { Some(&addr2) };
        let keep = !flags;
        for (_, v) in self.flagbase.iter_range_mut(&addr1, end) {
            *v &= keep;
        }
    }

    /// Replace the whole property map (`setProperties`).
    pub fn set_properties(&mut self, newflags: PartMap<Address, u32>) {
        self.flagbase = newflags;
    }

    /// The whole property map (`getProperties`).
    pub fn properties(&self) -> &PartMap<Address, u32> {
        &self.flagbase
    }
}
