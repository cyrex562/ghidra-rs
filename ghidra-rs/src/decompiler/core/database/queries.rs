//! Looking symbols up (the `find*` routines of `ScopeInternal` and the `query*` / `stack*`
//! routines of `Scope`).
//!
//! The `find*` methods search one scope only. The `query*` methods start in a scope (after
//! mapping the address to the namespace scope that owns it) and walk up through the parents.

use crate::decompiler::core::address::Address;
use crate::decompiler::core::ir::varnode_flags as vf;
use crate::decompiler::core::space::SpaceId;

use super::db::Database;
use super::ids::{EntryId, ScopeId, SymbolId};
use super::range_map::Subsort;
use super::scope::{EntryMap, ScopeBacking};
use super::symbol::SymbolKind;
use super::symbol_entry::EntrySubsort;

/// The result of a stacked search (`Scope::stack*`): the scope that owns the address, if any,
/// and what was found there, if anything. An owning scope with nothing found means the address
/// belongs to that scope but no symbol is known there yet (a variable to be discovered).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScopeFinding<T> {
    /// The scope that has the match or owns the address.
    pub scope: Option<ScopeId>,
    /// The match.
    pub found: Option<T>,
}

/// Parse an unsigned integer the way `istream >> uint8` does with the base flags cleared: a
/// `0x` prefix is hexadecimal, a leading `0` is octal, otherwise decimal. A failed parse is 0.
pub(crate) fn parse_c_unsigned(s: &str) -> u64 {
    let (radix, digits) = if let Some(rest) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        (16, rest)
    } else if s.len() > 1 && s.starts_with('0') {
        (8, &s[1..])
    } else {
        (10, s)
    };
    let end = digits.find(|c: char| !c.is_digit(radix)).unwrap_or(digits.len());
    u64::from_str_radix(&digits[..end], radix).unwrap_or(0)
}

impl Database {
    /// The entries whose range contains the address, restricted by the use point
    /// (`rangemap->find(offset, subsorttype(false), ...)`): all of them if the use point is
    /// invalid, else those whose sub-sort is not after it. In rangemap order; callers walk it
    /// from the back.
    fn entries_at<'a>(
        map: &'a EntryMap,
        addr: &Address,
        usepoint: &Address,
    ) -> impl DoubleEndedIterator<Item = EntryId> + 'a {
        let sub2 = if usepoint.is_invalid() {
            EntrySubsort::MAX
        } else {
            EntrySubsort::from_addr(usepoint)
        };
        map.find_between(addr.offset, EntrySubsort::MIN, sub2)
    }

    /// Does the scope own the memory range for the code at `usepoint` (`inScope`)? All the
    /// bytes must be owned.
    pub fn in_scope(&self, scope: ScopeId, addr: &Address, size: i32, _usepoint: &Address) -> bool {
        match self.scopes[scope].backing {
            ScopeBacking::Internal
            | ScopeBacking::Program(_)
            | ScopeBacking::ProgramNamespace
            | ScopeBacking::Local(_) => {
                self.scopes[scope].rangetree.in_range(addr, size)
            }
        }
    }

    /// Find the entry at exactly this address that is valid at `usepoint`, in one scope
    /// (`findAddr`).
    pub fn find_addr(&self, scope: ScopeId, addr: &Address, usepoint: &Address) -> Option<EntryId> {
        let scope = self.table_scope(scope);
        let map = self.scopes[scope].entry_map(addr.space.index())?;
        for eid in Self::entries_at(map, addr, usepoint).rev() {
            let e = &self.entries[eid];
            if e.addr.offset == addr.offset && e.in_use(usepoint, self.symbols[e.symbol].flags) {
                return Some(eid);
            }
        }
        None
    }

    /// Find the smallest entry that contains the memory range and is valid at `usepoint`, in one
    /// scope (`findContainer`).
    pub fn find_container(
        &self,
        scope: ScopeId,
        addr: &Address,
        size: i32,
        usepoint: &Address,
    ) -> Option<EntryId> {
        let scope = self.table_scope(scope);
        let map = self.scopes[scope].entry_map(addr.space.index())?;
        let mut best = None;
        let mut oldsize = -1;
        let end = addr.offset.wrapping_add(size as i64 as u64).wrapping_sub(1);
        for eid in Self::entries_at(map, addr, usepoint).rev() {
            let e = &self.entries[eid];
            if e.last() >= end {
                // We contain the range
                if (e.size < oldsize || oldsize == -1)
                    && e.in_use(usepoint, self.symbols[e.symbol].flags)
                {
                    best = Some(eid);
                    if e.size == size {
                        break;
                    }
                    oldsize = e.size;
                }
            }
        }
        best
    }

    /// Find the entry that is the closest fit to the memory range and is valid at `usepoint`, in
    /// one scope (`findClosestFit`): among the entries containing the start, the smallest one at
    /// least as big as the range, else the biggest one that is smaller.
    pub fn find_closest_fit(
        &self,
        scope: ScopeId,
        addr: &Address,
        size: i32,
        usepoint: &Address,
    ) -> Option<EntryId> {
        let scope = self.table_scope(scope);
        let map = self.scopes[scope].entry_map(addr.space.index())?;
        let mut best = None;
        let mut olddiff = -10000;
        for eid in Self::entries_at(map, addr, usepoint).rev() {
            let e = &self.entries[eid];
            if e.last() >= addr.offset {
                // We contain the start
                let newdiff = e.size - size;
                if ((olddiff < 0 && newdiff > olddiff) || (olddiff >= 0 && newdiff >= 0 && newdiff < olddiff))
                    && e.in_use(usepoint, self.symbols[e.symbol].flags)
                {
                    best = Some(eid);
                    if newdiff == 0 {
                        break;
                    }
                    olddiff = newdiff;
                }
            }
        }
        best
    }

    /// Find the function symbol starting at an address, in one scope (`findFunction`). The
    /// `Funcdata` the C++ method returns is the symbol's function, see
    /// [`function_of`](Self::function_of).
    pub fn find_function(&self, scope: ScopeId, addr: &Address) -> Option<SymbolId> {
        let scope = self.table_scope(scope);
        let map = self.scopes[scope].entry_map(addr.space.index())?;
        for eid in map.find(addr.offset) {
            let e = &self.entries[eid];
            if e.addr.offset == addr.offset
                && matches!(self.symbols[e.symbol].kind, SymbolKind::Function { .. })
            {
                return Some(e.symbol);
            }
        }
        None
    }

    /// Find the external reference symbol at an address, in one scope (`findExternalRef`).
    /// Only the first entry at the address is considered.
    pub fn find_external_ref(&self, scope: ScopeId, addr: &Address) -> Option<SymbolId> {
        let scope = self.table_scope(scope);
        let map = self.scopes[scope].entry_map(addr.space.index())?;
        for eid in map.find(addr.offset) {
            let e = &self.entries[eid];
            if e.addr.offset == addr.offset {
                let sym = e.symbol;
                return matches!(self.symbols[sym].kind, SymbolKind::ExternRef { .. }).then_some(sym);
            }
        }
        None
    }

    /// Find the code label at an address, in one scope (`findCodeLabel`). Only the last entry
    /// at the address that is valid there is considered.
    pub fn find_code_label(&self, scope: ScopeId, addr: &Address) -> Option<SymbolId> {
        let scope = self.table_scope(scope);
        let map = self.scopes[scope].entry_map(addr.space.index())?;
        let sub2 = EntrySubsort::from_addr(addr);
        for eid in map.find_between(addr.offset, EntrySubsort::MIN, sub2).rev() {
            let e = &self.entries[eid];
            if e.addr.offset == addr.offset && e.in_use(addr, self.symbols[e.symbol].flags) {
                let sym = e.symbol;
                return matches!(self.symbols[sym].kind, SymbolKind::Label).then_some(sym);
            }
        }
        None
    }

    /// Find an entry overlapping the memory range, in one scope (`findOverlap`).
    pub fn find_overlap(&self, scope: ScopeId, addr: &Address, size: i32) -> Option<EntryId> {
        let scope = self.table_scope(scope);
        let map = self.scopes[scope].entry_map(addr.space.index())?;
        map.find_overlap(addr.offset, addr.offset.wrapping_add(size as i64 as u64).wrapping_sub(1))
    }

    /// Find the last entry, valid at `usepoint`, that lies before the address in one scope
    /// (`ScopeInternal::findSymbolBefore`): walking backward from the last sub-range of an entry
    /// ending before `addr`.
    pub fn find_symbol_before(&self, scope: ScopeId, addr: &Address, usepoint: &Address) -> Option<EntryId> {
        let scope = self.table_scope(scope);
        let map = self.scopes[scope].entry_map(addr.space.index())?;
        map.find_last_before(addr.offset).find(|&eid| {
            let e = &self.entries[eid];
            e.in_use(usepoint, self.symbols[e.symbol].flags)
        })
    }

    /// Find the first entry, valid at `usepoint`, that begins after the address in one scope
    /// (`ScopeInternal::findSymbolAfter`): walking forward from the first sub-range of an entry
    /// starting after `addr`.
    pub fn find_symbol_after(&self, scope: ScopeId, addr: &Address, usepoint: &Address) -> Option<EntryId> {
        let scope = self.table_scope(scope);
        let map = self.scopes[scope].entry_map(addr.space.index())?;
        map.find_first_after(addr.offset).find(|&eid| {
            let e = &self.entries[eid];
            e.in_use(usepoint, self.symbols[e.symbol].flags)
        })
    }

    /// Find the symbols with a name in one scope (`findByName`).
    pub fn find_by_name(&self, scope: ScopeId, nm: &str) -> Vec<SymbolId> {
        let scope = self.table_scope(scope);
        self.scopes[scope]
            .nametree
            .range((nm.to_string(), 0)..=(nm.to_string(), u32::MAX))
            .map(|(_, s)| *s)
            .collect()
    }

    /// Is the name used in the scope or an ancestor up to (not including) `op2`
    /// (`isNameUsed`)? The global scope is never searched.
    pub fn is_name_used(&self, scope: ScopeId, nm: &str, op2: Option<ScopeId>) -> bool {
        let mut cur = scope;
        loop {
            if self.scopes[cur].nametree.range((nm.to_string(), 0)..).next().is_some_and(|(k, _)| k.0 == nm) {
                return true;
            }
            let Some(par) = self.scopes[cur].parent else { return false };
            if Some(par) == op2 {
                return false;
            }
            if self.scopes[par].parent.is_none() {
                return false; // Never recurse into global scope
            }
            cur = par;
        }
    }

    /// The `Funcdata` side of a function symbol: the function attached to it, if D13 has
    /// created one.
    pub fn function_of(&self, sym: SymbolId) -> Option<super::ids::FuncId> {
        match self.symbols.get(sym)?.kind {
            SymbolKind::Function { function, .. } => function,
            _ => None,
        }
    }

    /// The function an external reference refers to, looked up from the scope the reference is
    /// in (`resolveExternalRefFunction`).
    pub fn resolve_external_ref_function(&self, scope: ScopeId, sym: SymbolId) -> Option<SymbolId> {
        let SymbolKind::ExternRef { ref_addr } = self.symbols[sym].kind else { return None };
        self.query_function(scope, &ref_addr)
    }

    // ---- stacked searches ---------------------------------------------------------------

    /// Search for an entry at an address in `scope1` and its ancestors up to but not including
    /// `scope2` (`Scope::stackAddr`). Returns the scope that owns the address (the one with the
    /// entry, or that owns the address with no entry: a new variable to be discovered) and the
    /// matching entry.
    pub fn stack_addr(
        &self,
        scope1: Option<ScopeId>,
        scope2: Option<ScopeId>,
        addr: &Address,
        usepoint: &Address,
    ) -> ScopeFinding<EntryId> {
        if addr.space == SpaceId::CONSTANT {
            return ScopeFinding { scope: None, found: None };
        }
        let mut cur = scope1;
        while let Some(s) = cur {
            if Some(s) == scope2 {
                break;
            }
            if let Some(entry) = self.find_addr(s, addr, usepoint) {
                return ScopeFinding { scope: Some(s), found: Some(entry) };
            }
            if self.in_scope(s, addr, 1, usepoint) {
                return ScopeFinding { scope: Some(s), found: None }; // Discovery of new variable
            }
            cur = self.scopes[s].parent;
        }
        ScopeFinding { scope: None, found: None }
    }

    /// Search for the smallest entry containing a range (`Scope::stackContainer`).
    pub fn stack_container(
        &self,
        scope1: Option<ScopeId>,
        scope2: Option<ScopeId>,
        addr: &Address,
        size: i32,
        usepoint: &Address,
    ) -> ScopeFinding<EntryId> {
        if addr.space == SpaceId::CONSTANT {
            return ScopeFinding { scope: None, found: None };
        }
        let mut cur = scope1;
        while let Some(s) = cur {
            if Some(s) == scope2 {
                break;
            }
            if let Some(entry) = self.find_container(s, addr, size, usepoint) {
                return ScopeFinding { scope: Some(s), found: Some(entry) };
            }
            if self.in_scope(s, addr, size, usepoint) {
                return ScopeFinding { scope: Some(s), found: None };
            }
            cur = self.scopes[s].parent;
        }
        ScopeFinding { scope: None, found: None }
    }

    /// Search for the entry that most closely matches a range (`Scope::stackClosestFit`).
    pub fn stack_closest_fit(
        &self,
        scope1: Option<ScopeId>,
        scope2: Option<ScopeId>,
        addr: &Address,
        size: i32,
        usepoint: &Address,
    ) -> ScopeFinding<EntryId> {
        if addr.space == SpaceId::CONSTANT {
            return ScopeFinding { scope: None, found: None };
        }
        let mut cur = scope1;
        while let Some(s) = cur {
            if Some(s) == scope2 {
                break;
            }
            if let Some(entry) = self.find_closest_fit(s, addr, size, usepoint) {
                return ScopeFinding { scope: Some(s), found: Some(entry) };
            }
            if self.in_scope(s, addr, size, usepoint) {
                return ScopeFinding { scope: Some(s), found: None };
            }
            cur = self.scopes[s].parent;
        }
        ScopeFinding { scope: None, found: None }
    }

    /// Search for a function symbol starting at an address (`Scope::stackFunction`).
    pub fn stack_function(
        &self,
        scope1: Option<ScopeId>,
        scope2: Option<ScopeId>,
        addr: &Address,
    ) -> ScopeFinding<SymbolId> {
        if addr.space == SpaceId::CONSTANT {
            return ScopeFinding { scope: None, found: None };
        }
        let mut cur = scope1;
        while let Some(s) = cur {
            if Some(s) == scope2 {
                break;
            }
            if let Some(f) = self.find_function(s, addr) {
                return ScopeFinding { scope: Some(s), found: Some(f) };
            }
            if self.in_scope(s, addr, 1, &Address::invalid()) {
                return ScopeFinding { scope: Some(s), found: None };
            }
            cur = self.scopes[s].parent;
        }
        ScopeFinding { scope: None, found: None }
    }

    /// Search for an external reference at an address (`Scope::stackExternalRef`). No
    /// discovery: a function in a lower scope may be masking the reference.
    pub fn stack_external_ref(
        &self,
        scope1: Option<ScopeId>,
        scope2: Option<ScopeId>,
        addr: &Address,
    ) -> ScopeFinding<SymbolId> {
        if addr.space == SpaceId::CONSTANT {
            return ScopeFinding { scope: None, found: None };
        }
        let mut cur = scope1;
        while let Some(s) = cur {
            if Some(s) == scope2 {
                break;
            }
            if let Some(sym) = self.find_external_ref(s, addr) {
                return ScopeFinding { scope: Some(s), found: Some(sym) };
            }
            cur = self.scopes[s].parent;
        }
        ScopeFinding { scope: None, found: None }
    }

    /// Search for a code label at an address (`Scope::stackCodeLabel`).
    pub fn stack_code_label(
        &self,
        scope1: Option<ScopeId>,
        scope2: Option<ScopeId>,
        addr: &Address,
    ) -> ScopeFinding<SymbolId> {
        if addr.space == SpaceId::CONSTANT {
            return ScopeFinding { scope: None, found: None };
        }
        let mut cur = scope1;
        while let Some(s) = cur {
            if Some(s) == scope2 {
                break;
            }
            if let Some(sym) = self.find_code_label(s, addr) {
                return ScopeFinding { scope: Some(s), found: Some(sym) };
            }
            if self.in_scope(s, addr, 1, &Address::invalid()) {
                return ScopeFinding { scope: Some(s), found: None };
            }
            cur = self.scopes[s].parent;
        }
        ScopeFinding { scope: None, found: None }
    }

    // ---- the global queries --------------------------------------------------------------

    /// Look up symbols by name from a scope: the first scope on the way up that has any symbol
    /// with the name supplies them (`queryByName`).
    pub fn query_by_name(&self, scope: ScopeId, nm: &str) -> Vec<SymbolId> {
        let mut cur = Some(scope);
        while let Some(s) = cur {
            let res = self.find_by_name(s, nm);
            if !res.is_empty() {
                return res;
            }
            cur = self.scopes[s].parent;
        }
        Vec::new()
    }

    /// Look up a function by name from a scope (`queryFunction(nm)`): the first function symbol
    /// among the symbols `query_by_name` finds.
    pub fn query_function_by_name(&self, scope: ScopeId, nm: &str) -> Option<SymbolId> {
        self.query_by_name(scope, nm)
            .into_iter()
            .find(|s| matches!(self.symbols[*s].kind, SymbolKind::Function { .. }))
    }

    /// Find the entry mapped to exactly this address and valid at `usepoint`, from a scope
    /// (`queryByAddr`).
    pub fn query_by_addr(&self, scope: ScopeId, addr: &Address, usepoint: &Address) -> Option<EntryId> {
        let base = self.map_scope(Some(scope), addr, usepoint);
        self.stack_addr(base, None, addr, usepoint).found
    }

    /// Find the smallest entry containing a memory range accessed at `usepoint`, from a scope
    /// (`queryContainer`).
    pub fn query_container(
        &self,
        scope: ScopeId,
        addr: &Address,
        size: i32,
        usepoint: &Address,
    ) -> Option<EntryId> {
        let base = self.map_scope(Some(scope), addr, usepoint);
        self.stack_container(base, None, addr, size, usepoint).found
    }

    /// Like [`query_container`](Self::query_container), but whether or not an entry is found,
    /// also give the boolean properties of the memory range (`queryProperties`): the flags of
    /// the entry (its own and its symbol's), or, if only a scope owns the range, `mapped` and
    /// `addrtied` (plus `persist` for a global scope) and the global memory properties, or, if
    /// nothing owns it, just the global memory properties.
    pub fn query_properties(
        &self,
        scope: ScopeId,
        addr: &Address,
        size: i32,
        usepoint: &Address,
    ) -> (Option<EntryId>, u32) {
        let base = self.map_scope(Some(scope), addr, usepoint);
        let found = self.stack_container(base, None, addr, size, usepoint);
        let flags = if let Some(e) = found.found {
            self.entry_all_flags(e)
        } else if let Some(fs) = found.scope {
            let mut flags = vf::MAPPED | vf::ADDRTIED;
            if self.scopes[fs].is_global() {
                flags |= vf::PERSIST;
            }
            flags | self.get_property(addr)
        } else {
            self.get_property(addr)
        };
        (found.found, flags)
    }

    /// Is the memory range marked read-only (`isReadOnly`)?
    pub fn is_read_only(&self, scope: ScopeId, addr: &Address, size: i32, usepoint: &Address) -> bool {
        self.query_properties(scope, addr, size, usepoint).1 & vf::READONLY != 0
    }

    /// Find the function symbol starting at an address, from a scope (`queryFunction(addr)`).
    pub fn query_function(&self, scope: ScopeId, addr: &Address) -> Option<SymbolId> {
        // We have no usepoint, so try to map from addr
        let base = self.map_scope(Some(scope), addr, &Address::invalid());
        self.stack_function(base, None, addr).found
    }

    /// Find a function through an external reference at an address (`queryExternalRefFunction`):
    /// the reference is resolved from the scope it is found in.
    pub fn query_external_ref_function(&self, scope: ScopeId, addr: &Address) -> Option<SymbolId> {
        let base = self.map_scope(Some(scope), addr, &Address::invalid());
        let found = self.stack_external_ref(base, None, addr);
        let sym = found.found?;
        self.resolve_external_ref_function(found.scope?, sym)
    }

    /// Find the code label at an address, from a scope (`queryCodeLabel`).
    pub fn query_code_label(&self, scope: ScopeId, addr: &Address) -> Option<SymbolId> {
        let base = self.map_scope(Some(scope), addr, &Address::invalid());
        self.stack_code_label(base, None, addr).found
    }

    // ---- the scope tree ------------------------------------------------------------------

    /// Find the immediate child scope called `nm` (`resolveScope(nm, strategy)`). With the
    /// scope-id-by-name `strategy` the id is looked up as the hash of the name; otherwise a
    /// name starting with a digit is the id itself, and any other name is searched for.
    pub fn resolve_scope(&self, scope: ScopeId, nm: &str, ) -> Option<ScopeId> {
        let strategy = self.id_by_name_hash;
        let sc = &self.scopes[scope];
        if strategy {
            let key = Self::hash_scope_name(sc.unique_id, nm);
            let child = *sc.children.get(&key)?;
            if self.scopes[child].name == nm {
                return Some(child);
            }
        } else if nm.as_bytes().first().is_some_and(|c| c.is_ascii_digit()) {
            // Allow the string to directly specify the id
            let key = parse_c_unsigned(nm);
            return sc.children.get(&key).copied();
        } else {
            return sc.children.values().copied().find(|c| self.scopes[*c].name == nm);
        }
        None
    }

    /// Find the scope that owns a memory range at a code point: the namespace scope that owns
    /// the address, or an ancestor of the scope the search started in, that owns the range
    /// (`discoverScope`). Ownership does not mean a symbol is known there.
    pub fn discover_scope(
        &self,
        scope: ScopeId,
        addr: &Address,
        sz: i32,
        usepoint: &Address,
    ) -> Option<ScopeId> {
        if addr.space == SpaceId::CONSTANT {
            return None;
        }
        let mut base = self.map_scope(Some(scope), addr, usepoint);
        while let Some(b) = base {
            if self.in_scope(b, addr, sz, usepoint) {
                return Some(b);
            }
            base = self.scopes[b].parent;
        }
        None
    }

    /// Is `scope` a sub-scope of (or the same as) `scp` (`isSubScope`)?
    pub fn is_sub_scope(&self, scope: ScopeId, scp: ScopeId) -> bool {
        let mut cur = Some(scope);
        while let Some(s) = cur {
            if s == scp {
                return true;
            }
            cur = self.scopes[s].parent;
        }
        false
    }

    /// The full name of a scope: the names of its ancestors below the global scope, joined by
    /// the scope delimiter (`getFullName`). Empty for the global scope.
    pub fn full_name(&self, scope: ScopeId) -> String {
        let sc = &self.scopes[scope];
        let Some(mut par) = sc.parent else { return String::new() };
        let mut fname = sc.name.clone();
        while let Some(pp) = self.scopes[par].parent {
            fname = format!("{}{}{}", self.scopes[par].name, self.scope_delimiter, fname);
            par = pp;
        }
        fname
    }

    /// The scopes from the global scope down to this one (`getScopePath`).
    pub fn scope_path(&self, scope: ScopeId) -> Vec<ScopeId> {
        let mut path = Vec::new();
        let mut cur = Some(scope);
        while let Some(s) = cur {
            path.push(s);
            cur = self.scopes[s].parent;
        }
        path.reverse();
        path
    }

    /// The first ancestor of `scope` (possibly itself) that is not shared with `op2`
    /// (`findDistinguishingScope`). `None` if `scope` is an ancestor of `op2` (or equal to it).
    pub fn find_distinguishing_scope(&self, scope: ScopeId, op2: ScopeId) -> Option<ScopeId> {
        if scope == op2 {
            return None; // Quickly check most common cases
        }
        let parent = self.scopes[scope].parent;
        let op2_parent = self.scopes[op2].parent;
        if parent == Some(op2) {
            return Some(scope);
        }
        if op2_parent == Some(scope) {
            return None;
        }
        if parent == op2_parent {
            return Some(scope);
        }
        let this_path = self.scope_path(scope);
        let op2_path = self.scope_path(op2);
        let min = this_path.len().min(op2_path.len());
        for i in 0..min {
            if this_path[i] != op2_path[i] {
                return Some(this_path[i]);
            }
        }
        if min < this_path.len() {
            return Some(this_path[min]); // this_path matches op2_path but is longer
        }
        if min < op2_path.len() {
            return None; // op2_path matches this_path but is longer
        }
        Some(scope) // ancestor paths are identical (only base scopes differ)
    }

    /// The number of scope names needed to resolve a symbol from a scope where it is used
    /// (`Symbol::getResolutionDepth`): 0 if the plain name is visible there, 1 if the name may be
    /// overridden but the parent scope's is not, and so on. A `None` use scope resolves the full
    /// path.
    ///
    /// The C++ method caches its last answer in the symbol; this port recomputes it.
    pub fn get_resolution_depth(&self, sym: SymbolId, use_scope: Option<ScopeId>) -> i32 {
        let s = &self.symbols[sym];
        let scope = s.scope;
        if Some(scope) == use_scope {
            return 0; // Symbol is in scope where it is used
        }
        let Some(use_scope) = use_scope else {
            // Treat null useScope as resolving the full path
            return self.scope_path(scope).len() as i32 - 1; // Don't print global scope
        };
        let distinguish = self.find_distinguishing_scope(scope, use_scope);
        let mut depth = 0;
        let (distinguish_name, terminating) = match distinguish {
            None => (s.name.clone(), Some(scope)), // Symbol scope is ancestor of use scope
            Some(d) => {
                let mut cur = scope;
                while cur != d {
                    depth += 1; // Print its name
                    cur = self.scopes[cur].parent.expect("distinguishing scope is an ancestor");
                }
                depth += 1; // Also print the distinguishing scope name
                (self.scopes[d].name.clone(), self.scopes[d].parent)
            }
        };
        if self.is_name_used(use_scope, &distinguish_name, terminating) {
            depth += 1; // Name was overridden, we need one more distinguishing name
        }
        depth
    }

    /// The first entire mapping of a symbol (`getFirstWholeMap`).
    ///
    /// # Errors
    /// The symbol has no mapping.
    pub fn first_whole_map(&self, sym: SymbolId) -> crate::decompiler::core::error::CoreResult<EntryId> {
        let s = &self.symbols[sym];
        s.mapentry.first().copied().ok_or_else(|| {
            crate::decompiler::core::error::CoreError::low(format!("No mapping for symbol: {}", s.name))
        })
    }

    /// The first non-dynamic mapping of a symbol that contains an address; it may be a partial
    /// entry (`getMapEntry(addr)`).
    pub fn map_entry_at(&self, sym: SymbolId, addr: &Address) -> Option<EntryId> {
        for &eid in &self.symbols[sym].mapentry {
            let res = &self.entries[eid];
            if res.is_dynamic() {
                continue; // a dynamic entry has no address range
            }
            if addr.space != res.addr.space || addr.offset < res.addr.offset {
                continue;
            }
            let diff = addr.offset.wrapping_sub(res.addr.offset) as i32;
            if diff >= res.size {
                continue;
            }
            return Some(eid);
        }
        None
    }

    /// The position of an entry among the entries that map the whole of a symbol, or -1
    /// (`getMapEntryPosition`). As in C++ the *entry being asked about* decides whether each
    /// earlier entry is counted.
    pub fn map_entry_position(
        &self,
        sym: SymbolId,
        entry: EntryId,
        types: &crate::decompiler::core::types::TypeFactory,
    ) -> i32 {
        let s = &self.symbols[sym];
        let mut pos = 0;
        for &tmp in &s.mapentry {
            if tmp == entry {
                return pos;
            }
            if self.entries[entry].size == types.get(s.type_id).size() {
                pos += 1;
            }
        }
        -1
    }
}
