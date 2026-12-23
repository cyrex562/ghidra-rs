//! A scope whose symbols come from the program (`ScopeGhidra`, `ScopeGhidraNamespace`).
//!
//! In C++ `ScopeGhidra` is the global scope of the decompiler when the program lives in a Ghidra
//! client. Its queries (`findAddr`, `findContainer`, `findFunction`, ...) look in a cache, and on a
//! miss ask the client what is mapped at the address, decode the answer into the cache, and
//! remember the addresses the client said hold nothing (the *holes*) so that they are not asked
//! twice. The answers may belong to *namespace* scopes (`ScopeGhidraNamespace`), which are built
//! on first use.
//!
//! # Shape
//!
//! `ScopeGhidra` is [`ScopeBacking::Program`]; the namespace scopes are
//! [`ScopeBacking::ProgramNamespace`]. Both are ordinary [`Scope`]s of the [`Database`]; the cache of
//! the global scope is a second, hidden scope (`ScopeInternal(0, "", glb, this)`) that
//! [`ProgramScope::cache`] names and whose symbols report the global scope as their owner.
//!
//! # Lazy filling: an explicit step
//!
//! The `find*`/`query*` methods of [`Database`] take `&self` and, on a `Program` scope, look at the
//! cache only. Fetching from the program changes the database, so it is an explicit step: the
//! `ghidra_*` methods here take `&mut self` and a [`GhidraEnv`] (the program, the address spaces and
//! the data-types the new symbols need) and do exactly what the C++ override does: cache lookup,
//! then the query to the program. [`ghidra_query_by_addr`](Database::ghidra_query_by_addr) and its
//! siblings are `Scope::query*` with the fetch built in: they walk from the scope that
//! [`map_scope`](Database::map_scope) finds up through its parents, and use the fetching form on a
//! `Program` scope on the way. After one of them has run, the `&self` queries find what it fetched.

use crate::decompiler::core::address::{Address, Range, RangeList};
use crate::decompiler::core::arch::{DataTypeRef, DecompilerProgram, Hole, MappedSymbol, SymbolBody, SymbolQuery};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::ir::varnode_flags as vf;
use crate::decompiler::core::part_map::PartMap;
use crate::decompiler::core::space::SpaceId;
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::core::types::{Metatype, TypeFactory, TypeId};

use super::db::Database;
use super::ids::{EntryId, ScopeId, SymbolId};
use super::scope::{Scope, ScopeBacking};
use super::symbol::{Symbol, SymbolKind};

/// What a program scope needs from the outside to fetch a symbol: the program to ask, the
/// address spaces (for address arithmetic and property ranges) and the data-types to build the
/// new symbols' types from. (`ArchitectureGhidra` in C++, which the scope held.)
pub struct GhidraEnv<'a> {
    /// The program that is asked what is mapped at an address.
    pub program: &'a dyn DecompilerProgram,
    /// The address spaces.
    pub spaces: &'a AddrSpaceManager,
    /// The data-types; symbol types are looked up or created here.
    pub types: &'a mut TypeFactory,
}

/// The state `ScopeGhidra` adds to a scope.
#[derive(Clone, Debug)]
pub struct ProgramScope {
    /// The hidden scope that caches the symbols of the global namespace (`cache`).
    pub(crate) cache: ScopeId,
    /// Queried memory ranges with no symbol in them (`holes`).
    pub(crate) holes: RangeList,
    /// Which address spaces have a range in the global scope (`spacerange`); a query in any
    /// other space is not sent.
    pub(crate) spacerange: Vec<bool>,
    /// The boolean properties of memory when the scope was created, restored by
    /// [`clear_program_scope`](Database::clear_program_scope) (`flagbaseDefault`).
    pub(crate) flagbase_default: PartMap<Address, u32>,
    /// Do the database's properties differ from `flagbase_default` (`cacheDirty`)?
    pub(crate) cache_dirty: bool,
    /// The entry point of the function being decompiled, passed to the program's `code_label`.
    pub(crate) current_function: Option<Address>,
    /// How many queries were sent to the program.
    pub(crate) queries: u32,
}

impl ProgramScope {
    fn new(cache: ScopeId) -> Self {
        ProgramScope {
            cache,
            holes: RangeList::new(),
            spacerange: Vec::new(),
            flagbase_default: PartMap::new(0),
            cache_dirty: false,
            current_function: None,
            queries: 0,
        }
    }

    /// Note that the global range includes (part of) a space (`ScopeGhidra::addRange`).
    pub(crate) fn mark_space(&mut self, spc: SpaceId) {
        let ind = spc.index();
        if self.spacerange.len() <= ind {
            self.spacerange.resize(ind + 1, false);
        }
        self.spacerange[ind] = true;
    }

    /// The hidden scope that caches the global symbols.
    pub fn cache(&self) -> ScopeId {
        self.cache
    }

    /// The memory ranges that were queried and found to have no symbol.
    pub fn holes(&self) -> &RangeList {
        &self.holes
    }

    /// How many queries were sent to the program since the scope was created.
    pub fn query_count(&self) -> u32 {
        self.queries
    }
}

/// Is the name one of Ghidra's default function or data names, `FUN_`/`DAT_` followed by the
/// address (`ArchitectureGhidra::isDynamicSymbolName`)?
pub fn is_dynamic_symbol_name(nm: &str) -> bool {
    let b = nm.as_bytes();
    if b.len() < 8 || b[3] != b'_' {
        return false;
    }
    if !(nm.starts_with("FUN") || nm.starts_with("DAT")) {
        return false;
    }
    b[b.len() - 4..].iter().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
}

impl Database {
    /// Create the global scope as a program scope (`ScopeGhidra(g)` attached with
    /// `attachScope(globalscope, NULL)`), and its cache.
    ///
    /// # Errors
    /// There already is a global scope.
    pub fn new_program_scope(&mut self) -> CoreResult<ScopeId> {
        let mut global = Scope::new_internal(0, "");
        global.backing = ScopeBacking::Program(ProgramScope::new(ScopeId::default()));
        let gid = self.attach_scope(global, None)?;
        let cache = self.scopes.insert(Scope::new_cache(0, "", gid));
        if let ScopeBacking::Program(ps) = &mut self.scopes[gid].backing {
            ps.cache = cache;
        }
        Ok(gid)
    }

    /// The scope that holds the symbol tables of `scope`: the cache for a program scope, the scope
    /// itself otherwise.
    pub(crate) fn table_scope(&self, scope: ScopeId) -> ScopeId {
        match &self.scopes[scope].backing {
            ScopeBacking::Program(ps) => ps.cache,
            _ => scope,
        }
    }

    /// The program-scope state of `scope`, if it is a program scope.
    pub fn program_scope(&self, scope: ScopeId) -> Option<&ProgramScope> {
        match &self.scopes.get(scope)?.backing {
            ScopeBacking::Program(ps) => Some(ps),
            _ => None,
        }
    }

    /// Is the scope a [`ScopeBacking::Program`] scope?
    pub fn is_program_scope(&self, scope: ScopeId) -> bool {
        self.program_scope(scope).is_some()
    }

    fn ps(&self, scope: ScopeId) -> CoreResult<&ProgramScope> {
        self.program_scope(scope).ok_or_else(|| CoreError::low("Not a program scope"))
    }

    fn ps_mut(&mut self, scope: ScopeId) -> CoreResult<&mut ProgramScope> {
        match &mut self.scopes[scope].backing {
            ScopeBacking::Program(ps) => Ok(ps),
            _ => Err(CoreError::low("Not a program scope")),
        }
    }

    /// Lock in the current boolean properties of memory as the default state
    /// (`lockDefaultProperties`).
    ///
    /// # Errors
    /// `scope` is not a program scope.
    pub fn lock_default_properties(&mut self, scope: ScopeId) -> CoreResult<()> {
        let props = self.flagbase.clone();
        let ps = self.ps_mut(scope)?;
        ps.flagbase_default = props;
        ps.cache_dirty = false;
        Ok(())
    }

    /// Tell the scope which function is being decompiled (`DecompileCallback.setFunction`); the
    /// program uses it to name code labels.
    ///
    /// # Errors
    /// `scope` is not a program scope.
    pub fn set_current_function(&mut self, scope: ScopeId, entry: Option<Address>) -> CoreResult<()> {
        self.ps_mut(scope)?.current_function = entry;
        Ok(())
    }

    /// Throw away what was fetched: the cached symbols and the holes, and restore the memory
    /// properties that were fetched (`ScopeGhidra::clear`).
    ///
    /// # Errors
    /// `scope` is not a program scope.
    pub fn clear_program_scope(&mut self, scope: ScopeId) -> CoreResult<()> {
        let cache = self.ps(scope)?.cache;
        self.clear_scope(cache);
        let (dirty, default) = {
            let ps = self.ps_mut(scope)?;
            ps.holes.clear();
            let dirty = ps.cache_dirty;
            ps.cache_dirty = false;
            (dirty, ps.flagbase_default.clone())
        };
        if dirty {
            self.set_properties(default);
        }
        Ok(())
    }

    // ---- decoding what the program answers ---------------------------------------------

    /// The type of a data symbol: the data-type of that name if the factory has one of the right
    /// size, else an unknown type of that size.
    fn data_type_for(env: &mut GhidraEnv<'_>, data_type: &DataTypeRef) -> CoreResult<TypeId> {
        let size = data_type.size.max(1);
        let name = data_type.name.as_str();
        if let Some(desc) = &data_type.desc {
            // `TypeFactoryGhidra::findById`: the program's description of the type
            let ws = env
                .program
                .default_data_space()
                .map(|s| env.spaces.space(s).word_size())
                .unwrap_or(1);
            if let Ok(t) = env.types.get_program_type(desc, ws) {
                if env.types.get(t).size() == size {
                    return Ok(t);
                }
            }
        }
        if let Some(t) = env.types.find_by_name(name) {
            if env.types.get(t).size() == size {
                return Ok(t);
            }
        }
        env.types.get_base(size, Metatype::Unknown)
    }

    /// The scope that holds symbols of the namespace with a given id, creating it (and its
    /// ancestors) if the program describes it (`reresolveScope`). Namespace 0 is the cache.
    fn reresolve_scope(&mut self, env: &GhidraEnv<'_>, scope: ScopeId, id: u64) -> CoreResult<ScopeId> {
        let cache = self.ps(scope)?.cache;
        if id == 0 {
            return Ok(cache);
        }
        if let Some(s) = self.resolve_scope_id(id) {
            return Ok(s);
        }
        let path = env
            .program
            .namespace_path(id)
            .ok_or_else(|| CoreError::low("Could not get namespace info"))?;
        if path.is_empty() {
            return Ok(cache);
        }
        let mut cur = scope;
        for node in path {
            cur = self.find_create_scope(node.id, &node.name, Some(cur))?;
        }
        Ok(cur)
    }

    /// Build the symbol that the program described, in the table of `scope`.
    fn build_program_symbol(
        &mut self,
        env: &mut GhidraEnv<'_>,
        scope: ScopeId,
        body: SymbolBody,
    ) -> CoreResult<SymbolId> {
        let owner = self.owner_of(scope);
        let none = Address::invalid();
        match body {
            SymbolBody::Function { name, id, entry, size } => {
                let mut sym = Symbol::function(owner, &name, size.max(1), env.types)?;
                sym.symbol_id = id;
                let sid = self.add_symbol_internal(scope, sym, env.types)?;
                self.add_map_point(scope, sid, &entry, &none, env.spaces, env.types)?;
                Ok(sid)
            }
            SymbolBody::FunctionShell { name, id, addr } => {
                let mut sym = Symbol::function(owner, &name, 1, env.types)?;
                sym.symbol_id = id;
                let sid = self.add_symbol_internal(scope, sym, env.types)?;
                self.add_map_point(scope, sid, &addr, &none, env.spaces, env.types)?;
                Ok(sid)
            }
            SymbolBody::Data { name, id, addr, data_type, read_only, volatile } => {
                let ct = Self::data_type_for(env, &data_type)?;
                let mut sym = Symbol::new(owner, &name, ct);
                sym.symbol_id = id;
                sym.flags |= vf::TYPELOCK | vf::NAMELOCK;
                // `HighCodeSymbol` is type-locked, `HighSymbol.isIsolated` is its type lock, and
                // `encodeHeader` sends it as `merge="false"`: `Symbol::decodeHeader` sets `isolate`,
                // so `Merge::mergeTestAdjacent` never speculatively merges a local with the global
                sym.set_isolated(true, env.types);
                if read_only {
                    sym.flags |= vf::READONLY;
                }
                if volatile {
                    sym.flags |= vf::VOLATIL;
                }
                // `Symbol::decodeBody` ends with `checkSizeTypeLock`: a type-locked symbol of an
                // `undefined` type has its size locked, but its type can float (ActionNameVars
                // gives it the type the analysis infers)
                sym.check_size_type_lock(env.types);
                let sid = self.add_symbol_internal(scope, sym, env.types)?;
                self.add_map_point(scope, sid, &addr, &none, env.spaces, env.types)?;
                Ok(sid)
            }
            SymbolBody::Label { name, addr } => self.add_code_label(scope, &addr, &name, env.spaces, env.types),
            SymbolBody::ExternRef { name, addr, ref_addr } => {
                // `HighExternalSymbol.encode` appends `_exref` to the name
                let nm = if name.is_empty() { name } else { format!("{name}_exref") };
                self.add_external_ref(scope, &addr, &ref_addr, &nm, env.spaces, env.types)
            }
        }
    }

    /// A hole: remember the range as having no symbol and keep its memory properties
    /// (`decodeHole`).
    fn cache_hole(&mut self, env: &GhidraEnv<'_>, scope: ScopeId, hole: &Hole) -> CoreResult<()> {
        let mut flags = 0;
        if hole.read_only {
            flags |= vf::READONLY;
        }
        if hole.volatile {
            flags |= vf::VOLATIL;
        }
        let range = Range::new(hole.first.space, hole.first.offset, hole.last);
        self.ps_mut(scope)?.holes.insert_range(range.space, range.first, range.last);
        if flags != 0 {
            self.set_property_range(flags, &range, env.spaces);
            self.ps_mut(scope)?.cache_dirty = true;
        }
        Ok(())
    }

    /// Put a symbol the program described into the cache (the symbol half of `dump2Cache`).
    fn cache_symbol(
        &mut self,
        env: &mut GhidraEnv<'_>,
        scope: ScopeId,
        ms: MappedSymbol,
    ) -> CoreResult<SymbolId> {
        let cache = self.ps(scope)?.cache;
        let target = self.reresolve_scope(env, scope, ms.namespace)?;
        let sid = self.build_program_symbol(env, target, ms.body)?;
        let entry = self.first_whole_map(sid)?;
        if self.entries[entry].is_dynamic() {
            return Ok(sid); // a dynamic entry has no memory range to cache
        }
        let (eaddr, esize, first, last) = {
            let e = &self.entries[entry];
            (e.addr, e.size, e.first(), e.last())
        };
        if target != cache {
            // With a namespace the address range is marked as a hole, so the same query does not
            // go to the program again: a function can only refer to one global symbol at an address.
            let last = eaddr.offset.wrapping_add(esize as i64 as u64).wrapping_sub(1);
            self.ps_mut(scope)?.holes.insert_range(eaddr.space, eaddr.offset, last);
        }
        // The decompiler does not maintain memory properties itself, so cache the ones that came
        // with the symbol
        let props = self.symbols[sid].flags & (vf::READONLY | vf::VOLATIL);
        if props != 0 {
            let range = Range::new(eaddr.space, first, last);
            self.set_property_range(props, &range, env.spaces);
            self.ps_mut(scope)?.cache_dirty = true;
        }
        Ok(sid)
    }

    /// Ask the program about an address and cache the answer (`removeQuery`). `None` when the
    /// query was not sent (not in the global range, or in a hole), when the program had nothing to
    /// say or answered with a hole.
    fn remove_query(
        &mut self,
        env: &mut GhidraEnv<'_>,
        scope: ScopeId,
        addr: &Address,
    ) -> CoreResult<Option<SymbolId>> {
        {
            let ps = self.ps(scope)?;
            let ind = addr.space.index();
            if !ps.spacerange.get(ind).copied().unwrap_or(false) {
                return Ok(None);
            }
            if ps.holes.in_range(addr, 1) {
                return Ok(None); // already queried
            }
        }
        self.ps_mut(scope)?.queries += 1;
        match env.program.mapped_symbols(addr)? {
            Some(SymbolQuery::Symbol(ms)) => Ok(Some(self.cache_symbol(env, scope, ms)?)),
            Some(SymbolQuery::Hole(h)) => {
                self.cache_hole(env, scope, &h)?;
                Ok(None)
            }
            None => Ok(None),
        }
    }

    // ---- the overrides of ScopeGhidra -----------------------------------------------------

    /// The entry mapped at exactly `addr` and valid at `usepoint`, asking the program on a cache
    /// miss (`ScopeGhidra::findAddr`).
    ///
    /// # Errors
    /// `scope` is not a program scope, or the program's answer cannot be turned into a symbol.
    pub fn ghidra_find_addr(
        &mut self,
        env: &mut GhidraEnv<'_>,
        scope: ScopeId,
        addr: &Address,
        usepoint: &Address,
    ) -> CoreResult<Option<EntryId>> {
        let cache = self.ps(scope)?.cache;
        let mut entry = self.find_addr(cache, addr, usepoint);
        if entry.is_none() {
            if self.find_container(cache, addr, 1, &Address::invalid()).is_some() {
                return Ok(None); // already queried, but the symbol does not start at our address
            }
            if let Some(sym) = self.remove_query(env, scope, addr)? {
                // may be none: the symbol can start before the queried address
                entry = self.map_entry_at(sym, addr);
            }
        }
        Ok(entry.filter(|e| self.entries[*e].addr == *addr))
    }

    /// The entry that contains a range, asking the program on a cache miss
    /// (`ScopeGhidra::findContainer`).
    ///
    /// # Errors
    /// As [`ghidra_find_addr`](Self::ghidra_find_addr).
    pub fn ghidra_find_container(
        &mut self,
        env: &mut GhidraEnv<'_>,
        scope: ScopeId,
        addr: &Address,
        size: i32,
        usepoint: &Address,
    ) -> CoreResult<Option<EntryId>> {
        let cache = self.ps(scope)?.cache;
        let mut entry = self.find_closest_fit(cache, addr, size, usepoint);
        if entry.is_none() {
            if let Some(sym) = self.remove_query(env, scope, addr)? {
                entry = self.map_entry_at(sym, addr);
            }
        }
        Ok(entry.filter(|&e| {
            // the entry contains addr, does it contain addr+size
            let en = &self.entries[e];
            let last = en.addr.offset.wrapping_add(en.size as i64 as u64).wrapping_sub(1);
            last >= addr.offset.wrapping_add(size as i64 as u64).wrapping_sub(1)
        }))
    }

    /// The entry before `addr`, found by probing for the symbol that holds each eighth byte below
    /// the one `addr` is in, asking the program on a cache miss (`ScopeGhidra::findSymbolBefore`).
    ///
    /// # Errors
    /// As [`ghidra_find_addr`](Self::ghidra_find_addr).
    pub fn ghidra_find_symbol_before(
        &mut self,
        env: &mut GhidraEnv<'_>,
        scope: ScopeId,
        addr: &Address,
        usepoint: &Address,
    ) -> CoreResult<Option<EntryId>> {
        let mut off = addr.offset;
        if let Some(res) = self.ghidra_find_container(env, scope, addr, 1, usepoint)? {
            off = self.entries[res].addr.offset;
        }
        if off == 0 {
            return Ok(None);
        }
        off -= if off & 7 == 0 { 8 } else { off & 7 };
        self.ghidra_find_container(env, scope, &Address::new(addr.space, off), 1, usepoint)
    }

    /// The entry after `addr`, found by probing for the symbol that holds the eighth byte above
    /// the entry `addr` is in, asking the program on a cache miss (`ScopeGhidra::findSymbolAfter`).
    ///
    /// # Errors
    /// As [`ghidra_find_addr`](Self::ghidra_find_addr).
    pub fn ghidra_find_symbol_after(
        &mut self,
        env: &mut GhidraEnv<'_>,
        scope: ScopeId,
        addr: &Address,
        usepoint: &Address,
        highest: u64,
    ) -> CoreResult<Option<EntryId>> {
        let mut off = addr.offset;
        if let Some(res) = self.ghidra_find_container(env, scope, addr, 1, usepoint)? {
            let e = &self.entries[res];
            off = e.addr.offset.wrapping_add(e.size as i64 as u64).wrapping_sub(1);
        }
        if off & 7 != 0 {
            off -= off & 7;
        }
        off = off.wrapping_add(8);
        if off < addr.offset || off > highest {
            return Ok(None);
        }
        self.ghidra_find_container(env, scope, &Address::new(addr.space, off), 1, usepoint)
    }

    /// The function symbol that starts at `addr`, asking the program on a cache miss
    /// (`ScopeGhidra::findFunction`).
    ///
    /// # Errors
    /// As [`ghidra_find_addr`](Self::ghidra_find_addr).
    pub fn ghidra_find_function(
        &mut self,
        env: &mut GhidraEnv<'_>,
        scope: ScopeId,
        addr: &Address,
    ) -> CoreResult<Option<SymbolId>> {
        let cache = self.ps(scope)?.cache;
        let mut res = self.find_function(cache, addr);
        if res.is_none() && self.find_container(cache, addr, 1, &Address::invalid()).is_none() {
            // not queried before (a query that returned something other than a function would
            // have left an entry)
            if let Some(sym) = self.remove_query(env, scope, addr)? {
                if matches!(self.symbols[sym].kind, SymbolKind::Function { .. }) {
                    res = Some(sym);
                }
            }
        }
        Ok(res)
    }

    /// The external reference symbol at `addr`, asking the program on a cache miss
    /// (`ScopeGhidra::findExternalRef`).
    ///
    /// # Errors
    /// As [`ghidra_find_addr`](Self::ghidra_find_addr).
    pub fn ghidra_find_external_ref(
        &mut self,
        env: &mut GhidraEnv<'_>,
        scope: ScopeId,
        addr: &Address,
    ) -> CoreResult<Option<SymbolId>> {
        let cache = self.ps(scope)?.cache;
        let mut res = self.find_external_ref(cache, addr);
        if res.is_none() && self.find_container(cache, addr, 1, &Address::invalid()).is_none() {
            if let Some(sym) = self.remove_query(env, scope, addr)? {
                if matches!(self.symbols[sym].kind, SymbolKind::ExternRef { .. }) {
                    res = Some(sym);
                }
            }
        }
        Ok(res)
    }

    /// The code label at `addr`, asking the program on a cache miss (`ScopeGhidra::findCodeLabel`).
    ///
    /// # Errors
    /// As [`ghidra_find_addr`](Self::ghidra_find_addr).
    pub fn ghidra_find_code_label(
        &mut self,
        env: &mut GhidraEnv<'_>,
        scope: ScopeId,
        addr: &Address,
    ) -> CoreResult<Option<SymbolId>> {
        let cache = self.ps(scope)?.cache;
        let mut res = self.find_code_label(cache, addr);
        if res.is_none() && self.find_addr(cache, addr, &Address::invalid()).is_none() {
            // not queried before, or the query returned something other than a code label
            let current = self.ps(scope)?.current_function;
            self.ps_mut(scope)?.queries += 1;
            if let Some(name) = env.program.code_label(addr, current.as_ref()) {
                if !name.is_empty() {
                    res = Some(self.add_code_label(cache, addr, &name, env.spaces, env.types)?);
                }
            }
        }
        Ok(res)
    }

    /// The function symbol an external reference refers to, asking the program if it is not
    /// cached (`ScopeGhidra::resolveExternalRefFunction`).
    ///
    /// # Errors
    /// `sym` is not an external reference, or as [`ghidra_find_addr`](Self::ghidra_find_addr).
    pub fn ghidra_resolve_external_ref_function(
        &mut self,
        env: &mut GhidraEnv<'_>,
        scope: ScopeId,
        sym: SymbolId,
    ) -> CoreResult<Option<SymbolId>> {
        let cache = self.ps(scope)?.cache;
        let SymbolKind::ExternRef { ref_addr } = self.symbols[sym].kind else {
            return Err(CoreError::low("Not an external reference symbol"));
        };
        // Truncate the search at this scope: the usual query to the program is not wanted if the
        // function is not in the cache
        let base = self.map_scope(Some(scope), &ref_addr, &Address::invalid());
        let mut res = self.stack_function(base, Some(scope), &ref_addr).found;
        if res.is_none() {
            res = self.find_function(cache, &ref_addr);
        }
        if res.is_none() {
            // not in the cache: recover the external function through the special interface
            let entry = self.first_whole_map(sym)?;
            let eaddr = self.entries[entry].addr;
            self.ps_mut(scope)?.queries += 1;
            if let Some(ms) = env.program.external_ref(&eaddr)? {
                let fsym = self.cache_symbol(env, scope, ms)?; // make sure the function is cached
                if matches!(self.symbols[fsym].kind, SymbolKind::Function { .. }) {
                    res = Some(fsym);
                }
            }
        }
        Ok(res)
    }

    /// Is a name used in a namespace between `scope` and `op2`? A [`ScopeBacking::ProgramNamespace`]
    /// scope asks the program, except for the default `FUN_`/`DAT_` names which are assumed not to
    /// collide (`ScopeGhidraNamespace::isNameUsed`); any other scope answers from its own symbols.
    pub fn ghidra_is_name_used(
        &self,
        program: &dyn DecompilerProgram,
        scope: ScopeId,
        nm: &str,
        op2: Option<ScopeId>,
    ) -> bool {
        if !matches!(self.scopes[scope].backing, ScopeBacking::ProgramNamespace) {
            return self.is_name_used(scope, nm, op2);
        }
        if is_dynamic_symbol_name(nm) {
            return false; // just assume default FUN_ and DAT_ names do not collide
        }
        let other_id = match op2 {
            Some(o) if matches!(self.scopes[o].backing, ScopeBacking::ProgramNamespace) => self.scopes[o].unique_id,
            _ => 0,
        };
        program.is_name_used(nm, self.scopes[scope].unique_id, other_id)
    }

    // ---- Scope::query* with the fetch built in --------------------------------------------

    /// `Scope::queryByAddr` for a scope tree with a program scope at its root: the entry mapped to
    /// exactly `addr` and valid at `usepoint`, fetching from the program when the search reaches
    /// the program scope.
    ///
    /// # Errors
    /// As [`ghidra_find_addr`](Self::ghidra_find_addr).
    pub fn ghidra_query_by_addr(
        &mut self,
        env: &mut GhidraEnv<'_>,
        scope: ScopeId,
        addr: &Address,
        usepoint: &Address,
    ) -> CoreResult<Option<EntryId>> {
        if addr.space == SpaceId::CONSTANT {
            return Ok(None);
        }
        let mut cur = self.map_scope(Some(scope), addr, usepoint);
        while let Some(s) = cur {
            let found = if self.is_program_scope(s) {
                self.ghidra_find_addr(env, s, addr, usepoint)?
            } else {
                self.find_addr(s, addr, usepoint)
            };
            if found.is_some() {
                return Ok(found);
            }
            if self.in_scope(s, addr, 1, usepoint) {
                return Ok(None); // discovery of a new variable
            }
            cur = self.scopes[s].parent;
        }
        Ok(None)
    }

    /// `Scope::queryContainer` with the fetch built in.
    ///
    /// # Errors
    /// As [`ghidra_find_addr`](Self::ghidra_find_addr).
    pub fn ghidra_query_container(
        &mut self,
        env: &mut GhidraEnv<'_>,
        scope: ScopeId,
        addr: &Address,
        size: i32,
        usepoint: &Address,
    ) -> CoreResult<Option<EntryId>> {
        if addr.space == SpaceId::CONSTANT {
            return Ok(None);
        }
        let mut cur = self.map_scope(Some(scope), addr, usepoint);
        while let Some(s) = cur {
            let found = if self.is_program_scope(s) {
                self.ghidra_find_container(env, s, addr, size, usepoint)?
            } else {
                self.find_container(s, addr, size, usepoint)
            };
            if found.is_some() {
                return Ok(found);
            }
            if self.in_scope(s, addr, size, usepoint) {
                return Ok(None);
            }
            cur = self.scopes[s].parent;
        }
        Ok(None)
    }

    /// `Scope::queryFunction(addr)` with the fetch built in: the function symbol that starts at
    /// `addr`.
    ///
    /// # Errors
    /// As [`ghidra_find_addr`](Self::ghidra_find_addr).
    pub fn ghidra_query_function(
        &mut self,
        env: &mut GhidraEnv<'_>,
        scope: ScopeId,
        addr: &Address,
    ) -> CoreResult<Option<SymbolId>> {
        if addr.space == SpaceId::CONSTANT {
            return Ok(None);
        }
        let none = Address::invalid();
        let mut cur = self.map_scope(Some(scope), addr, &none);
        while let Some(s) = cur {
            let found = if self.is_program_scope(s) {
                self.ghidra_find_function(env, s, addr)?
            } else {
                self.find_function(s, addr)
            };
            if found.is_some() {
                return Ok(found);
            }
            if self.in_scope(s, addr, 1, &none) {
                return Ok(None);
            }
            cur = self.scopes[s].parent;
        }
        Ok(None)
    }

    /// `Scope::queryCodeLabel` with the fetch built in.
    ///
    /// # Errors
    /// As [`ghidra_find_addr`](Self::ghidra_find_addr).
    pub fn ghidra_query_code_label(
        &mut self,
        env: &mut GhidraEnv<'_>,
        scope: ScopeId,
        addr: &Address,
    ) -> CoreResult<Option<SymbolId>> {
        if addr.space == SpaceId::CONSTANT {
            return Ok(None);
        }
        let none = Address::invalid();
        let mut cur = self.map_scope(Some(scope), addr, &none);
        while let Some(s) = cur {
            let found = if self.is_program_scope(s) {
                self.ghidra_find_code_label(env, s, addr)?
            } else {
                self.find_code_label(s, addr)
            };
            if found.is_some() {
                return Ok(found);
            }
            if self.in_scope(s, addr, 1, &none) {
                return Ok(None);
            }
            cur = self.scopes[s].parent;
        }
        Ok(None)
    }

    /// `Scope::queryExternalRefFunction` with the fetch built in: the function an external
    /// reference at `addr` refers to.
    ///
    /// # Errors
    /// As [`ghidra_find_addr`](Self::ghidra_find_addr).
    pub fn ghidra_query_external_ref_function(
        &mut self,
        env: &mut GhidraEnv<'_>,
        scope: ScopeId,
        addr: &Address,
    ) -> CoreResult<Option<SymbolId>> {
        if addr.space == SpaceId::CONSTANT {
            return Ok(None);
        }
        let mut cur = self.map_scope(Some(scope), addr, &Address::invalid());
        while let Some(s) = cur {
            // no discovery: a function in a lower scope may be masking the reference
            let found = if self.is_program_scope(s) {
                self.ghidra_find_external_ref(env, s, addr)?
            } else {
                self.find_external_ref(s, addr)
            };
            if let Some(sym) = found {
                return if self.is_program_scope(s) {
                    self.ghidra_resolve_external_ref_function(env, s, sym)
                } else {
                    Ok(self.resolve_external_ref_function(s, sym))
                };
            }
            cur = self.scopes[s].parent;
        }
        Ok(None)
    }
}
