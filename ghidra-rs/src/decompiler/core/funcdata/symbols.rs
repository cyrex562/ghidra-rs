//! High-level variables, symbol properties of varnodes, symbol linking and syncing, dynamic
//! mapping and globals (`funcdata_varnode.cc`, and the `Varnode` symbol methods of `varnode.cc`
//! that need the symbol table and the high-variable bank together).

use crate::decompiler::core::address::Address;
use crate::decompiler::core::database::{category, dispflags, EntryId, ScopeId, SymbolId, SymbolKind};
use crate::decompiler::core::database::NameEnv;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::ir::high_variable::HighEnv;
use crate::decompiler::core::ir::piece_node::PieceNode;
use crate::decompiler::core::ir::varnode_flags as vf;
use crate::decompiler::core::ir::{DynamicHash, GraphView, HighId, LocPos, VarnodeId};
use crate::decompiler::core::space::{SpaceId, SpaceType};
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::core::types::{Metatype, TypeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::{FuncEnv, FuncEnvMut, Funcdata};

/// The read-only environment of the high-variable bank (symbol table, data-types, spaces).
pub(crate) fn high_env<'e>(env: &FuncEnv<'e, '_>) -> HighEnv<'e> {
    HighEnv { db: env.db, types: env.types, spaces: env.arch.spaces() }
}

impl Funcdata {
    /// The local scope of the function, or an error if it has none.
    ///
    /// # Errors
    /// The function has no local scope.
    pub fn local_scope_id(&self) -> CoreResult<ScopeId> {
        self.localmap.ok_or_else(|| CoreError::low("Function has no local scope"))
    }

    /// The high-level variable of a varnode (`Varnode::getHigh`).
    ///
    /// # Errors
    /// Variables are off, or the varnode has none ("Variable does not have high-level representation").
    pub fn require_high(&self, vn: VarnodeId) -> CoreResult<HighId> {
        self.graph.ir.vbank[vn]
            .high()
            .ok_or_else(|| CoreError::low("Variable does not have high-level representation"))
    }

    /// The code address where a varnode is used (`Varnode::getUsePoint`): the defining op's
    /// address, or one before the function entry for an input.
    pub fn use_point(&self, vn: VarnodeId, spaces: &AddrSpaceManager) -> Address {
        let v = &self.graph.ir.vbank[vn];
        match v.def() {
            Some(def) if v.is_written() => self.graph.ir.obank[def].addr(),
            _ => self.baseaddr.add(spaces, -1),
        }
    }

    /// The symbol of the variable `h` (`HighVariable::getSymbol`).
    ///
    /// # Errors
    /// Two members map to different symbols.
    pub fn high_symbol(&mut self, env: &FuncEnv<'_, '_>, h: HighId) -> CoreResult<Option<SymbolId>> {
        self.highs.symbol(h, &self.graph.ir.vbank, high_env(env))
    }

    /// The data-type of the variable `h` (`HighVariable::getType`).
    ///
    /// # Errors
    /// The variable has no member.
    pub fn high_type_of(&mut self, env: &FuncEnv<'_, '_>, h: HighId) -> CoreResult<TypeId> {
        self.highs.get_type(h, &self.graph.ir.vbank, high_env(env))
    }

    // ---- high variables and properties ---------------------------------------------------------

    /// Give a varnode its high-level variable if variables are on (`assignHigh`). Annotations get
    /// none. Returns the new variable.
    ///
    /// # Errors
    /// The variable's symbol cannot be attached.
    pub fn assign_high(&mut self, env: &FuncEnv<'_, '_>, vn: VarnodeId) -> CoreResult<Option<HighId>> {
        if !self.is_high_on() {
            return Ok(None);
        }
        if self.graph.ir.vbank[vn].has_cover() {
            self.graph.ir.vbank[vn].calc_cover();
        }
        let ty = self.graph.ir.vbank[vn].ty();
        if env.types.get(ty).has_warning() {
            self.issue_datatype_warning(env, ty);
        }
        if self.graph.ir.vbank[vn].is_annotation() {
            return Ok(None);
        }
        let h = self.highs.create(&mut self.graph.ir.vbank, high_env(env), vn)?;
        Ok(Some(h))
    }

    /// Look up the boolean properties and data-type information the symbol table has for the
    /// varnode's storage (`setVarnodeProperties`).
    ///
    /// # Errors
    /// The symbol cannot be attached to the variable.
    pub fn set_varnode_properties(&mut self, env: &mut FuncEnvMut<'_, '_>, vn: VarnodeId) -> CoreResult<()> {
        if !self.graph.ir.vbank[vn].is_mapped() {
            if let Some(scope) = self.localmap {
                let v = &self.graph.ir.vbank[vn];
                let (addr, size) = (v.addr(), v.size());
                let usepoint = self.use_point(vn, env.arch.spaces());
                let (entry, vflags) = env.query_properties(scope, &addr, size, &usepoint)?;
                match entry {
                    // Let entry try to force type
                    Some(e) => {
                        self.set_symbol_properties(env, vn, e)?;
                    }
                    None => self.highs.set_varnode_flags(&mut self.graph.ir.vbank, vn, vflags & !vf::TYPELOCK),
                }
            }
        }
        if self.graph.ir.vbank[vn].cover_raw().is_none() && self.is_high_on() {
            self.graph.ir.vbank[vn].calc_cover();
        }
        Ok(())
    }

    /// Change a varnode's data-type and lock state subject to restrictions, and tell its variable
    /// (`Varnode::updateType(ct, lock, override)`). Returns whether anything changed.
    pub fn update_varnode_type(
        &mut self,
        env: &FuncEnv<'_, '_>,
        vn: VarnodeId,
        ct: TypeId,
        lock: bool,
        override_lock: bool,
    ) -> bool {
        let changed = self.graph.ir.vbank[vn].update_type_locked(ct, lock, override_lock, env.types);
        if changed {
            if let Some(h) = self.graph.ir.vbank[vn].high() {
                self.highs.type_dirty(h);
            }
        }
        changed
    }

    /// `SymbolEntry::updateType(Varnode)`: if the entry's symbol locks its type, force the piece
    /// of it that the varnode is onto the varnode.
    fn entry_update_type(&mut self, env: &mut FuncEnvMut<'_, '_>, entry: EntryId, vn: VarnodeId) -> CoreResult<bool> {
        let sym = env.db.entry(entry).symbol();
        if env.db.symbol(sym).flags() & vf::TYPELOCK != 0 {
            // Type will just get replaced if not locked
            let symty = env.db.symbol(sym).type_id();
            let v = &self.graph.ir.vbank[vn];
            let (addr, size) = (v.addr(), v.size());
            if let Some(dt) = env.db.entry(entry).sized_type(symty, &addr, size, env.types)? {
                return Ok(self.update_varnode_type(&env.view(), vn, dt, true, true));
            }
        }
        Ok(false)
    }

    /// Take the properties of a symbol entry onto a varnode (`Varnode::setSymbolProperties`).
    /// Returns `true` if the data-type or the mapping changed.
    ///
    /// # Errors
    /// The symbol cannot be attached to the variable.
    pub fn set_symbol_properties(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        vn: VarnodeId,
        entry: EntryId,
    ) -> CoreResult<bool> {
        let mut res = self.entry_update_type(env, entry, vn)?;
        let sym = env.db.entry(entry).symbol();
        if env.db.symbol(sym).is_type_locked() && self.graph.ir.vbank[vn].symbol_entry() != Some(entry) {
            self.graph.ir.vbank[vn].set_symbol_entry(Some(entry));
            if let Some(h) = self.graph.ir.vbank[vn].high() {
                self.highs.set_symbol(h, &self.graph.ir.vbank, high_env(&env.view()), vn)?;
            }
            res = true;
        }
        let fl = env.db.entry_all_flags(entry) & !vf::TYPELOCK;
        self.highs.set_varnode_flags(&mut self.graph.ir.vbank, vn, fl);
        Ok(res)
    }

    /// Map a varnode to a symbol entry, marking it mapped (and name-locked if its symbol is)
    /// (`Varnode::setSymbolEntry`).
    ///
    /// # Errors
    /// The variable already has a different symbol.
    pub fn set_symbol_entry(&mut self, env: &mut FuncEnvMut<'_, '_>, vn: VarnodeId, entry: EntryId) -> CoreResult<()> {
        self.graph.ir.vbank[vn].set_symbol_entry(Some(entry));
        let mut fl = vf::MAPPED; // Flags are generally not changed, but we do mark this as mapped
        let sym = env.db.entry(entry).symbol();
        if env.db.symbol(sym).is_name_locked() {
            fl |= vf::NAMELOCK;
        }
        self.highs.set_varnode_flags(&mut self.graph.ir.vbank, vn, fl);
        if let Some(h) = self.graph.ir.vbank[vn].high() {
            self.highs.set_symbol(h, &self.graph.ir.vbank, high_env(&env.view()), vn)?;
        }
        Ok(())
    }

    /// Attach a symbol reference to a constant's variable (`Varnode::setSymbolReference`).
    pub fn set_symbol_reference(&mut self, env: &FuncEnv<'_, '_>, vn: VarnodeId, entry: EntryId, off: i32) {
        if let Some(h) = self.graph.ir.vbank[vn].high() {
            let sym = env.db.entry(entry).symbol();
            self.highs.set_symbol_reference(h, sym, off);
        }
    }

    /// Copy the type, symbol mapping and locks of `from` onto `vn` (`Varnode::copySymbol`).
    ///
    /// # Errors
    /// The variable already has a different symbol.
    pub fn copy_symbol(&mut self, env: &mut FuncEnvMut<'_, '_>, vn: VarnodeId, from: VarnodeId) -> CoreResult<()> {
        let src = &self.graph.ir.vbank[from];
        let (ty, entry, srcflags) = (src.ty(), src.symbol_entry(), src.flags());
        let dst = &mut self.graph.ir.vbank[vn];
        dst.set_type_raw(ty); // Copy any type
        dst.set_symbol_entry(entry); // Copy any symbol
        dst.clear_flags(vf::TYPELOCK | vf::NAMELOCK);
        dst.set_flags((vf::TYPELOCK | vf::NAMELOCK) & srcflags);
        if let Some(h) = self.graph.ir.vbank[vn].high() {
            self.highs.type_dirty(h);
            if entry.is_some() {
                self.highs.set_symbol(h, &self.graph.ir.vbank, high_env(&env.view()), vn)?;
            }
        }
        Ok(())
    }

    /// Copy the markup of an equate symbol if the value of `vn` is close to the equate's value
    /// (`Varnode::copySymbolIfValid`).
    ///
    /// # Errors
    /// As [`copy_symbol`](Self::copy_symbol).
    pub fn copy_symbol_if_valid(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        vn: VarnodeId,
        from: VarnodeId,
    ) -> CoreResult<()> {
        let Some(entry) = self.graph.ir.vbank[from].symbol_entry() else { return Ok(()) };
        let sym = env.db.symbol(env.db.entry(entry).symbol());
        if !matches!(sym.kind(), SymbolKind::Equate { .. }) {
            return Ok(());
        }
        let v = &self.graph.ir.vbank[vn];
        if sym.is_value_close(v.offset(), v.size()) {
            self.copy_symbol(env, vn, from)?; // Propagate the markup into our new constant
        }
        Ok(())
    }

    /// Remove the symbol mapping from every member of the varnode's variable
    /// (`Varnode::clearSymbolLinks`).
    ///
    /// A varnode without a variable (released 12.2) just loses its own entry and properties.
    ///
    /// # Errors
    /// Never, kept as a `Result` for the callers' sake.
    pub fn clear_symbol_links(&mut self, vn: VarnodeId) -> CoreResult<()> {
        let Some(h) = self.graph.ir.vbank[vn].high() else {
            self.graph.ir.vbank[vn].set_symbol_entry(None);
            self.highs.clear_varnode_flags(&mut self.graph.ir.vbank, vn, vf::NAMELOCK | vf::TYPELOCK | vf::MAPPED);
            return Ok(());
        };
        let members: Vec<VarnodeId> = self.highs[h].instances().to_vec();
        let mut found_entry = false;
        for m in members {
            found_entry = found_entry || self.graph.ir.vbank[m].symbol_entry().is_some();
            self.graph.ir.vbank[m].set_symbol_entry(None);
            self.highs.clear_varnode_flags(&mut self.graph.ir.vbank, m, vf::NAMELOCK | vf::TYPELOCK | vf::MAPPED);
        }
        if found_entry {
            self.highs.symbol_dirty(h);
        }
        Ok(())
    }

    // ---- syncing varnodes with the local scope ------------------------------------------------------

    /// Update the properties and data-types of all varnodes in the local scope's space so that
    /// they agree with the symbols (`syncVarnodesWithSymbols`). Returns `true` if anything changed.
    ///
    /// # Errors
    /// The scope is not local.
    pub fn sync_varnodes_with_symbols(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        lm: ScopeId,
        update_datatypes: bool,
        unmapped_alias_check: bool,
    ) -> CoreResult<bool> {
        let space: SpaceId = env
            .db
            .local_scope(lm)
            .ok_or_else(|| CoreError::low("Scope is not a local scope"))?
            .space();
        let mut updateoccurred = false;
        let mut iter = self.graph.ir.vbank.begin_loc_space(space);
        let enditer = self.graph.ir.vbank.end_loc_space(space, env.arch.spaces());
        while iter != enditer {
            let Some(vnexemplar) = iter.id() else { break };
            let v = &self.graph.ir.vbank[vnexemplar];
            let (addr, size) = (v.addr(), v.size());
            let usepoint = self.use_point(vnexemplar, env.arch.spaces());
            let entry = env.db.find_overlap(lm, &addr, size);
            let mut ct: Option<TypeId> = None;
            let mut fl: u32;
            if let Some(entry) = entry {
                fl = env.db.entry_all_flags(entry);
                if env.db.entry(entry).size() >= size {
                    if update_datatypes {
                        let symty = env.db.symbol(env.db.entry(entry).symbol()).type_id();
                        ct = env.db.entry(entry).sized_type(symty, &addr, size, env.types)?;
                        if let Some(t) = ct {
                            if env.types.get(t).metatype() == Metatype::Unknown {
                                ct = None;
                            }
                        }
                    }
                } else {
                    // Overlapping but not containing
                    fl &= !(vf::TYPELOCK | vf::NAMELOCK);
                }
            } else if env.db.in_scope(lm, &addr, size, &usepoint) {
                // Could not find any symbol
                fl = vf::MAPPED | vf::ADDRTIED;
            } else if unmapped_alias_check {
                let unaliased = env.db.is_unmapped_unaliased(lm, &self.graph.ir.vbank[vnexemplar])?;
                fl = if unaliased { vf::NOLOCALALIAS } else { 0 };
            } else {
                fl = 0;
            }
            let group_end: LocPos = self.graph.ir.vbank.end_loc_size(size, &addr);
            if self.sync_varnodes_with_symbol(env.arch.spaces(), iter, group_end, fl, ct) {
                updateoccurred = true;
            }
            iter = group_end;
        }
        Ok(updateoccurred)
    }

    /// Set the flags and (optionally) data-type of every varnode in `[iter, group_end)`, the
    /// varnodes with one storage address and size (`syncVarnodesWithSymbol`).
    fn sync_varnodes_with_symbol(&mut self, spaces: &AddrSpaceManager, iter: LocPos, group_end: LocPos, fl: u32, ct: Option<TypeId>) -> bool {
        let mut fl = fl;
        let mut mask = vf::MAPPED;
        if fl & vf::ADDRTIED == 0 {
            // Is the addrtied flags cleared
            mask |= vf::ADDRTIED | vf::ADDRFORCE;
        }
        if fl & vf::NOLOCALALIAS != 0 {
            mask |= vf::NOLOCALALIAS | vf::ADDRFORCE;
        }
        fl &= mask;
        let group: Vec<VarnodeId> = self.graph.ir.vbank.loc_iter(iter, group_end).collect();
        let mut updateoccurred = false;
        for vn in group {
            if self.graph.ir.vbank[vn].is_free() {
                continue;
            }
            let vnflags = self.graph.ir.vbank[vn].flags();
            if self.graph.ir.vbank[vn].symbol_entry().is_some() {
                // If there is already an attached SymbolEntry (dynamic)
                let local_mask = mask & !vf::MAPPED; // Make sure 'mapped' bit is unchanged
                let local_flags = fl & local_mask;
                if vnflags & local_mask != local_flags {
                    updateoccurred = true;
                    self.highs.set_varnode_flags(&mut self.graph.ir.vbank, vn, local_flags);
                    self.highs.clear_varnode_flags(&mut self.graph.ir.vbank, vn, !local_flags & local_mask);
                    self.mark_indirect_alias_update(spaces, vn);
                }
            } else if vnflags & mask != fl {
                // We have a change
                updateoccurred = true;
                self.highs.set_varnode_flags(&mut self.graph.ir.vbank, vn, fl);
                self.highs.clear_varnode_flags(&mut self.graph.ir.vbank, vn, !fl & mask);
                self.mark_indirect_alias_update(spaces, vn);
            }
            if let Some(ct) = ct {
                if self.highs.set_varnode_type(&mut self.graph.ir.vbank, vn, ct) {
                    updateoccurred = true;
                }
            }
        }
        updateoccurred
    }

    // ---- linking symbols ------------------------------------------------------------------------

    /// Convert any conflict entry of the symbol into a dynamic one (`remapConflictSymbol`).
    ///
    /// If the first whole entry of `sym` is not a conflict (`MapEntryConflict`), nothing happens. The
    /// varnode the conflict entry names is found and the symbol is remapped onto it by a dynamic hash.
    ///
    /// # Errors
    /// The varnode is gone, or it has no unique hash.
    pub fn remap_conflict_symbol(&mut self, env: &mut FuncEnvMut<'_, '_>, sym: SymbolId) -> CoreResult<()> {
        let entry = env.db.first_whole_map(sym)?;
        let e = env.db.entry(entry);
        if !e.is_conflict() {
            return Ok(());
        }
        let (size, addr, first_use, uniq) = (e.size(), *e.addr(), e.first_use_address(), e.unique());
        let name = env.db.symbol(sym).name().to_string();
        let Some(vn) = self.find_varnode_written(size, &addr, &first_use, Some(uniq)) else {
            return Err(CoreError::low(format!("Cannot resolve SymbolEntry conflict on {name}: no varnode")));
        };
        let mut dhash = DynamicHash::new();
        dhash.unique_hash_varnode(&self.graph.ir, env.arch.spaces(), vn); // Calculate the dynamic hash
        if dhash.hash() == 0 {
            return Err(CoreError::low(format!("Cannot resolve SymbolEntry conflict on {name}: cannot generate hash")));
        }
        let usepoint = self.use_point(vn, env.arch.spaces());
        self.remap_dynamic_varnode(env, vn, sym, &usepoint, dhash.hash())
    }

    /// If the varnode shares its storage and instruction with another varnode that has a different
    /// variable, return `true` (`detectSymbolConflicts`).
    pub fn detect_symbol_conflicts(&self, env: &FuncEnv<'_, '_>, vn: VarnodeId) -> bool {
        let spaces = env.arch.spaces();
        let vbank = &self.graph.ir.vbank;
        let v = &vbank[vn];
        if v.is_addr_tied() || !v.is_written() {
            return false;
        }
        if spaces.space(v.space()).space_type() == SpaceType::Internal {
            return true; // Temporary registers are automatically assumed to be in conflict
        }
        let Some(def) = v.def() else { return false };
        let defaddr = self.graph.ir.obank[def].seq_num().addr();
        let conflicts = |other: VarnodeId| -> Option<bool> {
            let o = &vbank[other];
            if !o.is_written() {
                return None;
            }
            let odef = o.def()?;
            if defaddr != self.graph.ir.obank[odef].seq_num().addr() {
                return None;
            }
            if v.intersects(o, spaces) {
                if let (Some(a), Some(b)) = (v.high(), o.high()) {
                    if a != b && !self.highs.is_same_group(a, b) {
                        return Some(true);
                    }
                }
            }
            Some(false)
        };
        let mut iter = vbank.def_next(vbank.def_pos(vn));
        while let Some(other) = iter.id() {
            match conflicts(other) {
                None => break,
                Some(true) => return true,
                Some(false) => {}
            }
            iter = vbank.def_next(iter);
        }
        let mut iter = vbank.def_pos(vn);
        while let Some(prev) = vbank.def_prev(iter) {
            let Some(other) = prev.id() else { break };
            match conflicts(other) {
                None => break,
                Some(true) => return true,
                Some(false) => {}
            }
            iter = prev;
        }
        false
    }

    /// Replace the mapping of a varnode with the given symbol at the given use point
    /// (`remapVarnode`).
    ///
    /// # Errors
    /// The symbol has no mapping, or the varnode no variable.
    pub fn remap_varnode(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        vn: VarnodeId,
        sym: SymbolId,
        usepoint: &Address,
    ) -> CoreResult<()> {
        self.clear_symbol_links(vn)?;
        let scope = self.local_scope_id()?;
        let addr = self.graph.ir.vbank[vn].addr();
        let entry = env.db.remap_symbol(scope, sym, &addr, usepoint, env.arch.spaces(), env.types)?;
        self.set_symbol_entry(env, vn, entry)
    }

    /// As [`remap_varnode`](Self::remap_varnode), making the mapping dynamic with a hash
    /// (`remapDynamicVarnode`).
    ///
    /// # Errors
    /// The symbol has no mapping, or the varnode no variable.
    pub fn remap_dynamic_varnode(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        vn: VarnodeId,
        sym: SymbolId,
        usepoint: &Address,
        hash: u64,
    ) -> CoreResult<()> {
        self.clear_symbol_links(vn)?;
        let scope = self.local_scope_id()?;
        let entry = env.db.remap_symbol_dynamic(scope, sym, hash, usepoint, env.types)?;
        self.set_symbol_entry(env, vn, entry)
    }

    /// Find or create the symbol and a partial mapping for a piece of a larger variable
    /// (`linkProtoPartial`).
    ///
    /// # Errors
    /// A symbol cannot be created or attached.
    pub fn link_proto_partial(&mut self, env: &mut FuncEnvMut<'_, '_>, vn: VarnodeId) -> CoreResult<()> {
        let high = self.require_high(vn)?;
        if self.high_symbol(&env.view(), high)?.is_some() {
            return Ok(());
        }
        let bblocks = self.graph.bblocks();
        let root_vn = PieceNode::find_root(
            vn,
            &self.graph.ir.vbank,
            &self.graph.ir.obank,
            &GraphView::new(&self.graph.blocks, bblocks),
            env.arch.spaces_mut(),
        )?;
        if root_vn == vn {
            return Ok(());
        }
        let root_high = self.require_high(root_vn)?;
        if !self.highs.is_same_group(root_high, high) {
            return Ok(());
        }
        let name_rep = self.highs.name_representative(root_high, &self.graph.ir.vbank, env.arch.spaces())?;
        let Some(sym) = self.link_symbol(env, name_rep)? else { return Ok(()) };
        self.highs.establish_group_symbol_offset(root_high)?;
        let entry = env.db.first_whole_map(sym)?;
        self.set_symbol_entry(env, vn, entry)
    }

    /// Find or create the symbol associated with a varnode (`linkSymbol`). Returns `None` for a
    /// persistent varnode with no symbol (a global the caller maps).
    ///
    /// # Errors
    /// A symbol cannot be created or attached.
    pub fn link_symbol(&mut self, env: &mut FuncEnvMut<'_, '_>, vn: VarnodeId) -> CoreResult<Option<SymbolId>> {
        if self.graph.ir.vbank[vn].is_proto_partial() {
            self.link_proto_partial(env, vn)?;
        }
        let high = self.require_high(vn)?;
        if let Some(sym) = self.high_symbol(&env.view(), high)? {
            return Ok(Some(sym)); // Symbol already assigned
        }
        let scope = self.local_scope_id()?;
        let mut usepoint = self.use_point(vn, env.arch.spaces());
        let addr = self.graph.ir.vbank[vn].addr();
        let (entry, _fl) = env.query_properties(scope, &addr, 1, &usepoint)?;
        if let Some(e) = entry {
            if !env.db.entry(e).is_conflict() {
                self.set_symbol_entry(env, vn, e)?;
                return Ok(Some(env.db.entry(e).symbol()));
            }
        }
        if self.graph.ir.vbank[vn].is_persist() {
            return Ok(None); // Only create local symbol
        }
        let ct = self.high_type_of(&env.view(), high)?;
        let e = if self.detect_symbol_conflicts(&env.view(), vn) {
            let size = self.graph.ir.vbank[vn].size();
            let def = self.graph.ir.vbank[vn].def().ok_or_else(|| CoreError::low("Conflict symbol created on illegal Varnode"))?;
            let defseq = self.graph.ir.obank[def].seq_num();
            env.db.add_symbol_with_conflict(scope, "", ct, &addr, size, &defseq, env.arch.spaces(), env.types)?
        } else {
            if self.graph.ir.vbank[vn].is_addr_tied() {
                usepoint = Address::invalid();
            }
            env.db.add_symbol_at(scope, "", ct, &addr, &usepoint, env.arch.spaces(), env.types)?
        };
        let sym = env.db.entry(e).symbol();
        self.set_symbol_entry(env, vn, e)?;
        Ok(Some(sym))
    }

    /// Is the stack frame described by a spacebase data-type (`localframe`, the function's entry
    /// address) the frame of *this* function (`TypeSpacebase::getMap`: `queryFunction(localframe)`
    /// returns the `Funcdata` being decompiled)? The function symbol at the address is this
    /// function's own symbol, or the one its `Funcdata` is attached to.
    pub(crate) fn owns_frame(&self, db: &crate::decompiler::core::database::Database, global: ScopeId, localframe: &Address) -> bool {
        db.query_function(global, localframe)
            .is_some_and(|fsym| self.function_symbol == Some(fsym) || db.function_of(fsym) == Some(self.id))
    }

    /// Discover and attach the symbol a constant refers to, when the constant is added to a
    /// pointer into a spacebase (`linkSymbolReference`).
    ///
    /// # Errors
    /// An address cannot be generated from the spacebase.
    pub fn link_symbol_reference(&mut self, env: &mut FuncEnvMut<'_, '_>, vn: VarnodeId) -> CoreResult<Option<SymbolId>> {
        let Some(op) = self.graph.ir.vbank[vn].lone_descend() else { return Ok(None) };
        let in0 = self.graph.ir.obank[op]
            .input(0)
            .ok_or_else(|| CoreError::low("Op has no input 0"))?;
        let h0 = self.require_high(in0)?;
        let ptype = self.high_type_of(&env.view(), h0)?;
        let Some(p) = env.types.get(ptype).as_pointer() else { return Ok(None) };
        if env.types.get(ptype).metatype() != Metatype::Ptr {
            return Ok(None);
        }
        let sb = p.ptrto;
        let Some(sbd) = env.types.get(sb).as_spacebase().filter(|_| env.types.get(sb).metatype() == Metatype::Spacebase)
        else {
            return Ok(None);
        };
        let (sbspace, localframe) = (sbd.space, sbd.localframe);
        // TypeSpacebase::getAddress: a global spacebase constant is a full pointer encoding
        let in0size = self.graph.ir.vbank[in0].size();
        let opaddr = self.graph.ir.obank[op].addr();
        let off = self.graph.ir.vbank[vn].offset();
        let size = if localframe.is_invalid() { -1 } else { in0size };
        let addr = env.arch.spaces().resolve_constant(sbspace, off, size, &opaddr).address;
        if addr.is_invalid() {
            return Err(CoreError::low("Unable to generate proper address from spacebase"));
        }
        // TypeSpacebase::getMap: the global scope, or the scope of the function owning the frame
        let mut scope = env.db.global_scope().ok_or_else(|| CoreError::low("No global scope"))?;
        if !localframe.is_invalid() {
            if self.owns_frame(&*env.db, scope, &localframe) {
                scope = self.local_scope_id()?;
            }
        }
        let Some(entry) = env.query_container(scope, &addr, 1, &Address::invalid())? else { return Ok(None) };
        let e = env.db.entry(entry);
        let offs = (addr.offset.wrapping_sub(e.addr().offset)) as i32 + e.offset();
        self.set_symbol_reference(&env.view(), vn, entry, offs);
        Ok(Some(env.db.entry(entry).symbol()))
    }

    /// Find the varnode matching a symbol mapping (`findLinkedVarnode`).
    ///
    /// # Errors
    /// None currently; the signature allows for hash lookup failures.
    pub fn find_linked_varnode(&self, env: &FuncEnv<'_, '_>, entry: EntryId) -> CoreResult<Option<VarnodeId>> {
        let e = env.db.entry(entry);
        if e.is_dynamic() {
            let mut dhash = DynamicHash::new();
            let vn = dhash.find_varnode(&self.graph.ir, env.arch.spaces(), &e.first_use_address(), e.hash());
            return Ok(vn.filter(|&v| !self.graph.ir.vbank[v].is_annotation()));
        }
        let vbank = &self.graph.ir.vbank;
        let usestart = e.first_use_address();
        let (size, addr) = (e.size(), *e.addr());
        let enditer = vbank.end_loc_size(size, &addr);
        if usestart.is_invalid() {
            let iter = vbank.begin_loc_size(size, &addr);
            let Some(vn) = iter.id().filter(|_| iter != enditer) else { return Ok(None) };
            if !vbank[vn].is_addr_tied() {
                return Ok(None); // Varnode(s) must be address tied in order to match this symbol
            }
            return Ok(Some(vn));
        }
        let iter = vbank.begin_loc_def(size, &addr, &usestart, None);
        for vn in vbank.loc_iter(iter, enditer) {
            let usepoint = self.use_point(vn, env.arch.spaces());
            if env.db.entry_in_use(entry, &usepoint) {
                return Ok(Some(vn));
            }
        }
        Ok(None)
    }

    /// Find all the varnodes that map to a symbol entry (`findLinkedVarnodes`).
    pub fn find_linked_varnodes(&self, env: &FuncEnv<'_, '_>, entry: EntryId) -> Vec<VarnodeId> {
        let e = env.db.entry(entry);
        let mut res = Vec::new();
        if e.is_dynamic() {
            let mut dhash = DynamicHash::new();
            if let Some(vn) = dhash.find_varnode(&self.graph.ir, env.arch.spaces(), &e.first_use_address(), e.hash()) {
                res.push(vn);
            }
        } else {
            let vbank = &self.graph.ir.vbank;
            let (size, addr) = (e.size(), *e.addr());
            for vn in vbank.loc_iter(vbank.begin_loc_size(size, &addr), vbank.end_loc_size(size, &addr)) {
                let usepoint = self.use_point(vn, env.arch.spaces());
                if env.db.entry_in_use(entry, &usepoint) {
                    res.push(vn);
                }
            }
        }
        res
    }

    /// Find a high-level variable by the name of its symbol (`findHigh`).
    ///
    /// # Errors
    /// The symbol has no mapping.
    pub fn find_high(&self, env: &FuncEnv<'_, '_>, nm: &str) -> CoreResult<Option<HighId>> {
        let Some(scope) = self.localmap else { return Ok(None) };
        let syms = env.db.query_by_name(scope, nm);
        let Some(&sym) = syms.first() else { return Ok(None) };
        let entry = env.db.first_whole_map(sym)?;
        Ok(self.find_linked_varnode(env, entry)?.and_then(|vn| self.graph.ir.vbank[vn].high()))
    }

    /// Build a *dynamic* symbol, identified by a data-flow hash, for a varnode (`buildDynamicSymbol`).
    ///
    /// # Errors
    /// The varnode is locked, variables are off, or no unique hash exists.
    pub fn build_dynamic_symbol(&mut self, env: &mut FuncEnvMut<'_, '_>, vn: VarnodeId) -> CoreResult<()> {
        if !self.is_high_on() {
            return Err(CoreError::low("Cannot create dynamic symbols until decompile has completed"));
        }
        let high = self.require_high(vn)?;
        if self.high_symbol(&env.view(), high)?.is_some() {
            return Ok(()); // Symbol already exists
        }
        let mut dhash = DynamicHash::new();
        dhash.unique_hash_varnode(&self.graph.ir, env.arch.spaces(), vn); // Calculate a unique dynamic hash
        if dhash.hash() == 0 {
            return Err(CoreError::low("Unable to find unique hash for varnode"));
        }
        let scope = self.local_scope_id()?;
        let sym = if self.graph.ir.vbank[vn].is_constant() {
            let value = self.graph.ir.vbank[vn].offset();
            env.db.add_equate_symbol(scope, "", dispflags::FORCE_HEX, value, &dhash.address(), dhash.hash(), env.types)?
        } else {
            let ct = self.high_type_of(&env.view(), high)?;
            env.db.add_dynamic_symbol(scope, "", ct, &dhash.address(), dhash.hash(), env.types)?
        };
        let entry = env.db.first_whole_map(sym)?;
        self.set_symbol_entry(env, vn, entry)
    }

    /// Map an existing dynamic symbol onto the varnode its hash identifies (`attemptDynamicMapping`).
    /// Returns `true` if a varnode was found and changed.
    ///
    /// # Errors
    /// The symbol is outside the local scope, or the mapping fails.
    pub fn attempt_dynamic_mapping(&mut self, env: &mut FuncEnvMut<'_, '_>, entry: EntryId) -> CoreResult<bool> {
        let sym = env.db.entry(entry).symbol();
        if Some(env.db.symbol(sym).scope()) != self.localmap && !self.symbol_in_local_scope(env, sym) {
            return Err(CoreError::low("Cannot currently have a dynamic symbol outside the local scope"));
        }
        let cat = env.db.symbol(sym).category();
        if cat == category::UNION_FACET {
            return self.op_context(env).apply_union_facet(entry);
        }
        let mut dhash = DynamicHash::new();
        let e = env.db.entry(entry);
        let Some(vn) = dhash.find_varnode(&self.graph.ir, env.arch.spaces(), &e.first_use_address(), e.hash()) else {
            return Ok(false);
        };
        if self.graph.ir.vbank[vn].symbol_entry().is_some() {
            return Ok(false); // Varnode is already labeled
        }
        if cat == category::EQUATE {
            // Is this an equate symbol
            self.set_symbol_entry(env, vn, entry)?;
            return Ok(true);
        } else if env.db.entry(entry).size() == self.graph.ir.vbank[vn].size() {
            return self.set_symbol_properties(env, vn, entry);
        }
        Ok(false)
    }

    fn symbol_in_local_scope(&self, env: &FuncEnvMut<'_, '_>, sym: SymbolId) -> bool {
        // `sym->getScope() != localmap`: the symbol's owner scope is the local scope (a cache
        // would report its owner, D11b)
        self.localmap.is_some_and(|l| env.db.owner_of(env.db.symbol(sym).scope()) == l)
    }

    /// As [`attempt_dynamic_mapping`](Self::attempt_dynamic_mapping), for use after the variables
    /// are merged and the data-types final (`attemptDynamicMappingLate`).
    ///
    /// # Errors
    /// The mapping fails.
    pub fn attempt_dynamic_mapping_late(&mut self, env: &mut FuncEnvMut<'_, '_>, entry: EntryId) -> CoreResult<bool> {
        let sym = env.db.entry(entry).symbol();
        if env.db.symbol(sym).category() == category::UNION_FACET {
            return self.op_context(env).apply_union_facet(entry);
        }
        let mut dhash = DynamicHash::new();
        let e = env.db.entry(entry);
        let Some(mut vn) = dhash.find_varnode(&self.graph.ir, env.arch.spaces(), &e.first_use_address(), e.hash())
        else {
            return Ok(false);
        };
        if self.graph.ir.vbank[vn].symbol_entry().is_some() {
            return Ok(false); // Symbol already applied
        }
        let s = env.db.symbol(sym);
        if s.category() == category::EQUATE {
            // Equate symbol does not depend on size
            self.set_symbol_entry(env, vn, entry)?;
            return Ok(true);
        }
        if self.graph.ir.vbank[vn].size() != env.db.entry(entry).size() {
            let mut msg = String::from("Unable to use symbol ");
            if !s.is_name_undefined() {
                msg.push_str(s.name());
                msg.push(' ');
            }
            msg.push_str(": Size does not match variable it labels");
            self.warning_header(&msg);
            return Ok(false);
        }
        if self.graph.ir.vbank[vn].is_implied() {
            // This should be finding an explicit, but a cast may have been inserted
            let v = &self.graph.ir.vbank[vn];
            let mut newvn: Option<VarnodeId> = None;
            match v.def() {
                Some(def) if v.is_written() && self.graph.ir.obank[def].code() == OpCode::CpuiCast => {
                    newvn = self.graph.ir.obank[def].input(0);
                }
                _ => {
                    if let Some(castop) = v.lone_descend() {
                        if self.graph.ir.obank[castop].code() == OpCode::CpuiCast {
                            newvn = self.graph.ir.obank[castop].output();
                        }
                    }
                }
            }
            if let Some(n) = newvn {
                if self.graph.ir.vbank[n].is_explicit() {
                    vn = n; // in which case we use it
                }
            }
        }
        self.set_symbol_entry(env, vn, entry)?;
        let scope = self.local_scope_id()?;
        let vty = self.graph.ir.vbank[vn].ty();
        let s = env.db.symbol(sym);
        if !s.is_type_locked() {
            // If the dynamic symbol did not lock its type, use the type propagated into the varnode
            env.db.retype_symbol(scope, sym, vty, env.arch.spaces(), env.types)?;
        } else if s.type_id() != vty {
            let msg = format!("Unable to use type for symbol {}", s.name());
            self.warning_header(&msg);
            env.db.retype_symbol(scope, sym, vty, env.arch.spaces(), env.types)?; // use the type propagated into the varnode
        }
        Ok(true)
    }

    // ---- globals ---------------------------------------------------------------------------------

    /// Make sure every global varnode has a symbol, creating the covering symbols for the groups
    /// of overlapping persistent varnodes (`mapGlobals`).
    ///
    /// # Errors
    /// No scope owns an address, or a symbol cannot be created.
    pub fn map_globals(&mut self, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        let scope = self.local_scope_id()?;
        let all: Vec<VarnodeId> = self.vn_ids_in_loc_order();
        let mut inconsistentuse = false;
        let mut i = 0;
        while i < all.len() {
            let vn = all[i];
            i += 1;
            let v = &self.graph.ir.vbank[vn];
            if v.is_free() || !v.is_persist() || v.symbol_entry().is_some() {
                continue; // Could be a code ref
            }
            let mut maxvn = vn;
            let addr = v.addr();
            let mut endaddr = addr.add(env.arch.spaces(), i64::from(v.size()));
            let mut uncovered: Vec<VarnodeId> = Vec::new();
            while i < all.len() {
                let w = all[i];
                let wv = &self.graph.ir.vbank[w];
                if !wv.is_persist() {
                    break;
                }
                if wv.addr() < endaddr {
                    if wv.addr() != addr && wv.symbol_entry().is_none() {
                        uncovered.push(w);
                    }
                    endaddr = wv.addr().add(env.arch.spaces(), i64::from(wv.size()));
                    if wv.size() > self.graph.ir.vbank[maxvn].size() {
                        maxvn = w;
                    }
                    i += 1;
                } else {
                    break;
                }
            }
            let ct = if self.graph.ir.vbank[maxvn].addr() == addr
                && addr.add(env.arch.spaces(), i64::from(self.graph.ir.vbank[maxvn].size())) == endaddr
            {
                let h = self.require_high(maxvn)?;
                self.high_type_of(&env.view(), h)?
            } else {
                env.types.get_base(endaddr.offset.wrapping_sub(addr.offset) as i32, Metatype::Unknown)?
            };
            let usepoint = Address::invalid();
            let (entry, _fl) = env.query_properties(scope, &addr, 1, &usepoint)?;
            match entry {
                None => {
                    let ctsize = env.types.get(ct).size();
                    let discover = env
                        .db
                        .discover_scope(scope, &addr, ctsize, &usepoint)
                        .ok_or_else(|| CoreError::low("Could not discover scope"))?;
                    let mut index = 0;
                    let nenv = NameEnv {
                        spaces: env.arch.spaces(),
                        regs: env.arch.program(),
                        types: env.types,
                    };
                    let symbolname = env.db.build_variable_name(
                        discover,
                        &addr,
                        &usepoint,
                        Some(ct),
                        &mut index,
                        vf::ADDRTIED | vf::PERSIST,
                        &nenv,
                    )?;
                    env.db.add_symbol_at(discover, &symbolname, ct, &addr, &usepoint, env.arch.spaces(), env.types)?;
                }
                Some(e) => {
                    let entry = env.db.entry(e);
                    let end_ct = addr.offset.wrapping_add(env.types.get(ct).size() as u64).wrapping_sub(1);
                    let end_entry = entry.addr().offset.wrapping_add(entry.size() as u64).wrapping_sub(1);
                    if end_ct > end_entry {
                        inconsistentuse = true;
                        if !uncovered.is_empty() {
                            // Provide Symbols for any uncovered internal Varnodes
                            self.cover_varnodes(env, e, &uncovered)?;
                        }
                    }
                }
            }
        }
        if inconsistentuse {
            self.warning_header("Globals starting with '_' overlap smaller symbols at the same address");
        }
        Ok(())
    }

    /// Create symbols for the varnodes that fall inside a bigger symbol but are not covered by
    /// their own entry (`coverVarnodes`). `list` is in location order.
    fn cover_varnodes(&mut self, env: &mut FuncEnvMut<'_, '_>, entry: EntryId, list: &[VarnodeId]) -> CoreResult<()> {
        let sym = env.db.entry(entry).symbol();
        let scope = env.db.symbol(sym).scope();
        for (i, &vn) in list.iter().enumerate() {
            let v = &self.graph.ir.vbank[vn];
            if i + 1 < list.len() && self.graph.ir.vbank[list[i + 1]].addr() == v.addr() {
                continue;
            }
            let (vaddr, vsize) = (v.addr(), v.size());
            let mut usepoint = self.use_point(vn, env.arch.spaces());
            if env.db.find_container(scope, &vaddr, vsize, &usepoint).is_none() {
                let diff = vaddr.offset.wrapping_sub(env.db.entry(entry).addr().offset) as i32;
                let name = format!("{}_{}", env.db.symbol(sym).name(), diff);
                if self.graph.ir.vbank[vn].is_addr_tied() {
                    usepoint = Address::invalid();
                }
                let h = self.require_high(vn)?;
                let ct = self.high_type_of(&env.view(), h)?;
                env.db.add_symbol_at(scope, &name, ct, &vaddr, &usepoint, env.arch.spaces(), env.types)?;
            }
        }
        Ok(())
    }

    /// Prepare for recovery of the `this` pointer (`prepareThisPointer`): unless a locked
    /// parameter already says what `this` is, recommend a pointer to `void` at the storage the
    /// model assigns to it.
    ///
    /// # Errors
    /// The storage cannot be assigned.
    pub fn prepare_this_pointer(&mut self, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        let scope = self.local_scope_id()?;
        let n = self.funcp.num_params(env.db);
        for i in 0..n {
            let view = env.view();
            if let Some(param) = self.funcp.param(i, &view) {
                let p = view.params();
                if param.is_this_pointer(p) && param.is_type_locked(p) {
                    return Ok(()); // Data-type will be obtained directly from symbol
                }
            }
        }
        if env.db.local_scope(scope).is_some_and(|l| l.has_type_recommendations()) {
            return Ok(());
        }
        let dt = env.types.get_type_void()?;
        let spc = env.arch.default_data_space();
        let (asize, wsize) = {
            let s = env.arch.spaces().space(spc);
            (s.addr_size() as i32, s.word_size())
        };
        let dt = env.types.get_type_pointer(asize, dt, wsize)?;
        let addr = self.funcp.this_pointer_storage(dt, env)?;
        env.db.add_type_recommendation(scope, addr, dt)
    }
}
