//! High-level variables: a list of low-level varnodes, each written once, that together are one
//! variable of the source language (`variable.hh`/`variable.cc`: `HighVariable`, `VariableGroup`,
//! `VariablePiece`).
//!
//! # Shape
//!
//! A [`HighVariable`] and the [`VariablePiece`]/[`VariableGroup`] objects that tie overlapping
//! variables together refer to each other and to varnodes, so they live in arenas owned by one
//! [`HighBank`] (convention 4), and refer to each other by `Copy` ids: [`HighId`], [`PieceId`],
//! [`GroupId`]. A varnode names its variable by [`HighId`] (`Varnode::high`). `Funcdata` (D13) owns
//! the one `HighBank` of the function.
//!
//! The C++ methods are `const` and refresh `mutable` cached values on demand (`updateType`,
//! `updateFlags`, `updateSymbol`, `updateCover`). Here the refreshing methods take `&mut self` on the
//! bank, along with the other state they read (`vbank`, an [`HighEnv`] for the symbol table, the
//! data-types and the address spaces, and a [`CoverContext`] for the cover). The dirty flags are
//! the same bits, in [`highflags`].
//!
//! # What notifies a variable
//!
//! C++ varnodes tell their variable when a flag, the data-type, the cover or the symbol changes
//! (`Varnode::setFlags` calls `high->flagsDirty()` and so on). The [`VarnodeBank`] does not know
//! the `HighBank`, so the caller that owns both calls the matching `HighBank` method: the helpers
//! [`set_varnode_flags`](HighBank::set_varnode_flags),
//! [`clear_varnode_flags`](HighBank::clear_varnode_flags), [`set_varnode_type`](HighBank::set_varnode_type)
//! and [`set_varnode_symbol_entry`](HighBank::set_varnode_symbol_entry) change the varnode and notify
//! in one step, and the raw [`flags_dirty`](HighBank::flags_dirty), [`type_dirty`](HighBank::type_dirty),
//! [`cover_dirty`](HighBank::cover_dirty) and [`symbol_dirty`](HighBank::symbol_dirty) exist for
//! the rest.
//!
//! # Not here
//!
//! `HighIntersectTest` (the cache of cover intersections between variables) and `markExpression`
//! belong with the merge and the expression code that use them; `encode` needs the data-type
//! encoder. [`HighBank::merge`] takes the place of the `testCache` argument with a callback
//! invoked at the points where C++ calls `moveIntersectTests`.

use slotmap::SlotMap;

use crate::decompiler::core::address::Address;
use crate::decompiler::core::database::{Database, EntryId, SymbolId};
use crate::decompiler::core::database::category;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::space::SpaceType;
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::core::types::{Metatype, TypeFactory, TypeId};

use super::cover::Cover;
use super::ids::{HighId, VarnodeId};
use super::op_view::{CoverContext, OpView};
use super::varnode::varnode_flags as vf;
use super::varnode_bank::VarnodeBank;

slotmap::new_key_type! {
    /// Handle to a [`VariablePiece`] in the [`HighBank`] that owns it.
    pub struct PieceId;
    /// Handle to a [`VariableGroup`] in the [`HighBank`] that owns it.
    pub struct GroupId;
}

/// Dirtiness flags of a [`HighVariable`] (`HighVariable::flagsdirty` ...).
///
/// The variable inherits its cover, its data-type and its boolean properties from its varnodes. It
/// keeps them explicitly, but they go stale as the data-flow changes, so each has a *dirty* bit.
pub mod highflags {
    /// Boolean properties are dirty.
    pub const FLAGSDIRTY: u32 = 1;
    /// The name representative is dirty.
    pub const NAMEREPDIRTY: u32 = 2;
    /// The data-type is dirty.
    pub const TYPEDIRTY: u32 = 4;
    /// The cover is dirty.
    pub const COVERDIRTY: u32 = 8;
    /// The symbol attachment is dirty.
    pub const SYMBOLDIRTY: u32 = 0x10;
    /// There is at least one COPY into the variable from other variables.
    pub const COPY_IN1: u32 = 0x20;
    /// There are at least two COPYs into the variable from other variables.
    pub const COPY_IN2: u32 = 0x40;
    /// A final data-type is locked in and dirtying is disabled.
    pub const TYPE_FINALIZED: u32 = 0x80;
    /// Part of a multi-entry symbol but did not get merged with the other entries.
    pub const UNMERGED: u32 = 0x100;
    /// The intersections with other variables of the group need recomputing.
    pub const INTERSECTDIRTY: u32 = 0x200;
    /// The extended cover needs recomputing.
    pub const EXTENDCOVERDIRTY: u32 = 0x400;
}

use highflags as hf;

/// What the symbol and type logic of a variable reads from the rest of the decompiler: the symbol
/// table (for `getSymbolEntry`, symbol types and categories), the data-types and the address
/// spaces.
#[derive(Clone, Copy)]
pub struct HighEnv<'a> {
    /// The symbol table.
    pub db: &'a Database,
    /// The data-types.
    pub types: &'a TypeFactory,
    /// The address spaces.
    pub spaces: &'a AddrSpaceManager,
}

/// A set of [`VariablePiece`]s that mutually overlap, with the extent they cover
/// (`VariableGroup`).
///
/// A formal symbol may be manipulated through several variables that can overlap. The group is
/// the central place for what is known of the intersections, used to extend each variable's cover
/// by the covers of the variables it intersects.
#[derive(Clone, Debug, Default)]
pub struct VariableGroup {
    /// The pieces, ordered by offset then size (`pieceSet`).
    pieces: Vec<PieceId>,
    size: i32,
    symbol_offset: i32,
}

impl VariableGroup {
    /// Is the group empty (`empty`)?
    pub fn is_empty(&self) -> bool {
        self.pieces.is_empty()
    }

    /// The pieces, ordered by offset then size.
    pub fn pieces(&self) -> &[PieceId] {
        &self.pieces
    }

    /// The number of contiguous bytes the group covers (`getSize`).
    pub fn size(&self) -> i32 {
        self.size
    }

    /// The byte offset of the group within its symbol (`getSymbolOffset`).
    pub fn symbol_offset(&self) -> i32 {
        self.symbol_offset
    }

    /// Cache the symbol offset for the group (`setSymbolOffset`).
    pub fn set_symbol_offset(&mut self, val: i32) {
        self.symbol_offset = val;
    }
}

/// How a [`HighVariable`] fits into a group of overlapping variables (`VariablePiece`).
///
/// It describes the overlaps and how they affect the variable's cover.
#[derive(Clone, Debug)]
pub struct VariablePiece {
    group: GroupId,
    high: HighId,
    group_offset: i32,
    size: i32,
    /// The pieces this one intersects with (`intersection`).
    intersection: Vec<PieceId>,
    /// The extended cover, taking the intersections into account (`cover`).
    cover: Cover,
}

impl VariablePiece {
    /// The group the piece belongs to (`getGroup`).
    pub fn group(&self) -> GroupId {
        self.group
    }

    /// The variable that owns the piece (`getHigh`).
    pub fn high(&self) -> HighId {
        self.high
    }

    /// The byte offset of the piece within its group (`getOffset`).
    pub fn offset(&self) -> i32 {
        self.group_offset
    }

    /// The number of bytes in the piece (`getSize`).
    pub fn size(&self) -> i32 {
        self.size
    }

    /// The extended cover of the piece (`getCover`).
    pub fn cover(&self) -> &Cover {
        &self.cover
    }

    /// The pieces this one intersects with (`numIntersection`, `getIntersection`).
    pub fn intersections(&self) -> &[PieceId] {
        &self.intersection
    }
}

/// A high-level variable: a list of low-level varnodes, each written once, that are held to be the
/// one variable of the source language (`HighVariable`).
///
/// In the static single assignment form a varnode is written at most once; a variable of the
/// source language may be written many times. The variable is the list of varnodes that hold its
/// value over different parts of the code. The range of code a varnode holds the value for is its
/// *cover*; the covers of the members must not intersect, and the variable's own cover is their
/// union.
#[derive(Clone, Debug)]
pub struct HighVariable {
    /// The member varnodes, ordered by storage address (`inst`).
    inst: Vec<VarnodeId>,
    num_merge_classes: i32,
    highflags: u32,
    flags: u32,
    ty: Option<TypeId>,
    name_representative: Option<VarnodeId>,
    internal_cover: Cover,
    piece: Option<PieceId>,
    symbol: Option<SymbolId>,
    /// -1 for a perfect symbol match, else the offset into the symbol (`symboloffset`).
    symbol_offset: i32,
}

impl HighVariable {
    /// The member varnodes ordered by storage address (`numInstances`, `getInstance`).
    pub fn instances(&self) -> &[VarnodeId] {
        &self.inst
    }

    /// The number of member varnodes (`numInstances`).
    pub fn num_instances(&self) -> usize {
        self.inst.len()
    }

    /// Does the variable have no member (`isUnattached`)?
    pub fn is_unattached(&self) -> bool {
        self.inst.is_empty()
    }

    /// The number of speculative merge classes (`getNumMergeClasses`).
    pub fn num_merge_classes(&self) -> i32 {
        self.num_merge_classes
    }

    /// The offset into the symbol, -1 for a perfect match or no symbol (`getSymbolOffset`).
    pub fn symbol_offset(&self) -> i32 {
        self.symbol_offset
    }

    /// Does the variable have merge problems (`isUnmerged`)?
    pub fn is_unmerged(&self) -> bool {
        self.highflags & hf::UNMERGED != 0
    }

    /// The dirtiness flags.
    pub fn highflags(&self) -> u32 {
        self.highflags
    }

    /// The piece that ties the variable into a group, if it is in one.
    pub fn piece(&self) -> Option<PieceId> {
        self.piece
    }

    /// Is the variable marked (`isMark`)?
    pub fn is_mark(&self) -> bool {
        self.flags & vf::MARK != 0
    }

    /// Mark the variable (`setMark`).
    pub fn set_mark(&mut self) {
        self.flags |= vf::MARK;
    }

    /// Clear the mark (`clearMark`).
    pub fn clear_mark(&mut self) {
        self.flags &= !vf::MARK;
    }

    /// Is the internal cover stale, as far as the dirty flags say (`isCoverDirty`)?
    pub fn is_cover_dirty(&self) -> bool {
        self.highflags & (hf::COVERDIRTY | hf::EXTENDCOVERDIRTY) != 0
    }

    /// Note a COPY into the variable from another (`setCopyIn1`).
    pub fn set_copy_in1(&mut self) {
        self.highflags |= hf::COPY_IN1;
    }

    /// Note a second COPY into the variable (`setCopyIn2`).
    pub fn set_copy_in2(&mut self) {
        self.highflags |= hf::COPY_IN2;
    }

    /// Clear the COPY marks (`clearCopyIns`).
    pub fn clear_copy_ins(&mut self) {
        self.highflags &= !(hf::COPY_IN1 | hf::COPY_IN2);
    }

    /// Is there at least one COPY into the variable (`hasCopyIn1`)?
    pub fn has_copy_in1(&self) -> bool {
        self.highflags & hf::COPY_IN1 != 0
    }

    /// Are there at least two COPYs into the variable (`hasCopyIn2`)?
    pub fn has_copy_in2(&self) -> bool {
        self.highflags & hf::COPY_IN2 != 0
    }
}

/// The arenas of high-level variables, their pieces and their groups, for one function.
#[derive(Clone, Debug, Default)]
pub struct HighBank {
    highs: SlotMap<HighId, HighVariable>,
    pieces: SlotMap<PieceId, VariablePiece>,
    groups: SlotMap<GroupId, VariableGroup>,
}

impl std::ops::Index<HighId> for HighBank {
    type Output = HighVariable;
    /// The variable behind an id. Panics on a stale id; use [`HighBank::get`] to test.
    fn index(&self, id: HighId) -> &HighVariable {
        &self.highs[id]
    }
}

/// `HighVariable::compareJustLoc`'s key: the storage address of a member.
fn loc_of(vbank: &VarnodeBank, vn: VarnodeId) -> Address {
    vbank[vn].addr()
}

macro_rules! flag_queries {
    ($($(#[$m:meta])* $name:ident => $flag:expr;)*) => {
        $(
            $(#[$m])*
            pub fn $name(&mut self, h: HighId, vbank: &VarnodeBank) -> bool {
                self.update_flags(h, vbank);
                self.highs[h].flags & ($flag) != 0
            }
        )*
    };
}

impl HighBank {
    /// An empty bank.
    pub fn new() -> Self {
        Self::default()
    }

    /// The number of variables.
    pub fn len(&self) -> usize {
        self.highs.len()
    }

    /// Does the bank hold no variable?
    pub fn is_empty(&self) -> bool {
        self.highs.is_empty()
    }

    /// Every variable id.
    pub fn ids(&self) -> impl Iterator<Item = HighId> + '_ {
        self.highs.keys()
    }

    /// The variable with an id, or `None` if it was destroyed.
    pub fn get(&self, id: HighId) -> Option<&HighVariable> {
        self.highs.get(id)
    }

    /// Mutable access to a variable, for its mark and COPY-in flags.
    pub fn get_mut(&mut self, id: HighId) -> Option<&mut HighVariable> {
        self.highs.get_mut(id)
    }

    /// The piece with an id.
    pub fn piece(&self, id: PieceId) -> &VariablePiece {
        &self.pieces[id]
    }

    /// The group with an id.
    pub fn group(&self, id: GroupId) -> &VariableGroup {
        &self.groups[id]
    }

    // ---- construction and destruction ----------------------------------------------------

    /// Make a variable with one member varnode, the new variable's whole content
    /// (`HighVariable(vn)`). It starts with no symbol and every property marked dirty; if the
    /// varnode is mapped to a symbol entry, the symbol is attached.
    ///
    /// # Errors
    /// The varnode's symbol cannot be attached (see [`set_symbol`](Self::set_symbol)).
    pub fn create(&mut self, vbank: &mut VarnodeBank, env: HighEnv<'_>, vn: VarnodeId) -> CoreResult<HighId> {
        let h = self.highs.insert(HighVariable {
            inst: vec![vn],
            num_merge_classes: 1,
            highflags: hf::FLAGSDIRTY | hf::NAMEREPDIRTY | hf::TYPEDIRTY | hf::COVERDIRTY,
            flags: 0,
            ty: None,
            name_representative: None,
            internal_cover: Cover::new(),
            piece: None,
            symbol: None,
            symbol_offset: -1,
        });
        vbank[vn].high = Some(h);
        vbank[vn].mergegroup = 0;
        if vbank[vn].symbol_entry().is_some() {
            self.set_symbol(h, vbank, env, vn)?;
        }
        Ok(h)
    }

    /// Free a variable with no member, and its piece (`~HighVariable`).
    pub fn destroy(&mut self, h: HighId) {
        let Some(v) = self.highs.remove(h) else { return };
        if let Some(p) = v.piece {
            self.delete_piece(p);
        }
    }

    // ---- dirtiness -----------------------------------------------------------------------

    /// The boolean properties changed (`flagsDirty`).
    pub fn flags_dirty(&mut self, h: HighId) {
        self.highs[h].highflags |= hf::FLAGSDIRTY | hf::NAMEREPDIRTY;
    }

    /// The data-type changed (`typeDirty`).
    pub fn type_dirty(&mut self, h: HighId) {
        self.highs[h].highflags |= hf::TYPEDIRTY;
    }

    /// The symbol attachment changed (`symbolDirty`).
    pub fn symbol_dirty(&mut self, h: HighId) {
        self.highs[h].highflags |= hf::SYMBOLDIRTY;
    }

    /// The internal cover changed; if the variable is in a group, the extended covers of it and
    /// everything it intersects with are stale too (`coverDirty`).
    pub fn cover_dirty(&mut self, h: HighId) {
        self.highs[h].highflags |= hf::COVERDIRTY;
        if let Some(p) = self.highs[h].piece {
            self.mark_extend_cover_dirty(p);
        }
    }

    /// Mark the variable as having merge problems (`setUnmerged`).
    pub fn set_unmerged(&mut self, h: HighId) {
        self.highs[h].highflags |= hf::UNMERGED;
    }

    /// Set flags on a varnode and tell its variable (`Varnode::setFlags`).
    pub fn set_varnode_flags(&mut self, vbank: &mut VarnodeBank, vn: VarnodeId, fl: u32) {
        vbank[vn].set_flags(fl);
        if let Some(h) = vbank[vn].high {
            self.flags_dirty(h);
        }
    }

    /// Clear flags on a varnode and tell its variable (`Varnode::clearFlags`).
    pub fn clear_varnode_flags(&mut self, vbank: &mut VarnodeBank, vn: VarnodeId, fl: u32) {
        vbank[vn].clear_flags(fl);
        if let Some(h) = vbank[vn].high {
            self.flags_dirty(h);
        }
    }

    /// Change a varnode's data-type unless it is locked, and tell its variable
    /// (`Varnode::updateType(ct)`). Returns whether the type changed.
    pub fn set_varnode_type(&mut self, vbank: &mut VarnodeBank, vn: VarnodeId, ty: TypeId) -> bool {
        let changed = vbank[vn].update_type(ty);
        if changed {
            if let Some(h) = vbank[vn].high {
                self.type_dirty(h);
            }
        }
        changed
    }

    /// Map a varnode to a symbol entry (or unmap it) and tell its variable that its symbol may have
    /// changed.
    pub fn set_varnode_symbol_entry(&mut self, vbank: &mut VarnodeBank, vn: VarnodeId, entry: Option<EntryId>) {
        vbank[vn].set_symbol_entry(entry);
        if let Some(h) = vbank[vn].high {
            self.symbol_dirty(h);
        }
    }

    // ---- boolean properties --------------------------------------------------------------

    /// (Re)derive the boolean properties from the members (`updateFlags`): a property that any
    /// member has is inherited, except the mark, `directwrite` and `typelock`, which are not.
    fn update_flags(&mut self, h: HighId, vbank: &VarnodeBank) {
        let v = &mut self.highs[h];
        if v.highflags & hf::FLAGSDIRTY == 0 {
            return;
        }
        let mut fl = 0;
        for &vn in &v.inst {
            fl |= vbank[vn].flags();
        }
        v.flags &= vf::MARK | vf::TYPELOCK; // keep these
        v.flags |= fl & !(vf::MARK | vf::DIRECTWRITE | vf::TYPELOCK);
        v.highflags &= !hf::FLAGSDIRTY;
    }

    /// The inherited boolean properties (`flags`, after `updateFlags`).
    pub fn flags(&mut self, h: HighId, vbank: &VarnodeBank) -> u32 {
        self.update_flags(h, vbank);
        self.highs[h].flags
    }

    flag_queries! {
        /// Is the variable mapped (`isMapped`)?
        is_mapped => vf::MAPPED;
        /// Is the variable a global (`isPersist`)?
        is_persist => vf::PERSIST;
        /// Is the variable address tied (`isAddrTied`)?
        is_addr_tied => vf::ADDRTIED;
        /// Is the variable an input (`isInput`)?
        is_input => vf::INPUT;
        /// Is the variable implied (`isImplied`)?
        is_implied => vf::IMPLIED;
        /// Is the variable a spacebase (`isSpacebase`)?
        is_spacebase => vf::SPACEBASE;
        /// Is the variable a constant (`isConstant`)?
        is_constant => vf::CONSTANT;
        /// Is the variable an unaffected register (`isUnaffected`)?
        is_unaffected => vf::UNAFFECTED;
        /// Is the variable a piece concatenated into a larger whole (`isProtoPartial`)?
        is_proto_partial => vf::PROTO_PARTIAL;
        /// Is the variable name-locked (`isNameLock`)?
        is_name_lock => vf::NAMELOCK;
    }

    /// Is the variable an extra output of a call (`isExtraOut`)?
    pub fn is_extra_out(&mut self, h: HighId, vbank: &VarnodeBank) -> bool {
        self.update_flags(h, vbank);
        self.highs[h].flags & (vf::INDIRECT_CREATION | vf::ADDRTIED) == vf::INDIRECT_CREATION
    }

    /// Does the variable have a cover (`hasCover`)? Constants and annotations do not.
    pub fn has_cover(&mut self, h: HighId, vbank: &VarnodeBank) -> bool {
        self.update_flags(h, vbank);
        self.highs[h].flags & (vf::CONSTANT | vf::ANNOTATION | vf::INSERT) == vf::INSERT
    }

    /// Is the variable type-locked (`isTypeLock`)? Refreshes the data-type first, which sets the
    /// flag.
    pub fn is_type_lock(&mut self, h: HighId, vbank: &VarnodeBank, env: HighEnv<'_>) -> CoreResult<bool> {
        self.update_type(h, vbank, env)?;
        Ok(self.highs[h].flags & vf::TYPELOCK != 0)
    }

    // ---- data-type -----------------------------------------------------------------------

    /// The member with the most specialised data-type, preferring a type-locked one
    /// (`getTypeRepresentative`).
    ///
    /// # Errors
    /// The variable has no member.
    pub fn type_representative(
        &self,
        h: HighId,
        vbank: &VarnodeBank,
        types: &TypeFactory,
    ) -> CoreResult<VarnodeId> {
        let inst = &self.highs[h].inst;
        let mut rep = *inst.first().ok_or_else(|| CoreError::low("HighVariable has no members"))?;
        for &vn in &inst[1..] {
            if vbank[rep].is_type_lock() != vbank[vn].is_type_lock() {
                if vbank[vn].is_type_lock() {
                    rep = vn;
                }
            } else if types.type_order_formal(vbank[vn].ty(), vbank[rep].ty()) < 0 {
                rep = vn;
            }
        }
        Ok(rep)
    }

    /// Except in specific circumstances, convert the data-type to its stripped form
    /// (`stripType`).
    fn strip_type(&mut self, h: HighId, vbank: &VarnodeBank, db: &Database, types: &TypeFactory) {
        let v = &self.highs[h];
        let Some(ty) = v.ty else { return };
        let dt = types.get(ty);
        if !dt.has_stripped() {
            return;
        }
        match dt.metatype() {
            Metatype::PartialUnion | Metatype::PartialStruct => {
                if let Some(sym) = v.symbol {
                    if v.symbol_offset != -1 {
                        // there is a bigger backing symbol: do not strip a partial of it
                        let sub = types.get(db.symbol(sym).type_id()).metatype();
                        if matches!(sub, Metatype::Struct | Metatype::Union | Metatype::Array) {
                            return;
                        }
                    }
                }
            }
            _ => {
                if dt.is_enum_type() && v.inst.len() == 1 && vbank[v.inst[0]].is_constant() {
                    return; // only preserve a partial enum on a constant
                }
            }
        }
        let stripped = types.stripped(ty).unwrap_or(ty);
        self.highs[h].ty = Some(stripped);
    }

    /// (Re)derive the data-type from the members if it is dirty (`updateType`): the most locked,
    /// most specific one.
    ///
    /// # Errors
    /// The variable has no member.
    pub fn update_type(&mut self, h: HighId, vbank: &VarnodeBank, env: HighEnv<'_>) -> CoreResult<()> {
        if self.highs[h].highflags & hf::TYPEDIRTY == 0 {
            return Ok(());
        }
        self.highs[h].highflags &= !hf::TYPEDIRTY;
        if self.highs[h].highflags & hf::TYPE_FINALIZED != 0 {
            return Ok(());
        }
        let vn = self.type_representative(h, vbank, env.types)?;
        self.highs[h].ty = Some(vbank[vn].ty());
        self.strip_type(h, vbank, env.db, env.types);
        let v = &mut self.highs[h];
        v.flags &= !vf::TYPELOCK;
        if vbank[vn].is_type_lock() {
            v.flags |= vf::TYPELOCK;
        }
        Ok(())
    }

    /// The data-type of the variable (`getType`).
    ///
    /// # Errors
    /// The variable has no member.
    pub fn get_type(&mut self, h: HighId, vbank: &VarnodeBank, env: HighEnv<'_>) -> CoreResult<TypeId> {
        self.update_type(h, vbank, env)?;
        self.highs[h].ty.ok_or_else(|| CoreError::low("HighVariable has no data-type"))
    }

    /// Lock in the data-type of the attached symbol (or the piece of it this variable is) and stop
    /// the data-type from changing (`finalizeDatatype`).
    ///
    /// # Errors
    /// The piece of the symbol's data-type cannot be built.
    pub fn finalize_datatype(
        &mut self,
        h: HighId,
        vbank: &VarnodeBank,
        db: &Database,
        types: &mut TypeFactory,
    ) -> CoreResult<()> {
        let v = &self.highs[h];
        let Some(sym) = v.symbol else { return Ok(()) };
        let cur = db.symbol(sym).type_id();
        let off = v.symbol_offset.max(0);
        let sz = vbank[v.inst[0]].size();
        let Some(tp) = types.get_exact_piece(cur, off, sz)? else { return Ok(()) };
        if types.get(tp).metatype() == Metatype::Unknown {
            return Ok(());
        }
        self.highs[h].ty = Some(tp);
        self.strip_type(h, vbank, db, types);
        self.highs[h].highflags |= hf::TYPE_FINALIZED;
        Ok(())
    }

    // ---- cover ---------------------------------------------------------------------------

    /// Collect the notes members left that their cover changed since the variable's was
    /// computed, and mark the cover dirty if there are any. C++ does this at the moment a member's
    /// `Varnode::setFlags(coverdirty)` runs (`high->coverDirty()`); here the varnode only keeps a
    /// note (see [`Varnode`](super::varnode::Varnode)), and every method that reads the dirty bit
    /// calls this first.
    pub fn sync_cover_dirty(&mut self, h: HighId, vbank: &mut VarnodeBank) {
        // C++ marks the extended covers of the whole group when one variable's cover changes, so
        // the notes of every variable of the group count
        for x in self.group_highs(h) {
            let mut stale = false;
            for &vn in &self.highs[x].inst {
                stale |= vbank[vn].take_high_cover_stale();
            }
            if stale {
                self.cover_dirty(x);
            }
        }
    }

    /// (Re)derive the internal cover, the union of the members' covers, if it is dirty
    /// (`updateInternalCover`).
    pub fn update_internal_cover(&mut self, h: HighId, vbank: &mut VarnodeBank, ctx: &impl CoverContext) {
        self.sync_cover_dirty(h, vbank);
        if self.highs[h].highflags & hf::COVERDIRTY == 0 {
            return;
        }
        let members = self.highs[h].inst.clone();
        let mut cover = Cover::new();
        if members.first().is_some_and(|&vn| vbank[vn].has_cover()) {
            for vn in members {
                if let Some(c) = vbank.cover(vn, ctx) {
                    cover.merge(c, ctx);
                }
            }
        }
        let v = &mut self.highs[h];
        v.internal_cover = cover;
        v.highflags &= !hf::COVERDIRTY;
    }

    /// (Re)derive the cover: the internal cover, or if the variable is in a group, the extended
    /// cover that takes the intersecting variables into account (`updateCover`). Only the merge
    /// code knows when to call this.
    pub fn update_cover(&mut self, h: HighId, vbank: &mut VarnodeBank, ctx: &impl CoverContext) {
        self.sync_cover_dirty(h, vbank);
        match self.highs[h].piece {
            None => self.update_internal_cover(h, vbank, ctx),
            Some(p) => {
                self.update_intersections(p);
                self.update_piece_cover(p, vbank, ctx);
            }
        }
    }

    /// The cover as last computed (`getCover`): the internal one, or the extended one if the
    /// variable is in a group.
    pub fn cover(&self, h: HighId) -> &Cover {
        let v = &self.highs[h];
        match v.piece {
            None => &v.internal_cover,
            Some(p) => &self.pieces[p].cover,
        }
    }

    /// The internal cover, as last computed, whatever the group says (`internalCover`).
    pub fn internal_cover(&self, h: HighId) -> &Cover {
        &self.highs[h].internal_cover
    }

    /// The pieces of the variable's group, if it is in one (the variables that overlap it).
    pub fn group_highs(&self, h: HighId) -> Vec<HighId> {
        match self.highs[h].piece {
            None => vec![h],
            Some(p) => self.groups[self.pieces[p].group].pieces.iter().map(|&q| self.pieces[q].high).collect(),
        }
    }

    // ---- symbol --------------------------------------------------------------------------

    /// Attach the symbol the member varnode `vn` is mapped to, and work out the offset of the
    /// variable within the symbol (`setSymbol`). `vn` must be a member with a symbol entry.
    ///
    /// # Errors
    /// The variable already has another, clean, symbol.
    pub fn set_symbol(&mut self, h: HighId, vbank: &VarnodeBank, env: HighEnv<'_>, vn: VarnodeId) -> CoreResult<()> {
        let entry_id = vbank[vn]
            .symbol_entry()
            .ok_or_else(|| CoreError::low("Varnode has no symbol entry"))?;
        let entry = env.db.entry(entry_id);
        let sym_id = entry.symbol();
        let sym = env.db.symbol(sym_id);
        let v = &mut self.highs[h];
        if let Some(cur) = v.symbol {
            if cur != sym_id && v.highflags & hf::SYMBOLDIRTY == 0 {
                return Err(CoreError::low(format!(
                    "Symbols \"{}\" and \"{}\" assigned to the same variable",
                    env.db.symbol(cur).name(),
                    sym.name()
                )));
            }
        }
        v.symbol = Some(sym_id);
        let sym_size = env.types.get(sym.type_id()).size();
        let vnode = &vbank[vn];
        v.symbol_offset = match v.piece {
            Some(p) if vnode.is_proto_partial() => {
                let piece = &self.pieces[p];
                piece.group_offset + self.groups[piece.group].symbol_offset
            }
            _ if entry.is_dynamic() => -1, // dynamic symbols (that are not partials) match the whole variable
            _ if sym.category() == category::EQUATE => -1, // for equates, size does not matter
            _ if sym_size == vnode.size() && entry.addr() == &vnode.addr() && !entry.is_piece() => -1,
            _ => {
                vnode.addr().overlap_join(env.spaces, 0, entry.addr(), sym_size)?.unwrap_or(-1) + entry.offset()
            }
        };
        let v = &mut self.highs[h];
        if let Some(ty) = v.ty {
            if env.types.get(ty).metatype() == Metatype::PartialUnion {
                v.highflags |= hf::TYPEDIRTY;
            }
        }
        v.highflags &= !hf::SYMBOLDIRTY; // we are no longer dirty
        Ok(())
    }

    /// Attach a symbol that no member varnode maps: a constant variable that holds the address of
    /// the symbol, `off` bytes into it (`setSymbolReference`).
    pub fn set_symbol_reference(&mut self, h: HighId, sym: SymbolId, off: i32) {
        let v = &mut self.highs[h];
        v.symbol = Some(sym);
        v.symbol_offset = off;
        v.highflags &= !hf::SYMBOLDIRTY;
    }

    /// (Re)derive the symbol from the members if it is dirty (`updateSymbol`): the symbol of the
    /// first member that has an entry.
    ///
    /// # Errors
    /// Two members map to different symbols.
    pub fn update_symbol(&mut self, h: HighId, vbank: &VarnodeBank, env: HighEnv<'_>) -> CoreResult<()> {
        if self.highs[h].highflags & hf::SYMBOLDIRTY == 0 {
            return Ok(());
        }
        self.highs[h].highflags &= !hf::SYMBOLDIRTY;
        self.highs[h].symbol = None;
        let members = self.highs[h].inst.clone();
        for vn in members {
            if vbank[vn].symbol_entry().is_some() {
                return self.set_symbol(h, vbank, env, vn);
            }
        }
        Ok(())
    }

    /// The symbol the variable is tied to (`getSymbol`).
    ///
    /// # Errors
    /// As [`update_symbol`](Self::update_symbol).
    pub fn symbol(&mut self, h: HighId, vbank: &VarnodeBank, env: HighEnv<'_>) -> CoreResult<Option<SymbolId>> {
        self.update_symbol(h, vbank, env)?;
        Ok(self.highs[h].symbol)
    }

    /// The symbol entry that maps the attached symbol to a member (`getSymbolEntry`).
    pub fn symbol_entry(&self, h: HighId, vbank: &VarnodeBank, env: HighEnv<'_>) -> Option<EntryId> {
        let v = &self.highs[h];
        v.inst.iter().find_map(|&vn| {
            let e = vbank[vn].symbol_entry()?;
            (Some(env.db.entry(e).symbol()) == v.symbol).then_some(e)
        })
    }

    // ---- members -------------------------------------------------------------------------

    /// The index of a member (`instanceIndex`).
    pub fn instance_index(&self, h: HighId, vn: VarnodeId) -> Option<usize> {
        self.highs[h].inst.iter().position(|&m| m == vn)
    }

    /// Cut a member out of the variable, marking all properties dirty (`remove`). The varnode's
    /// own link to the variable is the caller's to clear.
    pub fn remove(&mut self, h: HighId, vbank: &VarnodeBank, vn: VarnodeId) {
        let loc = loc_of(vbank, vn);
        let start = self.highs[h].inst.partition_point(|&m| loc_of(vbank, m) < loc);
        let v = &mut self.highs[h];
        let Some(rel) = v.inst[start..].iter().position(|&m| m == vn) else { return };
        v.inst.remove(start + rel);
        v.highflags |= hf::FLAGSDIRTY | hf::NAMEREPDIRTY | hf::COVERDIRTY | hf::TYPEDIRTY;
        if vbank[vn].symbol_entry().is_some() {
            v.highflags |= hf::SYMBOLDIRTY;
        }
        if let Some(p) = v.piece {
            self.mark_extend_cover_dirty(p);
        }
    }

    /// Put a varnode into the variable (`insert`), losing any reference to its previous variable:
    /// the caller must take that into account. `merge_group` is the speculative merge class.
    pub fn insert(&mut self, h: HighId, vbank: &mut VarnodeBank, vn: VarnodeId, merge_group: i16) {
        let loc = loc_of(vbank, vn);
        let at = self.highs[h].inst.partition_point(|&m| loc_of(vbank, m) < loc);
        self.highs[h].inst.insert(at, vn);
        vbank[vn].high = Some(h);
        vbank[vn].mergegroup = merge_group;
    }

    /// Swap `vn` and `replacevn` between their variables (`Varnode::replaceInHigh`): `replacevn`,
    /// initially the only member of its own variable, takes the place of `vn` in the variable of
    /// `vn`, and `vn` becomes the only member of the variable `replacevn` had.
    ///
    /// # Errors
    /// Either varnode has no variable, or `replacevn` is not alone in its variable.
    pub fn replace_in_high(&mut self, vbank: &mut VarnodeBank, vn: VarnodeId, replacevn: VarnodeId) -> CoreResult<()> {
        let (Some(h), Some(replace_high)) = (vbank[vn].high, vbank[replacevn].high) else {
            return Err(CoreError::low("Variable does not have high-level representation"));
        };
        if self.highs[replace_high].inst.len() != 1 {
            return Err(CoreError::low("Attempting to replace with merged Varnode"));
        }
        self.remove(h, vbank, vn);
        vbank[replacevn].high = None;
        self.highs[replace_high].inst[0] = vn;
        let group = vbank[vn].mergegroup;
        self.insert(h, vbank, replacevn, group);
        vbank[vn].high = Some(replace_high);
        vbank[vn].mergegroup = 0;
        Ok(())
    }

    /// The first address-tied member (`getTiedVarnode`).
    ///
    /// # Errors
    /// There is none.
    pub fn tied_varnode(&self, h: HighId, vbank: &VarnodeBank) -> CoreResult<VarnodeId> {
        self.highs[h]
            .inst
            .iter()
            .copied()
            .find(|&vn| vbank[vn].is_addr_tied())
            .ok_or_else(|| CoreError::low("Could not find address-tied varnode"))
    }

    /// The input member (`getInputVarnode`).
    ///
    /// # Errors
    /// There is none.
    pub fn input_varnode(&self, h: HighId, vbank: &VarnodeBank) -> CoreResult<VarnodeId> {
        self.highs[h]
            .inst
            .iter()
            .copied()
            .find(|&vn| vbank[vn].is_input())
            .ok_or_else(|| CoreError::low("Could not find input varnode"))
    }

    // ---- naming --------------------------------------------------------------------------

    /// Does the second varnode's name override the first's (`compareName`)? In order of
    /// precedence: a name-locked varnode wins; then an unaffected, global, input, address-tied or
    /// proto-partial one; then one that is not a temporary; then a written one; then the earlier.
    pub fn compare_name(vbank: &VarnodeBank, spaces: &AddrSpaceManager, vn1: VarnodeId, vn2: VarnodeId) -> bool {
        let (a, b) = (&vbank[vn1], &vbank[vn2]);
        if a.is_name_lock() {
            return false;
        }
        if b.is_name_lock() {
            return true;
        }
        if a.is_unaffected() != b.is_unaffected() {
            return b.is_unaffected();
        }
        if a.is_persist() != b.is_persist() {
            return b.is_persist();
        }
        if a.is_input() != b.is_input() {
            return b.is_input();
        }
        if a.is_addr_tied() != b.is_addr_tied() {
            return b.is_addr_tied();
        }
        if a.is_proto_partial() != b.is_proto_partial() {
            return b.is_proto_partial();
        }
        let internal = |vn: &super::varnode::Varnode| {
            spaces.get_space(vn.space()).is_some_and(|s| s.space_type() == SpaceType::Internal)
        };
        // prefer NOT internal
        if !internal(a) && internal(b) {
            return false;
        }
        if internal(a) && !internal(b) {
            return true;
        }
        if a.is_written() != b.is_written() {
            return b.is_written(); // prefer written
        }
        if !a.is_written() {
            return false;
        }
        // prefer earlier
        if a.def_seq().time() != b.def_seq().time() {
            return b.def_seq().time() < a.def_seq().time();
        }
        false
    }

    /// The member that dictates the name of the variable (`getNameRepresentative`).
    ///
    /// # Errors
    /// The variable has no member.
    pub fn name_representative(
        &mut self,
        h: HighId,
        vbank: &VarnodeBank,
        spaces: &AddrSpaceManager,
    ) -> CoreResult<VarnodeId> {
        let v = &self.highs[h];
        if v.highflags & hf::NAMEREPDIRTY == 0 {
            if let Some(rep) = v.name_representative {
                return Ok(rep);
            }
        }
        let mut rep = *v.inst.first().ok_or_else(|| CoreError::low("HighVariable has no members"))?;
        for &vn in &v.inst[1..] {
            if Self::compare_name(vbank, spaces, rep, vn) {
                rep = vn;
            }
        }
        let v = &mut self.highs[h];
        v.highflags &= !hf::NAMEREPDIRTY;
        v.name_representative = Some(rep);
        Ok(rep)
    }

    /// Can the variable have a name (`hasName`)? Every varnode has a variable, including those that
    /// get no name, like indirect variables, constants and annotations.
    ///
    /// # Errors
    /// A varnode that cannot be named has been merged with others, or the variable is an unaffected
    /// input that has no input member.
    pub fn has_name(&mut self, h: HighId, vbank: &VarnodeBank) -> CoreResult<bool> {
        let members = self.highs[h].inst.clone();
        let mut indirectonly = true;
        for &vn in &members {
            let v = &vbank[vn];
            if !v.has_cover() {
                if members.len() > 1 {
                    return Err(CoreError::low("Non-coverable varnode has been merged"));
                }
                return Ok(false);
            }
            if v.is_implied() {
                if members.len() > 1 {
                    return Err(CoreError::low("Implied varnode has been merged"));
                }
                return Ok(false);
            }
            if !v.is_indirect_only() {
                indirectonly = false;
            }
        }
        if self.is_unaffected(h, vbank) {
            if !self.is_input(h, vbank) {
                return Ok(false);
            }
            if indirectonly {
                return Ok(false);
            }
            let vn = self.input_varnode(h, vbank)?;
            if !vbank[vn].is_illegal_input() && vbank[vn].is_spacebase() {
                return Ok(false); // a legal unaffected input gets named, unless it is the stack pointer
            }
        }
        Ok(true)
    }

    // ---- merging -------------------------------------------------------------------------

    /// Merge the members of `tv2` into `h` and free `tv2` (`mergeInternal`). With `speculative`
    /// the new members keep separate merge classes.
    ///
    /// # Errors
    /// A non-speculative merge after speculative merges.
    pub fn merge_internal(
        &mut self,
        h: HighId,
        tv2: HighId,
        vbank: &mut VarnodeBank,
        ctx: &impl OpView,
        speculative: bool,
    ) -> CoreResult<()> {
        self.sync_cover_dirty(h, vbank);
        self.sync_cover_dirty(tv2, vbank);
        self.highs[h].highflags |= hf::FLAGSDIRTY | hf::NAMEREPDIRTY | hf::TYPEDIRTY;
        let (sym2, off2, clean2) = {
            let t = &self.highs[tv2];
            (t.symbol, t.symbol_offset, t.highflags & hf::SYMBOLDIRTY == 0)
        };
        if sym2.is_some() && clean2 {
            // inherit the symbol (assume it is the same)
            let v = &mut self.highs[h];
            v.symbol = sym2;
            v.symbol_offset = off2;
            v.highflags &= !hf::SYMBOLDIRTY;
        }
        let members2 = self.highs[tv2].inst.clone();
        if speculative {
            let nmc = self.highs[h].num_merge_classes;
            for &vn in &members2 {
                let g = vbank[vn].mergegroup + nmc as i16;
                vbank[vn].high = Some(h);
                vbank[vn].mergegroup = g;
            }
            self.highs[h].num_merge_classes += self.highs[tv2].num_merge_classes;
        } else {
            if self.highs[h].num_merge_classes != 1 || self.highs[tv2].num_merge_classes != 1 {
                return Err(CoreError::low("Making a non-speculative merge after speculative merges have occurred"));
            }
            for &vn in &members2 {
                vbank[vn].high = Some(h);
            }
        }
        // `std::merge` of two lists sorted by address, the first list first among equals
        let mine = std::mem::take(&mut self.highs[h].inst);
        let mut merged = Vec::with_capacity(mine.len() + members2.len());
        let (mut i, mut j) = (0, 0);
        while i < mine.len() && j < members2.len() {
            if loc_of(vbank, members2[j]) < loc_of(vbank, mine[i]) {
                merged.push(members2[j]);
                j += 1;
            } else {
                merged.push(mine[i]);
                i += 1;
            }
        }
        merged.extend_from_slice(&mine[i..]);
        merged.extend_from_slice(&members2[j..]);
        self.highs[h].inst = merged;
        self.highs[tv2].inst.clear();

        let both_clean = self.highs[h].highflags & hf::COVERDIRTY == 0 && self.highs[tv2].highflags & hf::COVERDIRTY == 0;
        if both_clean {
            let c2 = std::mem::take(&mut self.highs[tv2].internal_cover);
            self.highs[h].internal_cover.merge(&c2, ctx);
        } else {
            self.highs[h].highflags |= hf::COVERDIRTY;
        }
        self.highs.remove(tv2); // its piece, if any, is the caller's (see `merge`)
        Ok(())
    }

    /// Merge the members of `tv2` into `h` and free `tv2`, taking groups into account (`merge`).
    ///
    /// If `h` is part of a group the extended covers of the group may be affected. If both are in
    /// separate groups, the groups are combined, which may force more pairs of variables in the
    /// group to merge. `moving` is called with `(h, tv2)` before each merge of two variables
    /// (including the induced pairs): where C++ calls `HighIntersectTest::moveIntersectTests`, so
    /// that a cache of intersection tests can follow the merge.
    ///
    /// # Errors
    /// A non-speculative merge after speculative ones, or a speculative merge of variables in
    /// separate groups.
    pub fn merge(
        &mut self,
        h: HighId,
        tv2: HighId,
        vbank: &mut VarnodeBank,
        ctx: &impl CoverContext,
        speculative: bool,
        mut moving: impl FnMut(HighId, HighId),
    ) -> CoreResult<()> {
        if tv2 == h {
            return Ok(());
        }
        moving(h, tv2);
        match (self.highs[h].piece, self.highs[tv2].piece) {
            (None, None) => self.merge_internal(h, tv2, vbank, ctx, speculative),
            (Some(p), None) => {
                // keep the group `h` is already in
                self.mark_extend_cover_dirty(p);
                self.merge_internal(h, tv2, vbank, ctx, speculative)
            }
            (None, Some(_)) => {
                // move ownership of the piece from the variable that will be freed
                self.transfer_piece(h, tv2);
                if let Some(p) = self.highs[h].piece {
                    self.mark_extend_cover_dirty(p);
                }
                self.merge_internal(h, tv2, vbank, ctx, speculative)
            }
            (Some(p1), Some(p2)) => {
                // both are part of a group
                if speculative {
                    return Err(CoreError::low("Trying speculatively merge variables in separate groups"));
                }
                let mut pairs = Vec::new();
                self.merge_groups(p1, p2, &mut pairs);
                for (high1, high2) in pairs {
                    moving(high1, high2);
                    self.merge_internal(high1, high2, vbank, ctx, speculative)?;
                }
                self.mark_intersection_dirty(p1);
                // C++ leaves `tv2` as it is here: its piece is now in `h`'s group, but `tv2` itself
                // is not freed (the caller still owns it and it keeps its members)
                Ok(())
            }
        }
    }

    // ---- groups and pieces ---------------------------------------------------------------

    /// The sort key of a piece within its group: offset then size.
    fn piece_key(&self, p: PieceId) -> (i32, i32) {
        let q = &self.pieces[p];
        (q.group_offset, q.size)
    }

    /// Add a piece to a group, ordered by offset then size (`VariableGroup::addPiece`).
    fn group_add_piece(&mut self, g: GroupId, p: PieceId) -> CoreResult<()> {
        let key = self.piece_key(p);
        let at = {
            let group = &self.groups[g];
            let at = group.pieces.partition_point(|&q| self.piece_key(q) < key);
            if group.pieces.get(at).is_some_and(|&q| self.piece_key(q) == key) {
                return Err(CoreError::low("Duplicate VariablePiece"));
            }
            at
        };
        self.pieces[p].group = g;
        let group = &mut self.groups[g];
        group.pieces.insert(at, p);
        let max = key.0 + key.1;
        if max > group.size {
            group.size = max;
        }
        Ok(())
    }

    /// Add `amt` to the offset of every piece of the group (`VariableGroup::adjustOffsets`).
    fn group_adjust_offsets(&mut self, g: GroupId, amt: i32) {
        let members = self.groups[g].pieces.clone();
        for p in members {
            self.pieces[p].group_offset += amt;
        }
        self.groups[g].size += amt;
    }

    /// Take a piece out of its group (`VariableGroup::removePiece`); the group's size is not
    /// adjusted.
    fn group_remove_piece(&mut self, g: GroupId, p: PieceId) {
        self.groups[g].pieces.retain(|&q| q != p);
    }

    /// Move every piece of `op2` into `g` and free `op2` (`VariableGroup::combineGroups`).
    fn combine_groups(&mut self, g: GroupId, op2: GroupId) -> CoreResult<()> {
        let members = self.groups[op2].pieces.clone();
        for p in members {
            self.transfer_group(p, g)?;
        }
        Ok(())
    }

    /// Make a piece for a variable (`VariablePiece(h, offset, grp)`): the first piece of a group
    /// allocates it, a later one joins the group of `grp`.
    fn new_piece(
        &mut self,
        h: HighId,
        offset: i32,
        grp: Option<HighId>,
        vbank: &VarnodeBank,
    ) -> CoreResult<PieceId> {
        let size = vbank[self.highs[h].inst[0]].size();
        let group = match grp.and_then(|g| self.highs[g].piece) {
            Some(gp) => self.pieces[gp].group,
            None => self.groups.insert(VariableGroup::default()),
        };
        let p = self.pieces.insert(VariablePiece {
            group,
            high: h,
            group_offset: offset,
            size,
            intersection: Vec::new(),
            cover: Cover::new(),
        });
        self.group_add_piece(group, p)?;
        Ok(p)
    }

    /// Free a piece (`~VariablePiece`): the group loses it, and is freed when empty, else its
    /// remaining pieces must recompute their intersections.
    fn delete_piece(&mut self, p: PieceId) {
        let Some(piece) = self.pieces.remove(p) else { return };
        let g = piece.group;
        self.group_remove_piece(g, p);
        if self.groups[g].is_empty() {
            self.groups.remove(g);
        } else {
            for q in self.groups[g].pieces.clone() {
                let h = self.pieces[q].high;
                self.highs[h].highflags |= hf::INTERSECTDIRTY | hf::EXTENDCOVERDIRTY;
            }
        }
    }

    /// Mark every piece of the group as needing its intersections recalculated
    /// (`markIntersectionDirty`).
    pub fn mark_intersection_dirty(&mut self, p: PieceId) {
        let g = self.pieces[p].group;
        for q in self.groups[g].pieces.clone() {
            let h = self.pieces[q].high;
            self.highs[h].highflags |= hf::INTERSECTDIRTY | hf::EXTENDCOVERDIRTY;
        }
    }

    /// Mark the pieces that intersect with this one as having a dirty extended cover
    /// (`markExtendCoverDirty`).
    pub fn mark_extend_cover_dirty(&mut self, p: PieceId) {
        let h = self.pieces[p].high;
        if self.highs[h].highflags & hf::INTERSECTDIRTY != 0 {
            return; // the intersection list is dirty, extended covers will be recomputed anyway
        }
        for q in self.pieces[p].intersection.clone() {
            let h2 = self.pieces[q].high;
            self.highs[h2].highflags |= hf::EXTENDCOVERDIRTY;
        }
        self.highs[h].highflags |= hf::EXTENDCOVERDIRTY;
    }

    /// Compute exactly the pieces that intersect with this one (`updateIntersections`).
    pub fn update_intersections(&mut self, p: PieceId) {
        let h = self.pieces[p].high;
        if self.highs[h].highflags & hf::INTERSECTDIRTY == 0 {
            return;
        }
        let (off, size, g) = {
            let q = &self.pieces[p];
            (q.group_offset, q.size, q.group)
        };
        let end = off + size;
        let list: Vec<PieceId> = self.groups[g]
            .pieces
            .iter()
            .copied()
            .filter(|&o| {
                if o == p {
                    return false;
                }
                let other = &self.pieces[o];
                end > other.group_offset && off < other.group_offset + other.size
            })
            .collect();
        self.pieces[p].intersection = list;
        self.highs[h].highflags &= !hf::INTERSECTDIRTY;
    }

    /// Union the internal covers of all pieces intersecting with this one (`updateCover` of the
    /// piece).
    pub fn update_piece_cover(&mut self, p: PieceId, vbank: &mut VarnodeBank, ctx: &impl CoverContext) {
        let h = self.pieces[p].high;
        self.sync_cover_dirty(h, vbank);
        if self.highs[h].highflags & (hf::COVERDIRTY | hf::EXTENDCOVERDIRTY) == 0 {
            return;
        }
        self.update_internal_cover(h, vbank, ctx);
        let mut cover = self.highs[h].internal_cover.clone();
        for q in self.pieces[p].intersection.clone() {
            let h2 = self.pieces[q].high;
            self.update_internal_cover(h2, vbank, ctx);
            cover.merge(&self.highs[h2].internal_cover, ctx);
        }
        self.pieces[p].cover = cover;
        self.highs[h].highflags &= !hf::EXTENDCOVERDIRTY;
    }

    /// Move a piece to another group (`transferGroup`); the old group is freed when it empties.
    fn transfer_group(&mut self, p: PieceId, new_group: GroupId) -> CoreResult<()> {
        let old = self.pieces[p].group;
        self.group_remove_piece(old, p);
        if self.groups[old].is_empty() {
            self.groups.remove(old);
        }
        self.group_add_piece(new_group, p)
    }

    /// Give the piece of `tv2` to `h` (`transferPiece`).
    fn transfer_piece(&mut self, h: HighId, tv2: HighId) {
        let p = self.highs[tv2].piece.take();
        self.highs[h].piece = p;
        if let Some(p) = p {
            self.pieces[p].high = h;
        }
        let moved = self.highs[tv2].highflags & (hf::INTERSECTDIRTY | hf::EXTENDCOVERDIRTY);
        self.highs[h].highflags |= moved;
        self.highs[tv2].highflags &= !(hf::INTERSECTDIRTY | hf::EXTENDCOVERDIRTY);
    }

    /// Combine the groups of two pieces into one, aligning their offsets (`mergeGroups`). Pieces
    /// that match in offset and size in both groups cannot both stay: the pairs of variables to
    /// merge are passed back as `(kept, freed)`, the freed one already detached from its piece.
    fn merge_groups(&mut self, p1: PieceId, p2: PieceId, merge_pairs: &mut Vec<(HighId, HighId)>) {
        let g1 = self.pieces[p1].group;
        let g2 = self.pieces[p2].group;
        let diff = self.pieces[p1].group_offset - self.pieces[p2].group_offset; // add to op2, or subtract from this
        if diff > 0 {
            self.group_adjust_offsets(g2, diff);
        } else if diff < 0 {
            self.group_adjust_offsets(g1, -diff);
        }
        for piece in self.groups[g2].pieces.clone() {
            let key = self.piece_key(piece);
            let matched = self.groups[g1].pieces.iter().copied().find(|&q| self.piece_key(q) == key);
            match matched {
                Some(m) => {
                    let (h_keep, h_free) = (self.pieces[m].high, self.pieces[piece].high);
                    merge_pairs.push((h_keep, h_free));
                    self.highs[h_free].piece = None; // detach the variable from its piece
                    self.delete_piece(piece);
                }
                None => {
                    // cannot collide: no piece of `g1` has this key
                    let _ = self.transfer_group(piece, g1);
                }
            }
        }
    }

    /// Put `h` and another variable in the same intersection group, `off` bytes apart
    /// (`groupWith`). If one of them is already in a group, the other joins it.
    ///
    /// # Errors
    /// The two would have a piece of the same offset and size in the group.
    pub fn group_with(&mut self, h: HighId, off: i32, hi2: HighId, vbank: &VarnodeBank) -> CoreResult<()> {
        let (mine, theirs) = (self.highs[h].piece, self.highs[hi2].piece);
        match (mine, theirs) {
            (None, None) => {
                let p2 = self.new_piece(hi2, 0, None, vbank)?;
                self.highs[hi2].piece = Some(p2);
                let p1 = self.new_piece(h, off, Some(hi2), vbank)?;
                self.highs[h].piece = Some(p1);
                self.mark_intersection_dirty(p2);
            }
            (None, Some(p2)) => {
                if self.highs[hi2].highflags & hf::INTERSECTDIRTY == 0 {
                    self.mark_intersection_dirty(p2);
                }
                self.highs[h].highflags |= hf::INTERSECTDIRTY | hf::EXTENDCOVERDIRTY;
                let off = off + self.pieces[p2].group_offset;
                let p1 = self.new_piece(h, off, Some(hi2), vbank)?;
                self.highs[h].piece = Some(p1);
            }
            (Some(p1), None) => {
                let mut hi2_off = self.pieces[p1].group_offset - off;
                if hi2_off < 0 {
                    let g = self.pieces[p1].group;
                    self.group_adjust_offsets(g, -hi2_off);
                    hi2_off = 0;
                }
                if self.highs[h].highflags & hf::INTERSECTDIRTY == 0 {
                    self.mark_intersection_dirty(p1);
                }
                self.highs[hi2].highflags |= hf::INTERSECTDIRTY | hf::EXTENDCOVERDIRTY;
                let p2 = self.new_piece(hi2, hi2_off, Some(h), vbank)?;
                self.highs[hi2].piece = Some(p2);
            }
            (Some(p1), Some(p2)) => {
                let off_diff = self.pieces[p2].group_offset + off - self.pieces[p1].group_offset;
                let g1 = self.pieces[p1].group;
                if off_diff != 0 {
                    self.group_adjust_offsets(g1, off_diff);
                }
                let g2 = self.pieces[p2].group;
                self.combine_groups(g2, g1)?;
                self.mark_intersection_dirty(p2);
            }
        }
        Ok(())
    }

    /// Use the symbol offset of `h` to give the whole group its offset within the symbol
    /// (`establishGroupSymbolOffset`).
    ///
    /// # Errors
    /// The variable is in no group, or its symbol offset is incompatible with the group.
    pub fn establish_group_symbol_offset(&mut self, h: HighId) -> CoreResult<()> {
        let p = self.highs[h].piece.ok_or_else(|| CoreError::low("HighVariable is not in a VariableGroup"))?;
        let off = self.highs[h].symbol_offset.max(0) - self.pieces[p].group_offset;
        if off < 0 {
            return Err(CoreError::low("Symbol offset is incompatible with VariableGroup"));
        }
        let g = self.pieces[p].group;
        self.groups[g].symbol_offset = off;
        Ok(())
    }

    /// Are the two variables pieces of one group (`isSameGroup`)?
    pub fn is_same_group(&self, a: HighId, b: HighId) -> bool {
        match (self.highs[a].piece, self.highs[b].piece) {
            (Some(p), Some(q)) => self.pieces[p].group == self.pieces[q].group,
            _ => false,
        }
    }
}
