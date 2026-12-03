//! The container of all varnodes of one function (`VarnodeBank`) and its two sorted indexes.
//!
//! # Shapes
//!
//! * The varnodes live in a `SlotMap<VarnodeId, Varnode>`; the C++ `Varnode *` is a
//!   [`VarnodeId`].
//! * C++ keeps two `std::set<Varnode *, Compare>` whose comparators read the varnodes (and their
//!   defining ops) every time they are consulted, and stores each varnode's own iterators
//!   (`lociter`, `defiter`) so it can be erased. Here each index is a
//!   `BTreeMap<Key, VarnodeId>` whose [`LocKey`] / [`DefKey`] is a *snapshot* of the fields the
//!   comparator reads: location, size, the input/written/free class, the `SeqNum` of the
//!   defining op and, for a free varnode, the creation index. The key replaces `lociter` and
//!   `defiter`: every bank operation that changes a key field removes the old entry first and
//!   re-inserts afterwards, as C++ does.
//! * A map rather than the `(Key, VarnodeId)` set of the roadmap sketch, because the key is
//!   already unique: free varnodes differ by creation index, and a second input or written
//!   varnode with an equal key is, by definition, the same value and is merged away (`xref`).
//! * Iterator pairs `[beginLoc(...), endLoc(...))` become [`LocPos`] / [`DefPos`] values (the
//!   position of an element, or the end) plus [`VarnodeBank::loc_iter`] /
//!   [`VarnodeBank::def_iter`] over a half-open range of positions.
//! * The bank does not own ops. Where it needs a defining op's `SeqNum` it asks an
//!   [`OpView`]; where it must rewrite op inputs ([`VarnodeBank::replace`]) it uses
//!   [`OpLinks`]. The bank stores the `SeqNum` it saw (`Varnode::def_seq`), so an op whose
//!   `SeqNum` later changes must be re-keyed with [`VarnodeBank::rekey_def`].
//! * The `AddrSpaceManager` is a parameter of the operations that need it, not a field.

use std::collections::BTreeMap;
use std::ops::{Bound, Index, IndexMut};

use slotmap::SlotMap;

use crate::decompiler::core::address::{Address, SeqNum};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::space::SpaceId;
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::core::types::TypeId;

use super::cover::Cover;
use super::ids::{OpId, VarnodeId};
use super::op_view::{CoverContext, OpLinks, OpView};
use super::varnode::{varnode_flags as vf, Varnode};

/// Which part of the SSA graph a varnode is in; the third sort field of both indexes.
///
/// C++ derives it from `flags & (input | written)` and sorts `(f - 1)` as unsigned, which puts
/// inputs first, written varnodes next and free varnodes last. The derived `Ord` is that order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DefClass {
    /// A function input (`Varnode::input`).
    Input,
    /// Defined by a p-code op (`Varnode::written`).
    Written,
    /// Neither (`0`).
    Free,
}

impl DefClass {
    /// The class of a flag word.
    pub const fn from_flags(flags: u32) -> DefClass {
        if flags & vf::INPUT != 0 {
            DefClass::Input
        } else if flags & vf::WRITTEN != 0 {
            DefClass::Written
        } else {
            DefClass::Free
        }
    }
}

/// Sort key of the location index (`VarnodeCompareLocDef`): location, size, class, then the
/// defining op's `SeqNum` (written) or the creation index (free).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct LocKey {
    /// Storage address.
    pub addr: Address,
    /// Size in bytes.
    pub size: i32,
    /// Input, written or free.
    pub class: DefClass,
    /// Defining op's `SeqNum` for a written varnode, else [`SeqNum::minimal`].
    pub seq: SeqNum,
    /// Creation index for a free varnode, else 0.
    pub create_index: u32,
}

impl LocKey {
    /// The key of a varnode.
    pub fn of(v: &Varnode) -> LocKey {
        let class = v.def_class();
        LocKey {
            addr: v.addr(),
            size: v.size(),
            class,
            seq: if class == DefClass::Written { v.def_seq() } else { SeqNum::minimal() },
            create_index: if class == DefClass::Free { v.create_index() } else { 0 },
        }
    }

    /// A search key (the C++ `searchvn` template) for the given fields.
    pub fn search(addr: Address, size: i32, class: DefClass, seq: SeqNum) -> LocKey {
        LocKey { addr, size, class, seq, create_index: 0 }
    }
}

/// Sort key of the definition index (`VarnodeCompareDefLoc`): class, then the defining op's
/// `SeqNum` (written), then location, size and, for a free varnode, the creation index.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct DefKey {
    /// Input, written or free.
    pub class: DefClass,
    /// Defining op's `SeqNum` for a written varnode, else [`SeqNum::minimal`].
    pub seq: SeqNum,
    /// Storage address.
    pub addr: Address,
    /// Size in bytes.
    pub size: i32,
    /// Creation index for a free varnode, else 0.
    pub create_index: u32,
}

impl DefKey {
    /// The key of a varnode.
    pub fn of(v: &Varnode) -> DefKey {
        let k = LocKey::of(v);
        DefKey { class: k.class, seq: k.seq, addr: k.addr, size: k.size, create_index: k.create_index }
    }

    /// A search key for the given fields.
    pub fn search(class: DefClass, seq: SeqNum, addr: Address, size: i32) -> DefKey {
        DefKey { class, seq, addr, size, create_index: 0 }
    }
}

/// A position in the location index: an element, or the end (a C++ `VarnodeLocSet::const_iterator`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocPos(Option<(LocKey, VarnodeId)>);

impl LocPos {
    /// The end position.
    pub const END: LocPos = LocPos(None);
    /// The varnode at this position, or `None` at the end.
    pub fn id(&self) -> Option<VarnodeId> {
        self.0.map(|(_, id)| id)
    }
    /// Is this the end position?
    pub fn is_end(&self) -> bool {
        self.0.is_none()
    }
}

/// A position in the definition index (a C++ `VarnodeDefSet::const_iterator`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DefPos(Option<(DefKey, VarnodeId)>);

impl DefPos {
    /// The end position.
    pub const END: DefPos = DefPos(None);
    /// The varnode at this position, or `None` at the end.
    pub fn id(&self) -> Option<VarnodeId> {
        self.0.map(|(_, id)| id)
    }
    /// Is this the end position?
    pub fn is_end(&self) -> bool {
        self.0.is_none()
    }
}

/// A container for the varnodes of one function (`VarnodeBank`).
///
/// The API allows creation, deletion, search and iteration, and maintains two orderings: by
/// location and by point of definition. It also hands out offsets in the `unique` space for
/// temporaries. Constants are created by passing a constant-space address to
/// [`create`](Self::create).
#[derive(Debug)]
pub struct VarnodeBank {
    varnodes: SlotMap<VarnodeId, Varnode>,
    loc_tree: BTreeMap<LocKey, VarnodeId>,
    def_tree: BTreeMap<DefKey, VarnodeId>,
    uniq_space: SpaceId,
    uniq_base: u64,
    uniq_id: u64,
    create_index: u32,
}

impl Index<VarnodeId> for VarnodeBank {
    type Output = Varnode;
    /// The varnode behind an id. Panics on a stale id; use [`VarnodeBank::get`] to test.
    fn index(&self, id: VarnodeId) -> &Varnode {
        &self.varnodes[id]
    }
}

impl IndexMut<VarnodeId> for VarnodeBank {
    /// Mutable access to a varnode's attributes. Key fields (location, size, definition) are
    /// private to `Varnode`, so this cannot corrupt the indexes.
    fn index_mut(&mut self, id: VarnodeId) -> &mut Varnode {
        &mut self.varnodes[id]
    }
}

impl VarnodeBank {
    /// Construct an empty bank. Temporaries are allocated in `uniq_space` starting at offset
    /// `uniq_base` (the C++ `getUniqueStart(Translate::ANALYSIS)`).
    pub fn new(uniq_space: SpaceId, uniq_base: u64) -> VarnodeBank {
        VarnodeBank {
            varnodes: SlotMap::with_key(),
            loc_tree: BTreeMap::new(),
            def_tree: BTreeMap::new(),
            uniq_space,
            uniq_base,
            uniq_id: uniq_base,
            create_index: 0,
        }
    }

    /// Clear out all varnodes and reset the counters (`clear`).
    pub fn clear(&mut self) {
        self.varnodes.clear();
        self.loc_tree.clear();
        self.def_tree.clear();
        self.uniq_id = self.uniq_base;
        self.create_index = 0;
    }

    /// Number of varnodes (`numVarnodes`).
    pub fn num_varnodes(&self) -> usize {
        self.loc_tree.len()
    }

    /// The varnode behind an id, if it is still alive.
    pub fn get(&self, id: VarnodeId) -> Option<&Varnode> {
        self.varnodes.get(id)
    }

    /// The next creation index to be assigned (`getCreateIndex`).
    pub fn create_index(&self) -> u32 {
        self.create_index
    }

    /// The space temporaries are allocated from.
    pub fn uniq_space(&self) -> SpaceId {
        self.uniq_space
    }

    // ---- index maintenance -----------------------------------------------------------------

    fn unlink(&mut self, id: VarnodeId) {
        let v = &self.varnodes[id];
        self.loc_tree.remove(&v.loc_key());
        self.def_tree.remove(&v.def_key());
    }

    fn link_free(&mut self, id: VarnodeId) {
        let v = &self.varnodes[id];
        self.loc_tree.insert(v.loc_key(), id);
        self.def_tree.insert(v.def_key(), id);
    }

    /// Enter the varnode into both indexes (`xref`). If an equal varnode is already present, the
    /// readers of the new one are moved to it and the new one is discarded: the surviving
    /// varnode is returned.
    fn xref<O: OpLinks + ?Sized>(&mut self, id: VarnodeId, ops: &mut O) -> CoreResult<VarnodeId> {
        let key = self.varnodes[id].loc_key();
        if let Some(&other) = self.loc_tree.get(&key) {
            self.replace(id, other, ops)?;
            self.varnodes.remove(id);
            return Ok(other);
        }
        let v = &mut self.varnodes[id];
        *v.flags_mut() |= vf::INSERT;
        let dkey = v.def_key();
        self.loc_tree.insert(key, id);
        self.def_tree.insert(dkey, id);
        Ok(id)
    }

    // ---- creation and destruction ------------------------------------------------------------

    /// Create a *free* varnode (`create`).
    pub fn create(&mut self, size: i32, addr: Address, ty: TypeId, mgr: &AddrSpaceManager) -> VarnodeId {
        let mut v = Varnode::new(size, addr, ty, mgr);
        v.set_create_index(self.create_index);
        self.create_index += 1;
        let id = self.varnodes.insert(v);
        self.link_free(id);
        id
    }

    /// Create a temporary in the unique space (`createUnique`).
    pub fn create_unique(&mut self, size: i32, ty: TypeId, mgr: &AddrSpaceManager) -> VarnodeId {
        let addr = Address::new(self.uniq_space, self.uniq_id);
        self.uniq_id += size as u64;
        self.create(size, addr, ty, mgr)
    }

    /// Create a varnode as the output of `op` (`createDef`). The varnode is already in the
    /// definition index; the caller must still make it the op's output. If an equal varnode
    /// (same location, size and defining `SeqNum`) exists, that one is returned instead.
    pub fn create_def<O: OpLinks + ?Sized>(
        &mut self,
        size: i32,
        addr: Address,
        ty: TypeId,
        op: OpId,
        ops: &mut O,
        mgr: &AddrSpaceManager,
    ) -> CoreResult<VarnodeId> {
        let mut v = Varnode::new(size, addr, ty, mgr);
        v.set_create_index(self.create_index);
        self.create_index += 1;
        v.set_def_raw(Some(op), ops.seq_num(op));
        let id = self.varnodes.insert(v);
        self.xref(id, ops)
    }

    /// Create a unique-space temporary as the output of `op` (`createDefUnique`).
    pub fn create_def_unique<O: OpLinks + ?Sized>(
        &mut self,
        size: i32,
        ty: TypeId,
        op: OpId,
        ops: &mut O,
        mgr: &AddrSpaceManager,
    ) -> CoreResult<VarnodeId> {
        let addr = Address::new(self.uniq_space, self.uniq_id);
        self.uniq_id += size as u64;
        self.create_def(size, addr, ty, op, ops, mgr)
    }

    /// Remove a varnode from the container and return it (`destroy`). Any `HighVariable` the
    /// caller attached (D11b) must be detached by the caller using the returned value.
    ///
    /// # Errors
    /// The varnode must be neither defined nor read (`Deleting integrated varnode`).
    pub fn destroy(&mut self, id: VarnodeId) -> CoreResult<Varnode> {
        let v = &self.varnodes[id];
        if v.def().is_some() || !v.has_no_descend() {
            return Err(CoreError::low("Deleting integrated varnode"));
        }
        self.unlink(id);
        Ok(self.varnodes.remove(id).expect("checked above"))
    }

    // ---- state changes -----------------------------------------------------------------------

    /// Mark a free varnode as a function input (`setInput`). Returns the varnode now holding that
    /// role, which is a different one if an input at the same location and size already existed
    /// (the readers of `id` are moved to it).
    ///
    /// # Errors
    /// The varnode must be free and not constant.
    pub fn set_input<O: OpLinks + ?Sized>(&mut self, id: VarnodeId, ops: &mut O) -> CoreResult<VarnodeId> {
        let v = &self.varnodes[id];
        if !v.is_free() {
            return Err(CoreError::low("Making input out of varnode which is not free"));
        }
        if v.is_constant() {
            return Err(CoreError::low("Making input out of constant varnode"));
        }
        self.unlink(id);
        self.varnodes[id].set_input_raw();
        self.xref(id, ops)
    }

    /// Make a free varnode the output of `op` (`setDef`); it is moved in both indexes. The caller
    /// must still set it as the op's output. Returns the surviving varnode, which differs from
    /// `id` if an equal one already existed.
    ///
    /// # Errors
    /// The varnode must be free and not constant.
    pub fn set_def<O: OpLinks + ?Sized>(
        &mut self,
        id: VarnodeId,
        op: OpId,
        ops: &mut O,
        mgr: &AddrSpaceManager,
    ) -> CoreResult<VarnodeId> {
        let v = &self.varnodes[id];
        let problem = if !v.is_free() {
            Some("Defining varnode which is not free at ")
        } else if v.is_constant() {
            Some("Assignment to constant at ")
        } else {
            None
        };
        if let Some(msg) = problem {
            let addr = ops.seq_num(op).addr();
            let mut s = String::from(msg);
            s.push(addr.shortcut(mgr));
            addr.print_raw(mgr, &mut s).map_err(|e| CoreError::low(e.to_string()))?;
            return Err(CoreError::low(s));
        }
        self.unlink(id);
        let seq = ops.seq_num(op);
        self.varnodes[id].set_def_raw(Some(op), seq);
        self.xref(id, ops)
    }

    /// Convert a varnode to be *free* (`makeFree`): no defining op, not an input. If it was an op
    /// output, the caller must clear that explicitly.
    pub fn make_free(&mut self, id: VarnodeId) {
        self.unlink(id);
        let v = &mut self.varnodes[id];
        v.set_def_raw(None, SeqNum::minimal());
        *v.flags_mut() &= !(vf::INSERT | vf::INPUT | vf::INDIRECT_CREATION);
        self.link_free(id);
    }

    /// Re-read the `SeqNum` of the defining op and re-sort the varnode (the `SeqNum` is part of
    /// both keys). Call after anything that changes the `(address, time)` of a written
    /// varnode's defining op. Returns the surviving varnode (see [`set_def`](Self::set_def)).
    pub fn rekey_def<O: OpLinks + ?Sized>(&mut self, id: VarnodeId, ops: &mut O) -> CoreResult<VarnodeId> {
        let Some(op) = self.varnodes[id].def() else {
            return Ok(id);
        };
        self.unlink(id);
        let seq = ops.seq_num(op);
        self.varnodes[id].set_def_raw(Some(op), seq);
        self.xref(id, ops)
    }

    /// Make every read of `oldvn` a read of `newvn` (`replace`). An op that has `newvn` as its
    /// output keeps reading `oldvn` ("cannot be input to your own definition").
    pub fn replace<O: OpLinks + ?Sized>(
        &mut self,
        oldvn: VarnodeId,
        newvn: VarnodeId,
        ops: &mut O,
    ) -> CoreResult<()> {
        let readers: Vec<OpId> = self.varnodes[oldvn].descend().to_vec();
        for op in readers {
            if ops.output(op) == Some(newvn) {
                continue; // Cannot be input to your own definition
            }
            let Some(slot) = ops.slot(op, oldvn) else {
                continue;
            };
            self.varnodes[oldvn].erase_descend(op); // Sever the link fully
            ops.set_input_raw(op, slot, newvn); // before building the new link
            self.varnodes[newvn].add_descend(op)?;
        }
        self.varnodes[oldvn].dirty_cover();
        self.varnodes[newvn].dirty_cover();
        Ok(())
    }

    // ---- cover ---------------------------------------------------------------------------------

    /// Bring the cover of `id` up to date if it is dirty (`Varnode::updateCover`).
    pub fn update_cover(&mut self, id: VarnodeId, ctx: &impl CoverContext) {
        if self.varnodes[id].flags() & vf::COVERDIRTY != 0 {
            if self.varnodes[id].has_cover() {
                if let Some(mut c) = self.varnodes[id].cover.take() {
                    c.rebuild(id, self, ctx);
                    self.varnodes[id].cover = Some(c);
                }
            }
            *self.varnodes[id].flags_mut() &= !vf::COVERDIRTY;
        }
    }

    /// The cover of `id`, rebuilt first if dirty (`Varnode::getCover`).
    pub fn cover(&mut self, id: VarnodeId, ctx: &impl CoverContext) -> Option<&Cover> {
        self.update_cover(id, ctx);
        self.varnodes[id].cover.as_ref()
    }

    // ---- searching ---------------------------------------------------------------------------------

    /// Find a written varnode by size, location and the address (and optionally time) of its
    /// defining op (`find`).
    pub fn find(&self, s: i32, loc: &Address, pc: &Address, uniq: Option<u32>) -> Option<VarnodeId> {
        let mut iter = self.begin_loc_def(s, loc, pc, uniq);
        while let Some(id) = iter.id() {
            let vn = &self.varnodes[id];
            if vn.size() != s || vn.addr() != *loc {
                break;
            }
            if vn.is_written() && vn.def_seq().addr() == *pc {
                if uniq.map_or(true, |u| vn.def_seq().time() == u) {
                    return Some(id);
                }
            }
            iter = self.loc_next(iter);
        }
        None
    }

    /// Find the input varnode with the given size and address (`findInput`).
    pub fn find_input(&self, s: i32, loc: &Address) -> Option<VarnodeId> {
        let id = self.begin_loc_class(s, loc, DefClass::Input).id()?;
        let vn = &self.varnodes[id];
        (vn.is_input() && vn.size() == s && vn.addr() == *loc).then_some(id)
    }

    /// Find the first input varnode completely contained in the given range (`findCoveredInput`).
    pub fn find_covered_input(&self, s: i32, loc: &Address, mgr: &AddrSpaceManager) -> Option<VarnodeId> {
        let highest = mgr.space(loc.space).highest();
        let end = loc.offset.wrapping_add(s as u64).wrapping_sub(1);
        let iter = self.begin_def_class_addr(DefClass::Input, loc).ok()?;
        let enditer = if end == highest {
            self.end_def_class_addr(DefClass::Input, &Address::new(loc.space, highest)).ok()?
        } else {
            self.begin_def_class_addr(DefClass::Input, &loc.add(mgr, s as i64)).ok()?
        };
        self.def_iter(iter, enditer).find(|&id| {
            let vn = &self.varnodes[id];
            // vn is input with vn->Loc in (loc,loc+s); is it completely contained?
            vn.offset().wrapping_add(vn.size() as u64).wrapping_sub(1) <= end
        })
    }

    /// Find the input varnode that completely contains the given range, if any
    /// (`findCoveringInput`).
    pub fn find_covering_input(&self, s: i32, loc: &Address) -> Option<VarnodeId> {
        let mut iter = self.begin_def_class_addr(DefClass::Input, loc).ok()?;
        let mut id = iter.id()?;
        if self.varnodes[id].addr() != *loc {
            if let Some(prev) = self.def_prev(iter) {
                iter = prev;
                id = iter.id()?;
            }
        }
        let vn = &self.varnodes[id];
        (vn.is_input()
            && vn.space() == loc.space
            && vn.offset() <= loc.offset
            && vn.offset().wrapping_add(vn.size() as u64).wrapping_sub(1)
                >= loc.offset.wrapping_add(s as u64).wrapping_sub(1))
        .then_some(id)
    }

    /// Is there an input varnode overlapping the given range (`hasInputIntersection`)?
    pub fn has_input_intersection(&self, s: i32, loc: &Address, mgr: &AddrSpaceManager) -> bool {
        let Ok(iter) = self.begin_def_class_addr(DefClass::Input, loc) else {
            return false;
        };
        if let Some(id) = iter.id() {
            let vn = &self.varnodes[id];
            if vn.is_input() && vn.intersects_range(loc, s, mgr) {
                return true;
            }
        }
        if let Some(prev) = self.def_prev(iter) {
            if let Some(id) = prev.id() {
                let vn = &self.varnodes[id];
                if vn.is_input() && vn.intersects_range(loc, s, mgr) {
                    return true;
                }
            }
        }
        false
    }

    // ---- location index positions ---------------------------------------------------------------------

    fn lower_loc(&self, k: &LocKey) -> LocPos {
        LocPos(self.loc_tree.range(k..).next().map(|(&k, &id)| (k, id)))
    }

    fn upper_loc(&self, k: &LocKey) -> LocPos {
        LocPos(
            self.loc_tree
                .range((Bound::Excluded(k), Bound::Unbounded))
                .next()
                .map(|(&k, &id)| (k, id)),
        )
    }

    /// The first position of the location index (`beginLoc()`).
    pub fn begin_loc(&self) -> LocPos {
        LocPos(self.loc_tree.iter().next().map(|(&k, &id)| (k, id)))
    }

    /// The position of a varnode in the location index (the C++ `vn->lociter`). The varnode must
    /// be in the index, which every varnode of the bank is.
    pub fn loc_pos(&self, id: VarnodeId) -> LocPos {
        LocPos(Some((LocKey::of(&self.varnodes[id]), id)))
    }

    /// The position of a varnode in the definition index (the C++ `vn->defiter`). The varnode must
    /// be in the index, which every varnode of the bank is.
    pub fn def_pos(&self, id: VarnodeId) -> DefPos {
        DefPos(Some((DefKey::of(&self.varnodes[id]), id)))
    }

    /// The end of the location index (`endLoc()`).
    pub fn end_loc(&self) -> LocPos {
        LocPos::END
    }

    /// The position after `pos` (`++iter`); the end stays the end.
    pub fn loc_next(&self, pos: LocPos) -> LocPos {
        match pos.0 {
            Some((k, _)) => self.upper_loc(&k),
            None => LocPos::END,
        }
    }

    /// The position before `pos` (`--iter`), or `None` at the beginning. The end steps back to
    /// the last element.
    pub fn loc_prev(&self, pos: LocPos) -> Option<LocPos> {
        let r = match pos.0 {
            Some((k, _)) => self.loc_tree.range(..k).next_back(),
            None => self.loc_tree.iter().next_back(),
        };
        r.map(|(&k, &id)| LocPos(Some((k, id))))
    }

    /// Every varnode of the location index, in order.
    pub fn iter_loc(&self) -> impl DoubleEndedIterator<Item = VarnodeId> + '_ {
        self.loc_tree.values().copied()
    }

    /// The varnodes in `[from, to)` of the location index.
    pub fn loc_iter(&self, from: LocPos, to: LocPos) -> impl DoubleEndedIterator<Item = VarnodeId> + '_ {
        let range = match (from.0, to.0) {
            (None, _) => None,
            (Some((fk, _)), Some((tk, _))) => (fk < tk).then(|| self.loc_tree.range(fk..tk)),
            (Some((fk, _)), None) => Some(self.loc_tree.range(fk..)),
        };
        range.into_iter().flatten().map(|(_, &id)| id)
    }

    /// Start of the varnodes in `space` (`beginLoc(AddrSpace *)`).
    pub fn begin_loc_space(&self, space: SpaceId) -> LocPos {
        self.lower_loc(&LocKey::search(Address::new(space, 0), 0, DefClass::Input, SeqNum::minimal()))
    }

    /// End of the varnodes in `space` (`endLoc(AddrSpace *)`).
    pub fn end_loc_space(&self, space: SpaceId, mgr: &AddrSpaceManager) -> LocPos {
        let next = mgr.next_space_in_order(space);
        self.lower_loc(&LocKey::search(Address::new(next, 0), 0, DefClass::Input, SeqNum::minimal()))
    }

    /// Start of the varnodes starting at `addr` (`beginLoc(Address)`).
    pub fn begin_loc_addr(&self, addr: &Address) -> LocPos {
        self.lower_loc(&LocKey::search(*addr, 0, DefClass::Input, SeqNum::minimal()))
    }

    /// End of the varnodes starting at `addr` (`endLoc(Address)`).
    pub fn end_loc_addr(&self, addr: &Address, mgr: &AddrSpaceManager) -> LocPos {
        let next = if addr.offset == mgr.space(addr.space).highest() {
            Address::new(mgr.next_space_in_order(addr.space), 0)
        } else {
            addr.add(mgr, 1)
        };
        self.lower_loc(&LocKey::search(next, 0, DefClass::Input, SeqNum::minimal()))
    }

    /// Start of the varnodes of size `s` at `addr` (`beginLoc(int4, Address)`).
    pub fn begin_loc_size(&self, s: i32, addr: &Address) -> LocPos {
        self.lower_loc(&LocKey::search(*addr, s, DefClass::Input, SeqNum::minimal()))
    }

    /// End of the varnodes of size `s` at `addr` (`endLoc(int4, Address)`).
    pub fn end_loc_size(&self, s: i32, addr: &Address) -> LocPos {
        self.lower_loc(&LocKey::search(*addr, s + 1, DefClass::Input, SeqNum::minimal()))
    }

    /// Start of the varnodes of size `s` at `addr` in the given class: inputs, written or free
    /// (`beginLoc(int4, Address, uint4 fl)`).
    pub fn begin_loc_class(&self, s: i32, addr: &Address, class: DefClass) -> LocPos {
        match class {
            DefClass::Input => self.lower_loc(&LocKey::search(*addr, s, DefClass::Input, SeqNum::minimal())),
            DefClass::Written => {
                self.lower_loc(&LocKey::search(*addr, s, DefClass::Written, SeqNum::minimal()))
            }
            DefClass::Free => {
                self.upper_loc(&LocKey::search(*addr, s, DefClass::Written, SeqNum::maximal()))
            }
        }
    }

    /// End of the varnodes of size `s` at `addr` in the given class
    /// (`endLoc(int4, Address, uint4 fl)`).
    pub fn end_loc_class(&self, s: i32, addr: &Address, class: DefClass) -> LocPos {
        match class {
            DefClass::Written => {
                self.upper_loc(&LocKey::search(*addr, s, DefClass::Written, SeqNum::maximal()))
            }
            DefClass::Input => self.upper_loc(&LocKey::search(*addr, s, DefClass::Input, SeqNum::minimal())),
            DefClass::Free => self.lower_loc(&LocKey::search(*addr, s + 1, DefClass::Input, SeqNum::minimal())),
        }
    }

    /// Start of the varnodes of size `s` at `addr` defined by an op at `pc`, with time `uniq` if
    /// given (`beginLoc(int4, Address, Address pc, uintm uniq)`).
    pub fn begin_loc_def(&self, s: i32, addr: &Address, pc: &Address, uniq: Option<u32>) -> LocPos {
        let sq = SeqNum::new(*pc, uniq.unwrap_or(0));
        self.lower_loc(&LocKey::search(*addr, s, DefClass::Written, sq))
    }

    /// End of the varnodes of size `s` at `addr` defined by an op at `pc`, with time `uniq` if
    /// given (`endLoc(int4, Address, Address pc, uintm uniq)`).
    pub fn end_loc_def(&self, s: i32, addr: &Address, pc: &Address, uniq: Option<u32>) -> LocPos {
        let sq = SeqNum::new(*pc, uniq.unwrap_or(u32::MAX));
        self.upper_loc(&LocKey::search(*addr, s, DefClass::Written, sq))
    }

    /// Given the position of a varnode, find the maximal run of overlapping varnodes
    /// (`overlapLoc`).
    ///
    /// `bounds` receives pairs of positions, one pair per set of varnodes with the same size and
    /// starting address, plus a final position just after the whole overlapping set. Returns the
    /// union of the varnode flags across the run.
    pub fn overlap_loc(&self, start: LocPos, bounds: &mut Vec<LocPos>) -> u32 {
        let Some(first) = start.id() else {
            return 0;
        };
        let vn = &self.varnodes[first];
        let spc = vn.space();
        let off = vn.offset();
        let mut max_off = off.wrapping_add((vn.size() - 1) as u64);
        let mut flags = vn.flags();
        bounds.push(start);
        let mut iter = self.end_loc_class(vn.size(), &vn.addr(), DefClass::Written);
        bounds.push(iter);
        while let Some(id) = iter.id() {
            let vn = &self.varnodes[id];
            if vn.space() != spc || vn.offset() > max_off {
                break;
            }
            if vn.is_free() {
                iter = self.end_loc_class(vn.size(), &vn.addr(), DefClass::Free);
                continue;
            }
            let end_off = vn.offset().wrapping_add((vn.size() - 1) as u64);
            if end_off > max_off {
                max_off = end_off;
            }
            flags |= vn.flags();
            bounds.push(iter);
            iter = self.end_loc_class(vn.size(), &vn.addr(), DefClass::Written);
            bounds.push(iter);
        }
        bounds.push(iter);
        flags
    }

    // ---- definition index positions ----------------------------------------------------------------------

    fn lower_def(&self, k: &DefKey) -> DefPos {
        DefPos(self.def_tree.range(k..).next().map(|(&k, &id)| (k, id)))
    }

    fn upper_def(&self, k: &DefKey) -> DefPos {
        DefPos(
            self.def_tree
                .range((Bound::Excluded(k), Bound::Unbounded))
                .next()
                .map(|(&k, &id)| (k, id)),
        )
    }

    /// The first position of the definition index (`beginDef()`).
    pub fn begin_def(&self) -> DefPos {
        DefPos(self.def_tree.iter().next().map(|(&k, &id)| (k, id)))
    }

    /// The end of the definition index (`endDef()`).
    pub fn end_def(&self) -> DefPos {
        DefPos::END
    }

    /// The position after `pos` (`++iter`).
    pub fn def_next(&self, pos: DefPos) -> DefPos {
        match pos.0 {
            Some((k, _)) => self.upper_def(&k),
            None => DefPos::END,
        }
    }

    /// The position before `pos` (`--iter`), or `None` at the beginning. The end steps back to
    /// the last element.
    pub fn def_prev(&self, pos: DefPos) -> Option<DefPos> {
        let r = match pos.0 {
            Some((k, _)) => self.def_tree.range(..k).next_back(),
            None => self.def_tree.iter().next_back(),
        };
        r.map(|(&k, &id)| DefPos(Some((k, id))))
    }

    /// Every varnode of the definition index, in order.
    pub fn iter_def(&self) -> impl DoubleEndedIterator<Item = VarnodeId> + '_ {
        self.def_tree.values().copied()
    }

    /// The varnodes in `[from, to)` of the definition index.
    pub fn def_iter(&self, from: DefPos, to: DefPos) -> impl DoubleEndedIterator<Item = VarnodeId> + '_ {
        let range = match (from.0, to.0) {
            (None, _) => None,
            (Some((fk, _)), Some((tk, _))) => (fk < tk).then(|| self.def_tree.range(fk..tk)),
            (Some((fk, _)), None) => Some(self.def_tree.range(fk..)),
        };
        range.into_iter().flatten().map(|(_, &id)| id)
    }

    /// Start of the varnodes in the given class, in definition order (`beginDef(uint4 fl)`).
    pub fn begin_def_class(&self, class: DefClass) -> DefPos {
        match class {
            DefClass::Input => self.begin_def(),
            DefClass::Written => self.lower_def(&DefKey::search(
                DefClass::Written,
                SeqNum::minimal(),
                Address::minimal(),
                0,
            )),
            DefClass::Free => self.upper_def(&DefKey::search(
                DefClass::Written,
                SeqNum::maximal(),
                Address::maximal(),
                0,
            )),
        }
    }

    /// End of the varnodes in the given class, in definition order (`endDef(uint4 fl)`).
    pub fn end_def_class(&self, class: DefClass) -> DefPos {
        match class {
            DefClass::Input => self.lower_def(&DefKey::search(
                DefClass::Written,
                SeqNum::minimal(),
                Address::minimal(),
                0,
            )),
            DefClass::Written => self.upper_def(&DefKey::search(
                DefClass::Written,
                SeqNum::maximal(),
                Address::maximal(),
                0,
            )),
            DefClass::Free => DefPos::END,
        }
    }

    /// Start of the varnodes of the given class starting at `addr`, in definition order
    /// (`beginDef(uint4 fl, Address)`).
    ///
    /// # Errors
    /// `Written` is rejected: written varnodes are not contiguous by address in this index.
    pub fn begin_def_class_addr(&self, class: DefClass, addr: &Address) -> CoreResult<DefPos> {
        match class {
            DefClass::Written => Err(CoreError::low("Cannot get contiguous written AND addressed")),
            DefClass::Input => Ok(self.lower_def(&DefKey::search(DefClass::Input, SeqNum::minimal(), *addr, 0))),
            // A size 0 object shouldn't exist, so an upper bound bumps up to the first free of
            // `addr` with non-zero size
            DefClass::Free => Ok(self.upper_def(&DefKey::search(DefClass::Free, SeqNum::minimal(), *addr, 0))),
        }
    }

    /// End of the varnodes of the given class starting at `addr`, in definition order
    /// (`endDef(uint4 fl, Address)`).
    ///
    /// # Errors
    /// `Written` is rejected, as for [`begin_def_class_addr`](Self::begin_def_class_addr).
    pub fn end_def_class_addr(&self, class: DefClass, addr: &Address) -> CoreResult<DefPos> {
        match class {
            DefClass::Written => Err(CoreError::low("Cannot get contiguous written AND addressed")),
            DefClass::Input => {
                Ok(self.lower_def(&DefKey::search(DefClass::Input, SeqNum::minimal(), *addr, 1_000_000)))
            }
            DefClass::Free => {
                Ok(self.lower_def(&DefKey::search(DefClass::Free, SeqNum::minimal(), *addr, 1_000_000)))
            }
        }
    }

    // ---- integrity -----------------------------------------------------------------------------------

    /// Check that both indexes are consistent with the varnodes (`verifyIntegrity`).
    pub fn verify_integrity(&self) -> CoreResult<()> {
        if self.loc_tree.len() != self.def_tree.len() || self.loc_tree.len() != self.varnodes.len() {
            return Err(CoreError::low("Varbank index sizes differ"));
        }
        for (k, &id) in &self.loc_tree {
            let v = self.varnodes.get(id).ok_or_else(|| CoreError::low("Varbank loc has dead varnode"))?;
            if v.loc_key() != *k {
                return Err(CoreError::low("Varbank locdef integrity test failed"));
            }
            if self.def_tree.get(&v.def_key()) != Some(&id) {
                return Err(CoreError::low("Varbank loc missing in def"));
            }
        }
        for (k, &id) in &self.def_tree {
            let v = self.varnodes.get(id).ok_or_else(|| CoreError::low("Varbank def has dead varnode"))?;
            if v.def_key() != *k {
                return Err(CoreError::low("Varbank defloc integrity test failed"));
            }
            if self.loc_tree.get(&v.loc_key()) != Some(&id) {
                return Err(CoreError::low("Varbank def missing in loc"));
            }
        }
        Ok(())
    }
}
