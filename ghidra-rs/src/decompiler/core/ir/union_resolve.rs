//! Resolving which field of a union (or union-like structure) a varnode access means
//! (`unionresolve.hh/.cc`, and the cache half of `Funcdata`).
//!
//! A varnode whose data-type is a union, a pointer to a union, or part of a union can be accessed
//! in several ways; each read or write may mean a specific field or the whole union. The answers
//! are recorded per data-flow *edge* (an op and a slot) in a [`UnionResolutionCache`], which
//! `Funcdata` (task D13) owns as a plain field and which is reached through [`UnionContext`].
//!
//! | C++ | here |
//! |---|---|
//! | `ResolvedUnion` | [`ResolvedUnion`] |
//! | `ResolveEdge` | [`ResolveEdge`] |
//! | `Funcdata::unionMap` | [`UnionResolutionCache`] |
//! | `Funcdata::getUnionField` ... `inheritUnionFieldPtr` | provided methods of [`UnionContext`] |
//! | `ResolveCache` | [`ResolveCache`] |
//! | `ScoreUnionFields` | [`union_score`](super::union_score) |
//! | `TypeXxx::resolveInFlow` ... | [`union_flow`](super::union_flow) |
//!
//! See `docs/decompiler-shapes.md` (DY).

use std::collections::BTreeMap;

use crate::decompiler::core::address::Address;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::float_format::FloatFormat;
use crate::decompiler::core::types::{Metatype, TypeFactory, TypeId};
use crate::decompiler::core::typeop::TypeOpContext;
use crate::decompiler::opcodes::op_code::OpCode;

use super::ids::{OpId, VarnodeId};
use super::union_flow::find_resolve;

/// The base type a data-type resolves: the union or structure itself, with a pointer or a
/// partial union stripped (`baseType` of `ResolvedUnion`).
fn strip_to_base(types: &TypeFactory, unres: TypeId) -> TypeId {
    let dt = types.get(unres);
    match dt.metatype() {
        Metatype::Ptr => dt.as_pointer().map_or(unres, |p| p.ptrto),
        Metatype::PartialUnion => dt.as_partial_union().map_or(unres, |p| p.container),
        _ => unres,
    }
}

/// A data-type *resolved* from an associated union or structure (`ResolvedUnion`).
///
/// The `parent` (the data-type being resolved) is one of a union, a structure that is an effective
/// union (one field filling the whole structure), an array with a single element, a partial union,
/// or a pointer to one of these. The resolved data-type is either a specific field of the parent
/// (pointer to the field, if the parent is a pointer) or the parent itself.
/// A `field_num` of `-1` means the parent is the resolution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResolvedUnion {
    pub(crate) resolve: TypeId,
    pub(crate) base_type: TypeId,
    pub(crate) field_num: i32,
    pub(crate) lock: bool,
}

impl ResolvedUnion {
    /// A data-type that resolves to itself (`ResolvedUnion(Datatype *)`).
    pub fn new(types: &TypeFactory, unres: TypeId) -> ResolvedUnion {
        ResolvedUnion {
            resolve: unres,
            base_type: strip_to_base(types, unres),
            field_num: -1,
            lock: false,
        }
    }

    /// A resolution with a specific field number (`ResolvedUnion(Datatype *,int4,TypeFactory &)`);
    /// `fld_num` of `-1` resolves to `unres` itself.
    ///
    /// # Errors
    /// The field number is out of range for the data-type, or a failure creating the pointer or
    /// partial data-type.
    pub fn with_field(
        types: &mut TypeFactory,
        unres: TypeId,
        fld_num: i32,
    ) -> CoreResult<ResolvedUnion> {
        let bad = |what: &str| CoreError::low(format!("Union field {fld_num} does not exist in {what}"));
        let (meta, size) = {
            let dt = types.get(unres);
            (dt.metatype(), dt.size())
        };
        let (base_type, resolve);
        if meta == Metatype::PartialUnion {
            let partial = types.get(unres).as_partial_union().cloned().ok_or_else(|| bad("a partial union"))?;
            base_type = partial.container;
            if fld_num < 0 {
                resolve = types.stripped(unres).unwrap_or(unres);
            } else {
                let field = types
                    .get(partial.container)
                    .as_union()
                    .and_then(|u| u.fields.get(fld_num as usize))
                    .ok_or_else(|| bad("the union"))?
                    .ty;
                resolve = match types.get_exact_piece(field, partial.offset, size)? {
                    Some(t) => t,
                    None => types.stripped(unres).unwrap_or(unres),
                };
            }
        } else if meta == Metatype::Ptr {
            let pointer = types.get(unres).as_pointer().cloned().ok_or_else(|| bad("a pointer"))?;
            base_type = pointer.ptrto;
            if fld_num < 0 {
                resolve = unres;
            } else {
                let field = types.depend(pointer.ptrto, fld_num as usize).ok_or_else(|| bad("the pointed-to type"))?;
                resolve = types.get_type_pointer_strip_array(size, field, pointer.wordsize)?;
            }
        } else {
            base_type = unres;
            resolve = if fld_num < 0 {
                unres
            } else {
                types.depend(unres, fld_num as usize).ok_or_else(|| bad("the data-type"))?
            };
        }
        Ok(ResolvedUnion { resolve, base_type, field_num: fld_num, lock: false })
    }

    /// Copy with an updated resolved data-type (`ResolvedUnion(const ResolvedUnion &,Datatype *)`).
    pub fn with_resolve(op: &ResolvedUnion, res: TypeId) -> ResolvedUnion {
        ResolvedUnion { resolve: res, ..*op }
    }

    /// The resolved data-type (`getDatatype`).
    pub fn datatype(&self) -> TypeId {
        self.resolve
    }

    /// The union or structure being referenced (`getBase`).
    pub fn base(&self) -> TypeId {
        self.base_type
    }

    /// The index of the resolved field, or `-1` (`getFieldNum`).
    pub fn field_num(&self) -> i32 {
        self.field_num
    }

    /// Is the field resolution locked (`isLocked`)?
    pub fn is_locked(&self) -> bool {
        self.lock
    }

    /// Update a resolution with a new data-type (`update`); `true` if anything changed.
    ///
    /// A lock protects the field number, not the resolved data-type.
    pub fn update(&mut self, op: &ResolvedUnion) -> bool {
        if self.lock && self.field_num != op.field_num {
            return false;
        }
        if self.field_num == op.field_num && self.resolve == op.resolve {
            return false;
        }
        self.field_num = op.field_num;
        self.resolve = op.resolve;
        true
    }

    /// Update the resolution data-type without changing the field resolution (`setResolve`).
    pub fn set_resolve(&mut self, res: TypeId) {
        self.resolve = res;
    }

    /// Set whether this resolution is locked against overrides (`setLock`).
    pub fn set_lock(&mut self, val: bool) {
        self.lock = val;
    }
}

/// A data-flow edge to which a resolved data-type can be assigned (`ResolveEdge`).
///
/// The edge is associated with the specific data-type that needs resolving, typically a union or
/// a pointer to a union; different kinds of pointers to the same base union collapse onto one
/// edge. Ordered by data-type id, then the slot encoding, then the op time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ResolveEdge {
    type_id: u64,
    encoding: i32,
    op_time: u32,
}

impl ResolveEdge {
    /// The edge reading (`slot >= 0`) or writing (`slot == -1`) `unres` at the op with sequence
    /// time `op_time`.
    pub fn new(types: &TypeFactory, unres: TypeId, op_time: u32, slot: i32) -> ResolveEdge {
        let dt = types.get(unres);
        let mut encoding = slot;
        let type_id = match dt.metatype() {
            Metatype::Ptr => {
                encoding += 0x1000; // Encode the fact that a pointer is getting accessed
                dt.as_pointer().map_or(dt.id(), |p| types.get(p.ptrto).id()) // Strip pointer
            }
            Metatype::PartialUnion => {
                dt.as_partial_union().map_or(dt.id(), |p| types.get(p.container).id())
            }
            _ => dt.id(),
        };
        ResolveEdge { type_id, encoding, op_time }
    }

    /// An address based edge (`ResolveEdge(const Datatype *,const Address &,int4)`): the slot is
    /// not part of the key. The address offset is truncated to 32 bits as in C++ (`uintm`).
    pub fn new_addr(types: &TypeFactory, unres: TypeId, addr: &Address) -> ResolveEdge {
        let dt = types.get(unres);
        let type_id = match dt.metatype() {
            Metatype::Ptr => dt.as_pointer().map_or(dt.id(), |p| types.get(p.ptrto).id()),
            Metatype::PartialUnion => {
                dt.as_partial_union().map_or(dt.id(), |p| types.get(p.container).id())
            }
            _ => dt.id(),
        };
        ResolveEdge { type_id, encoding: 0x2000, op_time: addr.offset as u32 }
    }
}

/// What [`UnionResolutionCache::insert_or_update`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheOutcome {
    /// There was no resolution for the edge; the new one was stored.
    Inserted,
    /// An existing resolution was changed.
    Changed,
    /// An existing resolution was left as it was; `locked` says whether it is locked.
    Unchanged {
        /// Was the existing resolution locked?
        locked: bool,
    },
}

/// The union resolutions of one function, by data-flow edge (`Funcdata::unionMap`).
///
/// `Funcdata` owns one of these. The semantic operations of `Funcdata` on it
/// (`getUnionField`, `setUnionField`, ...) are provided methods of [`UnionContext`]; this struct
/// is the storage.
#[derive(Clone, Debug, Default)]
pub struct UnionResolutionCache {
    map: BTreeMap<ResolveEdge, ResolvedUnion>,
}

impl UnionResolutionCache {
    /// An empty cache.
    pub fn new() -> UnionResolutionCache {
        UnionResolutionCache::default()
    }

    /// Forget every resolution (`unionMap.clear()` in `Funcdata::clear`).
    pub fn clear(&mut self) {
        self.map.clear();
    }

    /// The number of cached resolutions.
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Is the cache empty?
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// The resolution stored for an edge.
    pub fn get(&self, edge: &ResolveEdge) -> Option<&ResolvedUnion> {
        self.map.get(edge)
    }

    /// Store `resolve` for `edge`, or update the existing resolution with
    /// [`ResolvedUnion::update`] (`map::emplace` followed by `update`).
    pub fn insert_or_update(&mut self, edge: ResolveEdge, resolve: ResolvedUnion) -> CacheOutcome {
        match self.map.entry(edge) {
            std::collections::btree_map::Entry::Vacant(v) => {
                v.insert(resolve);
                CacheOutcome::Inserted
            }
            std::collections::btree_map::Entry::Occupied(mut o) => {
                if o.get_mut().update(&resolve) {
                    CacheOutcome::Changed
                } else {
                    CacheOutcome::Unchanged { locked: o.get().is_locked() }
                }
            }
        }
    }

    /// Store `resolve` for `edge` unless a locked resolution exists; `false` in that case.
    pub fn replace_unless_locked(&mut self, edge: ResolveEdge, resolve: ResolvedUnion) -> bool {
        match self.map.entry(edge) {
            std::collections::btree_map::Entry::Vacant(v) => {
                v.insert(resolve);
                true
            }
            std::collections::btree_map::Entry::Occupied(mut o) => {
                if o.get().is_locked() {
                    return false;
                }
                o.insert(resolve);
                true
            }
        }
    }

    /// Change the resolved data-type of the resolution at `edge`, keeping the field; `false` if
    /// there is none.
    pub fn set_resolve(&mut self, edge: &ResolveEdge, res: TypeId) -> bool {
        match self.map.get_mut(edge) {
            Some(r) => {
                r.set_resolve(res);
                true
            }
            None => false,
        }
    }
}

/// What the union scoring reads of a function prototype (`FuncProto` / `FuncCallSpecs`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProtoFacts {
    /// Are the input data-types locked (`isInputLocked`)?
    pub input_locked: bool,
    /// Is the output data-type locked (`isOutputLocked`)?
    pub output_locked: bool,
    /// The data-type of each parameter in order (`getParam(i)->getType()`).
    pub param_types: Vec<TypeId>,
    /// The output data-type (`getOutputType`).
    pub output_type: Option<TypeId>,
}

/// What union resolution reads of, and writes to, the function it works on: the function's
/// [`TypeOpContext`] plus the union cache, the prototype facts the scoring consults, the float
/// formats and the varnode data-type update. `Funcdata` (task D13) implements it.
///
/// It is a generic bound, never a trait object: there is one real implementer. The `Funcdata`
/// methods of the union cache are provided by this trait.
pub trait UnionContext: TypeOpContext {
    /// The float format for encodings of `size` bytes (`Translate::getFloatFormat`).
    fn float_format(&self, size: i32) -> Option<&FloatFormat>;

    /// The function's union resolutions (`unionMap`).
    fn union_cache(&self) -> &UnionResolutionCache;

    /// The function's union resolutions, for update.
    fn union_cache_mut(&mut self) -> &mut UnionResolutionCache;

    /// The prototype of the call `op` (`Funcdata::getCallSpecs`); `None` if there are no call
    /// specifications.
    fn call_proto(&self, op: OpId) -> Option<ProtoFacts>;

    /// The prototype of the function itself (`Funcdata::getFuncProto`).
    fn function_proto(&self) -> ProtoFacts;

    /// `Varnode::updateType`: set the data-type of the varnode, notifying its high-level
    /// variable. `true` if the data-type changed.
    fn set_varnode_type(&mut self, vn: VarnodeId, ty: TypeId) -> bool;

    // ---- provided: Varnode::getTypeReadFacing / getTypeDefFacing --------------------------------

    /// `Varnode::getTypeReadFacing(op)`: the varnode's data-type as read by `op`, resolved from the
    /// cache if it needs resolution. This is what
    /// [`TypeOpContext::type_read_facing`] must return.
    ///
    /// # Errors
    /// `op` does not read `vn`.
    fn read_facing(&self, vn: VarnodeId, op: OpId) -> CoreResult<TypeId> {
        let ty = self.vbank()[vn].ty();
        if !self.types().get(ty).needs_resolution() {
            return Ok(ty);
        }
        let slot = self
            .obank()[op]
            .get_slot(vn)
            .ok_or_else(|| CoreError::low("Op does not read the varnode"))?;
        find_resolve(self, ty, op, slot as i32)
    }

    /// `Varnode::getTypeDefFacing()`: the varnode's data-type as written by its defining op.
    ///
    /// # Errors
    /// The varnode needs resolution but is not written.
    fn def_facing(&self, vn: VarnodeId) -> CoreResult<TypeId> {
        let v = &self.vbank()[vn];
        let ty = v.ty();
        if !self.types().get(ty).needs_resolution() {
            return Ok(ty);
        }
        let def = v.def().ok_or_else(|| CoreError::low("Varnode has no defining op"))?;
        find_resolve(self, ty, def, -1)
    }

    // ---- provided: the Funcdata methods over unionMap -------------------------------------------

    /// The resolution (union field) associated with an unresolved data-type and the given edge
    /// (`getUnionField`). `None` if there is none or the resolved data-type is not the same size
    /// as the given data-type.
    fn get_union_field(&self, unres: TypeId, op: OpId, slot: i32) -> Option<ResolvedUnion> {
        let edge = ResolveEdge::new(self.types(), unres, self.obank()[op].time(), slot);
        let res = *self.union_cache().get(&edge)?;
        // Check that the Varnode size matches the data-type
        if self.types().get(unres).size() == self.types().get(res.datatype()).size() {
            Some(res)
        } else {
            None
        }
    }

    /// Like [`get_union_field`](Self::get_union_field) but the size of the resolved data-type need
    /// not match (`getUnionResolution`).
    fn get_union_resolution(&self, unres: TypeId, op: OpId, slot: i32) -> Option<ResolvedUnion> {
        let edge = ResolveEdge::new(self.types(), unres, self.obank()[op].time(), slot);
        self.union_cache().get(&edge).copied()
    }

    /// Any resolution associated with an unresolved data-type and an address
    /// (`getAddressBasedUnionField`; the slot of the C++ signature is not part of the key).
    fn get_address_based_union_field(&self, unres: TypeId, addr: &Address) -> Option<ResolvedUnion> {
        let edge = ResolveEdge::new_addr(self.types(), unres, addr);
        self.union_cache().get(&edge).copied()
    }

    /// Associate a resolution with an unresolved data-type and the given edge
    /// (`setUnionField`). An earlier association is overwritten unless it was locked; the result
    /// is `true` except in the case of a locked association that the new resolution does not
    /// change. For a `MULTIEQUAL`, the resolution is copied to every other input slot holding the
    /// same varnode (data-type propagation does not happen between those).
    fn set_union_field(&mut self, unres: TypeId, op: OpId, slot: i32, resolve: ResolvedUnion) -> bool {
        let time = self.obank()[op].time();
        let edge = ResolveEdge::new(self.types(), unres, time, slot);
        match self.union_cache_mut().insert_or_update(edge, resolve) {
            CacheOutcome::Unchanged { locked } => return !locked,
            CacheOutcome::Inserted | CacheOutcome::Changed => {}
        }
        if slot >= 0 && self.obank()[op].code() == OpCode::CpuiMultiequal {
            let o = &self.obank()[op];
            let vn = o.input(slot as usize); // The varnode being directly set
            let dups: Vec<ResolveEdge> = (0..o.num_input())
                .filter(|&i| i != slot as usize && o.input(i) == vn)
                .map(|i| ResolveEdge::new(self.types(), unres, time, i as i32))
                .collect();
            for dup in dups {
                // An existing resolution is updated (its lock result is ignored)
                self.union_cache_mut().insert_or_update(dup, resolve);
            }
        }
        true
    }

    /// Associate a resolution with an unresolved data-type and an address
    /// (`setAddressBasedUnionField`); `false` if a locked association exists.
    fn set_address_based_union_field(
        &mut self,
        unres: TypeId,
        addr: &Address,
        resolve: ResolvedUnion,
    ) -> bool {
        let edge = ResolveEdge::new_addr(self.types(), unres, addr);
        self.union_cache_mut().replace_unless_locked(edge, resolve)
    }

    /// Update the resolution data-type for a given edge after further resolution of the cached
    /// data-type has happened (`updateUnionField`); `false` if there is no such association.
    fn update_union_field(&mut self, unres: TypeId, op: OpId, slot: i32, res_type: TypeId) -> bool {
        let edge = ResolveEdge::new(self.types(), unres, self.obank()[op].time(), slot);
        self.union_cache_mut().set_resolve(&edge, res_type)
    }

    /// Force a specific resolution (union field) for an unresolved data-type and the given edge
    /// (`forceFacingType`). A relative pointer is converted to a standard pointer first.
    ///
    /// # Errors
    /// A failure creating the data-types.
    fn force_facing_type(
        &mut self,
        unres: TypeId,
        field_num: i32,
        op: OpId,
        slot: i32,
    ) -> CoreResult<()> {
        let mut unres = unres;
        let (is_ptr, is_rel, size) = {
            let dt = self.types().get(unres);
            (dt.metatype() == Metatype::Ptr, dt.is_pointer_rel(), dt.size())
        };
        let mut base = unres;
        let mut wordsize = 0;
        if is_ptr {
            if let Some(p) = self.types().get(unres).as_pointer() {
                base = p.ptrto;
                wordsize = p.wordsize;
            }
        }
        if is_rel {
            // Don't associate a relative pointer with the resolution, but convert to a standard
            // pointer
            unres = self.types_mut().get_type_pointer(size, base, wordsize)?;
        }
        let resolve = ResolvedUnion::with_field(self.types_mut(), unres, field_num)?;
        self.set_union_field(unres, op, slot, resolve);
        Ok(())
    }

    /// Copy a read/write facing resolution for an unresolved data-type from one op to another
    /// (`inheritUnionField`). Returns the field number that was inherited, or `-1` if there was
    /// no resolution.
    fn inherit_union_field(
        &mut self,
        unres: TypeId,
        op: OpId,
        slot: i32,
        old_op: OpId,
        old_slot: i32,
    ) -> i32 {
        let slot = if slot < 0 && self.obank()[old_op].is_marker() { 0 } else { slot };
        let edge = ResolveEdge::new(self.types(), unres, self.obank()[old_op].time(), old_slot);
        let Some(found) = self.union_cache().get(&edge).copied() else {
            return -1;
        };
        self.set_union_field(unres, op, slot, found);
        found.field_num()
    }

    /// Create a resolution for an unresolved pointer data-type based on an earlier non-pointer
    /// resolution (`inheritUnionFieldPtr`). Returns the field number that was inherited, or `-1`.
    ///
    /// # Errors
    /// A failure creating the data-types, or `unres_ptr` is not a pointer.
    fn inherit_union_field_ptr(
        &mut self,
        unres_ptr: TypeId,
        op: OpId,
        slot: i32,
        old_op: OpId,
        old_slot: i32,
    ) -> CoreResult<i32> {
        let parent = self
            .types()
            .depend(unres_ptr, 0)
            .ok_or_else(|| CoreError::low("Expecting a pointer data-type"))?;
        let slot = if slot < 0 && self.obank()[old_op].is_marker() { 0 } else { slot };
        let edge = ResolveEdge::new(self.types(), parent, self.obank()[old_op].time(), old_slot);
        let Some(found) = self.union_cache().get(&edge).copied() else {
            return Ok(-1);
        };
        let ptrres = ResolvedUnion::with_field(self.types_mut(), unres_ptr, found.field_num())?;
        self.set_union_field(unres_ptr, op, slot, ptrres);
        Ok(found.field_num())
    }
}

/// One cached resolution of a [`ResolveCache`] (`ResolveCache::Record`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Record {
    /// The union or structure needing resolution (pointers and partials stripped).
    base_type: TypeId,
    /// Index of the specific resolution.
    field_num: i32,
    /// Context key.
    key: i32,
}

impl Record {
    fn matches(&self, k: i32, dt: TypeId) -> bool {
        self.key == k && self.base_type == dt
    }
}

/// A collection of specific union data-types and how they resolve in a given context
/// (`ResolveCache`).
///
/// Union resolutions are collected before a transform via [`add_resolution`](Self::add_resolution).
/// Afterwards varnodes can inherit the same resolutions via the `inherit_resolution` methods.
/// Resolutions for multiple contexts can be stored and retrieved by providing an id for the
/// context in the `key` parameter.
#[derive(Clone, Debug, Default)]
pub struct ResolveCache {
    resolve_list: Vec<Record>,
}

impl ResolveCache {
    /// An empty cache.
    pub fn new() -> ResolveCache {
        ResolveCache::default()
    }

    /// Add the resolution of `dt` along the edge (`op`, `slot`) to the cache, if the function has
    /// one (`addResolution`). Otherwise there is no change.
    pub fn add_resolution<C: UnionContext + ?Sized>(
        &mut self,
        cx: &C,
        key: i32,
        dt: TypeId,
        op: OpId,
        slot: i32,
    ) {
        if !cx.types().get(dt).needs_resolution() {
            return;
        }
        let Some(res) = cx.get_union_resolution(dt, op, slot) else {
            return;
        };
        self.resolve_list.push(Record { base_type: res.base(), field_num: res.field_num(), key });
    }

    /// The in-context resolution for the given data-type, or the data-type itself if it has none
    /// in this cache (`resolve`).
    ///
    /// # Errors
    /// The cached field number does not exist in `dt`.
    pub fn resolve(&self, types: &TypeFactory, key: i32, dt: TypeId) -> CoreResult<TypeId> {
        for rec in &self.resolve_list {
            if rec.matches(key, dt) {
                if rec.field_num < 0 {
                    return Ok(dt);
                }
                return types
                    .depend(dt, rec.field_num as usize)
                    .ok_or_else(|| CoreError::low("Cached union field does not exist"));
            }
        }
        Ok(dt)
    }

    /// Associate a cached resolution with a new varnode and its new read/write edge
    /// (`inheritResolution(key, dt, off, vn, op, slot)`).
    ///
    /// The data-type `dt` can either be the current data-type of the varnode or a parent
    /// data-type, with `off` the offset of the varnode within the parent.
    ///
    /// # Errors
    /// A failure creating the data-types.
    pub fn inherit_resolution<C: UnionContext + ?Sized>(
        &self,
        cx: &mut C,
        key: i32,
        dt: TypeId,
        off: i32,
        vn: VarnodeId,
        op: OpId,
        slot: i32,
    ) -> CoreResult<()> {
        if !cx.types().get(dt).needs_resolution() {
            return Ok(());
        }
        let parent = strip_to_base(cx.types(), dt);
        for rec in &self.resolve_list {
            if rec.matches(key, parent) {
                let size = cx.vbank()[vn].size();
                if let Some(piece) = cx.types_mut().get_exact_piece(dt, off, size)? {
                    let new_res = ResolvedUnion::with_field(cx.types_mut(), piece, rec.field_num)?;
                    cx.set_union_field(piece, op, slot, new_res);
                    cx.set_varnode_type(vn, piece);
                }
                return Ok(());
            }
        }
        Ok(())
    }

    /// Associate a cached resolution with a new varnode and its read/write edge, using the
    /// varnode's own data-type (`inheritResolution(key, vn, op, slot)`).
    ///
    /// # Errors
    /// A failure creating the data-types.
    pub fn inherit_resolution_vn<C: UnionContext + ?Sized>(
        &self,
        cx: &mut C,
        key: i32,
        vn: VarnodeId,
        op: OpId,
        slot: i32,
    ) -> CoreResult<()> {
        let ty = cx.vbank()[vn].ty();
        self.inherit_resolution(cx, key, ty, 0, vn, op, slot)
    }
}
