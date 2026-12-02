//! The union-resolution cache of a function: which field of a union (or of a structure used as
//! a union) each data-flow edge accesses (`ResolvedUnion` and `ResolveEdge` of
//! `unionresolve.hh`, and the `Funcdata` methods over the map).
//!
//! The *scoring* that fills the cache when nothing is known (`ScoreUnionFields`, task D19) is not
//! ported; the cache is filled by the callers that know (a `UnionFacetSymbol`, `forceFacingType`,
//! inheritance across a copied op).

use crate::decompiler::core::address::Address;
use crate::decompiler::core::database::{EntryId, SymbolKind};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::ir::{DynamicHash, OpId};
use crate::decompiler::core::types::{DatatypeKind, Metatype, TypeFactory, TypeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::{FuncEnvMut, Funcdata};

/// A data-type *resolved* from an associated union or structure (`ResolvedUnion`).
///
/// The parent is a union, a structure that is an effective union, or a pointer to one. The
/// resolution is a field of it, a pointer to a field (if the parent is a pointer), or the parent
/// itself (`field_num == -1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResolvedUnion {
    resolve: TypeId,
    base_type: TypeId,
    field_num: i32,
    lock: bool,
}

impl ResolvedUnion {
    /// A resolution of `unres_type` to itself (`ResolvedUnion(unresType)`).
    pub fn to_self(types: &TypeFactory, unres_type: TypeId) -> ResolvedUnion {
        let dt = types.get(unres_type);
        let mut base = unres_type;
        if dt.metatype() == Metatype::Ptr {
            if let Some(p) = dt.as_pointer() {
                base = p.ptrto;
            }
        } else if dt.metatype() == Metatype::PartialUnion {
            if let Some(p) = dt.as_partial_union() {
                base = p.container;
            }
        }
        ResolvedUnion { resolve: unres_type, base_type: base, field_num: -1, lock: false }
    }

    /// A resolution of `unres_type` to field `fld_num` (-1 for the parent itself), building the
    /// resolved data-type with the factory (`ResolvedUnion(unresType, fldNum, typegrp)`).
    ///
    /// # Errors
    /// The factory cannot build the field's data-type or the field does not exist.
    pub fn with_field(types: &mut TypeFactory, unres_type: TypeId, fld_num: i32) -> CoreResult<ResolvedUnion> {
        let meta = types.get(unres_type).metatype();
        let mut base = unres_type;
        let resolve;
        if meta == Metatype::PartialUnion {
            let (container, offset, size) = {
                let dt = types.get(unres_type);
                let p = dt.as_partial_union().ok_or_else(|| CoreError::low("Not a partial union"))?;
                (p.container, p.offset, dt.size())
            };
            base = container;
            if fld_num < 0 {
                resolve = types.stripped(unres_type).unwrap_or(unres_type);
            } else {
                let field_ty = types
                    .get(container)
                    .as_union()
                    .and_then(|u| u.fields.get(fld_num as usize))
                    .map(|f| f.ty)
                    .ok_or_else(|| CoreError::low("Union field does not exist"))?;
                resolve = match types.get_exact_piece(field_ty, offset, size)? {
                    Some(t) => t,
                    None => types.stripped(unres_type).unwrap_or(unres_type),
                };
            }
        } else if meta == Metatype::Ptr {
            let (ptrto, size, ws) = {
                let dt = types.get(unres_type);
                let p = dt.as_pointer().ok_or_else(|| CoreError::low("Not a pointer"))?;
                (p.ptrto, dt.size(), p.wordsize)
            };
            base = ptrto;
            if fld_num < 0 {
                resolve = unres_type;
            } else {
                let field = types
                    .depend(ptrto, fld_num as usize)
                    .ok_or_else(|| CoreError::low("Data-type has no such field"))?;
                resolve = types.get_type_pointer_strip_array(size, field, ws)?;
            }
        } else if fld_num < 0 {
            resolve = unres_type;
        } else {
            resolve = types
                .depend(unres_type, fld_num as usize)
                .ok_or_else(|| CoreError::low("Data-type has no such field"))?;
        }
        Ok(ResolvedUnion { resolve, base_type: base, field_num: fld_num, lock: false })
    }

    /// A copy of `op` with a different resolved data-type (`ResolvedUnion(op, res)`).
    pub fn with_resolve(op: &ResolvedUnion, res: TypeId) -> ResolvedUnion {
        ResolvedUnion { resolve: res, ..*op }
    }

    /// The resolved data-type (`getDatatype`).
    pub fn data_type(&self) -> TypeId {
        self.resolve
    }

    /// The union or structure being referenced (`getBase`).
    pub fn base(&self) -> TypeId {
        self.base_type
    }

    /// The index of the resolved field, or -1 (`getFieldNum`).
    pub fn field_num(&self) -> i32 {
        self.field_num
    }

    /// Is the field resolution locked (`isLocked`)?
    pub fn is_locked(&self) -> bool {
        self.lock
    }

    /// Update a resolution with a new one (`update`). A lock protects the field resolution, not
    /// the resolved data-type. Returns `true` if anything changed.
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

    /// Change the resolved data-type without changing the field (`setResolve`).
    pub fn set_resolve(&mut self, res: TypeId) {
        self.resolve = res;
    }

    /// Lock or unlock the resolution against overrides (`setLock`).
    pub fn set_lock(&mut self, val: bool) {
        self.lock = val;
    }
}

/// A data-flow edge to which a resolved data-type can be assigned (`ResolveEdge`): the parent
/// data-type (pointers and partials collapse to their union), the op (or an address) and the slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ResolveEdge {
    type_id: u64,
    op_time: u64,
    encoding: i32,
}

impl ResolveEdge {
    fn type_key(types: &TypeFactory, unres: TypeId) -> (u64, i32) {
        let dt = types.get(unres);
        match dt.kind() {
            DatatypeKind::Pointer(p) => (types.get(p.ptrto).id(), 0x1000), // Strip pointer, note pointer-ness
            DatatypeKind::PartialUnion(p) => (types.get(p.container).id(), 0),
            _ => (dt.id(), 0),
        }
    }

    /// The edge of op `op` at `slot` (>= 0 reading, -1 writing) for data-type `unres_type`
    /// (`ResolveEdge(unresType, op, slot)`); `op_time` is the op's `getTime`.
    pub fn of_op(types: &TypeFactory, unres_type: TypeId, op_time: u32, slot: i32) -> ResolveEdge {
        let (type_id, ptr) = Self::type_key(types, unres_type);
        ResolveEdge { type_id, op_time: u64::from(op_time), encoding: slot + ptr }
    }

    /// The address based edge (`ResolveEdge(unresType, addr, slot)`); every op at the address
    /// matches. The slot is not part of the key, as in C++.
    pub fn of_address(types: &TypeFactory, unres_type: TypeId, addr: &Address, _slot: i32) -> ResolveEdge {
        let (type_id, _) = Self::type_key(types, unres_type);
        ResolveEdge { type_id, op_time: addr.offset, encoding: 0x2000 }
    }
}

impl Funcdata {
    fn edge(&self, types: &TypeFactory, unres: TypeId, op: OpId, slot: i32) -> ResolveEdge {
        ResolveEdge::of_op(types, unres, self.graph.ir.obank[op].time(), slot)
    }

    /// The resolution recorded for the edge, if it is the same size as the data-type being
    /// resolved (`getUnionField`).
    pub fn union_field(&self, types: &TypeFactory, unres: TypeId, op: OpId, slot: i32) -> Option<&ResolvedUnion> {
        let res = self.union_map.get(&self.edge(types, unres, op, slot))?;
        (types.get(unres).size() == types.get(res.data_type()).size()).then_some(res)
    }

    /// The resolution recorded for the edge whatever its size (`getUnionResolution`).
    pub fn union_resolution(&self, types: &TypeFactory, unres: TypeId, op: OpId, slot: i32) -> Option<&ResolvedUnion> {
        self.union_map.get(&self.edge(types, unres, op, slot))
    }

    /// The resolution recorded for every op at an address (`getAddressBasedUnionField`).
    pub fn address_based_union_field(
        &self,
        types: &TypeFactory,
        unres: TypeId,
        addr: &Address,
        slot: i32,
    ) -> Option<&ResolvedUnion> {
        self.union_map.get(&ResolveEdge::of_address(types, unres, addr, slot))
    }

    /// Record a resolution for the edge (`setUnionField`). Returns `false` if a locked
    /// resolution of another field blocks it. A `MULTIEQUAL` slot also sets the other slots that
    /// read the same varnode.
    pub fn set_union_field(
        &mut self,
        types: &TypeFactory,
        unres: TypeId,
        op: OpId,
        slot: i32,
        resolve: &ResolvedUnion,
    ) -> bool {
        let edge = self.edge(types, unres, op, slot);
        match self.union_map.get_mut(&edge) {
            None => {
                self.union_map.insert(edge, *resolve);
            }
            Some(existing) => {
                if !existing.update(resolve) {
                    return !existing.is_locked();
                }
            }
        }
        let o = &self.graph.ir.obank[op];
        if o.code() == OpCode::CpuiMultiequal && slot >= 0 {
            let vn = o.input(slot as usize); // The Varnode being directly set
            for i in 0..o.num_input() {
                if i as i32 == slot || o.input(i) != vn {
                    continue; // Check that different input slot holds same Varnode
                }
                let dupedge = self.edge(types, unres, op, i as i32);
                match self.union_map.get_mut(&dupedge) {
                    None => {
                        self.union_map.insert(dupedge, *resolve);
                    }
                    Some(e) => {
                        e.update(resolve);
                    }
                }
            }
        }
        true
    }

    /// Record a resolution for every op at an address (`setAddressBasedUnionField`). Returns
    /// `false` if a locked resolution is in the way.
    pub fn set_address_based_union_field(
        &mut self,
        types: &TypeFactory,
        unres: TypeId,
        addr: &Address,
        slot: i32,
        resolve: &ResolvedUnion,
    ) -> bool {
        let edge = ResolveEdge::of_address(types, unres, addr, slot);
        match self.union_map.get_mut(&edge) {
            None => {
                self.union_map.insert(edge, *resolve);
            }
            Some(e) => {
                if e.is_locked() {
                    return false;
                }
                *e = *resolve;
            }
        }
        true
    }

    /// Change the resolved data-type of an existing edge without changing its field
    /// (`updateUnionField`). Returns `false` if the edge has no resolution.
    pub fn update_union_field(
        &mut self,
        types: &TypeFactory,
        unres: TypeId,
        op: OpId,
        slot: i32,
        res_type: TypeId,
    ) -> bool {
        let edge = self.edge(types, unres, op, slot);
        match self.union_map.get_mut(&edge) {
            Some(e) => {
                e.set_resolve(res_type);
                true
            }
            None => false,
        }
    }

    /// Force the field a data-type is accessed as at an edge (`forceFacingType`).
    ///
    /// # Errors
    /// The factory cannot build the resolved data-type.
    pub fn force_facing_type(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        unres_type: TypeId,
        field_num: i32,
        op: OpId,
        slot: i32,
    ) -> CoreResult<()> {
        let mut unres = unres_type;
        let mut base_type = unres;
        if env.types.get(base_type).metatype() == Metatype::Ptr {
            if let Some(p) = env.types.get(base_type).as_pointer() {
                base_type = p.ptrto;
            }
        }
        if env.types.get(unres).is_pointer_rel() {
            let (size, ws) = {
                let dt = env.types.get(unres);
                (dt.size(), dt.as_pointer().map_or(1, |p| p.wordsize))
            };
            unres = env.types.get_type_pointer(size, base_type, ws)?;
        }
        let resolve = ResolvedUnion::with_field(env.types, unres, field_num)?;
        self.set_union_field(env.types, unres, op, slot, &resolve);
        Ok(())
    }

    /// Copy the resolution of the old edge (`old_op`, `old_slot`) to a new edge
    /// (`inheritUnionField`). Returns the field number, or -1 if there was none.
    pub fn inherit_union_field(
        &mut self,
        types: &TypeFactory,
        unres: TypeId,
        op: OpId,
        slot: i32,
        old_op: OpId,
        old_slot: i32,
    ) -> i32 {
        let mut slot = slot;
        if slot < 0 && self.graph.ir.obank[old_op].is_marker() {
            slot = 0;
        }
        let Some(found) = self.union_map.get(&self.edge(types, unres, old_op, old_slot)).copied() else {
            return -1;
        };
        self.set_union_field(types, unres, op, slot, &found);
        found.field_num()
    }

    /// As [`inherit_union_field`](Self::inherit_union_field), for a pointer to a union: the old
    /// edge is looked up with the pointed-to data-type and the new resolution is the pointer to
    /// the same field (`inheritUnionFieldPtr`).
    ///
    /// # Errors
    /// The factory cannot build the resolved pointer.
    pub fn inherit_union_field_ptr(
        &mut self,
        types: &mut TypeFactory,
        unres_ptr: TypeId,
        op: OpId,
        slot: i32,
        old_op: OpId,
        old_slot: i32,
    ) -> CoreResult<i32> {
        let parent = types.depend(unres_ptr, 0).ok_or_else(|| CoreError::low("Pointer has no parent data-type"))?;
        let mut slot = slot;
        if slot < 0 && self.graph.ir.obank[old_op].is_marker() {
            slot = 0;
        }
        let Some(found) = self.union_map.get(&self.edge(types, parent, old_op, old_slot)).copied() else {
            return Ok(-1);
        };
        let ptrres = ResolvedUnion::with_field(types, unres_ptr, found.field_num())?;
        self.set_union_field(types, unres_ptr, op, slot, &ptrres);
        Ok(found.field_num())
    }

    /// Apply a union-facet symbol: force the field it names at the place its hash identifies
    /// (`applyUnionFacet`). Returns `true` if the cache changed.
    ///
    /// # Errors
    /// The symbol is not a union facet or a resolution cannot be built.
    pub(crate) fn apply_union_facet(&mut self, env: &mut FuncEnvMut<'_, '_>, entry: EntryId) -> CoreResult<bool> {
        let sym = env.db.symbol(env.db.entry(entry).symbol());
        let SymbolKind::UnionFacet { field_num, addr_based } = *sym.kind() else {
            return Err(CoreError::low("Symbol is not a union facet"));
        };
        let sym_type = sym.type_id();
        let (hash, use_addr) = (env.db.entry(entry).hash(), env.db.entry(entry).first_use_address());
        let slot = DynamicHash::get_slot_from_hash(hash);
        if addr_based {
            let mut resolve = ResolvedUnion::with_field(env.types, sym_type, field_num)?;
            resolve.set_lock(true);
            return Ok(self.set_address_based_union_field(env.types, sym_type, &use_addr, slot, &resolve));
        }
        let mut dhash = DynamicHash::new();
        let Some(op) = dhash.find_op(&self.graph.ir, env.arch.spaces(), &use_addr, hash) else {
            return Ok(false);
        };
        if let Some(res) = self.union_resolution(env.types, sym_type, op, slot) {
            if res.field_num() == field_num {
                return Ok(false);
            }
        }
        let vn = if slot < 0 { self.graph.ir.obank[op].output() } else { self.graph.ir.obank[op].input(slot as usize) }
            .ok_or_else(|| CoreError::low("Facing varnode does not exist"))?;
        let mut unres_type = sym_type;
        let dt = self.graph.ir.vbank[vn].ty();
        let d = env.types.get(dt);
        match d.metatype() {
            Metatype::Ptr => {
                if d.as_pointer().is_some_and(|p| p.ptrto == unres_type) {
                    unres_type = dt;
                }
            }
            Metatype::PartialStruct => {
                if d.as_partial_struct().is_some_and(|p| p.container == unres_type) {
                    unres_type = dt;
                }
            }
            Metatype::PartialUnion => {
                if d.as_partial_union().is_some_and(|p| p.container == unres_type) {
                    unres_type = dt;
                }
            }
            _ => {}
        }
        let mut resolve = ResolvedUnion::with_field(env.types, unres_type, field_num)?;
        resolve.set_lock(true);
        self.set_union_field(env.types, unres_type, op, slot, &resolve);
        Ok(true)
    }

    /// The data-type `ty` takes at the edge (`op`, `slot`) given the cached resolutions
    /// (`Datatype::findResolve` of the data-types that resolve): the cached resolution if there is
    /// one, otherwise the default the data-type uses when scoring has not run. Types that do not
    /// need resolution resolve to themselves.
    pub fn find_resolve(&self, types: &TypeFactory, ty: TypeId, op: OpId, slot: i32) -> TypeId {
        let dt = types.get(ty);
        match dt.kind() {
            DatatypeKind::Pointer(p) => {
                if types.get(p.ptrto).metatype() == Metatype::Union {
                    if let Some(res) = self.union_field(types, ty, op, slot) {
                        return res.data_type();
                    }
                }
                ty
            }
            DatatypeKind::Array(a) => {
                self.union_field(types, ty, op, slot).map_or(a.arrayof, ResolvedUnion::data_type)
            }
            DatatypeKind::Struct(s) => match self.union_field(types, ty, op, slot) {
                Some(res) => res.data_type(),
                // If not calculated before, assume referring to field
                None => s.fields.first().map_or(ty, |f| f.ty),
            },
            DatatypeKind::Union(_) => self.union_field(types, ty, op, slot).map_or(ty, ResolvedUnion::data_type),
            DatatypeKind::PartialUnion(p) => {
                self.union_field(types, ty, op, slot).map_or(p.stripped, ResolvedUnion::data_type)
            }
            _ => ty,
        }
    }
}
