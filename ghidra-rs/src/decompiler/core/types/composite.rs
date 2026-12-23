//! Composite data-types: structures, unions, the partial data-types, and relative pointers
//! (the `TypeStruct`, `TypeUnion`, `TypePartial*` and `TypePointerRel` halves of `type.cc`),
//! together with the factory operations that create them and walk through them.
//!
//! The data lives in the [`DatatypeKind`] variants (see [`super::datatype`]); everything here
//! that has to look *through* a component is a method on [`TypeFactory`], because a component is
//! a [`TypeId`].
//!
//! Operations of `type.cc` that need the p-code IR (`resolveInFlow`, `findResolve`,
//! `resolveTruncation`, `TypeStruct::scoreSingleComponent`, and the union branch of
//! `findTruncation`) are not here: they read and write the `Funcdata`'s union-resolution cache
//! and belong to the tasks that port `Funcdata` (D13/D14). The IR-independent pieces they use
//! ([`TypeFactory::find_compatible_resolve`], [`TypeFactory::union_truncation_in_field`]) are.

use crate::decompiler::core::address::{calc_mask, sign_extend, BitRange};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::space::AddrSpace;

use super::datatype::{
    calc_align_size, hash_name, type_flags as fl, Datatype, DatatypeKind, PartialEnumData,
    PartialStructData, PartialUnionData, StructData, TypeBitField, TypeField, TypeId, UnionData,
};
use super::enumtype::Representation;
use super::factory::TypeFactory;
use super::metatype::{Metatype, SubMetatype};

/// A bitfield description, along with its immediate container, and the offset of that container
/// within a root container, all in one record (`BitFieldTriple`).
///
/// The bitfield is identified by its container structure and index; read it with
/// [`TypeFactory::bit_field`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BitFieldTriple {
    /// Immediate container of the bitfield (a structure).
    pub container: TypeId,
    /// Index of the bitfield in the container's bitfield list.
    pub index: usize,
    /// Byte offset of the immediate container within the root container.
    pub offset: i32,
}

/// Round `offset` up to a multiple of `align` (a power of two, given as `align - 1` already
/// subtracted by the caller of the C++ idiom): `offset - (offset & mask) + (mask + 1)`.
fn align_up(offset: i32, align: i32) -> i32 {
    let mask = align - 1;
    if mask > 0 && (offset & mask) != 0 {
        offset - (offset & mask) + (mask + 1)
    } else {
        offset
    }
}

impl BitFieldTriple {
    /// The comparator putting bitfields in byte order, least to most significant
    /// (`BitFieldTriple::compare`): `true` if `op1` is ordered before `op2`.
    pub fn less(types: &TypeFactory, op1: &BitFieldTriple, op2: &BitFieldTriple) -> bool {
        let b1 = types.bit_field(op1);
        let b2 = types.bit_field(op2);
        let is_big_endian = b1.bits.is_big_endian;
        let byte_off1 = op1.offset + b1.bits.byte_offset;
        let byte_off2 = op2.offset + b2.bits.byte_offset;
        if byte_off1 != byte_off2 {
            if is_big_endian {
                // Return least significant container
                return byte_off1 > byte_off2; // Bigger byte offset is less significant
            }
            return byte_off1 < byte_off2; // Smaller byte offset is less significant
        }
        let (lsb1, lsb2) = (b1.bits.least_sig_bit, b2.bits.least_sig_bit);
        if lsb1 != lsb2 {
            return lsb1 < lsb2;
        }
        false // fields start at the same bit
    }
}

impl TypeFactory {
    // ---- structure lookups ---------------------------------------------------------------

    /// Find the proper subfield given an offset (`TypeStruct::getFieldIter`): the index of the
    /// field containing `off`, or `None` if the offset is not inside a field.
    pub(super) fn struct_field_index(&self, fields: &[TypeField], off: i32) -> Option<usize> {
        let mut min: i32 = 0;
        let mut max: i32 = fields.len() as i32 - 1;
        while min <= max {
            let mid = (min + max) / 2;
            let curfield = &fields[mid as usize];
            if curfield.offset > off {
                max = mid - 1;
            } else {
                // curfield.offset <= off
                if curfield.offset.wrapping_add(self.get(curfield.ty).size()) > off {
                    return Some(mid as usize);
                }
                min = mid + 1;
            }
        }
        None
    }

    /// The index of the last field starting before or at the given offset
    /// (`TypeStruct::getLowerBoundField`), or -1 if there is none. The field returned may or may
    /// not contain the offset.
    pub(super) fn struct_lower_bound_field(&self, fields: &[TypeField], off: i32) -> i32 {
        if fields.is_empty() {
            return -1;
        }
        let mut min: i32 = 0;
        let mut max: i32 = fields.len() as i32 - 1;
        while min < max {
            let mid = (min + max + 1) / 2;
            if fields[mid as usize].offset > off {
                max = mid - 1;
            } else {
                // curfield.offset <= off
                min = mid;
            }
        }
        if min == max && fields[min as usize].offset <= off {
            return min;
        }
        -1
    }

    /// The index into the field list of the field of structure `id` containing the byte at
    /// `off` (`getFieldIter`), or `None`.
    pub fn struct_field_at(&self, id: TypeId, off: i32) -> Option<usize> {
        let s = self.get(id).as_struct()?;
        self.struct_field_index(&s.fields, off)
    }

    /// The index of the last field of structure `id` before or at `off` (`getLowerBoundField`),
    /// or `None` if there is no such field.
    pub fn struct_lower_bound_field_at(&self, id: TypeId, off: i32) -> Option<usize> {
        let s = self.get(id).as_struct()?;
        usize::try_from(self.struct_lower_bound_field(&s.fields, off)).ok()
    }

    /// Find an immediate subfield of a data-type (`findTruncation`): given a byte range within
    /// `id`, the index of the field containing it and the renormalised offset. `None` if the range
    /// is not contained in one field (or the data-type has no fields).
    ///
    /// # Errors
    /// For a union or partial union the field depends on the p-code op extracting or writing the
    /// value, which needs the function's union-resolution cache (task D13/D14); see
    /// [`TypeFactory::union_truncation_in_field`] for the part that does not.
    pub fn find_truncation(
        &self,
        id: TypeId,
        off: i64,
        sz: i32,
    ) -> CoreResult<Option<(usize, i64)>> {
        let dt = self.get(id);
        match &dt.kind {
            DatatypeKind::Struct(s) => {
                // `getFieldIter` takes an `int4`
                let Some(i) = self.struct_field_index(&s.fields, off as i32) else {
                    return Ok(None);
                };
                let curfield = &s.fields[i];
                let noff = off as i32 - curfield.offset;
                if noff.wrapping_add(sz) > self.get(curfield.ty).size() {
                    return Ok(None); // Requested piece spans more than one field
                }
                Ok(Some((i, noff as i64)))
            }
            DatatypeKind::Union(_) | DatatypeKind::PartialUnion(_) => Err(CoreError::low(
                "Truncation of a union depends on the function's union resolution",
            )),
            _ => Ok(None),
        }
    }

    /// The part of `TypeUnion::findTruncation` that follows the lookup of a cached resolution:
    /// given that the p-code op resolves to field `field_num` of union `union_id`, the remaining
    /// offset into that field for a truncation of `sz` bytes at `offset`, or `None` if the
    /// truncation spans more than one field.
    pub fn union_truncation_in_field(
        &self,
        union_id: TypeId,
        field_num: usize,
        offset: i64,
        sz: i32,
    ) -> Option<i64> {
        let field = self.get(union_id).as_union()?.fields.get(field_num)?;
        let newoff = offset - field.offset as i64;
        if newoff + sz as i64 > self.get(field.ty).size() as i64 {
            return None; // Truncation spans more than one field
        }
        Some(newoff)
    }

    /// The bitfield a [`BitFieldTriple`] refers to.
    ///
    /// # Panics
    /// If the triple does not refer to a bitfield of a live structure.
    pub fn bit_field(&self, t: &BitFieldTriple) -> &TypeBitField {
        &self.get(t.container).as_struct().expect("a BitFieldTriple names a structure").bitfields
            [t.index]
    }

    /// The bitfield of structure `id` matching the given bit range exactly
    /// (`TypeStruct::findMatchingBitField`).
    pub fn find_matching_bit_field(&self, id: TypeId, range: &BitRange) -> Option<&TypeBitField> {
        let s = self.get(id).as_struct()?;
        let bitfield = &s.bitfields;
        let mut min: i32 = 0;
        let mut max: i32 = bitfield.len() as i32 - 1;
        while min <= max {
            let mid = (min + max) / 2;
            let curfield = &bitfield[mid as usize];
            let code = range.overlap_test(&curfield.bits);
            if code == 0 {
                return Some(curfield);
            }
            if code == -1 {
                max = mid - 1;
            } else if code == 1 {
                min = mid + 1;
            } else {
                break; // Partial overlap
            }
        }
        None
    }

    /// Collect bitfield records of structure `id` (and of structures nested in it) that overlap a
    /// byte range (`TypeStruct::collectBitFields`), appending them to `res`. The bitfields passed
    /// back may not be in order.
    ///
    /// `base_offset` is the byte offset of the structure in the root structure; `offset` and `sz`
    /// give the byte range relative to this structure.
    pub fn collect_bit_fields(
        &self,
        id: TypeId,
        base_offset: i32,
        res: &mut Vec<BitFieldTriple>,
        offset: i32,
        sz: i32,
    ) {
        let Some(s) = self.get(id).as_struct() else { return };
        let first = s.bitfields.partition_point(|b| {
            !(offset < b.bits.byte_offset.wrapping_add(b.bits.byte_size))
        });
        if first < s.bitfields.len() {
            let range = BitRange::from_bytes(offset, sz, s.bitfields[first].bits.is_big_endian);
            for (index, cur) in s.bitfields.iter().enumerate().skip(first) {
                let code = cur.bits.overlap_test(&range);
                if code == 1 {
                    break;
                }
                if code == -1 {
                    continue;
                }
                res.push(BitFieldTriple { container: id, index, offset: base_offset });
            }
        }
        let fpos = s
            .fields
            .partition_point(|f| !(offset < f.offset.wrapping_add(self.get(f.ty).size())));
        for cur in &s.fields[fpos..] {
            if cur.offset >= offset.wrapping_add(sz) {
                break;
            }
            let fty = self.get(cur.ty);
            if fty.metatype() != Metatype::Struct || !fty.has_bitfields() {
                continue;
            }
            // Recurse into nested structure
            self.collect_bit_fields(cur.ty, base_offset + cur.offset, res, offset - cur.offset, sz);
        }
    }

    /// Does structure `id` have one or more bitfields in the given byte range
    /// (`TypeStruct::hasBitFieldsInRange`)?
    pub fn has_bit_fields_in_range(&self, id: TypeId, offset: i32, sz: i32) -> bool {
        let Some(s) = self.get(id).as_struct() else { return false };
        let first = s.bitfields.partition_point(|b| {
            !(offset < b.bits.byte_offset.wrapping_add(b.bits.byte_size))
        });
        if first < s.bitfields.len() {
            let range = BitRange::from_bytes(offset, sz, s.bitfields[first].bits.is_big_endian);
            for cur in &s.bitfields[first..] {
                let code = cur.bits.overlap_test(&range);
                if code == 1 {
                    break;
                }
                if code == -1 {
                    continue;
                }
                return true;
            }
        }
        let fpos = s
            .fields
            .partition_point(|f| !(offset < f.offset.wrapping_add(self.get(f.ty).size())));
        for cur in &s.fields[fpos..] {
            if cur.offset >= offset.wrapping_add(sz) {
                break;
            }
            let fty = self.get(cur.ty);
            if fty.metatype() != Metatype::Struct || !fty.has_bitfields() {
                continue;
            }
            // Recurse into nested structure
            if self.has_bit_fields_in_range(cur.ty, offset - cur.offset, sz) {
                return true;
            }
        }
        false
    }

    // ---- creation ------------------------------------------------------------------------

    /// Create an (empty, incomplete) structure (`getTypeStruct`). Its fields must be added later
    /// with [`TypeFactory::set_fields_struct`] or [`TypeFactory::assign_raw_struct_fields`].
    pub fn get_type_struct(&mut self, n: &str) -> CoreResult<TypeId> {
        self.get_type_struct_with_id(n, hash_name(n))
    }

    /// As [`TypeFactory::get_type_struct`] with the id of the type given: a program's structures of one
    /// name in different categories are different types of the decompiler, which tells them apart by id
    /// (`PcodeDataTypeManager.getDataTypeId`).
    pub fn get_type_struct_with_id(&mut self, n: &str, id: u64) -> CoreResult<TypeId> {
        let mut tmp = Datatype::new_struct();
        tmp.name = n.to_string();
        tmp.display_name = n.to_string();
        tmp.id = id;
        self.find_add(tmp)
    }

    /// Create an (empty, incomplete) union (`getTypeUnion`). Its fields must be added later with
    /// [`TypeFactory::set_fields_union`] or [`TypeFactory::assign_raw_union_fields`].
    pub fn get_type_union(&mut self, n: &str) -> CoreResult<TypeId> {
        self.get_type_union_with_id(n, hash_name(n))
    }

    /// As [`TypeFactory::get_type_union`] with the id of the type given (see
    /// [`TypeFactory::get_type_struct_with_id`]).
    pub fn get_type_union_with_id(&mut self, n: &str, id: u64) -> CoreResult<TypeId> {
        let mut tmp = Datatype::new_union();
        tmp.name = n.to_string();
        tmp.display_name = n.to_string();
        tmp.id = id;
        self.find_add(tmp)
    }

    /// Create a data-type representing storage of part of an *array* or *structure*
    /// (`getTypePartialStruct`): `off` is the offset in bytes within `contain` where it starts
    /// and `sz` its size. A partial of a partial structure is rebased onto the original.
    ///
    /// # Errors
    /// Failing to build the `undefined` stand-in of size `sz`.
    pub fn get_type_partial_struct(
        &mut self,
        contain: TypeId,
        off: i32,
        sz: i32,
    ) -> CoreResult<TypeId> {
        let strip = self.get_base(sz, Metatype::Unknown)?;
        let (mut contain, mut off) = (contain, off);
        if let Some(partial) = self.get(contain).as_partial_struct() {
            off += partial.offset;
            contain = partial.container;
        }
        let container = self.get(contain);
        let mut tps = Datatype::raw(
            sz,
            1,
            Metatype::PartialStruct,
            DatatypeKind::PartialStruct(PartialStructData {
                stripped: strip,
                container: contain,
                offset: off,
            }),
        )?;
        tps.flags |= container.inherit_for_partial();
        tps.flags |= fl::HAS_STRIPPED;
        if container.has_bitfields() && self.has_bit_fields_in_range(contain, off, sz) {
            tps.flags |= fl::HAS_BITFIELDS;
        }
        self.find_add(tps)
    }

    /// Create a data-type representing storage of part of a *union* (`getTypePartialUnion`).
    ///
    /// # Errors
    /// `contain` is not a union.
    pub fn get_type_partial_union(
        &mut self,
        contain: TypeId,
        off: i32,
        sz: i32,
    ) -> CoreResult<TypeId> {
        if self.get(contain).as_union().is_none() {
            return Err(CoreError::low("Parent of partial union is not a union"));
        }
        let strip = self.get_base(sz, Metatype::Unknown)?;
        let mut tpu = Datatype::raw(
            sz,
            1,
            Metatype::PartialUnion,
            DatatypeKind::PartialUnion(PartialUnionData {
                stripped: strip,
                container: contain,
                offset: off,
            }),
        )?;
        tpu.flags |= self.get(contain).inherit_for_partial();
        tpu.flags |= fl::NEEDS_RESOLUTION | fl::HAS_STRIPPED;
        self.find_add(tpu)
    }

    /// Create a data-type representing storage of part of an *enumeration*
    /// (`getTypePartialEnum`).
    ///
    /// # Errors
    /// `contain` is not an enumeration.
    pub fn get_type_partial_enum(
        &mut self,
        contain: TypeId,
        off: i32,
        sz: i32,
    ) -> CoreResult<TypeId> {
        if self.get(contain).as_enum().is_none() {
            return Err(CoreError::low("Parent of partial enumeration is not an enumeration"));
        }
        let strip = self.get_base(sz, Metatype::Unknown)?;
        // `TypeEnum(sz, TYPE_PARTIALENUM)`: the sub-metatype is that of the partial enumeration
        // but the metatype becomes an unsigned integer
        let mut tpe = Datatype::raw(
            sz,
            -1,
            Metatype::PartialEnum,
            DatatypeKind::PartialEnum(PartialEnumData {
                stripped: strip,
                parent: contain,
                offset: off,
            }),
        )?;
        tpe.flags |= fl::ENUMTYPE;
        tpe.metatype = Metatype::Uint;
        tpe.flags |= self.get(contain).inherit_for_partial();
        tpe.flags |= fl::HAS_STRIPPED;
        self.find_add(tpe)
    }

    /// Mark a relative pointer as ephemeral, to be replaced in the final output
    /// (`TypePointerRel::markEphemeral`): the stripped plain pointer with the same `ptrto` is
    /// cached and replaces it for formal declarations.
    pub(super) fn mark_ephemeral(&mut self, tp: &mut Datatype) -> CoreResult<()> {
        let (size, ptrto, wordsize) = {
            let p = tp.as_pointer().ok_or_else(|| CoreError::low("Not a relative pointer"))?;
            (tp.size, p.ptrto, p.wordsize)
        };
        let stripped = self.get_type_pointer(size, ptrto, wordsize)?;
        if let DatatypeKind::PointerRel(r) = &mut tp.kind {
            r.stripped = Some(stripped);
        }
        tp.flags |= fl::HAS_STRIPPED;
        // An ephemeral relative pointer that points to something unknown propagates slightly
        // differently than a formal relative pointer
        if self.get(ptrto).metatype() == Metatype::Unknown {
            tp.submeta = SubMetatype::PtrRelUnknown;
        }
        Ok(())
    }

    /// Find or create a pointer data-type that points at a known offset relative to a containing
    /// data-type (`getTypePointerRel(parentPtr,ptrTo,off)`). The result is unnamed and
    /// ephemeral. `parent_ptr` is a model pointer pointing to the containing data-type, `ptr_to`
    /// the data-type being pointed to directly, `off` the offset of the pointed-to data-type
    /// relative to the container.
    ///
    /// # Errors
    /// `parent_ptr` is not a pointer.
    pub fn get_type_pointer_rel(
        &mut self,
        parent_ptr: TypeId,
        ptr_to: TypeId,
        off: i32,
    ) -> CoreResult<TypeId> {
        let pp = self.get(parent_ptr);
        let Some(pdata) = pp.as_pointer() else {
            return Err(CoreError::low("Parent of a relative pointer is not a pointer"));
        };
        let (size, wordsize, parent) = (pp.size, pdata.wordsize, pdata.ptrto);
        let mut tp =
            Datatype::new_pointer_rel(size, ptr_to, self.get(ptr_to), wordsize, parent, off)?;
        self.mark_ephemeral(&mut tp)?; // Mark as ephemeral
        self.find_add(tp)
    }

    /// Build a named pointer offset into a larger container (`getTypePointerRel(sz,parent,
    /// ptrTo,ws,off,nm)`). The result is not ephemeral and displays as a formal data-type.
    pub fn get_type_pointer_rel_named(
        &mut self,
        sz: i32,
        parent: TypeId,
        ptr_to: TypeId,
        ws: u32,
        off: i32,
        nm: &str,
    ) -> CoreResult<TypeId> {
        let mut tp = Datatype::new_pointer_rel(sz, ptr_to, self.get(ptr_to), ws, parent, off)?;
        tp.name = nm.to_string();
        tp.display_name = nm.to_string();
        tp.id = hash_name(nm);
        self.find_add(tp)
    }

    /// Given a containing data-type and offset, find the "pointed to" data-type suitable for a
    /// relative pointer (`TypePointerRel::getPtrToFromParent`): the biggest contained data-type
    /// that starts at the exact offset. If the offset is not positive or no data-type starts
    /// exactly there, an `xunknown1` data-type is returned.
    pub fn get_ptr_to_from_parent(&mut self, base: TypeId, off: i32) -> CoreResult<TypeId> {
        if off > 0 {
            let mut base = Some(base);
            let mut curoff = off as i64;
            loop {
                match self.get_sub_type(base.expect("loop invariant"), curoff)? {
                    Some((sub, newoff)) => {
                        base = Some(sub);
                        curoff = newoff;
                    }
                    None => {
                        base = None;
                    }
                }
                if curoff == 0 || base.is_none() {
                    break;
                }
            }
            match base {
                Some(b) => Ok(b),
                None => self.get_base(1, Metatype::Unknown),
            }
        } else {
            self.get_base(1, Metatype::Unknown)
        }
    }

    // ---- setting fields ------------------------------------------------------------------

    /// Establish the fields of an incomplete structure and mark it complete
    /// (`setFields(fd,bit,ot,newSize,newAlign,flags)`): the size and alignment are fixed by the
    /// caller. Of `flags` only `opaque_string`, `variable_length`, `type_incomplete` and
    /// `has_bitfields` are transferred.
    ///
    /// # Errors
    /// `id` is not an incomplete structure; a non-positive alignment.
    pub fn set_fields_struct(
        &mut self,
        fd: Vec<TypeField>,
        bit: Vec<TypeBitField>,
        id: TypeId,
        new_size: i32,
        new_align: i32,
        flags: u32,
    ) -> CoreResult<()> {
        {
            let dt = self.get(id);
            if dt.as_struct().is_none() {
                return Err(CoreError::low("Not a structure data-type"));
            }
            if !dt.is_incomplete() {
                return Err(CoreError::low("Can only set fields on an incomplete structure"));
            }
        }
        if new_align < 1 {
            return Err(CoreError::low("Bad structure alignment"));
        }
        let single_fill = fd.len() == 1 && self.get(fd[0].ty).size() == new_size;
        self.tree_remove(id);
        {
            let dt = self.get_mut(id);
            dt.kind = DatatypeKind::Struct(StructData { fields: fd, bitfields: bit });
            dt.size = new_size;
            dt.alignment = new_align;
            if single_fill {
                // A single field that fills the whole structure needs special attention
                dt.flags |= fl::NEEDS_RESOLUTION;
            }
            dt.align_size = calc_align_size(new_size, new_align);
            dt.flags &= !fl::TYPE_INCOMPLETE;
            dt.flags |= flags
                & (fl::OPAQUE_STRING
                    | fl::VARIABLE_LENGTH
                    | fl::TYPE_INCOMPLETE
                    | fl::HAS_BITFIELDS);
        }
        let _ = self.tree_insert(id);
        self.recalc_pointer_submeta(id, SubMetatype::Ptr)?;
        self.recalc_pointer_submeta(id, SubMetatype::PtrStruct)?;
        Ok(())
    }

    /// Establish the fields of an incomplete union and mark it complete
    /// (`setFields(fd,ot,newSize,newAlign,flags)`). Of `flags` only `variable_length` and
    /// `type_incomplete` are transferred.
    ///
    /// # Errors
    /// `id` is not an incomplete union; a non-positive alignment.
    pub fn set_fields_union(
        &mut self,
        fd: Vec<TypeField>,
        id: TypeId,
        new_size: i32,
        new_align: i32,
        flags: u32,
    ) -> CoreResult<()> {
        {
            let dt = self.get(id);
            if dt.as_union().is_none() {
                return Err(CoreError::low("Not a union data-type"));
            }
            if !dt.is_incomplete() {
                return Err(CoreError::low("Can only set fields on an incomplete union"));
            }
        }
        if new_align < 1 {
            return Err(CoreError::low("Bad union alignment"));
        }
        self.tree_remove(id);
        {
            let dt = self.get_mut(id);
            dt.kind = DatatypeKind::Union(UnionData { fields: fd });
            dt.size = new_size;
            dt.alignment = new_align;
            dt.align_size = calc_align_size(new_size, new_align);
            dt.flags &= !fl::TYPE_INCOMPLETE;
            dt.flags |= flags & (fl::VARIABLE_LENGTH | fl::TYPE_INCOMPLETE);
        }
        let _ = self.tree_insert(id);
        Ok(())
    }

    /// Search for pointers that match the given `ptrto` and sub-metatype and change them to the
    /// current calculated sub-metatype (`recalcPointerSubmeta`). A change may involve
    /// reinserting the pointer data-type in the functional tree.
    pub(super) fn recalc_pointer_submeta(
        &mut self,
        base: TypeId,
        sub: SubMetatype,
    ) -> CoreResult<()> {
        // This will calculate the current proper sub-meta for pointers to base
        let mut top = Datatype::new_pointer(1, base, self.get(base), 0)?;
        let cur_sub = top.submeta;
        if cur_sub == sub {
            return Ok(()); // Don't need to search for pointers with correct submeta
        }
        top.submeta = sub; // Search on the incorrect submeta
        let mut pos = self.tree_lower_bound(&top);
        let mut changed = Vec::new();
        while let Some(t) = self.tree_at(pos) {
            let dt = self.get(t);
            if dt.metatype() != Metatype::Ptr {
                break;
            }
            let Some(ptr) = dt.as_pointer() else { break };
            if ptr.ptrto != base {
                break;
            }
            pos += 1;
            if dt.submeta == sub {
                changed.push(t);
            }
        }
        for t in changed {
            self.tree_remove(t);
            self.get_mut(t).submeta = cur_sub; // Change to correct submeta
            let _ = self.tree_insert(t); // Reinsert
        }
        Ok(())
    }

    /// For a subset of bitfields, assign specific positions within a structure
    /// (`TypeStruct::assignContiguousBitfields`). The name, data-type, and number of bits must
    /// already be filled in. The subset is determined by the bitfield `ident`, which labels fields
    /// that are grouped together. `pos` is the first unassigned bitfield and is updated when the
    /// subset gets assigned positions; `offset` is the starting byte offset assigned to the subset
    /// and is updated; `new_align` is the alignment of the structure up to the current offset and
    /// is updated.
    fn assign_contiguous_bitfields(
        &self,
        bitlist: &mut [TypeBitField],
        pos: &mut i32,
        offset: &mut i32,
        new_align: &mut i32,
    ) {
        let mut total_size = 0;
        let start_ind = *pos;
        let next_bit_pos = bitlist[*pos as usize].ident;
        // Calculate total number of bits in contiguous bitfields
        while (*pos as usize) < bitlist.len() && bitlist[*pos as usize].ident == next_bit_pos {
            total_size += bitlist[*pos as usize].bits.num_bits;
            *pos += 1;
        }
        // Align the offset for bitfields
        let align = self.get(bitlist[start_ind as usize].ty).alignment();
        if align > *new_align {
            *new_align = align;
        }
        *offset = align_up(*offset, align);
        total_size = (total_size + 7) / 8; // Calculate number of bytes for this set of bitfields
        let mut lsb = 0;
        for i in start_ind..*pos {
            let bf = &mut bitlist[i as usize];
            bf.bits.byte_offset = *offset; // Set byte offset
            bf.bits.byte_size = total_size;
            bf.bits.least_sig_bit = lsb; // Establish bit position
            lsb += bf.bits.num_bits;
            bf.ident = i; // Identifier is position within bitfield list
        }
        *offset += total_size;
        if bitlist[start_ind as usize].bits.is_big_endian && (*pos - start_ind) > 1 {
            // Big-endian bitfields are assigned least significant bit to most significant, but
            // the data-type still expects the fields to be in order from most to least, so after
            // assignment is complete, we reverse the order.
            bitlist[start_ind as usize..*pos as usize].reverse();
        }
    }

    /// Assign offsets to a list of fields and bitfields that define a structure
    /// (`TypeStruct::assignFieldOffsets`): each field starts at an aligned offset within the
    /// structure. Returns the calculated size, the calculated alignment, and any additional flags
    /// that should be set on the structure. `st` names the structure in error messages.
    ///
    /// # Errors
    /// A field of `void` data-type, or a malformed bitfield description.
    pub fn assign_struct_field_offsets(
        &self,
        list: &mut [TypeField],
        bitlist: &mut [TypeBitField],
        st: TypeId,
    ) -> CoreResult<(i32, i32, u32)> {
        let mut next_bit_pos: i32 = -1;
        let mut cur_bit_ind: i32 = -1;
        if !bitlist.is_empty() {
            cur_bit_ind = 0;
            next_bit_pos = bitlist[0].ident;
        }
        let mut offset: i32 = 0;
        let mut new_align: i32 = 1;
        let mut flags: u32 = 0;
        for pos in 0..list.len() as i32 {
            if pos == next_bit_pos {
                self.assign_contiguous_bitfields(
                    bitlist,
                    &mut cur_bit_ind,
                    &mut offset,
                    &mut new_align,
                );
                // Next set of bitfields start at this offset
                if (cur_bit_ind as usize) < bitlist.len() {
                    next_bit_pos = bitlist[cur_bit_ind as usize].ident;
                }
            }
            let cur_field = &mut list[pos as usize];
            let fty = self.get(cur_field.ty);
            if fty.metatype() == Metatype::Void {
                return Err(CoreError::low(format!("Illegal field void in structure: {}", self.get(st).name())));
            }
            if cur_field.offset != -1 {
                continue;
            }
            let cursize = fty.align_size();
            let align = fty.alignment();
            if align > new_align {
                new_align = align;
            }
            offset = align_up(offset, align);
            cur_field.offset = offset;
            cur_field.ident = offset;
            offset += cursize;
            if fty.has_bitfields() {
                flags |= fl::HAS_BITFIELDS;
            }
        }
        if list.len() as i32 == next_bit_pos {
            // Bitfields after any other fields
            self.assign_contiguous_bitfields(
                bitlist,
                &mut cur_bit_ind,
                &mut offset,
                &mut new_align,
            );
        }
        if !bitlist.is_empty() && cur_bit_ind as usize != bitlist.len() {
            return Err(CoreError::low(format!(
                "Malformed bitfield description in structure: {}",
                self.get(st).name()
            )));
        }
        if !bitlist.is_empty() {
            flags |= fl::HAS_BITFIELDS;
        }
        let new_size = calc_align_size(offset, new_align);
        Ok((new_size, new_align, flags))
    }

    /// Assign fields to a union: all offsets become 0 and the size and alignment are calculated
    /// (`TypeUnion::assignFieldOffsets`). Returns the size and alignment. `union_id` names the
    /// union for error messages.
    ///
    /// # Errors
    /// A field of `void` data-type or with an empty name.
    pub fn assign_union_field_offsets(
        &self,
        list: &mut [TypeField],
        union_id: TypeId,
    ) -> CoreResult<(i32, i32)> {
        let mut new_size = 0;
        let mut new_align = 1;
        for fld in list.iter_mut() {
            let ct = self.get(fld.ty);
            // Do some sanity checks on the field
            if ct.metatype() == Metatype::Void {
                return Err(CoreError::low(format!(
                    "Bad field data-type for union: {}",
                    self.get(union_id).name()
                )));
            } else if fld.name.is_empty() {
                return Err(CoreError::low(format!(
                    "Bad field name for union: {}",
                    self.get(union_id).name()
                )));
            }
            fld.offset = 0;
            let end = ct.size();
            if end > new_size {
                new_size = end;
            }
            let cur_align = ct.alignment();
            if cur_align > new_align {
                new_align = cur_align;
            }
        }
        Ok((new_size, new_align))
    }

    /// Assign fields to a structure, establishing its size and alignment (`assignRawFields`).
    /// Offsets for both fields and bitfields are assigned (in place in `fd` and `bit`).
    ///
    /// # Errors
    /// See [`TypeFactory::assign_struct_field_offsets`] and [`TypeFactory::set_fields_struct`].
    pub fn assign_raw_struct_fields(
        &mut self,
        id: TypeId,
        fd: &mut Vec<TypeField>,
        bit: &mut Vec<TypeBitField>,
    ) -> CoreResult<()> {
        let (new_size, new_align, flags) = self.assign_struct_field_offsets(fd, bit, id)?;
        self.set_fields_struct(fd.clone(), bit.clone(), id, new_size, new_align, flags)
    }

    /// Assign fields to a union, establishing its size and alignment (`assignRawFields`). Offsets
    /// are assigned in place in `fd`.
    ///
    /// # Errors
    /// See [`TypeFactory::assign_union_field_offsets`] and [`TypeFactory::set_fields_union`].
    pub fn assign_raw_union_fields(
        &mut self,
        id: TypeId,
        fd: &mut Vec<TypeField>,
    ) -> CoreResult<()> {
        let (new_size, new_align) = self.assign_union_field_offsets(fd, id)?;
        self.set_fields_union(fd.clone(), id, new_size, new_align, 0)
    }

    // ---- pieces --------------------------------------------------------------------------

    /// Drill down into nested data-types until we get to a data-type that exactly matches the
    /// given offset and size, and return this data-type (`getExactPiece`). Any *union*
    /// encountered terminates the process and a partial union data-type is constructed and
    /// returned. If the range contains only a partial field or crosses field boundaries, a
    /// partial data-type of the last data-type that contains it is returned if there is one,
    /// otherwise `None`.
    pub fn get_exact_piece(
        &mut self,
        ct: TypeId,
        offset: i32,
        size: i32,
    ) -> CoreResult<Option<TypeId>> {
        let mut last: Option<(TypeId, i64)> = None;
        let mut cur_off = offset as i64;
        let mut ct = Some(ct);
        while let Some(c) = ct {
            let csize = self.get(c).size();
            if (csize as i64) < size as i64 + cur_off {
                // Range is beyond end of current data-type: construct partial around last
                break;
            }
            if csize == size {
                return Ok(Some(c)); // Perfect size match
            }
            last = Some((c, cur_off));
            match self.get_sub_type(c, cur_off)? {
                Some((sub, newoff)) => {
                    ct = Some(sub);
                    cur_off = newoff;
                }
                None => ct = None,
            }
        }
        let Some((last_type, last_off)) = last else { return Ok(None) };
        // If we reach here, last_type is bigger than size
        let last_off = last_off as i32;
        let dt = self.get(last_type);
        match dt.metatype() {
            Metatype::Struct | Metatype::Array | Metatype::PartialStruct => {
                self.get_type_partial_struct(last_type, last_off, size).map(Some)
            }
            Metatype::Union => self.get_type_partial_union(last_type, last_off, size).map(Some),
            Metatype::PartialUnion => {
                // Truncate to smaller partial union
                let partial = dt.as_partial_union().expect("partial union metatype");
                let (cont, poff) = (partial.container, partial.offset);
                self.get_type_partial_union(cont, last_off + poff, size).map(Some)
            }
            _ => {
                if dt.is_enum_type() && !dt.has_stripped() && dt.as_enum().is_some() {
                    self.get_type_partial_enum(last_type, last_off, size).map(Some)
                } else {
                    Ok(None)
                }
            }
        }
    }

    // ---- pointers ------------------------------------------------------------------------

    /// If the given data-type is an array, or has an arrayed component, return `true`
    /// (`Datatype::testForArraySlack`): does an out-of-bounds offset make sense as array slack?
    pub fn test_for_array_slack(&self, dt: TypeId, off: i64) -> bool {
        if self.get(dt).metatype() == Metatype::Array {
            return true;
        }
        if off < 0 {
            return self.nearest_component_forward(dt, off).is_some();
        }
        self.nearest_component_backward(dt, off).is_some()
    }

    /// If `id` is a pointer, the large data-type it points into (`getPtrInto`) and the offset
    /// into it. For an ordinary pointer this is the data-type being pointed at (offset 0); for a
    /// relative pointer it is the innermost structured data-type. `None` if `id` is not a
    /// pointer.
    pub fn get_ptr_into(&self, id: TypeId) -> Option<(TypeId, i32)> {
        let dt = self.get(id);
        match &dt.kind {
            DatatypeKind::Pointer(p) => Some((p.ptrto, 0)),
            DatatypeKind::PointerRel(r) => {
                let meta = self.get(r.ptr.ptrto).metatype();
                if meta == Metatype::Struct || meta == Metatype::Union {
                    Some((r.ptr.ptrto, 0))
                } else {
                    Some((r.parent, r.offset))
                }
            }
            _ => None,
        }
    }

    /// The offset of a relative pointer relative to the start of the containing data-type, in
    /// address units (`TypePointerRel::getAddressOffset`). `None` if `id` is not a relative
    /// pointer.
    pub fn pointer_rel_address_offset(&self, id: TypeId) -> Option<i32> {
        let r = self.get(id).as_pointer_rel()?;
        Some(AddrSpace::byte_to_address_int(r.offset as i64, r.ptr.wordsize) as i32)
    }

    /// For a variable that is a relative pointer, constant offsets relative to the variable can
    /// be displayed either as coming from the variable itself or from the parent object. Should
    /// the offset `addr_off` (in address units) be displayed as coming from the parent
    /// (`TypePointerRel::evaluateThruParent`)? `false` if `id` is not a relative pointer.
    pub fn evaluate_thru_parent(&self, id: TypeId, addr_off: u64) -> bool {
        let dt = self.get(id);
        let Some(r) = dt.as_pointer_rel() else { return false };
        let ptrto = self.get(r.ptr.ptrto);
        let mut byte_off = AddrSpace::address_to_byte(addr_off, r.ptr.wordsize);
        if ptrto.metatype() == Metatype::Struct && byte_off < ptrto.size() as u64 {
            return false;
        }
        byte_off = byte_off.wrapping_add(r.offset as i64 as u64) & calc_mask(dt.size());
        byte_off < self.get(r.parent).size() as u64
    }

    /// Find a sub-type pointer given an offset into a pointer (`downChain`): add the constant
    /// offset `off` to the pointer `ptr`. If there is a valid component at that offset, return a
    /// pointer to the data-type of the component, otherwise `None`. This goes down one level at
    /// most. `off` is updated to the renormalised offset relative to the new data-type. If `ptr`
    /// is a pointer to (into) a container, `par` is set to the pointer to the container and
    /// `par_off` to the offset into the container. `allow_array_wrap` is `true` if the pointer
    /// should be treated as a pointer to an array.
    ///
    /// The three in/out parameters are as the C++ reference parameters: they are only changed
    /// where C++ changes them (which can include failure paths).
    ///
    /// # Errors
    /// `ptr` is not a pointer; a failure creating the component pointer; `ptr` points into a
    /// spacebase (whose component is found in the symbol table, see
    /// [`down_chain_with`](Self::down_chain_with)).
    pub fn down_chain(
        &mut self,
        ptr: TypeId,
        off: &mut i64,
        par: &mut Option<TypeId>,
        par_off: &mut i64,
        allow_array_wrap: bool,
    ) -> CoreResult<Option<TypeId>> {
        self.down_chain_with(ptr, off, par, par_off, allow_array_wrap, None)
    }

    /// As [`down_chain`](Self::down_chain), for a pointer that may point into a spacebase: the
    /// component of a spacebase at offset 0 is a symbol of the symbol table, which the factory
    /// cannot look up, so the caller supplies it as `spacebase_sub`, the result of
    /// `TypeSpacebase::getSubType(*off)` (data-type and renormalised offset, or `None` where the
    /// scope does not own the address) for the offset given here. It is used only when the pointer
    /// targets a spacebase. (A spacebase has size 0, so
    /// `downChain` never wraps or rejects the offset before asking for the component.)
    ///
    /// # Errors
    /// As [`down_chain`](Self::down_chain); the pointer targets a spacebase and no `spacebase_sub`
    /// is given.
    pub fn down_chain_with(
        &mut self,
        ptr: TypeId,
        off: &mut i64,
        par: &mut Option<TypeId>,
        par_off: &mut i64,
        allow_array_wrap: bool,
        spacebase_sub: Option<Option<(TypeId, i64)>>,
    ) -> CoreResult<Option<TypeId>> {
        let dt = self.get(ptr);
        let Some(rel) = dt.as_pointer_rel() else {
            return self.pointer_down_chain(ptr, off, par, par_off, allow_array_wrap, spacebase_sub);
        };
        let (parent, rel_offset, wordsize, ptrto) = (rel.parent, rel.offset, rel.ptr.wordsize, rel.ptr.ptrto);
        let size = dt.size();
        let ptrto_meta = self.get(ptrto).metatype();
        if *off >= 0
            && *off < self.get(ptrto).size() as i64
            && (ptrto_meta == Metatype::Struct || ptrto_meta == Metatype::Array)
        {
            return self.pointer_down_chain(ptr, off, par, par_off, allow_array_wrap, spacebase_sub);
        }
        // Convert off to be relative to the parent container
        let rel_off = off.wrapping_add(rel_offset as i64) & calc_mask(size) as i64;
        if rel_off < 0 || rel_off >= self.get(parent).size() as i64 {
            return Ok(None); // Don't let pointer shift beyond original container
        }
        let orig_pointer = self.get_type_pointer(size, parent, wordsize)?;
        *off = rel_off;
        if rel_off == 0 && rel_offset != 0 {
            // Recovering the start of the parent is still downchaining, even though the parent
            // may be the container: return the pointer to the parent and don't drill down to
            // the field at offset 0
            return Ok(Some(orig_pointer));
        }
        self.pointer_down_chain(orig_pointer, off, par, par_off, allow_array_wrap, spacebase_sub)
    }

    /// `TypePointer::downChain`.
    fn pointer_down_chain(
        &mut self,
        ptr: TypeId,
        off: &mut i64,
        par: &mut Option<TypeId>,
        par_off: &mut i64,
        allow_array_wrap: bool,
        spacebase_sub: Option<Option<(TypeId, i64)>>,
    ) -> CoreResult<Option<TypeId>> {
        let dt = self.get(ptr);
        let Some(pdata) = dt.as_pointer() else {
            return Err(CoreError::low("Not a pointer data-type"));
        };
        let (size, wordsize, ptrto) = (dt.size(), pdata.wordsize, pdata.ptrto);
        let target = self.get(ptrto);
        let ptrto_size = target.align_size();
        if (*off < 0 || *off >= ptrto_size as i64)
            && ptrto_size != 0
            && !target.is_variable_length()
        {
            // Check if we are wrapping
            if !allow_array_wrap {
                return Ok(None);
            }
            let mut sign_off = sign_extend(*off, size * 8 - 1);
            sign_off %= ptrto_size as i64;
            if sign_off < 0 {
                sign_off += ptrto_size as i64;
            }
            *off = sign_off;
            if *off == 0 {
                // If we've wrapped and are now at zero consider this going down one level
                return Ok(Some(ptr));
            }
        }
        let target = self.get(ptrto);
        if target.is_enum_type() {
            // Go "into" the enumeration
            let tmp = self.get_base(1, Metatype::Uint)?;
            *off = 0;
            return self.get_type_pointer(size, tmp, wordsize).map(Some);
        }
        let meta = target.metatype();
        let is_array = meta == Metatype::Array;
        if is_array || meta == Metatype::Struct {
            *par = Some(ptr);
            *par_off = *off;
        }
        let sub = if meta == Metatype::Spacebase {
            // `TypeSpacebase::getSubType` looks in the symbol table; the caller did that
            match spacebase_sub {
                Some(s) => s,
                None => {
                    return Err(CoreError::low("Sub-type of a spacebase data-type requires the symbol table"));
                }
            }
        } else {
            self.get_sub_type(ptrto, *off)?
        };
        let Some((pt, newoff)) = sub else {
            return Ok(None);
        };
        *off = newoff;
        if !is_array {
            return self.get_type_pointer_strip_array(size, pt, wordsize).map(Some);
        }
        self.get_type_pointer(size, pt, wordsize).map(Some)
    }

    /// A CPUI_PTRSUB must act on a pointer data-type where the given offset addresses a component
    /// (`isPtrsubMatching`): is data-type `id` suitable as input to a PTRSUB op? `off` is the
    /// given offset, `extra` any additional constant being added to the pointer, `multiplier`
    /// the size of any index multiplier being added. Data-types other than pointers are never
    /// suitable.
    ///
    /// # Errors
    /// A pointer into a spacebase resolves its component through the symbol table, which this
    /// layer does not have (see [`TypeFactory::get_sub_type`]).
    pub fn is_ptrsub_matching(
        &mut self,
        id: TypeId,
        off: i64,
        extra: i64,
        multiplier: i64,
    ) -> CoreResult<bool> {
        let dt = self.get(id);
        if let Some(rel) = dt.as_pointer_rel() {
            if rel.stripped.is_none() {
                let wordsize = rel.ptr.wordsize;
                let parent_size = self.get(rel.parent).size();
                let rel_offset = rel.offset;
                let mut i_off = AddrSpace::address_to_byte_int(off, wordsize) as i32;
                let extra = AddrSpace::address_to_byte_int(extra, wordsize);
                i_off = (i_off as i64).wrapping_add(rel_offset as i64).wrapping_add(extra) as i32;
                return Ok(i_off >= 0 && i_off <= parent_size);
            }
        }
        let Some(pdata) = dt.as_pointer() else { return Ok(false) };
        let (ptrto, wordsize) = (pdata.ptrto, pdata.wordsize);
        let off = AddrSpace::address_to_byte_int(off, wordsize);
        let extra = AddrSpace::address_to_byte_int(extra, wordsize);
        let multiplier = AddrSpace::address_to_byte_int(multiplier, wordsize);
        self.is_offset_valid(ptrto, off, extra, multiplier)
    }

    /// Is a given offset into data-type `id` valid, given a sub-offset and a multiplier
    /// (`isOffsetValid`, 12.2)? The companion of [`is_ptrsub_matching`](Self::is_ptrsub_matching),
    /// all three in bytes: `off` reaches a component, `extra` is a further offset into that
    /// component and `multiplier` the size of any index multiplier. An array takes only the offset
    /// 0 and a multiplier smaller than its element, a structure the component that holds the offset
    /// (the extra offset may run into array slack), code any non-negative extra. Any other
    /// data-type, a union among them, has no sub-components: `false`.
    ///
    /// # Errors
    /// A spacebase data-type resolves its component through the symbol table, which this layer does
    /// not have (see [`TypeFactory::get_sub_type`]).
    pub fn is_offset_valid(&mut self, id: TypeId, off: i64, extra: i64, multiplier: i64) -> CoreResult<bool> {
        let target = self.get(id);
        match target.metatype() {
            Metatype::Spacebase => {
                Err(CoreError::low("Sub-type of a spacebase data-type requires the symbol table"))
            }
            Metatype::Array => Ok(off == 0 && multiplier < target.align_size() as i64),
            Metatype::Struct => {
                let typesize = target.size();
                if multiplier >= target.align_size() as i64 {
                    return Ok(false);
                }
                match self.get_sub_type(id, off)? {
                    Some((sub, newoff)) => {
                        if newoff != 0 {
                            return Ok(false);
                        }
                        let subsize = self.get(sub).size() as i64;
                        if (extra < 0 || extra >= subsize) && !self.test_for_array_slack(sub, extra) {
                            return Ok(false);
                        }
                    }
                    None => {
                        let extra = extra + off;
                        if (extra < 0 || extra >= typesize as i64) && typesize != 0 {
                            return Ok(false);
                        }
                    }
                }
                Ok(true)
            }
            Metatype::Code => Ok(extra >= 0), // Valid for any non-negative offset
            _ => Ok(false),                   // By default assume no sub-components
        }
    }

    // ---- enumerations --------------------------------------------------------------------

    /// Does enumeration `id` have a (single) name for the given value (`hasNamedValue`)? A
    /// partial enumeration asks its parent about the value shifted into place. `false` if `id`
    /// is not an enumeration.
    pub fn enum_has_named_value(&self, id: TypeId, val: u64) -> bool {
        let dt = self.get(id);
        match dt.as_partial_enum() {
            Some(p) => {
                let val = val.checked_shl(8 * p.offset as u32).unwrap_or(0);
                self.enum_has_named_value(p.parent, val)
            }
            None => dt.has_named_value(val),
        }
    }

    /// Calculate the named representation of a value of enumeration `id` (`getMatches`). A
    /// partial enumeration shifts the value into place in its parent and records the shift in
    /// `rep`. Does nothing if `id` is not an enumeration.
    pub fn enum_get_matches(&self, id: TypeId, val: u64, rep: &mut Representation) {
        let dt = self.get(id);
        match dt.as_partial_enum() {
            Some(p) => {
                let val = val.checked_shl(8 * p.offset as u32).unwrap_or(0);
                rep.shift_amount = p.offset * 8;
                self.enum_get_matches(p.parent, val, rep);
            }
            None => dt.get_matches(val, rep),
        }
    }

    // ---- resolution ----------------------------------------------------------------------

    /// If data-type `id` has an alternate data-type form that matches the given data-type `ct`,
    /// return an index indicating this form, otherwise -1 (`findCompatibleResolve`).
    pub fn find_compatible_resolve(&self, id: TypeId, ct: TypeId) -> i32 {
        let dt = self.get(id);
        let cty = self.get(ct);
        match &dt.kind {
            DatatypeKind::Pointer(p) => {
                if cty.metatype() == Metatype::Ptr {
                    if let Some(q) = cty.as_pointer() {
                        return self.find_compatible_resolve(p.ptrto, q.ptrto);
                    }
                }
                -1
            }
            DatatypeKind::PointerRel(r) => {
                if cty.metatype() == Metatype::Ptr {
                    if let Some(q) = cty.as_pointer() {
                        return self.find_compatible_resolve(r.ptr.ptrto, q.ptrto);
                    }
                }
                -1
            }
            DatatypeKind::Array(a) => {
                if cty.needs_resolution()
                    && !self.get(a.arrayof).needs_resolution()
                    && self.find_compatible_resolve(ct, a.arrayof) >= 0
                {
                    return 0;
                }
                if a.arrayof == ct {
                    return 0;
                }
                -1
            }
            DatatypeKind::Struct(s) => {
                let Some(first) = s.fields.first() else { return -1 };
                let field_type = first.ty;
                if cty.needs_resolution()
                    && !self.get(field_type).needs_resolution()
                    && self.find_compatible_resolve(ct, field_type) >= 0
                {
                    return 0;
                }
                if field_type == ct {
                    return 0;
                }
                -1
            }
            DatatypeKind::Union(u) => {
                if !cty.needs_resolution() {
                    for (i, f) in u.fields.iter().enumerate() {
                        if f.ty == ct && f.offset == 0 {
                            return i as i32;
                        }
                    }
                } else {
                    for (i, f) in u.fields.iter().enumerate() {
                        if f.offset != 0 {
                            continue;
                        }
                        let fty = self.get(f.ty);
                        if fty.size() != cty.size() {
                            continue;
                        }
                        if fty.needs_resolution() {
                            continue;
                        }
                        if self.find_compatible_resolve(ct, f.ty) >= 0 {
                            return i as i32;
                        }
                    }
                }
                -1
            }
            DatatypeKind::PartialUnion(p) => self.find_compatible_resolve(p.container, ct),
            DatatypeKind::Base
            | DatatypeKind::Char
            | DatatypeKind::Unicode
            | DatatypeKind::Void
            | DatatypeKind::Enum(_)
            | DatatypeKind::Code(_)
            | DatatypeKind::Spacebase(_)
            | DatatypeKind::PartialStruct(_)
            | DatatypeKind::PartialEnum(_) => -1,
        }
    }
}
