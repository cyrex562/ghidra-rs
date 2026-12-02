//! Data-type propagation across an op (`propagateType`) and the static helpers it shares
//! (`propagateToPointer`, `propagateFromPointer`, `propagateAcrossCompare`, `propagateAddIn2Out`,
//! `propagateAddPointer`, `computeByteOffsetForComposite`, `absorbZext`, `preferredZextSize`).

use crate::decompiler::core::address::calc_mask;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::ir::{OpId, VarnodeId};
use crate::decompiler::core::space::AddrSpace;
use crate::decompiler::core::types::{DatatypeKind, Metatype, TypeFactory, TypeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::context::TypeOpContext;
use super::type_op::TypeOp;

impl TypeOp {
    /// A pointer to an unknown byte of the size of `alttype`, in the default data space: what a
    /// spacebase register's data-type becomes as it propagates.
    fn spacebase_pointer<C: TypeOpContext + ?Sized>(cx: &mut C, alttype: TypeId) -> CoreResult<TypeId> {
        let size = cx.types().get(alttype).size();
        let ws = cx.default_word_size();
        let unknown = cx.types_mut().get_base(1, Metatype::Unknown)?;
        cx.types_mut().get_type_pointer(size, unknown, ws)
    }

    /// The outgoing type for the ops that simply pass `alttype` along, except that a spacebase
    /// varnode propagates as a pointer.
    fn pass_through<C: TypeOpContext + ?Sized>(
        cx: &mut C,
        alttype: TypeId,
        invn: VarnodeId,
    ) -> CoreResult<Option<TypeId>> {
        if cx.vn(invn).is_spacebase() {
            return Self::spacebase_pointer(cx, alttype).map(Some);
        }
        Ok(Some(alttype))
    }

    /// Propagate an incoming data-type across the op (`propagateType`).
    ///
    /// The data-type can propagate between any two varnodes attached to the op, either in or out.
    /// `invn` and `inslot` indicate the varnode holding the *incoming* data-type `alttype`; `outvn`
    /// and `outslot` the varnode that will hold the *outgoing* data-type (a slot of `-1` is the
    /// output). The op may transform the data-type as it propagates. `None` means no propagation.
    ///
    /// # Errors
    /// A needed input slot is empty, or a data-type lookup fails.
    pub fn propagate_type<C: TypeOpContext + ?Sized>(
        &self,
        cx: &mut C,
        alttype: TypeId,
        op: OpId,
        invn: VarnodeId,
        outvn: VarnodeId,
        inslot: i32,
        outslot: i32,
    ) -> CoreResult<Option<TypeId>> {
        use OpCode::*;
        match self.opcode {
            CpuiCopy | CpuiMultiequal => {
                if inslot != -1 && outslot != -1 {
                    return Ok(None); // Must propagate input <-> output
                }
                Self::pass_through(cx, alttype, invn)
            }
            CpuiLoad | CpuiStore => {
                if inslot == 0 || outslot == 0 {
                    return Ok(None); // Don't propagate along this edge
                }
                if cx.vn(invn).is_spacebase() {
                    return Ok(None);
                }
                let outsize = cx.vn(outvn).size();
                // LOAD propagates value to pointer when coming from the output (slot -1), STORE when
                // coming from the value (slot 2)
                let value_to_ptr = if self.opcode == CpuiLoad { inslot == -1 } else { inslot == 2 };
                if value_to_ptr {
                    let spc = cx.vn(cx.input(op, 0)?).space_from_const();
                    let ws = cx.word_size(spc);
                    Self::propagate_to_pointer(cx.types_mut(), alttype, outsize, ws).map(Some)
                } else {
                    Self::propagate_from_pointer(cx.types_mut(), alttype, outsize)
                }
            }
            CpuiIntEqual | CpuiIntNotequal | CpuiIntLess | CpuiIntLessequal => {
                Self::propagate_across_compare(cx, alttype, invn, outvn, inslot, outslot)
            }
            CpuiIntSless | CpuiIntSlessequal => {
                if inslot == -1 || outslot == -1 {
                    return Ok(None); // Must propagate input <-> input
                }
                if cx.types().get(alttype).metatype() != Metatype::Int {
                    return Ok(None); // Only propagate signed things
                }
                Ok(Some(alttype))
            }
            CpuiIntAdd => self.int_add_propagate(cx, alttype, op, outvn, inslot, outslot),
            CpuiIntXor | CpuiIntAnd => {
                if !cx.types().get(alttype).is_enum_type() {
                    if cx.types().get(alttype).metatype() != Metatype::Float {
                        return Ok(None);
                    }
                    if Self::float_sign_manipulation(cx, op)? == CpuiMax {
                        return Ok(None);
                    }
                }
                Self::pass_through(cx, alttype, invn)
            }
            CpuiIntOr => {
                if !cx.types().get(alttype).is_enum_type() {
                    return Ok(None); // Only propagate enums
                }
                Self::pass_through(cx, alttype, invn)
            }
            CpuiIndirect => {
                if cx.op(op).is_indirect_creation() {
                    return Ok(None);
                }
                if inslot == 1 || outslot == 1 {
                    return Ok(None);
                }
                if inslot != -1 && outslot != -1 {
                    return Ok(None); // Must propagate input <-> output
                }
                Self::pass_through(cx, alttype, invn)
            }
            CpuiPiece => self.piece_propagate(cx, alttype, op, invn, outvn, inslot, outslot),
            CpuiSubpiece => self.subpiece_propagate(cx, alttype, op, invn, outvn, inslot, outslot),
            CpuiPtradd => {
                if inslot == 2 || outslot == 2 {
                    return Ok(None); // Don't propagate along this edge
                }
                if inslot != -1 && outslot != -1 {
                    return Ok(None); // Must propagate input <-> output
                }
                if cx.types().get(alttype).metatype() != Metatype::Ptr {
                    return Ok(None);
                }
                if inslot == -1 {
                    return Ok(None); // Don't propagate pointer types this direction
                }
                Self::propagate_add_in2out(cx, alttype, op, inslot as usize)
            }
            CpuiPtrsub => {
                if inslot != -1 && outslot != -1 {
                    return Ok(None); // Must propagate input <-> output
                }
                if cx.types().get(alttype).metatype() != Metatype::Ptr {
                    return Ok(None);
                }
                if inslot == -1 {
                    return Ok(None); // Don't propagate pointer types this direction
                }
                Self::propagate_add_in2out(cx, alttype, op, inslot as usize)
            }
            CpuiSegmentop => {
                // Must propagate slot2 <-> output
                if inslot == 0 || inslot == 1 {
                    return Ok(None);
                }
                if outslot == 0 || outslot == 1 {
                    return Ok(None);
                }
                if cx.vn(invn).is_spacebase() {
                    return Ok(None);
                }
                if cx.types().get(alttype).metatype() != Metatype::Ptr {
                    return Ok(None);
                }
                let size = cx.vn(outvn).size();
                cx.types_mut().resize_pointer(alttype, size).map(Some)
            }
            CpuiNew => {
                if inslot != 0 || outslot != -1 {
                    return Ok(None);
                }
                let vn0 = cx.vn(cx.input(op, 0)?);
                let Some(def) = vn0.def().filter(|_| vn0.is_written()) else {
                    return Ok(None); // Don't propagate
                };
                if cx.op(def).code() != CpuiCpoolref {
                    return Ok(None);
                }
                Ok(Some(alttype)) // Propagate cpool result as result of new operator
            }
            _ => Ok(None), // Don't propagate by default
        }
    }

    /// `TypeOpIntAdd::propagateType`.
    fn int_add_propagate<C: TypeOpContext + ?Sized>(
        &self,
        cx: &mut C,
        alttype: TypeId,
        op: OpId,
        outvn: VarnodeId,
        inslot: i32,
        outslot: i32,
    ) -> CoreResult<Option<TypeId>> {
        let invn_meta = cx.types().get(alttype).metatype();
        if invn_meta != Metatype::Ptr {
            if invn_meta != Metatype::Int && invn_meta != Metatype::Uint {
                return Ok(None);
            }
            if outslot != 1 || !cx.vn(cx.input(op, 1)?).is_constant() {
                return Ok(None);
            }
        } else if inslot != -1 && outslot != -1 {
            return Ok(None); // Must propagate input <-> output for pointers
        }
        if cx.vn(outvn).is_constant() && invn_meta != Metatype::Ptr {
            return Ok(Some(alttype));
        }
        if inslot == -1 {
            return Ok(None); // Don't propagate pointer types this direction
        }
        Self::propagate_add_in2out(cx, alttype, op, inslot as usize)
    }

    /// `TypeOpPiece::propagateType`.
    #[allow(clippy::too_many_arguments)]
    fn piece_propagate<C: TypeOpContext + ?Sized>(
        &self,
        cx: &mut C,
        alttype: TypeId,
        op: OpId,
        invn: VarnodeId,
        outvn: VarnodeId,
        inslot: i32,
        outslot: i32,
    ) -> CoreResult<Option<TypeId>> {
        if self.near_pointer_size != 0 && cx.types().get(alttype).metatype() == Metatype::Ptr {
            let (insize, outsize) = (cx.vn(invn).size(), cx.vn(outvn).size());
            if inslot == 1 && outslot == -1 {
                if insize == self.near_pointer_size && outsize == self.far_pointer_size {
                    return cx.types_mut().resize_pointer(alttype, self.far_pointer_size).map(Some);
                }
            } else if inslot == -1
                && outslot == 1
                && insize == self.far_pointer_size
                && outsize == self.near_pointer_size
            {
                return cx.types_mut().resize_pointer(alttype, self.near_pointer_size).map(Some);
            }
            return Ok(None);
        }
        if inslot != -1 {
            return Ok(None);
        }
        let mut byte_off = Self::compute_piece_byte_offset(cx, op, outslot as usize)? as i64;
        let outsize = cx.vn(outvn).size();
        let mut cur = Some(alttype);
        while let Some(t) = cur {
            if byte_off == 0 && cx.types().get(t).size() == outsize {
                break;
            }
            cur = match cx.types_mut().get_sub_type(t, byte_off)? {
                Some((sub, newoff)) => {
                    byte_off = newoff;
                    Some(sub)
                }
                None => None,
            };
        }
        Ok(cur)
    }

    /// `TypeOpSubpiece::propagateType`.
    #[allow(clippy::too_many_arguments)]
    fn subpiece_propagate<C: TypeOpContext + ?Sized>(
        &self,
        cx: &mut C,
        alttype: TypeId,
        op: OpId,
        invn: VarnodeId,
        outvn: VarnodeId,
        inslot: i32,
        outslot: i32,
    ) -> CoreResult<Option<TypeId>> {
        let meta = cx.types().get(alttype).metatype();
        if self.near_pointer_size != 0 && meta == Metatype::Ptr && inslot == -1 && outslot == 0 {
            // Try to propagate UP, producing a far pointer input from a near pointer output of the
            // SUBPIECE. The case of propagating DOWN is handled by the getSubType below
            if cx.vn(cx.input(op, 1)?).offset() != 0 {
                return Ok(None);
            }
            if cx.vn(invn).size() == self.near_pointer_size
                && cx.vn(outvn).size() == self.far_pointer_size
            {
                return cx.types_mut().resize_pointer(alttype, self.far_pointer_size).map(Some);
            }
            return Ok(None);
        }
        if inslot != 0 || outslot != -1 {
            return Ok(None); // Propagation must be from in0 to out
        }
        let mut byte_off = Self::compute_subpiece_byte_offset(cx, op)? as i64;
        let mut cur = Some(alttype);
        if meta == Metatype::Union || meta == Metatype::PartialUnion {
            // NOTE: We use an artificial slot here to store the field being truncated to as the
            // facing data-type for slot 0 is already to the parent (this TYPE_UNION)
            cur = match Self::resolve_truncation(cx, alttype, byte_off, op, 1)? {
                Some((fieldtype, newoff)) => {
                    byte_off = newoff;
                    Some(fieldtype)
                }
                None => None,
            };
        }
        let outsize = cx.vn(outvn).size();
        while let Some(t) = cur {
            if byte_off == 0 && cx.types().get(t).size() == outsize {
                break;
            }
            cur = match cx.types_mut().get_sub_type(t, byte_off)? {
                Some((sub, newoff)) => {
                    byte_off = newoff;
                    Some(sub)
                }
                None => None,
            };
        }
        Ok(cur)
    }

    // ---- unions -----------------------------------------------------------------------------------

    /// `Datatype::findTruncation`: the sub-field of `ty` holding `sz` bytes at `off`, as `(field
    /// data-type, remaining offset)`. Structures answer from their fields, unions (and partial
    /// unions) from the function's cached resolution of (`op`, `slot`); every other kind has none.
    pub(super) fn find_truncation<C: TypeOpContext + ?Sized>(
        cx: &mut C,
        ty: TypeId,
        off: i64,
        sz: i32,
        op: OpId,
        slot: i32,
    ) -> CoreResult<Option<(TypeId, i64)>> {
        match cx.types().get(ty).kind() {
            DatatypeKind::Struct(s) => {
                let found = cx.types().find_truncation(ty, off, sz)?;
                Ok(found.map(|(i, noff)| (s.fields[i].ty, noff)))
            }
            DatatypeKind::Union(_) => cx.union_find_truncation(ty, off, sz, op, slot),
            DatatypeKind::PartialUnion(p) => {
                let (container, offset) = (p.container, p.offset as i64);
                cx.union_find_truncation(container, off + offset, sz, op, slot)
            }
            _ => Ok(None),
        }
    }

    /// `Datatype::resolveTruncation`: like [`find_truncation`](Self::find_truncation) for a union or
    /// partial union, but scoring the fields if the resolution is not cached.
    pub(super) fn resolve_truncation<C: TypeOpContext + ?Sized>(
        cx: &mut C,
        ty: TypeId,
        off: i64,
        op: OpId,
        slot: i32,
    ) -> CoreResult<Option<(TypeId, i64)>> {
        match cx.types().get(ty).kind() {
            DatatypeKind::Union(_) => cx.union_resolve_truncation(ty, off, op, slot),
            DatatypeKind::PartialUnion(p) => {
                let (container, offset) = (p.container, p.offset as i64);
                cx.union_resolve_truncation(container, off + offset, op, slot)
            }
            _ => Ok(None),
        }
    }

    // ---- byte offsets of pieces -------------------------------------------------------------------

    /// `TypeOpPiece::computeByteOffsetForComposite`: the byte offset into the output of the PIECE
    /// at which input `slot` lies.
    pub fn compute_piece_byte_offset<C: TypeOpContext + ?Sized>(
        cx: &C,
        op: OpId,
        slot: usize,
    ) -> CoreResult<i32> {
        let in_vn0 = cx.vn(cx.input(op, 0)?);
        let big = cx.spaces().space(in_vn0.space()).is_big_endian();
        Ok(if big {
            if slot == 0 {
                0
            } else {
                in_vn0.size()
            }
        } else if slot == 0 {
            cx.input_size(op, 1)?
        } else {
            0
        })
    }

    /// `TypeOpSubpiece::computeByteOffsetForComposite`: the byte offset into the input of the
    /// SUBPIECE at which the output lies.
    pub fn compute_subpiece_byte_offset<C: TypeOpContext + ?Sized>(
        cx: &C,
        op: OpId,
    ) -> CoreResult<i32> {
        let out_size = cx.vn(cx.output(op)?).size();
        let lsb = cx.vn(cx.input(op, 1)?).offset() as i32;
        let vn = cx.vn(cx.input(op, 0)?);
        Ok(if cx.spaces().space(vn.space()).is_big_endian() {
            vn.size() - out_size - lsb
        } else {
            lsb
        })
    }

    // ---- pointers ---------------------------------------------------------------------------------

    /// `TypePartialStruct::getComponentForPtr`: the (initial) component of the array represented by
    /// a partial structure, else its stripped data-type.
    fn component_for_ptr(types: &TypeFactory, partial: TypeId) -> Option<TypeId> {
        let p = types.get(partial).as_partial_struct()?;
        let container = types.get(p.container);
        if container.metatype() == Metatype::Array {
            if let Some(a) = container.as_array() {
                let eltype = types.get(a.arrayof);
                if eltype.metatype() != Metatype::Unknown && p.offset % eltype.align_size() == 0 {
                    return Some(a.arrayof);
                }
            }
        }
        Some(p.stripped)
    }

    /// Propagate a dereferenced data-type up to its pointer data-type through a LOAD or STORE
    /// (`propagateToPointer`). Don't create more than a depth of 1, i.e. `ptr->ptr`. `sz` is the
    /// size of the pointer and `wordsz` its word size.
    pub fn propagate_to_pointer(
        types: &mut TypeFactory,
        dt: TypeId,
        sz: i32,
        wordsz: u32,
    ) -> CoreResult<TypeId> {
        let mut dt = dt;
        let meta = types.get(dt).metatype();
        if meta == Metatype::Ptr {
            // Make sure that at least we return a pointer to something the size of -pt-
            let size = types.get(dt).size();
            dt = types.get_base(size, Metatype::Unknown)?; // Pass back unknown *
        } else if meta == Metatype::PartialStruct {
            dt = Self::component_for_ptr(types, dt)
                .ok_or_else(|| CoreError::low("Partial structure has no component"))?;
        }
        types.get_type_pointer(sz, dt, wordsz)
    }

    /// Propagate a pointer data-type down to its element data-type through a LOAD or STORE
    /// (`propagateFromPointer`). `sz` is the size of the dereferenced pointer.
    pub fn propagate_from_pointer(
        types: &mut TypeFactory,
        dt: TypeId,
        sz: i32,
    ) -> CoreResult<Option<TypeId>> {
        let d = types.get(dt);
        if d.metatype() != Metatype::Ptr {
            return Ok(None);
        }
        let Some(ptrto) = d.as_pointer().map(|p| p.ptrto) else { return Ok(None) };
        let ptrto_dt = types.get(ptrto);
        if ptrto_dt.is_variable_length() {
            return Ok(None);
        }
        if ptrto_dt.size() == sz {
            return Ok(Some(ptrto));
        }
        // If we reach here, there is a size mismatch between the pointer data-type and the
        // dereferenced value. We only propagate (partial) enumerations in this case.
        if d.is_pointer_rel() {
            let Some(rel) = d.as_pointer_rel() else { return Ok(None) };
            let (parent, offset) = (rel.parent, rel.offset);
            if let Some(res) = types.get_exact_piece(parent, offset, sz)? {
                if types.get(res).is_enum_type() {
                    return Ok(Some(res));
                }
            }
        } else if ptrto_dt.is_enum_type() && !ptrto_dt.has_stripped() {
            return types.get_type_partial_enum(ptrto, 0, sz).map(Some);
        }
        Ok(None)
    }

    /// Propagate a data-type across a comparison op (`TypeOpEqual::propagateAcrossCompare`): for
    /// `INT_EQUAL`, `INT_NOTEQUAL`, `INT_LESS`, `INT_LESSEQUAL`. The propagation must be across the
    /// input varnodes of the comparison.
    pub fn propagate_across_compare<C: TypeOpContext + ?Sized>(
        cx: &mut C,
        alttype: TypeId,
        invn: VarnodeId,
        outvn: VarnodeId,
        inslot: i32,
        outslot: i32,
    ) -> CoreResult<Option<TypeId>> {
        if inslot == -1 || outslot == -1 {
            return Ok(None);
        }
        if cx.vn(invn).is_spacebase() {
            return Self::spacebase_pointer(cx, alttype).map(Some);
        }
        let dt = cx.types().get(alttype);
        if dt.is_pointer_rel() && !cx.vn(outvn).is_constant() {
            if let Some(rel) = dt.as_pointer_rel() {
                let parent_meta = cx.types().get(rel.parent).metatype();
                if parent_meta == Metatype::Struct && rel.offset >= 0 {
                    // If we know the pointer is in the middle of a structure, don't propagate across
                    // comparison operators as the two sides of the operator are likely to be
                    // different types, and the other side can also get data-type information from
                    // the structure pointer
                    let (size, ws) = (dt.size(), rel.ptr.wordsize);
                    let unknown = cx.types_mut().get_base(1, Metatype::Unknown)?;
                    return cx.types_mut().get_type_pointer(size, unknown, ws).map(Some);
                }
            }
        }
        Ok(Some(alttype))
    }

    /// Propagate a pointer data-type through an additive op from input `inslot` to the output
    /// (`TypeOpIntAdd::propagateAddIn2Out`), for `INT_ADD`, `PTRADD` and `PTRSUB`. `alttype` must be
    /// a pointer.
    pub fn propagate_add_in2out<C: TypeOpContext + ?Sized>(
        cx: &mut C,
        alttype: TypeId,
        op: OpId,
        inslot: usize,
    ) -> CoreResult<Option<TypeId>> {
        let (ptrto, wordsize) = match cx.types().get(alttype).as_pointer() {
            Some(p) => (p.ptrto, p.wordsize),
            None => return Err(CoreError::low("Propagating a non-pointer across an addition")),
        };
        let sz = cx.types().get(ptrto).align_size();
        let (command, offset) = Self::propagate_add_pointer(cx, op, inslot, sz)?;
        if command == 2 {
            return Ok(None); // Doesn't look like a good pointer add
        }
        let mut pointer = Some(alttype);
        let mut parent: Option<TypeId> = None;
        let mut parent_off = 0i64;
        if command != 3 {
            let mut type_offset = AddrSpace::address_to_byte_int(offset as i64, wordsize);
            let allow_wrap = cx.op(op).code() != OpCode::CpuiPtrsub;
            let mut cur = alttype;
            loop {
                pointer = cx.types_mut().down_chain(
                    cur,
                    &mut type_offset,
                    &mut parent,
                    &mut parent_off,
                    allow_wrap,
                )?;
                match pointer {
                    None => break,
                    Some(p) => cur = p,
                }
                if type_offset == 0 {
                    break;
                }
            }
        }
        if let Some(parent) = parent {
            // If the innermost containing object is a TYPE_STRUCT or TYPE_ARRAY preserve info
            // about this container
            let pt = match pointer {
                None => cx.types_mut().get_base(1, Metatype::Unknown)?, // Offset does not point at a proper sub-type
                Some(p) => cx.types().get(p).as_pointer().map_or(ptrto, |d| d.ptrto), // The sub-type being directly pointed at
            };
            pointer = Some(cx.types_mut().get_type_pointer_rel(parent, pt, parent_off as i32)?);
        }
        let Some(mut pointer) = pointer else {
            return Ok(if command == 0 { Some(alttype) } else { None });
        };
        if cx.vn(cx.input(op, inslot)?).is_spacebase() {
            let pd = cx.types().get(pointer);
            let target = pd.as_pointer().map(|p| (p.ptrto, p.wordsize));
            if let Some((pptrto, pws)) = target {
                if cx.types().get(pptrto).metatype() == Metatype::Spacebase {
                    let size = pd.size();
                    let unknown = cx.types_mut().get_base(1, Metatype::Unknown)?;
                    pointer = cx.types_mut().get_type_pointer(size, unknown, pws)?;
                }
            }
        }
        Ok(Some(pointer))
    }

    /// Classify how a pointer can propagate through an additive op from input `slot`
    /// (`TypeOpIntAdd::propagateAddPointer`): returns the command and the offset added. `0`: the
    /// offset is zero, `1`: a constant offset, `2`: do not propagate, `3`: an unknown (array) offset.
    /// `sz` is the alignment size of the pointed-to data-type.
    pub fn propagate_add_pointer<C: TypeOpContext + ?Sized>(
        cx: &C,
        op: OpId,
        slot: usize,
        sz: i32,
    ) -> CoreResult<(i32, u64)> {
        let sz = sz as i64;
        match cx.op(op).code() {
            OpCode::CpuiPtradd => {
                if slot != 0 {
                    return Ok((2, 0));
                }
                let constvn = cx.vn(cx.input(op, 1)?);
                let mult = cx.vn(cx.input(op, 2)?).offset();
                if constvn.is_constant() {
                    let off = constvn.offset().wrapping_mul(mult) & calc_mask(constvn.size());
                    return Ok((if off == 0 { 0 } else { 1 }, off));
                }
                if sz != 0 && (mult % sz as u64) != 0 {
                    return Ok((2, 0));
                }
                Ok((3, 0))
            }
            OpCode::CpuiPtrsub => {
                if slot != 0 {
                    return Ok((2, 0));
                }
                let off = cx.vn(cx.input(op, 1)?).offset();
                Ok((if off == 0 { 0 } else { 1 }, off))
            }
            OpCode::CpuiIntAdd => {
                let othervn = cx.vn(cx.input(op, 1 - slot)?);
                // Check if othervn is an offset
                if !othervn.is_constant() {
                    if othervn.is_written() {
                        if let Some(multop) = othervn.def() {
                            if cx.op(multop).code() == OpCode::CpuiIntMult {
                                let constvn = cx.vn(cx.input(multop, 1)?);
                                if constvn.is_constant() {
                                    let mult = constvn.offset();
                                    if mult == calc_mask(constvn.size()) {
                                        // If multiplying by -1, assume this is a pointer
                                        // difference and don't propagate
                                        return Ok((2, 0));
                                    }
                                    if sz != 0 && (mult % sz as u64) != 0 {
                                        return Ok((2, 0));
                                    }
                                }
                                return Ok((3, 0));
                            }
                        }
                    }
                    if sz == 1 {
                        return Ok((3, 0));
                    }
                    return Ok((2, 0));
                }
                // Check if othervn marked as ptr
                let marked_ptr = othervn
                    .temp_type()
                    .is_some_and(|t| cx.types().get(t).metatype() == Metatype::Ptr);
                if marked_ptr {
                    return Ok((2, 0));
                }
                let off = othervn.offset();
                Ok((if off == 0 { 0 } else { 1 }, off))
            }
            _ => Ok((2, 0)),
        }
    }

    /// `TypeOpFloatInt2Float::absorbZext`: the `INT_ZEXT` that produces the (implied) input of a
    /// `FLOAT_INT2FLOAT`, if there is one.
    pub fn absorb_zext<C: TypeOpContext + ?Sized>(cx: &C, op: OpId) -> CoreResult<Option<OpId>> {
        let vn0 = cx.vn(cx.input(op, 0)?);
        if vn0.is_written() && vn0.is_implied() {
            if let Some(zext) = vn0.def() {
                if cx.op(zext).code() == OpCode::CpuiIntZext {
                    return Ok(Some(zext));
                }
            }
        }
        Ok(None)
    }

    /// `TypeOpFloatInt2Float::preferredZextSize`: the size an integer of `in_size` bytes is
    /// extended to before a conversion to floating-point.
    pub fn preferred_zext_size(in_size: i32) -> i32 {
        if in_size < 4 {
            4
        } else if in_size < 8 {
            8
        } else {
            in_size + 1
        }
    }
}
