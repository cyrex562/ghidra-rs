//! The union-resolution entry points that `type.cc` declares as virtual methods of the data-types
//! (`resolveInFlow`, `findResolve`, `resolveTruncation`, `findTruncation`,
//! `TypeStruct::scoreSingleComponent`).
//!
//! In C++ they are methods of `Datatype` subclasses that reach the function through the op. Here
//! the kind is a `match` and the function is the [`UnionContext`] (the shape decision of D3b: a
//! method that looks through components needs the factory, and these also need the function's
//! union cache). A data-type with no behaviour of its own for them (the base `Datatype`) resolves
//! to itself. See `docs/decompiler-shapes.md` (DY).

use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::types::{DatatypeKind, Metatype, TypeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::ids::OpId;
use super::union_resolve::{ResolvedUnion, UnionContext};
use super::union_score::ScoreUnionFields;

/// The data-type that `ty` resolves to for the access (`op`, `slot`) if a resolution has already
/// been calculated; otherwise a kind-specific default (`Datatype::findResolve`).
///
/// A union, partial union or pointer to a union defaults to itself (or its stripped form), a
/// structure to its first field, an array to its element.
///
/// # Errors
/// None for data-types of a well-formed factory.
pub fn find_resolve<C: UnionContext + ?Sized>(
    cx: &C,
    ty: TypeId,
    op: OpId,
    slot: i32,
) -> CoreResult<TypeId> {
    let types = cx.types();
    let dt = types.get(ty);
    let fallback = match dt.kind() {
        DatatypeKind::Pointer(p) => {
            if types.get(p.ptrto).metatype() != Metatype::Union {
                return Ok(ty);
            }
            ty
        }
        DatatypeKind::PointerRel(r) => {
            if types.get(r.ptr.ptrto).metatype() != Metatype::Union {
                return Ok(ty);
            }
            ty
        }
        DatatypeKind::Array(a) => a.arrayof, // If not calculated before, assume referring to the element
        DatatypeKind::Struct(s) => s.fields.first().map_or(ty, |f| f.ty), // ... to the field
        DatatypeKind::Union(_) => ty,
        DatatypeKind::PartialUnion(p) => p.stripped,
        DatatypeKind::Base
        | DatatypeKind::Char
        | DatatypeKind::Unicode
        | DatatypeKind::Void
        | DatatypeKind::Enum(_)
        | DatatypeKind::Code(_)
        | DatatypeKind::Spacebase(_)
        | DatatypeKind::PartialStruct(_)
        | DatatypeKind::PartialEnum(_) => return Ok(ty),
    };
    Ok(cx.get_union_field(ty, op, slot).map_or(fallback, |r| r.datatype()))
}

/// For certain data-types, particularly *union*, variables of that data-type are transformed into
/// a sub-type depending on the particular use. Each read (`slot >= 0`) or write (`slot == -1`) of
/// the variable may use a different sub-type. This returns the particular sub-type required based
/// on the op, calculating and caching it if necessary (`Datatype::resolveInFlow`).
///
/// # Errors
/// An op without the expected inputs, or a failure creating data-types.
pub fn resolve_in_flow<C: UnionContext + ?Sized>(
    cx: &mut C,
    ty: TypeId,
    op: OpId,
    slot: i32,
) -> CoreResult<TypeId> {
    enum Plan {
        Itself,
        PointerToUnion,
        SingleComponent,
        Union,
        PartialUnion,
    }
    let plan = {
        let types = cx.types();
        match types.get(ty).kind() {
            DatatypeKind::Pointer(p) => {
                if types.get(p.ptrto).metatype() == Metatype::Union {
                    Plan::PointerToUnion
                } else {
                    Plan::Itself
                }
            }
            DatatypeKind::PointerRel(r) => {
                if types.get(r.ptr.ptrto).metatype() == Metatype::Union {
                    Plan::PointerToUnion
                } else {
                    Plan::Itself
                }
            }
            DatatypeKind::Array(_) | DatatypeKind::Struct(_) => Plan::SingleComponent,
            DatatypeKind::Union(_) => Plan::Union,
            DatatypeKind::PartialUnion(_) => Plan::PartialUnion,
            DatatypeKind::Base
            | DatatypeKind::Char
            | DatatypeKind::Unicode
            | DatatypeKind::Void
            | DatatypeKind::Enum(_)
            | DatatypeKind::Code(_)
            | DatatypeKind::Spacebase(_)
            | DatatypeKind::PartialStruct(_)
            | DatatypeKind::PartialEnum(_) => Plan::Itself,
        }
    };
    match plan {
        Plan::Itself => Ok(ty),
        Plan::PointerToUnion => {
            if let Some(res) = cx.get_union_field(ty, op, slot) {
                return Ok(res.datatype());
            }
            let addr = cx.obank()[op].addr();
            if let Some(res) = cx.get_address_based_union_field(ty, &addr) {
                let resolve = ResolvedUnion::with_field(cx.types_mut(), ty, res.field_num())?;
                cx.set_union_field(ty, op, slot, resolve);
                return Ok(resolve.datatype());
            }
            let score = ScoreUnionFields::for_edge(cx, ty, op, slot)?;
            cx.set_union_field(ty, op, slot, *score.result());
            Ok(score.result().datatype())
        }
        Plan::SingleComponent => {
            if let Some(res) = cx.get_union_field(ty, op, slot) {
                return Ok(res.datatype());
            }
            let field_num = score_single_component(cx, ty, op, slot)?;
            let comp_fill = ResolvedUnion::with_field(cx.types_mut(), ty, field_num)?;
            cx.set_union_field(ty, op, slot, comp_fill);
            Ok(comp_fill.datatype())
        }
        Plan::Union => {
            if let Some(res) = cx.get_union_field(ty, op, slot) {
                return Ok(res.datatype());
            }
            let addr = cx.obank()[op].addr();
            if let Some(res) = cx.get_address_based_union_field(ty, &addr) {
                let resolve = ResolvedUnion::with_field(cx.types_mut(), ty, res.field_num())?;
                // C++ stores the address based record itself, but returns the rebuilt one
                cx.set_union_field(ty, op, slot, res);
                return Ok(resolve.datatype());
            }
            let score = ScoreUnionFields::for_edge(cx, ty, op, slot)?;
            cx.set_union_field(ty, op, slot, *score.result());
            Ok(score.result().datatype())
        }
        Plan::PartialUnion => resolve_partial_union(cx, ty, op, slot),
    }
}

/// `TypePartialUnion::resolveInFlow`.
fn resolve_partial_union<C: UnionContext + ?Sized>(
    cx: &mut C,
    ty: TypeId,
    op: OpId,
    slot: i32,
) -> CoreResult<TypeId> {
    if let Some(res) = cx.get_union_field(ty, op, slot) {
        return Ok(res.datatype());
    }
    let (container, offset, stripped, size) = {
        let dt = cx.types().get(ty);
        let p = dt.as_partial_union().ok_or_else(|| CoreError::low("Expecting a partial union"))?;
        (p.container, p.offset, p.stripped, dt.size())
    };
    let mut cur_type = Some(container);
    let mut cur_off = offset as i64;
    while let Some(c) = cur_type {
        if cx.types().get(c).size() <= size {
            break;
        }
        match cx.types().get(c).metatype() {
            Metatype::PartialUnion => {
                let (parent, poff) = {
                    let p = cx
                        .types()
                        .get(c)
                        .as_partial_union()
                        .ok_or_else(|| CoreError::low("Expecting a partial union"))?;
                    (p.container, p.offset as i64)
                };
                cur_off += poff;
                let field = resolve_truncation(cx, parent, cur_off, op, slot)?;
                cur_type = None;
                if let Some((idx, _)) = field {
                    let fty = union_field_type(cx, parent, idx)?;
                    cur_type = cx.types_mut().get_exact_piece(fty, cur_off as i32, size)?;
                }
                cur_off = 0;
            }
            Metatype::Union => {
                let field = resolve_truncation(cx, c, cur_off, op, slot)?;
                cur_type = None;
                if let Some((idx, newoff)) = field {
                    let fty = union_field_type(cx, c, idx)?;
                    // C++ passes `curOff` as the in/out parameter, then asks for the piece at it
                    cur_off = newoff;
                    cur_type = cx.types_mut().get_exact_piece(fty, cur_off as i32, size)?;
                }
                cur_off = 0;
            }
            _ => {
                // Should never reach here
                cur_type = None;
                break;
            }
        }
    }
    let res = match cur_type {
        Some(t) if cx.types().get(t).size() == size => t,
        _ => stripped,
    };
    cx.update_union_field(ty, op, slot, res);
    Ok(res)
}

fn union_field_type<C: UnionContext + ?Sized>(cx: &C, union_ty: TypeId, idx: usize) -> CoreResult<TypeId> {
    cx.types()
        .get(union_ty)
        .as_union()
        .and_then(|u| u.fields.get(idx))
        .map(|f| f.ty)
        .ok_or_else(|| CoreError::low("Union field does not exist"))
}

/// Resolve which union field is being used for a given op when a truncation is involved
/// (`Datatype::resolveTruncation`, for `TYPE_UNION` and `TYPE_PARTIALUNION`).
///
/// This applies when a varnode is backed by a larger symbol with a union data-type, or if the
/// varnode is produced by a `SUBPIECE` whose input has a union data-type. Scoring is done to
/// compute the best field and the result is cached with the function. Returns the index of the
/// field of the union best associated with the truncation and the offset left to resolve within
/// it, or `None` if there is no appropriate field. `slot` is either the input slot of the reading
/// op or the artificial `SUBPIECE` slot 1. Any other data-type has no field to return.
///
/// # Errors
/// An op without the expected inputs, or a failure creating data-types.
pub fn resolve_truncation<C: UnionContext + ?Sized>(
    cx: &mut C,
    ty: TypeId,
    offset: i64,
    op: OpId,
    slot: i32,
) -> CoreResult<Option<(usize, i64)>> {
    match cx.types().get(ty).kind() {
        DatatypeKind::PartialUnion(p) => {
            let (container, poff) = (p.container, p.offset as i64);
            resolve_truncation(cx, container, offset + poff, op, slot)
        }
        DatatypeKind::Union(_) => {
            let field_offset = |cx: &C, idx: usize| -> CoreResult<i32> {
                cx.types()
                    .get(ty)
                    .as_union()
                    .and_then(|u| u.fields.get(idx))
                    .map(|f| f.offset)
                    .ok_or_else(|| CoreError::low("Union field does not exist"))
            };
            let mut res = cx.get_union_resolution(ty, op, slot);
            if res.is_none() {
                let addr = cx.obank()[op].addr();
                res = cx.get_address_based_union_field(ty, &addr);
                if let Some(r) = res {
                    cx.set_union_field(ty, op, slot, r);
                }
            }
            if let Some(r) = res {
                if r.field_num() >= 0 {
                    let idx = r.field_num() as usize;
                    return Ok(Some((idx, offset - field_offset(cx, idx)? as i64)));
                }
            } else if cx.obank()[op].code() == OpCode::CpuiSubpiece && slot == 1 {
                // The slot is artificial in this case
                let score = ScoreUnionFields::for_subpiece(cx, ty, offset as i32, op)?;
                cx.set_union_field(ty, op, slot, *score.result());
                if score.result().field_num() >= 0 {
                    return Ok(Some((score.result().field_num() as usize, 0)));
                }
            } else {
                let score = ScoreUnionFields::for_truncation(cx, ty, offset as i32, op, slot)?;
                cx.set_union_field(ty, op, slot, *score.result());
                if score.result().field_num() >= 0 {
                    let idx = score.result().field_num() as usize;
                    return Ok(Some((idx, offset - field_offset(cx, idx)? as i64)));
                }
            }
            Ok(None)
        }
        _ => Ok(None),
    }
}

/// Find an immediate sub-field of a data-type given a byte range of `sz` bytes at `off`
/// (`Datatype::findTruncation`): the index of the containing field and the renormalised offset.
///
/// This applies to structures, unions and partial unions. For the unions the field may depend on
/// the op extracting or writing the value; no new scoring is done, but a cached result is
/// returned.
///
/// # Errors
/// A malformed partial union.
pub fn find_truncation<C: UnionContext + ?Sized>(
    cx: &C,
    ty: TypeId,
    off: i64,
    sz: i32,
    op: OpId,
    slot: i32,
) -> CoreResult<Option<(usize, i64)>> {
    match cx.types().get(ty).kind() {
        DatatypeKind::Struct(_) => cx.types().find_truncation(ty, off, sz),
        DatatypeKind::PartialUnion(p) => {
            let (container, poff) = (p.container, p.offset as i64);
            find_truncation(cx, container, off + poff, sz, op, slot)
        }
        DatatypeKind::Union(_) => {
            // No new scoring is done, but if a cached result is available, return it.
            if let Some(res) = cx.get_union_resolution(ty, op, slot) {
                if res.field_num() >= 0 {
                    let idx = res.field_num() as usize;
                    let field = cx
                        .types()
                        .get(ty)
                        .as_union()
                        .and_then(|u| u.fields.get(idx))
                        .ok_or_else(|| CoreError::low("Union field does not exist"))?;
                    let newoff = off - field.offset as i64;
                    if newoff + sz as i64 > cx.types().get(field.ty).size() as i64 {
                        return Ok(None); // Truncation spans more than one field
                    }
                    return Ok(Some((idx, newoff)));
                }
            }
            Ok(None)
        }
        _ => Ok(None),
    }
}

/// Determine the best type fit for a given use of a data-type with a single component that fills
/// it entirely (`TypeStruct::scoreSingleComponent`).
///
/// The varnode can be resolved either by naming the data-type or naming the component. Returns `0`
/// for the component or `-1` for the data-type. `slot` is -1 if the varnode is an output or the
/// input slot.
///
/// # Errors
/// An op without the expected inputs.
pub fn score_single_component<C: UnionContext + ?Sized>(
    cx: &C,
    parent: TypeId,
    op: OpId,
    slot: i32,
) -> CoreResult<i32> {
    let missing = || CoreError::low("Op has a missing varnode");
    let o = &cx.obank()[op];
    let code = o.code();
    if code == OpCode::CpuiCopy || code == OpCode::CpuiIndirect {
        let vn = if slot == 0 { o.output() } else { o.input(0) }.ok_or_else(missing)?;
        let v = &cx.vbank()[vn];
        if v.is_type_lock() && v.ty() == parent {
            return Ok(-1); // COPY of the structure directly, use whole structure
        }
    } else if (code == OpCode::CpuiLoad && slot == -1) || (code == OpCode::CpuiStore && slot == 2) {
        let vn = o.input(1).ok_or_else(missing)?;
        if cx.vbank()[vn].is_type_lock() {
            let ct = cx.read_facing(vn, op)?;
            let dt = cx.types().get(ct);
            if dt.metatype() == Metatype::Ptr && dt.as_pointer().is_some_and(|p| p.ptrto == parent) {
                return Ok(-1); // LOAD or STORE of the structure directly, use whole structure
            }
        }
    } else if o.is_call() {
        if let Some(fc) = cx.call_proto(op) {
            let mut param: Option<TypeId> = None;
            if slot >= 1 && fc.input_locked {
                param = fc.param_types.get(slot as usize - 1).copied();
            } else if slot < 0 && fc.output_locked {
                param = fc.output_type;
            }
            if param == Some(parent) {
                return Ok(-1); // Function signature refers to parent directly, resolve to parent
            }
        }
    }
    Ok(0) // In all other cases resolve to the component
}
