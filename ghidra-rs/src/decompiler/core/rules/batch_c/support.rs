//! What the batch-c rules need from `Varnode`, `TypeSpacebase` and `Merge` that earlier tasks left
//! out: the read/def-facing data-types, `Varnode::getStructuredType`, the symbol-table side of
//! `TypeSpacebase` (`getMap`, `getSubType`, `nearestArrayedComponent*`) and the list of unmapped
//! `CONCAT` roots that `Merge` will own.

use slotmap::Key;

use crate::decompiler::core::address::Address;
use crate::decompiler::core::database::ScopeId;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{OpId, UnionContext, VarnodeId};
use crate::decompiler::core::space::AddrSpace;
use crate::decompiler::core::types::{Metatype, TypeId};

/// `Varnode::getTypeReadFacing(op)`: the data-type of `v` as read by `op` (resolved if it needs
/// resolution).
///
/// # Errors
/// `op` does not read `v` although the data-type needs resolution.
pub(super) fn type_read(d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, v: VarnodeId, op: OpId) -> CoreResult<TypeId> {
    let ty = d.graph.ir.vbank[v].ty();
    if !env.types.get(ty).needs_resolution() {
        return Ok(ty);
    }
    d.op_context(env).read_facing(v, op)
}

/// `Varnode::getTypeDefFacing()`: the data-type of `v` as written by its defining op.
///
/// # Errors
/// `v` needs resolution but is not written.
pub(super) fn type_def(d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, v: VarnodeId) -> CoreResult<TypeId> {
    let ty = d.graph.ir.vbank[v].ty();
    if !env.types.get(ty).needs_resolution() {
        return Ok(ty);
    }
    d.op_context(env).def_facing(v)
}

/// The metatype of `Varnode::getTypeReadFacing(op)`.
pub(super) fn meta_read(
    d: &mut Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    v: VarnodeId,
    op: OpId,
) -> CoreResult<Metatype> {
    let ty = type_read(d, env, v, op)?;
    Ok(env.types.get(ty).metatype())
}

/// `Varnode::updateType(ct)`, telling the high variable.
pub(super) fn update_type(d: &mut Funcdata, v: VarnodeId, ty: TypeId) -> bool {
    d.highs.set_varnode_type(&mut d.graph.ir.vbank, v, ty)
}

/// `Varnode::getStructuredType`: the data-type of the symbol the varnode is mapped to, or its own,
/// if that data-type is piece-structured (a structure, union or array).
pub(super) fn structured_type(d: &Funcdata, env: &FuncEnvMut<'_, '_>, v: VarnodeId) -> Option<TypeId> {
    let vn = &d.graph.ir.vbank[v];
    let ct = match vn.symbol_entry() {
        Some(e) => env.db.symbol(env.db.entry(e).symbol()).type_id(),
        None => vn.ty(),
    };
    env.types.get(ct).is_piece_structured().then_some(ct)
}

/// The pointer data (`ptrto`, `wordsize`) of a pointer data-type, or an error if it is not one.
pub(super) fn pointer_parts(env: &FuncEnvMut<'_, '_>, ct: TypeId) -> CoreResult<(TypeId, u32)> {
    env.types
        .get(ct)
        .as_pointer()
        .map(|p| (p.ptrto, p.wordsize))
        .ok_or_else(|| CoreError::low("Expecting a pointer data-type"))
}

// ---- TypeSpacebase ---------------------------------------------------------------------------------

/// `TypeSpacebase::getMap`: the scope a spacebase data-type indexes, the global one, or the local
/// scope of the function whose frame it describes. A frame that belongs to *another* function
/// resolves in the global scope (`Funcdata` only has its own scope).
///
/// # Errors
/// `sb` is not a spacebase data-type, or there is no global scope.
pub(super) fn spacebase_map(d: &Funcdata, env: &FuncEnvMut<'_, '_>, sb: TypeId) -> CoreResult<ScopeId> {
    let sbd = env.types.get(sb).as_spacebase().ok_or_else(|| CoreError::low("Not a spacebase data-type"))?;
    let localframe = sbd.localframe;
    let mut scope = env.db.global_scope().ok_or_else(|| CoreError::low("No global scope"))?;
    if !localframe.is_invalid() {
        let own = env
            .db
            .query_function(scope, &localframe)
            .and_then(|fsym| env.db.function_of(fsym))
            .is_some_and(|f| f == d.id());
        if own {
            if let Some(local) = d.scope_local() {
                scope = local;
            }
        }
    }
    Ok(scope)
}

/// The address a spacebase offset (in bytes, as `getSubType` is called) refers to:
/// `glb->resolveConstant(spaceid, byteToAddress(off), -1, nullPoint)`.
fn spacebase_address(env: &FuncEnvMut<'_, '_>, sb: TypeId, off: i64) -> CoreResult<Address> {
    let sbd = env.types.get(sb).as_spacebase().ok_or_else(|| CoreError::low("Not a spacebase data-type"))?;
    let space = sbd.space;
    let ws = env.arch.spaces().space(space).word_size();
    let addr_off = AddrSpace::byte_to_address(off as u64, ws);
    Ok(env.arch.resolve_constant(space, addr_off, -1, &Address::invalid())?.address)
}

/// `TypeSpacebase::getSubType`: the data-type of the symbol containing the byte offset `off` of
/// the space and the offset into it. With no symbol there, an `unknown` byte at offset 0.
///
/// # Errors
/// `sb` is not a spacebase data-type, or an address or data-type cannot be built.
pub(super) fn spacebase_sub_type(
    d: &Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    sb: TypeId,
    off: i64,
) -> CoreResult<(TypeId, i64)> {
    let scope = spacebase_map(d, env, sb)?;
    let addr = spacebase_address(env, sb, off)?;
    // Assume the symbol being referenced is address tied, so there is no point of context
    match env.db.query_container(scope, &addr, 1, &Address::invalid()) {
        None => Ok((env.types.get_base(1, Metatype::Unknown)?, 0)),
        Some(e) => {
            let entry = env.db.entry(e);
            let newoff = (addr.offset.wrapping_sub(entry.addr().offset) as i64).wrapping_add(entry.offset() as i64);
            Ok((env.db.symbol(entry.symbol()).type_id(), newoff))
        }
    }
}

/// `TypeSpacebase::nearestArrayedComponentBackward`: `(distance, newoff, element size)`, or `None`
/// for `-1`.
///
/// # Errors
/// As [`spacebase_sub_type`].
pub(super) fn spacebase_nearest_backward(
    d: &Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    sb: TypeId,
    off: i64,
    max: i64,
) -> CoreResult<Option<(i64, i64, i64)>> {
    let (sub, newoff) = spacebase_sub_type(d, env, sb, off)?;
    Ok(match env.types.nearest_arrayed_component_backward(sub, newoff, max) {
        Some((distance, _dummy, el_size)) if distance <= max => Some((distance, newoff, el_size)),
        _ => None,
    })
}

/// `TypeSpacebase::nearestArrayedComponentForward`: `(distance, newoff, element size)`, or `None`
/// for `-1`.
///
/// # Errors
/// As [`spacebase_sub_type`].
pub(super) fn spacebase_nearest_forward(
    d: &Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    sb: TypeId,
    off: i64,
    max: i64,
) -> CoreResult<Option<(i64, i64, i64)>> {
    let scope = spacebase_map(d, env, sb)?;
    let addr = spacebase_address(env, sb, off)?;
    let ws = {
        let space = env.types.get(sb).as_spacebase().map(|s| s.space).ok_or_else(|| CoreError::low("Not a spacebase"))?;
        env.arch.spaces().space(space).word_size()
    };
    let smallest = env.db.query_container(scope, &addr, 1, &Address::invalid());
    let next_addr;
    match smallest.filter(|&e| env.db.entry(e).offset() == 0) {
        None => {
            next_addr = addr.add(env.arch.spaces(), 32);
        }
        Some(e) => {
            let (sym_ty, entry_addr, entry_size) = {
                let entry = env.db.entry(e);
                (env.db.symbol(entry.symbol()).type_id(), *entry.addr(), entry.size())
            };
            let struct_off = addr.offset.wrapping_sub(entry_addr.offset) as i64;
            if let Some((distance, _dummy, el_size)) = env.types.nearest_arrayed_component_forward(sym_ty, struct_off, max) {
                if distance > max {
                    return Ok(None);
                }
                return Ok(Some((distance, struct_off, el_size)));
            }
            let sz = AddrSpace::byte_to_address_int(entry_size as i64, ws);
            next_addr = entry_addr.add(env.arch.spaces(), sz);
        }
    }
    if next_addr < addr {
        return Ok(None); // Don't let the address wrap
    }
    let Some(e) = env.db.query_container(scope, &next_addr, 1, &Address::invalid()) else { return Ok(None) };
    if env.db.entry(e).offset() != 0 {
        return Ok(None);
    }
    let (sym_ty, entry_off) = {
        let entry = env.db.entry(e);
        (env.db.symbol(entry.symbol()).type_id(), entry.addr().offset)
    };
    let newoff = addr.offset.wrapping_sub(entry_off) as i64;
    if let Some((distance, _dummy, el_size)) = env.types.nearest_arrayed_component_forward(sym_ty, 0, max) {
        let distance = distance - newoff;
        if distance > max {
            return Ok(None);
        }
        return Ok(Some((distance, newoff, el_size)));
    }
    Ok(None)
}

/// `Datatype::getSubType(off)` for any data-type, answering a spacebase from the symbol table.
///
/// # Errors
/// A data-type or address cannot be built.
pub(super) fn sub_type(
    d: &Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    ct: TypeId,
    off: i64,
) -> CoreResult<Option<(TypeId, i64)>> {
    if env.types.get(ct).metatype() == Metatype::Spacebase {
        return spacebase_sub_type(d, env, ct, off).map(Some);
    }
    env.types.get_sub_type(ct, off)
}

/// `TypePointer::isPtrsubMatching(off, extra, multiplier)` for the data-type `ty`: the factory's
/// own version, except that a pointer into a spacebase data-type (which needs the symbol table to
/// find its component) is answered here.
///
/// # Errors
/// A data-type or address cannot be built.
pub(super) fn ptrsub_matching(
    d: &Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    ty: TypeId,
    off: i64,
    extra: i64,
    multiplier: i64,
) -> CoreResult<bool> {
    let dt = env.types.get(ty);
    // A relative pointer with no stripped form has its own rule (`TypePointerRel::isPtrsubMatching`)
    let rel_own_rule = dt.as_pointer_rel().is_some_and(|r| r.stripped.is_none());
    let (ptrto, wordsize) = match dt.as_pointer() {
        Some(p) if !rel_own_rule => (p.ptrto, p.wordsize),
        _ => return env.types.is_ptrsub_matching(ty, off, extra, multiplier),
    };
    if env.types.get(ptrto).metatype() != Metatype::Spacebase {
        return env.types.is_ptrsub_matching(ty, off, extra, multiplier);
    }
    let newoff = AddrSpace::address_to_byte_int(off, wordsize);
    let (sub, newoff) = spacebase_sub_type(d, env, ptrto, newoff)?;
    if newoff != 0 {
        return Ok(false);
    }
    let extra = AddrSpace::address_to_byte_int(extra, wordsize);
    if env.types.get(sub).metatype() == Metatype::Code {
        // When the pointer targets inside a function, consider PTRSUB to be suitable when the
        // extra is non-negative, as the size cannot be used (it is always 1).
        if extra < 0 {
            return Ok(false);
        }
    } else if (extra < 0 || extra >= env.types.get(sub).size() as i64) && !env.types.test_for_array_slack(sub, extra) {
        return Ok(false);
    }
    Ok(true)
}

/// The identity of the symbol entry mapping `v`, as `PieceNode` compares the C++ `SymbolEntry *`.
pub(super) fn entry_key(d: &Funcdata, v: VarnodeId) -> Option<u64> {
    d.graph.ir.vbank[v].symbol_entry().map(|e| e.data().as_ffi())
}

impl Funcdata {
    /// Note `vn` as the root of a `CONCAT` tree that is not mapped to a symbol
    /// (`Merge::registerProtoPartialRoot`): the defining op is remembered, for `Merge` to take with
    /// [`take_proto_partial_roots`](Self::take_proto_partial_roots).
    ///
    /// # Errors
    /// `vn` is not written.
    pub fn register_proto_partial_root(&mut self, vn: VarnodeId) -> CoreResult<()> {
        let def = self.graph.ir.vbank[vn].def().ok_or_else(|| CoreError::low("Proto-partial root is not written"))?;
        self.proto_partial_roots.push(def);
        Ok(())
    }

    /// The roots registered since the last call, in order (`Merge::protoPartial`, which it clears
    /// when it has used them).
    pub fn take_proto_partial_roots(&mut self) -> Vec<OpId> {
        std::mem::take(&mut self.proto_partial_roots)
    }
}
