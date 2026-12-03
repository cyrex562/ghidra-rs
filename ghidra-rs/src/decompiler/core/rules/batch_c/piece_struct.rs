//! `RulePieceStructure`: concatenating structure pieces gets printed as explicit write statements.

use crate::decompiler::core::action::Rule;
use crate::decompiler::core::address::{calc_mask, count_leading_zeros};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::varnode_flags as vf;
use crate::decompiler::core::ir::{resolve_in_flow, OpId, PieceNode, UnionContext, VarnodeId};
use crate::decompiler::core::types::{Metatype, TypeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::support::{entry_key, structured_type, type_read, update_type};
use super::{code, def_of, inp, is_const, off_of, outp, po, size_of, vn};

rule_struct!(
    /// Concatenating structure pieces gets printed as explicit write statements
    /// (`RulePieceStructure`).
    ///
    /// Set properties so that a `CONCAT` expression like `v = CONCAT(CONCAT(v1,v2),CONCAT(v3,v4))`
    /// gets rendered as a sequence of separate write statements: `v.field1 = v1; v.field2 = v2;
    /// v.field3 = v3; v.field4 = v4;`
    RulePieceStructure,
    "piecestructure"
);

/// Find the base structure or array data-type that the given varnode is part of
/// (`determineDatatype`). If the varnode's data-type is already a structure or array, that
/// data-type; if the varnode is part of a known symbol, the symbol's. The starting byte offset of
/// the varnode within the structure or array is passed back in `base_offset`.
fn determine_datatype(
    d: &Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    v: VarnodeId,
    base_offset: &mut i32,
) -> CoreResult<Option<TypeId>> {
    let Some(ct) = structured_type(d, env, v) else { return Ok(None) };
    let vsize = size_of(d, v);
    let ctsize = env.types.get(ct).size();
    if ctsize != vsize {
        // v is a partial
        let entry = vn(d, v)
            .symbol_entry()
            .ok_or_else(|| CoreError::low("Structured partial varnode has no symbol entry"))?;
        let (entry_addr, entry_offset) = {
            let e = env.db.entry(entry);
            if e.is_dynamic() {
                return Ok(None); // A dynamic entry has no address of its own to measure the offset from
            }
            (*e.addr(), e.offset())
        };
        let Some(off) = vn(d, v).addr().overlap(env.arch.spaces(), 0, &entry_addr, ctsize) else {
            return Ok(None);
        };
        *base_offset = off + entry_offset;
        // Find concrete sub-type that matches the size of the varnode
        let mut sub_type = Some(ct);
        let mut sub_offset = i64::from(*base_offset);
        while let Some(st) = sub_type {
            if env.types.get(st).size() <= vsize {
                break;
            }
            match env.types.get_sub_type(st, sub_offset)? {
                Some((t, o)) => {
                    sub_type = Some(t);
                    sub_offset = o;
                }
                None => sub_type = None,
            }
        }
        if let Some(st) = sub_type {
            if env.types.get(st).size() == vsize && sub_offset == 0 {
                // If there is a concrete sub-type
                if !env.types.get(st).is_piece_structured() {
                    // and the concrete sub-type is not a structured type itself
                    return Ok(None); // don't split out CONCAT forming the sub-type
                }
            }
        }
    } else {
        *base_offset = 0;
    }
    Ok(Some(ct))
}

/// For a structured data-type, determine if the given range spans multiple elements: `true` unless
/// the range falls within a single non-structured element (`spanningRange`).
fn spanning_range(env: &mut FuncEnvMut<'_, '_>, ct: TypeId, offset: i32, size: i32) -> CoreResult<bool> {
    if offset + size > env.types.get(ct).size() {
        return Ok(false);
    }
    let mut ct = ct;
    let mut new_off = i64::from(offset);
    loop {
        match env.types.get_sub_type(ct, new_off)? {
            None => return Ok(true), // Don't know what it spans, assume multiple
            Some((t, o)) => {
                ct = t;
                new_off = o;
            }
        }
        if new_off + i64::from(size) > i64::from(env.types.get(ct).size()) {
            return Ok(true); // Spans more than 1
        }
        if !env.types.get(ct).is_piece_structured() {
            break;
        }
    }
    Ok(false)
}

/// Convert an `INT_ZEXT` operation to a `PIECE` with a zero constant as the first parameter
/// (`convertZextToPiece`). The caller provides a parent data-type `ct` and an offset into it
/// corresponding to the *output* of the `INT_ZEXT`. The zero varnode is assigned a data-type based
/// on the parent data-type and a computed offset. `true` if the `INT_ZEXT` was converted.
fn convert_zext_to_piece(
    d: &mut Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    zext: OpId,
    ct: TypeId,
    offset: i32,
) -> CoreResult<bool> {
    let outvn = outp(d, zext)?;
    let invn = inp(d, zext, 0)?;
    if is_const(d, invn) {
        return Ok(false);
    }
    let sz = size_of(d, outvn) - size_of(d, invn);
    if sz > 8 {
        return Ok(false);
    }
    let big = env.arch.spaces().space(vn(d, outvn).space()).is_big_endian();
    let offset = offset + if big { 0 } else { size_of(d, invn) };
    let mut new_off = i64::from(offset);
    let mut cur = Some(ct);
    while let Some(c) = cur {
        if env.types.get(c).size() <= sz {
            break;
        }
        match env.types.get_sub_type(c, new_off)? {
            Some((t, o)) => {
                cur = Some(t);
                new_off = o;
            }
            None => cur = None,
        }
    }
    let zerovn = d.new_constant(env, sz, 0)?;
    if let Some(c) = cur {
        if env.types.get(c).size() == sz {
            update_type(d, zerovn, c);
        }
    }
    d.op_set_opcode(zext, OpCode::CpuiPiece);
    d.op_insert_input(env, zext, zerovn, 0)?;
    let in_ty = vn(d, invn).ty();
    if env.types.get(in_ty).needs_resolution() {
        d.op_context(env).inherit_union_field(in_ty, zext, 1, zext, 0); // Transfer invn's resolution to slot 1
    }
    Ok(true)
}

/// Search for leaves in the `CONCAT` tree defined by an `INT_ZEXT` operation and convert them to
/// `PIECE`. The tree can be extended through an `INT_ZEXT` if the extension's output crosses
/// multiple fields of the parent data-type (`findReplaceZext`). `true` if any replacement was made.
fn find_replace_zext(
    d: &mut Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    stack: &[PieceNode],
    structured: TypeId,
) -> CoreResult<bool> {
    let mut change = false;
    for node in stack {
        if !node.is_leaf() {
            continue;
        }
        let Some(v) = node.varnode(&d.graph.ir.obank) else { continue };
        let Some(op) = def_of(d, v) else { continue };
        if code(d, op) != OpCode::CpuiIntZext {
            continue;
        }
        if !spanning_range(env, structured, node.type_offset(), size_of(d, v))? {
            continue;
        }
        if convert_zext_to_piece(d, env, op, structured, node.type_offset())? {
            change = true;
        }
    }
    Ok(change)
}

/// Return `true` if the two given `root` and `leaf` should be part of different symbols
/// (`separateSymbol`). A leaf in a `CONCAT` tree can be in a separate symbol from the root if it is
/// a parameter or a separate root.
fn separate_symbol(d: &Funcdata, env: &FuncEnvMut<'_, '_>, root: VarnodeId, leaf: VarnodeId) -> CoreResult<bool> {
    if vn(d, root).symbol_entry() != vn(d, leaf).symbol_entry() {
        return Ok(true); // Forced to be different symbols
    }
    if vn(d, root).is_addr_tied() {
        return Ok(false);
    }
    let Some(op) = def_of(d, leaf) else { return Ok(true) }; // Assume to be different symbols
    if vn(d, leaf).is_proto_partial() {
        return Ok(true); // Already in another tree
    }
    if po(d, op).is_marker() {
        return Ok(true); // Leaf is not defined locally
    }
    if code(d, op) != OpCode::CpuiPiece {
        return Ok(false);
    }
    if env.types.get(vn(d, leaf).ty()).is_piece_structured() {
        return Ok(true); // Would be a separate root
    }
    Ok(false)
}

impl Rule for RulePieceStructure {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiPiece, OpCode::CpuiIntZext]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        if po(d, op).is_partial_root() {
            return Ok(0); // Check if CONCAT tree already been visited
        }
        let outvn = outp(d, op)?;
        let mut base_offset = 0;
        let Some(ct) = determine_datatype(d, env, outvn, &mut base_offset)? else { return Ok(0) };

        if code(d, op) == OpCode::CpuiIntZext {
            let out_ty = vn(d, outvn).ty();
            return Ok(i32::from(convert_zext_to_piece(d, env, op, out_ty, 0)?));
        }
        // Check if outvn is really the root of the tree
        if let Some(zext) = vn(d, outvn).lone_descend() {
            if code(d, zext) == OpCode::CpuiPiece {
                return Ok(0); // More PIECEs below us, not a root
            }
            if code(d, zext) == OpCode::CpuiIntZext {
                // Extension of a structured data-type, convert extension to PIECE first
                let zout_ty = vn(d, outp(d, zext)?).ty();
                return Ok(i32::from(convert_zext_to_piece(d, env, zext, zout_ty, 0)?));
            }
        }

        let mut stack: Vec<PieceNode> = Vec::new();
        loop {
            PieceNode::gather_pieces(
                &mut stack,
                outvn,
                op,
                base_offset,
                base_offset,
                &d.graph.ir.vbank,
                &d.graph.ir.obank,
                env.arch.spaces(),
                &|v| entry_key(d, v),
            );
            if !find_replace_zext(d, env, &stack, ct)? {
                // Check for INT_ZEXT leaves that need to be converted to PIECEs
                break;
            }
            stack.clear(); // If we found some, regenerate the tree
        }

        d.graph.ir.obank[op].set_partial_root();
        let mut any_addr_tied = vn(d, outvn).is_addr_tied();
        let base_addr = vn(d, outvn).addr().sub(env.arch.spaces(), i64::from(base_offset));
        for node in &stack {
            let v = node.varnode(&d.graph.ir.obank).ok_or_else(|| CoreError::low("Piece node has no varnode"))?;
            let vsize = size_of(d, v);
            let mut addr = base_addr.add(env.arch.spaces(), i64::from(node.type_offset()));
            addr.renormalize(env.arch.spaces_mut(), vsize)?; // Allow for possible join address
            if vn(d, v).addr() == addr && (!node.is_leaf() || !separate_symbol(d, env, outvn, v)?) {
                // Varnode already has correct address and will be part of the same symbol as root
                // so we don't need to change the storage or insert a COPY
                if !vn(d, v).is_addr_tied() && !vn(d, v).is_proto_partial() {
                    d.highs.set_varnode_flags(&mut d.graph.ir.vbank, v, vf::PROTO_PARTIAL);
                }
                any_addr_tied = any_addr_tied || vn(d, v).is_addr_tied();
                continue;
            }
            if node.is_leaf() {
                let at = po(d, node.op()).addr();
                let copy_op = d.new_op(1, at);
                let new_vn = d.new_varnode_out(env, vsize, &addr, copy_op)?;
                // Its possible newVn is addrtied, even if vn isn't
                any_addr_tied = any_addr_tied || vn(d, new_vn).is_addr_tied();
                let new_type = match env.types.get_exact_piece(ct, node.type_offset(), vsize)? {
                    Some(t) => t,
                    None => vn(d, v).ty(),
                };
                update_type(d, new_vn, new_type);
                d.op_set_opcode(copy_op, OpCode::CpuiCopy);
                d.op_set_input(env, copy_op, v, 0)?;
                d.op_set_input(env, node.op(), new_vn, node.slot())?;
                d.op_insert_before(copy_op, node.op())?;
                let vty = vn(d, v).ty();
                if env.types.get(vty).needs_resolution() {
                    // Inherit PIECE's read resolution for COPY's read
                    d.op_context(env).inherit_union_field(vty, copy_op, 0, node.op(), node.slot() as i32);
                }
                if env.types.get(new_type).needs_resolution() {
                    // If the piece represents part of a union, resolve it
                    resolve_in_flow(&mut d.op_context(env), new_type, copy_op, -1)?;
                }
                if !vn(d, new_vn).is_addr_tied() {
                    d.highs.set_varnode_flags(&mut d.graph.ir.vbank, new_vn, vf::PROTO_PARTIAL);
                }
            } else {
                // Reaching here we know vn is NOT addrtied and has a lone descendant
                // We completely replace the Varnode with one having the correct storage
                let def_op = vn(d, v).def().ok_or_else(|| CoreError::low("Internal piece is not written"))?;
                let lone_op = vn(d, v)
                    .lone_descend()
                    .ok_or_else(|| CoreError::low("Internal piece has more than one descendant"))?;
                let slot = po(d, lone_op).get_slot(v).ok_or_else(|| CoreError::low("Op does not read its input"))?;
                let vty = vn(d, v).ty();
                let new_vn = d.new_varnode(env, vsize, &addr, Some(vty))?;
                d.op_set_output(env, def_op, new_vn)?;
                d.op_set_input(env, lone_op, new_vn, slot)?;
                d.delete_varnode(v)?;
                if !vn(d, new_vn).is_addr_tied() {
                    d.highs.set_varnode_flags(&mut d.graph.ir.vbank, new_vn, vf::PROTO_PARTIAL);
                }
            }
        }
        if !any_addr_tied {
            d.register_proto_partial_root(outvn)?;
        }
        Ok(1)
    }
}

rule_struct!(
    /// Convert `and(x,#mask) => zext(sub(x,#c))` when the mask corresponds to a field access
    /// (`RuleAndStructure`).
    ///
    /// The input must be a structure or array and the mask must cover exactly the bytes of the
    /// smallest component starting at the first byte (in the storage order of the space). The
    /// extraction is marked for special printing, so it is shown as a field access.
    RuleAndStructure,
    "andstructure"
);

/// The smallest component of `base` that contains the `sz` bytes starting at `off`, and the
/// offset of the range within it (`Datatype::findSmallestContainer`). `base` itself, with `off`
/// unchanged, if there is no smaller component.
fn find_smallest_container(
    env: &mut FuncEnvMut<'_, '_>,
    base: TypeId,
    off: i64,
    sz: i64,
) -> CoreResult<(TypeId, i64)> {
    let (mut res, mut res_off) = (base, off);
    let (mut next, mut cur_off) = (base, off);
    loop {
        let Some((sub, sub_off)) = env.types.get_sub_type(next, cur_off)? else { break }; // No smaller component
        next = sub;
        cur_off = sub_off;
        if cur_off + sz > i64::from(env.types.get(next).size()) {
            break; // Next component down does not contain
        }
        res = next;
        res_off = cur_off;
    }
    Ok((res, res_off))
}

impl Rule for RuleAndStructure {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiIntAnd]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        let cvn = inp(d, op, 1)?;
        if !is_const(d, cvn) {
            return Ok(0);
        }
        let v = inp(d, op, 0)?;
        let base_type = type_read(d, env, v, op)?;
        let meta = env.types.get(base_type).metatype();
        if meta != Metatype::Struct && meta != Metatype::PartialStruct && meta != Metatype::Array {
            return Ok(0);
        }
        let mask = off_of(d, cvn);
        let count = 64 - count_leading_zeros(mask);
        let mut size = count / 8; // Number of bytes being masked off
        if count % 8 != 0 {
            size += 1;
        }
        let vsize = size_of(d, v);
        let big = env.arch.spaces().space(vn(d, v).space()).is_big_endian();
        let first = if big { i64::from(vsize - size) } else { 0 };
        let (ct, struct_off) = find_smallest_container(env, base_type, first, i64::from(size))?;
        let ct_size = env.types.get(ct).size();
        if ct_size >= vsize || struct_off != 0 {
            return Ok(0);
        }
        let pc = po(d, op).addr();
        let sub_op = d.new_op(2, pc);
        d.op_set_opcode(sub_op, OpCode::CpuiSubpiece);
        let zero = d.new_constant(env, 4, 0)?;
        d.op_set_input(env, sub_op, zero, 1)?;
        d.op_mark_special_print(sub_op); // Mark SUBPIECE as a field extraction
        let out = outp(d, op)?;
        let mut addr = vn(d, out).addr();
        if addr.is_big_endian(env.arch.spaces()) {
            addr = addr.add(env.arch.spaces(), i64::from(vsize - ct_size));
        }
        addr.renormalize(env.arch.spaces_mut(), vsize)?; // Allow for possible join address
        let outvn = d.new_varnode_out(env, ct_size, &addr, sub_op)?;
        update_type(d, outvn, ct);
        if calc_mask(size) == mask {
            d.op_remove_input(&env.view(), op, 1);
            d.op_set_input(env, op, outvn, 0)?;
            d.op_set_opcode(op, OpCode::CpuiIntZext);
            d.op_set_input(env, sub_op, v, 0)?;
            d.op_insert_before(sub_op, op)?;
        } else {
            let new_zext = d.new_op(1, pc);
            d.op_set_opcode(new_zext, OpCode::CpuiIntZext);
            let outzext = d.new_unique_out(env, vsize, new_zext)?;
            d.op_set_input(env, op, outzext, 0)?;
            d.op_set_input(env, sub_op, v, 0)?;
            d.op_set_input(env, new_zext, outvn, 0)?;
            d.op_insert_before(new_zext, op)?;
            d.op_insert_before(sub_op, new_zext)?;
        }
        Ok(1)
    }
}
