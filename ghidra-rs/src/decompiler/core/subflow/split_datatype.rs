//! `SplitDatatype`: splitting `COPY`, `LOAD` and `STORE` ops on composite data-types.
//!
//! During the cleanup phase, a `COPY`, `LOAD` or `STORE` that acts on a partial structure or array
//! (a `TypePartialStruct`) is broken up into several operations that each act on one logical
//! component of the structure or array.
//!
//! The split option bits (`Architecture::split_datatype_config`) are constructor parameters, and the
//! `Merge::registerProtoPartialRoot` calls of `buildOutConcats` are collected for the caller
//! ([`SplitDatatype::take_proto_partial_roots`]): neither the option nor `Merge` is ported yet.

use crate::decompiler::core::address::{calc_mask, pcode_left, pcode_right};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{OpId, ResolveCache, UnionContext, VarnodeId};
use crate::decompiler::core::space::AddrSpace;
use crate::decompiler::core::types::{Metatype, TypeId};
use crate::decompiler::opcodes::op_code::OpCode;

/// A pair of matching data-types for the split (`Component`): data-types being copied together are
/// split into these pairs.
#[derive(Clone, Copy, Debug)]
struct Component {
    /// The data-type coming into the logical `COPY`.
    in_type: TypeId,
    /// The data-type coming out of the logical `COPY`.
    out_type: TypeId,
    /// The offset of this logical piece within the whole.
    offset: i32,
}

/// The pointer passed to a `LOAD` or `STORE` (`RootPointer`): the immediate pointer of the op and a
/// *root* pointer to the main structure or array, which the immediate pointer may be an offset from.
#[derive(Clone, Copy, Debug)]
struct RootPointer {
    /// The base pointer data-type of the `LOAD` or `STORE`.
    ptr_type: TypeId,
    /// The direct pointer input of the `LOAD` or `STORE`.
    first_pointer: VarnodeId,
    /// The root pointer.
    pointer: VarnodeId,
    /// The offset of the `LOAD` or `STORE` relative to the root pointer.
    base_offset: i32,
}

/// `Varnode::getTypeReadFacing(op)`.
fn read_facing(fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, vn: VarnodeId, op: OpId) -> CoreResult<TypeId> {
    fd.op_context(env).read_facing(vn, op)
}

/// `Varnode::getTypeDefFacing()`.
fn def_facing(fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, vn: VarnodeId) -> CoreResult<TypeId> {
    fd.op_context(env).def_facing(vn)
}

/// `TypeOp::isArithmeticOp` for an op-code. The architecture owns no op table yet, so the flag of the
/// C++ `TypeOp` constructors (`addlflags = arithmetic_op`) is spelled out; a test checks it against
/// the real table.
pub(crate) fn is_arithmetic_op(opc: OpCode) -> bool {
    use OpCode::*;
    matches!(
        opc,
        CpuiIntAdd | CpuiIntSub | CpuiIntCarry | CpuiIntScarry | CpuiIntSborrow | CpuiInt2comp | CpuiIntMult
            | CpuiIntDiv | CpuiIntSdiv | CpuiIntRem | CpuiIntSrem | CpuiPtradd | CpuiPtrsub
    )
}

fn ptr_data(env: &FuncEnvMut<'_, '_>, ct: TypeId) -> CoreResult<(TypeId, u32)> {
    env.types
        .get(ct)
        .as_pointer()
        .map(|p| (p.ptrto, p.wordsize))
        .ok_or_else(|| CoreError::low("data-type is not a pointer"))
}

fn meta(env: &FuncEnvMut<'_, '_>, ct: TypeId) -> Metatype {
    env.types.get(ct).metatype()
}

fn tsize(env: &FuncEnvMut<'_, '_>, ct: TypeId) -> i32 {
    env.types.get(ct).size()
}

impl RootPointer {
    /// If the `pointer` varnode is written by a `COPY`, `INT_ADD`, `PTRSUB` or `PTRADD` from another
    /// pointer to a structure, an array, or an implied array of `implied_base`, move `pointer`,
    /// `base_offset` and `ptr_type` back to it (`backUpPointer`). `true` if it was updated.
    fn back_up_pointer(
        &mut self,
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        implied_base: Option<TypeId>,
    ) -> CoreResult<bool> {
        let v = &fd.graph.ir.vbank[self.pointer];
        let Some(add_op) = v.def().filter(|_| v.is_written()) else { return Ok(false) };
        let opc = fd.graph.ir.obank[add_op].code();
        let mut off: i32;
        if matches!(opc, OpCode::CpuiPtrsub | OpCode::CpuiIntAdd | OpCode::CpuiPtradd) {
            let Some(cvn) = fd.graph.ir.obank[add_op].input(1) else { return Ok(false) };
            if !fd.graph.ir.vbank[cvn].is_constant() {
                return Ok(false);
            }
            off = fd.graph.ir.vbank[cvn].offset() as i32;
        } else if opc == OpCode::CpuiCopy {
            off = 0;
        } else {
            return Ok(false);
        }
        let tmp_pointer = fd.graph.ir.obank[add_op]
            .input(0)
            .ok_or_else(|| CoreError::low("pointer op has a cleared input"))?;
        let ct = read_facing(fd, env, tmp_pointer, add_op)?;
        if meta(env, ct) != Metatype::Ptr {
            return Ok(false);
        }
        let (parent, wordsize) = ptr_data(env, ct)?;
        let pmeta = meta(env, parent);
        if pmeta != Metatype::Struct && pmeta != Metatype::Array && ((opc != OpCode::CpuiPtradd && opc != OpCode::CpuiCopy) || Some(parent) != implied_base) {
            return Ok(false);
        }
        self.ptr_type = ct;
        if opc == OpCode::CpuiPtradd {
            let mult = fd.graph.ir.obank[add_op]
                .input(2)
                .map(|m| fd.graph.ir.vbank[m].offset() as i32)
                .ok_or_else(|| CoreError::low("PTRADD has a cleared input"))?;
            off = off.wrapping_mul(mult);
        }
        off = AddrSpace::address_to_byte_int(i64::from(off), wordsize) as i32;
        self.base_offset += off;
        self.pointer = tmp_pointer;
        Ok(true)
    }

    /// Locate the root pointer for the `LOAD` or `STORE` `op` that accesses `value_type`
    /// (`find`). The pointer is found at the op or one hop back (through a `PTRSUB`, `PTRADD` or
    /// `INT_ADD`), then backed up through any single path of nested structure and array offsets. Any
    /// accumulated offset is recorded in `base_offset`, and any union resolution in `resolver`.
    fn find(
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        op: OpId,
        value_type: TypeId,
        resolver: &mut ResolveCache,
    ) -> CoreResult<Option<RootPointer>> {
        let mut value_type = value_type;
        let mut implied_base = None;
        if meta(env, value_type) == Metatype::PartialStruct {
            // strip off the partial to get the containing structure or array
            value_type = env
                .types
                .get(value_type)
                .as_partial_struct()
                .map(|p| p.container)
                .ok_or_else(|| CoreError::low("partial structure has no container"))?;
        }
        if meta(env, value_type) == Metatype::Array {
            value_type = env
                .types
                .get(value_type)
                .as_array()
                .map(|a| a.arrayof)
                .ok_or_else(|| CoreError::low("array has no element type"))?;
            implied_base = Some(value_type); // an implied array (pointer to element) is allowed as a match
        }
        let key = if fd.graph.ir.obank[op].code() == OpCode::CpuiLoad { 0 } else { 1 };
        let pointer = fd.graph.ir.obank[op].input(1).ok_or_else(|| CoreError::low("LOAD/STORE has no pointer"))?;
        let ct = read_facing(fd, env, pointer, op)?;
        if meta(env, ct) != Metatype::Ptr {
            return Ok(None);
        }
        let pointer_type = fd.graph.ir.vbank[pointer].ty();
        resolver.add_resolution(&fd.op_context(env), key, pointer_type, op, 1);
        let mut root = RootPointer { ptr_type: ct, first_pointer: pointer, pointer, base_offset: 0 };
        if ptr_data(env, root.ptr_type)?.0 != value_type {
            if implied_base.is_some() {
                return Ok(None);
            }
            if !root.back_up_pointer(fd, env, implied_base)? {
                return Ok(None);
            }
            if ptr_data(env, root.ptr_type)?.0 != value_type {
                return Ok(None);
            }
        }
        // the required pointer is found: try to back up to pointers to containing structures or arrays
        for _ in 0..3 {
            let p = &fd.graph.ir.vbank[root.pointer];
            if p.is_addr_tied() || p.lone_descend().is_none() {
                break;
            }
            let last_vn = root.pointer;
            if !root.back_up_pointer(fd, env, implied_base)? {
                break;
            }
            let ty = fd.graph.ir.vbank[root.pointer].ty();
            if let Some(def) = fd.graph.ir.vbank[last_vn].def() {
                resolver.add_resolution(&fd.op_context(env), key, ty, def, 0);
            }
        }
        Ok(Some(root))
    }

    /// Add a `COPY` of the root pointer into a temporary just before `follow_op` and make it the new
    /// root pointer, so subsequent `STORE`s cannot modify it (`duplicateToTemp`).
    fn duplicate_to_temp(&mut self, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, follow_op: OpId) -> CoreResult<()> {
        let new_root = fd.build_copy_temp(env, self.pointer, follow_op)?;
        fd.update_varnode_type(&env.view(), new_root, self.ptr_type, false, false);
        self.pointer = new_root;
        Ok(())
    }

    /// Remove the pointer calculations that are no longer used, back to the root pointer or a varnode
    /// still in use (`freePointerChain`).
    fn free_pointer_chain(&mut self, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        loop {
            let first = &fd.graph.ir.vbank[self.first_pointer];
            if self.first_pointer == self.pointer || first.is_addr_tied() || !first.has_no_descend() {
                return Ok(());
            }
            let tmp_op = first.def().ok_or_else(|| CoreError::low("pointer chain varnode is not written"))?;
            self.first_pointer = fd.graph.ir.obank[tmp_op]
                .input(0)
                .ok_or_else(|| CoreError::low("pointer op has a cleared input"))?;
            fd.op_destroy(&env.view(), tmp_op)?;
        }
    }
}

/// Splits `COPY`, `LOAD` and `STORE` ops over composite data-types (`SplitDatatype`).
#[derive(Debug)]
pub struct SplitDatatype {
    /// The sequence of all data-type pairs being copied.
    data_type_pieces: Vec<Component>,
    /// The resolved data-types encountered.
    resolver: ResolveCache,
    /// Whether structures should be split.
    split_structures: bool,
    /// Whether arrays should be split.
    split_arrays: bool,
    /// `true` if trying to split a `LOAD` or `STORE`.
    is_load_store: bool,
    /// The root varnodes of the `PIECE` stacks built, which the function's `Merge` must be told of.
    proto_partial_roots: Vec<VarnodeId>,
}

impl SplitDatatype {
    /// A splitter that splits structures and/or arrays (`SplitDatatype`; the two flags are the
    /// `OptionSplitDatatypes::option_struct` and `option_array` bits of the architecture).
    pub fn new(split_structures: bool, split_arrays: bool) -> SplitDatatype {
        SplitDatatype {
            data_type_pieces: Vec::new(),
            resolver: ResolveCache::new(),
            split_structures,
            split_arrays,
            is_load_store: false,
            proto_partial_roots: Vec::new(),
        }
    }

    /// The root varnodes of the `PIECE` stacks that the splits built since the last call; the
    /// function's `Merge` has to register each as a proto-partial root
    /// (`Merge::registerProtoPartialRoot`).
    pub fn take_proto_partial_roots(&mut self) -> Vec<VarnodeId> {
        std::mem::take(&mut self.proto_partial_roots)
    }

    /// The component of `ct` that starts exactly at `offset` (`getComponent`), which may be nested
    /// more than one level deep. In a hole of a composite, an undefined data-type of the hole's size
    /// (at most 8) is returned and the flag is `true`. `None` if there is no component.
    fn get_component(env: &mut FuncEnvMut<'_, '_>, ct: TypeId, offset: i32) -> CoreResult<Option<(TypeId, bool)>> {
        let mut cur_type = ct;
        let mut cur_off = i64::from(offset);
        loop {
            match env.types.get_sub_type(cur_type, cur_off)? {
                None => {
                    let mut hole = env.types.get_hole_size(ct, offset);
                    if hole > 0 {
                        if hole > 8 {
                            hole = 8;
                        }
                        return Ok(Some((env.types.get_base(hole, Metatype::Unknown)?, true)));
                    }
                    return Ok(None);
                }
                Some((t, off)) => {
                    cur_type = t;
                    cur_off = off;
                }
            }
            if !(cur_off != 0 || meta(env, cur_type) == Metatype::Array) {
                return Ok(Some((cur_type, false)));
            }
        }
    }

    /// Categorize if and how a data-type should be split (`categorizeDatatype`): -1 not splittable,
    /// 0 a structure that needs to be split, 1 an array that needs to be split, 2 a primitive that
    /// can be split several ways.
    fn categorize_datatype(&self, env: &FuncEnvMut<'_, '_>, ct: TypeId) -> i32 {
        let array_category = |arr: TypeId| -> i32 {
            let sub = env.types.get(arr).as_array().map(|a| a.arrayof);
            match sub {
                Some(s) if meta(env, s) != Metatype::Unknown || tsize(env, s) != 1 => 1,
                _ => 2, // an unknown1 array does not need splitting and acts as a (large) primitive
            }
        };
        match meta(env, ct) {
            Metatype::Array => {
                if self.split_arrays {
                    return array_category(ct);
                }
            }
            Metatype::PartialStruct => {
                let Some(parent) = env.types.get(ct).as_partial_struct().map(|p| p.container) else { return -1 };
                match meta(env, parent) {
                    Metatype::Array => {
                        if self.split_arrays {
                            return array_category(parent);
                        }
                    }
                    Metatype::Struct => {
                        if self.split_structures {
                            return 0;
                        }
                    }
                    _ => {}
                }
            }
            Metatype::Struct => {
                if self.split_structures && env.types.num_depend(ct) > 1 {
                    return 0;
                }
            }
            Metatype::Int | Metatype::Uint | Metatype::Unknown => return 2,
            _ => {}
        }
        -1
    }

    /// Can the two data-types be mutually split into matching logical components
    /// (`testDatatypeCompatibility`)? If so the component pairs are saved. One of them must be a
    /// partial data-type; the other may be an `unknown`, which can be split into any sizes.
    fn test_datatype_compatibility(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        in_base: TypeId,
        out_base: TypeId,
        in_constant: bool,
    ) -> CoreResult<bool> {
        let in_category = self.categorize_datatype(env, in_base);
        if in_category < 0 {
            return Ok(false);
        }
        let out_category = self.categorize_datatype(env, out_base);
        if out_category < 0 {
            return Ok(false);
        }
        if out_category == 2 && in_category == 2 {
            return Ok(false);
        }
        if !in_constant && in_base == out_base && meta(env, in_base) == Metatype::Struct {
            return Ok(false); // don't split a whole structure unless it is initialized from a constant
        }
        if self.is_load_store && out_category == 2 && in_category == 1 {
            return Ok(false); // don't split an array pointer writing into a primitive
        }
        if self.is_load_store && in_category == 2 && !in_constant && out_category == 1 {
            return Ok(false); // don't split a primitive into an array pointer
        }
        if self.is_load_store && in_category == 1 && out_category == 1 && !in_constant {
            return Ok(false); // don't split copies between arrays
        }
        let mut cur_off = 0;
        let mut size_left = tsize(env, in_base);
        if in_category == 2 {
            // the input is primitive
            while size_left > 0 {
                let Some((cur_out, out_hole)) = Self::get_component(env, out_base, cur_off)? else { return Ok(false) };
                // throw away the primitive data-type if it is a constant
                let cur_in = if in_constant {
                    cur_out
                } else {
                    env.types.get_base(tsize(env, cur_out), Metatype::Unknown)?
                };
                self.data_type_pieces.push(Component { in_type: cur_in, out_type: cur_out, offset: cur_off });
                size_left -= tsize(env, cur_out);
                cur_off += tsize(env, cur_out);
                if out_hole {
                    if self.data_type_pieces.len() == 1 {
                        return Ok(false); // the initial offset into the structure is at a hole
                    }
                    if size_left == 0 && self.data_type_pieces.len() == 2 {
                        return Ok(false); // two pieces, one is a hole: likely padding
                    }
                }
            }
        } else if out_category == 2 {
            // the output is primitive
            while size_left > 0 {
                let Some((cur_in, in_hole)) = Self::get_component(env, in_base, cur_off)? else { return Ok(false) };
                let cur_out = env.types.get_base(tsize(env, cur_in), Metatype::Unknown)?;
                self.data_type_pieces.push(Component { in_type: cur_in, out_type: cur_out, offset: cur_off });
                size_left -= tsize(env, cur_in);
                cur_off += tsize(env, cur_in);
                if in_hole {
                    if self.data_type_pieces.len() == 1 {
                        return Ok(false); // the initial offset into the structure is at a hole
                    }
                    if size_left == 0 && self.data_type_pieces.len() == 2 {
                        return Ok(false); // two pieces, one is a hole: likely padding
                    }
                }
            }
        } else {
            // both the input and output data-types have components
            while size_left > 0 {
                let Some((mut cur_in, mut in_hole)) = Self::get_component(env, in_base, cur_off)? else {
                    return Ok(false);
                };
                let Some((mut cur_out, mut out_hole)) = Self::get_component(env, out_base, cur_off)? else {
                    return Ok(false);
                };
                while tsize(env, cur_in) != tsize(env, cur_out) {
                    if tsize(env, cur_in) > tsize(env, cur_out) {
                        if in_hole {
                            cur_in = env.types.get_base(tsize(env, cur_out), Metatype::Unknown)?;
                        } else {
                            let Some((c, h)) = Self::get_component(env, cur_in, 0)? else { return Ok(false) };
                            cur_in = c;
                            in_hole = h;
                        }
                    } else if out_hole {
                        cur_out = env.types.get_base(tsize(env, cur_in), Metatype::Unknown)?;
                    } else {
                        let Some((c, h)) = Self::get_component(env, cur_out, 0)? else { return Ok(false) };
                        cur_out = c;
                        out_hole = h;
                    }
                }
                self.data_type_pieces.push(Component { in_type: cur_in, out_type: cur_out, offset: cur_off });
                size_left -= tsize(env, cur_in);
                cur_off += tsize(env, cur_in);
            }
        }
        Ok(self.data_type_pieces.len() > 1)
    }

    /// Test the constraints on splitting the `COPY` `copy_op` (`testCopyConstraints`): don't split
    /// function inputs or hidden `COPY`s.
    fn test_copy_constraints(fd: &Funcdata, copy_op: OpId) -> bool {
        let ir = &fd.graph.ir;
        let (Some(in_vn), Some(out_vn)) = (ir.obank[copy_op].input(0), ir.obank[copy_op].output()) else {
            return false;
        };
        let inv = &ir.vbank[in_vn];
        if inv.is_input() {
            return false;
        }
        if inv.is_addr_tied() {
            let outv = &ir.vbank[out_vn];
            if outv.is_addr_tied() && outv.addr() == inv.addr() {
                return false;
            }
        } else if let Some(def) = inv.def().filter(|_| inv.is_written()) {
            if ir.obank[def].code() == OpCode::CpuiLoad && inv.lone_descend() == Some(copy_op) {
                return false; // this situation is handled by split_copy
            }
        }
        true
    }

    /// If `vn` is an extended precision constant, make split constants for it (`generateConstants`):
    /// look for `ZEXT(c)` and `CONCAT(c1,c2)` forms and split them into single precision varnodes.
    fn generate_constants(
        &mut self,
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        vn: VarnodeId,
        in_varnodes: &mut Vec<VarnodeId>,
    ) -> CoreResult<bool> {
        let ir = &fd.graph.ir;
        let v = &ir.vbank[vn];
        if v.lone_descend().is_none() || !v.is_written() {
            return Ok(false);
        }
        let Some(op) = v.def() else { return Ok(false) };
        let opc = ir.obank[op].code();
        let const_in = |slot: usize| ir.obank[op].input(slot).filter(|&i| ir.vbank[i].is_constant());
        let (hi, lo, losize);
        if opc == OpCode::CpuiIntZext {
            let Some(c) = const_in(0) else { return Ok(false) };
            hi = 0;
            lo = ir.vbank[c].offset();
            losize = ir.vbank[c].size();
        } else if opc == OpCode::CpuiPiece {
            let (Some(c0), Some(c1)) = (const_in(0), const_in(1)) else { return Ok(false) };
            hi = ir.vbank[c0].offset();
            lo = ir.vbank[c1].offset();
            losize = ir.vbank[c1].size();
        } else {
            return Ok(false);
        }
        let fullsize = v.size();
        let is_big_endian = env.arch.spaces().space(v.space()).is_big_endian();
        let mut made = Vec::new();
        for i in 0..self.data_type_pieces.len() {
            let piece = self.data_type_pieces[i];
            let dt_size = tsize(env, piece.in_type);
            if dt_size > 8 {
                return Ok(false);
            }
            let sa = if is_big_endian { fullsize - (piece.offset + dt_size) } else { piece.offset };
            let mut val;
            if sa >= losize {
                // (sic) the C++ shifts by the number of bytes here
                val = pcode_right(hi, sa - losize);
            } else {
                val = pcode_right(lo, sa * 8);
                if sa + dt_size > losize {
                    val |= pcode_left(hi, (losize - sa) * 8);
                }
            }
            val &= calc_mask(dt_size);
            made.push((dt_size, val, piece.in_type));
        }
        for (dt_size, val, dt) in made {
            let out_vn = fd.new_constant(env, dt_size, val)?;
            in_varnodes.push(out_vn);
            fd.update_varnode_type(&env.view(), out_vn, dt, false, false);
        }
        fd.op_destroy(&env.view(), op)?;
        Ok(true)
    }

    /// Build split constants from the constant `root_vn`, extracting each value at the input offsets
    /// of the pieces (`buildInConstants`).
    fn build_in_constants(
        &self,
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        root_vn: VarnodeId,
        in_varnodes: &mut Vec<VarnodeId>,
        big_endian: bool,
    ) -> CoreResult<()> {
        let (base_val, root_size) = (fd.graph.ir.vbank[root_vn].offset(), fd.graph.ir.vbank[root_vn].size());
        for piece in &self.data_type_pieces {
            let dt_size = tsize(env, piece.in_type);
            let mut off = piece.offset;
            if big_endian {
                off = root_size - off - dt_size;
            }
            let val = pcode_right(base_val, 8 * off) & calc_mask(dt_size);
            let out_vn = fd.new_constant(env, dt_size, val)?;
            in_varnodes.push(out_vn);
            fd.update_varnode_type(&env.view(), out_vn, piece.in_type, false, false);
        }
        Ok(())
    }

    /// Build the input varnodes by extracting `SUBPIECE`s from the root (`buildInSubpieces`), inserted
    /// before `follow_op`.
    fn build_in_subpieces(
        &mut self,
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        root_vn: VarnodeId,
        follow_op: OpId,
        in_varnodes: &mut Vec<VarnodeId>,
    ) -> CoreResult<()> {
        if self.generate_constants(fd, env, root_vn, in_varnodes)? {
            return Ok(());
        }
        let (base_addr, root_size) = (fd.graph.ir.vbank[root_vn].addr(), fd.graph.ir.vbank[root_vn].size());
        for i in 0..self.data_type_pieces.len() {
            let piece = self.data_type_pieces[i];
            let dt_size = tsize(env, piece.in_type);
            let mut off = piece.offset;
            let mut addr = base_addr.add(env.arch.spaces(), i64::from(off));
            addr.renormalize(env.arch.spaces_mut(), dt_size)?;
            if addr.is_big_endian(env.arch.spaces()) {
                off = root_size - off - dt_size;
            }
            let follow_addr = fd.graph.ir.obank[follow_op].addr();
            let subpiece = fd.new_op(2, follow_addr);
            fd.op_set_opcode(subpiece, OpCode::CpuiSubpiece);
            fd.op_set_input(env, subpiece, root_vn, 0)?;
            let c = fd.new_constant(env, 4, off as u64)?;
            fd.op_set_input(env, subpiece, c, 1)?;
            let out_vn = fd.new_varnode_out(env, dt_size, &addr, subpiece)?;
            in_varnodes.push(out_vn);
            fd.update_varnode_type(&env.view(), out_vn, piece.in_type, false, false);
            fd.op_insert_before(subpiece, follow_op)?;
        }
        Ok(())
    }

    /// Build output varnodes with storage based on `root_vn` (`buildOutVarnodes`), at the offsets and
    /// with the output data-types of the pieces.
    fn build_out_varnodes(
        &self,
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        root_vn: VarnodeId,
        out_varnodes: &mut Vec<VarnodeId>,
    ) -> CoreResult<()> {
        let base_addr = fd.graph.ir.vbank[root_vn].addr();
        for piece in &self.data_type_pieces {
            let dt_size = tsize(env, piece.out_type);
            let mut addr = base_addr.add(env.arch.spaces(), i64::from(piece.offset));
            addr.renormalize(env.arch.spaces_mut(), dt_size)?;
            let out_vn = fd.new_varnode(env, dt_size, &addr, Some(piece.out_type))?;
            out_varnodes.push(out_vn);
        }
        Ok(())
    }

    /// Concatenate the output varnodes into `root_vn` (`buildOutConcats`): `PIECE` ops from most to
    /// least significant, inserted after `previous_op`, produce the root.
    fn build_out_concats(
        &mut self,
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        root_vn: VarnodeId,
        previous_op: OpId,
        out_varnodes: &[VarnodeId],
    ) -> CoreResult<()> {
        if fd.graph.ir.vbank[root_vn].has_no_descend() {
            return Ok(()); // don't need the concatenation if it is unused
        }
        let base_addr = fd.graph.ir.vbank[root_vn].addr();
        let address_tied = fd.graph.ir.vbank[root_vn].is_addr_tied();
        let mut pre_op = previous_op;
        let prev_addr = fd.graph.ir.obank[previous_op].addr();
        // we are creating a CONCAT stack, mark the varnodes appropriately
        if !address_tied {
            for &o in out_varnodes {
                fd.graph.ir.vbank[o].set_proto_partial();
            }
        }
        let concat_op;
        if base_addr.is_big_endian(env.arch.spaces()) {
            let mut vn = *out_varnodes.first().ok_or_else(|| CoreError::low("no output pieces"))?;
            let mut i = 1;
            loop {
                // traverse most to least significant
                let c = fd.new_op(2, prev_addr);
                fd.op_set_opcode(c, OpCode::CpuiPiece);
                fd.op_set_input(env, c, vn, 0)?; // most significant
                fd.op_set_input(env, c, *out_varnodes.get(i).ok_or_else(|| CoreError::low("too few output pieces"))?, 1)?; // least significant
                fd.op_insert_after(c, pre_op)?;
                if i + 1 >= out_varnodes.len() {
                    concat_op = c;
                    break;
                }
                pre_op = c;
                let sz = fd.graph.ir.vbank[vn].size() + fd.graph.ir.vbank[out_varnodes[i]].size();
                let mut addr = base_addr;
                addr.renormalize(env.arch.spaces_mut(), sz)?;
                vn = fd.new_varnode_out(env, sz, &addr, c)?;
                if !address_tied {
                    fd.graph.ir.vbank[vn].set_proto_partial();
                }
                i += 1;
            }
        } else {
            let mut vn = *out_varnodes.last().ok_or_else(|| CoreError::low("no output pieces"))?;
            let mut i = out_varnodes.len() as i64 - 2;
            loop {
                // traverse most to least significant
                let c = fd.new_op(2, prev_addr);
                fd.op_set_opcode(c, OpCode::CpuiPiece);
                fd.op_set_input(env, c, vn, 0)?; // most significant
                let low = *usize::try_from(i)
                    .ok()
                    .and_then(|i| out_varnodes.get(i))
                    .ok_or_else(|| CoreError::low("too few output pieces"))?;
                fd.op_set_input(env, c, low, 1)?; // least significant
                fd.op_insert_after(c, pre_op)?;
                if i <= 0 {
                    concat_op = c;
                    break;
                }
                pre_op = c;
                let sz = fd.graph.ir.vbank[vn].size() + fd.graph.ir.vbank[low].size();
                let mut addr = fd.graph.ir.vbank[low].addr();
                addr.renormalize(env.arch.spaces_mut(), sz)?;
                vn = fd.new_varnode_out(env, sz, &addr, c)?;
                if !address_tied {
                    fd.graph.ir.vbank[vn].set_proto_partial();
                }
                i -= 1;
            }
        }
        fd.graph.ir.obank[concat_op].set_partial_root();
        fd.op_set_output(env, concat_op, root_vn)?;
        if !address_tied {
            self.proto_partial_roots.push(root_vn);
        }
        Ok(())
    }

    /// Build a series of `PTRSUB`/`PTRADD` ops at different offsets from the root pointer
    /// (`buildPointers`), inserted before `follow_op`. Offsets and data-types come from the pieces
    /// (input data-types if `is_input`, else output), relative to the root pointer starting at
    /// `base_offset`.
    fn build_pointers(
        &mut self,
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        root_vn: VarnodeId,
        ptr_type: TypeId,
        base_offset: i32,
        follow_op: OpId,
        ptr_varnodes: &mut Vec<VarnodeId>,
        is_input: bool,
    ) -> CoreResult<()> {
        let (base_type, word_size) = ptr_data(env, ptr_type)?;
        let ptr_size = tsize(env, ptr_type);
        let key = if is_input { 0 } else { 1 };
        let follow_addr = fd.graph.ir.obank[follow_op].addr();
        for i in 0..self.data_type_pieces.len() {
            let piece = self.data_type_pieces[i];
            let match_type = if is_input { piece.in_type } else { piece.out_type };
            let mut cur_off = i64::from(base_offset) + i64::from(piece.offset);
            let mut tmp_type = base_type;
            let mut in_ptr = root_vn;
            loop {
                let tmp_size = i64::from(tsize(env, tmp_type));
                let (new_type, new_off) = if cur_off < 0 || cur_off >= tmp_size {
                    // an offset not within the data-type indicates an array: the new data-type is the
                    // current one, and the new offset the old offset modulo the data-type size
                    let mut n = cur_off % tmp_size;
                    n = if n < 0 { n + tmp_size } else { n };
                    (tmp_type, n)
                } else {
                    match env.types.get_sub_type(tmp_type, cur_off)? {
                        Some(r) => r,
                        None => (match_type, 0), // null only for a hole in a structure: use the precomputed data-type
                    }
                };
                let res_type = if env.types.get(new_type).needs_resolution() {
                    self.resolver.resolve(&env.types, key, new_type)?
                } else {
                    new_type
                };
                let in_size = fd.graph.ir.vbank[in_ptr].size();
                let new_op;
                if tmp_type == res_type || meta(env, tmp_type) == Metatype::Array {
                    let mut final_offset = cur_off - new_off;
                    let mut sz = tsize(env, res_type); // element size in bytes
                    final_offset /= i64::from(sz); // number of elements
                    sz = AddrSpace::byte_to_address_int(i64::from(sz), word_size) as i32;
                    new_op = fd.new_op(3, follow_addr);
                    fd.op_set_opcode(new_op, OpCode::CpuiPtradd);
                    fd.op_set_input(env, new_op, in_ptr, 0)?;
                    let index_vn = fd.new_constant(env, in_size, final_offset as u64)?;
                    fd.op_set_input(env, new_op, index_vn, 1)?;
                    let sz_vn = fd.new_constant(env, in_size, sz as u64)?;
                    fd.op_set_input(env, new_op, sz_vn, 2)?;
                    let index_size = fd.graph.ir.vbank[index_vn].size();
                    let index_type = env.types.get_base(index_size, Metatype::Int)?;
                    fd.update_varnode_type(&env.view(), index_vn, index_type, false, false);
                } else {
                    let final_offset = AddrSpace::byte_to_address_int(cur_off - new_off, word_size);
                    new_op = fd.new_op(2, follow_addr);
                    fd.op_set_opcode(new_op, OpCode::CpuiPtrsub);
                    fd.op_set_input(env, new_op, in_ptr, 0)?;
                    let c = fd.new_constant(env, in_size, final_offset as u64)?;
                    fd.op_set_input(env, new_op, c, 1)?;
                }
                {
                    let mut cx = fd.op_context(env);
                    self.resolver.inherit_resolution_vn(&mut cx, key, in_ptr, new_op, 0)?;
                }
                in_ptr = fd.new_unique_out(env, in_size, new_op)?;
                let tmp_ptr = env.types.get_type_pointer_strip_array(ptr_size, new_type, word_size)?;
                fd.update_varnode_type(&env.view(), in_ptr, tmp_ptr, false, false);
                fd.op_insert_before(new_op, follow_op)?;
                tmp_type = res_type;
                cur_off = new_off;
                if tsize(env, tmp_type) <= tsize(env, match_type) {
                    break;
                }
            }
            ptr_varnodes.push(in_ptr);
        }
        Ok(())
    }

    /// Does an arithmetic op read `vn` (`isArithmeticInput`)?
    fn is_arithmetic_input(fd: &Funcdata, vn: VarnodeId) -> bool {
        fd.graph.ir.vbank[vn].descend().iter().any(|&op| is_arithmetic_op(fd.graph.ir.obank[op].code()))
    }

    /// Is `vn` defined by an arithmetic op (`isArithmeticOutput`)?
    fn is_arithmetic_output(fd: &Funcdata, vn: VarnodeId) -> bool {
        let v = &fd.graph.ir.vbank[vn];
        v.def().filter(|_| v.is_written()).is_some_and(|def| is_arithmetic_op(fd.graph.ir.obank[def].code()))
    }

    /// Split the `COPY` `copy_op` of `in_type` into `out_type` into several `COPY`s of their
    /// components, if the data-types call for it (`splitCopy`). `true` if the split was performed.
    ///
    /// # Errors
    /// An edit of the function fails.
    pub fn split_copy(
        &mut self,
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        copy_op: OpId,
        in_type: TypeId,
        out_type: TypeId,
    ) -> CoreResult<bool> {
        if !Self::test_copy_constraints(fd, copy_op) {
            return Ok(false);
        }
        let in_vn = fd.graph.ir.obank[copy_op].input(0).ok_or_else(|| CoreError::low("COPY has no input"))?;
        let out_vn = fd.graph.ir.obank[copy_op].output().ok_or_else(|| CoreError::low("COPY has no output"))?;
        let in_constant = fd.graph.ir.vbank[in_vn].is_constant();
        if !self.test_datatype_compatibility(env, in_type, out_type, in_constant)? {
            return Ok(false);
        }
        if Self::is_arithmetic_output(fd, in_vn) {
            return Ok(false); // sanity check on the input
        }
        if Self::is_arithmetic_input(fd, out_vn) {
            return Ok(false); // sanity check on the output
        }
        let mut in_varnodes = Vec::new();
        let mut out_varnodes = Vec::new();
        let unres_out_type = fd.graph.ir.vbank[out_vn].ty();
        self.resolver.add_resolution(&fd.op_context(env), 0, unres_out_type, copy_op, -1);
        if in_constant {
            let big_endian = env.arch.spaces().space(fd.graph.ir.vbank[out_vn].space()).is_big_endian();
            self.build_in_constants(fd, env, in_vn, &mut in_varnodes, big_endian)?;
        } else {
            self.build_in_subpieces(fd, env, in_vn, copy_op, &mut in_varnodes)?;
        }
        self.build_out_varnodes(fd, env, out_vn, &mut out_varnodes)?;
        self.build_out_concats(fd, env, out_vn, copy_op, &out_varnodes)?;
        let copy_addr = fd.graph.ir.obank[copy_op].addr();
        for i in 0..in_varnodes.len() {
            let new_copy = fd.new_op(1, copy_addr);
            fd.op_set_opcode(new_copy, OpCode::CpuiCopy);
            fd.op_set_input(env, new_copy, in_varnodes[i], 0)?;
            fd.op_set_output(env, new_copy, out_varnodes[i])?;
            fd.op_insert_before(new_copy, copy_op)?;
            let offset = self.data_type_pieces[i].offset;
            let mut cx = fd.op_context(env);
            self.resolver.inherit_resolution(&mut cx, 0, unres_out_type, offset, out_varnodes[i], new_copy, -1)?;
        }
        fd.op_destroy(&env.view(), copy_op)?;
        Ok(true)
    }

    /// Split the `LOAD` `load_op` of a value of data-type `in_type` into smaller `LOAD`s, if the
    /// data-type calls for it (`splitLoad`). Handles the special case where the `LOAD` output is the
    /// lone input of a `COPY` by splitting the `COPY`'s output as well. `true` if the split was
    /// performed.
    ///
    /// # Errors
    /// An edit of the function fails.
    pub fn split_load(
        &mut self,
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        load_op: OpId,
        in_type: TypeId,
    ) -> CoreResult<bool> {
        self.is_load_store = true;
        let mut out_vn = fd.graph.ir.obank[load_op].output().ok_or_else(|| CoreError::low("LOAD has no output"))?;
        let mut copy_op = None;
        if !fd.graph.ir.vbank[out_vn].is_addr_tied() {
            copy_op = fd.graph.ir.vbank[out_vn].lone_descend();
        }
        if let Some(c) = copy_op {
            match fd.graph.ir.obank[c].code() {
                OpCode::CpuiStore => return Ok(false), // handled by the STORE split
                OpCode::CpuiZpull | OpCode::CpuiSpull => return Ok(false),
                OpCode::CpuiCopy => {}
                _ => copy_op = None,
            }
        }
        if let Some(c) = copy_op {
            out_vn = fd.graph.ir.obank[c].output().ok_or_else(|| CoreError::low("COPY has no output"))?;
        }
        let out_type = def_facing(fd, env, out_vn)?;
        if !self.test_datatype_compatibility(env, in_type, out_type, false)? {
            return Ok(false);
        }
        if Self::is_arithmetic_input(fd, out_vn) {
            return Ok(false); // sanity check on the output
        }
        let Some(mut root) = RootPointer::find(fd, env, load_op, in_type, &mut self.resolver)? else {
            return Ok(false);
        };
        let mut ptr_varnodes = Vec::new();
        let mut out_varnodes = Vec::new();
        let insert_point = copy_op.unwrap_or(load_op);
        self.build_pointers(fd, env, root.pointer, root.ptr_type, root.base_offset, load_op, &mut ptr_varnodes, true)?;
        self.build_out_varnodes(fd, env, out_vn, &mut out_varnodes)?;
        self.build_out_concats(fd, env, out_vn, insert_point, &out_varnodes)?;
        let space_vn = fd.graph.ir.obank[load_op].input(0).ok_or_else(|| CoreError::low("LOAD has no space"))?;
        let spc = fd.graph.ir.vbank[space_vn].space_from_const();
        let insert_addr = fd.graph.ir.obank[insert_point].addr();
        for i in 0..ptr_varnodes.len() {
            let new_load = fd.new_op(2, insert_addr);
            fd.op_set_opcode(new_load, OpCode::CpuiLoad);
            let space = fd.new_varnode_space(env, spc)?;
            fd.op_set_input(env, new_load, space, 0)?;
            fd.op_set_input(env, new_load, ptr_varnodes[i], 1)?;
            fd.op_set_output(env, new_load, out_varnodes[i])?;
            fd.op_insert_before(new_load, insert_point)?;
        }
        if let Some(c) = copy_op {
            fd.op_destroy(&env.view(), c)?;
        }
        fd.op_destroy(&env.view(), load_op)?;
        root.free_pointer_chain(fd, env)?;
        Ok(true)
    }

    /// Split the `STORE` `store_op` of a value of data-type `out_type` into smaller `STORE`s, if the
    /// data-type calls for it (`splitStore`). The original `STORE` becomes the first of the smaller
    /// ones so `INDIRECT` references stay valid. `true` if the split was performed.
    ///
    /// # Errors
    /// An edit of the function fails.
    pub fn split_store(
        &mut self,
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        store_op: OpId,
        out_type: TypeId,
    ) -> CoreResult<bool> {
        self.is_load_store = true;
        let in_vn = fd.graph.ir.obank[store_op].input(2).ok_or_else(|| CoreError::low("STORE has no value"))?;
        let mut load_op = None;
        let mut in_type = None;
        {
            let v = &fd.graph.ir.vbank[in_vn];
            if let Some(def) = v.def().filter(|_| v.is_written()) {
                if fd.graph.ir.obank[def].code() == OpCode::CpuiLoad && v.lone_descend() == Some(store_op) {
                    let size = v.size();
                    match Self::get_value_datatype(fd, env, def, size)? {
                        Some(t) => {
                            load_op = Some(def);
                            in_type = Some(t);
                        }
                        None => {}
                    }
                }
            }
        }
        let mut in_type = match in_type {
            Some(t) => t,
            None => read_facing(fd, env, in_vn, store_op)?,
        };
        let in_constant = fd.graph.ir.vbank[in_vn].is_constant();
        if !self.test_datatype_compatibility(env, in_type, out_type, in_constant)? {
            if load_op.is_some() {
                // if not compatible while considering the LOAD, check again, but without the LOAD
                load_op = None;
                in_type = read_facing(fd, env, in_vn, store_op)?;
                self.data_type_pieces.clear();
                if !self.test_datatype_compatibility(env, in_type, out_type, in_constant)? {
                    return Ok(false);
                }
            } else {
                return Ok(false);
            }
        }
        if Self::is_arithmetic_output(fd, in_vn) {
            return Ok(false); // sanity check
        }
        let Some(mut store_root) = RootPointer::find(fd, env, store_op, out_type, &mut self.resolver)? else {
            return Ok(false);
        };
        let mut load_root = None;
        if let Some(l) = load_op {
            match RootPointer::find(fd, env, l, in_type, &mut self.resolver)? {
                Some(r) => load_root = Some(r),
                None => return Ok(false),
            }
        }
        let store_space_vn = fd.graph.ir.obank[store_op].input(0).ok_or_else(|| CoreError::low("STORE has no space"))?;
        let store_space = fd.graph.ir.vbank[store_space_vn].space_from_const();
        let mut in_varnodes = Vec::new();
        if in_constant {
            let big_endian = env.arch.spaces().space(store_space).is_big_endian();
            self.build_in_constants(fd, env, in_vn, &mut in_varnodes, big_endian)?;
        } else if let (Some(l), Some(lr)) = (load_op, load_root) {
            let mut load_ptrs = Vec::new();
            self.build_pointers(fd, env, lr.pointer, lr.ptr_type, lr.base_offset, l, &mut load_ptrs, true)?;
            let load_space_vn = fd.graph.ir.obank[l].input(0).ok_or_else(|| CoreError::low("LOAD has no space"))?;
            let load_space = fd.graph.ir.vbank[load_space_vn].space_from_const();
            let load_addr = fd.graph.ir.obank[l].addr();
            for i in 0..load_ptrs.len() {
                let new_load = fd.new_op(2, load_addr);
                fd.op_set_opcode(new_load, OpCode::CpuiLoad);
                let space = fd.new_varnode_space(env, load_space)?;
                fd.op_set_input(env, new_load, space, 0)?;
                fd.op_set_input(env, new_load, load_ptrs[i], 1)?;
                let dt = self.data_type_pieces[i].in_type;
                let vn = fd.new_unique_out(env, tsize(env, dt), new_load)?;
                fd.update_varnode_type(&env.view(), vn, dt, false, false);
                in_varnodes.push(vn);
                fd.op_insert_before(new_load, l)?;
            }
        } else {
            self.build_in_subpieces(fd, env, in_vn, store_op, &mut in_varnodes)?;
        }

        let mut store_ptrs = Vec::new();
        if fd.graph.ir.vbank[store_root.pointer].is_addr_tied() {
            store_root.duplicate_to_temp(fd, env, store_op)?;
        }
        self.build_pointers(
            fd,
            env,
            store_root.pointer,
            store_root.ptr_type,
            store_root.base_offset,
            store_op,
            &mut store_ptrs,
            false,
        )?;
        // preserve the original STORE, so that INDIRECT references are still valid, but convert it into
        // the first of the smaller STOREs
        fd.op_set_input(env, store_op, store_ptrs[0], 1)?;
        fd.op_set_input(env, store_op, in_varnodes[0], 2)?;
        let mut last_store = store_op;
        let store_addr = fd.graph.ir.obank[store_op].addr();
        for i in 1..store_ptrs.len() {
            let new_store = fd.new_op(3, store_addr);
            fd.op_set_opcode(new_store, OpCode::CpuiStore);
            let space = fd.new_varnode_space(env, store_space)?;
            fd.op_set_input(env, new_store, space, 0)?;
            fd.op_set_input(env, new_store, store_ptrs[i], 1)?;
            fd.op_set_input(env, new_store, in_varnodes[i], 2)?;
            fd.op_insert_after(new_store, last_store)?;
            last_store = new_store;
        }

        if let (Some(l), Some(mut lr)) = (load_op, load_root) {
            fd.op_destroy(&env.view(), l)?;
            lr.free_pointer_chain(fd, env)?;
        }
        store_root.free_pointer_chain(fd, env)?;
        Ok(true)
    }

    /// The data-type description of the value pointed at by the `LOAD` or `STORE` `load_store`,
    /// matching `size` bytes (`getValueDatatype`): built from the pointer's data-type, taking
    /// relative pointers into account, and producing a partial structure if needed to match the size.
    /// `None` if there is no splittable interpretation.
    ///
    /// # Errors
    /// A data-type cannot be built.
    pub fn get_value_datatype(
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        load_store: OpId,
        size: i32,
    ) -> CoreResult<Option<TypeId>> {
        let ptr_vn = fd.graph.ir.obank[load_store].input(1).ok_or_else(|| CoreError::low("LOAD/STORE has no pointer"))?;
        let ptr_type = read_facing(fd, env, ptr_vn, load_store)?;
        if meta(env, ptr_type) != Metatype::Ptr {
            return Ok(None);
        }
        let dt = env.types.get(ptr_type);
        let (res_type, base_offset) = match dt.as_pointer_rel().filter(|_| dt.is_pointer_rel()) {
            Some(rel) => (rel.parent, rel.offset),
            None => (ptr_data(env, ptr_type)?.0, 0),
        };
        let metain = meta(env, res_type);
        let align = env.types.get(res_type).align_size();
        if align < size {
            if matches!(metain, Metatype::Int | Metatype::Uint | Metatype::Bool | Metatype::Float | Metatype::Ptr)
                && align != 0
                && size % align == 0
            {
                let num_el = size / align;
                return Ok(Some(env.types.get_type_array(num_el, res_type)?));
            }
        } else if metain == Metatype::Struct || metain == Metatype::Array {
            return env.types.get_exact_piece(res_type, base_offset, size);
        }
        Ok(None)
    }
}
