//! `constseq.cc`: combine constants written to a contiguous region of memory.
//!
//! [`StringSequence`] collects a run of `COPY`s of character constants into a character array of
//! a symbol, [`HeapSequence`] a run of `STORE`s of character constants through the same pointer.
//! If the bytes form a legal string, the run is replaced by one built-in `strncpy`, `wcsncpy` or
//! `memcpy` `CALLOTHER` that takes the string as its source ([`RuleStringCopy`] and
//! [`RuleStringStore`] find the roots). [`ArraySequence`] is the part the two share (the C++
//! base class), held by composition.

use std::collections::BTreeMap;

use crate::decompiler::core::action::Rule;
use crate::decompiler::core::address::{calc_mask, Address};
use crate::decompiler::core::database::EntryId;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{pcode_op_flags as of, resolve_truncation, BlockId, OpId, UnionContext, VarnodeId};
use crate::decompiler::core::space::{AddrSpace, SpaceId, SpaceType};
use crate::decompiler::core::string_manager::CharType;
use crate::decompiler::core::types::{DatatypeKind, Metatype, TypeId};
use crate::decompiler::core::userop::{BUILTIN_MEMCPY, BUILTIN_STRINGDATA, BUILTIN_STRNCPY, BUILTIN_WCSNCPY};
use crate::decompiler::opcodes::op_code::OpCode;

use super::super::batch_b::{code, def_of, inp, is_const, off_of, outp, po, readers, size_of, vn};

/// Minimum number of sequential characters to trigger replacement with `CALLOTHER`
/// (`ArraySequence::MINIMUM_SEQUENCE_LENGTH`).
pub const MINIMUM_SEQUENCE_LENGTH: usize = 4;
/// Maximum number of characters in the replacement string (`ArraySequence::MAXIMUM_SEQUENCE_LENGTH`).
pub const MAXIMUM_SEQUENCE_LENGTH: u64 = 0x20000;

// ---- small helpers --------------------------------------------------------------------------------

/// `Varnode::updateType(ct)`, telling the high variable.
fn upd(d: &mut Funcdata, v: VarnodeId, ty: TypeId) -> bool {
    d.highs.set_varnode_type(&mut d.graph.ir.vbank, v, ty)
}

/// `Varnode::getTypeReadFacing(op)`.
fn type_read(d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, v: VarnodeId, op: OpId) -> CoreResult<TypeId> {
    let ty = d.graph.ir.vbank[v].ty();
    if !env.types.get(ty).needs_resolution() {
        return Ok(ty);
    }
    d.op_context(env).read_facing(v, op)
}

/// `Varnode::getTypeDefFacing()`.
fn type_def(d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, v: VarnodeId) -> CoreResult<TypeId> {
    let ty = d.graph.ir.vbank[v].ty();
    if !env.types.get(ty).needs_resolution() {
        return Ok(ty);
    }
    d.op_context(env).def_facing(v)
}

/// `Datatype::resolveTruncation(off, op, -1, newoff)` for a union or partial union: the type of
/// the field that the truncation resolves to and the offset left to resolve within it.
fn resolve_field(
    d: &mut Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    ty: TypeId,
    off: i64,
    op: OpId,
) -> CoreResult<Option<(TypeId, i64)>> {
    let union_ty = match env.types.get(ty).kind() {
        DatatypeKind::PartialUnion(p) => p.container,
        _ => ty,
    };
    let Some((idx, newoff)) = resolve_truncation(&mut d.op_context(env), ty, off, op, -1)? else {
        return Ok(None);
    };
    let field = env.types.get(union_ty).as_union().and_then(|u| u.fields.get(idx)).map(|f| f.ty);
    Ok(field.map(|f| (f, newoff)))
}

/// `Funcdata::getInternalString`: register the bytes `buf` as an internal string of the
/// character data-type that `ptr_type` points to and build the op that produces a pointer to it,
/// inserted before `read_op`. `None` if the bytes are not a legal string.
fn get_internal_string(
    d: &mut Funcdata,
    env: &mut FuncEnvMut<'_, '_>,
    buf: &[u8],
    ptr_type: TypeId,
    read_op: OpId,
) -> CoreResult<Option<VarnodeId>> {
    let Some(ptrto) = env.types.get(ptr_type).as_pointer().map(|p| p.ptrto) else { return Ok(None) };
    let char_type = CharType::of(env.types.get(ptrto));
    let addr = po(d, read_op).addr();
    let hash = env.arch.register_internal_string_data(&addr, buf, char_type)?;
    if hash == 0 {
        return Ok(None);
    }
    env.arch.register_builtin_userop(BUILTIN_STRINGDATA, env.types)?;
    let string_op = d.new_op(2, addr);
    d.op_set_opcode(string_op, OpCode::CpuiCallother);
    d.graph.ir.obank[string_op].clear_flag(of::CALL);
    let id = d.new_constant(env, 4, u64::from(BUILTIN_STRINGDATA))?;
    d.op_set_input(env, string_op, id, 0)?;
    let h = d.new_constant(env, 8, hash)?;
    d.op_set_input(env, string_op, h, 1)?;
    let psize = env.types.get(ptr_type).size();
    let res = d.new_unique_out(env, psize, string_op)?;
    d.update_varnode_type(&env.view(), res, ptr_type, true, false);
    d.op_insert_before(string_op, read_op)?;
    Ok(Some(res))
}

/// Helper holding a data-flow edge and optionally a memory offset being `COPY`ed into or from
/// (`ArraySequence::WriteNode`).
#[derive(Clone, Copy, Debug)]
pub struct WriteNode {
    /// Offset into the memory region.
    pub offset: u64,
    /// The op moving into or out of the memory region.
    pub op: OpId,
    /// Either the input slot (`>= 0`) or `-1` for the output.
    pub slot: i32,
}

/// A sequence of ops within a basic block that move data in-to or out-of an array data-type,
/// to be replaced with a single `memcpy` style user-op (`ArraySequence`).
#[derive(Clone, Debug)]
pub struct ArraySequence {
    /// The root op.
    root_op: OpId,
    /// Element data-type.
    char_type: TypeId,
    /// Basic block containing all the `COPY`/`STORE` ops.
    block: BlockId,
    /// Number of elements in the final sequence; 0 if no sequence was found.
    num_elements: usize,
    /// `COPY`/`STORE` ops into the array memory region.
    move_ops: Vec<WriteNode>,
    /// Constants collected in a single array.
    byte_array: Vec<u8>,
}

impl ArraySequence {
    /// Initialize the sequence with the root operation, which writes the earliest character in
    /// the memory region (`ArraySequence::ArraySequence`).
    fn new(d: &Funcdata, ct: TypeId, root: OpId) -> CoreResult<ArraySequence> {
        let block = po(d, root).parent().ok_or_else(|| CoreError::low("Sequence root is not in a block"))?;
        Ok(ArraySequence {
            root_op: root,
            char_type: ct,
            block,
            num_elements: 0,
            move_ops: Vec::new(),
            byte_array: Vec::new(),
        })
    }

    /// Return `true` if a sequence was found (`isValid`).
    pub fn is_valid(&self) -> bool {
        self.num_elements != 0
    }

    /// The number of elements in the sequence.
    pub fn num_elements(&self) -> usize {
        self.num_elements
    }

    /// The constants of the sequence, as bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.byte_array
    }

    /// The ops that move data into the memory region, in block order.
    pub fn move_ops(&self) -> &[WriteNode] {
        &self.move_ops
    }

    /// Check for interfering ops between the two given ops (`interfereBetween`): only `LOAD`s,
    /// `STORE`s and `CALL`s can really interfere, as the output varnodes are only read outside of
    /// the basic block. `true` if there is no interference.
    fn interfere_between(d: &Funcdata, start_op: OpId, end_op: OpId) -> bool {
        let obank = &d.graph.ir.obank;
        let mut cur = obank.next_op(start_op, &d.graph.blocks);
        while let Some(c) = cur {
            if c == end_op {
                return true;
            }
            if obank[c].eval_type() & of::SPECIAL != 0 {
                let opc = obank[c].code();
                if !matches!(
                    opc,
                    OpCode::CpuiIndirect
                        | OpCode::CpuiCallother
                        | OpCode::CpuiSegmentop
                        | OpCode::CpuiCpoolref
                        | OpCode::CpuiNew
                ) {
                    return false;
                }
            }
            cur = obank.next_op(c, &d.graph.blocks);
        }
        false
    }

    /// Find the maximal set of ops containing the root with no interfering ops in between
    /// (`checkInterference`). Sort the ops based on block order; starting with the root op, walk
    /// backward until an interfering gap is found or the earliest op is reached, and forward
    /// likewise. The op array is truncated to this smaller set. `true` if the minimum number of
    /// ops remains.
    fn check_interference(&mut self, d: &Funcdata) -> bool {
        self.move_ops.sort_by_key(|w| po(d, w.op).order());
        let Some(pos) = self.move_ops.iter().position(|w| w.op == self.root_op) else { return false };
        let mut cur_op = self.move_ops[pos].op;
        let mut starting = pos as isize - 1;
        while starting >= 0 {
            let prev_op = self.move_ops[starting as usize].op;
            if !Self::interfere_between(d, prev_op, cur_op) {
                break;
            }
            cur_op = prev_op;
            starting -= 1;
        }
        let starting = (starting + 1) as usize;
        cur_op = self.move_ops[pos].op;
        let mut ending = pos + 1;
        while ending < self.move_ops.len() {
            let next_op = self.move_ops[ending].op;
            if !Self::interfere_between(d, cur_op, next_op) {
                break;
            }
            cur_op = next_op;
            ending += 1;
        }
        if ending - starting < MINIMUM_SEQUENCE_LENGTH {
            return false;
        }
        self.move_ops.drain(ending..);
        self.move_ops.drain(..starting);
        true
    }

    /// Put the constant values of the ops (at input `slot`) into a single byte array, by their
    /// offset relative to `root_off` (`formByteArray`). If there are gaps in the byte array, remove
    /// any op that does not write to the contiguous region in front of the root. Returns the number
    /// of characters in the contiguous region, 0 if it is too small.
    fn form_byte_array(
        &mut self,
        d: &Funcdata,
        env: &FuncEnvMut<'_, '_>,
        sz: i32,
        slot: usize,
        root_off: u64,
        big_endian: bool,
    ) -> CoreResult<usize> {
        let sz = sz.max(0) as usize;
        self.byte_array = vec![0; sz];
        let mut used = vec![0u8; sz];
        let (el_size, big_el_size) = {
            let ct = env.types.get(self.char_type);
            (ct.size(), ct.align_size())
        };
        for w in &self.move_ops {
            let byte_pos = w.offset.wrapping_sub(root_off) as i32; // `int4 bytePos`
            if byte_pos < 0 || i64::from(byte_pos) + i64::from(el_size) > sz as i64 {
                continue;
            }
            let byte_pos = byte_pos as usize;
            let mut val = off_of(d, inp(d, w.op, slot)?);
            used[byte_pos] = if val == 0 { 2 } else { 1 }; // 2 indicates a null terminator
            if big_endian {
                for j in 0..el_size {
                    let shift = (el_size - 1 - j) * 8;
                    self.byte_array[byte_pos + j as usize] = val.checked_shr(shift as u32).unwrap_or(0) as u8;
                }
            } else {
                for j in 0..el_size {
                    self.byte_array[byte_pos + j as usize] = val as u8;
                    val >>= 8;
                }
            }
        }
        if big_el_size <= 0 {
            return Ok(0);
        }
        let max_el = used.len() / big_el_size as usize;
        let mut count = 0usize;
        while count < max_el {
            let val = used[count * big_el_size as usize];
            if val != 1 {
                // Count number of characters not including null terminator
                if val == 2 {
                    count += 1; // Allow a single null terminator
                }
                break;
            }
            count += 1;
        }
        if count < MINIMUM_SEQUENCE_LENGTH {
            return Ok(0);
        }
        if count != self.move_ops.len() {
            let max_off = root_off.wrapping_add(count as u64 * big_el_size as u64);
            self.move_ops.retain(|w| w.offset < max_off);
        }
        Ok(count)
    }

    /// Use the element data-type to select the string copying function: `strncpy`, `wcsncpy`, or
    /// the built-in `memcpy` if no character type matches (`selectStringCopyFunction`). Returns the
    /// id of the built-in and the number of elements (or bytes for `memcpy`) being copied.
    fn select_string_copy_function(&self, env: &FuncEnvMut<'_, '_>) -> (u32, i32) {
        let n = self.num_elements as i32;
        let types = &*env.types;
        if types.get_type_char_sized(types.size_of_char()).ok() == Some(self.char_type) {
            return (BUILTIN_STRNCPY, n);
        }
        if types.get_type_char_sized(types.size_of_wchar()).ok() == Some(self.char_type) {
            return (BUILTIN_WCSNCPY, n);
        }
        (BUILTIN_MEMCPY, n * types.get(self.char_type).align_size())
    }
}

/// Collects a maximal set of `COPY` ops that can be treated as writing a single string into
/// memory, given a starting address and a symbol with a character array as a component
/// (`StringSequence`). If [`transform`](Self::transform) is called, an explicit string is
/// constructed, and the `COPY`s are replaced with a `strncpy` or similar `CALLOTHER` that takes
/// the string as its source input.
#[derive(Clone, Debug)]
pub struct StringSequence {
    base: ArraySequence,
    /// Address within the memory region associated with the root op.
    root_addr: Address,
    /// Starting address of the memory region.
    start_addr: Address,
    /// Symbol at the root address.
    entry: EntryId,
}

impl StringSequence {
    /// Set up for recovering `COPY` ops into a memory range, given a symbol and an address being
    /// `COPY`ed into (`StringSequence::StringSequence`). Check if there is an array of the data-type
    /// `ct` within the symbol, and if so, initialize the memory range for the sequence, gather the
    /// ops and test if the sequence is viable. If not, [`is_valid`](Self::is_valid) is `false`.
    ///
    /// # Errors
    /// A data-type or op cannot be inspected.
    pub fn new(
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        ct: TypeId,
        entry: EntryId,
        root: OpId,
        addr: Address,
    ) -> CoreResult<StringSequence> {
        let mut seq = StringSequence {
            base: ArraySequence::new(d, ct, root)?,
            root_addr: addr,
            start_addr: addr,
            entry,
        };
        let (entry_addr, entry_first, entry_size, sym) = {
            let e = env.db.entry(entry);
            (*e.addr(), e.first(), e.size(), e.symbol())
        };
        if entry_addr.space != addr.space {
            return Ok(seq);
        }
        let mut off = addr.offset.wrapping_sub(entry_first) as i64;
        if off >= i64::from(entry_size) {
            return Ok(seq);
        }
        if off_of(d, inp(d, root, 0)?) == 0 {
            return Ok(seq);
        }
        let mut parent_type = Some(env.db.symbol(sym).type_id());
        let mut array_type: Option<TypeId> = None;
        let mut last_off = 0i64;
        while let Some(pt) = parent_type {
            if pt == ct {
                break;
            }
            array_type = Some(pt);
            last_off = off;
            if env.types.get(pt).needs_resolution() {
                // Resolve through the specific COPY
                match resolve_field(d, env, pt, off, root)? {
                    Some((fty, newoff)) => {
                        parent_type = Some(fty);
                        off = newoff;
                    }
                    None => break,
                }
            } else {
                match env.types.get_sub_type(pt, off)? {
                    Some((sty, newoff)) => {
                        parent_type = Some(sty);
                        off = newoff;
                    }
                    None => parent_type = None,
                }
            }
        }
        let Some(array_type) = array_type else { return Ok(seq) };
        if parent_type != Some(ct) || env.types.get(array_type).metatype() != Metatype::Array {
            return Ok(seq);
        }
        seq.start_addr = addr.sub(env.arch.spaces(), last_off);
        let array_size = env.types.get(array_type).size();
        if !seq.collect_copy_ops(d, env, array_size)? {
            return Ok(seq);
        }
        if !seq.base.check_interference(d) {
            return Ok(seq);
        }
        let arr_size = array_size - addr.offset.wrapping_sub(seq.start_addr.offset) as i32;
        let big = env.arch.spaces().space(addr.space).is_big_endian();
        seq.base.num_elements = seq.base.form_byte_array(d, env, arr_size, 0, addr.offset, big)?;
        Ok(seq)
    }

    /// Return `true` if the sequence was found.
    pub fn is_valid(&self) -> bool {
        self.base.is_valid()
    }

    /// The part shared with [`HeapSequence`].
    pub fn array(&self) -> &ArraySequence {
        &self.base
    }

    /// Collect the ops `COPY`ing constants into the memory region (`collectCopyOps`). The `COPY`s
    /// must be in the same basic block. If any `COPY` size does not match the element type, or
    /// there is a `COPY` to the array entry before the root, return `false`. Otherwise earlier
    /// `COPY`s are skipped, and none are collected after the first gap.
    fn collect_copy_ops(&mut self, d: &Funcdata, env: &FuncEnvMut<'_, '_>, size: i32) -> CoreResult<bool> {
        let mgr = env.arch.spaces();
        let (el_size, align) = {
            let ct = env.types.get(self.base.char_type);
            (ct.size(), ct.align_size())
        };
        let end_addr = self.start_addr.add(mgr, i64::from(size) - 1); // bounds the formal array
        let begin_addr = if self.start_addr != self.root_addr {
            self.root_addr.sub(mgr, i64::from(align)) // or the first address before the root address
        } else {
            self.start_addr
        };
        let bank = &d.graph.ir.vbank;
        let mut diff = self.root_addr.offset.wrapping_sub(self.start_addr.offset) as i32;
        let found: Vec<VarnodeId> =
            bank.loc_iter(bank.begin_loc_addr(&begin_addr), bank.end_loc_addr(&end_addr, mgr)).collect();
        for v in found {
            let Some(op) = def_of(d, v) else { continue };
            if code(d, op) != OpCode::CpuiCopy || po(d, op).parent() != Some(self.base.block) {
                continue;
            }
            if !is_const(d, inp(d, op, 0)?) {
                continue;
            }
            if size_of(d, v) != el_size {
                return Ok(false); // COPY is the wrong size (has yet to be split)
            }
            let tmp_diff = vn(d, v).offset().wrapping_sub(self.start_addr.offset) as i32;
            if tmp_diff < diff {
                if tmp_diff + align == diff {
                    return Ok(false); // COPY to previous element, root is not the first in sequence
                }
                continue;
            } else if tmp_diff > diff {
                if tmp_diff - diff < align {
                    continue;
                }
                if tmp_diff - diff > align {
                    break; // Gap in COPYs
                }
                diff = tmp_diff; // Advanced by one character
            }
            self.base.move_ops.push(WriteNode { offset: vn(d, v).offset(), op, slot: -1 });
        }
        Ok(self.base.move_ops.len() >= MINIMUM_SEQUENCE_LENGTH)
    }

    /// Construct a varnode, with data-type, that acts as a pointer (in)to the symbol to the root
    /// address (`constructTypedPointer`). First a `PTRSUB` is built from the base register to the
    /// symbol. Then, depending on its data-type, additional `PTRSUB`s and `PTRADD`s are built to
    /// get from the start of the symbol to the memory region holding the character data. All the
    /// new varnodes have the appropriate pointer data-type set. Returns the varnode holding the
    /// pointer to the memory region.
    fn construct_typed_pointer(
        &self,
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        insert_point: OpId,
    ) -> CoreResult<VarnodeId> {
        let spc = self.root_addr.space;
        let (is_spacebase, ws) = {
            let s = env.arch.spaces().space(spc);
            (s.space_type() == SpaceType::SpaceBase, s.word_size())
        };
        let mut space_ptr =
            if is_spacebase { d.construct_spacebase_input(env, spc)? } else { d.construct_const_spacebase(env, spc)? };
        let (entry_first, sym) = {
            let e = env.db.entry(self.entry);
            (e.first(), e.symbol())
        };
        let mut base_type = env.db.symbol(sym).type_id();
        let char_type = self.base.char_type;
        let at = po(d, insert_point).addr();
        let ptrsub = d.new_op(2, at);
        d.op_set_opcode(ptrsub, OpCode::CpuiPtrsub);
        d.op_set_input(env, ptrsub, space_ptr, 0)?;
        let mut base_off = AddrSpace::byte_to_address(entry_first, ws);
        let psize = size_of(d, space_ptr);
        let c = d.new_constant(env, psize, base_off)?;
        d.op_set_input(env, ptrsub, c, 1)?;
        space_ptr = d.new_unique_out(env, psize, ptrsub)?;
        d.op_insert_before(ptrsub, insert_point)?;
        let mut cur_type = env.types.get_type_pointer_strip_array(psize, base_type, ws)?;
        upd(d, space_ptr, cur_type);
        let mut cur_off = self.root_addr.offset.wrapping_sub(entry_first) as i64;
        while base_type != char_type {
            let mut el_size = -1;
            if env.types.get(base_type).metatype() == Metatype::Array {
                let el = env.types.get(base_type).as_array().map(|a| a.arrayof);
                el_size = el.map_or(-1, |e| env.types.get(e).align_size());
            }
            let new_off;
            if env.types.get(base_type).needs_resolution() {
                match resolve_field(d, env, base_type, cur_off, insert_point)? {
                    Some((fty, no)) => {
                        base_type = fty;
                        cur_off = no;
                        continue; // Do not create PTRSUB for union resolution here
                    }
                    None => break,
                }
            } else {
                match env.types.get_sub_type(base_type, cur_off)? {
                    Some((sty, no)) => {
                        base_type = sty;
                        new_off = no;
                    }
                    None => break,
                }
            }
            cur_off -= new_off;
            base_off = AddrSpace::byte_to_address(cur_off as u64, ws);
            let op;
            if el_size >= 0 {
                if cur_off == 0 {
                    // Don't create a PTRADD( #0, ...): space_ptr already has the data-type with
                    // ARRAY stripped, and base_type is already updated
                    continue;
                }
                op = d.new_op(3, at);
                d.op_set_opcode(op, OpCode::CpuiPtradd);
                let num_el = cur_off / i64::from(el_size);
                let c1 = d.new_constant(env, 4, num_el as u64)?;
                d.op_set_input(env, op, c1, 1)?;
                let c2 = d.new_constant(env, 4, el_size as u64)?;
                d.op_set_input(env, op, c2, 2)?;
            } else {
                op = d.new_op(2, at);
                d.op_set_opcode(op, OpCode::CpuiPtrsub);
                let sz = size_of(d, space_ptr);
                let c1 = d.new_constant(env, sz, base_off)?;
                d.op_set_input(env, op, c1, 1)?;
            }
            d.op_set_input(env, op, space_ptr, 0)?;
            if env.types.get(cur_type).needs_resolution() {
                d.op_context(env).inherit_union_field_ptr(cur_type, op, 0, insert_point, -1)?;
            }
            let sz = size_of(d, space_ptr);
            space_ptr = d.new_unique_out(env, sz, op)?;
            d.op_insert_before(op, insert_point)?;
            cur_type = env.types.get_type_pointer_strip_array(sz, base_type, ws)?;
            upd(d, space_ptr, cur_type);
            cur_off = new_off;
        }
        if cur_off != 0 {
            let add_op = d.new_op(2, at);
            d.op_set_opcode(add_op, OpCode::CpuiIntAdd);
            d.op_set_input(env, add_op, space_ptr, 0)?;
            base_off = AddrSpace::byte_to_address(cur_off as u64, ws);
            let sz = size_of(d, space_ptr);
            let c = d.new_constant(env, sz, base_off)?;
            d.op_set_input(env, add_op, c, 1)?;
            space_ptr = d.new_unique_out(env, sz, add_op)?;
            d.op_insert_before(add_op, insert_point)?;
            cur_type = env.types.get_type_pointer(sz, char_type, ws)?;
            upd(d, space_ptr, cur_type);
        }
        Ok(space_ptr)
    }

    /// Build the built-in user-op that copies string data (`buildStringCopy`). Its first
    /// (destination) parameter is constructed as a pointer to the array holding the character
    /// data, which may be nested in other arrays or structures. The second (source) parameter is
    /// an *internal string* constructed from the byte array. The third parameter is the constant
    /// indicating the length of the string. The user-op is inserted just before the first `COPY`
    /// of the sequence. `None` if the bytes are not a legal string.
    fn build_string_copy(&self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<Option<OpId>> {
        let insert_point = self.base.move_ops[0].op; // Earliest COPY in the block
        let (el_size, ws) = {
            let ws = env.arch.spaces().space(self.root_addr.space).word_size();
            (env.types.get(self.base.char_type).size(), ws)
        };
        let num_bytes = (self.base.move_ops.len() * el_size as usize).min(self.base.byte_array.len());
        let ptr_size = env.types.size_of_pointer();
        let char_ptr_type = env.types.get_type_pointer(ptr_size, self.base.char_type, ws)?;
        let Some(src_ptr) = get_internal_string(d, env, &self.base.byte_array[..num_bytes], char_ptr_type, insert_point)?
        else {
            return Ok(None);
        };
        let (built_in_id, index) = self.base.select_string_copy_function(env);
        env.arch.register_builtin_userop(built_in_id, env.types)?;
        let at = po(d, insert_point).addr();
        let copy_op = d.new_op(4, at);
        d.op_set_opcode(copy_op, OpCode::CpuiCallother);
        let id = d.new_constant(env, 4, u64::from(built_in_id))?;
        d.op_set_input(env, copy_op, id, 0)?;
        let dest_ptr = self.construct_typed_pointer(d, env, insert_point)?;
        d.op_set_input(env, copy_op, dest_ptr, 1)?;
        d.op_set_input(env, copy_op, src_ptr, 2)?;
        let dest_ty = vn(d, dest_ptr).ty();
        if env.types.get(dest_ty).needs_resolution() {
            d.op_context(env).inherit_union_field_ptr(dest_ty, copy_op, 1, insert_point, -1)?;
        }
        let len_vn = d.new_constant(env, 4, index as u64)?;
        set_length_type(d, env, copy_op, len_vn)?;
        d.op_set_input(env, copy_op, len_vn, 3)?;
        d.op_insert_before(copy_op, insert_point)?;
        Ok(Some(copy_op))
    }

    /// Analyze the output descendants of the given op being removed (`removeForward`): record any
    /// points where the output is being read, for later replacement. Keep track of `PIECE` ops whose
    /// input is from an op being removed, and if both inputs are visited, remove the input points
    /// and add the `PIECE` to the list of ops being removed.
    fn remove_forward(
        d: &Funcdata,
        cur_node: WriteNode,
        xref: &mut BTreeMap<OpId, usize>,
        points: &mut Vec<Option<WriteNode>>,
        dead_ops: &mut Vec<WriteNode>,
    ) -> CoreResult<()> {
        let out = outp(d, cur_node.op)?;
        for op in readers(d, out) {
            if let Some(&at) = xref.get(&op) {
                // We have seen the PIECE twice
                let mut off = points[at].map_or(cur_node.offset, |p| p.offset);
                if cur_node.offset < off {
                    off = cur_node.offset;
                }
                points[at] = None;
                dead_ops.push(WriteNode { offset: off, op, slot: -1 });
            } else {
                let slot = po(d, op).get_slot(out).ok_or_else(|| CoreError::low("Op does not read its input"))?;
                points.push(Some(WriteNode { offset: cur_node.offset, op, slot: slot as i32 }));
                if code(d, op) == OpCode::CpuiPiece {
                    xref.insert(op, points.len() - 1);
                }
            }
        }
        Ok(())
    }

    /// Remove all the `COPY` ops (`removeCopyOps`). Any descendants of a `COPY` output are
    /// redefined with an `INDIRECT` around the `CALLOTHER` op. If the `COPY`s feed into a `PIECE`
    /// op (as part of a `CONCAT` stack), the `PIECE` is removed as well, which may cascade into
    /// removal of other `PIECE` ops in the stack.
    fn remove_copy_ops(&self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, replace_op: OpId) -> CoreResult<()> {
        let mut concat_set: BTreeMap<OpId, usize> = BTreeMap::new();
        let mut points: Vec<Option<WriteNode>> = Vec::new();
        let mut dead_ops: Vec<WriteNode> = Vec::new();
        for &w in &self.base.move_ops {
            Self::remove_forward(d, w, &mut concat_set, &mut points, &mut dead_ops)?;
        }
        let mut pos = 0;
        while pos < dead_ops.len() {
            let w = dead_ops[pos];
            Self::remove_forward(d, w, &mut concat_set, &mut points, &mut dead_ops)?;
            pos += 1;
        }
        let at = po(d, replace_op).addr();
        for p in points.into_iter().flatten() {
            let v = inp(d, p.op, p.slot as usize)?;
            let defined_by_indirect = def_of(d, v).is_some_and(|def| code(d, def) == OpCode::CpuiIndirect);
            if !defined_by_indirect {
                let sz = size_of(d, v);
                let new_in = d.new_constant(env, sz, 0)?;
                let ind_op = d.new_op(2, at);
                d.op_set_opcode(ind_op, OpCode::CpuiIndirect);
                d.op_set_input(env, ind_op, new_in, 0)?;
                let iop = d.new_varnode_iop(env, replace_op)?;
                d.op_set_input(env, ind_op, iop, 1)?;
                d.op_set_output(env, ind_op, v)?;
                d.mark_indirect_creation(ind_op, false)?;
                d.op_insert_before(ind_op, replace_op)?;
            }
        }
        for w in &self.base.move_ops {
            d.op_destroy(&env.view(), w.op)?;
        }
        for w in &dead_ops {
            d.op_destroy(&env.view(), w.op)?;
        }
        Ok(())
    }

    /// Transform the `COPY`s into a single `memcpy` user-op (`transform`). It can only fail if the
    /// byte array does not encode a valid string, in which case `false` is returned. Otherwise a
    /// `CALLOTHER` representing `memcpy` is constructed taking the string constant as its source
    /// pointer, and the original `COPY` ops are removed.
    ///
    /// # Errors
    /// An op or varnode cannot be built.
    pub fn transform(&self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<bool> {
        let Some(mem_cpy_op) = self.build_string_copy(d, env)? else { return Ok(false) };
        self.remove_copy_ops(d, env, mem_cpy_op)?;
        Ok(true)
    }
}

/// `lenVn->updateType(copyOp->inputTypeLocal(3))`, for the length input of a string copy
/// user-op (whose first three inputs are set).
fn set_length_type(d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, copy_op: OpId, len_vn: VarnodeId) -> CoreResult<()> {
    let ops = env.arch.build_type_ops(env.types);
    let ty = ops.input_type_local(&mut d.op_context(env), copy_op, 3)?;
    upd(d, len_vn, ty);
    Ok(())
}

/// The pair of varnodes that flow across a sequence of `INDIRECT`s (`HeapSequence::IndirectPair`).
#[derive(Clone, Copy, Debug)]
struct IndirectPair {
    /// Input to the `INDIRECT`s; `None` once marked as a duplicate of another pair.
    in_vn: Option<VarnodeId>,
    /// Output of the `INDIRECT`s.
    out_vn: VarnodeId,
}

impl IndirectPair {
    fn is_duplicate(&self) -> bool {
        self.in_vn.is_none()
    }
}

/// A sequence of `STORE` operations writing characters through the same string pointer
/// (`HeapSequence`). Given an initial `STORE`, collects a maximal set of `STORE` ops that can be
/// treated as writing a single string into memory. If [`transform`](Self::transform) is called, an
/// explicit string is constructed, and the `STORE`s are replaced with a `strncpy` or similar
/// `CALLOTHER` that takes the string as its source input.
#[derive(Clone, Debug)]
pub struct HeapSequence {
    base: ArraySequence,
    /// Pointer that the sequence is stored to.
    base_pointer: VarnodeId,
    /// Op immediately reading `base_pointer`.
    immed_read: OpId,
    /// Offset (in bytes) relative to the pointer to the root `STORE`.
    base_offset: u64,
    /// Address space being `STORE`d to.
    store_space: SpaceId,
    /// Required multiplier for `PTRADD` ops.
    ptr_add_mult: i32,
    /// Non-constant varnodes being added into the pointer calculation.
    non_const_adds: Vec<VarnodeId>,
}

impl HeapSequence {
    /// From a given `STORE` op, construct the sequence of `STORE`s off of the same root pointer
    /// (`HeapSequence::HeapSequence`). The `STORE`s must be in the same basic block. They can be
    /// out of order but must fill out a contiguous region of memory with a minimum number of
    /// character elements. The values being stored are accumulated in a byte array. The initial
    /// `STORE` must have the earliest offset in the sequence. If a sequence matching these
    /// conditions is not found, [`is_valid`](Self::is_valid) is `false`.
    ///
    /// # Errors
    /// An op or data-type cannot be inspected.
    pub fn new(d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, ct: TypeId, root: OpId) -> CoreResult<HeapSequence> {
        let store_space = vn(d, inp(d, root, 0)?).space_from_const();
        let ws = env.arch.spaces().space(store_space).word_size();
        let ptr_add_mult = AddrSpace::byte_to_address_int(i64::from(env.types.get(ct).align_size()), ws) as i32;
        let base_pointer = inp(d, root, 1)?;
        let mut seq = HeapSequence {
            base: ArraySequence::new(d, ct, root)?,
            base_pointer,
            immed_read: root,
            base_offset: 0,
            store_space,
            ptr_add_mult,
            non_const_adds: Vec::new(),
        };
        seq.find_base_pointer(d)?;
        if !seq.collect_store_ops(d, env)? {
            return Ok(seq);
        }
        if !seq.base.check_interference(d) {
            return Ok(seq);
        }
        let arr_size = seq.base.move_ops.len() as i32 * env.types.get(ct).align_size();
        let big = env.arch.spaces().space(store_space).is_big_endian();
        seq.base.num_elements = seq.base.form_byte_array(d, env, arr_size, 2, 0, big)?;
        Ok(seq)
    }

    /// Return `true` if the sequence was found.
    pub fn is_valid(&self) -> bool {
        self.base.is_valid()
    }

    /// The part shared with [`StringSequence`].
    pub fn array(&self) -> &ArraySequence {
        &self.base
    }

    /// From the pointer of the root `STORE`, backtrack through `PTRADD`s and `COPY`s to a putative
    /// root varnode pointer (`findBasePointer`).
    fn find_base_pointer(&mut self, d: &Funcdata) -> CoreResult<()> {
        self.base_pointer = inp(d, self.base.root_op, 1)?;
        self.immed_read = self.base.root_op;
        while let Some(op) = def_of(d, self.base_pointer) {
            match code(d, op) {
                OpCode::CpuiPtradd => {
                    let sz = off_of(d, inp(d, op, 2)?) as i64;
                    if sz != i64::from(self.ptr_add_mult) {
                        break;
                    }
                }
                OpCode::CpuiCopy => {}
                _ => break,
            }
            self.base_pointer = inp(d, op, 0)?;
            self.immed_read = op;
        }
        Ok(())
    }

    /// Is `opc` one of the pointer arithmetic op-codes that `findDuplicateBases` follows?
    fn is_ptr_arith(opc: OpCode) -> bool {
        matches!(opc, OpCode::CpuiPtrsub | OpCode::CpuiIntAdd | OpCode::CpuiPtradd)
    }

    /// The constant offset added by a `PTRSUB`/`INT_ADD`/`PTRADD`, in bytes.
    fn arith_offset(d: &Funcdata, op: OpId) -> CoreResult<u64> {
        let mut off = off_of(d, inp(d, op, 1)?);
        if code(d, op) == OpCode::CpuiPtradd {
            off = off.wrapping_mul(off_of(d, inp(d, op, 2)?));
        }
        Ok(off)
    }

    /// Back-track from the base pointer through `PTRSUB`s, `PTRADD`s and `INT_ADD`s to an earlier
    /// root, keeping track of any offsets. If an earlier root exists, trace forward through ops
    /// trying to match the offsets. For traces of ops whose offsets match exactly, the resulting
    /// varnode is added to the list of duplicates (`findDuplicateBases`). The list includes the
    /// base pointer.
    fn find_duplicate_bases(&self, d: &Funcdata) -> CoreResult<Vec<VarnodeId>> {
        let Some(mut op) = def_of(d, self.base_pointer) else { return Ok(vec![self.base_pointer]) };
        if !Self::is_ptr_arith(code(d, op)) || !is_const(d, inp(d, op, 1)?) {
            return Ok(vec![self.base_pointer]);
        }
        let mut offset: Vec<u64> = Vec::new();
        let mut copy_root;
        loop {
            offset.push(Self::arith_offset(d, op)?);
            copy_root = inp(d, op, 0)?;
            let Some(next) = def_of(d, copy_root) else { break };
            op = next;
            if !Self::is_ptr_arith(code(d, op)) {
                break;
            }
            if !is_const(d, inp(d, op, 1)?) {
                break;
            }
        }
        let mut duplist = vec![copy_root];
        for &want in offset.iter().rev() {
            let midlist = std::mem::take(&mut duplist);
            for v in midlist {
                for op in readers(d, v) {
                    if !Self::is_ptr_arith(code(d, op)) {
                        continue;
                    }
                    if inp(d, op, 0)? != v || !is_const(d, inp(d, op, 1)?) {
                        continue;
                    }
                    if Self::arith_offset(d, op)? != want {
                        continue;
                    }
                    duplist.push(outp(d, op)?);
                }
            }
        }
        Ok(duplist)
    }

    /// Find `STORE`s with pointers derived from the base pointer that are in the same basic block
    /// as the root `STORE` (`findInitialStores`). The root `STORE` is not included.
    fn find_initial_stores(&self, d: &Funcdata) -> CoreResult<Vec<OpId>> {
        let mut stores = Vec::new();
        let mut ptradds = self.find_duplicate_bases(d)?;
        let mut pos = 0;
        while pos < ptradds.len() {
            let v = ptradds[pos];
            pos += 1;
            for op in readers(d, v) {
                match code(d, op) {
                    OpCode::CpuiPtradd => {
                        if inp(d, op, 0)? != v {
                            continue;
                        }
                        // We only check array element size here, if we checked the data-type, we
                        // would need to take into account different pointer styles to the same
                        // element data-type
                        if off_of(d, inp(d, op, 2)?) as i64 != i64::from(self.ptr_add_mult) {
                            continue;
                        }
                        ptradds.push(outp(d, op)?);
                    }
                    OpCode::CpuiCopy => ptradds.push(outp(d, op)?),
                    OpCode::CpuiStore => {
                        if po(d, op).parent() != Some(self.base.block) || op == self.base.root_op {
                            continue;
                        }
                        if inp(d, op, 1)? != v {
                            continue;
                        }
                        stores.push(op);
                    }
                    _ => {}
                }
            }
        }
        Ok(stores)
    }

    /// Recursively walk an `INT_ADD` tree from a given root, collecting offsets and non-constant
    /// elements (`calcAddElements`). Returns the sum of the constant offsets; non-constant varnodes
    /// are added to `non_const`. Recursion is depth limited.
    fn calc_add_elements(d: &Funcdata, v: VarnodeId, non_const: &mut Vec<VarnodeId>, max_depth: i32) -> CoreResult<u64> {
        if is_const(d, v) {
            return Ok(off_of(d, v));
        }
        let def = def_of(d, v);
        let Some(def) = def.filter(|&o| code(d, o) == OpCode::CpuiIntAdd && max_depth != 0) else {
            non_const.push(v);
            return Ok(0);
        };
        let mut res = Self::calc_add_elements(d, inp(d, def, 0)?, non_const, max_depth - 1)?;
        res = res.wrapping_add(Self::calc_add_elements(d, inp(d, def, 1)?, non_const, max_depth - 1)?);
        Ok(res)
    }

    /// Calculate the byte offset, and any non-constant additive elements, between the given varnode
    /// and the base pointer (`calcPtraddOffset`): walk backward from the varnode through `PTRADD`s
    /// and `COPY`s, summing the offsets encountered.
    fn calc_ptradd_offset(
        &self,
        d: &Funcdata,
        env: &FuncEnvMut<'_, '_>,
        start: VarnodeId,
        non_const: &mut Vec<VarnodeId>,
    ) -> CoreResult<u64> {
        let mut res: u64 = 0;
        let mut v = start;
        while let Some(op) = def_of(d, v) {
            match code(d, op) {
                OpCode::CpuiPtradd => {
                    let mult = off_of(d, inp(d, op, 2)?);
                    if mult as i64 != i64::from(self.ptr_add_mult) {
                        break;
                    }
                    let off = Self::calc_add_elements(d, inp(d, op, 1)?, non_const, 3)?;
                    res = res.wrapping_add(off.wrapping_mul(mult));
                    v = inp(d, op, 0)?;
                }
                OpCode::CpuiCopy => v = inp(d, op, 0)?,
                _ => break,
            }
        }
        let ws = env.arch.spaces().space(self.store_space).word_size();
        Ok(AddrSpace::address_to_byte_int(res as i64, ws) as u64)
    }

    /// Test if a `STORE` value has the matching form for the sequence (`testValue`): a constant of
    /// the size of the element.
    fn test_value(&self, d: &Funcdata, env: &FuncEnvMut<'_, '_>, op: OpId) -> CoreResult<bool> {
        let v = inp(d, op, 2)?;
        Ok(is_const(d, v) && size_of(d, v) == env.types.get(self.base.char_type).size())
    }

    /// Collect the ops `STORE`ing into a memory region from the same root pointer
    /// (`collectStoreOps`). The final set of `STORE`s will all be in the same basic block as the
    /// root `STORE` and have a greater than or equal offset. `true` if the minimum sequence size is
    /// reached.
    fn collect_store_ops(&mut self, d: &Funcdata, env: &FuncEnvMut<'_, '_>) -> CoreResult<bool> {
        let init_stores = self.find_initial_stores(d)?;
        if init_stores.len() + 1 < MINIMUM_SEQUENCE_LENGTH {
            return Ok(false);
        }
        let max_size = MAXIMUM_SEQUENCE_LENGTH * env.types.get(self.base.char_type).align_size() as u64; // Maximum bytes
        let addr_size = env.arch.spaces().space(self.store_space).addr_size();
        let wrap_mask = calc_mask(addr_size as i32);
        let root_ptr = inp(d, self.base.root_op, 1)?;
        let mut non_const_adds = Vec::new();
        self.base_offset = self.calc_ptradd_offset(d, env, root_ptr, &mut non_const_adds)?;
        self.non_const_adds = non_const_adds;
        for op in init_stores {
            let mut non_const_comp = Vec::new();
            let cur_offset = self.calc_ptradd_offset(d, env, inp(d, op, 1)?, &mut non_const_comp)?;
            let diff = cur_offset.wrapping_sub(self.base_offset) & wrap_mask; // Allow wrapping relative to base pointer
            if self.non_const_adds == non_const_comp {
                if diff >= max_size {
                    return Ok(false); // Root is not the earliest STORE, or offsets span range larger than max_size
                }
                if !self.test_value(d, env, op)? {
                    return Ok(false);
                }
                self.base.move_ops.push(WriteNode { offset: diff, op, slot: -1 });
            }
        }
        self.base.move_ops.push(WriteNode { offset: 0, op: self.base.root_op, slot: -1 });
        Ok(true)
    }

    /// Build the built-in user-op that copies string data (`buildStringCopy`). Its first
    /// (destination) parameter is the base pointer of the `STORE`s with the base offset added to
    /// it. The second (source) parameter is an *internal string* constructed from the byte array.
    /// The third parameter is the constant indicating the length of the string. The user-op is
    /// inserted just before the earliest `STORE`. `None` if the bytes are not a legal string.
    fn build_string_copy(&self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<Option<OpId>> {
        let insert_point = self.base.move_ops[0].op; // Earliest STORE in the block
        let root_ptr = inp(d, self.base.root_op, 1)?;
        let char_ptr_type = type_read(d, env, root_ptr, self.base.root_op)?;
        let num_bytes =
            (self.base.num_elements * env.types.get(self.base.char_type).size() as usize).min(self.base.byte_array.len());
        let Some(src_ptr) = get_internal_string(d, env, &self.base.byte_array[..num_bytes], char_ptr_type, insert_point)?
        else {
            return Ok(None);
        };
        let at = po(d, insert_point).addr();
        let mut dest_ptr = self.base_pointer;
        let psize = size_of(d, self.base_pointer);
        let align = env.types.get(self.base.char_type).align_size();
        if self.base_offset != 0 || !self.non_const_adds.is_empty() {
            // Create the index varnode
            let mut index_vn: Option<VarnodeId> = None;
            let int_type = env.types.get_base(psize, Metatype::Int)?;
            if let Some(&first) = self.non_const_adds.first() {
                // Add in any non-constant varnodes
                let mut acc = first;
                for &next in &self.non_const_adds[1..] {
                    let add_op = d.new_op(2, at);
                    d.op_set_opcode(add_op, OpCode::CpuiIntAdd);
                    d.op_set_input(env, add_op, acc, 0)?;
                    d.op_set_input(env, add_op, next, 1)?;
                    let sz = size_of(d, acc);
                    acc = d.new_unique_out(env, sz, add_op)?;
                    upd(d, acc, int_type);
                    d.op_insert_before(add_op, insert_point)?;
                }
                index_vn = Some(acc);
            }
            if self.base_offset != 0 {
                // Add in any non-zero constant
                let num_el = self.base_offset / align as u64;
                let cvn = d.new_constant(env, psize, num_el)?;
                upd(d, cvn, int_type);
                index_vn = Some(match index_vn {
                    None => cvn,
                    Some(prev) => {
                        let add_op = d.new_op(2, at);
                        d.op_set_opcode(add_op, OpCode::CpuiIntAdd);
                        d.op_set_input(env, add_op, prev, 0)?;
                        d.op_set_input(env, add_op, cvn, 1)?;
                        let sz = size_of(d, prev);
                        let res = d.new_unique_out(env, sz, add_op)?;
                        upd(d, res, int_type);
                        d.op_insert_before(add_op, insert_point)?;
                        res
                    }
                });
            }
            let index_vn = index_vn.ok_or_else(|| CoreError::low("Heap sequence has no index"))?;
            let ptr_add = d.new_op(3, at);
            d.op_set_opcode(ptr_add, OpCode::CpuiPtradd);
            dest_ptr = d.new_unique_out(env, psize, ptr_add)?;
            d.op_set_input(env, ptr_add, self.base_pointer, 0)?;
            d.op_set_input(env, ptr_add, index_vn, 1)?;
            let c = d.new_constant(env, psize, align as u64)?;
            d.op_set_input(env, ptr_add, c, 2)?;
            upd(d, dest_ptr, char_ptr_type);
            d.op_insert_before(ptr_add, insert_point)?;
            let bp_ty = vn(d, self.base_pointer).ty();
            if env.types.get(bp_ty).needs_resolution() {
                let slot = po(d, self.immed_read).get_slot(self.base_pointer).map_or(-1, |s| s as i32);
                d.op_context(env).inherit_union_field(bp_ty, ptr_add, 0, self.immed_read, slot);
            }
        }
        let (built_in_id, index) = self.base.select_string_copy_function(env);
        env.arch.register_builtin_userop(built_in_id, env.types)?;
        let copy_op = d.new_op(4, at);
        d.op_set_opcode(copy_op, OpCode::CpuiCallother);
        let id = d.new_constant(env, 4, u64::from(built_in_id))?;
        d.op_set_input(env, copy_op, id, 0)?;
        d.op_set_input(env, copy_op, dest_ptr, 1)?;
        d.op_set_input(env, copy_op, src_ptr, 2)?;
        let len_vn = d.new_constant(env, 4, index as u64)?;
        set_length_type(d, env, copy_op, len_vn)?;
        d.op_set_input(env, copy_op, len_vn, 3)?;
        d.op_insert_before(copy_op, insert_point)?;
        let dest_ty = vn(d, dest_ptr).ty();
        if env.types.get(dest_ty).needs_resolution() {
            let slot = po(d, self.immed_read).get_slot(dest_ptr).map_or(-1, |s| s as i32);
            d.op_context(env).inherit_union_field(dest_ty, copy_op, 1, self.immed_read, slot);
        }
        Ok(Some(copy_op))
    }

    /// Gather the `INDIRECT` ops attached to the final sequence `STORE`s and their input/output
    /// varnode pairs (`gatherIndirectPairs`). There may be chained `INDIRECT`s for a single storage
    /// location as it crosses multiple `STORE` ops. Only the initial input and final output are
    /// gathered.
    fn gather_indirect_pairs(&self, d: &mut Funcdata) -> (Vec<OpId>, Vec<IndirectPair>) {
        let mut indirects: Vec<OpId> = Vec::new();
        let mut pairs: Vec<IndirectPair> = Vec::new();
        for w in &self.base.move_ops {
            let mut cur = d.graph.ir.obank.previous_op(w.op);
            while let Some(op) = cur {
                if code(d, op) != OpCode::CpuiIndirect {
                    break;
                }
                d.graph.ir.obank[op].set_mark();
                indirects.push(op);
                cur = d.graph.ir.obank.previous_op(op);
            }
        }
        for &op in &indirects {
            let Some(outvn) = po(d, op).output() else { continue };
            // Look for a read of outvn that is not by another STORE INDIRECT
            let has_use = readers(d, outvn).into_iter().any(|u| !po(d, u).is_mark());
            if has_use {
                let Some(mut invn) = po(d, op).input(0) else { continue };
                while let Some(def_op) = def_of(d, invn) {
                    // Trace back to an input varnode that is not defined by a STORE INDIRECT
                    if !po(d, def_op).is_mark() {
                        break;
                    }
                    let Some(next) = po(d, def_op).input(0) else { break };
                    invn = next;
                }
                pairs.push(IndirectPair { in_vn: Some(invn), out_vn: outvn });
            }
        }
        for &op in &indirects {
            d.graph.ir.obank[op].clear_mark();
        }
        (indirects, pairs)
    }

    /// Find and eliminate duplicate `INDIRECT` pairs (`deduplicatePairs`). It is possible that
    /// `INDIRECT`s collected from different effect ops share the same output storage. Find any
    /// output varnodes that share storage and replace all their reads with a single representative
    /// varnode. `false` if the deduplication does not succeed.
    fn deduplicate_pairs(d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, pairs: &mut [IndirectPair]) -> CoreResult<bool> {
        if pairs.is_empty() {
            return Ok(true);
        }
        let mut order: Vec<usize> = (0..pairs.len()).collect();
        // `std::sort` with `compareOutput`: pairs sharing storage tie, and the first of them becomes the head
        // the others are replaced by, so the library's tie order matters (see `stl_sort`)
        crate::decompiler::core::stl_sort::stl_sort_by(&mut order, |&a, &b| {
            let (v1, v2) = (vn(d, pairs[a].out_vn), vn(d, pairs[b].out_vn)); // compareOutput
            (v1.space().0, v1.offset(), v1.size()) < (v2.space().0, v2.offset(), v2.size())
        });
        let mut head = order[0];
        let mut dup_count = 0;
        for &i in &order[1..] {
            let overlap = vn(d, pairs[head].out_vn).characterize_overlap(vn(d, pairs[i].out_vn));
            if overlap == 1 {
                return Ok(false); // Partial overlap
            }
            if overlap == 2 {
                if pairs[i].in_vn != pairs[head].in_vn {
                    return Ok(false); // Same storage coming from different sources
                }
                pairs[i].in_vn = None; // markDuplicate
                dup_count += 1; // Found a duplicate, keep the same head for next iteration
            } else {
                head = i; // No overlap, move to next head
            }
        }
        if dup_count > 0 {
            head = order[0];
            for &i in &order[1..] {
                if pairs[i].is_duplicate() {
                    d.total_replace(env, pairs[i].out_vn, pairs[head].out_vn)?;
                } else {
                    head = i;
                }
            }
        }
        Ok(true)
    }

    /// Remove all the `STORE` ops (`removeStoreOps`). If the `STORE` pointer no longer has any
    /// other uses, remove the `PTRADD` producing it, recursively, up to the base pointer.
    /// `INDIRECT` ops surrounding any `STORE` that is removed are replaced with `INDIRECT`s around
    /// the user-op replacing the `STORE`s.
    fn remove_store_ops(
        &self,
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        indirects: &[OpId],
        pairs: &[IndirectPair],
        replace_op: OpId,
    ) -> CoreResult<()> {
        for p in pairs {
            // Unhook varnodes we don't want destroyed
            if let Some(def) = vn(d, p.out_vn).def() {
                d.op_unset_output(def);
            }
        }
        for w in &self.base.move_ops {
            d.op_destroy_recursive(&env.view(), w.op)?;
        }
        for &op in indirects {
            d.op_destroy(&env.view(), op)?;
        }
        let at = po(d, replace_op).addr();
        for p in pairs {
            let Some(in_vn) = p.in_vn else { continue };
            let new_ind = d.new_op(2, at);
            d.op_set_opcode(new_ind, OpCode::CpuiIndirect);
            d.op_set_output(env, new_ind, p.out_vn)?;
            d.op_set_input(env, new_ind, in_vn, 0)?;
            let iop = d.new_varnode_iop(env, replace_op)?;
            d.op_set_input(env, new_ind, iop, 1)?;
            d.op_insert_before(new_ind, replace_op)?;
        }
        Ok(())
    }

    /// Transform the `STORE`s into a single `memcpy` user-op (`transform`). The user-op
    /// representing the string move is created and all the `STORE` ops are removed. `false` if the
    /// accumulated bytes do not represent a legal string, or the `INDIRECT` flow cannot be kept.
    ///
    /// # Errors
    /// An op or varnode cannot be built.
    pub fn transform(&self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<bool> {
        let (indirects, mut pairs) = self.gather_indirect_pairs(d);
        if !Self::deduplicate_pairs(d, env, &mut pairs)? {
            return Ok(false);
        }
        let Some(mem_cpy_op) = self.build_string_copy(d, env)? else { return Ok(false) };
        self.remove_store_ops(d, env, &indirects, &pairs, mem_cpy_op)?;
        Ok(true)
    }
}

rule_struct!(
    /// Replace a sequence of `COPY` ops moving single characters with a `CALLOTHER` copying a
    /// whole string (`RuleStringCopy`). Given a root `COPY` of a constant character, search for
    /// other `COPY`s in the same basic block that form a sequence of characters that can be
    /// interpreted as a single string. Replace the sequence of `COPY`s with a single `memcpy` or
    /// `wcsncpy` user-op.
    RuleStringCopy,
    "stringcopy"
);

impl Rule for RuleStringCopy {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiCopy]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        if !is_const(d, inp(d, op, 0)?) {
            return Ok(0); // Constant
        }
        let outvn = outp(d, op)?;
        let ct = type_def(d, env, outvn)?;
        {
            let t = env.types.get(ct);
            if !t.is_char_print() || t.is_opaque_string() {
                return Ok(0); // Copied to a "char" data-type varnode
            }
        }
        if !vn(d, outvn).is_addr_tied() {
            return Ok(0);
        }
        let Some(scope) = d.scope_local() else { return Ok(0) };
        let (addr, size) = (vn(d, outvn).addr(), size_of(d, outvn));
        let use_point = po(d, op).addr();
        let Some(entry) = env.query_container(scope, &addr, size, &use_point)? else { return Ok(0) };
        let sequence = StringSequence::new(d, env, ct, entry, op, addr)?;
        if !sequence.is_valid() {
            return Ok(0);
        }
        Ok(i32::from(sequence.transform(d, env)?))
    }
}

rule_struct!(
    /// Replace a sequence of `STORE` ops moving single characters with a `CALLOTHER` copying a
    /// whole string (`RuleStringStore`). Given a root `STORE` of a constant character, search for
    /// other `STORE`s in the same basic block off of the same base pointer that form a sequence
    /// that can be interpreted as a single string. Replace the `STORE`s with a single `strncpy` or
    /// `wcsncpy` user-op.
    RuleStringStore,
    "stringstore"
);

impl Rule for RuleStringStore {
    rule_base!();

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiStore]
    }

    fn apply_op(&mut self, op: OpId, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<i32> {
        if !is_const(d, inp(d, op, 2)?) {
            return Ok(0); // Constant
        }
        let ptrvn = inp(d, op, 1)?;
        let ct = type_read(d, env, ptrvn, op)?;
        let Some(ptrto) = env.types.get(ct).as_pointer().map(|p| p.ptrto) else { return Ok(0) };
        if env.types.get(ct).metatype() != Metatype::Ptr {
            return Ok(0);
        }
        {
            let t = env.types.get(ptrto);
            if !t.is_char_print() || t.is_opaque_string() {
                return Ok(0); // Copied to a "char" data-type varnode
            }
        }
        let sequence = HeapSequence::new(d, env, ptrto, op)?;
        if !sequence.is_valid() {
            return Ok(0);
        }
        Ok(i32::from(sequence.transform(d, env)?))
    }
}
