//! `BitFieldInsertTransform`: convert bit-field insertion expressions into explicit `INSERT` ops.
//!
//! [`do_trace`](BitFieldInsertTransform::do_trace) traces backward from a root varnode that
//! contains bit-fields to find points that can be treated as a value written to an individual
//! bit-field, creating an [`InsertRecord`] at each point. If all bits of the varnode are accounted
//! for, [`apply`](BitFieldInsertTransform::apply) transforms the expressions based on the records.

use crate::decompiler::core::address::{calc_mask, extend_signbit, leastsigbit_set, popcount, BitRange};
use crate::decompiler::core::error::CoreResult;
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{pointer_equality, root_pointer, InsertExpression, OpId, UnionContext, VarnodeId};
use crate::decompiler::core::types::{Metatype, TypeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::super::batch_b::{code, def_of, inp, is_const, off_of, outp, po, size_of, vn};
use super::state::{BitFieldNodeState, BitFieldTransform};

/// The largest container the mask arithmetic (a `uintb`) can describe, in bytes.
const MAX_MASK_BYTES: i32 = 8;

/// Info about a varnode that can be treated as a write to a single bit-field
/// (`BitFieldInsertTransform::InsertRecord`).
#[derive(Clone, Copy, Debug)]
struct InsertRecord {
    /// Value being inserted (or `None` for a constant).
    vn: Option<VarnodeId>,
    /// Constant value being inserted.
    const_val: u64,
    /// Data-type associated with the value.
    dt: Option<TypeId>,
    /// Position being inserted to.
    pos: i32,
    /// Number of bits being inserted.
    num_bits: i32,
    /// Amount the value needs to be right shifted.
    shift_amount: i32,
}

/// Converts bit-field insertion expressions into explicit `INSERT` operations
/// (`BitFieldInsertTransform`).
#[derive(Debug)]
pub struct BitFieldInsertTransform {
    /// The state shared with the pull transform.
    base: BitFieldTransform,
    /// `STORE` to the bit-fields, or the op outputting to the bit-fields.
    final_write_op: OpId,
    /// Value prior to insertion.
    original_value: Option<VarnodeId>,
    /// Bit-field container written to.
    mapped_vn: Option<VarnodeId>,
    /// Insertion actions.
    insert_list: Vec<InsertRecord>,
}

impl BitFieldInsertTransform {
    /// The op-codes allowed for the final write (`allowedFinalWrites`).
    pub const ALLOWED_FINAL_WRITES: [OpCode; 29] = [
        OpCode::CpuiCopy,
        OpCode::CpuiIntEqual,
        OpCode::CpuiIntNotequal,
        OpCode::CpuiIntSless,
        OpCode::CpuiIntSlessequal,
        OpCode::CpuiIntLess,
        OpCode::CpuiIntLessequal,
        OpCode::CpuiIntZext,
        OpCode::CpuiIntSext,
        OpCode::CpuiIntAdd,
        OpCode::CpuiIntCarry,
        OpCode::CpuiIntScarry,
        OpCode::CpuiIntXor,
        OpCode::CpuiIntAnd,
        OpCode::CpuiIntOr,
        OpCode::CpuiIntLeft,
        OpCode::CpuiIntRight,
        OpCode::CpuiIntSright,
        OpCode::CpuiIntMult,
        OpCode::CpuiBoolNegate,
        OpCode::CpuiBoolXor,
        OpCode::CpuiBoolAnd,
        OpCode::CpuiBoolOr,
        OpCode::CpuiFloatEqual,
        OpCode::CpuiFloatNotequal,
        OpCode::CpuiFloatLess,
        OpCode::CpuiFloatLessequal,
        OpCode::CpuiFloatNan,
        OpCode::CpuiSubpiece,
    ];

    /// Construct from the op terminating a putative bit-field expression: `op` is a `STORE`, an
    /// `INDIRECT` of a mapped storage location, or the op writing that location; `dt` is the
    /// structure containing the bit-fields and `off` the byte offset into it.
    ///
    /// # Errors
    /// An op expected to have inputs or an output does not.
    pub fn new(d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, op: OpId, dt: TypeId, off: i32) -> CoreResult<Self> {
        let mut t = BitFieldInsertTransform {
            base: BitFieldTransform::new(env, dt, off),
            final_write_op: op,
            original_value: None,
            mapped_vn: None,
            insert_list: Vec::new(),
        };
        if t.base.initial_offset == -1 {
            return Ok(t);
        }
        let outvn;
        if code(d, op) == OpCode::CpuiStore {
            outvn = inp(d, op, 2)?;
        } else if code(d, op) == OpCode::CpuiIndirect {
            t.mapped_vn = Some(outp(d, op)?); // Keep the storage location of the INDIRECT output
            outvn = inp(d, op, 0)?;
            let Some(def) = def_of(d, outvn) else { return Ok(t) };
            t.final_write_op = def; // But use the op feeding the INDIRECT as the final write
            if !vn(d, outp(d, op)?).is_addr_tied() {
                return Ok(t);
            }
            // Check that the op feeding the INDIRECT is in the allowed list
            if !Self::ALLOWED_FINAL_WRITES.contains(&code(d, def)) {
                return Ok(t);
            }
        } else {
            outvn = outp(d, op)?;
            t.mapped_vn = Some(outvn);
            if !vn(d, outvn).is_addr_tied() {
                return Ok(t);
            }
        }
        t.base.container_size = size_of(d, outvn);
        t.original_value = None;
        t.base.establish_fields(env, outvn, size_of(d, outvn), true);
        Ok(t)
    }

    /// Is the given state a partial field whose storage location is overwritten later in the same
    /// basic block (`isOverwrittenPartial`)?
    fn is_overwritten_partial(&self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, state: &BitFieldNodeState) -> CoreResult<bool> {
        if state.field.is_some() {
            return Ok(false); // Field is not partial
        }
        if state.bits_field.byte_size > MAX_MASK_BYTES {
            return Ok(false);
        }
        if code(d, self.final_write_op) != OpCode::CpuiStore {
            let Some(mapped) = self.mapped_vn else { return Ok(false) };
            // Reconstruct the original bit range
            let cur_range = BitRange::new(
                self.base.initial_offset,
                size_of(d, mapped),
                state.orig_least_sig_bit,
                state.bits_field.num_bits,
                self.base.is_big_endian,
            );
            let Some(bl) = po(d, self.final_write_op).parent() else { return Ok(false) };
            return BitFieldTransform::find_overwrite(d, env, mapped, bl, &cur_range);
        }
        Ok(false)
    }

    /// Is the state's varnode an original value defined by a `ZPULL` or `SPULL` of the bit-field
    /// itself (`checkPulledOriginalValue`)?
    fn check_pulled_original_value(&mut self, d: &Funcdata, state: &BitFieldNodeState) -> CoreResult<bool> {
        let Some(node) = state.node else { return Ok(false) };
        let Some(op) = def_of(d, node) else { return Ok(false) };
        let opc = code(d, op);
        if opc != OpCode::CpuiZpull && opc != OpCode::CpuiSpull {
            return Ok(false);
        }
        let pos = off_of(d, inp(d, op, 1)?) as i32;
        let numbits = off_of(d, inp(d, op, 2)?) as i32;
        if pos != state.bits_field.least_sig_bit {
            return Ok(false);
        }
        if numbits != state.bits_field.num_bits {
            return Ok(false);
        }
        self.check_original_base(d, inp(d, op, 0)?)
    }

    /// If the varnode is the initial value of the storage being inserted into, return `true`. This
    /// can be either the result of the initial `LOAD` or the mapped storage location being read
    /// directly (`checkOriginalBase`).
    fn check_original_base(&mut self, d: &Funcdata, v: VarnodeId) -> CoreResult<bool> {
        if code(d, self.final_write_op) == OpCode::CpuiStore {
            let Some(load_op) = def_of(d, v) else { return Ok(false) };
            if code(d, load_op) != OpCode::CpuiLoad {
                return Ok(false);
            }
            let (vbank, obank) = (&d.graph.ir.vbank, &d.graph.ir.obank);
            if !pointer_equality(inp(d, load_op, 1)?, inp(d, self.final_write_op, 1)?, vbank, obank) {
                return Ok(false);
            }
            if po(d, load_op).parent() != po(d, self.final_write_op).parent() {
                return Ok(false);
            }
        } else {
            let Some(mapped) = self.mapped_vn else { return Ok(false) };
            if mapped == v {
                return Ok(false);
            }
            if vn(d, mapped).addr() != vn(d, v).addr() || size_of(d, mapped) != size_of(d, v) {
                return Ok(false);
            }
            if !vn(d, v).is_addr_tied() {
                return Ok(false);
            }
        }
        self.original_value = Some(v);
        Ok(true)
    }

    /// Is the state's varnode a (partial) copy of the original value being inserted into
    /// (`isOriginalValue`)?
    fn is_original_value(&mut self, d: &Funcdata, state: &BitFieldNodeState) -> CoreResult<bool> {
        if state.bits_field.least_sig_bit != state.orig_least_sig_bit {
            return Ok(false);
        }
        let Some(node) = state.node else { return Ok(false) };
        if Some(node) == self.original_value {
            return Ok(true);
        }
        if self.check_pulled_original_value(d, state)? {
            return Ok(true);
        }
        self.check_original_base(d, node)
    }

    /// Create an `InsertRecord` writing a constant into the field. If the state is not following a
    /// specific field, return `false` (`addConstantWrite`).
    fn add_constant_write(&mut self, d: &Funcdata, state: &mut BitFieldNodeState) -> CoreResult<bool> {
        let Some(node) = state.node.take() else { return Ok(false) };
        let mut value = off_of(d, node);
        let Some(field) = state.field else { return Ok(false) };
        if state.bits_field.byte_size > MAX_MASK_BYTES {
            return Ok(false);
        }
        let mask = state.bits_field.mask();
        value &= mask;
        value = value.checked_shr(state.bits_field.least_sig_bit as u32).unwrap_or(0);
        if field.is_int {
            value = extend_signbit(value, state.bits_field.num_bits, state.bits_field.byte_size);
        }
        self.insert_list.push(InsertRecord {
            vn: None,
            const_val: value,
            dt: Some(field.ty),
            pos: state.orig_least_sig_bit,
            num_bits: field.bits.num_bits,
            shift_amount: 0,
        });
        Ok(true)
    }

    /// Create an `InsertRecord` writing 0 into the field, and stop following the state. If the
    /// state is not following a specific field, return `false` (`addZeroOut`).
    fn add_zero_out(&mut self, state: &mut BitFieldNodeState) -> bool {
        state.node = None;
        let Some(field) = state.field else { return false };
        self.insert_list.push(InsertRecord {
            vn: None,
            const_val: 0,
            dt: Some(field.ty),
            pos: state.orig_least_sig_bit,
            num_bits: field.bits.num_bits,
            shift_amount: 0,
        });
        true
    }

    /// Create an `InsertRecord` writing the state's varnode into the field (`addFieldWrite`).
    fn add_field_write(&mut self, d: &Funcdata, env: &FuncEnvMut<'_, '_>, state: &mut BitFieldNodeState) {
        let (Some(node), Some(field)) = (state.node.take(), state.field) else { return };
        let dt = if env.types.get(field.ty).size() != size_of(d, node) { None } else { Some(field.ty) };
        self.insert_list.push(InsertRecord {
            vn: Some(node),
            const_val: 0,
            dt,
            pos: state.orig_least_sig_bit,
            num_bits: field.bits.num_bits,
            shift_amount: state.bits_field.least_sig_bit,
        });
    }

    /// Follow the bit-field back through an `INT_AND` with a mask (`handleAndBack`): if the mask
    /// zeroes out the field, create a zero record; if it fully contains the field, follow the field
    /// through the first input.
    fn handle_and_back(&mut self, d: &Funcdata, state: &mut BitFieldNodeState, op: OpId) -> CoreResult<bool> {
        let cvn = inp(d, op, 1)?;
        if !is_const(d, cvn) {
            return Ok(false);
        }
        if state.bits_field.byte_size > MAX_MASK_BYTES {
            return Ok(false);
        }
        let val = state.bits_field.mask();
        let res = val & off_of(d, cvn);
        if res == val {
            state.node = Some(inp(d, op, 0)?);
            state.bits_used.intersect_mask(off_of(d, cvn)); // Update bitsUsed to indicate a bit range was masked
            return Ok(true); // This field is contained in the mask
        }
        if res == 0 {
            return Ok(self.add_zero_out(state)); // The field is zeroed out
        }
        Ok(false) // Partial zeroing
    }

    /// Follow the field through the input of an `INT_OR` that has not masked off its bit range
    /// (`handleOrBack`).
    fn handle_or_back(&mut self, d: &Funcdata, state: &mut BitFieldNodeState, op: OpId) -> CoreResult<bool> {
        if state.bits_field.byte_size > MAX_MASK_BYTES {
            return Ok(false);
        }
        let mask = state.bits_field.mask();
        let (vn0, vn1) = (inp(d, op, 0)?, inp(d, op, 1)?);
        let is_masked0 = (vn(d, vn0).nz_mask() & mask) == 0;
        let is_masked1 = (vn(d, vn1).nz_mask() & mask) == 0;
        if is_masked0 == is_masked1 {
            if is_const(d, vn1) && (vn(d, vn1).nz_mask() & mask) == mask {
                // Or-ing a constant that sets all bits of the field to 1
                state.node = Some(vn1); // Follow the constant
                return Ok(true);
            }
            return Ok(false); // Both inputs are unmasked (or both masked), can't follow field
        }
        state.node = Some(if is_masked0 { vn1 } else { vn0 }); // Follow the unmasked varnode
        Ok(true)
    }

    /// Follow the field through one input of an `INT_ADD` whose inputs have no bits in common
    /// (`handleAddBack`).
    fn handle_add_back(&mut self, d: &Funcdata, state: &mut BitFieldNodeState, op: OpId) -> CoreResult<bool> {
        if state.bits_field.byte_size > MAX_MASK_BYTES {
            return Ok(false);
        }
        let (vn0, vn1) = (inp(d, op, 0)?, inp(d, op, 1)?);
        let (mask0, mask1) = (vn(d, vn0).nz_mask(), vn(d, vn1).nz_mask());
        if (mask0 & mask1) != 0 {
            return Ok(false); // Inputs are mixed, can't follow
        }
        let mask = state.bits_field.mask();
        let is_masked0 = (mask0 & mask) == 0;
        let is_masked1 = (mask1 & mask) == 0;
        if is_masked0 == is_masked1 {
            return Ok(false); // If both unmasked (or both masked), can't follow field
        }
        state.node = Some(if is_masked0 { vn1 } else { vn0 });
        Ok(true)
    }

    /// Follow the field back through an `INT_LEFT` by a constant (`handleLeftBack`). If the field
    /// has been completely filled with zeroes by the shift, create a zero record.
    fn handle_left_back(&mut self, d: &Funcdata, state: &mut BitFieldNodeState, op: OpId) -> CoreResult<bool> {
        let cvn = inp(d, op, 1)?;
        if !is_const(d, cvn) {
            return Ok(false);
        }
        let sa = off_of(d, cvn) as i32;
        if !(0..64).contains(&sa) {
            return Ok(false);
        }
        let mut new_range = state.bits_field;
        new_range.shift(-sa);
        if state.bits_field.num_bits == new_range.num_bits {
            // All the bits are still present
            state.bits_field = new_range;
            state.bits_used.shift(-sa);
            state.node = Some(inp(d, op, 0)?);
            return Ok(true);
        } else if new_range.num_bits == 0 {
            // Zero bits shifted into the field
            return Ok(self.add_zero_out(state));
        }
        Ok(false)
    }

    /// Follow the field back through an `INT_SRIGHT` (or `INT_RIGHT`) by a constant
    /// (`handleRightBack`).
    fn handle_right_back(&mut self, d: &Funcdata, state: &mut BitFieldNodeState, op: OpId) -> CoreResult<bool> {
        let cvn = inp(d, op, 1)?;
        if !is_const(d, cvn) {
            return Ok(false);
        }
        let sa = off_of(d, cvn) as i32;
        if !(0..64).contains(&sa) {
            return Ok(false);
        }
        let mut new_range = state.bits_field;
        new_range.shift(sa);
        if state.bits_field.num_bits == new_range.num_bits {
            // All the bits are still present
            state.bits_field = new_range;
            state.bits_used.shift(sa);
            state.node = Some(inp(d, op, 0)?);
            return Ok(true);
        }
        Ok(false)
    }

    /// Follow the field back through an `INT_ZEXT` (`handleZextBack`), to the smaller byte
    /// container. If the extension puts zero bits in the field, return `false`.
    fn handle_zext_back(&mut self, d: &Funcdata, state: &mut BitFieldNodeState, op: OpId) -> CoreResult<bool> {
        let v = inp(d, op, 0)?;
        let trunc_amount = size_of(d, outp(d, op)?) - size_of(d, v);
        let mut new_range = state.bits_field;
        new_range.truncate_most_sig_bytes(trunc_amount);
        if state.bits_field.num_bits == new_range.num_bits {
            state.bits_field = new_range;
            state.bits_used.truncate_most_sig_bytes(trunc_amount);
            state.node = Some(v);
        } else if state.bits_field.num_bits == 0 {
            return Ok(self.add_zero_out(state)); // Extended zeroes fill out the bit-field
        } else {
            return Ok(false);
        }
        Ok(true)
    }

    /// Treat `INT_MULT` by a power of 2 like `INT_LEFT` (`handleMultBack`).
    fn handle_mult_back(&mut self, d: &Funcdata, state: &mut BitFieldNodeState, op: OpId) -> CoreResult<bool> {
        let vn1 = inp(d, op, 1)?;
        if !is_const(d, vn1) {
            return Ok(false);
        }
        let val = off_of(d, vn1);
        if popcount(val) != 1 {
            return Ok(false);
        }
        let sa = leastsigbit_set(val);
        let mut new_range = state.bits_field;
        new_range.shift(-sa);
        if state.bits_field.num_bits == new_range.num_bits {
            // All the bits are still present
            state.bits_field = new_range;
            state.bits_used.shift(-sa);
            state.node = Some(inp(d, op, 0)?);
            return Ok(true);
        } else if state.bits_field.num_bits == 0 {
            // Zero bits shifted into the field
            return Ok(self.add_zero_out(state));
        }
        Ok(false)
    }

    /// Follow the field into the input of a `SUBPIECE`, which may have shifted it
    /// (`handleSubpieceBack`).
    fn handle_subpiece_back(&mut self, d: &Funcdata, state: &mut BitFieldNodeState, op: OpId) -> CoreResult<bool> {
        let in_vn = inp(d, op, 0)?;
        let Some(node) = state.node else { return Ok(false) };
        let extend_amount = size_of(d, in_vn) - size_of(d, node);
        let sa = (off_of(d, inp(d, op, 1)?) as i32).wrapping_mul(8);
        let mut new_range = state.bits_field;
        new_range.extend_bytes(extend_amount);
        new_range.shift(-sa);
        if state.bits_field.num_bits == new_range.num_bits {
            // All the bits are still present
            state.bits_field = new_range;
            state.bits_used.extend_bytes(extend_amount);
            state.bits_used.shift(-sa);
            state.node = Some(in_vn);
            return Ok(true);
        }
        Ok(false)
    }

    /// If the call produces the bit-field structure directly, treat the return value as the
    /// original value, even though the storage is not address tied (`testCallOriginal`).
    fn test_call_original(
        &mut self,
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        state: &BitFieldNodeState,
        op: OpId,
    ) -> CoreResult<bool> {
        if !po(d, op).is_call() {
            return Ok(false);
        }
        if code(d, self.final_write_op) == OpCode::CpuiStore {
            return Ok(false); // If the value is being STOREd, the original value is not a call
        }
        if state.bits_field.least_sig_bit != state.orig_least_sig_bit {
            return Ok(false);
        }
        let Some(mapped) = self.mapped_vn else { return Ok(false) };
        if vn(d, mapped).is_addr_tied() {
            return Ok(false); // If the value is address tied, it cannot have different storage
        }
        if self.original_value.is_some() {
            return Ok(false); // Already found an original value
        }
        let out = outp(d, op)?;
        let mut dt = d.op_context(env).def_facing(out)?;
        let off;
        match env.types.get(dt).metatype() {
            Metatype::Struct => off = 0,
            Metatype::PartialStruct => {
                let Some(part) = env.types.get(dt).as_partial_struct() else { return Ok(false) };
                off = part.offset;
                dt = part.container;
            }
            _ => return Ok(false),
        }
        if Some(dt) != self.base.parent_struct {
            return Ok(false); // Check if the data-type matches
        }
        if off != self.base.initial_offset {
            return Ok(false);
        }
        self.original_value = Some(out);
        Ok(true)
    }

    /// Follow a field back, creating an `InsertRecord` if possible (`processBackward`). Returns
    /// `true` if there was no conflicting information.
    fn process_backward(&mut self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, state: &mut BitFieldNodeState) -> CoreResult<bool> {
        while let Some(node) = state.node {
            if is_const(d, node) {
                return self.add_constant_write(d, state);
            }
            if self.is_original_value(d, state)? {
                state.node = None;
                return Ok(true);
            }
            if state.field.is_some() && state.is_field_aligned() {
                self.add_field_write(d, env, state);
                return Ok(true);
            }
            let Some(op) = def_of(d, node) else { return Ok(false) };
            let lift_res = match code(d, op) {
                OpCode::CpuiCopy => {
                    state.node = Some(inp(d, op, 0)?);
                    true
                }
                OpCode::CpuiIntAdd => self.handle_add_back(d, state, op)?,
                OpCode::CpuiIntAnd => self.handle_and_back(d, state, op)?,
                OpCode::CpuiIntLeft => self.handle_left_back(d, state, op)?,
                OpCode::CpuiIntZext => self.handle_zext_back(d, state, op)?,
                OpCode::CpuiIntOr => self.handle_or_back(d, state, op)?,
                OpCode::CpuiIntMult => self.handle_mult_back(d, state, op)?,
                OpCode::CpuiSubpiece => self.handle_subpiece_back(d, state, op)?,
                OpCode::CpuiIntSright => self.handle_right_back(d, state, op)?,
                OpCode::CpuiCall | OpCode::CpuiCallind | OpCode::CpuiCallother => {
                    if self.test_call_original(d, env, state, op)? {
                        state.node = None; // We can treat this as if it matched the original value
                        return Ok(true);
                    }
                    false
                }
                _ => false,
            };
            if !lift_res {
                if state.field.is_none() {
                    return Ok(false);
                }
                if state.bits_field.byte_size > MAX_MASK_BYTES {
                    return Ok(false);
                }
                let Some(cur) = state.node else { return Ok(false) };
                let nz = vn(d, cur).nz_mask();
                let mut non_zero_bits = state.bits_field;
                non_zero_bits.intersect_mask(nz); // Apply what we know about zero bits
                if non_zero_bits.num_bits == 0 {
                    return Ok(self.add_zero_out(state)); // All bits in the field are zero
                }
                state.bits_used.intersect_mask(nz);
                if non_zero_bits.num_bits == state.bits_used.num_bits {
                    // The only used non-zero bits are in the field
                    self.add_field_write(d, env, state);
                    return Ok(true);
                }
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Fill in the `INSERT` inputs based on the given record (`setInsertInputs`). If `op` is
    /// `None` a new `INSERT` is created, otherwise `op` is redefined to be an `INSERT`. The output
    /// is not set or modified.
    fn set_insert_inputs(
        &self,
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        op: Option<OpId>,
        rec: &InsertRecord,
    ) -> CoreResult<OpId> {
        let op = match op {
            None => d.new_op(4, po(d, self.final_write_op).addr()),
            Some(op) => {
                while po(d, op).num_input() < 4 {
                    let slot = po(d, op).num_input();
                    d.graph.ir.obank[op].insert_input(slot);
                }
                op
            }
        };
        d.op_set_opcode(op, OpCode::CpuiInsert);
        let original = self.original_value.ok_or_else(|| crate::decompiler::core::error::CoreError::low("No original value"))?;
        d.op_set_input(env, op, original, 0)?;
        let val_vn = match rec.vn {
            Some(v) => v,
            None => match rec.dt {
                Some(dt) => {
                    let size = env.types.get(dt).size();
                    let v = d.new_constant(env, size, rec.const_val)?;
                    d.highs.set_varnode_type(&mut d.graph.ir.vbank, v, dt);
                    v
                }
                None => d.new_constant(env, self.base.container_size, rec.const_val)?,
            },
        };
        d.op_set_input(env, op, val_vn, 1)?;
        let pos = d.new_constant(env, 4, rec.pos as u64)?;
        d.op_set_input(env, op, pos, 2)?;
        let num = d.new_constant(env, 4, rec.num_bits as u64)?;
        d.op_set_input(env, op, num, 3)?;
        d.op_mark_special_print(op); // Not printed as a normal operator with output
        Ok(op)
    }

    /// Create any shift p-code op specified by the given record, for the value input to the
    /// `INSERT` (`addFieldShift`).
    fn add_field_shift(&self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, insert_op: OpId, rec: &InsertRecord) -> CoreResult<()> {
        if rec.shift_amount == 0 {
            return Ok(());
        }
        let val_vn = inp(d, insert_op, 1)?;
        let shift_op = d.new_op(2, po(d, insert_op).addr());
        d.op_set_opcode(shift_op, OpCode::CpuiIntRight);
        let new_out = d.new_unique_out(env, size_of(d, val_vn), shift_op)?;
        d.op_set_input(env, insert_op, new_out, 1)?;
        d.op_set_input(env, shift_op, val_vn, 0)?;
        let sa = d.new_constant(env, 4, rec.shift_amount as u64)?;
        d.op_set_input(env, shift_op, sa, 1)?;
        d.op_insert_before(shift_op, insert_op)
    }

    /// Check that the output of the `LOAD` has only `INSERT`, `ZPULL`, `SPULL`, or the final write
    /// as a descendant. If so mark the `LOAD` as non-printing (`foldLoad`).
    fn fold_load(&self, d: &mut Funcdata, load_op: OpId) -> CoreResult<bool> {
        let outvn = outp(d, load_op)?;
        for op in vn(d, outvn).descend().to_vec() {
            if op == self.final_write_op {
                continue;
            }
            let opc = code(d, op);
            if opc != OpCode::CpuiInsert && opc != OpCode::CpuiZpull && opc != OpCode::CpuiSpull {
                return Ok(false);
            }
        }
        d.op_mark_non_printing(load_op);
        Ok(true)
    }

    /// Check that the pointer into the given `LOAD` is defined by a `PTRSUB` and that all
    /// descendants of the pointer are `LOAD`s or `STORE`s that have been absorbed. If so mark the
    /// `PTRSUB` as non-printing (`foldPtrsub`).
    fn fold_ptrsub(&self, d: &mut Funcdata, load_op: OpId) -> CoreResult<()> {
        let ptr = inp(d, load_op, 1)?;
        let Some(ptrsub) = def_of(d, ptr) else { return Ok(()) };
        if code(d, ptrsub) != OpCode::CpuiPtrsub {
            return Ok(());
        }
        for op in vn(d, ptr).descend().to_vec() {
            let o = po(d, op);
            if o.code() == OpCode::CpuiStore && o.does_special_printing() {
                continue;
            }
            if o.code() == OpCode::CpuiLoad && o.not_printed() {
                continue;
            }
            return Ok(());
        }
        d.op_mark_non_printing(ptrsub);
        Ok(())
    }

    /// Check if a value is getting `INSERT`ed twice and remove the second (`checkRedundancy`).
    fn check_redundancy(&self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, rec: &InsertRecord) -> CoreResult<()> {
        let Some(rec_vn) = rec.vn else { return Ok(()) };
        let mut immed_op: Option<OpId> = None;
        for mut op in vn(d, rec_vn).descend().to_vec() {
            if code(d, op) != OpCode::CpuiInsert {
                if code(d, op) != OpCode::CpuiIntRight {
                    continue;
                }
                let Some(next) = vn(d, outp(d, op)?).lone_descend() else { continue };
                if code(d, next) != OpCode::CpuiInsert {
                    continue;
                }
                op = next;
            }
            let Some(immed) = immed_op else {
                immed_op = Some(op);
                continue;
            };
            if off_of(d, inp(d, op, 2)?) != off_of(d, inp(d, immed, 2)?) {
                continue;
            }
            if off_of(d, inp(d, op, 3)?) != off_of(d, inp(d, immed, 3)?) {
                continue;
            }
            if code(d, self.final_write_op) == OpCode::CpuiStore {
                let Some(store1) = vn(d, outp(d, op)?).lone_descend() else { continue };
                if code(d, store1) != OpCode::CpuiStore {
                    continue;
                }
                let Some(store2) = vn(d, outp(d, immed)?).lone_descend() else { continue };
                if code(d, store2) != OpCode::CpuiStore {
                    continue;
                }
                if po(d, store1).parent() != po(d, store2).parent() {
                    continue;
                }
                let (vbank, obank) = (&d.graph.ir.vbank, &d.graph.ir.obank);
                if !pointer_equality(inp(d, store1, 1)?, inp(d, store2, 1)?, vbank, obank) {
                    continue;
                }
                if po(d, store1).order() < po(d, store2).order() {
                    d.op_destroy_recursive(&env.view(), store2)?;
                } else {
                    d.op_destroy_recursive(&env.view(), store1)?;
                }
            }
            return Ok(());
        }
        Ok(())
    }

    /// Test for other `STORE` ops, between the `LOAD` of the original value and the final `STORE`,
    /// interfering with the original value (`verifyLoadStoreOriginalValue`).
    fn verify_load_store_original_value(&self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, mask: u64) -> CoreResult<bool> {
        let Some(original) = self.original_value else { return Ok(true) };
        let Some(load_op) = def_of(d, original) else { return Ok(false) };
        let Some(bl) = po(d, self.final_write_op).parent() else { return Ok(false) };
        let ops: Vec<OpId> = d.graph.blocks.iter_ops(bl, &d.graph.ir.obank).collect();
        let Some(pos) = ops.iter().position(|&o| o == self.final_write_op) else { return Ok(false) };
        let (base_ptr, off) = root_pointer(inp(d, self.final_write_op, 1)?, &d.graph.ir.vbank, &d.graph.ir.obank);
        for &op in ops[..pos].iter().rev() {
            if op == load_op {
                return Ok(true);
            }
            if po(d, op).is_call() {
                return Ok(false);
            }
            if code(d, op) != OpCode::CpuiStore {
                continue;
            }
            if off_of(d, inp(d, op, 0)?) != off_of(d, inp(d, load_op, 0)?) {
                continue; // LOAD and STORE not to the same address space
            }
            let (other_ptr, other_off) = root_pointer(inp(d, op, 1)?, &d.graph.ir.vbank, &d.graph.ir.obank);
            if base_ptr != other_ptr {
                return Ok(false); // Unrelated pointer (potential alias)
            }
            if other_off != off {
                continue;
            }
            let v = inp(d, op, 2)?;
            let Some(insert_op) = def_of(d, v) else { return Ok(false) }; // Unknown value
            if code(d, insert_op) != OpCode::CpuiInsert {
                return Ok(false); // Unknown value
            }
            let insert_mask = InsertExpression::get_range_mask(&d.op_context(env), insert_op)?;
            if (insert_mask & mask) != 0 {
                return Ok(false); // Writing bits that are supposed to be original value
            }
        }
        Ok(true)
    }

    /// Test for other ops writing the mapped storage location between the original value and the
    /// final write, interfering with the original value (`verifyMappedOriginalValue`).
    fn verify_mapped_original_value(&self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, mask: u64) -> CoreResult<bool> {
        let Some(original) = self.original_value else { return Ok(true) };
        let Some(bl) = po(d, self.final_write_op).parent() else { return Ok(false) };
        let ops: Vec<OpId> = d.graph.blocks.iter_ops(bl, &d.graph.ir.obank).collect();
        let Some(pos) = ops.iter().position(|&o| o == self.final_write_op) else { return Ok(false) };
        for &op in ops[..pos].iter().rev() {
            let Some(out) = po(d, op).output() else { continue };
            if out == original {
                return Ok(true);
            }
            if po(d, op).is_call() {
                return Ok(false); // Mapped location in unknown state
            }
            if vn(d, out).addr() != vn(d, original).addr() {
                continue;
            }
            if size_of(d, out) != size_of(d, original) {
                continue;
            }
            let Some(insert_op) = def_of(d, out) else { return Ok(false) }; // Unknown value
            if code(d, insert_op) != OpCode::CpuiInsert {
                return Ok(false); // Unknown value
            }
            let insert_mask = InsertExpression::get_range_mask(&d.op_context(env), insert_op)?;
            if (insert_mask & mask) != 0 {
                return Ok(false); // Writing bits that are supposed to be original value
            }
        }
        Ok(true)
    }

    /// Calculate the mask where 1 bits represent all the bits being preserved, those not being
    /// `INSERT`ed to (`constructOriginalValueMask`).
    fn construct_original_value_mask(&self, d: &Funcdata) -> u64 {
        let mut mask = 0u64;
        for rec in &self.insert_list {
            let mut val = 0u64;
            if rec.num_bits < 64 {
                val = 1;
                val <<= rec.num_bits;
            }
            val = val.wrapping_sub(1);
            val = val.checked_shl(rec.pos as u32).unwrap_or(0);
            mask |= val;
        }
        let size = self.original_value.map_or(0, |o| size_of(d, o));
        !mask & calc_mask(size)
    }

    /// The final check that the bits that are not `INSERT`ed come from the original value
    /// (`verifyOriginalValueBits`).
    fn verify_original_value_bits(&self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<bool> {
        if self.original_value.is_none() {
            return Ok(true); // Not using original value bits
        }
        let mask = self.construct_original_value_mask(d);
        if mask == 0 {
            return Ok(true);
        }
        if code(d, self.final_write_op) == OpCode::CpuiStore {
            return self.verify_load_store_original_value(d, env, mask);
        }
        self.verify_mapped_original_value(d, env, mask)
    }

    /// Follow all the fields in the work list back and try to match `INSERT` expressions
    /// (`doTrace`). Returns `true` if all fields match.
    ///
    /// # Errors
    /// An op expected to have inputs or an output does not.
    pub fn do_trace(&mut self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<bool> {
        if self.base.work_list.is_empty() {
            return Ok(false); // Nothing to follow
        }
        while let Some(mut node) = self.base.work_list.pop_front() {
            if !self.process_backward(d, env, &mut node)? && !self.is_overwritten_partial(d, env, &node)? {
                return Ok(false);
            }
        }
        if self.insert_list.is_empty() {
            return Ok(false);
        }
        self.verify_original_value_bits(d, env)
    }

    /// Transform the recovered expressions into `INSERT` operations (`apply`).
    ///
    /// # Errors
    /// An op or varnode cannot be created or attached.
    pub fn apply(&mut self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        let partial_type = self.base.build_partial_type(env)?;
        let container_size = self.base.container_size;
        let records = self.insert_list.clone();
        if code(d, self.final_write_op) == OpCode::CpuiStore {
            let final_write = self.final_write_op;
            let dead_point = inp(d, final_write, 2)?; // Root of the expression that may be dead
            let mut current_store = Some(final_write); // Original STORE is modified for the first INSERT
            let mut load_model = None;
            let mut load_type = None;
            if self.original_value.is_none() {
                self.original_value = Some(d.new_constant(env, container_size, 0)?);
            } else if let Some(original) = self.original_value {
                load_model = def_of(d, original);
                load_type = Some(d.op_context(env).def_facing(original)?);
            }
            for rec in &records {
                let store = match current_store {
                    Some(s) => s,
                    None => {
                        let store = d.new_op(3, po(d, final_write).addr()); // A new STORE for each additional INSERT
                        d.op_set_opcode(store, OpCode::CpuiStore);
                        let (space, ptr) = (inp(d, final_write, 0)?, inp(d, final_write, 1)?);
                        d.op_set_input(env, store, space, 0)?;
                        d.op_set_input(env, store, ptr, 1)?;
                        d.op_insert_after(store, final_write)?;
                        if let Some(model) = load_model {
                            let load_op = d.new_op(2, po(d, model).addr()); // A new LOAD for each additional INSERT
                            d.op_set_opcode(load_op, OpCode::CpuiLoad);
                            let (lspace, lptr) = (inp(d, model, 0)?, inp(d, model, 1)?);
                            d.op_set_input(env, load_op, lspace, 0)?;
                            d.op_set_input(env, load_op, lptr, 1)?;
                            let original = d.new_unique_out(env, container_size, load_op)?;
                            self.original_value = Some(original);
                            if let Some(lt) = load_type {
                                d.highs.set_varnode_type(&mut d.graph.ir.vbank, original, lt);
                            }
                            d.op_insert_before(load_op, store)?;
                            d.op_mark_non_printing(load_op); // Don't print the LOAD, prevent CAST ops
                        }
                        store
                    }
                };
                let insert_op = self.set_insert_inputs(d, env, None, rec)?;
                let new_out = d.new_unique_out(env, container_size, insert_op)?;
                d.highs.set_varnode_type(&mut d.graph.ir.vbank, new_out, partial_type);
                d.op_set_input(env, store, new_out, 2)?;
                d.op_insert_before(insert_op, store)?;
                d.op_mark_special_print(store); // Mark special bit-field printing on the STORE
                self.add_field_shift(d, env, insert_op, rec)?;
                current_store = None;
            }
            destroy_if_alive(d, env, dead_point)?;
            if let Some(model) = load_model {
                if code(d, model) == OpCode::CpuiLoad && self.fold_load(d, model)? {
                    self.fold_ptrsub(d, model)?;
                }
            }
        } else {
            // Mapped variable
            let final_write = self.final_write_op;
            let dead_points: Vec<VarnodeId> = po(d, final_write).inputs().iter().flatten().copied().collect(); // Roots of expressions that may be dead
            if self.original_value.is_none() {
                self.original_value = Some(d.new_constant(env, container_size, 0)?);
            }
            let mapped = self.mapped_vn.ok_or_else(|| crate::decompiler::core::error::CoreError::low("No mapped storage"))?;
            let mut iter = records.iter();
            let Some(first) = iter.next() else { return Ok(()) };
            // Redefine the final write as an INSERT, preserving its original output
            let mut insert_op = self.set_insert_inputs(d, env, Some(final_write), first)?;
            let out = outp(d, insert_op)?;
            d.highs.set_varnode_type(&mut d.graph.ir.vbank, out, partial_type);
            self.add_field_shift(d, env, insert_op, first)?;
            for rec in iter {
                let last_op = insert_op;
                d.op_unset_input(&env.view(), last_op, 0); // Unset the original value as input, so it can go to the new INSERT
                insert_op = self.set_insert_inputs(d, env, None, rec)?;
                let addr = vn(d, mapped).addr();
                let new_out = d.new_varnode_out(env, container_size, &addr, insert_op)?;
                d.highs.set_varnode_type(&mut d.graph.ir.vbank, new_out, partial_type);
                d.op_set_input(env, last_op, new_out, 0)?;
                d.op_insert_before(insert_op, last_op)?;
                self.add_field_shift(d, env, insert_op, rec)?;
            }
            for dead in dead_points {
                destroy_if_alive(d, env, dead)?;
            }
        }
        for rec in &records {
            self.check_redundancy(d, env, rec)?;
        }
        Ok(())
    }
}

/// `destroyVarnodeRecursive` of a varnode that an earlier edit may already have removed (C++ keeps
/// a pointer to it; an id of a removed varnode must not be used).
fn destroy_if_alive(d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, v: VarnodeId) -> CoreResult<()> {
    if d.graph.ir.vbank.get(v).is_none() {
        return Ok(());
    }
    d.destroy_varnode_recursive(&env.view(), v)
}
