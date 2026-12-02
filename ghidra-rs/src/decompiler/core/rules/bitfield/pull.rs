//! `BitFieldPullTransform`: convert bit-field pull expressions into explicit `ZPULL` and `SPULL`
//! ops.
//!
//! [`do_trace`](BitFieldPullTransform::do_trace) traces forward from a root varnode that contains
//! bit-fields to the points where an individual bit-field has been fully isolated, creating a
//! [`PullRecord`] at each point. If all bits of the varnode are accounted for,
//! [`apply`](BitFieldPullTransform::apply) transforms the expressions based on the records.

use std::collections::VecDeque;

use crate::decompiler::core::address::{extend_signbit, leastsigbit_set, popcount, BitRange};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{OpId, VarnodeId};
use crate::decompiler::core::types::{Metatype, TypeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::super::batch_b::{code, def_of, inp, is_const, off_of, outp, po, size_of, vn};
use super::state::{sort_by_less, BitFieldNodeState, BitFieldTransform};

/// The largest container the mask arithmetic (a `uintb`) can describe, in bytes.
const MAX_MASK_BYTES: i32 = 8;

/// The kind of a [`PullRecord`] (`PullRecord::normal`, `equal`, `aborted`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PullKind {
    /// A single field pull.
    Normal,
    /// Pull for `INT_EQUAL` or `INT_NOTEQUAL`.
    Equal,
    /// The pull for the entire op should be aborted.
    Aborted,
}

/// Info about a single read by a op that can be treated as a pull of one or more bit-fields
/// (`BitFieldPullTransform::PullRecord`).
#[derive(Clone, Copy, Debug)]
struct PullRecord {
    /// Varnode holding the pulled value.
    read_vn: Option<VarnodeId>,
    /// Op reading the pulled value, or `None` if `read_vn` itself is redefined.
    read_op: Option<OpId>,
    /// Data-type associated with the pulled value.
    dt: Option<TypeId>,
    /// Is the data-type of the field a signed integer?
    dt_is_int: bool,
    /// Type of pull.
    kind: PullKind,
    /// Bit position of the field being pulled.
    pos: i32,
    /// Number of bits in the field being pulled.
    num_bits: i32,
    /// Amount the final field is left shifted.
    left_shift: i32,
    /// Mask representing the bit-field within the varnode.
    mask: u64,
}

impl PullRecord {
    /// A pull record for a specific op read; `op` is `None` if the whole varnode is the pull
    /// (`PullRecord(state, op)`).
    fn new(state: &BitFieldNodeState, op: Option<OpId>) -> Self {
        Self::with_kind(state, op, PullKind::Normal, 0)
    }

    /// A record for a pull into an `INT_EQUAL` or `INT_NOTEQUAL`; `val` is a mask representing the
    /// bit-field within the varnode (`PullRecord(state, op, val)`).
    fn for_equal(state: &BitFieldNodeState, op: OpId, val: u64) -> Self {
        Self::with_kind(state, Some(op), PullKind::Equal, val)
    }

    fn with_kind(state: &BitFieldNodeState, op: Option<OpId>, kind: PullKind, mask: u64) -> Self {
        let field = state.field.as_ref();
        PullRecord {
            read_vn: state.node,
            read_op: op,
            dt: field.map(|f| f.ty),
            dt_is_int: field.is_some_and(|f| f.is_int),
            kind,
            pos: state.orig_least_sig_bit,
            num_bits: field.map_or(0, |f| f.bits.num_bits),
            left_shift: state.bits_field.least_sig_bit,
            mask,
        }
    }

    /// A record representing an abort of the pulls into `op` (`PullRecord(op)`).
    fn aborted(op: OpId) -> Self {
        PullRecord {
            read_vn: None,
            read_op: Some(op),
            dt: None,
            dt_is_int: false,
            kind: PullKind::Aborted,
            pos: 0,
            num_bits: 0,
            left_shift: 0,
            mask: 0,
        }
    }

    /// Does `self` come before `op2` (`operator<`)? Records are sorted on the op whose input is
    /// being pulled.
    fn less(&self, op2: &PullRecord, d: &Funcdata) -> bool {
        match (self.read_op, op2.read_op) {
            (Some(a), Some(b)) => a != b && po(d, a).seq_num() < po(d, b).seq_num(),
            (None, _) => true,
            (Some(_), None) => false,
        }
    }
}

/// The state kept between the processing of individual records during the final transform
/// (`BitFieldPullTransform::TransformState`).
struct TransformState {
    /// Partial data-type of the root container.
    partial_type: TypeId,
    /// Number of records processed.
    count: i32,
}

/// Converts bit-field pull expressions into explicit `ZPULL` and `SPULL` operations
/// (`BitFieldPullTransform`).
#[derive(Debug)]
pub struct BitFieldPullTransform {
    /// The state shared with the insert transform.
    base: BitFieldTransform,
    /// Value being pulled from.
    root: VarnodeId,
    /// `LOAD` op producing `root`, if any.
    load_op: Option<OpId>,
    /// Pull actions.
    pull_list: VecDeque<PullRecord>,
}

impl BitFieldPullTransform {
    /// Construct from the varnode `root` containing the bit-fields; `dt` is the data-type
    /// containing the bit-fields (may be partial) and `off` the byte offset into it to associate
    /// with `root`.
    pub fn new(d: &Funcdata, env: &FuncEnvMut<'_, '_>, root: VarnodeId, dt: TypeId, off: i32) -> Self {
        let mut t = BitFieldPullTransform {
            base: BitFieldTransform::new(env, dt, off),
            root,
            load_op: None,
            pull_list: VecDeque::new(),
        };
        if t.base.initial_offset == -1 {
            return t;
        }
        t.base.container_size = size_of(d, root);
        t.load_op = def_of(d, root).filter(|&op| code(d, op) == OpCode::CpuiLoad);
        t.base.establish_fields(env, root, size_of(d, root), false); // Don't follow holes
        t
    }

    /// Test if all consumed bits of `v` are in the given bit-field (`testConsumed`).
    fn test_consumed(d: &Funcdata, v: VarnodeId, bit_field: &BitRange) -> bool {
        if bit_field.byte_size > MAX_MASK_BYTES {
            return false;
        }
        let mask = bit_field.mask();
        let consume = vn(d, v).consume();
        (mask & consume) == consume
    }

    /// Follow the bit-field forward through an `INT_LEFT` (`handleLeftForward`): if the field is
    /// moved into the output without losing bits, add the output as a new state.
    fn handle_left_forward(&mut self, d: &Funcdata, state: &BitFieldNodeState, op: OpId) -> CoreResult<()> {
        if Some(inp(d, op, 0)?) != state.node {
            return Ok(());
        }
        let cvn = inp(d, op, 1)?;
        if !is_const(d, cvn) {
            return Ok(());
        }
        let sa = off_of(d, cvn) as i32;
        let mut new_range = state.bits_field;
        new_range.shift(sa);
        if new_range.num_bits == 0 {
            return Ok(());
        }
        if state.bits_field.num_bits == new_range.num_bits {
            let new_sign_ext = state.is_sign_extended || new_range.is_most_significant();
            let mut next = BitFieldNodeState::derived(state, &new_range, outp(d, op)?, new_sign_ext);
            next.bits_used.shift(sa);
            self.base.work_list.push_back(next);
        } else if Self::test_consumed(d, outp(d, op)?, &new_range) {
            self.pull_list.push_back(PullRecord::new(state, Some(op)));
        }
        Ok(())
    }

    /// Follow the bit-field forward through an `INT_RIGHT` or `INT_SRIGHT`
    /// (`handleRightForward`).
    fn handle_right_forward(&mut self, d: &Funcdata, state: &BitFieldNodeState, op: OpId) -> CoreResult<()> {
        if Some(inp(d, op, 0)?) != state.node {
            return Ok(());
        }
        let cvn = inp(d, op, 1)?;
        if !is_const(d, cvn) {
            return Ok(());
        }
        let sa = off_of(d, cvn) as i32;
        let mut new_range = state.bits_field;
        new_range.shift(-sa);
        if new_range.num_bits == 0 {
            return Ok(());
        }
        if state.bits_field.num_bits == new_range.num_bits {
            let signed = code(d, op) == OpCode::CpuiIntSright;
            let new_sign_ext = if signed { state.is_sign_extended } else { false };
            let mut next = BitFieldNodeState::derived(state, &new_range, outp(d, op)?, new_sign_ext);
            next.bits_used.shift(-sa);
            if signed && !state.is_sign_extended {
                next.bits_used.expand_to_most(); // Sign extending bits not in the field
            }
            self.base.work_list.push_back(next);
        } else if Self::test_consumed(d, outp(d, op)?, &new_range) {
            self.pull_list.push_back(PullRecord::new(state, Some(op)));
        }
        Ok(())
    }

    /// Follow the bit-field forward through an `INT_AND` (`handleAndForward`). If every bit
    /// outside the field is zeroed plus additional bits in the field, create a record for this
    /// particular read.
    fn handle_and_forward(&mut self, d: &Funcdata, state: &BitFieldNodeState, op: OpId) -> CoreResult<()> {
        if Some(inp(d, op, 0)?) != state.node {
            return Ok(());
        }
        if state.bits_field.byte_size > MAX_MASK_BYTES {
            return Ok(());
        }
        let cvn = inp(d, op, 1)?;
        if !is_const(d, cvn) {
            return Ok(());
        }
        let and_val = off_of(d, cvn);
        let mask = state.bits_field.mask();
        let intersect = and_val & mask;
        if intersect == 0 {
            return Ok(()); // Field is completely masked away
        }
        if intersect == mask {
            // Nothing is masked away, follow the whole field
            let new_sign_ext = state.bits_field.is_most_significant();
            let mut next = BitFieldNodeState::derived(state, &state.bits_field, outp(d, op)?, new_sign_ext);
            next.bits_used.intersect_mask(and_val);
            self.base.work_list.push_back(next);
        } else if Self::test_consumed(d, outp(d, op)?, &state.bits_field) {
            self.pull_list.push_back(PullRecord::new(state, Some(op)));
        }
        Ok(())
    }

    /// Follow the bit-field forward through an `INT_ZEXT` or `INT_SEXT` (`handleExtForward`).
    fn handle_ext_forward(&mut self, d: &Funcdata, state: &BitFieldNodeState, op: OpId, node: VarnodeId) -> CoreResult<()> {
        let outvn = outp(d, op)?;
        let diff = size_of(d, outvn) - size_of(d, node);
        let signed = code(d, op) == OpCode::CpuiIntSext;
        let new_sign_ext = if signed { state.is_sign_extended } else { false };
        let mut next = BitFieldNodeState::derived(state, &state.bits_field, outvn, new_sign_ext);
        next.bits_field.extend_bytes(diff);
        next.bits_used.extend_bytes(diff);
        if signed && !state.is_sign_extended {
            next.bits_used.expand_to_most(); // Sign extending bits not in the field
        }
        self.base.work_list.push_back(next);
        Ok(())
    }

    /// Follow the bit-field forward through an `INT_MULT` that can be viewed as a left shift
    /// (`handleMultForward`).
    fn handle_mult_forward(&mut self, d: &Funcdata, state: &BitFieldNodeState, op: OpId) -> CoreResult<()> {
        if Some(inp(d, op, 0)?) != state.node {
            return Ok(());
        }
        let vn1 = inp(d, op, 1)?;
        if !is_const(d, vn1) {
            return Ok(());
        }
        let val = off_of(d, vn1);
        if popcount(val) != 1 {
            return self.handle_least_sig_op(d, state, op);
        }
        let sa = leastsigbit_set(val);
        let mut new_range = state.bits_field;
        new_range.shift(sa);
        if new_range.num_bits == 0 {
            return Ok(());
        }
        if state.bits_field.num_bits == new_range.num_bits {
            let new_sign_ext = state.is_sign_extended || new_range.is_most_significant();
            let mut next = BitFieldNodeState::derived(state, &new_range, outp(d, op)?, new_sign_ext);
            next.bits_used.shift(sa);
            self.base.work_list.push_back(next);
        }
        Ok(())
    }

    /// Follow the bit-field forward through a `SUBPIECE` that truncates it without losing bits
    /// (`handleSubpieceForward`).
    fn handle_subpiece_forward(&mut self, d: &Funcdata, state: &BitFieldNodeState, op: OpId) -> CoreResult<()> {
        if Some(inp(d, op, 0)?) != state.node {
            return Ok(());
        }
        let least_trunc = off_of(d, inp(d, op, 1)?) as i32;
        let most_trunc = (state.bits_field.byte_size - least_trunc) - size_of(d, outp(d, op)?);
        let mut new_range = state.bits_field;
        new_range.truncate_least_sig_bytes(least_trunc);
        new_range.truncate_most_sig_bytes(most_trunc);
        if new_range.num_bits == 0 {
            return Ok(());
        }
        if state.bits_field.num_bits == new_range.num_bits {
            // Any sign extension is preserved, since we only truncate and the whole field is present
            let mut next = BitFieldNodeState::derived(state, &new_range, outp(d, op)?, state.is_sign_extended);
            next.bits_used.truncate_least_sig_bytes(least_trunc);
            next.bits_used.truncate_most_sig_bytes(most_trunc);
            self.base.work_list.push_back(next);
        } else if Self::test_consumed(d, outp(d, op)?, &new_range) {
            self.pull_list.push_back(PullRecord::new(state, Some(op)));
        }
        Ok(())
    }

    /// Test if the value being `INSERT`ed can be treated as a pull of the current bit-field: the
    /// `INSERT` must only insert bits from the bit-field (`handleInsertForward`).
    fn handle_insert_forward(&mut self, d: &Funcdata, state: &BitFieldNodeState, op: OpId) -> CoreResult<()> {
        if Some(inp(d, op, 1)?) != state.node {
            return Ok(()); // Handle only if the pull is the value being inserted
        }
        if state.bits_field.least_sig_bit != 0 {
            return Ok(()); // Test if the least significant bits of the inserted value are in the field
        }
        let sz = off_of(d, inp(d, op, 3)?) as i32;
        if sz > state.bits_field.num_bits {
            return Ok(()); // More bits are getting INSERTed than are in the bit-field
        }
        self.pull_list.push_back(PullRecord::new(state, Some(op))); // Can treat the input to INSERT as a pull
        Ok(())
    }

    /// Follow the bit-field into a comparison (`handleLessForward`): if the field is the most
    /// significant bits being compared, and the constant being compared to has the least
    /// significant bits extremal, the comparison acts on the pulled bits.
    fn handle_less_forward(&mut self, d: &Funcdata, state: &BitFieldNodeState, op: OpId, node: VarnodeId) -> CoreResult<()> {
        if !state.bits_field.is_most_significant() {
            return Ok(());
        }
        let slot = po(d, op).get_slot(node).ok_or_else(|| CoreError::low("Op does not read the varnode"))?;
        let cvn = inp(d, op, 1 - slot)?;
        if !is_const(d, cvn) {
            return Ok(());
        }
        let val = off_of(d, cvn);
        let least_sig_zero_bits = (val & 1) == 0;
        let mut num_extremal_bits =
            if least_sig_zero_bits { leastsigbit_set(val) } else { leastsigbit_set(!val) }; // How many least significant 0 (or 1) bits
        if num_extremal_bits < 0 {
            num_extremal_bits = 64;
        }
        let mut need_mask_check = false;
        let opc = code(d, op);
        if opc == OpCode::CpuiIntSless || opc == OpCode::CpuiIntLess {
            if least_sig_zero_bits && slot != 0 {
                return Ok(());
            }
            if !least_sig_zero_bits && slot == 0 {
                need_mask_check = true;
            }
        } else if opc == OpCode::CpuiIntSlessequal || opc == OpCode::CpuiIntLessequal {
            if least_sig_zero_bits && slot != 1 {
                return Ok(());
            }
            if !least_sig_zero_bits && slot == 1 {
                need_mask_check = true;
            }
        }
        if need_mask_check {
            let mut mask = if num_extremal_bits >= 64 { 0 } else { 1u64 << num_extremal_bits };
            mask = mask.wrapping_sub(1);
            if (mask & vn(d, node).nz_mask()) == mask {
                return Ok(()); // Must be at least one 0 bit
            }
        }
        if state.bits_field.least_sig_bit <= num_extremal_bits {
            // The field extends into the extremal bits: the comparison is only affected by field
            // bits. View the field as pulled and then shifted.
            self.pull_list.push_back(PullRecord::new(state, Some(op)));
        }
        Ok(())
    }

    /// Follow the bit-field into an arithmetic/logical op where the result in the least
    /// significant bits doesn't change if the more significant bits are truncated from the inputs
    /// (`handleLeastSigOp`).
    fn handle_least_sig_op(&mut self, d: &Funcdata, state: &BitFieldNodeState, op: OpId) -> CoreResult<()> {
        if state.bits_field.least_sig_bit != 0 {
            return Ok(()); // Field must be in the least significant bits
        }
        if Self::test_consumed(d, outp(d, op)?, &state.bits_field) {
            self.pull_list.push_back(PullRecord::new(state, Some(op)));
        }
        Ok(())
    }

    /// Follow the bit-field into an `INT_EQUAL` or `INT_NOTEQUAL` (`handleEqualForward`).
    fn handle_equal_forward(&mut self, d: &Funcdata, state: &BitFieldNodeState, op: OpId) -> CoreResult<()> {
        let cvn = inp(d, op, 1)?;
        if state.bits_field.byte_size > MAX_MASK_BYTES {
            return Ok(());
        }
        if !is_const(d, cvn) {
            return Ok(());
        }
        if state.field.is_some_and(|f| f.bits.num_bits == state.bits_field.num_bits) {
            let val = state.bits_field.mask();
            self.pull_list.push_back(PullRecord::for_equal(state, op, val));
        } else {
            self.pull_list.push_back(PullRecord::aborted(op)); // Abort any pulls into this op
        }
        Ok(())
    }

    /// Follow a bit-field forward one level through all its descendants (`processForward`).
    fn process_forward(&mut self, d: &Funcdata, state: &BitFieldNodeState) -> CoreResult<()> {
        let Some(node) = state.node else { return Ok(()) };
        if state.is_field_aligned() && state.does_sign_extension_match() {
            self.pull_list.push_back(PullRecord::new(state, None));
            return Ok(());
        }
        for op in vn(d, node).descend().to_vec() {
            match code(d, op) {
                OpCode::CpuiIntLeft => self.handle_left_forward(d, state, op)?,
                OpCode::CpuiIntMult => self.handle_mult_forward(d, state, op)?,
                OpCode::CpuiIntRight | OpCode::CpuiIntSright => self.handle_right_forward(d, state, op)?,
                OpCode::CpuiIntAnd => self.handle_and_forward(d, state, op)?,
                OpCode::CpuiIntZext | OpCode::CpuiIntSext => self.handle_ext_forward(d, state, op, node)?,
                OpCode::CpuiIntLess | OpCode::CpuiIntLessequal | OpCode::CpuiIntSless | OpCode::CpuiIntSlessequal => {
                    self.handle_less_forward(d, state, op, node)?;
                }
                OpCode::CpuiIntEqual | OpCode::CpuiIntNotequal => self.handle_equal_forward(d, state, op)?,
                OpCode::CpuiIntAdd | OpCode::CpuiIntOr | OpCode::CpuiIntXor | OpCode::CpuiInt2comp | OpCode::CpuiIntNegate => {
                    self.handle_least_sig_op(d, state, op)?;
                }
                OpCode::CpuiSubpiece => self.handle_subpiece_forward(d, state, op)?,
                OpCode::CpuiInsert => self.handle_insert_forward(d, state, op)?,
                _ => {}
            }
        }
        Ok(())
    }

    /// Determine if the pulls at a specific `INT_EQUAL` or `INT_NOTEQUAL` are consistent as a
    /// whole (`testCompareGroup`). The records of the op starting at `start` are deleted if an
    /// aborted record is present (a partial field or hole is being compared) or if other unrelated
    /// bits are being compared. Returns the index after the records of the op.
    fn test_compare_group(&mut self, d: &Funcdata, start: usize) -> CoreResult<usize> {
        let first = self.pull_list[start];
        let (Some(v), Some(op)) = (first.read_vn, first.read_op) else { return Ok(start + 1) };
        let val = off_of(d, inp(d, op, 1)?);
        let mut end = start;
        let mut is_aborted = false;
        let mut collect_mask = 0u64; // Collect the mask of all fields being tested
        while end < self.pull_list.len() {
            let rec = &self.pull_list[end];
            if rec.read_op != Some(op) {
                break;
            }
            end += 1;
            if rec.kind == PullKind::Aborted {
                is_aborted = true;
            }
            collect_mask |= rec.mask;
        }
        if is_aborted || (!collect_mask & val) != 0 || (!collect_mask & vn(d, v).nz_mask()) != 0 {
            self.pull_list.drain(start..end);
            return Ok(start);
        }
        Ok(end)
    }

    /// Create the `ZPULL` or `SPULL` op for a record. Duplicate the `LOAD` if necessary. Add an
    /// `INT_LEFT` if needed (`applyRecord`).
    fn apply_record(&self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, rec: &mut PullRecord, state: &mut TransformState) -> CoreResult<()> {
        let read_vn = rec.read_vn.ok_or_else(|| CoreError::low("Pull record without a varnode"))?;
        let mod_op;
        if rec.read_op.is_none() {
            // `None` here indicates read_vn contains a complete pull
            mod_op = def_of(d, read_vn).ok_or_else(|| CoreError::low("Pulled varnode is not written"))?; // always has a defining op
            d.op_unset_output(mod_op); // Set up to modify the definition of read_vn
        } else {
            // Otherwise modify the single read of read_vn
            let read_op = rec.read_op.ok_or_else(|| CoreError::low("Pull record without an op"))?;
            mod_op = if read_vn != self.root {
                def_of(d, read_vn).ok_or_else(|| CoreError::low("Pulled varnode is not written"))?
            } else {
                read_op
            };
            let slot = po(d, read_op).get_slot(read_vn).ok_or_else(|| CoreError::low("Op does not read the varnode"))?;
            let new_vn = d.new_unique(env, size_of(d, read_vn), None)?; // New varnode to hold the complete pull
            rec.read_vn = Some(new_vn);
            d.op_set_input(env, read_op, new_vn, slot)?;
        }
        let read_vn = rec.read_vn.ok_or_else(|| CoreError::low("Pull record without a varnode"))?;
        let mut in_vn = self.root;
        if let Some(load_op) = self.load_op {
            if state.count > 0 {
                let new_load = d.new_op(2, po(d, load_op).addr());
                d.op_set_opcode(new_load, OpCode::CpuiLoad); // Make a copy of the original LOAD
                let (space, ptr) = (inp(d, load_op, 0)?, inp(d, load_op, 1)?);
                d.op_set_input(env, new_load, space, 0)?;
                d.op_set_input(env, new_load, ptr, 1)?;
                in_vn = d.new_unique_out(env, self.base.container_size, new_load)?;
                d.op_insert_after(new_load, load_op)?;
                d.op_mark_non_printing(new_load);
            }
        }
        d.highs.set_varnode_type(&mut d.graph.ir.vbank, in_vn, state.partial_type);
        let dt = rec.dt.ok_or_else(|| CoreError::low("Pull record without a data-type"))?;
        let pull_op = d.new_op(3, po(d, mod_op).addr());
        d.op_set_opcode(pull_op, if rec.dt_is_int { OpCode::CpuiSpull } else { OpCode::CpuiZpull });
        d.op_set_input(env, pull_op, in_vn, 0)?;
        let pos = d.new_constant(env, 4, rec.pos as u64)?;
        d.op_set_input(env, pull_op, pos, 1)?;
        let num = d.new_constant(env, 4, rec.num_bits as u64)?;
        d.op_set_input(env, pull_op, num, 2)?;
        if Some(mod_op) != rec.read_op {
            d.op_insert_after(pull_op, mod_op)?;
        } else {
            d.op_insert_before(pull_op, mod_op)?;
        }
        if rec.left_shift != 0 {
            let shift_vn = d.new_unique_out(env, self.base.container_size, pull_op)?;
            let shift_op = d.new_op(2, po(d, mod_op).addr());
            d.op_set_opcode(shift_op, OpCode::CpuiIntLeft);
            d.op_set_input(env, shift_op, shift_vn, 0)?;
            let sa = d.new_constant(env, 4, rec.left_shift as u64)?;
            d.op_set_input(env, shift_op, sa, 1)?;
            d.op_insert_after(shift_op, pull_op)?;
            d.op_set_output(env, shift_op, read_vn)?;
        } else {
            d.op_set_output(env, pull_op, read_vn)?;
        }

        let pull_out = outp(d, pull_op)?;
        let out_ty = vn(d, pull_out).ty();
        if env.types.get(out_ty).metatype() == Metatype::Unknown {
            let resized = env.types.resize_integer(dt, size_of(d, pull_out))?;
            d.highs.set_varnode_type(&mut d.graph.ir.vbank, pull_out, resized);
        } else if env.types.get(dt).metatype() == Metatype::Bool && size_of(d, pull_out) == 1 && rec.num_bits == 1 {
            d.highs.set_varnode_type(&mut d.graph.ir.vbank, pull_out, dt);
        }
        if Some(mod_op) != rec.read_op {
            let destroy = match po(d, mod_op).output() {
                None => true,
                Some(out) => vn(d, out).has_no_descend(),
            };
            if destroy {
                d.op_destroy_recursive(&env.view(), mod_op)?;
            }
        }
        state.count += 1;
        Ok(())
    }

    /// Perform the transform on an `INT_EQUAL` or `INT_NOTEQUAL` (`applyCompareRecord`). The first
    /// record must be for a comparison op. If there is more than one, the op is converted into a
    /// boolean expression with a comparison for each record, then the constant of each comparison is
    /// adjusted to match the bit-field. The records are not removed, but are converted to normal
    /// records so that [`apply_record`](Self::apply_record) can create the `ZPULL` or `SPULL` ops.
    fn apply_compare_record(&mut self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        let first_op = self.pull_list[0].read_op.ok_or_else(|| CoreError::low("Comparison record without an op"))?;
        let orig_val = off_of(d, inp(d, first_op, 1)?);
        let num = self.pull_list.iter().take_while(|r| r.read_op == Some(first_op)).count();
        if num > 1 {
            let opc = code(d, first_op);
            let combine_code = if opc == OpCode::CpuiIntEqual { OpCode::CpuiBoolAnd } else { OpCode::CpuiBoolOr };
            let v = inp(d, first_op, 0)?;
            let mut cur_combine = first_op;
            d.op_set_opcode(cur_combine, combine_code);
            for i in 0..num {
                let op = d.new_op(2, po(d, cur_combine).addr());
                d.op_set_opcode(op, opc);
                let bool_vn = d.new_unique_out(env, 1, op)?;
                d.op_set_input(env, op, v, 0)?;
                d.op_insert_before(op, cur_combine)?;
                if i == 0 {
                    d.op_set_input(env, cur_combine, bool_vn, 0)?;
                } else if i < num - 1 {
                    let combine_op = d.new_op(2, po(d, cur_combine).addr());
                    d.op_set_opcode(combine_op, combine_code);
                    let bool2_vn = d.new_unique_out(env, 1, combine_op)?;
                    d.op_set_input(env, cur_combine, bool2_vn, 1)?;
                    d.op_set_input(env, combine_op, bool_vn, 0)?;
                    d.op_insert_before(combine_op, cur_combine)?;
                    cur_combine = combine_op;
                } else {
                    d.op_set_input(env, cur_combine, bool_vn, 1)?;
                }
                self.pull_list[i].read_op = Some(op);
            }
        }
        for i in 0..num {
            let sub = self.pull_list[i];
            let read_vn = sub.read_vn.ok_or_else(|| CoreError::low("Pull record without a varnode"))?;
            let read_op = sub.read_op.ok_or_else(|| CoreError::low("Pull record without an op"))?;
            let size = size_of(d, read_vn);
            let mut val = orig_val & sub.mask;
            val = val.checked_shr(sub.left_shift as u32).unwrap_or(0);
            if sub.dt_is_int {
                val = extend_signbit(val, sub.num_bits, size);
            }
            let cvn = d.new_constant(env, size, val)?;
            let sub_dt = sub.dt.ok_or_else(|| CoreError::low("Pull record without a data-type"))?;
            let resized = env.types.resize_integer(sub_dt, size)?;
            d.highs.set_varnode_type(&mut d.graph.ir.vbank, cvn, resized);
            d.op_set_input(env, read_op, cvn, 1)?; // Adjust the compare value
            self.pull_list[i].kind = PullKind::Normal; // Convert to a normal pull
            self.pull_list[i].left_shift = 0; // The left shift has been accounted for
        }
        Ok(())
    }

    /// Check that the output of the `LOAD` has only `ZPULL`, `SPULL`, or `INSERT` as a descendant.
    /// If so mark the `LOAD` as non-printing (`foldLoad`).
    fn fold_load(&self, d: &mut Funcdata, load_op: OpId) -> CoreResult<bool> {
        let outvn = outp(d, load_op)?;
        for op in vn(d, outvn).descend().to_vec() {
            let opc = code(d, op);
            if opc != OpCode::CpuiZpull && opc != OpCode::CpuiSpull && opc != OpCode::CpuiInsert {
                return Ok(false);
            }
        }
        d.op_mark_non_printing(load_op);
        Ok(true)
    }

    /// Check that the pointer into the given `LOAD` is defined by a `PTRSUB` and that all
    /// descendants of the pointer are `LOAD`s that have been absorbed. If so mark the `PTRSUB` as
    /// non-printing (`foldPtrsub`).
    fn fold_ptrsub(&self, d: &mut Funcdata, load_op: OpId) -> CoreResult<()> {
        let ptr = inp(d, load_op, 1)?;
        let Some(ptrsub) = def_of(d, ptr) else { return Ok(()) };
        if code(d, ptrsub) != OpCode::CpuiPtrsub {
            return Ok(());
        }
        for op in vn(d, ptr).descend().to_vec() {
            if code(d, op) != OpCode::CpuiLoad {
                return Ok(());
            }
            if !po(d, op).not_printed() {
                return Ok(()); // Check if the LOAD has been absorbed
            }
        }
        d.op_mark_non_printing(ptrsub);
        Ok(())
    }

    /// Create a record at each pull point, starting from the root (`doTrace`). Returns `true` if
    /// any records were created.
    ///
    /// # Errors
    /// An op expected to have inputs or an output does not.
    pub fn do_trace(&mut self, d: &Funcdata) -> CoreResult<bool> {
        while let Some(state) = self.base.work_list.pop_front() {
            self.process_forward(d, &state)?;
        }
        if self.pull_list.is_empty() {
            return Ok(false);
        }
        let mut records: Vec<PullRecord> = self.pull_list.drain(..).collect();
        sort_by_less(&mut records, |a, b| a.less(b, d));
        self.pull_list = records.into();
        let mut i = 0;
        while i < self.pull_list.len() {
            if self.pull_list[i].kind != PullKind::Normal {
                i = self.test_compare_group(d, i)?;
            } else {
                i += 1;
            }
        }
        Ok(!self.pull_list.is_empty())
    }

    /// Transform the recovered expressions into `ZPULL` or `SPULL` operations (`apply`): for each
    /// record, either redefine the read varnode with a `ZPULL` or `SPULL` and delete the original
    /// op defining it, or create a varnode for a specific reading op that holds the pulled value.
    ///
    /// # Errors
    /// An op or varnode cannot be created or attached.
    pub fn apply(&mut self, d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<()> {
        let mut state = TransformState { partial_type: self.base.build_partial_type(env)?, count: 0 };
        while let Some(front) = self.pull_list.front().copied() {
            if front.kind == PullKind::Equal {
                self.apply_compare_record(d, env)?;
            } else {
                let mut rec = front;
                self.apply_record(d, env, &mut rec, &mut state)?;
                self.pull_list.pop_front();
            }
        }
        if let Some(load_op) = self.load_op {
            if self.fold_load(d, load_op)? {
                self.fold_ptrsub(d, load_op)?;
            }
        }
        Ok(())
    }
}
