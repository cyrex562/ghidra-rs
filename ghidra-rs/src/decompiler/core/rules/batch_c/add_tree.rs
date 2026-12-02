//! `AddTreeState`: the analysis `RulePtrArith` applies to a tree of `INT_ADD`s hanging off a
//! pointer, and the rewrite of that tree into `PTRADD`/`PTRSUB`.

use crate::decompiler::core::address::{calc_mask, sign_extend, uintb_negate};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{OpId, UnionContext, VarnodeId};
use crate::decompiler::core::space::AddrSpace;
use crate::decompiler::core::types::{Metatype, TypeId};
use crate::decompiler::opcodes::op_code::OpCode;
use crate::decompiler::core::typeop::TypeOp;

use super::support::{
    pointer_parts, spacebase_nearest_backward, spacebase_nearest_forward, type_def, type_read, update_type,
};
use super::{code, def_of, inp, is_const, is_free, off_of, outp, po, size_of, vn};

/// The state of one analysis of an `INT_ADD` tree rooted at `base_op` that adds to the pointer
/// `ptr` (input `base_slot`).
pub(super) struct AddTreeState<'x, 'e, 'a> {
    /// The function containing the expression.
    data: &'x mut Funcdata,
    /// The environment of the function.
    env: &'x mut FuncEnvMut<'e, 'a>,
    /// Base of the ADD tree.
    base_op: OpId,
    /// The pointer varnode.
    ptr: VarnodeId,
    /// The pointer data-type.
    ct: TypeId,
    /// The base data-type being pointed at.
    base_type: TypeId,
    /// `ct`, if it is a relative pointer.
    p_rel_type: Option<TypeId>,
    /// Size of the pointer.
    ptrsize: i32,
    /// Size of data-type being pointed to (in address units), or 0 for an open ended pointer.
    size: i32,
    /// Slot of the ADD tree base that is holding the pointer.
    base_slot: usize,
    /// Biggest coefficient that is not a multiple.
    biggest_non_mult_coeff: u32,
    /// Mask for modulo calculations in the pointer space.
    ptrmask: u64,
    /// Number of units we dig into the base data-type.
    offset: u64,
    /// Number of units being double counted.
    correct: u64,
    /// Varnodes which are multiples of `size`.
    multiple: Vec<VarnodeId>,
    /// Associated constant multiple.
    coeff: Vec<i64>,
    /// Varnodes which are not multiples.
    nonmult: Vec<VarnodeId>,
    /// An `INT_MULT` op that needs to be distributed.
    distribute_op: Option<OpId>,
    /// Sum of multiple constants.
    multsum: u64,
    /// Sum of non-multiple constants.
    nonmultsum: u64,
    /// Do not distribute "multiply by constant" operations.
    prevent_distribution: bool,
    /// Are terms produced by distributing used?
    is_distribute_used: bool,
    /// Is there a sub-type (using `PTRSUB`)?
    is_subtype: bool,
    /// Set to `true` if the whole expression can be transformed.
    valid: bool,
    /// Set to `true` if the pointer is to unit size or smaller.
    is_degenerate: bool,
}

impl<'x, 'e, 'a> AddTreeState<'x, 'e, 'a> {
    /// The size, in address units, of what `base_type` is, as the constructor and
    /// `initAlternateForm` compute it.
    fn units_of(&self, base_type: TypeId, wordsize: u32) -> i32 {
        let bt = self.env.types.get(base_type);
        if bt.is_variable_length() {
            0 // Open-ended size being pointed to, there will be no "multiples" component
        } else {
            AddrSpace::byte_to_address_int(bt.align_size() as i64, wordsize) as i32
        }
    }

    /// Is the data-type a pointer to something of unit size or smaller (`isDegenerate`)?
    fn degenerate_of(&self, base_type: TypeId, wordsize: u32) -> bool {
        let unitsize = AddrSpace::address_to_byte_int(1, wordsize);
        let align = self.env.types.get(base_type).align_size() as i64;
        align <= unitsize && align > 0
    }

    /// The offset of the relative pointer `ct` in address units, as the `uint8` the C++
    /// assignment makes of the `int4`.
    fn rel_address_offset(&self, ct: TypeId) -> u64 {
        self.env.types.pointer_rel_address_offset(ct).unwrap_or(0) as i64 as u64
    }

    /// Analyse the pointer in slot `slot` of the `INT_ADD` `op` (`AddTreeState(d, op, slot)`).
    ///
    /// # Errors
    /// The slot does not hold a pointer data-type.
    pub(super) fn new(
        data: &'x mut Funcdata,
        env: &'x mut FuncEnvMut<'e, 'a>,
        op: OpId,
        slot: usize,
    ) -> CoreResult<Self> {
        let ptr = inp(data, op, slot)?;
        let ct = type_read(data, env, ptr, op)?;
        let ptrsize = size_of(data, ptr);
        let ptrmask = calc_mask(ptrsize);
        let (ptrto, wordsize) = pointer_parts(env, ct)?;
        let mut state = AddTreeState {
            data,
            env,
            base_op: op,
            ptr,
            ct,
            base_type: ptrto,
            p_rel_type: None,
            ptrsize,
            size: 0,
            base_slot: slot,
            biggest_non_mult_coeff: 0,
            ptrmask,
            offset: 0,
            correct: 0,
            multiple: Vec::new(),
            coeff: Vec::new(),
            nonmult: Vec::new(),
            distribute_op: None,
            multsum: 0, // Sums start out as zero
            nonmultsum: 0,
            prevent_distribution: false,
            is_distribute_used: false,
            is_subtype: false,
            valid: true, // Valid until proven otherwise
            is_degenerate: false,
        };
        if state.env.types.get(ct).is_formal_pointer_rel() {
            let rel = state.env.types.get(ct).as_pointer_rel().ok_or_else(|| CoreError::low("Not a relative pointer"))?;
            state.base_type = rel.parent;
            state.p_rel_type = Some(ct);
            state.nonmultsum = state.rel_address_offset(ct) & ptrmask;
        }
        state.size = state.units_of(state.base_type, wordsize);
        state.is_degenerate = state.degenerate_of(state.base_type, wordsize);
        Ok(state)
    }

    /// The word size of the pointer.
    fn wordsize(&self) -> u32 {
        self.env.types.get(self.ct).as_pointer().map_or(1, |p| p.wordsize)
    }

    /// Reset for a new ADD tree traversal (`clear`).
    fn clear(&mut self) {
        self.multsum = 0;
        self.nonmultsum = 0;
        self.biggest_non_mult_coeff = 0;
        if self.p_rel_type.is_some() {
            self.nonmultsum = self.rel_address_offset(self.ct) & self.ptrmask;
        }
        self.multiple.clear();
        self.coeff.clear();
        self.nonmult.clear();
        self.correct = 0;
        self.offset = 0;
        self.valid = true;
        self.is_distribute_used = false;
        self.is_subtype = false;
        self.distribute_op = None;
    }

    /// For some forms of pointer (`TypePointerRel`), the pointer can be interpreted as having two
    /// versions of the data-type being pointed to. Initialize analysis for the second version,
    /// assuming analysis of the first has failed. `true` if there is a second version that can still
    /// be analyzed (`initAlternateForm`).
    pub(super) fn init_alternate_form(&mut self) -> CoreResult<bool> {
        if self.p_rel_type.is_none() {
            return Ok(false);
        }
        self.p_rel_type = None;
        let (ptrto, wordsize) = pointer_parts(self.env, self.ct)?;
        self.base_type = ptrto;
        self.size = self.units_of(ptrto, wordsize);
        self.is_degenerate = self.degenerate_of(ptrto, wordsize);
        self.prevent_distribution = false;
        self.clear();
        Ok(true)
    }

    /// Given an offset into the base data-type and array hints, find the sub-component being
    /// referenced: the offset of the best matching component, searching among components that are
    /// nearby, preferring a matching array element size and a component start that is nearer to
    /// the offset (`hasMatchingSubType`).
    fn has_matching_sub_type(&mut self, off: i64, array_hint: u32) -> CoreResult<Option<i64>> {
        let bt = self.base_type;
        if array_hint == 0 {
            return Ok(self.sub_type_at(bt, off)?.map(|(_, n)| n));
        }
        let before = self.nearest_backward(bt, off)?;
        let after = self.nearest_forward(bt, off)?;
        let (Some((_, off_before, el_before)), Some((_, off_after, el_after))) = (before, after) else {
            return match (before, after) {
                (None, None) => Ok(self.sub_type_at(bt, off)?.map(|(_, n)| n)),
                (None, Some((_, off_after, _))) => Ok(Some(off_after)), // Only array is after
                (Some((_, off_before, _)), None) => Ok(Some(off_before)), // Only array is before
                (Some(_), Some(_)) => unreachable!("both arrays are present"),
            };
        };
        if off_after == off_before {
            return Ok(Some(off_after));
        }
        // Reaching here we know there is an array before and an array after the offset point
        let hint = array_hint as i64;
        if array_hint != 1 && el_before != el_after {
            // element sizes are different, try to distinguish by arrayHint
            if el_before == hint {
                return Ok(Some(off_before));
            }
            if el_after == hint {
                return Ok(Some(off_after));
            }
        }
        if let Some((_, newoff)) = self.sub_type_at(bt, off)? {
            if newoff == off_before || newoff == off_after {
                return Ok(Some(newoff)); // Offset is contained in one of the arrayed components
            }
        }
        let dist_before = off_before.unsigned_abs();
        let dist_after = off_after.unsigned_abs();
        Ok(Some(if dist_after < dist_before { off_after } else { off_before }))
    }

    /// `getSubType` of the base data-type (a spacebase asks the symbol table).
    fn sub_type_at(&mut self, ct: TypeId, off: i64) -> CoreResult<Option<(TypeId, i64)>> {
        super::support::sub_type(self.data, self.env, ct, off)
    }

    /// `nearestArrayedComponentBackward(off, 128)`.
    fn nearest_backward(&mut self, ct: TypeId, off: i64) -> CoreResult<Option<(i64, i64, i64)>> {
        if self.env.types.get(ct).metatype() == Metatype::Spacebase {
            return spacebase_nearest_backward(self.data, self.env, ct, off, 128);
        }
        Ok(self.env.types.nearest_arrayed_component_backward(ct, off, 128))
    }

    /// `nearestArrayedComponentForward(off, 128)`.
    fn nearest_forward(&mut self, ct: TypeId, off: i64) -> CoreResult<Option<(i64, i64, i64)>> {
        if self.env.types.get(ct).metatype() == Metatype::Spacebase {
            return spacebase_nearest_forward(self.data, self.env, ct, off, 128);
        }
        Ok(self.env.types.nearest_arrayed_component_forward(ct, off, 128))
    }

    /// Examine an `INT_MULT` element in the middle of the add tree. Determine if we treat the
    /// output simply as a leaf, or if the multiply needs to be distributed to an additive subtree.
    /// If the varnode is a leaf of the tree, return `true` if it is considered a multiple of the
    /// base data-type size. If the varnode is the root of another additive sub-tree, return `true`
    /// if no sub-node is a multiple (`checkMultTerm`).
    fn check_mult_term(&mut self, v: VarnodeId, op: OpId, tree_coeff: u64) -> CoreResult<bool> {
        let vnconst = inp(self.data, op, 1)?;
        let vnterm = inp(self.data, op, 0)?;
        if is_free(self.data, vnterm) {
            self.valid = false;
            return Ok(false);
        }
        if is_const(self.data, vnconst) {
            let val = off_of(self.data, vnconst).wrapping_mul(tree_coeff) & self.ptrmask;
            let sval = sign_extend(val as i64, size_of(self.data, v) * 8 - 1);
            let rem = if self.size == 0 { sval } else { sval % self.size as i64 };
            if rem != 0 {
                if self.size != 0 && val >= self.size as u64 {
                    self.valid = false; // Size is too big: pointer type must be wrong
                    return Ok(false);
                }
                if !self.prevent_distribution {
                    if let Some(def) = def_of(self.data, vnterm) {
                        if code(self.data, def) == OpCode::CpuiIntAdd {
                            if self.distribute_op.is_none() {
                                self.distribute_op = Some(op);
                            }
                            return self.span_add_tree(def, val);
                        }
                    }
                }
                let vncoeff = if sval < 0 { sval.wrapping_neg() as u32 } else { sval as u32 };
                if vncoeff > self.biggest_non_mult_coeff {
                    self.biggest_non_mult_coeff = vncoeff;
                }
                return Ok(true);
            }
            if tree_coeff != 1 {
                self.is_distribute_used = true;
            }
            self.multiple.push(vnterm);
            self.coeff.push(sval);
            return Ok(false);
        }
        if tree_coeff > self.biggest_non_mult_coeff as u64 {
            self.biggest_non_mult_coeff = tree_coeff as u32;
        }
        Ok(true)
    }

    /// If the given varnode is a constant or multiplicative term, update totals. If the varnode is
    /// additive, traverse its sub-terms. `true` if the sub-tree rooted at the varnode contains no
    /// multiples (`checkTerm`).
    fn check_term(&mut self, v: VarnodeId, tree_coeff: u64) -> CoreResult<bool> {
        if v == self.ptr {
            return Ok(false);
        }
        if is_const(self.data, v) {
            let val = off_of(self.data, v).wrapping_mul(tree_coeff);
            let sval = sign_extend(val as i64, size_of(self.data, v) * 8 - 1);
            let rem = if self.size == 0 { sval } else { sval % self.size as i64 };
            if rem != 0 {
                // constant is not multiple of size
                if tree_coeff != 1 {
                    // An offset "into" the base data-type makes little sense unless is has subcomponents
                    let meta = self.env.types.get(self.base_type).metatype();
                    if meta == Metatype::Array || meta == Metatype::Struct {
                        self.is_distribute_used = true;
                    }
                }
                self.nonmultsum = self.nonmultsum.wrapping_add(val) & self.ptrmask;
                return Ok(true);
            }
            if tree_coeff != 1 {
                self.is_distribute_used = true;
            }
            self.multsum = self.multsum.wrapping_add(val) & self.ptrmask; // Add multiples of size into multsum
            return Ok(false);
        }
        if let Some(def) = def_of(self.data, v) {
            match code(self.data, def) {
                OpCode::CpuiIntAdd => return self.span_add_tree(def, tree_coeff), // Recurse
                OpCode::CpuiCopy => {
                    // Not finished reducing yet
                    self.valid = false;
                    return Ok(false);
                }
                OpCode::CpuiIntMult => {
                    return self.check_mult_term(v, def, tree_coeff); // Check for constant coeff indicating size
                }
                _ => {}
            }
        } else if is_free(self.data, v) {
            self.valid = false;
            return Ok(false);
        }
        if tree_coeff > self.biggest_non_mult_coeff as u64 {
            self.biggest_non_mult_coeff = tree_coeff as u32;
        }
        Ok(true)
    }

    /// Recursively walk the sub-tree from the given root. Terms that are a multiple of the base
    /// data-type size are accumulated either in the sum of constant multiples or the container of
    /// non-constant multiples; terms that are not, in the sum of constant non-multiples or the
    /// container of non-constant non-multiples. `true` if the given sub-tree contains no multiple
    /// nodes (`spanAddTree`).
    fn span_add_tree(&mut self, op: OpId, tree_coeff: u64) -> CoreResult<bool> {
        let in0 = inp(self.data, op, 0)?;
        let one_is_non = self.check_term(in0, tree_coeff)?;
        if !self.valid {
            return Ok(false);
        }
        let in1 = inp(self.data, op, 1)?;
        let two_is_non = self.check_term(in1, tree_coeff)?;
        if !self.valid {
            return Ok(false);
        }
        if self.p_rel_type.is_some() && (self.multsum != 0 || self.nonmultsum >= self.size as u64 || !self.multiple.is_empty())
        {
            self.valid = false;
            return Ok(false);
        }
        if one_is_non && two_is_non {
            return Ok(true);
        }
        if one_is_non {
            self.nonmult.push(in0);
        }
        if two_is_non {
            self.nonmult.push(in1);
        }
        Ok(false) // At least one of the sides contains multiples
    }

    /// Make final calculations to determine if a pointer to a sub data-type of the base data-type
    /// is being calculated, which will result in a `PTRSUB` being generated (`calcSubtype`).
    fn calc_subtype(&mut self) -> CoreResult<()> {
        let ptrmask = self.ptrmask;
        let tmpoff = self.multsum.wrapping_add(self.nonmultsum) & ptrmask;
        if self.size == 0 || tmpoff < self.size as u64 {
            self.offset = tmpoff;
        } else {
            // For a sum that falls completely outside the data-type, there is presumably some type
            // of constant term added to an array index either at the current level or lower.
            let stmpoff = sign_extend(tmpoff as i64, self.ptrsize * 8 - 1) % self.size as i64;
            if stmpoff >= 0 {
                // We assume the sum is big enough it represents an array index at this level
                self.offset = stmpoff as u64;
            } else if self.env.types.get(self.base_type).metatype() == Metatype::Struct
                && self.biggest_non_mult_coeff != 0
                && self.multsum == 0
            {
                // For a negative sum, if the baseType is a structure and there is array hints, we
                // assume the sum is an array index at a lower level
                self.offset = tmpoff;
            } else {
                self.offset = stmpoff.wrapping_add(self.size as i64) as u64;
            }
        }
        self.correct = self.nonmultsum; // Non-multiple constants are double counted, correct in final sum
        self.multsum = tmpoff.wrapping_sub(self.offset) & ptrmask; // Some extra multiples of size
        let ws = self.wordsize();
        let base_meta = self.env.types.get(self.base_type).metatype();
        if self.nonmult.is_empty() {
            if self.multsum == 0 && self.multiple.is_empty() {
                // Is there anything at all
                self.valid = false;
                return Ok(());
            }
            self.is_subtype = false; // There are no offsets INTO the pointer
        } else if base_meta == Metatype::Spacebase {
            let offsetbytes = AddrSpace::address_to_byte_int(self.offset as i64, ws); // Convert to bytes
            // Get offset into mapped variable
            let Some(extra) = self.has_matching_sub_type(offsetbytes, self.biggest_non_mult_coeff)? else {
                self.valid = false; // Cannot find mapped variable but nonmult is non-empty
                return Ok(());
            };
            let extra = AddrSpace::byte_to_address(extra as u64, ws); // Convert back to address units
            self.offset = self.offset.wrapping_sub(extra) & ptrmask;
            self.correct = self.correct.wrapping_sub(extra) & ptrmask;
            self.is_subtype = true;
        } else if base_meta == Metatype::Struct {
            let soffset = sign_extend(self.offset as i64, self.ptrsize * 8 - 1);
            let offsetbytes = AddrSpace::address_to_byte_int(soffset, ws); // Convert to bytes
            // Get offset into field in structure
            let extra = match self.has_matching_sub_type(offsetbytes, self.biggest_non_mult_coeff)? {
                Some(extra) => extra,
                None => {
                    if offsetbytes < 0 || offsetbytes >= self.env.types.get(self.base_type).size() as i64 {
                        // Compare as bytes! not address units
                        self.valid = false; // Out of structure's bounds
                        return Ok(());
                    }
                    0 // No field, but pretend there is something there
                }
            };
            let extra = AddrSpace::byte_to_address_int(extra, ws) as u64; // Convert back to address units
            self.offset = self.offset.wrapping_sub(extra) & ptrmask;
            self.correct = self.correct.wrapping_sub(extra) & ptrmask;
            if let Some(prel) = self.p_rel_type {
                if self.offset == self.rel_address_offset(prel) {
                    // offset falls within basic ptrto
                    if !self.env.types.evaluate_thru_parent(prel, 0) {
                        // If we are not representing offset 0 through parent
                        self.valid = false; // Use basic (alternate) form
                        return Ok(());
                    }
                }
            }
            self.is_subtype = true;
        } else if base_meta == Metatype::Array {
            self.is_subtype = true;
            self.correct = self.correct.wrapping_sub(self.offset) & ptrmask;
            self.offset = 0;
        } else {
            // No struct or array, but nonmult is non-empty
            self.valid = false; // There is substructure we don't know about
        }
        if self.p_rel_type.is_some() {
            let ptr_off = self.rel_address_offset(self.ct);
            self.offset = self.offset.wrapping_sub(ptr_off) & ptrmask;
            self.correct = self.correct.wrapping_sub(ptr_off) & ptrmask;
        }
        Ok(())
    }

    /// The data-type from the pointer input (of either a `PTRADD` or `PTRSUB`) is propagated to
    /// the output of the op (`assignPropagatedType`).
    fn assign_propagated_type(&mut self, op: OpId) -> CoreResult<()> {
        let v = inp(self.data, op, 0)?;
        let in_type = type_read(self.data, self.env, v, op)?;
        let out = outp(self.data, op)?;
        let opc = code(self.data, op);
        let floats = Some(self.env.arch.float_formats().clone());
        let Some(typeop) = TypeOp::new(opc, self.env.types, floats) else { return Ok(()) };
        let new_type = {
            let mut cx = self.data.op_context(self.env);
            typeop.propagate_type(&mut cx, in_type, op, v, out, 0, -1)?
        };
        if let Some(t) = new_type {
            update_type(self.data, out, t);
        }
        Ok(())
    }

    /// Construct the part of the tree that sums to a multiple of the base data-type size. This
    /// value will be added to the base pointer as a `PTRADD`. The final varnode produced by the sum
    /// is returned; `None` if there are no multiples (`buildMultiples`).
    fn build_multiples(&mut self) -> CoreResult<Option<VarnodeId>> {
        // Be sure to preserve sign in division below
        // Calc size-relative constant PTR addition
        let smultsum = sign_extend(self.multsum as i64, self.ptrsize * 8 - 1);
        let const_coeff = if self.size == 0 { 0 } else { (smultsum / self.size as i64) as u64 & self.ptrmask };
        let mut res_node = if const_coeff == 0 { None } else { Some(self.data.new_constant(self.env, self.ptrsize, const_coeff)?) };
        for i in 0..self.multiple.len() {
            let final_coeff = if self.size == 0 { 0 } else { (self.coeff[i] / self.size as i64) as u64 & self.ptrmask };
            let mut v = self.multiple[i];
            if final_coeff != 1 {
                let c = self.data.new_constant(self.env, self.ptrsize, final_coeff)?;
                let op = self.data.new_op_before(self.env, self.base_op, OpCode::CpuiIntMult, v, c, None)?;
                v = outp(self.data, op)?;
            }
            res_node = match res_node {
                None => Some(v),
                Some(r) => {
                    let op = self.data.new_op_before(self.env, self.base_op, OpCode::CpuiIntAdd, v, r, None)?;
                    Some(outp(self.data, op)?)
                }
            };
        }
        Ok(res_node)
    }

    /// Create a subtree summing all the elements that aren't multiples of the base data-type size.
    /// Correct for any double counting of non-multiple constants. Return the final varnode holding
    /// the sum or `None` if there are no terms (`buildExtra`).
    fn build_extra(&mut self) -> CoreResult<Option<VarnodeId>> {
        let mut res_node: Option<VarnodeId> = None;
        for i in 0..self.nonmult.len() {
            let v = self.nonmult[i];
            if is_const(self.data, v) {
                self.correct = self.correct.wrapping_sub(off_of(self.data, v));
                continue;
            }
            res_node = match res_node {
                None => Some(v),
                Some(r) => {
                    let op = self.data.new_op_before(self.env, self.base_op, OpCode::CpuiIntAdd, v, r, None)?;
                    Some(outp(self.data, op)?)
                }
            };
        }
        self.correct &= self.ptrmask;
        if self.correct != 0 {
            let v = self.data.new_constant(self.env, self.ptrsize, uintb_negate(self.correct.wrapping_sub(1), self.ptrsize))?;
            res_node = match res_node {
                None => Some(v),
                Some(r) => {
                    let op = self.data.new_op_before(self.env, self.base_op, OpCode::CpuiIntAdd, v, r, None)?;
                    Some(outp(self.data, op)?)
                }
            };
        }
        Ok(res_node)
    }

    /// The base data-type being pointed to is unit sized (or smaller). Everything is a multiple, so
    /// an `INT_ADD` is always converted into a `PTRADD`. `true` if the degenerate transform was
    /// applied (`buildDegenerate`).
    fn build_degenerate(&mut self) -> CoreResult<bool> {
        let ws = self.wordsize();
        if (self.env.types.get(self.base_type).align_size() as i64) < ws as i64 {
            // If the size is really less than scale, there is probably some sort of padding going on
            return Ok(false); // Don't transform at all
        }
        let out = outp(self.data, self.base_op)?;
        let def_ty = type_def(self.data, self.env, out)?;
        if self.env.types.get(def_ty).metatype() != Metatype::Ptr {
            return Ok(false); // Make sure pointer propagates thru INT_ADD
        }
        let slot = po(self.data, self.base_op).get_slot(self.ptr).ok_or_else(|| CoreError::low("Pointer is not an input"))?;
        let other = inp(self.data, self.base_op, 1 - slot)?;
        let ptr_size = self.env.types.get(self.ct).size();
        let one = self.data.new_constant(self.env, ptr_size, 1)?;
        let newparams = [self.ptr, other, one];
        self.data.op_set_all_input(self.env, self.base_op, &newparams)?;
        self.data.op_set_opcode(self.base_op, OpCode::CpuiPtradd);
        Ok(true)
    }

    /// Attempt to transform the pointer expression. `true` if a transform was applied (`apply`).
    ///
    /// # Errors
    /// An op or varnode cannot be built.
    pub(super) fn apply(&mut self) -> CoreResult<bool> {
        if self.is_degenerate {
            return self.build_degenerate();
        }
        self.span_add_tree(self.base_op, 1)?;
        if !self.valid {
            return Ok(false); // Were there any show stoppers
        }
        if self.distribute_op.is_some() && !self.is_distribute_used {
            self.clear();
            self.prevent_distribution = true;
            self.span_add_tree(self.base_op, 1)?;
        }
        self.calc_subtype()?;
        if !self.valid {
            return Ok(false);
        }
        while self.valid {
            let Some(dist) = self.distribute_op else { break };
            if !self.data.distribute_int_mult_add(self.env, dist)? {
                self.valid = false;
                break;
            }
            // Collapse any z = (x * #c) * #d  expressions produced by the distribute
            let (a, b) = (inp(self.data, dist, 0)?, inp(self.data, dist, 1)?);
            self.data.collapse_int_mult_mult(self.env, a)?;
            self.data.collapse_int_mult_mult(self.env, b)?;
            self.clear();
            self.span_add_tree(self.base_op, 1)?;
            if self.distribute_op.is_some() && !self.is_distribute_used {
                self.clear();
                self.prevent_distribution = true;
                self.span_add_tree(self.base_op, 1)?;
            }
            self.calc_subtype()?;
        }
        if !self.valid {
            // Distribution transforms were made
            let mut s = String::from("Problems distributing in pointer arithmetic at ");
            po(self.data, self.base_op)
                .addr()
                .print_raw(self.env.arch.spaces(), &mut s)
                .map_err(|_| CoreError::low("Cannot print an address"))?;
            self.data.warning_header(&s);
            return Ok(true);
        }
        self.build_tree()?;
        Ok(true)
    }

    /// The original ADD tree has been successfully split into multiple and non-multiple pieces.
    /// Rewrite the tree as a pointer expression, putting any multiple pieces into a `PTRADD`
    /// operation, creating a `PTRSUB` if a sub data-type offset has been calculated, and
    /// preserving any remaining terms (`buildTree`).
    fn build_tree(&mut self) -> CoreResult<()> {
        let mult_node = self.build_multiples()?;
        let extra_node = self.build_extra()?;
        let mut newop: Option<OpId> = None;
        let base_op = self.base_op;
        let mut mult_vn;

        // Create PTRADD portion of operation
        if let Some(mn) = mult_node {
            let sz = self.data.new_constant(self.env, self.ptrsize, self.size as u64)?;
            let op = self.data.new_op_before(self.env, base_op, OpCode::CpuiPtradd, self.ptr, mn, Some(sz))?;
            newop = Some(op);
            let ptr_ty = vn(self.data, self.ptr).ty();
            if self.env.types.get(ptr_ty).needs_resolution() {
                let ptrto_size = {
                    let (ptrto, _) = pointer_parts(self.env, ptr_ty)?;
                    self.env.types.get(ptrto).size()
                };
                let base_size = self.env.types.get(self.base_type).size();
                let mut cx = self.data.op_context(self.env);
                if ptrto_size == base_size {
                    cx.force_facing_type(ptr_ty, -1, op, 0)?; // Force type not to resolve before the index is applied
                } else {
                    cx.inherit_union_field(ptr_ty, op, 0, base_op, self.base_slot as i32);
                }
            }
            if self.data.is_type_recovery_exceeded() {
                self.assign_propagated_type(op)?;
            }
            mult_vn = outp(self.data, op)?;
        } else {
            mult_vn = self.ptr; // Zero multiple terms
        }

        // Create PTRSUB portion of operation
        if self.is_subtype {
            let off = self.data.new_constant(self.env, self.ptrsize, self.offset)?;
            let op = self.data.new_op_before(self.env, base_op, OpCode::CpuiPtrsub, mult_vn, off, None)?;
            newop = Some(op);
            let mt = vn(self.data, mult_vn).ty();
            if self.env.types.get(mt).needs_resolution() {
                let mut cx = self.data.op_context(self.env);
                cx.inherit_union_field(mt, op, 0, base_op, self.base_slot as i32);
            }
            if self.data.is_type_recovery_exceeded() {
                self.assign_propagated_type(op)?;
            }
            if self.size != 0 {
                self.data.graph.ir.obank[op].set_stop_type_propagation();
            }
            mult_vn = outp(self.data, op)?;
        }

        // Add back in any remaining terms
        if let Some(extra) = extra_node {
            newop = Some(self.data.new_op_before(self.env, base_op, OpCode::CpuiIntAdd, mult_vn, extra, None)?);
        }

        let Some(newop) = newop else {
            // This should never happen
            let at = po(self.data, base_op).addr();
            self.data.warning("ptrarith problems", at);
            return Ok(());
        };
        let out = outp(self.data, base_op)?;
        self.data.op_set_output(self.env, newop, out)?;
        self.data.op_destroy(&self.env.view(), base_op)?;
        Ok(())
    }
}
