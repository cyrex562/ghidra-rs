//! Op rewrites of `funcdata_op.cc` (task D14): `c <= x` replacement, distribution of a
//! multiplier over an addition, `COPY` temporaries, in-place boolean flips, common
//! sub-expression elimination and moving an expression past `COPY`/`CAST` ops.

use crate::decompiler::core::address::Address;
use crate::decompiler::core::address::{calc_int_max, calc_int_min, calc_mask, calc_uint_max};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::ir::expression::functional_equality_level;
use crate::decompiler::core::ir::{pcode_op_flags as of, BlockId, HighId, IrGraph, OpId, VarnodeId};
use crate::decompiler::core::space::SpaceType;
use crate::decompiler::opcodes::op_code::OpCode;

use super::{FuncEnvMut, Funcdata};

impl Funcdata {
    /// In-place replacement of `c <= x` by `c-1 < x`, or of `x <= c` by `x < c+1`
    /// (`replaceLessequal`). Returns `true` if a valid replacement was performed: one input must
    /// be a constant and the change must not overflow.
    ///
    /// # Errors
    /// A varnode cannot be created or attached.
    pub fn replace_lessequal(&mut self, env: &mut FuncEnvMut<'_, '_>, op: OpId) -> CoreResult<bool> {
        let (in0, in1) = {
            let o = &self.graph.ir.obank[op];
            match (o.input(0), o.input(1)) {
                (Some(a), Some(b)) => (a, b),
                _ => return Err(CoreError::low("Comparison without two inputs")),
            }
        };
        let (vn, diff, slot): (VarnodeId, i64, usize) = if self.graph.ir.vbank[in0].is_constant() {
            (in0, -1, 0)
        } else if self.graph.ir.vbank[in1].is_constant() {
            (in1, 1, 1)
        } else {
            return Ok(false);
        };
        let val = self.graph.ir.vbank[vn].offset();
        let size = self.graph.ir.vbank[vn].size();
        if self.graph.ir.obank[op].code() == OpCode::CpuiIntSlessequal {
            // Check for signed overflow
            if diff == -1 && val == calc_int_min(size) {
                return Ok(false);
            }
            if diff == 1 && val == calc_int_max(size) {
                return Ok(false);
            }
            self.op_set_opcode(op, OpCode::CpuiIntSless);
        } else {
            // Check for unsigned overflow
            if diff == -1 && val == 0 {
                return Ok(false);
            }
            if diff == 1 && val == calc_uint_max(size) {
                return Ok(false);
            }
            self.op_set_opcode(op, OpCode::CpuiIntLess);
        }
        let res = val.wrapping_add(diff as u64) & calc_mask(size);
        let newvn = self.new_constant(env, size, res)?;
        self.copy_symbol(env, newvn, vn)?; // Preserve data-type (and any Symbol info)
        self.op_set_input(env, op, newvn, slot)?;
        Ok(true)
    }

    /// Distribute the constant coefficient of an `INT_MULT` over the `INT_ADD` that is its first
    /// input (`distributeIntMultAdd`): `(a + b) * c` becomes `a*c + b*c`. Returns `false`, with no
    /// change, if either addend is a free non-constant.
    ///
    /// # Errors
    /// `op` is not an `INT_MULT` of an `INT_ADD`, or a varnode or op cannot be created.
    pub fn distribute_int_mult_add(&mut self, env: &mut FuncEnvMut<'_, '_>, op: OpId) -> CoreResult<bool> {
        let bad = || CoreError::low("distributeIntMultAdd on an op of the wrong shape");
        let in0 = self.graph.ir.obank[op].input(0).ok_or_else(bad)?;
        let addop = self.graph.ir.vbank[in0].def().ok_or_else(bad)?;
        let vn0 = self.graph.ir.obank[addop].input(0).ok_or_else(bad)?;
        let vn1 = self.graph.ir.obank[addop].input(1).ok_or_else(bad)?;
        for vn in [vn0, vn1] {
            let v = &self.graph.ir.vbank[vn];
            if v.is_free() && !v.is_constant() {
                return Ok(false);
            }
        }
        let coeffvn = self.graph.ir.obank[op].input(1).ok_or_else(bad)?;
        let coeff = self.graph.ir.vbank[coeffvn].offset();
        let outvn = self.graph.ir.obank[op].output().ok_or_else(bad)?;
        let sz = self.graph.ir.vbank[outvn].size();
        let pc = self.graph.ir.obank[op].addr();
        // Do distribution
        let mut newvns = [vn0; 2];
        for (k, &vn) in [vn0, vn1].iter().enumerate() {
            newvns[k] = if self.graph.ir.vbank[vn].is_constant() {
                let val = coeff.wrapping_mul(self.graph.ir.vbank[vn].offset()) & calc_mask(sz);
                self.new_constant(env, sz, val)?
            } else {
                let newop = self.new_op(2, pc);
                self.op_set_opcode(newop, OpCode::CpuiIntMult);
                let newvn = self.new_unique_out(env, sz, newop)?;
                self.op_set_input(env, newop, vn, 0)?; // To an input of the original add
                let newcvn = self.new_constant(env, sz, coeff)?;
                self.op_set_input(env, newop, newcvn, 1)?;
                self.op_insert_before(newop, op)?;
                newvn
            };
        }
        self.op_set_input(env, op, newvns[0], 0)?; // new ADD's inputs are outputs of new MULTs
        self.op_set_input(env, op, newvns[1], 1)?;
        self.op_set_opcode(op, OpCode::CpuiIntAdd);
        Ok(true)
    }

    /// If `vn` is `(x * c1) * c2`, combine the constants into `x * (c1*c2)` (`collapseIntMultMult`).
    /// Returns `true` if a change was made.
    ///
    /// # Errors
    /// A constant cannot be created or attached.
    pub fn collapse_int_mult_mult(&mut self, env: &mut FuncEnvMut<'_, '_>, vn: VarnodeId) -> CoreResult<bool> {
        if !self.graph.ir.vbank[vn].is_written() {
            return Ok(false);
        }
        let Some(op) = self.graph.ir.vbank[vn].def() else { return Ok(false) };
        if self.graph.ir.obank[op].code() != OpCode::CpuiIntMult {
            return Ok(false);
        }
        let (Some(first_in0), Some(const_first)) = (self.graph.ir.obank[op].input(0), self.graph.ir.obank[op].input(1))
        else {
            return Ok(false);
        };
        if !self.graph.ir.vbank[const_first].is_constant() || !self.graph.ir.vbank[first_in0].is_written() {
            return Ok(false);
        }
        let Some(other) = self.graph.ir.vbank[first_in0].def() else { return Ok(false) };
        if self.graph.ir.obank[other].code() != OpCode::CpuiIntMult {
            return Ok(false);
        }
        let (Some(invn), Some(const_second)) = (self.graph.ir.obank[other].input(0), self.graph.ir.obank[other].input(1))
        else {
            return Ok(false);
        };
        if !self.graph.ir.vbank[const_second].is_constant() || self.graph.ir.vbank[invn].is_free() {
            return Ok(false);
        }
        let sz = self.graph.ir.vbank[invn].size();
        let val = self.graph.ir.vbank[const_first]
            .offset()
            .wrapping_mul(self.graph.ir.vbank[const_second].offset())
            & calc_mask(sz);
        let newvn = self.new_constant(env, sz, val)?;
        self.op_set_input(env, op, newvn, 1)?;
        self.op_set_input(env, op, invn, 0)?;
        Ok(true)
    }

    /// Get a varnode in the unique space defined by a `COPY` of `vn`, available at `point`
    /// (`buildCopyTemp`). An existing such `COPY` is reused, or moved to an earlier point of the
    /// control flow so that it can be.
    ///
    /// # Errors
    /// The two copies have no common dominator block, or a varnode or op cannot be created.
    pub fn build_copy_temp(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        vn: VarnodeId,
        point: OpId,
    ) -> CoreResult<VarnodeId> {
        let mut other_op: Option<OpId> = None;
        let mut used_copy: Option<OpId> = None;
        for &op in self.graph.ir.vbank[vn].descend() {
            let o = &self.graph.ir.obank[op];
            if o.code() != OpCode::CpuiCopy {
                continue;
            }
            let Some(outvn) = o.output() else { continue };
            let out = &self.graph.ir.vbank[outvn];
            let internal =
                env.arch.spaces().get_space(out.space()).is_some_and(|s| s.space_type() == SpaceType::Internal);
            if internal {
                if out.is_type_lock() {
                    continue;
                }
                other_op = Some(op);
                break;
            }
        }
        if let Some(other) = other_op {
            let point_parent = self.graph.ir.obank[point].parent();
            let other_parent = self.graph.ir.obank[other].parent();
            if point_parent == other_parent {
                used_copy = if self.graph.ir.obank[point].order() < self.graph.ir.obank[other].order() {
                    None
                } else {
                    Some(other)
                };
            } else {
                let (Some(pp), Some(oo)) = (point_parent, other_parent) else {
                    return Err(CoreError::low("COPY temporary ops are not in blocks"));
                };
                let common = self
                    .graph
                    .blocks
                    .find_common_block(pp, oo)
                    .ok_or_else(|| CoreError::low("No common block for COPY temporary"))?;
                if common == pp {
                    used_copy = None;
                } else if common == oo {
                    used_copy = Some(other);
                } else {
                    // Neither op is ancestor of the other
                    let stop = self.graph.blocks.get_stop(common);
                    let newcopy = self.new_op(1, stop);
                    self.op_set_opcode(newcopy, OpCode::CpuiCopy);
                    let size = self.graph.ir.vbank[vn].size();
                    self.new_unique_out(env, size, newcopy)?;
                    self.op_set_input(env, newcopy, vn, 0)?;
                    self.op_insert_end(newcopy, common)?;
                    used_copy = Some(newcopy);
                }
            }
        }
        let used = match used_copy {
            Some(u) => u,
            None => {
                let pc = self.graph.ir.obank[point].addr();
                let newcopy = self.new_op(1, pc);
                self.op_set_opcode(newcopy, OpCode::CpuiCopy);
                let size = self.graph.ir.vbank[vn].size();
                self.new_unique_out(env, size, newcopy)?;
                self.op_set_input(env, newcopy, vn, 0)?;
                self.op_insert_before(newcopy, point)?;
                newcopy
            }
        };
        let used_out = self.out_of(used)?;
        if let Some(other) = other_op {
            if other != used {
                let other_out = self.out_of(other)?;
                self.total_replace(env, other_out, used_out)?;
                self.op_destroy(&env.view(), other)?;
            }
        }
        Ok(used_out)
    }

    fn out_of(&self, op: OpId) -> CoreResult<VarnodeId> {
        self.graph.ir.obank[op].output().ok_or_else(|| CoreError::low("Op has no output"))
    }

    /// Trace the boolean value of `op` (or of the condition of a `CBRANCH`) to the set of ops that
    /// can be changed to flip it, appending them to `fliplist` (`opFlipInPlaceTest`). Returns 0 if
    /// the change normalizes, 1 if it denormalizes or is ambivalent, 2 if a flip in place is not
    /// possible. With `allow_op_removal` a `BOOL_NEGATE` may be removed to achieve the flip.
    pub fn op_flip_in_place_test(&self, op: OpId, fliplist: &mut Vec<OpId>, allow_op_removal: bool) -> i32 {
        flip_in_place_test_ir(&self.graph.ir, op, fliplist, allow_op_removal)
    }

    /// Change the op-codes of the ops of `fliplist`, as found by
    /// [`op_flip_in_place_test`](Self::op_flip_in_place_test), so that the boolean flips
    /// (`opFlipInPlaceExecute`).
    ///
    /// # Errors
    /// An op of the list cannot be flipped.
    pub fn op_flip_in_place_execute(&mut self, env: &mut FuncEnvMut<'_, '_>, fliplist: &[OpId]) -> CoreResult<()> {
        for &op in fliplist {
            let code = self.graph.ir.obank[op].code();
            let opc = code.op_code_flip();
            let flipyes = code.get_boolean_flip();
            if opc == OpCode::CpuiCopy {
                // We remove this (BOOL_NEGATE) entirely
                let vn =
                    self.graph.ir.obank[op].input(0).ok_or_else(|| CoreError::low("BOOL_NEGATE without input"))?;
                let out = self.out_of(op)?;
                let otherop = self.graph.ir.vbank[out]
                    .lone_descend()
                    .ok_or_else(|| CoreError::low("Bad flipInPlace op"))?; // Must be a lone descendant
                let slot = self.graph.ir.obank[otherop]
                    .get_slot(out)
                    .ok_or_else(|| CoreError::low("Bad flipInPlace op"))?;
                self.op_set_input(env, otherop, vn, slot)?; // Propagate -vn- into otherop
                self.op_destroy(&env.view(), op)?;
            } else if opc == OpCode::CpuiMax {
                match code {
                    OpCode::CpuiBoolAnd => self.op_set_opcode(op, OpCode::CpuiBoolOr),
                    OpCode::CpuiBoolOr => self.op_set_opcode(op, OpCode::CpuiBoolAnd),
                    _ => return Err(CoreError::low("Bad flipInPlace op")),
                }
            } else {
                self.op_set_opcode(op, opc);
                if flipyes {
                    self.op_swap_input(&env.view(), op, 0, 1);
                    if opc == OpCode::CpuiIntLessequal || opc == OpCode::CpuiIntSlessequal {
                        self.replace_lessequal(env, op)?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Remove the `boolean_flip` flag of a `CBRANCH` without changing behavior, by negating the
    /// comparison that feeds it (`opNormalizeFlip`). Returns `true` if the ops were modified.
    ///
    /// # Errors
    /// A constant cannot be created while rewriting a `<=`.
    pub fn op_normalize_flip(&mut self, env: &mut FuncEnvMut<'_, '_>, cbranch: OpId) -> CoreResult<bool> {
        let Some(boolvn) = self.graph.ir.obank[cbranch].input(1) else { return Ok(false) };
        if !self.graph.ir.vbank[boolvn].is_written() || self.graph.ir.vbank[boolvn].lone_descend() != Some(cbranch) {
            return Ok(false);
        }
        let Some(condop) = self.graph.ir.vbank[boolvn].def() else { return Ok(false) };
        let code = self.graph.ir.obank[condop].code();
        let opc = code.op_code_flip();
        if opc == OpCode::CpuiMax {
            return Ok(false);
        }
        self.op_set_opcode(condop, opc); // Set the negated opcode
        if code.get_boolean_flip() {
            // Do we need to reverse the two operands
            self.op_swap_input(&env.view(), condop, 0, 1);
        }
        self.graph.ir.obank[cbranch].flip_flag(of::BOOLEAN_FLIP);
        if opc == OpCode::CpuiIntLessequal || opc == OpCode::CpuiIntSlessequal {
            self.replace_lessequal(env, condop)?;
        }
        Ok(true)
    }

    // ---- common sub-expression elimination ----------------------------------------------------------

    /// Find a duplicate calculation of `op` reading `vn` in block `bl`, earlier than `earliest`
    /// (`cseFindInBlock`). Only one level of calculation is matched.
    pub fn cse_find_in_block(&self, op: OpId, vn: VarnodeId, bl: BlockId, earliest: Option<OpId>) -> Option<OpId> {
        let ir = &self.graph.ir;
        let outvn1 = ir.obank[op].output()?;
        for &res in ir.vbank[vn].descend() {
            if res == op {
                continue; // Must not be -op-
            }
            if ir.obank[res].parent() != Some(bl) {
                continue; // Must be in -bl-
            }
            if let Some(e) = earliest {
                if ir.obank[e].order() < ir.obank[res].order() {
                    continue; // Must occur earlier than earliest
                }
            }
            let Some(outvn2) = ir.obank[res].output() else { continue };
            if functional_equality_level(outvn1, outvn2, &ir.vbank, &ir.obank).level == 0 {
                return Some(res);
            }
        }
        None
    }

    /// Eliminate the redundancy between two ops that perform the identical operation on identical
    /// operands (`cseElimination`). Returns the surviving, dominating op. If neither dominates the
    /// other, both are eliminated and a new op is built at a commonly accessible point.
    ///
    /// # Errors
    /// The ops have no common dominator, or a varnode or op cannot be created.
    pub fn cse_elimination(&mut self, env: &mut FuncEnvMut<'_, '_>, op1: OpId, op2: OpId) -> CoreResult<OpId> {
        let (p1, p2) = (self.graph.ir.obank[op1].parent(), self.graph.ir.obank[op2].parent());
        let replace = if p1 == p2 {
            if self.graph.ir.obank[op1].order() < self.graph.ir.obank[op2].order() {
                op1
            } else {
                op2
            }
        } else {
            let (Some(b1), Some(b2)) = (p1, p2) else {
                return Err(CoreError::low("CSE of ops that are not in blocks"));
            };
            let common = self
                .graph
                .blocks
                .find_common_block(b1, b2)
                .ok_or_else(|| CoreError::low("CSE of ops without a common block"))?;
            if common == b1 {
                op1
            } else if common == b2 {
                op2
            } else {
                // Neither op is ancestor of the other
                let ninput = self.graph.ir.obank[op1].num_input();
                let stop = self.graph.blocks.get_stop(common);
                let replace = self.new_op(ninput, stop);
                let code = self.graph.ir.obank[op1].code();
                self.op_set_opcode(replace, code);
                let out1 = self.out_of(op1)?;
                let (size, addr) = (self.graph.ir.vbank[out1].size(), self.graph.ir.vbank[out1].addr());
                self.new_varnode_out(env, size, &addr, replace)?;
                for i in 0..ninput {
                    let invn =
                        self.graph.ir.obank[op1].input(i).ok_or_else(|| CoreError::low("CSE op with empty input"))?;
                    if self.graph.ir.vbank[invn].is_constant() {
                        let (csize, coff) = (self.graph.ir.vbank[invn].size(), self.graph.ir.vbank[invn].offset());
                        let c = self.new_constant(env, csize, coff)?;
                        self.op_set_input(env, replace, c, i)?;
                    } else {
                        self.op_set_input(env, replace, invn, i)?;
                    }
                }
                self.op_insert_end(replace, common)?;
                replace
            }
        };
        let replace_out = self.out_of(replace)?;
        for op in [op1, op2] {
            if replace != op {
                let out = self.out_of(op)?;
                self.total_replace(env, out, replace_out)?;
                self.op_destroy(&env.view(), op)?;
            }
        }
        Ok(replace)
    }

    /// Perform common sub-expression elimination on the descendants of one varnode
    /// (`cseEliminateList`). `list` pairs each op with its CSE hash; ops with equal hashes that
    /// really are duplicates are merged and the surviving outputs are appended to `outlist`.
    ///
    /// `is_heritaged` answers `Funcdata::isHeritaged` for the storage of an output
    /// (`heritage.heritagePass(addr) >= 0`); heritage is not part of this struct (D16).
    ///
    /// # Errors
    /// As [`cse_elimination`](Self::cse_elimination).
    pub fn cse_eliminate_list(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        list: &mut [(u32, OpId)],
        outlist: &mut Vec<VarnodeId>,
        is_heritaged: impl Fn(&Address) -> bool,
    ) -> CoreResult<()> {
        if list.is_empty() {
            return Ok(());
        }
        list.sort_by_key(|&(hash, _)| hash); // stable, as stable_sort
        for i in 0..list.len() - 1 {
            if list[i].0 != list[i + 1].0 {
                continue;
            }
            let (op1, op2) = (list[i].1, list[i + 1].1);
            let ir = &self.graph.ir;
            if ir.obank[op1].is_dead() || ir.obank[op2].is_dead() {
                continue;
            }
            if !ir.obank[op1].is_cse_match(&ir.obank[op2], &ir.vbank) {
                continue;
            }
            let heritaged = |op: OpId| ir.obank[op].output().is_none_or(|out| is_heritaged(&ir.vbank[out].addr()));
            if heritaged(op1) && heritaged(op2) {
                let resop = self.cse_elimination(env, op1, op2)?;
                outlist.push(self.out_of(resop)?);
            }
        }
        Ok(())
    }

    // ---- moving an op ------------------------------------------------------------------------------

    /// `HighVariable::markExpression`: mark the high variables of the explicit varnodes of the
    /// expression rooted at `vn`. Returns the bits "contains a call" (1) and "contains a `LOAD`"
    /// (2) and the marked variables, whose marks the caller must clear.
    fn mark_expression(&mut self, vn: VarnodeId) -> CoreResult<(u32, Vec<HighId>)> {
        let mut high_list = Vec::new();
        let high = self.require_high(vn)?;
        self.set_high_mark(high, true);
        high_list.push(high);
        let mut ret = 0;
        if !self.graph.ir.vbank[vn].is_written() {
            return Ok((ret, high_list));
        }
        let Some(def) = self.graph.ir.vbank[vn].def() else { return Ok((ret, high_list)) };
        let mut path: Vec<(OpId, usize)> = Vec::new();
        if self.graph.ir.obank[def].is_call() {
            ret |= 1;
        }
        if self.graph.ir.obank[def].code() == OpCode::CpuiLoad {
            ret |= 2;
        }
        path.push((def, 0));
        while let Some(&(op, slot)) = path.last() {
            if self.graph.ir.obank[op].num_input() <= slot {
                path.pop();
                continue;
            }
            if let Some(last) = path.last_mut() {
                last.1 += 1;
            }
            let Some(cur) = self.graph.ir.obank[op].input(slot) else { continue };
            let v = &self.graph.ir.vbank[cur];
            if v.is_annotation() {
                continue;
            }
            if v.is_explicit() {
                let high = self.require_high(cur)?;
                if self.highs[high].is_mark() {
                    continue; // Already in the list
                }
                self.set_high_mark(high, true);
                high_list.push(high);
                continue; // Truncate at explicit
            }
            if !v.is_written() {
                continue;
            }
            let Some(def) = v.def() else { continue };
            if self.graph.ir.obank[def].is_call() {
                ret |= 1;
            }
            if self.graph.ir.obank[def].code() == OpCode::CpuiLoad {
                ret |= 2;
            }
            path.push((def, 0));
        }
        Ok((ret, high_list))
    }

    fn set_high_mark(&mut self, high: HighId, on: bool) {
        if let Some(h) = self.highs.get_mut(high) {
            if on {
                h.set_mark();
            } else {
                h.clear_mark();
            }
        }
    }

    /// Try to move `op`, within its basic block, to just after `last_op` (`moveRespectingCover`),
    /// crossing only `COPY` and `CAST` ops whose outputs are not involved in the expression rooted
    /// at `op`. Call only after varnode merging and the explicit/implicit attributes have been
    /// calculated. Returns `true` if the move was possible and has been done.
    ///
    /// # Errors
    /// A varnode of the expression has no high-level variable, or an op cannot be re-inserted.
    pub fn move_respecting_cover(&mut self, op: OpId, last_op: OpId) -> CoreResult<bool> {
        if op == last_op {
            return Ok(true); // Nothing to move past
        }
        if self.graph.ir.obank[op].is_call() {
            return Ok(false);
        }
        let mut prev_op: Option<OpId> = None;
        if self.graph.ir.obank[op].code() == OpCode::CpuiCast {
            let vn = self.graph.ir.obank[op].input(0).ok_or_else(|| CoreError::low("CAST without input"))?;
            if !self.graph.ir.vbank[vn].is_explicit() {
                // If CAST is part of expression, we need to move the previous op as well
                if !self.graph.ir.vbank[vn].is_written() {
                    return Ok(false);
                }
                let Some(p) = self.graph.ir.vbank[vn].def() else { return Ok(false) };
                if self.graph.ir.obank[p].is_call() {
                    return Ok(false);
                }
                if self.graph.ir.obank.previous_op(op) != Some(p) {
                    return Ok(false); // Previous op must exist and feed into the CAST
                }
                prev_op = Some(p);
            }
        }
        let rootvn = self.out_of(op)?;
        let (type_val, high_list) = self.mark_expression(rootvn)?;
        let mut cur_op = op;
        loop {
            // C++ dereferences a null here when flow ends; flow ending just stops the crossing
            let Some(next_op) = self.graph.ir.obank.next_op(cur_op, &self.graph.blocks) else { break };
            let opc = self.graph.ir.obank[next_op].code();
            if opc != OpCode::CpuiCopy && opc != OpCode::CpuiCast {
                break; // Limit ourselves to only crossing COPY and CAST ops
            }
            if self.graph.ir.obank[next_op].input(0) == Some(rootvn) {
                break; // Data-flow order dependence
            }
            let Some(copyvn) = self.graph.ir.obank[next_op].output() else { break };
            let high = self.require_high(copyvn)?;
            if self.highs[high].is_mark() {
                break; // Direct interference: COPY writes what original op reads
            }
            if type_val != 0 && self.graph.ir.vbank[copyvn].is_addr_tied() {
                break; // Possible indirect interference
            }
            cur_op = next_op;
            if cur_op == last_op {
                break;
            }
        }
        for h in high_list {
            self.set_high_mark(h, false); // Clear marks on expression
        }
        if cur_op == last_op {
            // If we are able to cross everything
            self.op_uninsert(op)?; // Move -op-
            self.op_insert_after(op, last_op)?;
            if let Some(p) = prev_op {
                // If there was a CAST, move both ops
                self.op_uninsert(p)?;
                self.op_insert_after(p, last_op)?;
            }
            return Ok(true);
        }
        Ok(false)
    }
}

/// Trace the boolean value of `op` (or of the condition of a `CBRANCH`) to the set of ops that
/// can be changed to flip it, appending them to `fliplist` (`opFlipInPlaceTest`). Returns 0 if
/// the change normalizes, 1 if it denormalizes or is ambivalent, 2 if a flip in place is not
/// possible. With `allow_op_removal` a `BOOL_NEGATE` may be removed to achieve the flip.
pub fn flip_in_place_test_ir(ir: &IrGraph, op: OpId, fliplist: &mut Vec<OpId>, allow_op_removal: bool) -> i32 {
    let o = &ir.obank[op];
    match o.code() {
        OpCode::CpuiCbranch => {
            let Some(vn) = o.input(1) else { return 2 };
            if ir.vbank[vn].lone_descend() != Some(op) || !ir.vbank[vn].is_written() {
                return 2;
            }
            let Some(def) = ir.vbank[vn].def() else { return 2 };
            let mut subtest1 = flip_in_place_test_ir(ir, def, fliplist, allow_op_removal);
            if subtest1 != 2 && o.is_boolean_flip() {
                subtest1 = 1 - subtest1;
            }
            subtest1
        }
        OpCode::CpuiIntEqual | OpCode::CpuiFloatEqual => {
            fliplist.push(op);
            1
        }
        OpCode::CpuiBoolNegate => {
            if !allow_op_removal {
                return 2;
            }
            fliplist.push(op);
            0
        }
        OpCode::CpuiIntNotequal | OpCode::CpuiFloatNotequal => {
            fliplist.push(op);
            0
        }
        OpCode::CpuiIntSless | OpCode::CpuiIntLess => {
            let first_const = o.input(0).is_some_and(|vn| ir.vbank[vn].is_constant());
            fliplist.push(op);
            if !first_const {
                return 1;
            }
            0
        }
        OpCode::CpuiIntSlessequal | OpCode::CpuiIntLessequal => {
            let second_const = o.input(1).is_some_and(|vn| ir.vbank[vn].is_constant());
            fliplist.push(op);
            if second_const {
                return 1;
            }
            0
        }
        OpCode::CpuiBoolOr | OpCode::CpuiBoolAnd => {
            let mut results = [0; 2];
            for (k, slot) in [0usize, 1].into_iter().enumerate() {
                let Some(vn) = o.input(slot) else { return 2 };
                if ir.vbank[vn].lone_descend() != Some(op) || !ir.vbank[vn].is_written() {
                    return 2;
                }
                let Some(def) = ir.vbank[vn].def() else { return 2 };
                results[k] = flip_in_place_test_ir(ir, def, fliplist, allow_op_removal);
                if results[k] == 2 {
                    return 2;
                }
            }
            fliplist.push(op);
            results[0] // Front of AND/OR must be normalizing
        }
        _ => 2,
    }
}
