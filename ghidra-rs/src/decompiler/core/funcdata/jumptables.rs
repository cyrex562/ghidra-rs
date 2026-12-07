//! The jump tables of a function (`jumpvec` and the jump-table routines of `funcdata.hh`,
//! `funcdata.cc`, `funcdata_block.cc`).
//!
//! The tables are `Vec<Option<JumpTable>>`: a table is taken out of its slot while a method
//! that edits both the table and the function runs ([`Funcdata::with_jump_table`]); see
//! `docs/decompiler-shapes.md`, D24a.

use std::collections::HashMap;

use crate::decompiler::core::action::{Action, ActionControl, ActionError};
use crate::decompiler::core::address::Address;
use crate::decompiler::core::space_manager::RegisterLookup;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::flow::{FlowFunctions, FlowInfo};
use crate::decompiler::core::ir::{block_flags as bf, OpId, SwitchJump};
use crate::decompiler::core::jumptable::{JumpError, JumpTable, RecoveryMode};
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::core::userop::UserOpType;
use crate::decompiler::opcodes::op_code::OpCode;
use crate::program::model::pcode::decoder::Decoder;
use crate::program::model::pcode::encoder::Encoder;
use crate::program::model::pcode::ids::ELEM_JUMPTABLELIST;

use super::{func_flags as ff, FuncEnv, FuncEnvMut, Funcdata};

/// The result of [`Funcdata::recover_jump_table`]: the recovered table, if any, and the success
/// or failure code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JumpRecovery {
    /// The index of the recovered table in the function's list.
    pub table: Option<usize>,
    /// The mode of success or the kind of failure.
    pub mode: RecoveryMode,
}

/// What [`Funcdata::recover_quick`] found.
enum Quick {
    /// The answer, with no analysis.
    Decided(JumpRecovery),
    /// Analysis is needed; the index of the existing table (an override or an incomplete one)
    /// to recover into, or `None` for a new table.
    Stage(Option<usize>),
}

/// What [`Funcdata::stage_prepare`] found.
enum Staged {
    /// Recovery ended early with this mode.
    Done(RecoveryMode),
    /// The `BRANCHIND` of the partial clone, ready for the table to recover on it.
    Ready(OpId),
}

impl Funcdata {
    // ---- the list ----------------------------------------------------------------------------

    /// The number of jump tables of this function (`numJumpTables`). A table that is out of its
    /// slot (see [`with_jump_table`](Self::with_jump_table)) is still counted.
    pub fn num_jump_tables(&self) -> usize {
        self.jumpvec.len()
    }

    /// The `i`-th jump table (`getJumpTable`); `None` for an unknown index or while the table is
    /// out of its slot.
    pub fn jump_table(&self, i: usize) -> Option<&JumpTable> {
        self.jumpvec.get(i).and_then(Option::as_ref)
    }

    /// The `i`-th jump table, mutable.
    pub fn jump_table_mut(&mut self, i: usize) -> Option<&mut JumpTable> {
        self.jumpvec.get_mut(i).and_then(Option::as_mut)
    }

    /// All the jump tables present, in list order.
    pub fn jump_tables(&self) -> impl Iterator<Item = &JumpTable> + '_ {
        self.jumpvec.iter().filter_map(Option::as_ref)
    }

    /// Add a table to the list (`jumpvec.push_back`); returns its index.
    pub(crate) fn push_jump_table(&mut self, jt: JumpTable) -> usize {
        self.jumpvec.push(Some(jt));
        self.jumpvec.len() - 1
    }

    /// Run `f` on table `i` and this function together: the table is taken out of its slot for
    /// the call and put back after it, even if `f` fails. This is how code that edits both (a
    /// model folding in its guards, `recoverLabels`, ...) gets the aliasing C++ has through the
    /// `JumpTable *`. `None` if there is no table `i` (or it is already out).
    pub fn with_jump_table<R>(&mut self, i: usize, f: impl FnOnce(&mut Funcdata, &mut JumpTable) -> R) -> Option<R> {
        let mut jt = self.jumpvec.get_mut(i)?.take()?;
        let res = f(self, &mut jt);
        if let Some(slot) = self.jumpvec.get_mut(i) {
            *slot = Some(jt);
        }
        Some(res)
    }

    /// The index of the jump table with the same address as the `BRANCHIND` `op`
    /// (`findJumpTable`).
    pub fn find_jump_table_index(&self, op: OpId) -> Option<usize> {
        let addr = self.graph.ir.obank[op].addr();
        self.jumpvec.iter().position(|jt| jt.as_ref().is_some_and(|jt| *jt.op_address() == addr))
    }

    /// The jump table with the same address as the `BRANCHIND` `op` (`findJumpTable`).
    pub fn find_jump_table(&self, op: OpId) -> Option<&JumpTable> {
        self.find_jump_table_index(op).and_then(|i| self.jump_table(i))
    }

    /// Link the jump table with the matching address to the given `BRANCHIND` (`linkJumpTable`).
    pub fn link_jump_table(&mut self, op: OpId) -> Option<usize> {
        let idx = self.find_jump_table_index(op)?;
        let graph = &self.graph;
        if let Some(jt) = self.jumpvec[idx].as_mut() {
            jt.set_indirect_op(graph, op);
        }
        Some(idx)
    }

    /// Install a new jump table for the `BRANCHIND` at `addr` (`installJumpTable`). Suitable for
    /// installing an override; must be called before flow has been traced.
    ///
    /// # Errors
    /// Flow was already traced, or a table exists at the address.
    pub fn install_jump_table(&mut self, addr: Address) -> CoreResult<usize> {
        if self.is_proc_started() {
            return Err(CoreError::low("Cannot install jumptable if flow is already traced"));
        }
        if self.jumpvec.iter().flatten().any(|jt| *jt.op_address() == addr) {
            return Err(CoreError::low("Trying to install over existing jumptable"));
        }
        Ok(self.push_jump_table(JumpTable::new(addr)))
    }

    /// Remove the table `i`, and unmark its `BRANCHIND`'s block as a *switch* point
    /// (`removeJumpTable`).
    pub fn remove_jump_table(&mut self, i: usize) {
        if i >= self.jumpvec.len() {
            return;
        }
        let jt = self.jumpvec.remove(i);
        if let Some(op) = jt.and_then(|jt| jt.indirect_op()) {
            if let Some(bl) = self.graph.ir.obank[op].parent() {
                self.graph.blocks[bl].clear_flag(bf::SWITCH_OUT);
            }
        }
    }

    /// Clear all jump-table information except overrides, whose derived data is cleared
    /// (`clearJumpTables`).
    pub fn clear_jump_tables(&mut self) {
        let mut remain: Vec<Option<JumpTable>> = Vec::new();
        for jt in std::mem::take(&mut self.jumpvec) {
            match jt {
                Some(mut jt) if jt.is_override() => {
                    jt.clear(); // Clear out any derived data
                    remain.push(Some(jt)); // Keep the override itself
                }
                _ => {}
            }
        }
        self.jumpvec = remain;
    }

    /// Drop the tables whose `BRANCHIND` has been eliminated as dead code (the check at the end
    /// of `structureReset`).
    pub(super) fn drop_dead_jump_tables(&mut self) {
        let mut alive: Vec<Option<JumpTable>> = Vec::new();
        let mut dead = false;
        for jt in std::mem::take(&mut self.jumpvec) {
            let is_dead = jt
                .as_ref()
                .and_then(JumpTable::indirect_op)
                .is_some_and(|op| self.graph.ir.obank[op].is_dead());
            if is_dead {
                dead = true;
            } else {
                alive.push(jt);
            }
        }
        self.jumpvec = alive;
        if dead {
            self.warning_header("Recovered jumptable eliminated as dead code");
        }
    }

    /// Mark the default out-edge of every switch block that has one (`installSwitchDefaults`).
    pub fn install_switch_defaults(&mut self) {
        let marks: Vec<(crate::decompiler::core::ir::BlockId, usize)> = self
            .jump_tables()
            .filter_map(|jt| {
                let ind = jt.indirect_op()?;
                let bl = self.graph.ir.obank[ind].parent()?;
                Some((bl, jt.default_block()?))
            })
            .collect();
        for (bl, pos) in marks {
            self.graph.blocks.set_default_switch(bl, pos);
        }
    }

    /// What the structured switch blocks read of the jump tables, keyed by the `BRANCHIND`: the
    /// map `CollapseStructure::with_jump_tables` takes (the lookup of `FlowBlock::getJumptable`).
    ///
    /// # Errors
    /// A linked table's blocks are inconsistent.
    pub fn switch_jumps(&self) -> CoreResult<HashMap<OpId, SwitchJump>> {
        let mut res = HashMap::new();
        for jt in self.jump_tables() {
            if let Some(op) = jt.indirect_op() {
                res.insert(op, jt.to_switch_jump(&self.graph)?);
            }
        }
        Ok(res)
    }

    /// Convert the addresses of every table to the basic-block indices they target, and
    /// calculate each default branch (`switchOverJumpTables`). `flow` maps addresses to the ops
    /// generated for them.
    ///
    /// # Errors
    /// A table address has no op or is not linked to the switch block.
    pub fn switch_over_jump_tables(&mut self, env: &FuncEnv<'_, '_>, flow: &FlowInfo) -> CoreResult<()> {
        for i in 0..self.jumpvec.len() {
            let Some(mut jt) = self.jumpvec[i].take() else { continue };
            let res = jt.switch_over(&self.graph, |a| flow.target_in(&self.graph.ir.obank, env.arch.spaces(), a));
            self.jumpvec[i] = Some(jt);
            res?;
        }
        Ok(())
    }

    // ---- recovery ------------------------------------------------------------------------------

    /// Backtrack from the `BRANCHIND`, looking for ops that might affect the destination. If a
    /// `CALLOTHER` that is not injected/in-lined in some way is on the flow path of the
    /// destination, the jump-table analysis will fail, and the failure mode is returned
    /// (`earlyJumpTableFail`).
    pub fn early_jump_table_fail(&self, env: &FuncEnv<'_, '_>, op: OpId) -> RecoveryMode {
        use crate::decompiler::core::ir::pcode_op_flags as of;
        let ir = &self.graph.ir;
        let Some(mut vn) = ir.obank[op].input(0) else { return RecoveryMode::Success };
        let mut count_max = 8;
        let mut cur = op;
        while let Some(prev) = ir.obank.chain_prev(cur, crate::decompiler::core::ir::Chain::Insert) {
            if ir.vbank[vn].size() == 1 {
                return RecoveryMode::Success;
            }
            count_max -= 1;
            if count_max < 0 {
                return RecoveryMode::Success; // Don't iterate too many times
            }
            cur = prev;
            let o = &ir.obank[cur];
            let outhit = o.output().is_some_and(|out| ir.vbank[vn].intersects(&ir.vbank[out], env.arch.spaces()));
            let eval = o.eval_type();
            if eval & of::SPECIAL != 0 {
                if o.is_call() {
                    if o.code() == OpCode::CpuiCallother {
                        let id = o.input(0).map_or(0, |v| ir.vbank[v].offset() as u32);
                        let user_op_type = env.arch.userops().op(id).map(|u| u.op_type());
                        match user_op_type {
                            Some(UserOpType::Injected | UserOpType::JumpAssist | UserOpType::Segment) => {
                                return RecoveryMode::Success; // Don't try to back track through injection
                            }
                            _ => {}
                        }
                        if outhit {
                            return RecoveryMode::FailCallother; // Address formed via uninjected CALLOTHER, analysis will fail
                        }
                        // Assume CALLOTHER will not interfere with address and continue backtracking
                    } else {
                        // CALL or CALLIND - Output has not been established yet
                        return RecoveryMode::Success; // Don't try to back track through CALL
                    }
                } else if o.is_branch() {
                    return RecoveryMode::Success; // Don't try to back track further
                } else {
                    if o.code() == OpCode::CpuiStore {
                        return RecoveryMode::Success; // Don't try to back track through STORE
                    }
                    if outhit {
                        return RecoveryMode::Success; // Some special op (CPOOLREF, NEW, etc) generates the address, don't assume failure
                    }
                    // Assume special will not interfere with address and continue backtracking
                }
            } else if eval & of::UNARY != 0 {
                if outhit {
                    let Some(invn) = o.input(0) else { return RecoveryMode::Success };
                    if ir.vbank[invn].size() != ir.vbank[vn].size() {
                        return RecoveryMode::Success;
                    }
                    vn = invn; // Treat input as address
                }
                // Continue backtracking
            } else if eval & of::BINARY != 0 {
                if outhit {
                    let opc = o.code();
                    if opc != OpCode::CpuiIntAdd && opc != OpCode::CpuiIntSub && opc != OpCode::CpuiIntXor {
                        return RecoveryMode::Success;
                    }
                    if !o.input(1).is_some_and(|c| ir.vbank[c].is_constant()) {
                        return RecoveryMode::Success; // Don't back-track thru binary op, don't assume failure
                    }
                    let Some(invn) = o.input(0) else { return RecoveryMode::Success };
                    if ir.vbank[invn].size() != ir.vbank[vn].size() {
                        return RecoveryMode::Success;
                    }
                    vn = invn; // Treat input as address
                }
                // Continue backtracking
            } else if outhit {
                return RecoveryMode::Success;
            }
        }
        RecoveryMode::Success
    }

    /// The first half of `stageJumpTable`: make the truncated clone `partial` of this function
    /// from the existing `flow` and simplify it with the `jumptable` action `root`, then find the
    /// `BRANCHIND` `op` in the clone. Needs this function whole, since the clone copies its jump
    /// tables.
    #[allow(clippy::too_many_arguments)]
    fn stage_prepare(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        funcs: &dyn FlowFunctions,
        root: &mut Action,
        partial: &mut Funcdata,
        op: OpId,
        flow: &FlowInfo,
    ) -> CoreResult<Staged> {
        let op_addr = self.graph.ir.obank[op].addr();
        if !partial.is_jumptable_recovery_on() {
            // Do full analysis on the table if we haven't before
            partial.flags |= ff::JUMPTABLERECOVERY_ON; // Mark that this Funcdata object is dedicated to jumptable recovery
            partial.truncated_flow(env, funcs, self, flow)?;
            let mut ctl = ActionControl::new();
            let run = match root.reset(partial, env) {
                Ok(()) => root.perform(partial, env, &mut ctl).map(|_| ()),
                Err(e) => Err(ActionError::Core(e)),
            };
            match run {
                Ok(()) => {}
                Err(ActionError::Core(e)) => {
                    self.warning(&e.to_string(), op_addr);
                    return Ok(Staged::Done(RecoveryMode::FailNormal));
                }
                Err(e) => return Err(CoreError::low(e.to_string())),
            }
        }
        let seq = self.graph.ir.obank[op].seq_num();
        let partop = partial.find_op(seq);
        let partop = match partop {
            Some(p)
                if partial.graph.ir.obank[p].code() == OpCode::CpuiBranchind
                    && partial.graph.ir.obank[p].addr() == op_addr =>
            {
                p
            }
            _ => return Err(CoreError::low("Error recovering jumptable: Bad partial clone")),
        };
        if partial.graph.ir.obank[partop].is_dead() {
            // The indirect op we were trying to recover was eliminated as dead code (unreachable)
            return Ok(Staged::Done(RecoveryMode::Success));
        }
        // Test if the branch target is copied from the return address
        if let Some(vn) = partial.graph.ir.obank[partop].input(0) {
            if partial.test_for_return_address(&env.view(), vn) {
                return Ok(Staged::Done(RecoveryMode::FailReturn)); // Return special failure code. Switch would not recover anyway.
            }
        }
        Ok(Staged::Ready(partop))
    }

    /// The second half of `stageJumpTable`: recover the addresses of `jt` on the clone `partial`,
    /// whose `BRANCHIND` is `partop`.
    fn stage_recover(
        &mut self,
        env: &FuncEnv<'_, '_>,
        partial: &mut Funcdata,
        jt: &mut JumpTable,
        op: OpId,
        partop: OpId,
        flow: &FlowInfo,
    ) -> RecoveryMode {
        let op_addr = self.graph.ir.obank[op].addr();
        jt.set_load_collect(flow.does_jump_record());
        jt.set_indirect_op(&partial.graph, partop);
        let res = if jt.is_partial() {
            jt.recover_multistage(partial, env);
            Ok(())
        } else {
            jt.recover_addresses(partial, env) // Analyze partial to recover jumptable addresses
        };
        match res {
            Ok(()) => RecoveryMode::Success,
            Err(JumpError::Thunk(_)) => RecoveryMode::FailThunk, // Thrown by recoverAddresses
            Err(JumpError::Low(e)) => {
                self.warning(&e.to_string(), op_addr);
                RecoveryMode::FailNormal
            }
        }
    }

    /// The part of `recoverJumpTable` that needs no partial function: link an existing table and
    /// return it if it is complete, give up if recovery is switched off or `earlyJumpTableFail`
    /// says the analysis cannot succeed, else say what has to be staged.
    fn recover_quick(&mut self, env: &FuncEnv<'_, '_>, op: OpId) -> Quick {
        if let Some(idx) = self.link_jump_table(op) {
            if let Some(jt) = self.jump_table(idx) {
                if !jt.is_override() && !jt.is_partial() && jt.num_entries() != 0 {
                    // Previously calculated jumptable (NOT an override and NOT incomplete)
                    return Quick::Decided(JumpRecovery { table: Some(idx), mode: RecoveryMode::Success });
                }
            }
            return Quick::Stage(Some(idx));
        }
        if self.flags & ff::JUMPTABLERECOVERY_DONT != 0 {
            return Quick::Decided(JumpRecovery { table: None, mode: RecoveryMode::Success }); // Explicitly told not to recover jumptables
        }
        let mode = self.early_jump_table_fail(env, op);
        if mode != RecoveryMode::Success {
            return Quick::Decided(JumpRecovery { table: None, mode });
        }
        Quick::Stage(None)
    }

    /// [`recover_jump_table`](Self::recover_jump_table) when there is no `jumptable` action to
    /// analyze with: a complete table that exists is returned, anything that would need analysis
    /// answers "no table, success", as C++ does with recovery switched off.
    ///
    /// # Errors
    /// None at present; the result type matches `recover_jump_table`.
    pub fn recover_jump_table_existing(&mut self, env: &FuncEnv<'_, '_>, op: OpId) -> CoreResult<JumpRecovery> {
        Ok(match self.recover_quick(env, op) {
            Quick::Decided(r) => r,
            Quick::Stage(_) => JumpRecovery { table: None, mode: RecoveryMode::Success },
        })
    }

    /// Recover the control-flow destinations of the `BRANCHIND` `op` using the existing flow
    /// information (`recoverJumpTable`).
    ///
    /// If a complete jump table already exists for the `BRANCHIND` it is returned at once.
    /// Otherwise the partial function `partial` is made from the flow, simplified with the
    /// `jumptable` action `root`, and the destinations are recovered from its data-flow; on
    /// success the table is added to this function. `partial` caches the analysis across the
    /// `BRANCHIND`s of one batch. The result is the table (its index) and the mode of success or
    /// failure.
    ///
    /// # Errors
    /// The partial clone cannot be made or does not contain the op (failures that C++ lets
    /// escape as `LowlevelError`); failures of the simplification or of the recovery itself are
    /// failure modes.
    pub fn recover_jump_table(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        funcs: &dyn FlowFunctions,
        root: &mut Action,
        partial: &mut Funcdata,
        op: OpId,
        flow: &FlowInfo,
    ) -> CoreResult<JumpRecovery> {
        let recovery = self.recover_jump_table_staged(env, funcs, root, partial, op, flow);
        self.absorb_warnings_of(partial);
        recovery
    }

    /// The warnings the partial clone `partial` issued while it recovered a table (`JumpTable::
    /// sanityCheck`'s "Sanity check requires truncation of jumptable", a failed emulation, ...)
    /// belong to this function. In C++ `Funcdata::warning` writes the comment into the
    /// architecture's comment database under the function's entry address, which the clone
    /// shares; each `Funcdata` here keeps its own, so they are moved over (the clone's text
    /// already carries the `WARNING (jumptable): ` prefix its recovery flag selects).
    pub(super) fn absorb_warnings_of(&mut self, partial: &mut Funcdata) {
        for w in partial.take_warnings() {
            if !self.warnings.contains(&w) {
                self.warnings.push(w); // addCommentNoDuplicate
            }
        }
    }

    fn recover_jump_table_staged(
        &mut self,
        env: &mut FuncEnvMut<'_, '_>,
        funcs: &dyn FlowFunctions,
        root: &mut Action,
        partial: &mut Funcdata,
        op: OpId,
        flow: &FlowInfo,
    ) -> CoreResult<JumpRecovery> {
        let existing = match self.recover_quick(&env.view(), op) {
            Quick::Decided(r) => return Ok(r),
            Quick::Stage(existing) => existing,
        };
        if let Some(idx) = existing {
            // Recover an empty jumptable or one based on override information
            if let Some(jt) = self.jumpvec[idx].as_mut() {
                jt.increment_recovery_count();
            }
            let mode = match self.stage_prepare(env, funcs, root, partial, op, flow)? {
                Staged::Done(m) => m,
                Staged::Ready(partop) => {
                    let mut jt = self.jumpvec[idx].take().ok_or_else(|| CoreError::low("Jump table is out of its slot"))?;
                    let m = self.stage_recover(&env.view(), partial, &mut jt, op, partop, flow);
                    self.jumpvec[idx] = Some(jt);
                    m
                }
            };
            if mode != RecoveryMode::Success {
                return Ok(JumpRecovery { table: None, mode });
            }
            let graph = &self.graph;
            if let Some(jt) = self.jumpvec[idx].as_mut() {
                jt.set_indirect_op(graph, op); // Relink table back to original op
            }
            return Ok(JumpRecovery { table: Some(idx), mode });
        }

        let mut trialjt = JumpTable::new(Address::default());
        trialjt.increment_recovery_count();
        let mode = match self.stage_prepare(env, funcs, root, partial, op, flow)? {
            Staged::Done(m) => m,
            Staged::Ready(partop) => self.stage_recover(&env.view(), partial, &mut trialjt, op, partop, flow),
        };
        if mode != RecoveryMode::Success {
            return Ok(JumpRecovery { table: None, mode });
        }
        let mut jt = trialjt.partial_clone(); // Make the jumptable permanent
        jt.set_indirect_op(&self.graph, op); // Relink table back to original op
        let idx = self.push_jump_table(jt);
        Ok(JumpRecovery { table: Some(idx), mode })
    }

    // ---- marshaling ---------------------------------------------------------------------------

    /// Encode a `<jumptablelist>` with a `<jumptable>` child for each jump table; nothing if
    /// there are none (`encodeJumpTable`).
    ///
    /// # Errors
    /// A table is not recovered, or the encoder fails.
    pub fn encode_jump_table(&self, encoder: &mut dyn Encoder, spaces: &AddrSpaceManager) -> CoreResult<()> {
        if self.jumpvec.is_empty() {
            return Ok(());
        }
        encoder.open_element(ELEM_JUMPTABLELIST)?;
        for jt in self.jump_tables() {
            jt.encode(encoder, spaces)?;
        }
        encoder.close_element(ELEM_JUMPTABLELIST)?;
        Ok(())
    }

    /// Parse a `<jumptablelist>` element and build a jump table for each `<jumptable>` child
    /// (`decodeJumpTable`).
    ///
    /// # Errors
    /// A malformed element.
    pub fn decode_jump_table(
        &mut self,
        decoder: &dyn Decoder,
        spaces: &mut AddrSpaceManager,
        regs: &dyn RegisterLookup,
    ) -> CoreResult<()> {
        let elem = decoder.open_element_with_id(ELEM_JUMPTABLELIST)?;
        while decoder.peek_element()? != 0 {
            let mut jt = JumpTable::new(Address::default());
            jt.decode(decoder, spaces, regs)?;
            self.push_jump_table(jt);
        }
        decoder.close_element(elem)?;
        Ok(())
    }
}
