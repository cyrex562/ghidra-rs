//! `ActionStackPtrFlow` (with its `StackSolver`) and `ActionExtraPopSetup`: tracking the stack
//! pointer across calls whose effect on it is unknown.

use std::collections::HashMap;

use crate::decompiler::core::action::ActionLeaf;
use crate::decompiler::core::address::{calc_mask, Address};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::fspec::EXTRAPOP_UNKNOWN;
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{op_from_iop_offset, OpId, VarnodeId};
use crate::decompiler::core::space::{SpaceId, SpaceType};
use crate::decompiler::opcodes::op_code::OpCode;

use super::lifecycle::LeafResult;

/// "No solution yet" of the C++ solver.
const UNSOLVED: i32 = 65535;

/// A stack equation: `var1 - var2 = rhs` (`StackEqn`).
#[derive(Clone, Copy)]
struct StackEqn {
    var1: usize,
    var2: usize,
    rhs: i32,
}

/// Solves for stack-pointer changes across unknown sub-functions (`StackSolver`).
struct StackSolver {
    eqs: Vec<StackEqn>,
    guess: Vec<StackEqn>,
    vnlist: Vec<VarnodeId>,
    companion: Vec<i32>,
    soln: Vec<i32>,
}

impl StackSolver {
    /// Propagate the solution of one variable to the variables of the equations it is in.
    fn propagate(&mut self, varnum: usize, val: i32) {
        if self.soln[varnum] != UNSOLVED {
            return; // This variable already specified
        }
        self.soln[varnum] = val;
        let mut workstack = vec![varnum];
        while let Some(v) = workstack.pop() {
            // `eqs` is sorted by var1 (stable), so the equations of `v` are contiguous
            let start = self.eqs.partition_point(|e| e.var1 < v);
            let mut i = start;
            while i < self.eqs.len() && self.eqs[i].var1 == v {
                let var2 = self.eqs[i].var2;
                if self.soln[var2] == UNSOLVED {
                    self.soln[var2] = self.soln[v].wrapping_sub(self.eqs[i].rhs);
                    workstack.push(var2);
                }
                i += 1;
            }
        }
    }

    /// Duplicate each equation, multiplying by -1, and sort by the first variable.
    fn duplicate(&mut self) {
        let size = self.eqs.len();
        for i in 0..size {
            let e = self.eqs[i];
            self.eqs.push(StackEqn { var1: e.var2, var2: e.var1, rhs: e.rhs.wrapping_neg() });
        }
        self.eqs.sort_by_key(|e| e.var1); // stable
    }

    /// Solve the system of equations (`solve`).
    fn solve(&mut self) {
        self.soln = vec![UNSOLVED; self.vnlist.len()];
        self.duplicate();
        self.propagate(0, 0); // We know one variable
        let size = self.guess.len();
        let mut lastcount = size + 2;
        loop {
            let mut count = 0;
            for i in 0..size {
                let (var1, var2, rhs) = (self.guess[i].var1, self.guess[i].var2, self.guess[i].rhs);
                if self.soln[var1] != UNSOLVED && self.soln[var2] == UNSOLVED {
                    self.propagate(var2, self.soln[var1].wrapping_sub(rhs));
                } else if self.soln[var1] == UNSOLVED && self.soln[var2] != UNSOLVED {
                    self.propagate(var1, self.soln[var2].wrapping_add(rhs));
                } else if self.soln[var1] == UNSOLVED && self.soln[var2] == UNSOLVED {
                    count += 1;
                }
            }
            if count == lastcount {
                break;
            }
            lastcount = count;
            if count == 0 {
                break;
            }
        }
    }

    /// Collect references to the stack-pointer as variables, and examine their defining ops to
    /// determine equations and coefficients (`build`).
    fn build(data: &Funcdata, env: &FuncEnvMut<'_, '_>, id: SpaceId, spcbase: usize) -> CoreResult<StackSolver> {
        let sb = *env.arch.spaces().space(id).spacebase(spcbase)?;
        let spacebase = Address::new(sb.space, sb.offset);
        let bank = &data.graph.ir.vbank;
        let from = bank.begin_loc_size(sb.size as i32, &spacebase);
        let to = bank.end_loc_size(sb.size as i32, &spacebase);
        let mut s = StackSolver {
            eqs: Vec::new(),
            guess: Vec::new(),
            vnlist: Vec::new(),
            companion: Vec::new(),
            soln: Vec::new(),
        };
        for vn in bank.loc_iter(from, to) {
            if bank[vn].is_free() {
                break;
            }
            s.vnlist.push(vn);
            s.companion.push(-1);
        }
        if s.vnlist.is_empty() {
            return Ok(s);
        }
        if !bank[s.vnlist[0]].is_input() {
            return Err(CoreError::low("Input value of stackpointer is not used"));
        }
        let index: HashMap<VarnodeId, usize> = s.vnlist.iter().enumerate().map(|(i, &v)| (v, i)).collect();
        let at_base = |v: VarnodeId| bank[v].addr() == spacebase;
        let inp = |op: OpId, slot: usize| -> CoreResult<VarnodeId> {
            data.graph.ir.obank[op].input(slot).ok_or_else(|| CoreError::low("Op with a missing input"))
        };
        for i in 1..s.vnlist.len() {
            let vn = s.vnlist[i];
            let Some(op) = bank[vn].def() else { continue };
            let opc = data.graph.ir.obank[op].code();
            let mut eqn = StackEqn { var1: i, var2: 0, rhs: 0 };
            match opc {
                OpCode::CpuiIntAdd | OpCode::CpuiIntAnd => {
                    let mut othervn = inp(op, 0)?;
                    let mut constvn = inp(op, 1)?;
                    if bank[othervn].is_constant() {
                        std::mem::swap(&mut othervn, &mut constvn);
                    }
                    if !bank[constvn].is_constant() || !at_base(othervn) {
                        continue; // missed variable
                    }
                    let Some(&p) = index.get(&othervn) else { continue };
                    eqn.var2 = p;
                    // INT_AND occurs if a function aligns its stack pointer: treated as a copy
                    eqn.rhs = if opc == OpCode::CpuiIntAdd { bank[constvn].offset() as i32 } else { 0 };
                    s.eqs.push(eqn);
                }
                OpCode::CpuiCopy => {
                    let othervn = inp(op, 0)?;
                    if !at_base(othervn) {
                        continue;
                    }
                    let Some(&p) = index.get(&othervn) else { continue };
                    eqn.var2 = p;
                    s.eqs.push(eqn);
                }
                OpCode::CpuiIndirect => {
                    let othervn = inp(op, 0)?;
                    if !at_base(othervn) {
                        continue;
                    }
                    let Some(&p) = index.get(&othervn) else { continue };
                    eqn.var2 = p;
                    s.companion[i] = p as i32;
                    let iopvn = inp(op, 1)?;
                    if env.arch.spaces().space(bank[iopvn].space()).space_type() == SpaceType::Iop {
                        let iop = op_from_iop_offset(bank[iopvn].offset());
                        if let Some(fc) = data.get_call_specs(iop, env.arch.spaces()).and_then(|id| data.call_spec(id)) {
                            let extrapop = fc.proto().extra_pop();
                            if extrapop != EXTRAPOP_UNKNOWN {
                                // Double check that extrapop is unknown: the deindirect process may have filled it in
                                eqn.rhs = extrapop;
                                s.eqs.push(eqn);
                                continue;
                            }
                        }
                    }
                    eqn.rhs = 4; // Otherwise make a guess
                    s.guess.push(eqn);
                }
                OpCode::CpuiMultiequal => {
                    let n = data.graph.ir.obank[op].num_input();
                    for j in 0..n {
                        let othervn = inp(op, j)?;
                        if !at_base(othervn) {
                            continue;
                        }
                        let Some(&p) = index.get(&othervn) else { continue };
                        s.eqs.push(StackEqn { var1: i, var2: p, rhs: 0 });
                    }
                }
                _ => {}
            }
        }
        Ok(s)
    }
}

/// Analyze change to the stack pointer across sub-function calls (`ActionStackPtrFlow`).
pub struct ActionStackPtrFlow {
    stackspace: Option<SpaceId>,
    analysis_finished: bool,
}

impl ActionStackPtrFlow {
    /// An action for the given stack space (`None`: nothing to analyze).
    pub fn new(stackspace: Option<SpaceId>) -> Self {
        ActionStackPtrFlow { stackspace, analysis_finished: false }
    }

    /// Calculate stack-pointer change across undetermined sub-functions (`analyzeExtraPop`): if
    /// there are sub-functions for which extra pop is not explicit, do full linear analysis.
    fn analyze_extra_pop(data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, stackspace: SpaceId, spcbase: usize) -> CoreResult<()> {
        let myfp = env.arch.eval_called_model().or(env.arch.default_model());
        if let Some(m) = myfp {
            if env.arch.model(m).extra_pop() != EXTRAPOP_UNKNOWN {
                return Ok(());
            }
        }
        let mut solver = match StackSolver::build(data, env, stackspace, spcbase) {
            Ok(s) => s,
            Err(e) => {
                data.warning_header(&format!("Stack frame is not setup normally: {e}"));
                return Ok(());
            }
        };
        if solver.vnlist.is_empty() {
            return Ok(());
        }
        solver.solve();
        let invn = solver.vnlist[0];
        let mut warningprinted = false;
        for i in 1..solver.vnlist.len() {
            let vn = solver.vnlist[i];
            let soln = solver.soln[i];
            if soln == UNSOLVED {
                if !warningprinted {
                    let name = env.arch.spaces().space(stackspace).name().to_string();
                    data.warning_header(&format!("Unable to track spacebase fully for {name}"));
                    warningprinted = true;
                }
                continue;
            }
            let op = data.graph.ir.vbank[vn].def().ok_or_else(|| CoreError::low("Stack variable is not written"))?;
            if data.graph.ir.obank[op].code() == OpCode::CpuiIndirect {
                let iopvn = data.graph.ir.obank[op].input(1).ok_or_else(|| CoreError::low("INDIRECT without iop"))?;
                if env.arch.spaces().space(data.graph.ir.vbank[iopvn].space()).space_type() == SpaceType::Iop {
                    let iop = op_from_iop_offset(data.graph.ir.vbank[iopvn].offset());
                    if let Some(fcid) = data.get_call_specs(iop, env.arch.spaces()) {
                        let comp = solver.companion[i];
                        let soln2 = if comp >= 0 { solver.soln[comp as usize] } else { 0 };
                        if let Some(fc) = data.call_spec_mut(fcid) {
                            fc.set_effective_extra_pop(soln.wrapping_sub(soln2));
                        }
                    }
                }
            }
            let sz = data.graph.ir.vbank[invn].size();
            let konst = data.new_constant(env, sz, (soln as i64 as u64) & calc_mask(sz))?;
            data.op_set_opcode(op, OpCode::CpuiIntAdd);
            data.op_set_all_input(env, op, &[invn, konst])?;
        }
        Ok(())
    }

    /// Is the varnode `vn` the stack-pointer input plus a constant (or zero)? (`isStackRelative`)
    fn is_stack_relative(d: &Funcdata, spcbasein: VarnodeId, vn: VarnodeId) -> Option<u64> {
        if spcbasein == vn {
            return Some(0);
        }
        let v = &d.graph.ir.vbank[vn];
        if !v.is_written() {
            return None;
        }
        let addop = v.def()?;
        let o = &d.graph.ir.obank[addop];
        if o.code() != OpCode::CpuiIntAdd || o.input(0) != Some(spcbasein) {
            return None;
        }
        let constvn = o.input(1)?;
        d.graph.ir.vbank[constvn].is_constant().then(|| d.graph.ir.vbank[constvn].offset())
    }

    /// Convert a LOAD to a COPY of what the matching STORE stored (`adjustLoad`).
    fn adjust_load(d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, loadop: OpId, storeop: OpId) -> CoreResult<bool> {
        let Some(mut vn) = d.graph.ir.obank[storeop].input(2) else { return Ok(false) };
        if d.graph.ir.vbank[vn].is_constant() {
            let (sz, off) = (d.graph.ir.vbank[vn].size(), d.graph.ir.vbank[vn].offset());
            vn = d.new_constant(env, sz, off)?;
        } else if d.graph.ir.vbank[vn].is_free() {
            return Ok(false);
        }
        d.op_remove_input(&env.view(), loadop, 1);
        d.op_set_opcode(loadop, OpCode::CpuiCopy);
        d.op_set_input(env, loadop, vn, 0)?;
        Ok(true)
    }

    /// Link a LOAD to the matching STORE of a constant, using the same stack relative pointer
    /// (`repair`). Returns 1 if the LOAD was changed to a COPY.
    fn repair(
        d: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
        id: SpaceId,
        spcbasein: VarnodeId,
        loadop: OpId,
        constz: u64,
    ) -> CoreResult<i32> {
        let loadout = d.graph.ir.obank[loadop].output().ok_or_else(|| CoreError::low("LOAD without output"))?;
        let loadsize = d.graph.ir.vbank[loadout].size() as u64;
        let mut curblock = d.graph.ir.obank[loadop].parent().ok_or_else(|| CoreError::low("LOAD not in a block"))?;
        let block_ops = |d: &Funcdata, b| -> Vec<OpId> { d.graph.blocks.iter_ops(b, &d.graph.ir.obank).collect() };
        let mut ops = block_ops(d, curblock);
        let mut idx = ops.iter().position(|&o| o == loadop).ok_or_else(|| CoreError::low("LOAD not in its block"))?;
        loop {
            if idx == 0 {
                if d.graph.blocks[curblock].size_in() != 1 {
                    return Ok(0); // Can trace back to next basic block if only one path
                }
                curblock = d.graph.blocks[curblock].in_block(0);
                ops = block_ops(d, curblock);
                idx = ops.len();
                continue;
            }
            idx -= 1;
            let curop = ops[idx];
            let o = &d.graph.ir.obank[curop];
            if o.is_call() {
                return Ok(0); // Don't try to trace aliasing through a call
            }
            if o.code() == OpCode::CpuiStore {
                let (Some(ptrvn), Some(datavn)) = (o.input(1), o.input(2)) else { return Ok(0) };
                let dsz = d.graph.ir.vbank[datavn].size() as u64;
                match Self::is_stack_relative(d, spcbasein, ptrvn) {
                    Some(constnew) => {
                        if constnew == constz && loadsize == dsz {
                            // We found the matching store
                            return Ok(i32::from(Self::adjust_load(d, env, loadop, curop)?));
                        } else if constnew <= constz.wrapping_add(loadsize - 1) && constnew.wrapping_add(dsz - 1) >= constz {
                            return Ok(0);
                        }
                    }
                    None => return Ok(0), // Any other kind of STORE we can't solve aliasing
                }
            } else if let Some(outvn) = o.output() {
                if d.graph.ir.vbank[outvn].space() == id {
                    return Ok(0); // Stack already traced, too late
                }
            }
        }
    }

    /// Find any stack pointer clogs and pass them on to the repair routines (`checkClog`).
    fn check_clog(d: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>, id: SpaceId, spcbase: usize) -> CoreResult<i32> {
        let sb = *env.arch.spaces().space(id).spacebase(spcbase)?;
        let spacebase = Address::new(sb.space, sb.offset);
        let ids: Vec<VarnodeId> = {
            let bank = &d.graph.ir.vbank;
            bank.loc_iter(bank.begin_loc_size(sb.size as i32, &spacebase), bank.end_loc_size(sb.size as i32, &spacebase))
                .collect()
        };
        let mut clogcount = 0;
        let Some((&spcbasein, rest)) = ids.split_first() else { return Ok(0) };
        if !d.graph.ir.vbank[spcbasein].is_input() {
            return Ok(0);
        }
        for &outvn in rest {
            if d.graph.ir.vbank.get(outvn).is_none() || !d.graph.ir.vbank[outvn].is_written() {
                continue;
            }
            let Some(addop) = d.graph.ir.vbank[outvn].def() else { continue };
            if d.graph.ir.obank[addop].code() != OpCode::CpuiIntAdd {
                continue;
            }
            let (Some(mut x), Some(mut y)) = (d.graph.ir.obank[addop].input(0), d.graph.ir.obank[addop].input(1)) else {
                continue;
            };
            if !d.graph.ir.vbank[y].is_written() {
                continue; // y must not be a constant
            }
            if Self::is_stack_relative(d, spcbasein, x).is_none() {
                std::mem::swap(&mut x, &mut y); // If x is not stack relative swap x and y
                if Self::is_stack_relative(d, spcbasein, x).is_none() {
                    continue;
                }
            }
            let Some(mut loadop) = d.graph.ir.vbank[y].def() else { continue };
            if d.graph.ir.obank[loadop].code() == OpCode::CpuiIntMult {
                // If we multiply, it must be by -1
                let Some(constvn) = d.graph.ir.obank[loadop].input(1) else { continue };
                let cv = &d.graph.ir.vbank[constvn];
                if !cv.is_constant() || cv.offset() != calc_mask(cv.size()) {
                    continue;
                }
                let Some(y2) = d.graph.ir.obank[loadop].input(0) else { continue };
                if !d.graph.ir.vbank[y2].is_written() {
                    continue;
                }
                let Some(l2) = d.graph.ir.vbank[y2].def() else { continue };
                loadop = l2;
            }
            if d.graph.ir.obank[loadop].code() != OpCode::CpuiLoad {
                continue;
            }
            let Some(ptrvn) = d.graph.ir.obank[loadop].input(1) else { continue };
            let Some(constz) = Self::is_stack_relative(d, spcbasein, ptrvn) else { continue };
            clogcount += Self::repair(d, env, id, spcbasein, loadop, constz)?;
        }
        Ok(clogcount)
    }
}

impl ActionLeaf for ActionStackPtrFlow {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        if self.analysis_finished {
            return Ok(0);
        }
        let Some(stackspace) = self.stackspace else {
            self.analysis_finished = true; // No stack to do analysis on
            return Ok(0);
        };
        let numchange = Self::check_clog(data, env, stackspace, 0)?;
        let mut count = 0;
        if numchange > 0 {
            count += 1;
        }
        if numchange == 0 {
            Self::analyze_extra_pop(data, env, stackspace, 0)?;
            self.analysis_finished = true;
        }
        Ok(count)
    }

    fn reset(&mut self, _data: &mut Funcdata, _env: &mut FuncEnvMut<'_, '_>) -> Result<(), CoreError> {
        self.analysis_finished = false;
        Ok(())
    }
}

/// Create the ops that model the extra stack-pointer change of each call (`ActionExtraPopSetup`).
pub struct ActionExtraPopSetup {
    stackspace: Option<SpaceId>,
}

impl ActionExtraPopSetup {
    /// An action for the given stack space.
    pub fn new(stackspace: Option<SpaceId>) -> Self {
        ActionExtraPopSetup { stackspace }
    }
}

impl ActionLeaf for ActionExtraPopSetup {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let Some(stackspace) = self.stackspace else { return Ok(0) }; // No stack to speak of
        let point = *env.arch.spaces().space(stackspace).spacebase(0)?;
        let sb_addr = Address::new(point.space, point.offset);
        let sb_size = point.size as i32;
        let calls: Vec<_> = data.call_spec_ids().to_vec();
        for fcid in calls {
            let Some(fc) = data.call_spec(fcid) else { continue };
            let extrapop = fc.proto().extra_pop();
            let callop = fc.op();
            if extrapop == 0 {
                continue; // Stack pointer is undisturbed
            }
            let pc = data.graph.ir.obank[callop].addr();
            let op = data.new_op(2, pc);
            data.new_varnode_out(env, sb_size, &sb_addr, op)?;
            let vin = data.new_varnode(env, sb_size, &sb_addr, None)?;
            data.op_set_input(env, op, vin, 0)?;
            if extrapop != EXTRAPOP_UNKNOWN {
                // We know exactly how stack pointer is changed
                if let Some(fc) = data.call_spec_mut(fcid) {
                    fc.set_effective_extra_pop(extrapop);
                }
                data.op_set_opcode(op, OpCode::CpuiIntAdd);
                let k = data.new_constant(env, sb_size, extrapop as i64 as u64 & calc_mask(sb_size))?;
                data.op_set_input(env, op, k, 1)?;
                data.op_insert_after(op, callop)?;
            } else {
                // We don't know exactly, so we create INDIRECT
                data.op_set_opcode(op, OpCode::CpuiIndirect);
                let iop = data.new_varnode_iop(env, callop)?;
                data.op_set_input(env, op, iop, 1)?;
                data.op_insert_before(op, callop)?;
            }
        }
        Ok(0)
    }
}
