//! A jump-table model assisted by pseudo-op directives in the code (`JumpAssisted`).
//!
//! This model looks for a special *jumpassist* pseudo-op near the branch site, which refers to
//! p-code models describing how to parse a jump table for case labels and addresses. It views the
//! switch table calculation as a two-stage process:
//!   - `case2index`: convert the switch variable to an index into a table,
//!   - `index2address`: convert the index to an address.
//!
//! The pseudo-op holds the table address and size (number of indices), exemplar p-code for
//! inverting the `case2index` part of the calculation and exemplar p-code for calculating
//! `index2address`.

use crate::decompiler::core::address::Address;
use crate::decompiler::core::funcdata::{FuncEnv, FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{OpId, VarnodeId};
use crate::decompiler::core::userop::JumpAssistOp;
use crate::decompiler::opcodes::op_code::OpCode;

use super::error::{JumpError, JumpResult};
use super::model::JumpModel;
use super::table::JumpTable;
use super::values::NO_LABEL;

/// The jump-assist model (`JumpAssisted`).
#[derive(Clone, Debug, Default)]
pub struct JumpAssisted {
    /// The *jumpassist* op.
    assist_op: Option<OpId>,
    /// The *jumpassist* p-code models (a copy of the user-op's record) and the op's name.
    userop: Option<(JumpAssistOp, String)>,
    /// Total number of indices in the table (not including the default address).
    size_indices: i32,
    /// The switch variable.
    switchvn: Option<VarnodeId>,
}

impl JumpAssisted {
    /// A fresh model (`JumpAssisted(jt)`).
    pub fn new() -> JumpAssisted {
        JumpAssisted::default()
    }

    /// The number of entries in the address table, the default included (`getTableSize`).
    pub fn table_size(&self) -> usize {
        (self.size_indices + 1).max(0) as usize
    }

    fn userop(&self) -> JumpResult<&(JumpAssistOp, String)> {
        self.userop.as_ref().ok_or_else(|| JumpError::low("Jump assist model has not been recovered"))
    }

    /// The values the jump-assist script `id` runs on: the constant inputs after the user-op id
    /// of the assist op.
    fn script_inputs(fd: &Funcdata, assist_op: OpId, name: &str, what: &str, size_input: usize) -> JumpResult<Vec<u64>> {
        let ir = &fd.graph.ir;
        let num_inputs = ir.obank[assist_op].num_input() - 1; // How many remaining varnodes after the useropid
        if size_input != num_inputs {
            return Err(JumpError::low(format!("{name}: <{what}> has wrong number of parameters")));
        }
        let mut inputs = Vec::with_capacity(num_inputs);
        for i in 0..num_inputs {
            let vn = ir.obank[assist_op]
                .input(i + 1)
                .ok_or_else(|| JumpError::low("Jump assist op has a cleared input"))?;
            inputs.push(ir.vbank[vn].offset());
        }
        Ok(inputs)
    }

    fn script_size_input(env: &FuncEnv<'_, '_>, id: i32) -> JumpResult<usize> {
        env.arch
            .inject_library()
            .payload(id)
            .map(|p| p.size_input())
            .ok_or_else(|| JumpError::low(format!("Bad injection id: {id}")))
    }

    fn evaluate(env: &FuncEnv<'_, '_>, id: i32, inputs: &[u64]) -> JumpResult<u64> {
        Ok(env.arch.inject_library().evaluate(id, inputs, &env.arch.executable_env())?)
    }

    /// Look for the special *jumpassist* pseudo-op and recover the size of the table
    /// (`recoverModel`).
    pub(super) fn recover_model(
        &mut self,
        fd: &Funcdata,
        env: &FuncEnv<'_, '_>,
        indop: OpId,
        previous: Option<&JumpModel>,
        maxtablesize: u64,
    ) -> JumpResult<bool> {
        let ir = &fd.graph.ir;
        // Look for the special "jumpassist" pseudo-op
        let Some(addr_vn) = ir.obank[indop].input(0) else { return Ok(false) };
        if !ir.vbank[addr_vn].is_written() {
            return Ok(false);
        }
        let Some(assist_op) = ir.vbank[addr_vn].def() else { return Ok(false) };
        self.assist_op = Some(assist_op);
        let a = &ir.obank[assist_op];
        if a.code() != OpCode::CpuiCallother {
            return Ok(false);
        }
        if a.num_input() < 3 {
            return Ok(false);
        }
        let Some(idvn) = a.input(0) else { return Ok(false) };
        let index = ir.vbank[idvn].offset() as u32;
        let Some(tmp_op) = env.arch.userops().op(index) else { return Ok(false) };
        let Some(jop) = tmp_op.as_jump_assist() else { return Ok(false) };
        let (jop, name) = (*jop, tmp_op.name().to_string());
        self.userop = Some((jop, name.clone()));

        self.switchvn = a.input(1); // The switch variable
        for i in 2..a.num_input() {
            match a.input(i) {
                Some(v) if ir.vbank[v].is_constant() => {}
                _ => return Ok(false), // All remaining params must be constant
            }
        }
        match jop.calc_size() {
            None => {
                // If no size script, the first param after the switch var is the size
                let Some(v) = a.input(2) else { return Ok(false) };
                self.size_indices = ir.vbank[v].offset() as i32;
            }
            Some(id) => {
                let size_input = JumpAssisted::script_size_input(env, id)?;
                let inputs = JumpAssisted::script_inputs(fd, assist_op, &name, "size_pcode", size_input)?;
                self.size_indices = JumpAssisted::evaluate(env, id, &inputs)? as i32;
            }
        }
        // the table size has 1 added to it for the default case
        if previous.is_some_and(|p| (p.table_size() as u32).wrapping_sub(1) != self.size_indices as u32) {
            return Ok(false); // Not matching the size we saw previously
        }
        if u64::from(self.size_indices as u32) > maxtablesize {
            return Ok(false);
        }
        Ok(true)
    }

    /// Construct the address table by running the *index2addr* script over every index, and
    /// the default address last (`buildAddresses`).
    pub(super) fn build_addresses(
        &self,
        fd: &Funcdata,
        env: &FuncEnv<'_, '_>,
        indop: OpId,
        addresstable: &mut Vec<Address>,
    ) -> JumpResult<()> {
        let (jop, name) = self.userop()?;
        if jop.index2addr() < 0 {
            return Err(JumpError::low("Final index2addr calculation outside of jumpassist"));
        }
        let assist_op = self.assist_op.ok_or_else(|| JumpError::low("Jump assist op not recovered"))?;
        addresstable.clear();
        let spc = fd.graph.ir.obank[indop].addr().space;
        let size_input = JumpAssisted::script_size_input(env, jop.index2addr())?;
        let mut inputs = JumpAssisted::script_inputs(fd, assist_op, name, "addr_pcode", size_input)?;
        let bit = env.arch.funcptr_align();
        let mut mask = !0u64;
        if bit != 0 {
            mask = (mask >> bit).wrapping_shl(bit as u32);
        }
        for index in 0..self.size_indices {
            inputs[0] = index as u64;
            let mut output = JumpAssisted::evaluate(env, jop.index2addr(), &inputs)?;
            output &= mask;
            addresstable.push(Address::new(spc, output));
        }
        let default_size = JumpAssisted::script_size_input(env, jop.default_addr())?;
        if default_size != inputs.len() {
            return Err(JumpError::low(format!("{name}: <default_pcode> has wrong number of parameters")));
        }
        inputs[0] = 0;
        let default_address = JumpAssisted::evaluate(env, jop.default_addr(), &inputs)?;
        addresstable.push(Address::new(spc, default_address)); // Add the default location to the end of the table
        Ok(())
    }

    /// Recover the case labels: the index itself, or the result of the *index2case* script
    /// (`buildLabels`). `orig` is the model whose table size must not have changed.
    pub(super) fn build_labels(
        &self,
        fd: &Funcdata,
        env: &FuncEnv<'_, '_>,
        label: &mut Vec<u64>,
        orig: &JumpAssisted,
    ) -> JumpResult<()> {
        if orig.size_indices != self.size_indices {
            return Err(JumpError::low("JumpAssisted table size changed during recovery"));
        }
        let (jop, name) = self.userop()?;
        match jop.index2case() {
            None => {
                for i in 0..self.size_indices {
                    label.push(i as u64); // The index is the label
                }
            }
            Some(id) => {
                let assist_op = self.assist_op.ok_or_else(|| JumpError::low("Jump assist op not recovered"))?;
                let size_input = JumpAssisted::script_size_input(env, id)?;
                let mut inputs = JumpAssisted::script_inputs(fd, assist_op, name, "case_pcode", size_input)?;
                for index in 0..self.size_indices {
                    inputs[0] = index as u64;
                    let output = JumpAssisted::evaluate(env, id, &inputs)?;
                    label.push(output);
                }
            }
        }
        label.push(NO_LABEL); // Add a fake label to match the default address
        Ok(())
    }

    /// Replace all the outputs of the jump-assist op with the switch variable (including the
    /// `BRANCHIND`), and get rid of the assist op (`foldInNormalization`).
    pub(super) fn fold_in_normalization(
        &mut self,
        fd: &mut Funcdata,
        env: &mut FuncEnvMut<'_, '_>,
    ) -> JumpResult<Option<VarnodeId>> {
        let assist_op = self.assist_op.ok_or_else(|| JumpError::low("Jump assist op not recovered"))?;
        let switchvn = self.switchvn.ok_or_else(|| JumpError::low("Jump assist switch variable not recovered"))?;
        let outvn = fd.graph.ir.obank[assist_op]
            .output()
            .ok_or_else(|| JumpError::low("Jump assist op has no output"))?;
        let readers: Vec<OpId> = fd.graph.ir.vbank[outvn].descend().to_vec();
        for op in readers {
            fd.op_set_input(env, op, switchvn, 0)?;
        }
        fd.op_destroy(&env.view(), assist_op)?; // Get rid of the assist op (it has served its purpose)
        Ok(Some(switchvn))
    }

    /// The default case is always the last block (`foldInGuards`); returns whether the default
    /// block changed.
    pub(super) fn fold_in_guards(&self, jump: &mut JumpTable) -> bool {
        let orig_val = jump.default_block();
        jump.set_last_as_default(); // Default case is always the last block
        orig_val != jump.default_block()
    }

    /// The permanent part of the model (`clone`): the user-op record and the table size.
    pub(super) fn clone_model(&self) -> JumpAssisted {
        JumpAssisted { userop: self.userop.clone(), size_indices: self.size_indices, ..JumpAssisted::default() }
    }

    /// Clear the instance-specific parts of the model (`clear`).
    pub(super) fn clear(&mut self) {
        self.assist_op = None;
        self.switchvn = None;
    }
}
