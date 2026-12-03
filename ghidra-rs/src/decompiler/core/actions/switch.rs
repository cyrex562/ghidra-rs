//! The jump-table actions of the base pipeline: `ActionSwitchNorm` (`coreaction.cc`) and
//! `RuleSwitchSingle` (`ruleaction.cc`).

use crate::decompiler::core::action::{ActionLeaf, Rule, RuleBase};
use crate::decompiler::core::address::Address;
use crate::decompiler::core::error::CoreError;
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::OpId;
use crate::decompiler::opcodes::op_code::OpCode;

use super::lifecycle::LeafResult;

/// Normalize the jump tables of the function and fold their guards (`ActionSwitchNorm`): a table that
/// has no case labels yet gets its model matched against the current function, its labels recovered
/// and its normalization folded into the `BRANCHIND`; every table then folds in the guard branches.
pub struct ActionSwitchNorm;

impl ActionLeaf for ActionSwitchNorm {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let mut count = 0;
        let mut i = 0;
        // `with_jump_table` answers `None` for an index that no longer exists
        while i < data.num_jump_tables() {
            let labelled = data.jump_table(i).is_some_and(|jt| jt.is_labelled());
            if !labelled {
                let done = data.with_jump_table(i, |fd, jt| -> Result<(), CoreError> {
                    jt.match_model(fd, &env.view())?;
                    jt.recover_labels(fd, &env.view())?;
                    jt.fold_in_normalization(fd, env)?;
                    Ok(())
                });
                if let Some(r) = done {
                    r?;
                }
                count += 1;
            }
            if !labelled {
                // a switch structured earlier (the main loop's `ActionBlockStructure`) reads the labels just recovered
                if let Ok(tables) = data.switch_jumps() {
                    data.graph.blocks.refresh_switch_labels(&tables);
                }
            }
            let folded = data.with_jump_table(i, |fd, jt| jt.fold_in_guards(fd, env));
            if let Some(r) = folded {
                if r? {
                    let structure = data.structure();
                    data.graph.blocks.clear(structure); // Make sure we redo structure
                    count += 1;
                }
            }
            i += 1;
        }
        Ok(count)
    }
}

/// Convert a `BRANCHIND` with only one computed destination to a `BRANCH` (`RuleSwitchSingle`).
#[derive(Clone, Debug)]
pub struct RuleSwitchSingle {
    base: RuleBase,
}

impl RuleSwitchSingle {
    /// Construct the rule in the given group (`Rule(g, 0, "switchsingle")`).
    pub fn new(group: &str) -> Self {
        RuleSwitchSingle { base: RuleBase::new(group, 0, "switchsingle") }
    }
}

impl Rule for RuleSwitchSingle {
    fn base(&self) -> &RuleBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut RuleBase {
        &mut self.base
    }

    fn op_list(&self) -> Vec<OpCode> {
        vec![OpCode::CpuiBranchind]
    }

    fn apply_op(&mut self, op: OpId, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> Result<i32, CoreError> {
        let Some(bb) = data.graph.ir.obank[op].parent() else { return Ok(0) };
        if data.graph.blocks[bb].size_out() != 1 {
            return Ok(0);
        }
        let Some(idx) = data.find_jump_table_index(op) else { return Ok(0) };
        let Some(jt) = data.jump_table(idx) else { return Ok(0) };
        if jt.num_entries() == 0 || !jt.is_labelled() {
            return Ok(0); // Labels must be recovered (as this discovers multistage issues)
        }
        let addr: Address = jt.address_by_index(0);
        let entries = jt.num_entries();
        let mut needwarning = false;
        let mut allcasesmatch = false;
        if entries != 1 {
            needwarning = true;
            allcasesmatch = (1..entries).all(|i| jt.address_by_index(i) == addr);
        }
        let in0_const = data.graph.ir.obank[op].input(0).is_some_and(|v| data.graph.ir.vbank[v].is_constant());
        if !in0_const {
            needwarning = true;
        }
        // If the switch variable is a constant this is final confirmation that the switch has only one
        // destination, otherwise this may indicate some other problem
        if needwarning {
            let mut s = String::from("Switch with 1 destination removed at ");
            let opaddr = data.graph.ir.obank[op].addr();
            let _ = opaddr.print_raw(env.arch.spaces(), &mut s);
            if allcasesmatch {
                s.push_str(&format!(" : {entries} cases all go to same destination"));
            }
            data.warning_header(&s);
        }
        // Convert the BRANCHIND to just a branch
        data.op_set_opcode(op, OpCode::CpuiBranch);
        // Stick in the coderef of the single jumptable entry
        let target = data.new_code_ref(env, &addr)?;
        data.op_set_input(env, op, target, 0)?;
        data.remove_jump_table(idx);
        let structure = data.structure();
        data.graph.blocks.clear(structure); // Get rid of any block switch structures
        Ok(1)
    }
}
