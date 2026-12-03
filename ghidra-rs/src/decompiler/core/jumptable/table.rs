//! A map from values to control-flow targets within a function (`JumpTable`).
//!
//! A `JumpTable` is attached to a specific `BRANCHIND` and encapsulates all the information
//! necessary to model the indirect jump as a *switch* statement. It knows how to map from specific
//! switch variable values to the destination *case* block and how to label the value. The table
//! also establishes a *default* target which is either the default case of the switch or its exit
//! point.

use crate::decompiler::core::address::{calc_mask, minimalmask, Address, VarnodeData};
use crate::decompiler::core::emulate::LoadTable;
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::funcdata::{FuncEnv, FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{BlockId, FuncGraph, OpId, SwitchJump};
use crate::decompiler::core::space_manager::{AddrSpaceManager, RegisterLookup};
use crate::decompiler::opcodes::op_code::OpCode;
use crate::program::model::pcode::decoder::Decoder;
use crate::program::model::pcode::encoder::Encoder;
use crate::program::model::pcode::ids::{
    ATTRIB_FORMAT, ATTRIB_LABEL, ATTRIB_NUM, ATTRIB_SIZE, ELEM_BASICOVERRIDE, ELEM_DEST, ELEM_JUMPTABLE,
    ELEM_LOADTABLE,
};

use super::assisted::JumpAssisted;
use super::basic::JumpBasic;
use super::basic2::JumpBasic2;
use super::error::{JumpError, JumpResult};
use super::model::{JumpModel, JumpModelTrivial};
use super::override_model::JumpBasicOverride;
use super::values::NO_LABEL;

/// Maximum ADDs or SUBs to normalize.
const MAXADDSUB: u32 = 1;
/// Maximum shifts to normalize.
const MAXLEFTRIGHT: u32 = 1;
/// Maximum extensions to normalize.
const MAXEXT: u32 = 1;

/// An address table index and its corresponding out-edge (`JumpTable::IndexPair`); ordered by
/// position then by index.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct IndexPair {
    /// Out-edge index for the basic block.
    pub block_position: usize,
    /// Index of the address targeting the basic block.
    pub address_index: usize,
}

impl IndexPair {
    /// A pair (`IndexPair(pos, index)`).
    pub fn new(pos: usize, index: usize) -> IndexPair {
        IndexPair { block_position: pos, address_index: index }
    }
}

/// A map from switch values to control-flow targets (`JumpTable`).
#[derive(Debug)]
pub struct JumpTable {
    /// Current model of how the jump table is implemented in code.
    jmodel: Option<JumpModel>,
    /// Initial jump-table model, which may be incomplete.
    origmodel: Option<JumpModel>,
    /// Raw addresses in the jump table.
    addresstable: Vec<Address>,
    /// Map from basic blocks to address table indices.
    block2addr: Vec<IndexPair>,
    /// The case label for each explicit target.
    label: Vec<u64>,
    /// Any recovered in-memory data for the jump table.
    loadpoints: Vec<LoadTable>,
    /// Absolute address of the `BRANCHIND` jump.
    opaddress: Address,
    /// The `BRANCHIND` linked to this table.
    indirect: Option<OpId>,
    /// Bits of the switch variable being consumed.
    switch_var_consume: u64,
    /// The out-edge corresponding to the *default* switch destination.
    default_block: Option<usize>,
    /// The block out-edge corresponding to the last entry in the address table.
    last_block: Option<usize>,
    /// Number of times recovery was attempted on this table.
    recover_count: i32,
    /// Display format for integer case values.
    display_format: u32,
    /// Is this table incomplete and in need of additional recovery steps?
    partial_table: bool,
    /// Is information about in-memory model data collected?
    collectloads: bool,
    /// Is the *default* block the target of a folded `CBRANCH` (and cannot have a label)?
    default_is_folded: bool,
}

impl JumpTable {
    /// A table for the `BRANCHIND` at `ad` (`JumpTable(ad)`).
    pub fn new(ad: Address) -> JumpTable {
        JumpTable {
            jmodel: None,
            origmodel: None,
            addresstable: Vec::new(),
            block2addr: Vec::new(),
            label: Vec::new(),
            loadpoints: Vec::new(),
            opaddress: ad,
            indirect: None,
            switch_var_consume: !0,
            default_block: None,
            last_block: None,
            recover_count: 0,
            display_format: 0,
            partial_table: false,
            collectloads: false,
            default_is_folded: false,
        }
    }

    /// A partial clone of another table, as made when a function is cloned (the copy
    /// constructor): only the addresses, the `LOAD` records, the settings and the model's
    /// permanent part are copied. Objects specific to a particular `Funcdata` (the indirect op,
    /// the blocks, the labels) must be recalculated.
    pub fn partial_clone(&self) -> JumpTable {
        JumpTable {
            jmodel: self.jmodel.as_ref().map(JumpModel::clone_model),
            origmodel: None,
            addresstable: self.addresstable.clone(),
            block2addr: Vec::new(),
            label: Vec::new(),
            loadpoints: self.loadpoints.clone(),
            opaddress: self.opaddress,
            indirect: None,
            switch_var_consume: !0,
            default_block: None,
            last_block: self.last_block,
            recover_count: self.recover_count,
            display_format: self.display_format,
            partial_table: self.partial_table,
            collectloads: self.collectloads,
            default_is_folded: false,
        }
    }

    // ---- simple properties ------------------------------------------------------------------

    /// Has a model been recovered (`isRecovered`)?
    pub fn is_recovered(&self) -> bool {
        !self.addresstable.is_empty()
    }

    /// Are the case labels computed (`isLabelled`)?
    pub fn is_labelled(&self) -> bool {
        !self.label.is_empty()
    }

    /// Was this table manually overridden (`isOverride`)?
    pub fn is_override(&self) -> bool {
        self.jmodel.as_ref().is_some_and(JumpModel::is_override)
    }

    /// Is this a partial table needing more recovery (`isPartial`)?
    pub fn is_partial(&self) -> bool {
        self.partial_table
    }

    /// Mark whatever is recovered so far as the complete table (`markComplete`).
    pub fn mark_complete(&mut self) {
        self.partial_table = false;
    }

    /// The size of the address table (`numEntries`).
    pub fn num_entries(&self) -> usize {
        self.addresstable.len()
    }

    /// The bits of the switch variable consumed by this table (`getSwitchVarConsume`).
    pub fn switch_var_consume(&self) -> u64 {
        self.switch_var_consume
    }

    /// The out-edge corresponding to the *default* switch destination (`getDefaultBlock`).
    pub fn default_block(&self) -> Option<usize> {
        self.default_block
    }

    /// The address of the `BRANCHIND` for the switch (`getOpAddress`).
    pub fn op_address(&self) -> &Address {
        &self.opaddress
    }

    /// The `BRANCHIND` op (`getIndirectOp`).
    pub fn indirect_op(&self) -> Option<OpId> {
        self.indirect
    }

    /// Link the `BRANCHIND` op (`setIndirectOp`); its address becomes the table's.
    pub fn set_indirect_op(&mut self, graph: &FuncGraph, ind: OpId) {
        self.opaddress = graph.ir.obank[ind].addr();
        self.indirect = Some(ind);
    }

    /// The display format for integer case labels (`getDisplayFormat`).
    pub fn display_format(&self) -> u32 {
        self.display_format
    }

    /// Set the display format for integer case labels (`setDisplayFormat`).
    pub fn set_display_format(&mut self, format: u32) {
        self.display_format = format;
    }

    /// The `i`-th address table entry (`getAddressByIndex`).
    pub fn address_by_index(&self, i: usize) -> Address {
        self.addresstable[i]
    }

    /// The case label of table entry `index` (`getLabelByIndex`).
    pub fn label_by_index(&self, index: usize) -> u64 {
        self.label[index]
    }

    /// The number of times recovery was attempted (`getRecoverCount`).
    pub fn recover_count(&self) -> i32 {
        self.recover_count
    }

    /// Record that another round of recovery is being attempted (`incrementRecoveryCount`).
    pub fn increment_recovery_count(&mut self) {
        self.recover_count += 1;
    }

    /// Make the last address of the table the *default* target (`setLastAsDefault`).
    pub fn set_last_as_default(&mut self) {
        self.default_block = self.last_block;
    }

    /// Set the out-edge considered the *default* target (`setDefaultBlock`).
    pub fn set_default_block(&mut self, bl: Option<usize>) {
        self.default_block = bl;
    }

    /// Set whether `LOAD` records should be collected (`setLoadCollect`).
    pub fn set_load_collect(&mut self, val: bool) {
        self.collectloads = val;
    }

    /// Mark that the default block is a folded `CBRANCH` target (`setFoldedDefault`).
    pub fn set_folded_default(&mut self) {
        self.default_is_folded = true;
    }

    /// Is the default block a folded `CBRANCH` target (`hasFoldedDefault`)?
    pub fn has_folded_default(&self) -> bool {
        self.default_is_folded
    }

    /// The recovered `LOAD` records.
    pub fn load_points(&self) -> &[LoadTable] {
        &self.loadpoints
    }

    /// The current model.
    pub fn model(&self) -> Option<&JumpModel> {
        self.jmodel.as_ref()
    }

    /// The model before the last [`match_model`](Self::match_model), if it was saved.
    pub fn original_model(&self) -> Option<&JumpModel> {
        self.origmodel.as_ref()
    }

    // ---- saved models ----------------------------------------------------------------------

    /// Save off the current model (if any) and prepare for instantiating a new one (`saveModel`).
    fn save_model(&mut self) {
        self.origmodel = self.jmodel.take();
    }

    /// Restore the saved model as the current model (`restoreSavedModel`).
    fn restore_saved_model(&mut self) {
        self.jmodel = self.origmodel.take();
    }

    /// Clear the saved model (`clearSavedModel`).
    fn clear_saved_model(&mut self) {
        self.origmodel = None;
    }

    fn require_indirect(&self) -> JumpResult<OpId> {
        self.indirect.ok_or_else(|| JumpError::low("Jump table has no BRANCHIND"))
    }

    fn describe_address(&self, spaces: &AddrSpaceManager) -> String {
        let mut s = String::new();
        let _ = self.opaddress.print_raw(spaces, &mut s);
        s
    }

    // ---- model recovery ----------------------------------------------------------------------

    /// Try to recover each model in turn, until one matches the data-flow around the specific
    /// `BRANCHIND` (`recoverModel`). `match_model` is a previously calculated model that the new
    /// one is trying to match, if any.
    fn recover_model(&mut self, fd: &Funcdata, env: &FuncEnv<'_, '_>, match_model: Option<&JumpModel>) -> JumpResult<()> {
        let max_table_size = u64::from(env.arch.max_jumptable_size());
        let indirect = self.require_indirect()?;
        let partial = self.partial_table;
        let num_entries = self.addresstable.len();
        if let Some(m) = self.jmodel.as_mut() {
            if m.is_override() {
                // If the preexisting model is an override
                m.recover_model(fd, env, indirect, None, num_entries, max_table_size, partial)?;
                return Ok(());
            }
            self.jmodel = None; // Otherwise this is an old attempt we should remove
        }
        let ir = &fd.graph.ir;
        if let Some(vn) = ir.obank[indirect].input(0) {
            if ir.vbank[vn].is_written()
                && ir.vbank[vn].def().is_some_and(|op| ir.obank[op].code() == OpCode::CpuiCallother)
            {
                let mut jassisted = JumpModel::Assisted(JumpAssisted::new());
                if jassisted.recover_model(fd, env, indirect, match_model, num_entries, max_table_size, partial)? {
                    self.jmodel = Some(jassisted);
                    return Ok(());
                }
            }
        }
        let mut jbasic = JumpBasic::new();
        if jbasic.recover_model(fd, env, indirect, match_model, max_table_size, partial)? {
            self.jmodel = Some(JumpModel::Basic(jbasic));
            return Ok(());
        }
        let mut jbasic2 = JumpBasic2::new();
        jbasic2.initialize_start(jbasic.path_meld());
        drop(jbasic);
        if jbasic2.recover_model(fd, env, indirect, match_model, max_table_size, partial)? {
            self.jmodel = Some(JumpModel::Basic2(jbasic2));
            return Ok(());
        }
        self.jmodel = None;
        Ok(())
    }

    /// Does the function look like a thunk: just a sequence of absolute jumps ending in an
    /// indirect jump that recovers to a single address (`isThunk`)?
    fn is_thunk(&self, fd: &Funcdata) -> bool {
        if self.addresstable.len() != 1 {
            return false;
        }
        if self.addresstable[0].offset == 0 {
            return true;
        }
        fd.ops_alive().all(|op| matches!(fd.graph.ir.obank[op].code(), OpCode::CpuiBranchind | OpCode::CpuiBranch))
    }

    /// Check if the op still seems reachable in its function: only a guard that has collapsed
    /// to `if (false)` is looked for (`isReachable`).
    fn is_reachable(graph: &FuncGraph, op: OpId) -> bool {
        let Some(mut parent) = graph.ir.obank[op].parent() else { return true };
        for _ in 0..2 {
            // Only check two levels
            if graph.blocks[parent].size_in() != 1 {
                return true;
            }
            let bl = graph.blocks[parent].in_block(0);
            if graph.blocks[bl].size_out() != 2 {
                continue; // Check if bl looks like it contains a guard
            }
            let Some(cbranch) = graph.blocks.last_op_of(bl) else { continue };
            if graph.ir.obank[cbranch].code() != OpCode::CpuiCbranch {
                continue;
            }
            let Some(vn) = graph.ir.obank[cbranch].input(1) else { continue }; // Get the boolean variable
            if !graph.ir.vbank[vn].is_constant() {
                continue; // Has the guard collapsed
            }
            let mut trueslot = if graph.ir.obank[cbranch].is_boolean_flip() { 0 } else { 1 };
            if graph.ir.vbank[vn].offset() == 0 {
                trueslot = 1 - trueslot;
            }
            if graph.blocks[bl].out_block(trueslot) != parent {
                // If the remaining path does not lead to op
                return false;
            }
            parent = bl;
        }
        true
    }

    /// Check that the `BRANCHIND` is reachable and sane (`sanityCheck`): a thunk-like table throws
    /// `JumptableThunkError`; the model runs its own check; a truncation of the address table is
    /// warned about. `loadcounts` says `LOAD`s were collected and must be truncated as well.
    fn sanity_check(&mut self, fd: &mut Funcdata, env: &FuncEnv<'_, '_>, loadcounts: Option<&[usize]>) -> JumpResult<()> {
        if self.is_override() {
            return Ok(()); // Don't perform a sanity check on an override
        }
        let sz = self.addresstable.len();
        let indirect = self.require_indirect()?;
        if !JumpTable::is_reachable(&fd.graph, indirect) {
            self.partial_table = true; // If the jump table is not reachable, mark as incomplete
        }
        if self.is_thunk(fd) {
            return Err(JumpError::Thunk("Likely thunk".to_string()));
        }
        let ok = match self.jmodel.as_mut() {
            Some(m) => m.sanity_check(env, &mut self.addresstable, &mut self.loadpoints, loadcounts),
            None => true,
        };
        if !ok {
            return Err(JumpError::low(format!(
                "Jumptable at {} did not pass sanity check.",
                self.describe_address(env.arch.spaces())
            )));
        }
        if sz != self.addresstable.len() {
            // If the address table was resized
            fd.warning("Sanity check requires truncation of jumptable", self.opaddress);
        }
        Ok(())
    }

    /// Recover the raw addresses the `BRANCHIND` itself might branch to, not including other
    /// targets of the final model like guard addresses (`recoverAddresses`). The normalized
    /// switch variable and the guards are identified in the process.
    ///
    /// Generally this runs during flow analysis when only partial information about the
    /// function is available: `fd` is a partial clone different from the final instance that
    /// will hold the fully recovered table. The final instance inherits the addresses recovered
    /// here, but [`match_model`](Self::match_model) must be run on it separately. A sanity check
    /// is also run, which might truncate the original set of addresses.
    ///
    /// # Errors
    /// No model matches ("Too many branches"), the table has no entries, the model cannot emulate
    /// its addresses, or the sanity check fails (a [`JumpError::Thunk`] for a likely thunk).
    pub fn recover_addresses(&mut self, fd: &mut Funcdata, env: &FuncEnv<'_, '_>) -> JumpResult<()> {
        self.recover_model(fd, env, None)?;
        let indirect = self.require_indirect()?;
        let Some(model) = self.jmodel.as_mut() else {
            return Err(JumpError::low(format!(
                "Could not recover jumptable at {}. Too many branches",
                self.describe_address(env.arch.spaces())
            )));
        };
        if model.table_size() == 0 {
            return Err(JumpError::low(format!(
                "Jumptable with 0 entries at {}",
                self.describe_address(env.arch.spaces())
            )));
        }
        if self.collectloads {
            let mut loadcounts: Vec<usize> = Vec::new();
            model.build_addresses(fd, env, indirect, &mut self.addresstable, Some(&mut self.loadpoints), Some(&mut loadcounts))?;
            self.sanity_check(fd, env, Some(&loadcounts))?;
            LoadTable::collapse_table(&mut self.loadpoints, env.arch.spaces());
        } else {
            model.build_addresses(fd, env, indirect, &mut self.addresstable, None, None)?;
            self.sanity_check(fd, env, None)?;
        }
        Ok(())
    }

    /// Do a normal [`recover_addresses`](Self::recover_addresses), but save off the old model and
    /// put it back if the recovery fails (`recoverMultistage`).
    pub fn recover_multistage(&mut self, fd: &mut Funcdata, env: &FuncEnv<'_, '_>) {
        self.save_model();
        let oldaddresstable = std::mem::take(&mut self.addresstable);
        self.loadpoints.clear();
        if self.recover_addresses(fd, env).is_err() {
            // A JumptableThunkError or a LowlevelError: both are handled the same way
            self.restore_saved_model();
            self.addresstable = oldaddresstable;
            let at = self.indirect.map_or(self.opaddress, |op| fd.graph.ir.obank[op].addr());
            fd.warning("Second-stage recovery error", at);
        }
        self.partial_table = false;
        self.clear_saved_model(); // Keep the new model if it was created successfully
    }

    /// Recover the model again, to match the current function, given an address table recovered
    /// in another `Funcdata` (`matchModel`). If the recovered model does not match the original
    /// table size, control flow may be missing: for what looks like a *multistage* jump table a
    /// restart is requested, otherwise a warning is made.
    ///
    /// # Errors
    /// The table has no addresses, or the model recovery fails.
    pub fn match_model(&mut self, fd: &mut Funcdata, env: &FuncEnv<'_, '_>) -> JumpResult<()> {
        if !self.is_recovered() {
            return Err(JumpError::low("Trying to recover jumptable labels without addresses"));
        }
        // Unless the model is an override, move the model (created on a flow copy) so we can
        // create a current instance
        if let Some(m) = &self.jmodel {
            if !m.is_override() {
                self.save_model();
            } else {
                self.clear_saved_model();
                fd.warning("Switch is manually overridden", self.opaddress);
            }
        }
        // Create a current instance of the model (matching the previous model)
        let orig = self.origmodel.take();
        let recovered = self.recover_model(fd, env, orig.as_ref());
        self.origmodel = orig;
        recovered?;
        if let Some(m) = &self.jmodel {
            if m.table_size() != self.addresstable.len() {
                if self.addresstable.len() == 1 && m.table_size() > 1 {
                    // The jump table was not fully recovered during flow analysis, try to issue a
                    // restart
                    fd.override_mut().insert_multistage_jump(self.opaddress);
                    fd.set_restart_pending(true);
                    return Ok(());
                }
                fd.warning("Could not find normalized switch variable to match jumptable", self.opaddress);
            }
        }
        Ok(())
    }

    /// Recover the unnormalized switch variable and, for each address table entry, the variable
    /// value that produces it, stored as the formal *case label* of the associated code block
    /// (`recoverLabels`). `fd` is the final instance of the function holding the switch.
    pub fn recover_labels(&mut self, fd: &mut Funcdata, env: &FuncEnv<'_, '_>) -> JumpResult<()> {
        let indirect = self.require_indirect()?;
        if let Some(model) = self.jmodel.as_mut() {
            model.find_unnormalized(fd, MAXADDSUB, MAXLEFTRIGHT, MAXEXT)?;
            let orig_empty = self.origmodel.as_ref().is_none_or(|o| o.table_size() == 0);
            let orig = if orig_empty { None } else { self.origmodel.as_ref() };
            model.build_labels(fd, env, &self.addresstable, &mut self.label, orig)?;
        } else {
            let mut model = JumpModel::Trivial(JumpModelTrivial::new());
            model.recover_model(
                fd,
                env,
                indirect,
                self.origmodel.as_ref(),
                self.addresstable.len(),
                u64::from(env.arch.max_jumptable_size()),
                self.partial_table,
            )?;
            model.build_addresses(fd, env, indirect, &mut self.addresstable, None, None)?;
            self.jmodel = Some(model);
            self.trivial_switch_over(&fd.graph)?;
            if let Some(m) = self.jmodel.as_ref() {
                m.build_labels(fd, env, &self.addresstable, &mut self.label, self.origmodel.as_ref())?;
            }
        }
        self.clear_saved_model();
        Ok(())
    }

    /// Eliminate the code involved in actually computing the destination address so it looks like
    /// the `BRANCHIND` does it all internally (`foldInNormalization`).
    pub fn fold_in_normalization(&mut self, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> JumpResult<()> {
        let indirect = self.require_indirect()?;
        let model = self.jmodel.as_mut().ok_or_else(|| JumpError::low("Jump table has no model"))?;
        if let Some(switchvn) = model.fold_in_normalization(fd, env, indirect)? {
            // If possible, mark up the switch variable as not fully consumed so that subvariable
            // flow can truncate it
            let v = &fd.graph.ir.vbank[switchvn];
            self.switch_var_consume = minimalmask(v.nz_mask());
            if self.switch_var_consume >= calc_mask(v.size()) {
                // If the mask covers everything
                if v.is_written() {
                    if let Some(op) = v.def() {
                        let o = &fd.graph.ir.obank[op];
                        if o.code() == OpCode::CpuiIntSext {
                            // Check for a signed extension: assume the extension is not consumed
                            if let Some(i) = o.input(0) {
                                self.switch_var_consume = calc_mask(fd.graph.ir.vbank[i].size());
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Hide any guard code for this switch (`foldInGuards`). The model is taken out of its slot
    /// for the call, because it edits the table.
    pub fn fold_in_guards(&mut self, fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> JumpResult<bool> {
        let Some(mut model) = self.jmodel.take() else {
            return Err(JumpError::low("Jump table has no model"));
        };
        let res = model.fold_in_guards(fd, env, self);
        self.jmodel = Some(model);
        res
    }

    // ---- blocks ------------------------------------------------------------------------------

    /// The out-edge of the switch block that reaches `bl` (`block2Position`).
    fn block2_position(&self, graph: &FuncGraph, bl: BlockId) -> CoreResult<usize> {
        let indirect = self.indirect.ok_or_else(|| CoreError::low("Jump table has no BRANCHIND"))?;
        let parent = graph.ir.obank[indirect].parent().ok_or_else(|| CoreError::low("BRANCHIND is not in a block"))?;
        let fb = &graph.blocks[bl];
        let position = (0..fb.size_in())
            .find(|&p| fb.in_block(p) == parent)
            .ok_or_else(|| CoreError::low("Requested block, not in jumptable"))?;
        Ok(fb.in_rev_index(position))
    }

    /// The number of address table entries that target the basic block `bl`
    /// (`numIndicesByBlock`).
    ///
    /// # Errors
    /// The block is not an out-block of the switch.
    pub fn num_indices_by_block(&self, graph: &FuncGraph, bl: BlockId) -> CoreResult<usize> {
        let pos = self.block2_position(graph, bl)?;
        Ok(self.block2addr.iter().filter(|p| p.block_position == pos).count())
    }

    /// The address table index of the `i`-th entry that corresponds to the basic block `bl`
    /// (`getIndexByBlock`).
    ///
    /// # Errors
    /// No address table entry targets the block.
    pub fn index_by_block(&self, graph: &FuncGraph, bl: BlockId, i: usize) -> CoreResult<usize> {
        let pos = self.block2_position(graph, bl)?;
        self.block2addr
            .iter()
            .filter(|p| p.block_position == pos)
            .nth(i)
            .map(|p| p.address_index)
            .ok_or_else(|| CoreError::low("Could not get jumptable index for block"))
    }

    /// Force a given basic block to be a switch destination, with a case label (`addBlockToSwitch`):
    /// used to add the address targets of guard branches that are not in the address table. The
    /// new target is appended to the end of the table.
    ///
    /// # Errors
    /// The table has no `BRANCHIND`.
    pub fn add_block_to_switch(&mut self, graph: &FuncGraph, bl: BlockId, lab: u64) -> CoreResult<()> {
        let indirect = self.indirect.ok_or_else(|| CoreError::low("Jump table has no BRANCHIND"))?;
        let parent = graph.ir.obank[indirect].parent().ok_or_else(|| CoreError::low("BRANCHIND is not in a block"))?;
        self.addresstable.push(graph.blocks.get_start(bl));
        let last = graph.blocks[parent].size_out(); // The block WILL be added to the end of the out-edges
        self.last_block = Some(last);
        self.block2addr.push(IndexPair::new(last, self.addresstable.len() - 1));
        self.label.push(lab);
        Ok(())
    }

    /// Convert the addresses of this table to the basic blocks they target (`switchOver`):
    /// the map from each out-edge of the `BRANCHIND`'s block to the addresses of the table that
    /// target it, and the most common destination as the default. `target` finds the op at an
    /// address (`FlowInfo::target`).
    ///
    /// # Errors
    /// An address has no op, or its block is not linked to the switch block.
    pub fn switch_over(
        &mut self,
        graph: &FuncGraph,
        mut target: impl FnMut(&Address) -> CoreResult<OpId>,
    ) -> CoreResult<()> {
        self.block2addr.clear();
        self.block2addr.reserve(self.addresstable.len());
        let indirect = self.indirect.ok_or_else(|| CoreError::low("Jump table has no BRANCHIND"))?;
        let parent = graph.ir.obank[indirect].parent().ok_or_else(|| CoreError::low("BRANCHIND is not in a block"))?;
        for (i, addr) in self.addresstable.iter().enumerate() {
            let op = target(addr)?;
            let tmpbl = graph.ir.obank[op].parent();
            let pos = (0..graph.blocks[parent].size_out())
                .find(|&p| Some(graph.blocks[parent].out_block(p)) == tmpbl)
                .ok_or_else(|| CoreError::low("Jumptable destination not linked"))?;
            self.block2addr.push(IndexPair::new(pos, i));
        }
        self.last_block = Some(
            self.block2addr
                .last()
                .map(|p| p.block_position)
                .ok_or_else(|| CoreError::low("Jumptable has no destinations"))?,
        ); // Out-edge of the last address in the table
        self.block2addr.sort();

        self.default_block = None; // There is no default case initially
        let mut maxcount = 1usize; // If the maxcount is less than 2
        let mut iter = 0usize;
        while iter < self.block2addr.len() {
            let cur_pos = self.block2addr[iter].block_position;
            let mut next = iter;
            let mut count = 0usize;
            while next < self.block2addr.len() && self.block2addr[next].block_position == cur_pos {
                count += 1;
                next += 1;
            }
            iter = next;
            if count > maxcount {
                maxcount = count;
                self.default_block = Some(cur_pos);
            }
        }
        Ok(())
    }

    /// Make exactly one case for each output edge of the switch block (`trivialSwitchOver`).
    ///
    /// # Errors
    /// The address table and the switch block's out-edges differ in size.
    pub fn trivial_switch_over(&mut self, graph: &FuncGraph) -> JumpResult<()> {
        self.block2addr.clear();
        let indirect = self.require_indirect()?;
        let parent = graph.ir.obank[indirect].parent().ok_or_else(|| JumpError::low("BRANCHIND is not in a block"))?;
        let n = graph.blocks[parent].size_out();
        if n != self.addresstable.len() {
            return Err(JumpError::low("Trivial addresstable and switch block size do not match"));
        }
        // Addresses correspond exactly to the out-edges of the switch block
        self.block2addr.extend((0..n).map(|i| IndexPair::new(i, i)));
        self.last_block = n.checked_sub(1);
        self.default_block = None; // The trivial case does not have a default case
        Ok(())
    }

    /// What the structured switch block reads of this table: for each address index the basic
    /// block at its out-edge and the label, and the display format (`BlockSwitch::jump`).
    ///
    /// # Errors
    /// The table has no `BRANCHIND`, or an address index has no block.
    pub fn to_switch_jump(&self, graph: &FuncGraph) -> CoreResult<SwitchJump> {
        let indirect = self.indirect.ok_or_else(|| CoreError::low("Jump table has no BRANCHIND"))?;
        let parent = graph.ir.obank[indirect].parent().ok_or_else(|| CoreError::low("BRANCHIND is not in a block"))?;
        let mut block_of_index: Vec<Option<BlockId>> = vec![None; self.addresstable.len()];
        for p in &self.block2addr {
            if p.address_index < block_of_index.len() && p.block_position < graph.blocks[parent].size_out() {
                block_of_index[p.address_index] = Some(graph.blocks[parent].out_block(p.block_position));
            }
        }
        let block_of_index: Vec<BlockId> = block_of_index
            .into_iter()
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| CoreError::low("Jumptable address has no destination block"))?;
        let labels = (0..self.addresstable.len()).map(|i| self.label.get(i).copied().unwrap_or(NO_LABEL)).collect();
        Ok(SwitchJump { block_of_index, labels, display_format: self.display_format, indirect_op: Some(indirect) })
    }

    /// Force manual override information on this table (`setOverride`): the model becomes a
    /// [`JumpBasicOverride`] initialized with the externally provided addresses. If a non-zero
    /// hash and an address `naddr` are provided they identify the varnode to use as the
    /// normalized switch variable; `sv` is the starting value of its range (usually 0).
    pub fn set_override(&mut self, addrtable: &[Address], naddr: Address, h: u64, sv: u64) {
        let mut o = JumpBasicOverride::new();
        o.set_addresses(addrtable);
        o.set_norm(naddr, h);
        o.set_starting_value(sv);
        self.jmodel = Some(JumpModel::Override(o));
    }

    /// Does this table still need another recovery stage (`checkForMultistage`)? The override
    /// directive for a *multistage* jump table is looked for.
    pub fn check_for_multistage(&mut self, fd: &Funcdata) -> bool {
        if self.addresstable.len() != 1 {
            return false;
        }
        if self.partial_table {
            return false;
        }
        let Some(indirect) = self.indirect else { return false };
        if self.recover_count > 1 {
            return false;
        }
        if fd.override_().query_multistage_jumptable(&fd.graph.ir.obank[indirect].addr()) {
            self.partial_table = true; // Mark that we need additional recovery
            return true;
        }
        false
    }

    /// Clear out any data specific to a `Funcdata` instance (`clear`). The address of the
    /// `BRANCHIND`, the limits and the collect flag are permanent; an override keeps its
    /// permanent part.
    pub fn clear(&mut self) {
        self.clear_saved_model();
        match self.jmodel.as_mut() {
            Some(m) if m.is_override() => m.clear(),
            _ => self.jmodel = None,
        }
        self.addresstable.clear();
        self.block2addr.clear();
        self.last_block = None;
        self.label.clear();
        self.loadpoints.clear();
        self.indirect = None;
        self.switch_var_consume = !0;
        self.default_block = None;
        self.recover_count = 0;
        self.partial_table = false;
    }

    // ---- marshaling ---------------------------------------------------------------------------

    /// Encode this table as a `<jumptable>` element (`encode`): the recovered addresses and case
    /// labels, and the override information if present.
    ///
    /// # Errors
    /// The table is not recovered, or the encoder fails.
    pub fn encode(&self, encoder: &mut dyn Encoder, spaces: &AddrSpaceManager) -> JumpResult<()> {
        if !self.is_recovered() {
            return Err(JumpError::low("Trying to save unrecovered jumptable"));
        }
        encoder.open_element(ELEM_JUMPTABLE)?;
        if self.display_format != 0 {
            encoder.write_unsigned_integer(ATTRIB_FORMAT, u64::from(self.display_format))?;
        }
        self.opaddress.encode(encoder, spaces)?;
        for (i, addr) in self.addresstable.iter().enumerate() {
            encoder.open_element(ELEM_DEST)?;
            if !addr.is_invalid() {
                spaces.encode_attributes(encoder, addr.space, addr.offset, None)?;
            }
            if let Some(&lab) = self.label.get(i) {
                if lab != NO_LABEL {
                    encoder.write_unsigned_integer(ATTRIB_LABEL, lab)?;
                }
            }
            encoder.close_element(ELEM_DEST)?;
        }
        for lp in &self.loadpoints {
            encode_load_table(lp, encoder, spaces)?;
        }
        if let Some(m) = &self.jmodel {
            if m.is_override() {
                m.encode(encoder, spaces)?;
            }
        }
        encoder.close_element(ELEM_JUMPTABLE)?;
        Ok(())
    }

    /// Parse the addresses, case labels and override information from a `<jumptable>` element
    /// (`decode`). The rest of the model and table still has to be recovered.
    ///
    /// # Errors
    /// Malformed element: labels missing after an entry without one, a duplicate override, an
    /// override with no addresses.
    pub fn decode(&mut self, decoder: &dyn Decoder, spaces: &mut AddrSpaceManager, regs: &dyn RegisterLookup) -> JumpResult<()> {
        let elem = decoder.open_element_with_id(ELEM_JUMPTABLE)?;
        if decoder.get_next_attribute_id()? == ATTRIB_FORMAT.id {
            self.display_format = decoder.read_unsigned_integer()? as u32;
        }
        self.opaddress = Address::decode(decoder, spaces, regs)?;
        let mut missedlabel = false;
        loop {
            let sub = decoder.peek_element()?;
            if sub == 0 {
                break;
            }
            if sub == ELEM_DEST.id {
                let dest = decoder.open_element()?;
                // The attributes of <dest> are the address; `label` is optional
                let var = VarnodeData::decode_from_attributes(decoder, spaces, regs)?;
                decoder.rewind_attributes();
                let mut foundlabel = false;
                loop {
                    let attrib = decoder.get_next_attribute_id()?;
                    if attrib == 0 {
                        break;
                    }
                    if attrib == ATTRIB_LABEL.id {
                        if missedlabel {
                            return Err(JumpError::low("Jumptable entries are missing labels"));
                        }
                        self.label.push(decoder.read_unsigned_integer()?);
                        foundlabel = true;
                        break;
                    }
                }
                if !foundlabel {
                    missedlabel = true; // No following entries are allowed to have a label attribute
                }
                self.addresstable.push(var.addr());
                decoder.close_element(dest)?;
            } else if sub == ELEM_LOADTABLE.id {
                self.loadpoints.push(decode_load_table(decoder, spaces, regs)?);
            } else if sub == ELEM_BASICOVERRIDE.id {
                if self.jmodel.is_some() {
                    return Err(JumpError::low("Duplicate jumptable override specs"));
                }
                let mut m = JumpModel::Override(JumpBasicOverride::new());
                m.decode(decoder, spaces, regs)?;
                self.jmodel = Some(m);
            } else {
                let id = decoder.open_element()?;
                decoder.close_element_skipping(id)?;
            }
        }
        decoder.close_element(elem)?;

        if !self.label.is_empty() {
            while self.label.len() < self.addresstable.len() {
                self.label.push(NO_LABEL);
            }
        }
        Ok(())
    }
}

/// Encode a description of a load table as a `<loadtable>` element (`LoadTable::encode`).
///
/// # Errors
/// The encoder fails.
pub fn encode_load_table(lt: &LoadTable, encoder: &mut dyn Encoder, spaces: &AddrSpaceManager) -> JumpResult<()> {
    encoder.open_element(ELEM_LOADTABLE)?;
    encoder.write_signed_integer(ATTRIB_SIZE, i64::from(lt.size))?;
    encoder.write_signed_integer(ATTRIB_NUM, i64::from(lt.num))?;
    lt.addr.encode(encoder, spaces)?;
    encoder.close_element(ELEM_LOADTABLE)?;
    Ok(())
}

/// Decode a load table from a `<loadtable>` element (`LoadTable::decode`).
///
/// # Errors
/// The element is malformed.
pub fn decode_load_table(decoder: &dyn Decoder, spaces: &mut AddrSpaceManager, regs: &dyn RegisterLookup) -> JumpResult<LoadTable> {
    let elem = decoder.open_element_with_id(ELEM_LOADTABLE)?;
    let size = decoder.read_signed_integer_with_id(ATTRIB_SIZE)? as i32;
    let num = decoder.read_signed_integer_with_id(ATTRIB_NUM)? as i32;
    let addr = Address::decode(decoder, spaces, regs)?;
    decoder.close_element(elem)?;
    Ok(LoadTable { addr, size, num })
}
