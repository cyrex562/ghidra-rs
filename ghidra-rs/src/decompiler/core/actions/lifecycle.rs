//! The small bookkeeping actions of `coreaction.cc`: starting and stopping, the control-flow clean-up
//! actions (`ActionUnreachable`, `ActionDoNothing`, `ActionRedundBranch`, `ActionDeterminedBranch`...),
//! and the one-line wrappers of `Funcdata` methods (`ActionSpacebase`, `ActionHeritage`,
//! `ActionNonzeroMask`...).

use std::sync::Arc;

use crate::decompiler::core::action::{Action, ActionLeaf};
use crate::decompiler::core::address::Address;
use crate::decompiler::core::error::CoreError;
use crate::decompiler::core::flow::{FlowFunctions, FlowOptions};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::BlockId;
use crate::decompiler::opcodes::op_code::OpCode;

/// The leaf result type.
pub(super) type LeafResult = Result<i32, CoreError>;

/// Start the processing of a function: flow, blocks and heritage set-up (`ActionStart`).
pub struct ActionStart {
    funcs: Arc<dyn FlowFunctions + Send + Sync>,
    opts: FlowOptions,
    /// The `jumptable` root run on the partial functions of indirect jumps; C++ gets it from
    /// `Architecture::allacts` (`stageJumpTable`), which the Rust architecture does not own.
    jump_root: Option<Action>,
}

impl ActionStart {
    /// An action that follows flow through `funcs` with the options `opts`, without recovering jump
    /// tables (an indirect jump without a table is treated as a call).
    pub fn new(funcs: Arc<dyn FlowFunctions + Send + Sync>, opts: FlowOptions) -> Self {
        ActionStart { funcs, opts, jump_root: None }
    }

    /// An action that also recovers jump tables during flow with `jump_root`, the derived `jumptable`
    /// root of the action database.
    pub fn with_jump_root(funcs: Arc<dyn FlowFunctions + Send + Sync>, opts: FlowOptions, jump_root: Action) -> Self {
        ActionStart { funcs, opts, jump_root: Some(jump_root) }
    }
}

impl ActionLeaf for ActionStart {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        data.start_processing_with_jump_tables(env, &*self.funcs, &self.opts, self.jump_root.as_mut())?;
        Ok(0)
    }
}

/// Do any post-processing after decompilation (`ActionStop`).
pub struct ActionStop;

impl ActionLeaf for ActionStop {
    fn apply(&mut self, data: &mut Funcdata, _env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        data.stop_processing();
        Ok(0)
    }
}

/// Start clean up after the main transform phase (`ActionStartCleanUp`).
pub struct ActionStartCleanUp;

impl ActionLeaf for ActionStartCleanUp {
    fn apply(&mut self, data: &mut Funcdata, _env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        data.start_clean_up();
        Ok(0)
    }
}

/// Allow type recovery to start happening (`ActionStartTypes`): the presence of the action marks the
/// function as one that will have data-type analysis, and applying it marks that analysis started.
pub struct ActionStartTypes;

impl ActionLeaf for ActionStartTypes {
    fn apply(&mut self, data: &mut Funcdata, _env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        Ok(i32::from(data.start_type_recovery()))
    }

    fn reset(&mut self, data: &mut Funcdata, _env: &mut FuncEnvMut<'_, '_>) -> Result<(), CoreError> {
        data.set_type_recovery(true);
        Ok(())
    }
}

/// Mark the spacebase registers of the function (`ActionSpacebase`).
pub struct ActionSpacebase;

impl ActionLeaf for ActionSpacebase {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        data.spacebase(env)?;
        Ok(0)
    }
}

/// Build the Static Single Assignment representation of the function (`ActionHeritage`).
pub struct ActionHeritage;

impl ActionLeaf for ActionHeritage {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        data.op_heritage(env)?;
        Ok(0)
    }
}

/// Calculate the non-zero mask property on all varnodes (`ActionNonzeroMask`).
pub struct ActionNonzeroMask;

impl ActionLeaf for ActionNonzeroMask {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        data.calc_nz_mask(&env.view());
        Ok(0)
    }
}

/// Apply any overrides that force a branch to be printed as a `goto` (`ActionForceGoto`).
pub struct ActionForceGoto;

impl ActionLeaf for ActionForceGoto {
    fn apply(&mut self, data: &mut Funcdata, _env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        data.apply_force_goto()?;
        Ok(0)
    }
}

/// Remove unreachable control-flow (`ActionUnreachable`).
pub struct ActionUnreachable;

impl ActionLeaf for ActionUnreachable {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        // Deleting at least one block is one change
        Ok(i32::from(data.remove_unreachable_blocks(env, true, false)?))
    }
}

/// Remove blocks that do nothing (`ActionDoNothing`).
pub struct ActionDoNothing;

impl ActionLeaf for ActionDoNothing {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let g = data.basic_blocks();
        let n = data.graph.blocks.graph_size(g);
        for i in 0..n {
            let bb = data.graph.blocks.graph_block(g, i);
            data.graph.blocks[bb].clear_delayed_donothing();
            if !data.graph.blocks.is_do_nothing(bb, &data.graph.ir.obank) {
                continue;
            }
            let blocks = &data.graph.blocks;
            if blocks[bb].size_out() == 1 && blocks[bb].out_block(0) == bb {
                // Infinite loop
                if !blocks[bb].is_donothing_loop() {
                    let start = blocks.get_start(bb);
                    data.graph.blocks[bb].set_donothing_loop();
                    data.warning("Do nothing block with infinite loop", start);
                }
            } else if blocks.unblocked_multi(bb, 0, &data.graph.ir) {
                if data.is_normalization_on() || blocks.has_no_immediate_copy(bb, 0, &data.graph.ir.obank) {
                    data.remove_do_nothing_block(env, bb)?;
                    return Ok(1);
                }
                // If there were immediate COPYs but the block was otherwise removable, mark the
                // block for possible late removal.
                data.graph.blocks[bb].set_delayed_donothing();
            }
        }
        Ok(0)
    }
}

/// Remove blocks that do nothing, after the structure of the function has been set up
/// (`ActionLateDoNothing`).
pub struct ActionLateDoNothing;

/// For each input to `bl`, check if all other out edges go to the same out block as `bl`: would
/// removing `bl` create a redundant branch (`removingCreatesRedundancy`)?
fn removing_creates_redundancy(data: &Funcdata, bl: BlockId) -> bool {
    let blocks = &data.graph.blocks;
    let outbl = blocks[bl].out_block(0);
    for e in blocks[bl].in_edges() {
        let inbl = e.point;
        if blocks[inbl].size_out() == 1 {
            continue;
        }
        let all_lead_to_out = (0..blocks[inbl].size_out()).all(|c| {
            let curbl = blocks[inbl].out_block(c);
            curbl == bl || curbl == outbl // This edge goes to outbl (possibly via bl)
        });
        if all_lead_to_out {
            return true;
        }
    }
    false
}

impl ActionLeaf for ActionLateDoNothing {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let g = data.basic_blocks();
        let n = data.graph.blocks.graph_size(g);
        let mut remove_list = Vec::new();
        for i in 0..n {
            let bb = data.graph.blocks.graph_block(g, i);
            if !data.graph.blocks[bb].is_delayed_donothing() {
                continue;
            }
            if !data.graph.blocks.is_do_nothing(bb, &data.graph.ir.obank) {
                continue;
            }
            if removing_creates_redundancy(data, bb) {
                continue;
            }
            let blocks = &data.graph.blocks;
            if blocks[bb].size_out() == 1 && blocks[bb].out_block(0) == bb {
                // Infinite loop
                if !blocks[bb].is_donothing_loop() {
                    let start = blocks.get_start(bb);
                    data.graph.blocks[bb].set_donothing_loop();
                    data.warning("Do nothing block with infinite loop", start);
                }
            } else if blocks.unblocked_multi(bb, 0, &data.graph.ir) {
                remove_list.push(bb);
            }
        }
        let mut count = 0;
        for bb in remove_list {
            // C++ decides on every block of the list before removing any. Two blocks that are
            // the only two out edges of a branch and flow to the same block each pass that test
            // alone; removing both leaves a branch with two edges to one block, which no
            // structure can absorb ("Could not finish collapsing block structure"). So the
            // conditions are tested again against the graph as the earlier removals left it.
            if removing_creates_redundancy(data, bb) || !data.graph.blocks.unblocked_multi(bb, 0, &data.graph.ir) {
                continue;
            }
            data.remove_do_nothing_block(env, bb)?;
            count += 1;
        }
        Ok(count)
    }
}

/// Remove redundant branches, and splice blocks that flow only into each other (`ActionRedundBranch`).
pub struct ActionRedundBranch;

impl ActionLeaf for ActionRedundBranch {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let g = data.basic_blocks();
        let mut count = 0;
        let mut i = 0usize;
        while i < data.graph.blocks.graph_size(g) {
            let bb = data.graph.blocks.graph_block(g, i);
            i += 1;
            let blocks = &data.graph.blocks;
            if blocks[bb].size_out() == 0 {
                continue;
            }
            let bl = blocks[bb].out_block(0);
            if blocks[bb].size_out() == 1 {
                if blocks[bl].size_in() == 1 && !blocks[bl].is_entry_point() && !blocks[bb].is_switch_out() {
                    // Do not splice block coming from single exit switch as this prevents possible
                    // second stage recovery
                    data.splice_block_basic(&env.view(), bb)?;
                    count += 1;
                    i = 0; // This will remove one block, so reset i
                }
                continue;
            }
            // Are all exits to the same block? (bl)
            if (1..blocks[bb].size_out()).any(|j| blocks[bb].out_block(j) != bl) {
                continue;
            }
            data.remove_branch(env, bb, 1)?; // Remove the branch instruction
            count += 1;
        }
        Ok(count)
    }
}

/// Remove the branch of a `CBRANCH` whose condition is a constant (`ActionDeterminedBranch`).
pub struct ActionDeterminedBranch;

impl ActionLeaf for ActionDeterminedBranch {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let g = data.basic_blocks();
        let mut count = 0;
        let mut i = 0usize;
        while i < data.graph.blocks.graph_size(g) {
            let bb = data.graph.blocks.graph_block(g, i);
            i += 1;
            let Some(cbranch) = data.graph.blocks.last_op_of(bb) else { continue };
            let obank = &data.graph.ir.obank;
            if obank[cbranch].code() != OpCode::CpuiCbranch {
                continue;
            }
            let Some(cond) = obank[cbranch].input(1) else { continue };
            let cvn = &data.graph.ir.vbank[cond];
            if !cvn.is_constant() {
                continue;
            }
            let val = cvn.offset();
            let num = if (val != 0) != obank[cbranch].is_boolean_flip() { 0 } else { 1 };
            data.remove_branch(env, bb, num)?;
            count += 1;
        }
        Ok(count)
    }
}

/// Clear the function's input prototype so it is derived afresh, for normalization
/// (`ActionNormalizeSetup`).
pub struct ActionNormalizeSetup;

impl ActionLeaf for ActionNormalizeSetup {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let fp = data.func_proto_mut();
        fp.clear_input(env);
        fp.set_model_lock(false); // This will cause the model to get reevaluated
        fp.set_output_lock(false, env);
        // FIXME of the C++: this should save and restore symbols, model, and state
        Ok(0)
    }
}

/// Synchronize the symbols of the local scope with the varnodes (`ActionMappedLocalSync`).
pub struct ActionMappedLocalSync;

impl ActionLeaf for ActionMappedLocalSync {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let Some(l1) = data.scope_local() else { return Ok(0) };
        let mut count = 0;
        if data.sync_varnodes_with_symbols(env, l1, true, true)? {
            count += 1;
        }
        if env.db.local_scope(l1).is_some_and(|l| l.has_overlap_problems()) {
            data.warning_header("Could not reconcile some variable overlaps");
        }
        Ok(count)
    }
}

/// Insert the values of tracked registers and the entry injection at the start of the function
/// (`ActionConstbase`).
pub struct ActionConstbase;

impl ActionLeaf for ActionConstbase {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let g = data.basic_blocks();
        if data.graph.blocks.graph_size(g) == 0 {
            return Ok(0); // No blocks
        }
        // Get start block, which is constructed to have nothing falling into it
        let bb = data.graph.blocks.graph_block(g, 0);
        let start: Address = data.graph.blocks.get_start(bb);
        if let Some(injectid) = data.func_proto().inject_upon_entry(&env.view()) {
            if injectid >= 0 {
                let first = data.graph.blocks.first_op_of(bb);
                data.do_live_inject(env, injectid, start, bb, first)?;
            }
        }
        let trackset = env.arch.context().tracked_set(&data.address());
        for ctx in &trackset {
            let addr = Address::new(ctx.loc.space, ctx.loc.offset);
            let op = data.new_op(1, start);
            data.new_varnode_out(env, ctx.loc.size as i32, &addr, op)?;
            let vnin = data.new_constant(env, ctx.loc.size as i32, ctx.val)?;
            data.op_set_opcode(op, OpCode::CpuiCopy);
            data.op_set_input(env, op, vnin, 0)?;
            data.op_insert_begin(op, bb)?;
        }
        Ok(0)
    }
}
