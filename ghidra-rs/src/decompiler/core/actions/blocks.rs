//! The structuring actions of `blockaction.cc`: `ActionBlockStructure`, `ActionFinalStructure`,
//! `ActionPreferComplement`, `ActionStructureTransform`, `ActionReturnSplit` and `ActionNodeJoin`.
//! (`ActionNormalizeBranches` was ported with the base actions.)

use crate::decompiler::core::action::ActionLeaf;
use crate::decompiler::core::blockaction::{CollapseStructure, ConditionalJoin};
use crate::decompiler::core::error::CoreError;
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{BlockId, BlockType};
use crate::decompiler::opcodes::op_code::OpCode;

use super::lifecycle::LeafResult;

/// Structure the control-flow graph into `if`, `while`, `switch` and the like (`ActionBlockStructure`).
pub struct ActionBlockStructure;

impl ActionLeaf for ActionBlockStructure {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let sblocks = data.structure();
        // Check if already structured
        if data.graph.blocks.graph_size(sblocks) != 0 {
            return Ok(0);
        }
        data.install_switch_defaults();
        let bblocks = data.basic_blocks();
        data.graph.blocks.build_copy(sblocks, bblocks)?;
        let tables = data.switch_jumps()?;
        let mut collapse = CollapseStructure::new(sblocks, env.arch.max_implied_ref()).with_jump_tables(tables);
        collapse.collapse_all(&mut data.graph)?;
        Ok(collapse.change_count())
    }
}

/// Final steps before printing: order the blocks, finalize `for` loops and switches, add `break`
/// and `goto` statements and fix labels (`ActionFinalStructure`).
pub struct ActionFinalStructure;

impl ActionLeaf for ActionFinalStructure {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let graph = data.structure();
        {
            let g = &mut data.graph;
            g.blocks.order_blocks(graph, &g.ir.obank);
        }
        let for_loops = env.arch.analyze_for_loops();
        data.with_structure_edits(env, for_loops, |g, edits| g.finalize_printing(graph, edits))?;
        data.graph.blocks.scope_break(graph, -1, -1); // Put in break statements
        data.graph.blocks.mark_unstructured(graph); // Put in gotos
        data.graph.blocks.mark_label_bump_up(graph, false); // Fix up labeling
        Ok(0)
    }
}

/// Make the choice between symmetric `if`/`else` structurings that flips the condition in place
/// (`ActionPreferComplement`). `allow_op_mods` says whether ops may be modified.
pub struct ActionPreferComplement {
    allow_op_mods: bool,
}

impl ActionPreferComplement {
    /// An action that may modify ops if `allow_op_mods`.
    pub fn new(allow_op_mods: bool) -> Self {
        ActionPreferComplement { allow_op_mods }
    }
}

impl ActionLeaf for ActionPreferComplement {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let graph = data.structure();
        if data.graph.blocks.graph_size(graph) == 0 {
            return Ok(0);
        }
        if data.graph.blocks[graph].has_final_transform() {
            return Ok(0);
        }
        let allow = self.allow_op_mods;
        let for_loops = env.arch.analyze_for_loops();
        let count = data.with_structure_edits(env, for_loops, |g, edits| {
            let mut vec: Vec<BlockId> = vec![graph];
            let mut pos = 0;
            let mut count = 0;
            while pos < vec.len() {
                let curbl = vec[pos];
                pos += 1;
                for &childbl in g.blocks.components(curbl) {
                    let bt = g.blocks[childbl].block_type();
                    if bt == BlockType::Copy || bt == BlockType::Basic {
                        continue;
                    }
                    vec.push(childbl);
                }
                if g.prefer_complement(curbl, allow, edits) {
                    count += 1;
                }
            }
            count
        })?;
        data.clear_dead_ops(); // Clear any ops deleted during this action
        Ok(count)
    }
}

/// Give the structured blocks a chance to transform themselves one last time
/// (`ActionStructureTransform`).
pub struct ActionStructureTransform {
    allow_op_moves: bool,
}

impl ActionStructureTransform {
    /// An action that may move ops if `allow_op_moves`.
    pub fn new(allow_op_moves: bool) -> Self {
        ActionStructureTransform { allow_op_moves }
    }
}

impl ActionLeaf for ActionStructureTransform {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let graph = data.structure();
        let allow = self.allow_op_moves;
        let for_loops = env.arch.analyze_for_loops();
        data.with_structure_edits(env, for_loops, |g, edits| g.final_transform(graph, allow, edits))?;
        Ok(0)
    }
}

/// Duplicate a `RETURN` block that several `goto`s jump to, so that each gets its own copy
/// (`ActionReturnSplit`).
pub struct ActionReturnSplit;

impl ActionReturnSplit {
    /// Gather all `goto` or `if` blocks that have a `goto` edge to the `RETURN` block `parent`.
    fn gather_return_gotos(data: &mut Funcdata, parent: BlockId) -> Vec<BlockId> {
        let blocks = &mut data.graph.blocks;
        let mut vec = Vec::new();
        for i in 0..blocks[parent].size_in() {
            let inb = blocks[parent].in_block(i);
            let mut bl = blocks[inb].copy_map();
            while let Some(b) = bl {
                if !blocks[b].is_mark() {
                    let mut ret: Option<BlockId> = None;
                    match blocks[b].block_type() {
                        BlockType::Goto => {
                            if blocks.goto_prints(b) {
                                ret = blocks.goto_target(b);
                            }
                        }
                        BlockType::If => {
                            // if this is an ifgoto block, get target, otherwise null
                            ret = blocks.if_goto_target(b);
                        }
                        _ => {}
                    }
                    if let Some(mut r) = ret {
                        while blocks[r].block_type() != BlockType::Basic {
                            let Some(s) = blocks.sub_block(r, 0) else { break };
                            r = s;
                        }
                        if r == parent {
                            blocks[b].set_mark();
                            vec.push(b);
                        }
                    }
                }
                bl = blocks[b].parent();
            }
        }
        vec
    }

    /// Is the `RETURN` block `b` free of anything but the return itself? Any other substantive
    /// operation makes the block too complicated to split.
    fn is_splittable(data: &Funcdata, b: BlockId) -> bool {
        for op in data.graph.blocks.iter_ops(b, &data.graph.ir.obank) {
            let o = &data.graph.ir.obank[op];
            match o.code() {
                OpCode::CpuiMultiequal => continue,
                OpCode::CpuiCopy | OpCode::CpuiReturn => {
                    for i in 0..o.num_input() {
                        let Some(vn) = o.input(i) else { continue };
                        let v = &data.graph.ir.vbank[vn];
                        if v.is_constant() || v.is_annotation() {
                            continue;
                        }
                        if v.is_free() {
                            return false;
                        }
                    }
                }
                _ => return false,
            }
        }
        true
    }
}

impl ActionLeaf for ActionReturnSplit {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let sblocks = data.structure();
        if data.graph.blocks.graph_size(sblocks) == 0 {
            return Ok(0); // Some other restructuring happened first
        }
        let mut splitedge: Vec<usize> = Vec::new();
        let mut retnode: Vec<BlockId> = Vec::new();
        let returns: Vec<_> = data.ops_by_code(OpCode::CpuiReturn).collect();
        for op in returns {
            if data.graph.ir.obank[op].is_dead() {
                continue;
            }
            let parent = data.graph.ir.obank[op]
                .parent()
                .ok_or_else(|| CoreError::low("RETURN without a block"))?;
            if data.graph.blocks[parent].size_in() <= 1 {
                continue;
            }
            if !Self::is_splittable(data, parent) {
                continue;
            }
            let gotoblocks = Self::gather_return_gotos(data, parent);
            if gotoblocks.is_empty() {
                continue;
            }
            let mut splitcount = 0;
            // splitedge will contain edges to be split, IN THE ORDER they will be split. So we start
            // from the biggest index so that edge removal won't change the index of remaining edges
            for i in (0..data.graph.blocks[parent].size_in()).rev() {
                let inb = data.graph.blocks[parent].in_block(i);
                let mut bl = data.graph.blocks[inb].copy_map();
                while let Some(b) = bl {
                    if data.graph.blocks[b].is_mark() {
                        splitedge.push(i);
                        retnode.push(parent);
                        bl = None;
                        splitcount += 1;
                    } else {
                        bl = data.graph.blocks[b].parent();
                    }
                }
            }
            for b in gotoblocks {
                data.graph.blocks[b].clear_mark(); // Clear our marks
            }
            // Can't split ALL in edges
            if data.graph.blocks[parent].size_in() == splitcount {
                splitedge.pop();
                retnode.pop();
            }
        }
        let mut count = 0;
        for (node, edge) in retnode.into_iter().zip(splitedge) {
            data.node_split(env, node, edge)?;
            count += 1;
        }
        Ok(count)
    }
}

/// Join two conditional branches that test the same condition (`ActionNodeJoin`).
pub struct ActionNodeJoin;

impl ActionLeaf for ActionNodeJoin {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let graph = data.basic_blocks();
        if data.graph.blocks.graph_size(graph) == 0 {
            return Ok(0);
        }
        let mut condjoin = ConditionalJoin::new();
        let mut count = 0;
        let mut i = 0;
        while i < data.graph.blocks.graph_size(graph) {
            let bb = data.graph.blocks.graph_block(graph, i);
            i += 1;
            if data.graph.blocks[bb].size_out() != 2 {
                continue;
            }
            let out1 = data.graph.blocks[bb].out_block(0);
            let out2 = data.graph.blocks[bb].out_block(1);
            let (leastout, inslot) = if data.graph.blocks[out1].size_in() < data.graph.blocks[out2].size_in() {
                (out1, data.graph.blocks[bb].out_rev_index(0))
            } else {
                (out2, data.graph.blocks[bb].out_rev_index(1))
            };
            if data.graph.blocks[leastout].size_in() == 1 {
                continue;
            }
            for j in 0..data.graph.blocks[leastout].size_in() {
                if j == inslot {
                    continue;
                }
                let bb2 = data.graph.blocks[leastout].in_block(j);
                if condjoin.matches(data, bb, bb2)? {
                    count += 1; // Indicate change has been made
                    condjoin.execute(data, env)?;
                    condjoin.clear();
                    break;
                }
            }
        }
        Ok(count)
    }
}
