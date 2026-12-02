//! `ActionNormalizeBranches` (`blockaction.cc`) and `ActionOutputPrototype` (`coreaction.cc`).

use crate::decompiler::core::action::ActionLeaf;
use crate::decompiler::core::error::CoreError;
use crate::decompiler::core::fspec::OutputTrial;
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::opcodes::op_code::OpCode;

use super::lifecycle::LeafResult;

/// Flip the conditions of `CBRANCH`s so that the branch is the more natural one
/// (`ActionNormalizeBranches`).
pub struct ActionNormalizeBranches;

impl ActionLeaf for ActionNormalizeBranches {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let g = data.basic_blocks();
        let mut count = 0;
        for i in 0..data.graph.blocks.graph_size(g) {
            let bb = data.graph.blocks.graph_block(g, i);
            if data.graph.blocks[bb].size_out() != 2 {
                continue;
            }
            let Some(cbranch) = data.graph.blocks.last_op_of(bb) else { continue };
            if data.graph.ir.obank[cbranch].code() != OpCode::CpuiCbranch {
                continue;
            }
            let mut fliplist = Vec::new();
            if data.op_flip_in_place_test(cbranch, &mut fliplist, true) != 0 {
                continue;
            }
            data.op_flip_in_place_execute(env, &fliplist)?;
            data.graph.blocks.flip_in_place_execute(bb, &mut data.graph.ir.obank);
            count += 1; // Indicate a change was made
        }
        data.clear_dead_ops(); // Clear any ops deleted by opFlipInPlaceExecute
        Ok(count)
    }
}

/// Update the prototype's return value from the first `RETURN` of the function
/// (`ActionOutputPrototype`).
pub struct ActionOutputPrototype;

impl ActionLeaf for ActionOutputPrototype {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let (typelocked, sizelocked) = {
            let view = env.view();
            let pe = view.params();
            match data.func_proto().output() {
                Some(o) => (o.is_type_locked(pe), o.is_size_type_locked(pe)),
                None => (false, false),
            }
        };
        if !typelocked || sizelocked {
            let trial = match data.get_first_return_op() {
                Some(op) if data.graph.ir.obank[op].num_input() > 1 => {
                    let vn =
                        data.graph.ir.obank[op].input(1).ok_or_else(|| CoreError::low("RETURN with a missing input"))?;
                    let (addr, size) = (data.graph.ir.vbank[vn].addr(), data.graph.ir.vbank[vn].size());
                    let ty = if data.is_high_on() {
                        match data.high_of(vn) {
                            Some(h) => data.high_type_of(&env.view(), h)?,
                            None => data.graph.ir.vbank[vn].ty(),
                        }
                    } else {
                        data.graph.ir.vbank[vn].ty()
                    };
                    Some(OutputTrial { addr, size, ty })
                }
                _ => None,
            };
            if data.is_high_on() {
                data.func_proto_mut().update_output_types(trial.as_ref(), env)?;
            } else {
                data.func_proto_mut().update_output_no_types(trial.as_ref(), env)?;
            }
        }
        Ok(0)
    }
}
