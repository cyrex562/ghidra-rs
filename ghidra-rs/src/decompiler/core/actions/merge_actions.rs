//! The actions of `coreaction.cc` / `coreaction.hh` that only call the merge and symbol routines
//! of `Funcdata`: `ActionAssignHigh`, `ActionMarkIndirectOnly`, `ActionMergeRequired`,
//! `ActionMergeAdjacent`, `ActionMergeCopy`, `ActionMergeMultiEntry`, `ActionMergeType`,
//! `ActionHideShadow`, `ActionDominantCopy`, `ActionCopyMarker`, `ActionDynamicSymbols` and
//! `ActionMapGlobals`.

use std::collections::HashSet;

use crate::decompiler::core::action::ActionLeaf;
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::{HighId, VarnodeId};
use crate::decompiler::opcodes::op_code::OpCode;

use super::lifecycle::LeafResult;
use super::TypeOpCache;

/// Assign initial high-level variables to each varnode (`ActionAssignHigh`).
pub struct ActionAssignHigh;

impl ActionLeaf for ActionAssignHigh {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        data.set_high_level(&env.view())?;
        Ok(0)
    }
}

/// Mark illegal varnode inputs used only in `INDIRECT` ops (`ActionMarkIndirectOnly`).
pub struct ActionMarkIndirectOnly;

impl ActionLeaf for ActionMarkIndirectOnly {
    fn apply(&mut self, data: &mut Funcdata, _env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        data.mark_indirect_only();
        Ok(0)
    }
}

/// Make the required varnode merges dictated by `MULTIEQUAL`, `INDIRECT` and the address-tied
/// property (`ActionMergeRequired`).
pub struct ActionMergeRequired;

impl ActionLeaf for ActionMergeRequired {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        data.merge_addr_tied(env)?;
        data.group_partials(&env.view())?;
        data.merge_marker(env)?;
        Ok(0)
    }
}

/// Merge an op's input varnode into its output if they are at the same storage location
/// (`ActionMergeAdjacent`).
#[derive(Default)]
pub struct ActionMergeAdjacent {
    ops: TypeOpCache,
}

impl ActionLeaf for ActionMergeAdjacent {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let ops = self.ops.get(env);
        data.merge_adjacent(env, ops)?;
        Ok(0)
    }
}

/// Merge the input and output varnodes of a `COPY` (`ActionMergeCopy`).
pub struct ActionMergeCopy;

impl ActionLeaf for ActionMergeCopy {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        data.merge_opcode(&env.view(), OpCode::CpuiCopy)?;
        Ok(0)
    }
}

/// Merge varnodes of symbols with multiple entries (`ActionMergeMultiEntry`).
pub struct ActionMergeMultiEntry;

impl ActionLeaf for ActionMergeMultiEntry {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        data.merge_multi_entry(env)?;
        Ok(0)
    }
}

/// Merge varnodes of the same data-type if they do not hold different values at the same time
/// (`ActionMergeType`).
pub struct ActionMergeType;

impl ActionLeaf for ActionMergeType {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        data.merge_by_datatype(&env.view())?;
        Ok(0)
    }
}

/// Hide shadow copies of variables from the output (`ActionHideShadow`).
pub struct ActionHideShadow;

impl ActionLeaf for ActionHideShadow {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let vbank = &data.graph.ir.vbank;
        // Inputs and written varnodes (`beginDef()` .. `endDef(written)`).
        let vns: Vec<VarnodeId> = vbank.iter_def().filter(|&v| !vbank[v].is_free()).collect();
        let mut count = 0;
        let mut seen: HashSet<HighId> = HashSet::new();
        for vn in vns {
            let Some(high) = data.graph.ir.vbank.get(vn).and_then(|v| v.high()) else { continue };
            if !seen.insert(high) {
                continue; // `high->isMark()`
            }
            if data.hide_shadows(env, high)? {
                count += 1;
            }
        }
        Ok(count)
    }
}

/// Replace `COPY`s from the same source with a single dominant `COPY` (`ActionDominantCopy`).
pub struct ActionDominantCopy;

impl ActionLeaf for ActionDominantCopy {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        data.process_copy_trims(env)?;
        Ok(0)
    }
}

/// Mark `COPY` operations between varnodes representing the same object as non-printing
/// (`ActionCopyMarker`).
pub struct ActionCopyMarker;

impl ActionLeaf for ActionCopyMarker {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        data.mark_internal_copies(&env.view())?;
        Ok(0)
    }
}

/// Make the final attachments of dynamically mapped symbols to varnodes (`ActionDynamicSymbols`).
pub struct ActionDynamicSymbols;

impl ActionLeaf for ActionDynamicSymbols {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        let scope = data.local_scope_id()?;
        let entries: Vec<_> = env.db.scope(scope).dynamic_entries().to_vec();
        let mut count = 0;
        for entry in entries {
            if data.attempt_dynamic_mapping_late(env, entry)? {
                count += 1;
            }
        }
        Ok(count)
    }
}

/// Create symbols for any discovered global variables in the function (`ActionMapGlobals`).
pub struct ActionMapGlobals;

impl ActionLeaf for ActionMapGlobals {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> LeafResult {
        data.map_globals(env)?;
        Ok(0)
    }
}
