//! The flows into a block of the simple block model.

use crate::program::model::block::code_block_impl::CodeBlockImpl;
use crate::program::model::block::flow_view::FlowView;
use crate::program::model::block::simple_block_model::{block_or_data_block, BlockReference, SimpleBlockModel};
use crate::program::model::symbol::{RefType, Reference};
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// The flows into `block`: flow references to any of its entry points, computed flows reaching
/// it through a pointer, and the fall-from. Port of `SimpleSourceReferenceIterator` (indirect
/// flows are always followed, as `SimpleBlockModel.followIndirectFlows` is `true`).
pub(super) fn sources(
    model: &SimpleBlockModel,
    block: &CodeBlockImpl,
    monitor: &dyn TaskMonitor,
) -> Result<Vec<BlockReference>, CancelledException> {
    let view = model.handles().lock();
    let kind = model.kind();
    let start = block.min_address();
    let instr = view.instruction_at(&start);
    let mut out = Vec::new();

    let mut push = |view: &FlowView<'_>, flow_type: RefType, reference: &crate::program::model::address::Address, referent| {
        let source_block = block_or_data_block(view, kind, &referent, monitor)?;
        out.push(BlockReference {
            source_block,
            destination_block: block.clone(),
            flow_type,
            reference: reference.clone(),
            referent,
        });
        Ok::<(), CancelledException>(())
    };

    // references to every entry point (more than one is a very special case)
    for entry in block.start_addresses() {
        for r in view.references_to(entry) {
            monitor.check_cancelled()?;
            let ref_type = r.reference_type();
            if ref_type.is_flow() {
                push(&view, ref_type, entry, r.from_address())?;
            } else if instr.is_some() || start.is_external_address() {
                // possible indirection: flows through a pointer that references this block
                let Some(data) = view.data_containing(&r.from_address()) else { continue };
                for pointer_ref in view.references_to(data.address()) {
                    monitor.check_cancelled()?;
                    let rt = pointer_ref.reference_type();
                    if rt != RefType::Indirection && rt != RefType::Read {
                        continue;
                    }
                    let from = pointer_ref.from_address();
                    let Some(from_instr) = view.instruction_at(&from) else { continue };
                    if rt == RefType::Read && !from_instr.flow_type.is_computed() {
                        continue;
                    }
                    let flow = if from_instr.flow_type.is_call() { RefType::ComputedCall } else { RefType::ComputedJump };
                    push(&view, flow, &r.to_address(), from)?;
                }
            }
        }
    }

    // the single fall-from of an instruction block
    if let Some(instr) = &instr {
        if let Some(fall_from) = view.fall_from(instr) {
            push(&view, RefType::FallThrough, &start, fall_from)?;
        }
    }
    Ok(out)
}
