//! The flows out of a block of the simple block model.

use crate::program::database::code::listing_store::DefinedData;
use crate::program::model::address::Address;
use crate::program::model::block::code_block_impl::CodeBlockImpl;
use crate::program::model::block::flow_view::FlowView;
use crate::program::model::block::simple_block_model::{
    block_or_data_block, data_block, first_code_block_containing, flow_type, BlockModelKind, BlockReference,
    SimpleBlockModel,
};
use crate::program::model::symbol::{RefType, Reference};
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// The flows out of `block`: the flow references of its instructions (indirections resolved
/// through the pointer), implied indirection for a computed flow with no references, and the
/// fall-through into the following block. Port of `SimpleDestReferenceIterator` (indirect flows
/// are always followed; external blocks are not modelled, so external destinations are skipped
/// as Java does without `includeExternals`).
pub(super) fn destinations(
    model: &SimpleBlockModel,
    block: &CodeBlockImpl,
    monitor: &dyn TaskMonitor,
) -> Result<Vec<BlockReference>, CancelledException> {
    let view = model.handles().lock();
    let kind = model.kind();
    let start = block.min_address();
    let end = block.max_address();
    if start.is_external_address() {
        return Ok(Vec::new());
    }
    let mut out: Vec<BlockReference> = Vec::new();

    // the references from every address of the block, in address order
    let mut sources: Vec<Address> = view.references.source_addresses(&start, &end).cloned().collect();
    sources.dedup();
    for from_addr in sources {
        for r in view.references_from(&from_addr) {
            monitor.check_cancelled()?;
            let ref_type = r.reference_type();
            if !ref_type.is_flow() {
                continue;
            }
            if ref_type == RefType::Indirection {
                // indirect flow should be to a data pointer which references code
                let mut count = 0;
                if view.instruction_containing(&r.to_address()).is_none() {
                    if let Some(instr) = view.instruction_at(&from_addr) {
                        let flow = indirect_flow(&instr.flow_type);
                        count = follow_indirection(&view, kind, block, &r, flow, monitor, &mut out)?;
                    }
                }
                if count == 0 {
                    // improper indirection: keep the original reference
                    out.push(queue(&view, kind, block, &from_addr, &r.to_address(), RefType::Indirection, monitor)?);
                }
            } else {
                out.push(queue(&view, kind, block, &from_addr, &r.to_address(), ref_type, monitor)?);
            }
        }
    }

    // implied indirection when a computed flow has no destinations
    if out.is_empty() && flow_type(&view, block).is_computed() {
        if let Some(instr) = view.instruction_containing(&end) {
            let instr = view.skip_back_over_delay_slots(instr);
            let flow = indirect_flow(&instr.flow_type);
            for r in view.references_from(&instr.min) {
                follow_indirection(&view, kind, block, &r, flow, monitor, &mut out)?;
            }
        }
    }

    // the single fall-through destination
    if let Some(last) = view.instruction_containing(&end) {
        if let Some(next) = view.next_instruction(&last) {
            if let Some(addr) = view.fall_from(&next) {
                if addr <= end {
                    out.push(queue(&view, kind, block, &addr, &next.min, RefType::FallThrough, monitor)?);
                }
            }
        }
    }
    Ok(out)
}

fn indirect_flow(instruction_flow: &RefType) -> RefType {
    if instruction_flow.is_call() {
        RefType::ComputedCall
    } else {
        RefType::ComputedJump
    }
}

/// `queueDestReference` with the destination block resolved.
fn queue(
    view: &FlowView<'_>,
    kind: BlockModelKind,
    source: &CodeBlockImpl,
    from: &Address,
    to: &Address,
    flow_type: RefType,
    monitor: &dyn TaskMonitor,
) -> Result<BlockReference, CancelledException> {
    Ok(BlockReference {
        source_block: source.clone(),
        destination_block: block_or_data_block(view, kind, to, monitor)?,
        flow_type,
        reference: to.clone(),
        referent: from.clone(),
    })
}

/// Port of `followIndirection`: the code the pointer data at `src_ref`'s destination references,
/// as flows of type `flow`. Returns how many flows were found (destinations that are defined data
/// or external are skipped, as in Java, and not counted).
fn follow_indirection(
    view: &FlowView<'_>,
    kind: BlockModelKind,
    src_block: &CodeBlockImpl,
    src_ref: &crate::program::database::references::reference_store::ReferenceRecord,
    flow: RefType,
    monitor: &dyn TaskMonitor,
    out: &mut Vec<BlockReference>,
) -> Result<usize, CancelledException> {
    let Some(data) = view.data_containing(&src_ref.to_address()) else { return Ok(0) };
    let pointer: &DefinedData = data;
    let mut count = 0;
    for r in view.references_from(pointer.address()) {
        monitor.check_cancelled()?;
        let to = r.to_address();
        let mut destination = None;
        if to.is_memory_address() {
            if view.instruction_at(&to).is_some() {
                destination = first_code_block_containing(view, kind, &to, monitor)?;
            } else if view.data_at(&to).is_some() {
                // skip indirect defined-data destinations
                continue;
            }
        } else if to.is_external_address() {
            continue;
        }
        // no good destination block there: an artificial block at the bad destination
        let destination_block = destination.unwrap_or_else(|| data_block(&to, &to));
        out.push(BlockReference {
            source_block: src_block.clone(),
            destination_block,
            flow_type: flow,
            reference: to,
            referent: src_ref.from_address(),
        });
        count += 1;
    }
    Ok(count)
}
