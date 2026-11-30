//! The simple block model over a program's code and reference stores.

use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::block::code_block_impl::CodeBlockImpl;
use crate::program::model::block::flow_view::{FlowView, Instr, ProgramHandles};
use crate::program::model::block::simple_block_iterator::SimpleBlockIterator;
use crate::program::model::block::{simple_dest_reference_iterator, simple_source_reference_iterator};
use crate::program::model::symbol::{RefType, Symbol, SymbolTable};
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// Display name of the simple block model. Port of `SimpleBlockModel.NAME`.
pub const NAME: &str = "Simple Block";

/// Which of the two block-end rules a [`SimpleBlockModel`] applies (Java's `BasicBlockModel`
/// is a `SimpleBlockModel` overriding only `hasEndOfBlockFlow`: a closed set, so an enum).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockModelKind {
    /// `SimpleBlockModel`: any non-fallthrough instruction, or one with a flow reference, ends
    /// a block (calls included).
    Simple,
    /// `BasicBlockModel`: only jumps and terminators end a block (calls do not).
    Basic,
}

/// The simple block model.
///
/// Each block is made of contiguous instructions in address order:
/// 1. any instruction with a label (or any reference to it) starts a block;
/// 2. an instruction that can change control flow ends one;
/// 3. all other instructions fall through to the next;
/// 4. unreachable, unlabeled code starts a block too.
///
/// Port of `ghidra.program.model.block.SimpleBlockModel` (and, with
/// [`BlockModelKind::Basic`], `BasicBlockModel`). It reads the program's [`ListingStore`],
/// [`ReferenceStore`] and symbol table through shared handles, locking them per query, and
/// returns owned [`CodeBlockImpl`] values; blocks are recomputed from the stores on each query
/// (Java's `foundBlockMap` is only a cache of that computation).
///
/// Left out: `includeExternals` and `ExtCodeBlockImpl` (external blocks), the deprecated
/// `getNumSources`/`getNumDestinations` (use the length of [`sources`](Self::sources) /
/// [`destinations`](Self::destinations)), and the `CodeBlockModel`/`CodeBlock` trait surface, which
/// this model does not implement: the other block models still use those traits.
///
/// [`ListingStore`]: crate::program::database::code::listing_store::ListingStore
/// [`ReferenceStore`]: crate::program::database::references::reference_store::ReferenceStore
#[derive(Clone)]
pub struct SimpleBlockModel {
    handles: ProgramHandles,
    kind: BlockModelKind,
}

/// A flow between two blocks. Port of `CodeBlockReferenceImpl`, with both blocks resolved.
///
/// A flow whose far end has no code or data block there gets the artificial one-address data
/// block Java creates (`createSimpleDataBlock`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockReference {
    /// The block flowed from.
    pub source_block: CodeBlockImpl,
    /// The block flowed to.
    pub destination_block: CodeBlockImpl,
    /// How control flows.
    pub flow_type: RefType,
    /// The address in the destination block that is referenced (`getReference`).
    pub reference: Address,
    /// The address in the source block that causes the flow (`getReferent`).
    pub referent: Address,
}

impl BlockReference {
    /// The source block's first entry point. Port of `getSourceAddress`.
    pub fn source_address(&self) -> &Address {
        self.source_block.first_start_address()
    }

    /// The destination block's first entry point. Port of `getDestinationAddress`.
    pub fn destination_address(&self) -> &Address {
        self.destination_block.first_start_address()
    }
}

impl SimpleBlockModel {
    /// The simple block model of `program`. Port of `new SimpleBlockModel(program)`.
    pub fn new(program: &ProgramDB) -> Self {
        SimpleBlockModel { handles: ProgramHandles::of(program), kind: BlockModelKind::Simple }
    }

    /// The basic block model of `program`. Port of `new BasicBlockModel(program)`.
    pub fn new_basic(program: &ProgramDB) -> Self {
        SimpleBlockModel { handles: ProgramHandles::of(program), kind: BlockModelKind::Basic }
    }

    /// Which block-end rule this model applies.
    pub fn kind(&self) -> BlockModelKind {
        self.kind
    }

    /// The model's name: [`NAME`], or `"Basic Block"`. Port of `getName()`.
    pub fn name(&self) -> &'static str {
        match self.kind {
            BlockModelKind::Simple => NAME,
            BlockModelKind::Basic => crate::program::model::block::basic_block_model::NAME,
        }
    }

    /// Port of `allowsBlockOverlap`: never.
    pub fn allows_block_overlap(&self) -> bool {
        false
    }

    /// Port of `externalsIncluded`: external blocks are not modelled, so never.
    pub fn externals_included(&self) -> bool {
        false
    }

    pub(super) fn handles(&self) -> &ProgramHandles {
        &self.handles
    }

    /// The block starting at `addr`, or `None`. Port of `getCodeBlockAt`.
    ///
    /// # Errors
    /// [`CancelledException`] if the monitor is cancelled while walking the block.
    pub fn code_block_at(&self, addr: &Address, monitor: &dyn TaskMonitor) -> Result<Option<CodeBlockImpl>, CancelledException> {
        code_block_at(&self.handles.lock(), self.kind, addr, monitor)
    }

    /// The first block containing `addr`. Port of `getFirstCodeBlockContaining`.
    pub fn first_code_block_containing(
        &self,
        addr: &Address,
        monitor: &dyn TaskMonitor,
    ) -> Result<Option<CodeBlockImpl>, CancelledException> {
        first_code_block_containing(&self.handles.lock(), self.kind, addr, monitor)
    }

    /// All blocks containing `addr` (at most one). Port of `getCodeBlocksContaining(Address)`.
    pub fn code_blocks_containing(&self, addr: &Address, monitor: &dyn TaskMonitor) -> Result<Vec<CodeBlockImpl>, CancelledException> {
        Ok(self.first_code_block_containing(addr, monitor)?.into_iter().collect())
    }

    /// The instruction blocks of the program's memory, in address order. Port of
    /// `getCodeBlocks(TaskMonitor)`.
    pub fn code_blocks<'m>(&'m self, monitor: &'m dyn TaskMonitor) -> SimpleBlockIterator<'m> {
        SimpleBlockIterator::over_memory(self, monitor)
    }

    /// The instruction blocks overlapping `set`, in address order. Port of
    /// `getCodeBlocksContaining(AddressSetView, TaskMonitor)`.
    pub fn code_blocks_overlapping<'m>(&'m self, set: &dyn AddressSetView, monitor: &'m dyn TaskMonitor) -> SimpleBlockIterator<'m> {
        SimpleBlockIterator::new(self, AddressSet::from_set(set), monitor)
    }

    /// Whether the instruction at `addr` starts a block (a block cached at `addr` in Java is
    /// always one of these). Port of the public `isBlockStart(Instruction)` and protected
    /// `isBlockStart(Address)` (defined data starts a block too).
    pub fn is_block_start(&self, addr: &Address) -> bool {
        let view = self.handles.lock();
        match view.instruction_at(addr) {
            Some(instr) => is_block_start(&view, self.kind, &instr),
            None => view.data_at(addr).is_some(),
        }
    }

    /// The block's label at its first entry point, else the address. Port of `getName(CodeBlock)`.
    pub fn block_name(&self, block: &CodeBlockImpl) -> String {
        let start = block.first_start_address();
        let symbols = self.handles.symbols().read().unwrap_or_else(|p| p.into_inner());
        match symbols.get_primary_symbol(start) {
            Ok(Some(symbol)) => symbol.get_name().to_string(),
            _ => start.to_string(),
        }
    }

    /// In general how control flows out of `block`. Port of `getFlowType(CodeBlock)`.
    pub fn flow_type(&self, block: &CodeBlockImpl) -> RefType {
        flow_type(&self.handles.lock(), block)
    }

    /// The flows into `block`. Port of `getSources(CodeBlock, TaskMonitor)`.
    pub fn sources(&self, block: &CodeBlockImpl, monitor: &dyn TaskMonitor) -> Result<Vec<BlockReference>, CancelledException> {
        simple_source_reference_iterator::sources(self, block, monitor)
    }

    /// The flows out of `block`. Port of `getDestinations(CodeBlock, TaskMonitor)`.
    pub fn destinations(&self, block: &CodeBlockImpl, monitor: &dyn TaskMonitor) -> Result<Vec<BlockReference>, CancelledException> {
        simple_dest_reference_iterator::destinations(self, block, monitor)
    }
}

/// Port of `hasEndOfBlockFlow` (the one method `BasicBlockModel` overrides).
pub(super) fn has_end_of_block_flow(view: &FlowView<'_>, kind: BlockModelKind, instr: &Instr) -> bool {
    match kind {
        BlockModelKind::Simple => instr.flow_type != RefType::FallThrough || view.has_flow_references_from(&instr.min),
        BlockModelKind::Basic => {
            if instr.flow_type.is_jump() || instr.flow_type.is_terminal() {
                return true;
            }
            view.references_from(&instr.min).iter().any(|r| {
                let t = crate::program::model::symbol::Reference::reference_type(r);
                t.is_jump() || t.is_terminal()
            })
        }
    }
}

/// The artificial block at one address that Java makes for flows to nowhere
/// (`createSimpleDataBlock(addr, addr)`).
pub(super) fn data_block(start: &Address, end: &Address) -> CodeBlockImpl {
    CodeBlockImpl::new(vec![start.clone()], AddressSet::from_start_end(start.clone(), end.clone()))
}

/// The block containing `addr`, else the artificial block at `addr` (what
/// `CodeBlockReferenceImpl.getBlock` resolves a missing end to).
pub(super) fn block_or_data_block(
    view: &FlowView<'_>,
    kind: BlockModelKind,
    addr: &Address,
    monitor: &dyn TaskMonitor,
) -> Result<CodeBlockImpl, CancelledException> {
    Ok(first_code_block_containing(view, kind, addr, monitor)?.unwrap_or_else(|| data_block(addr, addr)))
}

fn is_block_start(view: &FlowView<'_>, kind: BlockModelKind, instr: &Instr) -> bool {
    let fall_from = view.fall_from(instr);
    is_block_start_after(view, kind, instr, fall_from.as_ref())
}

/// Port of the private `isBlockStart(Instruction, Address fallFrom)`.
fn is_block_start_after(view: &FlowView<'_>, kind: BlockModelKind, instr: &Instr, fall_from: Option<&Address>) -> bool {
    let offcut_before = |addr: &Address| {
        addr.subtract_no_wrap(1)
            .ok()
            .and_then(|before| view.instruction_containing(&before))
            .is_some_and(|chk| chk.max >= *addr)
    };
    let Some(fall_from) = fall_from else {
        // no fall-from: an instruction inside another is not a start
        return !offcut_before(&instr.min);
    };
    let Some(previous) = view.instruction_containing(fall_from) else { return true };
    // blocks never start on a delay-slot instruction that has a fall-from
    if instr.in_delay_slot {
        return false;
    }
    if offcut_before(&previous.min) {
        return true;
    }
    if view.has_symbol(&instr.min) {
        return true;
    }
    !previous.has_fallthrough || has_end_of_block_flow(view, kind, &previous)
}

/// Port of the private `getCodeBlockAt(Instruction, TaskMonitor)`: the block whose first
/// instruction is `instr` (a block start).
fn block_at_instruction(
    view: &FlowView<'_>,
    kind: BlockModelKind,
    instr: Instr,
    monitor: &dyn TaskMonitor,
) -> Result<CodeBlockImpl, CancelledException> {
    let begin = instr.min.clone();
    let mut end = instr.max.clone();
    let mut additional: Vec<Address> = Vec::new();
    let mut cur = instr;

    // skip past fall-through instructions until a block start or a flow
    while cur.has_fallthrough && !has_end_of_block_flow(view, kind, &cur) {
        monitor.check_cancelled()?;
        let Some(fall_thru) = cur.fall_through.clone() else { break };
        let Some(next) = view.instruction_at(&fall_thru) else { break };
        if view.has_symbol(&fall_thru) {
            break;
        }
        end = next.max.clone();
        cur = next;
    }
    let exit_pt = cur.min.clone();

    if cur.delay_slot_depth != 0 {
        // delay slots belong to the block; a label on one adds an entry point
        let mut slots = cur.delay_slot_depth;
        while slots > 0 {
            let Some(next) = view.next_instruction(&cur) else { break };
            slots -= 1;
            end = next.max.clone();
            if view.has_symbol(&next.min) {
                additional.push(next.min.clone());
            }
            cur = next;
        }
    } else if let Ok(mut addr) = exit_pt.add_no_wrap(1) {
        // labeled offcut instructions within the last instruction
        while addr <= end {
            if view.symbols.has_stored_symbol(&addr) {
                if let Some(oc) = view.instruction_at(&addr) {
                    if oc.max > end {
                        additional.push(addr.clone());
                        end = oc.max;
                    }
                }
            }
            match addr.add_no_wrap(1) {
                Ok(next) => addr = next,
                Err(_) => break,
            }
        }
    }

    let mut starts = vec![begin.clone()];
    starts.extend(additional);
    Ok(CodeBlockImpl::new(starts, AddressSet::from_start_end(begin, end)))
}

pub(super) fn code_block_at(
    view: &FlowView<'_>,
    kind: BlockModelKind,
    addr: &Address,
    monitor: &dyn TaskMonitor,
) -> Result<Option<CodeBlockImpl>, CancelledException> {
    if addr.is_external_address() {
        return Ok(None);
    }
    if let Some(instr) = view.instruction_at(addr) {
        if is_block_start(view, kind, &instr) {
            return Ok(Some(block_at_instruction(view, kind, instr, monitor)?));
        }
        // a secondary entry point
        if view.symbols.has_stored_symbol(addr) {
            return first_code_block_containing(view, kind, addr, monitor);
        }
        return Ok(None);
    }
    Ok(view.data_at(addr).map(|data| data_block(addr, &data.max_address())))
}

pub(super) fn first_code_block_containing(
    view: &FlowView<'_>,
    kind: BlockModelKind,
    addr: &Address,
    monitor: &dyn TaskMonitor,
) -> Result<Option<CodeBlockImpl>, CancelledException> {
    if addr.is_external_address() {
        return Ok(None);
    }
    if let Some(mut instr) = view.instruction_containing(addr) {
        // search backwards until the instruction that starts the block
        let mut fall_from = view.fall_from(&instr);
        while !is_block_start_after(view, kind, &instr, fall_from.as_ref()) {
            monitor.check_cancelled()?;
            // an invalid delay-slot or offcut instruction (Java warns): step back one address
            let from = match fall_from.take() {
                Some(from) => from,
                None => match instr.min.subtract_no_wrap(1) {
                    Ok(before) => before,
                    Err(_) => break,
                },
            };
            let Some(prev) = view.instruction_containing(&from) else { break };
            fall_from = view.fall_from(&prev);
            instr = prev;
        }
        return Ok(Some(block_at_instruction(view, kind, instr, monitor)?));
    }
    if let Some(data) = view.data_containing(addr) {
        let start = data.address().clone();
        return code_block_at(view, kind, &start, monitor);
    }
    Ok(None)
}

pub(super) fn flow_type(view: &FlowView<'_>, block: &CodeBlockImpl) -> RefType {
    if let Some(instr) = view.instruction_containing(&block.max_address()) {
        let instr = view.skip_back_over_delay_slots(instr);
        let mut flow = instr.flow_type;
        if block.start_addresses().len() > 1 {
            // a second entry point makes the flow conditional
            flow = match flow {
                RefType::UnconditionalCall => RefType::ConditionalCall,
                RefType::UnconditionalJump => RefType::ConditionalJump,
                f if f.is_terminal() => RefType::ConditionalTerminator,
                f => f,
            };
        } else if flow.is_fallthrough() {
            // the type of the first flow reference
            if let Some(r) = view
                .references_from(&instr.min)
                .iter()
                .map(crate::program::model::symbol::Reference::reference_type)
                .find(|t| t.is_flow())
            {
                flow = r;
            }
        }
        return flow;
    }
    if view.data_containing(&block.min_address()).is_some() {
        return RefType::Indirection;
    }
    RefType::Invalid
}
