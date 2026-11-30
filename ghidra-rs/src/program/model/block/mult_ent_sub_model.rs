use std::collections::VecDeque;
use std::sync::Arc;

use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::block::code_block_impl::CodeBlockImpl;
use crate::program::model::block::simple_block_model::SimpleBlockModel;
use crate::program::model::block::subroutine_block_model::SubroutineBlockModel;
use crate::program::model::listing::listing::Listing;
use crate::program::model::symbol::{RefType, Symbol, SymbolTable};
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// Display name for this block model.
///
/// Stands in for `MultEntSubModel.NAME`.
pub const NAME: &str = "Multiple Entry";

/// Model-M: defines subroutines which do not share code with any other subroutine and may have
/// one or more entry points.
///
/// Each entry point represents either a source or called entry-point.
///
/// MODEL-M subroutines should be used to determine which subroutine(s) contains a particular
/// instruction. Since model-M subroutines yield the largest subroutines, they should be
/// particularly useful in the process of program slicing -- the process of splitting the program
/// into modules or subroutine cliques -- in order to begin to understand the structure and
/// functionality of the program.
///
/// Port of `ghidra.program.model.block.MultEntSubModel`. The subroutine-discovery algorithm
/// (`getAddressSetContaining`/`addDestinations`/`addSources`) and the found-subroutine cache it
/// relies on are private/protected implementation details of the Java class rather than part of
/// its public API, so they are not modeled here; only the public surface (plus the inherited
/// [`SubroutineBlockModel`]/`CodeBlockModel` contract) is captured.
pub trait MultEntSubModel: SubroutineBlockModel {
    /// Returns the listing associated with this block model.
    fn get_listing(&self) -> Arc<dyn Listing>;
}

/// A flow into or out of a model-M subroutine. Port of `CodeBlockReferenceImpl` as the
/// subroutine iterators build it: the end of the flow that is not the subroutine itself is
/// resolved through the model, and is `None` where the model has no block (Java's
/// `getSourceBlock`/`getDestinationBlock` answer `null` for a non-`SimpleBlockModel` there).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubroutineReference {
    /// The subroutine flowed from, if there is one at the referent.
    pub source_block: Option<CodeBlockImpl>,
    /// The subroutine flowed to, if there is one at the reference.
    pub destination_block: Option<CodeBlockImpl>,
    /// How control flows.
    pub flow_type: RefType,
    /// The address in the destination that is referenced (`getReference`).
    pub reference: Address,
    /// The address in the source that causes the flow (`getReferent`).
    pub referent: Address,
}

impl SubroutineReference {
    /// The source subroutine's first entry point, or the referent when there is none. Port of
    /// `getSourceAddress`.
    pub fn source_address(&self) -> &Address {
        self.source_block.as_ref().map_or(&self.referent, CodeBlockImpl::first_start_address)
    }

    /// The destination subroutine's first entry point, or the reference when there is none.
    /// Port of `getDestinationAddress`.
    pub fn destination_address(&self) -> &Address {
        self.destination_block.as_ref().map_or(&self.reference, CodeBlockImpl::first_start_address)
    }
}

/// The model-M (multiple entry) subroutine model over a program's stores.
///
/// Port of the concrete `ghidra.program.model.block.MultEntSubModel` (the [`MultEntSubModel`]
/// trait above is the older seam over `Listing`). A subroutine is the set of basic blocks
/// connected by jumps and fall-throughs; the entry points are its blocks that are called or have
/// no sources. It is built on the [`SimpleBlockModel`] and recomputed from the stores on each
/// query (Java's `foundMSubs` is only a cache of that), and, like the simple model, returns owned
/// [`CodeBlockImpl`] values and answers `name`/`flow_type`/`sources`/`destinations` for a block
/// passed to it.
///
/// Left out: `includeExternals` and `ExtCodeBlockImpl` (external blocks are not modelled by the
/// simple model either, so an external address has no block), the deprecated
/// `getNumSources`/`getNumDestinations` (use the length of [`sources`](Self::sources) /
/// [`destinations`](Self::destinations)), the `Msg.warn` for a subroutine without an entry point
/// (the lowest address is used, as Java does), and the `CodeBlockModel` trait surface.
#[derive(Clone)]
pub struct MultEntModel {
    blocks: SimpleBlockModel,
}

impl MultEntModel {
    /// The model-M model of `program`. Port of `new MultEntSubModel(program)`.
    pub fn new(program: &ProgramDB) -> Self {
        MultEntModel { blocks: SimpleBlockModel::new(program) }
    }

    /// The model's name, [`NAME`]. Port of `getName()`.
    pub fn name(&self) -> &'static str {
        NAME
    }

    /// Port of `allowsBlockOverlap`: never.
    pub fn allows_block_overlap(&self) -> bool {
        false
    }

    /// Port of `externalsIncluded`: external blocks are not modelled, so never.
    pub fn externals_included(&self) -> bool {
        false
    }

    /// The basic block model subroutines are made of. Port of `getBasicBlockModel`.
    pub fn basic_block_model(&self) -> &SimpleBlockModel {
        &self.blocks
    }

    /// The subroutine with an entry point at `addr`, or `None`. Port of `getCodeBlockAt`.
    ///
    /// # Errors
    /// [`CancelledException`] if the monitor is cancelled while following flow.
    pub fn code_block_at(&self, addr: &Address, monitor: &dyn TaskMonitor) -> Result<Option<CodeBlockImpl>, CancelledException> {
        Ok(self.address_set_containing(addr, monitor)?.filter(|b| b.start_addresses().contains(addr)))
    }

    /// The subroutine containing `addr`, or `None` if there is no instruction there. Port of
    /// `getFirstCodeBlockContaining`.
    ///
    /// # Errors
    /// [`CancelledException`] if the monitor is cancelled while following flow.
    pub fn first_code_block_containing(
        &self,
        addr: &Address,
        monitor: &dyn TaskMonitor,
    ) -> Result<Option<CodeBlockImpl>, CancelledException> {
        self.address_set_containing(addr, monitor)
    }

    /// All subroutines containing `addr` (at most one). Port of
    /// `getCodeBlocksContaining(Address, TaskMonitor)`.
    pub fn code_blocks_containing(&self, addr: &Address, monitor: &dyn TaskMonitor) -> Result<Vec<CodeBlockImpl>, CancelledException> {
        Ok(self.first_code_block_containing(addr, monitor)?.into_iter().collect())
    }

    /// The subroutines of the program's initialized memory, in address order. Port of
    /// `getCodeBlocks(TaskMonitor)` (`MultEntSubIterator`).
    pub fn code_blocks(&self, monitor: &dyn TaskMonitor) -> Result<Vec<CodeBlockImpl>, CancelledException> {
        let memory = self.blocks.handles().memory().get_all_initialized_address_set();
        self.code_blocks_overlapping(&*memory, monitor)
    }

    /// The subroutines overlapping `set`, in order of their first address in it. Port of
    /// `getCodeBlocksContaining(AddressSetView, TaskMonitor)` (`MultEntSubIterator`): each
    /// subroutine is returned once, however many of its addresses `set` holds.
    pub fn code_blocks_overlapping(&self, set: &dyn AddressSetView, monitor: &dyn TaskMonitor) -> Result<Vec<CodeBlockImpl>, CancelledException> {
        let mut remaining = AddressSet::from_set(set);
        let mut found = Vec::new();
        while let Some(min) = remaining.min_address() {
            monitor.check_cancelled()?;
            // the first instruction of the set at or after `min`
            let next = self.instruction_start_in(&remaining, &min);
            let Some(start) = next else { break };
            match self.first_code_block_containing(&start, monitor)? {
                Some(block) => {
                    remaining.delete_set(block.body());
                    // the block always covers its own start: nothing is left to loop on
                    found.push(block);
                }
                None => remaining.delete_range(&start, &start),
            }
            // addresses skipped on the way to `start` hold no instruction
            if start > min {
                if let Ok(before) = start.subtract_no_wrap(1) {
                    remaining.delete_range(&min, &before);
                }
            }
        }
        Ok(found)
    }

    /// The lowest address of `set` at or after `from` where an instruction starts.
    fn instruction_start_in(&self, set: &AddressSet, from: &Address) -> Option<Address> {
        let view = self.blocks.handles().lock();
        let mut addr = from.clone();
        loop {
            if set.contains(&addr) {
                if let Some(instr) = view.instruction_at(&addr) {
                    return Some(instr.min);
                }
            }
            let next = view.instruction_after(&addr)?;
            addr = next.min;
        }
    }

    /// The subroutine's label at its first entry point, else `"SOURCE_SUB"` and the address.
    /// Port of `getName(CodeBlock)`.
    pub fn block_name(&self, block: &CodeBlockImpl) -> String {
        let start = block.first_start_address();
        let symbols = self.blocks.handles().symbols().read().unwrap_or_else(|p| p.into_inner());
        match symbols.get_primary_symbol(start) {
            Ok(Some(symbol)) => symbol.get_name().to_string(),
            _ => format!("SOURCE_SUB{start}"),
        }
    }

    /// In general how things flow out of a subroutine: [`RefType::Flow`], whatever the block.
    /// Port of `getFlowType(CodeBlock)`.
    pub fn flow_type(&self, _block: &CodeBlockImpl) -> RefType {
        RefType::Flow
    }

    /// The addresses of the instructions of `block`. Port of `getAddressSet(CodeBlock)`.
    pub fn address_set(&self, block: &CodeBlockImpl) -> AddressSet {
        block.body().clone()
    }

    /// The calls to `block`, and the jumps and fall-throughs into it from outside it. Port of
    /// `getSources(CodeBlock, TaskMonitor)` (`SubroutineSourceReferenceIterator`).
    pub fn sources(&self, block: &CodeBlockImpl, monitor: &dyn TaskMonitor) -> Result<Vec<SubroutineReference>, CancelledException> {
        let mut out = Vec::new();
        for basic in self.blocks.code_blocks_overlapping(block.body(), monitor) {
            let basic = basic?;
            for source in self.blocks.sources(&basic, monitor)? {
                let flow = source.flow_type;
                let wanted = if flow.is_call() {
                    true
                } else if flow.is_jump() || flow.is_fallthrough() {
                    // jumps and fall-throughs count only from another subroutine
                    !block.contains(&source.referent) && self.first_code_block_containing(&source.referent, monitor)?.is_some()
                } else {
                    false
                };
                if wanted {
                    out.push(SubroutineReference {
                        source_block: self.first_code_block_containing(&source.referent, monitor)?,
                        destination_block: Some(block.clone()),
                        flow_type: flow,
                        reference: source.reference,
                        referent: source.referent,
                    });
                }
            }
        }
        Ok(out)
    }

    /// The calls out of `block`, and the jumps and fall-throughs out of it to somewhere else.
    /// Port of `getDestinations(CodeBlock, TaskMonitor)` (`SubroutineDestReferenceIterator`;
    /// external destinations are ignored).
    pub fn destinations(&self, block: &CodeBlockImpl, monitor: &dyn TaskMonitor) -> Result<Vec<SubroutineReference>, CancelledException> {
        let mut out = Vec::new();
        for basic in self.blocks.code_blocks_overlapping(block.body(), monitor) {
            let basic = basic?;
            for dest in self.blocks.destinations(&basic, monitor)? {
                let flow = dest.flow_type;
                let target = &dest.reference;
                let wanted = if target.is_external_address() {
                    false
                } else if flow.is_call() {
                    true
                } else {
                    (flow.is_jump() || flow.is_fallthrough()) && !block.contains(target)
                };
                if wanted {
                    out.push(SubroutineReference {
                        source_block: Some(block.clone()),
                        destination_block: self.first_code_block_containing(target, monitor)?,
                        flow_type: flow,
                        reference: dest.reference,
                        referent: dest.referent,
                    });
                }
            }
        }
        Ok(out)
    }

    /// Port of `getAddressSetContaining`: the subroutine containing `addr`, found by following
    /// jumps and fall-throughs forward from `addr` and, once those run out, backwards from each
    /// block found (queued sources are only looked at when nothing is left to follow forward).
    fn address_set_containing(&self, addr: &Address, monitor: &dyn TaskMonitor) -> Result<Option<CodeBlockImpl>, CancelledException> {
        if addr.is_external_address() {
            return Ok(None);
        }
        let mut body = AddressSet::new();
        let mut entry_points: Vec<Address> = Vec::new();
        let mut todo: VecDeque<Address> = VecDeque::from([addr.clone()]);
        let mut pending_sources: VecDeque<CodeBlockImpl> = VecDeque::new();

        while !todo.is_empty() || !pending_sources.is_empty() {
            monitor.check_cancelled()?;
            if todo.is_empty() {
                while todo.is_empty() {
                    let Some(block) = pending_sources.pop_front() else { break };
                    self.add_sources(monitor, &mut entry_points, &mut todo, &block)?;
                }
                continue;
            }
            let Some(a) = todo.pop_front() else { continue };
            if body.contains(&a) {
                continue;
            }
            let Some(basic) = self.blocks.first_code_block_containing(&a, monitor)? else { continue };
            // the block must hold instructions
            if self.blocks.handles().lock().instruction_at(&basic.min_address()).is_none() {
                continue;
            }
            body.add_set(basic.body());
            self.add_destinations(monitor, &mut todo, &basic)?;
            pending_sources.push_back(basic);
        }

        let Some(min) = body.min_address() else { return Ok(None) };
        if entry_points.is_empty() {
            entry_points.push(min);
        }
        Ok(Some(CodeBlockImpl::new(entry_points, body)))
    }

    fn add_destinations(&self, monitor: &dyn TaskMonitor, todo: &mut VecDeque<Address>, basic: &CodeBlockImpl) -> Result<(), CancelledException> {
        for dest in self.blocks.destinations(basic, monitor)? {
            let dest_addr = dest.destination_address().clone();
            if dest_addr.is_memory_address() {
                if dest.flow_type.is_jump() {
                    todo.push_back(dest_addr);
                } else if dest.flow_type.is_fallthrough() {
                    todo.push_front(dest_addr);
                }
            }
        }
        Ok(())
    }

    fn add_sources(
        &self,
        monitor: &dyn TaskMonitor,
        entry_points: &mut Vec<Address>,
        todo: &mut VecDeque<Address>,
        basic: &CodeBlockImpl,
    ) -> Result<(), CancelledException> {
        let mut is_source = true;
        let mut is_entry = false;
        for source in self.blocks.sources(basic, monitor)? {
            is_source = false;
            if source.flow_type.is_jump() || source.flow_type.is_fallthrough() {
                todo.push_back(source.source_address().clone());
            } else if source.flow_type.is_call() {
                is_entry = true;
            }
        }
        if is_source || is_entry {
            entry_points.push(basic.min_address());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::database::function::OverlappingFunctionException;
    use crate::program::model::address::{Address, BoxedAddressIterator, AddressSetView};
    use crate::program::model::data::data_type::DataType;
    use crate::program::model::data::data_type_manager::DataTypeManager;
    use crate::program::model::lang::instruction_prototype::InstructionPrototype;
    use crate::program::model::lang::ProcessorContextView;
    use crate::program::model::listing::code_unit::CodeUnit;
    use crate::program::model::listing::data::Data;
    use crate::program::model::listing::function::Function;
    use crate::program::model::listing::instruction::Instruction;
    use crate::program::model::listing::listing::CreateFunctionError;
    use crate::program::model::listing::program_fragment::ProgramFragment;
    use crate::program::model::listing::program_module::ProgramModule;
    use crate::program::model::symbol::Namespace;
    use crate::program::model::symbol::SourceType;
    use crate::program::model::util::PropertyMap;
    use crate::program::model::block::code_block_model::CodeBlockModel;
    use crate::program::seam_stubs::{CodeUnitComments, CodeUnitIterator, CommentHistory, DataIterator, FunctionIterator, InstructionIterator, InstructionSet};
use crate::program::model::mem::MemBuffer;
use crate::program::model::listing::CommentType;
    use crate::program::util::CodeUnitInsertionException;
    use crate::util::exception::{CancelledException, DuplicateNameException};
    use crate::util::task::TaskMonitor;
    use std::cell::Cell;
    use std::rc::Rc;

    /// A minimal [`Listing`] whose only meaningfully-implemented member is
    /// [`get_num_code_units`](Listing::get_num_code_units), which reports a caller-chosen sentinel
    /// so tests can prove a specific listing instance flowed all the way through
    /// [`MultEntSubModel::get_listing`] rather than some other placeholder. Every other member is
    /// unreachable from this test and panics if called.
    struct TaggedListing {
        code_unit_count: i64,
    }

    impl Listing for TaggedListing {
        fn get_code_unit_at(&self, _: &Address) -> Option<Arc<dyn CodeUnit>> {
            unimplemented!()
        }
        fn get_code_unit_containing(&self, _: &Address) -> Option<Arc<dyn CodeUnit>> {
            unimplemented!()
        }
        fn get_code_unit_after(&self, _: &Address) -> Option<Arc<dyn CodeUnit>> {
            unimplemented!()
        }
        fn get_code_unit_before(&self, _: &Address) -> Option<Arc<dyn CodeUnit>> {
            unimplemented!()
        }
        fn get_code_unit_iterator(&self, _: &str, _: bool) -> Box<dyn CodeUnitIterator> {
            unimplemented!()
        }
        fn get_code_unit_iterator_from(
            &self,
            _: &str,
            _: &Address,
            _: bool,
        ) -> Box<dyn CodeUnitIterator> {
            unimplemented!()
        }
        fn get_code_unit_iterator_in(
            &self,
            _: &str,
            _: &dyn AddressSetView,
            _: bool,
        ) -> Box<dyn CodeUnitIterator> {
            unimplemented!()
        }
        fn get_comment_code_unit_iterator(
            &self,
            _: CommentType,
            _: &dyn AddressSetView,
        ) -> Box<dyn CodeUnitIterator> {
            unimplemented!()
        }
        fn get_comment_address_iterator(
            &self,
            _: CommentType,
            _: &dyn AddressSetView,
            _: bool,
        ) -> BoxedAddressIterator {
            unimplemented!()
        }
        fn get_any_comment_address_iterator(
            &self,
            _: &dyn AddressSetView,
            _: bool,
        ) -> BoxedAddressIterator {
            unimplemented!()
        }
        fn get_comment(&self, _: CommentType, _: &Address) -> Option<String> {
            unimplemented!()
        }
        fn get_all_comments(&self, _: &Address) -> Box<dyn CodeUnitComments> {
            unimplemented!()
        }
        fn set_comment(&mut self, _: &Address, _: CommentType, _: Option<String>) {
            unimplemented!()
        }
        fn get_code_units(&self, _: bool) -> Box<dyn CodeUnitIterator> {
            unimplemented!()
        }
        fn get_code_units_from(&self, _: &Address, _: bool) -> Box<dyn CodeUnitIterator> {
            unimplemented!()
        }
        fn get_code_units_in(
            &self,
            _: &dyn AddressSetView,
            _: bool,
        ) -> Box<dyn CodeUnitIterator> {
            unimplemented!()
        }
        fn get_instruction_at(&self, _: &Address) -> Option<Arc<dyn Instruction>> {
            unimplemented!()
        }
        fn get_instruction_containing(&self, _: &Address) -> Option<Arc<dyn Instruction>> {
            unimplemented!()
        }
        fn get_instruction_after(&self, _: &Address) -> Option<Arc<dyn Instruction>> {
            unimplemented!()
        }
        fn get_instruction_before(&self, _: &Address) -> Option<Arc<dyn Instruction>> {
            unimplemented!()
        }
        fn get_instructions(&self, _: bool) -> Box<dyn InstructionIterator> {
            unimplemented!()
        }
        fn get_instructions_from(&self, _: &Address, _: bool) -> Box<dyn InstructionIterator> {
            unimplemented!()
        }
        fn get_instructions_in(
            &self,
            _: &dyn AddressSetView,
            _: bool,
        ) -> Box<dyn InstructionIterator> {
            unimplemented!()
        }
        fn get_data_at(&self, _: &Address) -> Option<Arc<dyn Data>> {
            unimplemented!()
        }
        fn get_data_containing(&self, _: &Address) -> Option<Arc<dyn Data>> {
            unimplemented!()
        }
        fn get_data_after(&self, _: &Address) -> Option<Arc<dyn Data>> {
            unimplemented!()
        }
        fn get_data_before(&self, _: &Address) -> Option<Arc<dyn Data>> {
            unimplemented!()
        }
        fn get_data(&self, _: bool) -> Box<dyn DataIterator> {
            unimplemented!()
        }
        fn get_data_from(&self, _: &Address, _: bool) -> Box<dyn DataIterator> {
            unimplemented!()
        }
        fn get_data_in(&self, _: &dyn AddressSetView, _: bool) -> Box<dyn DataIterator> {
            unimplemented!()
        }
        fn get_defined_data_at(&self, _: &Address) -> Option<Arc<dyn Data>> {
            unimplemented!()
        }
        fn get_defined_data_containing(&self, _: &Address) -> Option<Arc<dyn Data>> {
            unimplemented!()
        }
        fn get_defined_data_after(&self, _: &Address) -> Option<Arc<dyn Data>> {
            unimplemented!()
        }
        fn get_defined_data_before(&self, _: &Address) -> Option<Arc<dyn Data>> {
            unimplemented!()
        }
        fn get_defined_data(&self, _: bool) -> Box<dyn DataIterator> {
            unimplemented!()
        }
        fn get_defined_data_from(&self, _: &Address, _: bool) -> Box<dyn DataIterator> {
            unimplemented!()
        }
        fn get_defined_data_in(
            &self,
            _: &dyn AddressSetView,
            _: bool,
        ) -> Box<dyn DataIterator> {
            unimplemented!()
        }
        fn get_undefined_data_at(&self, _: &Address) -> Option<Arc<dyn Data>> {
            unimplemented!()
        }
        fn get_undefined_data_after(
            &self,
            _: &Address,
            _: &dyn TaskMonitor,
        ) -> Option<Arc<dyn Data>> {
            unimplemented!()
        }
        fn get_first_undefined_data(
            &self,
            _: &dyn AddressSetView,
            _: &dyn TaskMonitor,
        ) -> Option<Arc<dyn Data>> {
            unimplemented!()
        }
        fn get_undefined_data_before(
            &self,
            _: &Address,
            _: &dyn TaskMonitor,
        ) -> Option<Arc<dyn Data>> {
            unimplemented!()
        }
        fn get_undefined_ranges(
            &self,
            _: &dyn AddressSetView,
            _: bool,
            _: &dyn TaskMonitor,
        ) -> Result<Box<dyn AddressSetView>, CancelledException> {
            unimplemented!()
        }
        fn get_defined_code_unit_after(&self, _: &Address) -> Option<Arc<dyn CodeUnit>> {
            unimplemented!()
        }
        fn get_defined_code_unit_before(&self, _: &Address) -> Option<Arc<dyn CodeUnit>> {
            unimplemented!()
        }
        fn get_user_defined_properties(&self) -> Vec<String> {
            unimplemented!()
        }
        fn remove_user_defined_property(&mut self, _: &str) {
            unimplemented!()
        }
        fn get_property_map(&self, _: &str) -> Option<Box<dyn PropertyMap>> {
            unimplemented!()
        }
        fn create_instruction(
            &mut self,
            _: Address,
            _: Arc<dyn InstructionPrototype>,
            _: &dyn MemBuffer,
            _: &dyn ProcessorContextView,
            _: i32,
        ) -> Result<Arc<dyn Instruction>, CodeUnitInsertionException> {
            unimplemented!()
        }
        fn add_instructions(
            &mut self,
            _: &dyn InstructionSet,
            _: bool,
        ) -> Result<Box<dyn AddressSetView>, CodeUnitInsertionException> {
            unimplemented!()
        }
        fn create_data_sized(
            &mut self,
            _: Address,
            _: Box<dyn DataType>,
            _: i32,
        ) -> Result<Arc<dyn Data>, CodeUnitInsertionException> {
            unimplemented!()
        }
        fn create_data(
            &mut self,
            _: Address,
            _: Box<dyn DataType>,
        ) -> Result<Arc<dyn Data>, CodeUnitInsertionException> {
            unimplemented!()
        }
        fn clear_code_units(&mut self, _: &Address, _: &Address, _: bool) {
            unimplemented!()
        }
        fn clear_code_units_with_monitor(
            &mut self,
            _: &Address,
            _: &Address,
            _: bool,
            _: &dyn TaskMonitor,
        ) -> Result<(), CancelledException> {
            unimplemented!()
        }
        fn is_undefined(&self, _: &Address, _: &Address) -> bool {
            unimplemented!()
        }
        fn clear_comments(&mut self, _: &Address, _: &Address) {
            unimplemented!()
        }
        fn clear_properties(
            &mut self,
            _: &Address,
            _: &Address,
            _: &dyn TaskMonitor,
        ) -> Result<(), CancelledException> {
            unimplemented!()
        }
        fn clear_all(&mut self, _: bool, _: &dyn TaskMonitor) {
            unimplemented!()
        }
        fn get_fragment(&self, _: &str, _: &Address) -> Option<Arc<dyn ProgramFragment>> {
            unimplemented!()
        }
        fn get_module(&self, _: &str, _: &str) -> Option<Arc<dyn ProgramModule>> {
            unimplemented!()
        }
        fn get_fragment_by_name(&self, _: &str, _: &str) -> Option<Arc<dyn ProgramFragment>> {
            unimplemented!()
        }
        fn create_root_module(
            &mut self,
            _: &str,
        ) -> Result<Arc<dyn ProgramModule>, DuplicateNameException> {
            unimplemented!()
        }
        fn get_root_module(&self, _: &str) -> Option<Arc<dyn ProgramModule>> {
            unimplemented!()
        }
        fn get_root_module_by_id(&self, _: i64) -> Option<Arc<dyn ProgramModule>> {
            unimplemented!()
        }
        fn get_default_root_module(&self) -> Arc<dyn ProgramModule> {
            unimplemented!()
        }
        fn get_tree_names(&self) -> Vec<String> {
            unimplemented!()
        }
        fn remove_tree(&mut self, _: &str) -> bool {
            unimplemented!()
        }
        fn rename_tree(
            &mut self,
            _: &str,
            _: &str,
        ) -> Result<(), DuplicateNameException> {
            unimplemented!()
        }
        fn get_num_code_units(&self) -> i64 {
            self.code_unit_count
        }
        fn get_num_defined_data(&self) -> i64 {
            unimplemented!()
        }
        fn get_num_instructions(&self) -> i64 {
            unimplemented!()
        }
        fn get_data_type_manager(&self) -> Box<dyn DataTypeManager> {
            unimplemented!()
        }
        fn create_function(
            &mut self,
            _: &str,
            _: Address,
            _: &dyn AddressSetView,
            _: SourceType,
        ) -> Result<Arc<dyn Function>, CreateFunctionError> {
            unimplemented!()
        }
        fn create_function_in_namespace(
            &mut self,
            _: &str,
            _: Arc<dyn Namespace>,
            _: Address,
            _: &dyn AddressSetView,
            _: SourceType,
        ) -> Result<Arc<dyn Function>, CreateFunctionError> {
            unimplemented!()
        }
        fn remove_function(&mut self, _: &Address) {
            unimplemented!()
        }
        fn get_function_at(&self, _: &Address) -> Option<Arc<dyn Function>> {
            unimplemented!()
        }
        fn get_global_functions(&self, _: &str) -> Vec<Arc<dyn Function>> {
            unimplemented!()
        }
        fn get_functions_by_name(&self, _: Option<&str>, _: &str) -> Vec<Arc<dyn Function>> {
            unimplemented!()
        }
        fn get_function_containing(&self, _: &Address) -> Option<Arc<dyn Function>> {
            unimplemented!()
        }
        fn get_external_functions(&self) -> Box<dyn FunctionIterator> {
            unimplemented!()
        }
        fn get_functions(&self, _: bool) -> Box<dyn FunctionIterator> {
            unimplemented!()
        }
        fn get_functions_from(&self, _: &Address, _: bool) -> Box<dyn FunctionIterator> {
            unimplemented!()
        }
        fn get_functions_in(&self, _: &dyn AddressSetView, _: bool) -> Box<dyn FunctionIterator> {
            unimplemented!()
        }
        fn is_in_function(&self, _: &Address) -> bool {
            unimplemented!()
        }
        fn get_comment_history(&self, _: &Address, _: CommentType) -> Vec<Box<dyn CommentHistory>> {
            unimplemented!()
        }
        fn get_comment_address_count(&self) -> i64 {
            unimplemented!()
        }
    }

    /// The base subroutine model (`MultEntSubModel` is its own base -- see
    /// `SubroutineBlockModel.getBaseSubroutineModel()`'s "if there is no base model, this
    /// subroutine model is returned" contract). Each call to `get_base_subroutine_model` bumps a
    /// shared counter, and `get_listing` hands back a [`TaggedListing`] carrying its own
    /// `code_unit_count`, so the test below can prove that calling through a
    /// `Box<dyn MultEntSubModel>` actually dispatches to this implementation's own state rather
    /// than just type-checking.
    struct MModel {
        base_calls: Rc<Cell<u32>>,
        code_unit_count: i64,
    }

    impl CodeBlockModel for MModel {
        fn get_name(&self) -> String {
            unimplemented!()
        }
        fn get_code_block_at(
            &self,
            _addr: &Address,
            _monitor: &dyn TaskMonitor,
        ) -> Result<Option<Box<dyn crate::program::model::block::CodeBlock>>, CancelledException> {
            unimplemented!()
        }
        fn get_first_code_block_containing(
            &self,
            _addr: &Address,
            _monitor: &dyn TaskMonitor,
        ) -> Result<Option<Box<dyn crate::program::model::block::CodeBlock>>, CancelledException> {
            unimplemented!()
        }
        fn get_code_blocks(
            &self,
            _monitor: &dyn TaskMonitor,
        ) -> Result<
            Box<dyn crate::program::model::block::code_block_iterator::CodeBlockIterator>,
            CancelledException,
        > {
            unimplemented!()
        }
        fn get_basic_block_model(&self) -> Box<dyn CodeBlockModel> {
            unimplemented!()
        }
        fn get_code_blocks_containing(
            &self,
            _block: &dyn crate::program::model::block::CodeBlock,
            _monitor: &dyn TaskMonitor,
        ) -> Result<
            Box<dyn crate::program::model::block::code_block_iterator::CodeBlockIterator>,
            CancelledException,
        > {
            unimplemented!()
        }
        fn get_sources(
            &self,
            _block: &dyn crate::program::model::block::CodeBlock,
            _monitor: &dyn TaskMonitor,
        ) -> Result<
            Box<dyn crate::program::model::block::code_block_reference_iterator::CodeBlockReferenceIterator>,
            CancelledException,
        > {
            unimplemented!()
        }
        fn get_num_sources(
            &self,
            _block: &dyn crate::program::model::block::CodeBlock,
            _monitor: &dyn TaskMonitor,
        ) -> Result<i32, CancelledException> {
            unimplemented!()
        }
        fn get_destinations(
            &self,
            _block: &dyn crate::program::model::block::CodeBlock,
            _monitor: &dyn TaskMonitor,
        ) -> Result<
            Box<dyn crate::program::model::block::code_block_reference_iterator::CodeBlockReferenceIterator>,
            CancelledException,
        > {
            unimplemented!()
        }
        fn get_num_destinations(
            &self,
            _block: &dyn crate::program::model::block::CodeBlock,
            _monitor: &dyn TaskMonitor,
        ) -> Result<i32, CancelledException> {
            unimplemented!()
        }
        fn get_flow_type(
            &self,
            _block: &dyn crate::program::model::block::CodeBlock,
        ) -> Box<dyn crate::program::seam_stubs::FlowType> {
            unimplemented!()
        }
        fn get_block_name(&self, _block: &dyn crate::program::model::block::CodeBlock) -> String {
            unimplemented!()
        }
        fn get_program(&self) -> Arc<dyn crate::program::model::listing::Program> {
            unimplemented!()
        }
    }

    impl SubroutineBlockModel for MModel {
        fn get_base_subroutine_model(&self) -> Box<dyn SubroutineBlockModel> {
            self.base_calls.set(self.base_calls.get() + 1);
            Box::new(MModel {
                base_calls: self.base_calls.clone(),
                code_unit_count: self.code_unit_count,
            })
        }
    }

    impl MultEntSubModel for MModel {
        fn get_listing(&self) -> Arc<dyn Listing> {
            Arc::new(TaggedListing {
                code_unit_count: self.code_unit_count,
            })
        }
    }

    #[test]
    fn get_listing_returns_this_models_own_listing_through_trait_object() {
        let model: Box<dyn MultEntSubModel> = Box::new(MModel {
            base_calls: Rc::new(Cell::new(0)),
            code_unit_count: 42,
        });

        let listing = model.get_listing();
        assert_eq!(listing.get_num_code_units(), 42);
    }

    #[test]
    fn base_subroutine_model_is_itself_and_bumps_shared_counter_on_each_call() {
        let base_calls = Rc::new(Cell::new(0));
        let model: Box<dyn MultEntSubModel> = Box::new(MModel {
            base_calls: base_calls.clone(),
            code_unit_count: 7,
        });

        let base = model.get_base_subroutine_model();
        assert_eq!(base_calls.get(), 1);

        // The base model is itself a distinct SubroutineBlockModel that can keep delegating.
        let _base_of_base = base.get_base_subroutine_model();
        assert_eq!(base_calls.get(), 2);
    }

    #[test]
    fn name_constant_matches_java_display_name() {
        assert_eq!(NAME, "Multiple Entry");
    }
}
