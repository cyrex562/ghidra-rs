//! Port of `ghidra.app.plugin.core.clear.ClearFlowAndRepairCmd`: clears the code reached by
//! following flow from some start addresses, then optionally repairs the code and functions
//! around the cleared area.
//!
//! Flow is followed over the simple block model from each start, from the code unit at the start
//! onwards: fall-throughs, jumps and calls, but never into a protected location, a block that is
//! still reachable from code outside the flow being cleared, the entry of an imported or user
//! function, or a function entry nothing refers to. Offcut instructions met on the way (an
//! instruction overlapping another) are cleared at once and their flows become new starts.
//! Data referenced only by the cleared code is cleared with it when `clear_data` is set. The
//! cleared set goes through a [`ClearCmd`] with every option selected (labels only when
//! `clear_labels`).
//!
//! With `repair` the flow into the cleared area is repaired: the instructions that fell through
//! into it, and the locations still referenced by flow from outside it, are disassembled again
//! (see [`DisassembleCommand`]), after any "Bad Instruction" bookmarks on the cleared flow are
//! removed. The functions that overlap the code now in the cleared area are repaired too: one
//! whose entry is not an entry of its subroutine is removed, the body of one that is is
//! recomputed ([`get_function_body_including_functions`]) and a function is created at each
//! entry that has none.
//!
//! [`clear_bad_bookmarks`] and [`clear_bad_bookmarks_in_set`] are the command's public static
//! helpers.
//!
//! # Rust shape
//!
//! Java's flow graph of `BlockVertex` objects with mutual `Set<BlockVertex>` links becomes an
//! arena indexed by `usize`. Addresses of code units are read through the program's stores
//! (the instruction's flow facts as [`Instr`]), never held across a store write.
//!
//! # Not ported
//!
//! * Context repair: `repairFlowContextFrom` and `repairFallThroughContextFrom` re-parse an
//!   instruction to seed the disassembler's context. The listing keeps the context an
//!   instruction was decoded under with the instruction and, since the program has a register
//!   context, in that context too (the disassembler seeds from it); the repair that writes a
//!   fall-through's context back is not ported, and Java never uses the seed context built from
//!   flow references (its own comment says so). The re-disassembly starts from the context the
//!   disassembler derives.
//! * `startAnalysis` after reporting the data references (`AutoAnalysisManager.codeDefined`) is
//!   [`ProgramDB::code_defined`]: the set joins the change record the running analysis takes.
//! * The `data.getExternalReference(0)` check when deciding to clear data a cleared reference
//!   points at: the reference store holds no external references.
//! * Undefined bytes in memory that is not initialized are not visited as undefined code units.

use std::collections::{BTreeMap, HashSet};

use crate::app::cmd::disassemble::disassemble_command::DisassembleCommand;
use crate::app::cmd::function::create_function_cmd::{
    function_at, get_function_body_including_functions, CreateFunctionCmd,
};
use crate::framework::cmd::background_command::{BackgroundCommand, BackgroundCommandBase};
use crate::program::database::function::FunctionError;
use crate::program::database::program_db::ProgramDB;
use crate::program::disassemble::Disassembler;
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::block::flow_view::{FlowView, Instr, ProgramHandles};
use crate::program::model::block::{CodeBlockImpl, MultEntModel, SimpleBlockModel};
use crate::program::model::listing::bookmark_type;
use crate::program::model::symbol::{RefType, Reference, SourceType, SymbolTable, SymbolType};
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;
use crate::util::Msg;

use super::clear_cmd::ClearCmd;
use super::clear_options::{ClearOptions, ClearType};

/// How many undefined code units before a cleared range are searched for the instruction that
/// falls into it.
const FALLTHROUGH_SEARCH_LIMIT: usize = 12;

/// The originator of this command's log messages.
const ORIGINATOR: &str = "ClearFlowAndRepairCmd";

/// Clears flow from start addresses and repairs what is left. Port of `ClearFlowAndRepairCmd`;
/// see the module docs.
pub struct ClearFlowAndRepairCmd {
    base: BackgroundCommandBase,
    start_addrs: AddressSet,
    clear_data: bool,
    clear_labels: bool,
    clear_computed_ptr_refs: bool,
    clear_offcut: bool,
    repair: bool,
    repair_functions: bool,
    clear_set: Option<AddressSet>,
    protected_set: AddressSet,
}

/// A node of the flow graph `findInstructionFlow` builds: a block, and the vertices it flows
/// from and to (by arena index).
struct BlockVertex {
    block: CodeBlockImpl,
    src_vertices: HashSet<usize>,
    dest_vertices: HashSet<usize>,
}

impl BlockVertex {
    fn new(block: CodeBlockImpl) -> Self {
        BlockVertex { block, src_vertices: HashSet::new(), dest_vertices: HashSet::new() }
    }
}

impl ClearFlowAndRepairCmd {
    /// Clears the flow from `start_addr`. Port of `ClearFlowAndRepairCmd(Address, boolean,
    /// boolean, boolean)`.
    pub fn new(start_addr: Address, clear_data: bool, clear_labels: bool, repair: bool) -> Self {
        Self::for_set(AddressSet::from_address(start_addr), clear_data, clear_labels, repair)
    }

    /// Clears the flow from every address of `start_addrs`. Port of
    /// `ClearFlowAndRepairCmd(AddressSetView, boolean, boolean, boolean)`.
    pub fn for_set(start_addrs: AddressSet, clear_data: bool, clear_labels: bool, repair: bool) -> Self {
        Self::with_protected(start_addrs, None, clear_data, clear_labels, repair)
    }

    /// Clears the flow from every address of `start_addrs`, never clearing anything in
    /// `protected_set`. Port of `ClearFlowAndRepairCmd(AddressSetView, AddressSetView, boolean,
    /// boolean, boolean)`.
    pub fn with_protected(
        start_addrs: AddressSet,
        protected_set: Option<AddressSet>,
        clear_data: bool,
        clear_labels: bool,
        repair: bool,
    ) -> Self {
        ClearFlowAndRepairCmd {
            base: BackgroundCommandBase::new("Clear Flow", false, true, true),
            start_addrs,
            clear_data,
            clear_labels,
            clear_computed_ptr_refs: true,
            clear_offcut: true,
            repair,
            repair_functions: repair,
            clear_set: None,
            protected_set: protected_set.unwrap_or_default(),
        }
    }

    /// The addresses the last application cleared (or tried to: the set handed to the clear
    /// command), `None` before an application and after a cancelled one.
    pub fn get_clear_set(&self) -> Option<&AddressSet> {
        self.clear_set.as_ref()
    }

    /// Port of `applyTo(Program, TaskMonitor)` for a [`ProgramDB`]: false only when cancelled.
    pub fn apply(&mut self, program: &ProgramDB, monitor: &dyn TaskMonitor) -> bool {
        match self.do_apply(program, monitor) {
            Ok(()) => true,
            Err(_) => {
                self.clear_set = None;
                false
            }
        }
    }

    fn do_apply(&mut self, program: &ProgramDB, monitor: &dyn TaskMonitor) -> Result<(), CancelledException> {
        monitor.set_message("Examining code flow...");

        let mut units = code_units_in(program, &self.start_addrs);
        // if no code units are in the address set off the bat, adjust it to include the starts of
        // any code unit that might fall within the selection
        if units.is_empty() {
            let mut expanded = self.start_addrs.clone();
            for range in self.start_addrs.address_ranges() {
                if let Some((min, max)) = code_unit_containing(program, range.min_address()) {
                    expanded.add_range(&min, &max);
                }
            }
            units = code_units_in(program, &expanded);
            self.start_addrs = expanded;
        }

        let mut clear_set = AddressSet::new();
        let mut todo_starts: Vec<Address> = Vec::new();

        for unit in units {
            monitor.check_cancelled()?;
            match unit {
                CodeUnit::Instruction(addr) => {
                    // check for function on delay slot
                    if function_at(program, &addr).is_some() {
                        continue; // skip since it will be picked-up by flow if appropriate
                    }
                    let (fall_from, in_delay_slot) = {
                        let handles = ProgramHandles::of(program);
                        let view = handles.lock();
                        match view.instruction_at(&addr) {
                            Some(instr) => (view.fall_from(&instr), instr.in_delay_slot),
                            None => continue,
                        }
                    };
                    // check for fallthrough to instruction
                    if fall_from.is_some_and(|from| self.start_addrs.contains(&from)) {
                        continue; // skip since it will be picked-up by flow if appropriate
                    }
                    // check for flow into delay slot
                    if in_delay_slot {
                        let flows_in = program
                            .references_to(&addr)
                            .iter()
                            .any(|r| r.reference_type().is_jump() || r.reference_type().is_call());
                        if flows_in {
                            continue; // skip since it will be picked-up by flow if appropriate
                        }
                    }
                    todo_starts.push(addr);
                }
                CodeUnit::Data(addr) => {
                    if self.clear_computed_ptr_refs {
                        clear_computed_table_refs(program, &addr, monitor)?;
                    }
                    todo_starts.push(addr);
                }
                CodeUnit::Undefined(addr) => {
                    // handle failed disassembly and pretend we cleared it
                    clear_set.add_address(&addr);
                }
            }
        }

        let do_not_repair_addr = if todo_starts.len() == 1 { Some(todo_starts[0].clone()) } else { None };

        let mut clear_data_set = AddressSet::new();
        let mut ptr_destinations: HashSet<Address> = HashSet::new();

        while let Some(addr) = todo_starts.pop() {
            monitor.check_cancelled()?;
            if clear_set.contains(&addr) {
                continue;
            }
            // don't mess with protected locations
            if self.protected_set.contains(&addr) {
                continue;
            }

            if instruction_at(program, &addr) {
                let clear_instr_set = self.find_instruction_flow(program, &addr, &clear_set, &mut todo_starts, monitor)?;
                clear_set.add_set(&clear_instr_set);
                self.add_dereferenced_instruction_starts(program, &mut todo_starts, &clear_set, &clear_instr_set, monitor)?;
            } else if let Some((data_min, data_max)) = defined_data_at(program, &addr) {
                let data_range = AddressSet::from_start_end(data_min.clone(), data_max);
                clear_set.add_set(&data_range);
                clear_data_set.add_set(&data_range);
                for reference in program.references_from(&data_min) {
                    ptr_destinations.insert(reference.to_address());
                }
                self.add_dereferenced_instruction_starts(program, &mut todo_starts, &clear_set, &data_range, monitor)?;
            }
            // anything else (undefined data, the middle of a code unit) has nothing to follow
        }

        if !self.clear_data {
            // do not clear data
            clear_set.delete_set(&clear_data_set);
            // not clearing data, make sure bad bookmarks cleared from code flow into defined data
            clear_bad_bookmarks_in_set(program, &clear_data_set, monitor)?;
        }

        clear_set.delete_set(&self.protected_set);

        let mut options = ClearOptions::new();
        options.set_should_clear(ClearType::Symbols, self.clear_labels);
        ClearCmd::new(clear_set.clone(), options).apply(program, monitor);

        if self.clear_data && self.clear_labels {
            // clear dereferenced symbols
            for addr in &ptr_destinations {
                monitor.check_cancelled()?;
                clear_dereferenced_symbols(program, addr);
            }
        }

        if self.repair {
            self.repair_flows_into(program, &clear_set, do_not_repair_addr.as_ref(), monitor)?;
        }
        if self.repair_functions {
            repair_functions(program, &clear_set, monitor)?;
            monitor.set_indeterminate(false);
        }

        self.clear_set = Some(clear_set);
        Ok(())
    }

    /// `addDereferencedInstructionStarts`: identifies the instructions (and data) that only the
    /// cleared code refers to, and adds their starts to `starts`.
    ///
    /// `clear_set` is all addresses intended to be cleared; `ref_from_set` is the addresses over
    /// which from-references are checked, and should be contained in it.
    fn add_dereferenced_instruction_starts(
        &self,
        program: &ProgramDB,
        starts: &mut Vec<Address>,
        clear_set: &AddressSet,
        ref_from_set: &AddressSet,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        for from_addr in reference_sources_in(program, ref_from_set) {
            monitor.check_cancelled()?;

            // check for data references which will result in unreferenced instructions
            for reference in program.references_from(&from_addr) {
                let to_addr = reference.to_address();
                if clear_set.contains(&to_addr) {
                    continue; // destination already marked for clearing
                }

                // check all references to the same destination: if all sources are marked for
                // clearing, add the destination to the starts
                let instr = {
                    let handles = ProgramHandles::of(program);
                    let view = handles.lock();
                    view.instruction_at(&to_addr).map(|instr| view.fall_from(&instr))
                };
                if instr.is_none() {
                    if !self.clear_data {
                        continue;
                    }
                    // no instruction, check if data is there
                    let data_type = {
                        let listing = program.get_listing_store();
                        let listing = listing.read().unwrap_or_else(|p| p.into_inner());
                        listing.defined_data_at(&to_addr).map(|d| (d.data_type().is_undefined_type(), d.is_pointer()))
                    };
                    // data or instruction not found at destination: don't add to clear set
                    let Some((is_undefined_type, is_pointer)) = data_type else { continue };
                    // if defined data is anything other than Undefined1,2... or a pointer
                    if !is_undefined_type && !is_pointer {
                        continue; // don't add to clear set
                    }
                }
                // an external entry point is itself a reference to the address (from `EXT_FROM_ADDRESS`, which is
                // never in the clear set); the symbol table keeps it apart from the other references
                let entry_point = program
                    .get_symbol_table()
                    .read()
                    .unwrap_or_else(|p| p.into_inner())
                    .is_external_entry_point(&to_addr)
                    .unwrap_or(false);
                let clear_it = !entry_point && program.references_to(&to_addr).iter().all(|r| clear_set.contains(&r.from_address()));
                // if there is no instruction falling into this one, clear it too
                if clear_it && instr.map_or(true, |fall_from| fall_from.is_none()) {
                    starts.push(to_addr);
                }
            }
        }
        Ok(())
    }

    /// `repairFlowsInto`: repairs disassembly in and around the cleared area.
    fn repair_flows_into(
        &self,
        program: &ProgramDB,
        clear_set: &AddressSet,
        ignore_start: Option<&Address>,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        let dis_addrs = self.repair_fall_throughs_into(program, clear_set, ignore_start, monitor)?;

        let mut disassemble_points = AddressSet::new();
        let mut data_ref_set = AddressSet::new();

        let clear_set = clear_set.subtract(&dis_addrs);
        for addr in reference_destinations_in(program, &clear_set) {
            monitor.check_cancelled()?;
            let mut data_ref_addr: Option<Address> = None;
            for reference in program.references_to(&addr) {
                let ref_type = reference.reference_type();
                if ref_type.is_flow() {
                    if Some(&addr) == ignore_start {
                        continue;
                    }
                    disassemble_points.add_address(&addr);
                    break;
                } else if data_ref_addr.is_none() {
                    if Some(&addr) == ignore_start && !ref_type.is_read() && !ref_type.is_write() {
                        continue;
                    }
                    // remember a single data reference for possible analysis
                    data_ref_addr = Some(reference.from_address());
                }
            }
            if let Some(from) = data_ref_addr {
                if !disassemble_points.contains(&addr) {
                    data_ref_set.add_address(&from);
                }
            }
        }

        // get any in the clear set that were entry points
        let entry_points: Vec<Address> = program
            .get_symbol_table()
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get_external_entry_point_iterator()
            .collect();
        for addr in entry_points {
            monitor.check_cancelled()?;
            if clear_set.contains(&addr) {
                disassemble_points.add_address(&addr);
            }
        }

        DisassembleCommand::with_start_set(disassemble_points, None, true).apply(program, monitor);
        monitor.check_cancelled()?;

        // analyze the new data reference points (the disassembly has already been analyzed): the
        // sources of the data references to the cleared code are reported as code defined, so
        // the instruction analyzers (the `Reference` analyzer, which disassembles what a pointer
        // refers to when it looks like a subroutine) look at them again
        program.code_defined(&data_ref_set);
        Ok(())
    }

    /// `repairFallThroughsInto`: repairs the fall-through flows that fall into the cleared area,
    /// returning the addresses disassembled doing so.
    fn repair_fall_throughs_into(
        &self,
        program: &ProgramDB,
        clear_set: &AddressSet,
        ignore_start: Option<&Address>,
        monitor: &dyn TaskMonitor,
    ) -> Result<AddressSet, CancelledException> {
        let mut disassemble_points = AddressSet::new();

        for range in clear_set.address_ranges() {
            monitor.check_cancelled()?;
            let mut addr = range.min_address().clone();
            let mut search_cnt = 0;

            // search backward for incomplete fallthrough; a fallthrough to ignoreStart is ignored
            while search_cnt < FALLTHROUGH_SEARCH_LIMIT {
                let Ok(previous) = addr.previous() else { break };
                addr = previous;
                let step = {
                    let handles = ProgramHandles::of(program);
                    let view = handles.lock();
                    match preceding_unit(&view, &addr) {
                        Preceding::NotInMemory => Step::Stop,
                        Preceding::Inside => Step::Skip,
                        Preceding::Instruction(instr) => {
                            if instr.in_delay_slot {
                                Step::Skip
                            } else {
                                match instr.fall_through {
                                    Some(ft) if ignore_start != Some(&ft) => Step::Seed(ft),
                                    _ => Step::Stop,
                                }
                            }
                        }
                        Preceding::DefinedData => Step::Stop,
                        Preceding::Undefined => Step::CountUndefined,
                    }
                };
                match step {
                    Step::Stop => break,
                    Step::Skip => continue,
                    Step::Seed(ft) => {
                        disassemble_points.add_address(&ft);
                        break;
                    }
                    Step::CountUndefined => search_cnt += 1,
                }
            }
        }

        // get rid of any bad bookmarks at seed points, will be put back if they are still bad
        program.get_bookmark_store().write().unwrap_or_else(|p| p.into_inner()).remove_bookmarks_in_set(
            &disassemble_points,
            Some(bookmark_type::ERROR),
            Some(Disassembler::ERROR_BOOKMARK_CATEGORY),
            monitor,
        )?;

        // disassemble fallthrough reference points
        let mut cmd = DisassembleCommand::with_start_set(disassemble_points, None, true);
        cmd.apply(program, monitor);
        Ok(cmd.get_disassembled_address_set().clone())
    }

    /// `findInstructionFlow`: follows code flow from `first_addr` and identifies the address set
    /// to be cleared. If offcut code is encountered it is cleared immediately.
    ///
    /// `clear_set` is the code unit areas already decided to clear.
    fn find_instruction_flow(
        &self,
        program: &ProgramDB,
        first_addr: &Address,
        clear_set: &AddressSet,
        todo_starts: &mut Vec<Address>,
        monitor: &dyn TaskMonitor,
    ) -> Result<AddressSet, CancelledException> {
        let mut block_set = AddressSet::new();

        if self.clear_offcut {
            // check for initial offcut instruction
            let offcut = {
                let handles = ProgramHandles::of(program);
                let view = handles.lock();
                let before = view.listing.instruction_before(first_addr).map(|id| view.instr(id));
                before.is_some_and(|prev| *first_addr <= prev.max)
            };
            if offcut {
                let instr = instruction_start(program, first_addr);
                self.clear_offcut_flow(program, instr, todo_starts, monitor)?;
                return Ok(block_set);
            }
        }

        let block_model = SimpleBlockModel::new(program);
        let mut vertices: Vec<BlockVertex> = Vec::new();
        let mut vertex_map: BTreeMap<Address, usize> = BTreeMap::new();
        let mut todo_vertices: Vec<usize> = Vec::new();

        // establish start vertex within flow graph
        let Some(start_block) = block_model.first_code_block_containing(first_addr, monitor)? else {
            return Ok(block_set);
        };
        block_set.add_set(start_block.body());
        let start_vertex = 0;
        vertices.push(BlockVertex::new(start_block.clone()));
        vertex_map.insert(start_block.min_address(), start_vertex);
        todo_vertices.push(start_vertex);

        let never_snip_start_block = self.start_addrs.contains(first_addr);

        // follow start block flow and build graph
        while let Some(from_vertex) = todo_vertices.pop() {
            monitor.check_cancelled()?;
            let from_block = vertices[from_vertex].block.clone();
            if self.protected_set.contains(&from_block.min_address()) {
                continue;
            }
            let from_start = from_block.first_start_address().clone();
            let from_block = self.adjust_block_for_split_protected_block(&from_start, from_block);

            let dest_refs = block_model.destinations(&from_block, monitor)?;
            let dest_addrs = if self.clear_offcut { find_dest_addrs(program, &from_block) } else { HashSet::new() };
            for cb_ref in dest_refs {
                monitor.check_cancelled()?;

                let block_addr = cb_ref.reference.clone();
                if self.protected_set.contains(&block_addr) {
                    continue;
                }
                if clear_set.contains(&block_addr) {
                    continue;
                }
                let mut dest_block = cb_ref.destination_block;
                if block_addr == *dest_block.first_start_address() {
                    dest_block = self.adjust_block_for_split_protected_block(&block_addr, dest_block);
                }
                if never_snip_start_block && dest_block == start_block {
                    continue; // do not allow incoming edges to startBlock vertex
                }

                let dest_vertex = match vertex_map.get(&block_addr).copied() {
                    Some(existing) => existing,
                    None => {
                        if !instruction_at(program, &block_addr) {
                            continue; // do not include data
                        }
                        if has_imported_function_symbol(program, &block_addr) {
                            continue;
                        }
                        if self.clear_offcut && !dest_addrs.contains(&block_addr) {
                            // offcut flow was cleared - skip this block
                            if self.clear_offcut_flow_block(program, &dest_block, todo_starts, monitor)? {
                                continue;
                            }
                        }
                        block_set.add_set(dest_block.body());
                        vertices.push(BlockVertex::new(dest_block));
                        let created = vertices.len() - 1;
                        vertex_map.insert(block_addr, created);
                        todo_vertices.push(created);
                        created
                    }
                };
                vertices[from_vertex].dest_vertices.insert(dest_vertex);
                vertices[dest_vertex].src_vertices.insert(from_vertex);
            }
        }

        // if start address not start of block, never clear the first part of the block
        if *first_addr != start_block.min_address() {
            if let Ok(before) = first_addr.previous() {
                block_set.delete_range(&start_block.min_address(), &before);
            }
        }

        let in_order: Vec<usize> = vertex_map.values().copied().collect();
        for v in in_order {
            monitor.check_cancelled()?;
            if v == start_vertex || vertices[v].src_vertices.is_empty() {
                continue;
            }
            let addr = vertices[v].block.min_address();
            let fall_from = {
                let handles = ProgramHandles::of(program);
                let view = handles.lock();
                match view.instruction_at(&addr) {
                    Some(instr) => view.fall_from(&instr),
                    None => None,
                }
            };
            if fall_from.is_some_and(|from| !block_set.contains(&from)) {
                prune(&mut vertices, v, &mut block_set);
                continue;
            }

            let references = program.references_to(&addr);
            let has_function = function_at(program, &addr).is_some();

            // if there are no references, and there is a defined function inside this block that
            // starts in this block, with no references to it, then this bad flow couldn't have
            // created it
            if references.is_empty() && has_function {
                prune(&mut vertices, v, &mut block_set);
                continue;
            }
            for reference in references {
                monitor.check_cancelled()?;
                let from_addr = reference.from_address();
                let ref_type = reference.reference_type();
                if ref_type.is_flow() && !block_set.contains(&from_addr) && !clear_set.contains(&from_addr) {
                    prune(&mut vertices, v, &mut block_set);
                    break;
                }
                // any addr which corresponds to a entry-point function should be snipped
                if ref_type == RefType::ExternalRef && has_function {
                    prune(&mut vertices, v, &mut block_set);
                    break;
                }
            }
        }

        if self.repair {
            clear_bad_bookmarks_in_set(program, &block_set, monitor)?;
        }

        Ok(block_set)
    }

    /// `adjustBlockForSplitProtectedBlock`: a block with a protected location inside it is cut
    /// short where the protected area starts.
    fn adjust_block_for_split_protected_block(&self, block_addr: &Address, block_to_adjust: CodeBlockImpl) -> CodeBlockImpl {
        if !self.protected_set.is_empty() {
            let intersect = self.protected_set.intersect_range(&block_to_adjust.min_address(), &block_to_adjust.max_address());
            if let Some(intersect_min) = intersect.min_address() {
                if intersect_min > *block_addr {
                    return CodeBlockImpl::new(
                        vec![block_addr.clone()],
                        AddressSet::from_start_end(block_addr.clone(), intersect_min.subtract_wrap(1)),
                    );
                }
            }
        }
        block_to_adjust
    }

    /// `clearOffcutFlow(CodeBlock, Stack, TaskMonitor)`: clears the flow of the first
    /// instruction in `dest_block` that overlaps the one before it. False when there is none.
    fn clear_offcut_flow_block(
        &self,
        program: &ProgramDB,
        dest_block: &CodeBlockImpl,
        todo_starts: &mut Vec<Address>,
        monitor: &dyn TaskMonitor,
    ) -> Result<bool, CancelledException> {
        let block_end = dest_block.max_address();
        let mut offcut: Option<Address> = None;
        {
            let handles = ProgramHandles::of(program);
            let view = handles.lock();
            let mut instr: Option<Instr> = None;
            for id in view.listing.instructions_in(&dest_block.min_address(), &block_end) {
                monitor.check_cancelled()?;
                let next_instr = view.instr(id);
                if instr.as_ref().is_some_and(|prev| next_instr.min <= prev.max) {
                    offcut = Some(next_instr.min.clone());
                    break;
                }
                instr = Some(next_instr);
            }
        }
        let Some(offcut_start) = offcut else { return Ok(false) };
        self.clear_offcut_flow(program, Some(offcut_start), todo_starts, monitor)?;
        Ok(true)
    }

    /// `clearOffcutFlow(Instruction, Stack, TaskMonitor)`: clears the instruction starting at
    /// `offcut_instr` and the instructions that fall through from it as long as they stay
    /// offcut, recording each one's outgoing flows as new starts.
    fn clear_offcut_flow(
        &self,
        program: &ProgramDB,
        mut offcut_instr: Option<Address>,
        todo_starts: &mut Vec<Address>,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        // follow offcut flow
        while let Some(addr) = offcut_instr.take() {
            monitor.check_cancelled()?;

            let (instr, flow_targets) = {
                let handles = ProgramHandles::of(program);
                let view = handles.lock();
                let Some(instr) = view.instruction_at(&addr) else { break };
                let targets: Vec<Address> = view
                    .references_from(&instr.min)
                    .into_iter()
                    .filter(|r| r.reference_type().is_flow())
                    .map(|r| r.to_address())
                    .collect();
                (instr, targets)
            };
            // record outgoing flows as new starts for clearing
            todo_starts.extend(flow_targets);

            // get fallthrough address
            let ft_addr = instr.fall_through.clone();

            if self.repair {
                clear_bad_bookmarks(program, &instr.min, &instr.max, monitor)?;
            }

            // clear offcut instruction
            program.get_listing_store().write().unwrap_or_else(|p| p.into_inner()).clear_code_units(&instr.min, &instr.min);

            // follow fallthrough
            offcut_instr = ft_addr.and_then(|ft| {
                let handles = ProgramHandles::of(program);
                let view = handles.lock();
                let next = view.instruction_at(&ft)?;
                let prev = view.listing.instruction_before(&next.min).map(|id| view.instr(id));
                match prev {
                    // end of offcut fallthrough
                    Some(prev) if prev.max < next.min => None,
                    _ => Some(next.min),
                }
            });
        }
        Ok(())
    }
}

impl BackgroundCommand<ProgramDB> for ClearFlowAndRepairCmd {
    fn base(&self) -> &BackgroundCommandBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut BackgroundCommandBase {
        &mut self.base
    }

    fn apply_to(&mut self, obj: &mut ProgramDB, monitor: &dyn TaskMonitor) -> bool {
        self.apply(obj, monitor)
    }
}

/// A code unit starting in the start set.
enum CodeUnit {
    Instruction(Address),
    /// Defined data.
    Data(Address),
    /// An undefined byte.
    Undefined(Address),
}

impl CodeUnit {
    fn address(&self) -> &Address {
        match self {
            CodeUnit::Instruction(a) | CodeUnit::Data(a) | CodeUnit::Undefined(a) => a,
        }
    }
}

/// What the backward search of `repairFallThroughsInto` finds at an address.
enum Preceding {
    NotInMemory,
    /// The middle of a code unit.
    Inside,
    Instruction(Instr),
    DefinedData,
    Undefined,
}

/// What the backward search does next.
enum Step {
    Stop,
    Skip,
    Seed(Address),
    CountUndefined,
}

fn preceding_unit(view: &FlowView<'_>, addr: &Address) -> Preceding {
    if let Some(instr) = view.instruction_at(addr) {
        return Preceding::Instruction(instr);
    }
    if view.data_at(addr).is_some() {
        return Preceding::DefinedData;
    }
    if view.instruction_containing(addr).is_some() || view.data_containing(addr).is_some() {
        return Preceding::Inside;
    }
    if view.memory_contains(addr) {
        Preceding::Undefined
    } else {
        Preceding::NotInMemory
    }
}

/// The code units starting in `set` that matter to the flow: instructions, defined data and
/// undefined bytes of initialized memory, in address order.
fn code_units_in(program: &ProgramDB, set: &AddressSet) -> Vec<CodeUnit> {
    let mut units = Vec::new();
    {
        let listing = program.get_listing_store();
        let listing = listing.read().unwrap_or_else(|p| p.into_inner());
        for range in set.address_ranges() {
            let (min, max) = (range.min_address(), range.max_address());
            units.extend(listing.instructions_in(min, max).map(|id| CodeUnit::Instruction(listing.record(id).address().clone())));
            units.extend(listing.defined_data_in(min, max).map(|d| CodeUnit::Data(d.address().clone())));
        }
        let memory = program.get_memory();
        let memory = memory.read().unwrap_or_else(|p| p.into_inner());
        for range in listing.undefined_ranges(&*memory, set).address_ranges() {
            units.extend(range.addresses().map(CodeUnit::Undefined));
        }
    }
    units.sort_by(|a, b| a.address().cmp(b.address()));
    units
}

/// The extent of the instruction or defined data containing `addr`.
fn code_unit_containing(program: &ProgramDB, addr: &Address) -> Option<(Address, Address)> {
    let listing = program.get_listing_store();
    let listing = listing.read().unwrap_or_else(|p| p.into_inner());
    if let Some(id) = listing.instruction_containing(addr) {
        let record = listing.record(id);
        return Some((record.address().clone(), record.address().add_wrap(i64::from(record.length()) - 1)));
    }
    listing.defined_data_containing(addr).map(|d| (d.address().clone(), d.max_address()))
}

/// Whether an instruction starts at `addr`.
fn instruction_at(program: &ProgramDB, addr: &Address) -> bool {
    program.get_listing_store().read().unwrap_or_else(|p| p.into_inner()).instruction_at(addr).is_some()
}

/// The instruction starting at `addr`, as its start address.
fn instruction_start(program: &ProgramDB, addr: &Address) -> Option<Address> {
    instruction_at(program, addr).then(|| addr.clone())
}

/// The extent of the defined data starting at `addr`.
fn defined_data_at(program: &ProgramDB, addr: &Address) -> Option<(Address, Address)> {
    let listing = program.get_listing_store();
    let listing = listing.read().unwrap_or_else(|p| p.into_inner());
    listing.defined_data_at(addr).map(|d| (d.address().clone(), d.max_address()))
}

/// The addresses of `set` that have references from them, in order.
fn reference_sources_in(program: &ProgramDB, set: &AddressSet) -> Vec<Address> {
    let references = program.get_reference_store();
    let references = references.read().unwrap_or_else(|p| p.into_inner());
    set.address_ranges()
        .flat_map(|range| references.source_addresses(range.min_address(), range.max_address()).cloned().collect::<Vec<_>>())
        .collect()
}

/// The addresses of `set` that have references to them, in order.
fn reference_destinations_in(program: &ProgramDB, set: &AddressSet) -> Vec<Address> {
    let references = program.get_reference_store();
    let references = references.read().unwrap_or_else(|p| p.into_inner());
    set.address_ranges()
        .flat_map(|range| references.destination_addresses(range.min_address(), range.max_address()).cloned().collect::<Vec<_>>())
        .collect()
}

/// Whether the primary symbol at `addr` is a function named with the priority of an import or
/// better, which flow must never clear.
fn has_imported_function_symbol(program: &ProgramDB, addr: &Address) -> bool {
    let symbols = program.get_symbol_table();
    let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
    match symbols.get_primary_symbol(addr) {
        Ok(Some(symbol)) => {
            symbol.get_symbol_type() == SymbolType::Function
                && symbol.get_source().is_higher_or_equal_priority_than(&SourceType::Imported)
        }
        _ => false,
    }
}

/// `clearComputedTableRefs`: finds and clears the computed references produced as a result of
/// the pointer at `data_addr` when it is contained in a pointer table.
fn clear_computed_table_refs(program: &ProgramDB, data_addr: &Address, monitor: &dyn TaskMonitor) -> Result<(), CancelledException> {
    let doomed = {
        let handles = ProgramHandles::of(program);
        let view = handles.lock();
        let Some(dest_addr) = view.data_at(data_addr).filter(|d| d.is_pointer()).and_then(|d| view.pointer_value(d)) else {
            return Ok(());
        };
        let mut doomed = Vec::new();
        for reference in view.references_to(&dest_addr) {
            monitor.check_cancelled()?;
            let ref_type = reference.reference_type();
            if ref_type.is_flow() {
                let instr = view.instruction_at(&reference.from_address());
                if instr.map_or(true, |i| i.flow_type.is_computed()) || ref_type.is_computed() {
                    doomed.push(reference.id());
                }
            }
        }
        doomed
    };
    let references = program.get_reference_store();
    let mut references = references.write().unwrap_or_else(|p| p.into_inner());
    for id in doomed {
        references.delete(id);
    }
    Ok(())
}

/// The symbol part of `ClearFlowAndRepairCmd`'s "clear dereferenced symbols": the symbols at the
/// destination of a cleared pointer, up to the first with a DEFAULT source, that nothing refers
/// to.
fn clear_dereferenced_symbols(program: &ProgramDB, addr: &Address) {
    let symbols = program.get_symbol_table();
    let at_addr = symbols.read().unwrap_or_else(|p| p.into_inner()).get_symbols(addr).unwrap_or_default();
    for symbol in at_addr {
        if symbol.get_source() == SourceType::Default {
            break;
        }
        // Symbol.hasReferences: a primary symbol is referred to by any reference to its
        // address, another by the references associated with it
        let has_references = {
            let references = program.get_reference_store();
            let references = references.read().unwrap_or_else(|p| p.into_inner());
            if symbol.is_primary() {
                references.has_references_to(addr)
            } else {
                references.references_to(addr).iter().any(|r| r.symbol_id() == symbol.get_id())
            }
        };
        if has_references {
            continue;
        }
        match symbol.get_symbol_type() {
            SymbolType::Function => {
                program.remove_function(addr);
            }
            SymbolType::Label => {
                symbols.write().unwrap_or_else(|p| p.into_inner()).remove_symbol_special(&*symbol);
            }
            _ => {}
        }
    }
}

/// `findDestAddrs`: the flow destinations of the last instruction of `block` (the delayed
/// instruction, for one in a delay slot): its fall-through and every flow reference from it.
fn find_dest_addrs(program: &ProgramDB, block: &CodeBlockImpl) -> HashSet<Address> {
    let mut dest_addrs = HashSet::new();
    let handles = ProgramHandles::of(program);
    let view = handles.lock();
    let mut instr = view.instruction_containing(&block.max_address());
    while let Some(current) = instr.as_ref().filter(|i| i.in_delay_slot) {
        instr = view.fall_from(current).and_then(|ff| view.instruction_at(&ff));
    }
    let Some(instr) = instr else { return dest_addrs };
    if let Some(ft) = instr.fall_through.clone() {
        dest_addrs.insert(ft);
    }
    for reference in view.references_from(&instr.min) {
        if reference.reference_type().is_flow() {
            dest_addrs.insert(reference.to_address());
        }
    }
    dest_addrs
}

/// `prune`: removes the vertex `v` and everything it flows to from the block set, and cuts their
/// edges.
fn prune(vertices: &mut [BlockVertex], v: usize, block_set: &mut AddressSet) {
    let mut prune_stack = vec![v];
    while let Some(v) = prune_stack.pop() {
        block_set.delete_set(vertices[v].block.body());

        // snip incoming edges
        let sources: Vec<usize> = vertices[v].src_vertices.drain().collect();
        for from_vertex in sources {
            vertices[from_vertex].dest_vertices.remove(&v);
        }

        // add destinations to the prune stack
        prune_stack.extend(vertices[v].dest_vertices.iter().copied());
    }
}

/// Removes the bad-instruction bookmarks (`ERROR` bookmarks of the disassembler's category)
/// from `start..=end`. Port of the static `clearBadBookmarks(Program, Address, Address,
/// TaskMonitor)`.
///
/// # Errors
/// [`CancelledException`] if the monitor is cancelled.
pub fn clear_bad_bookmarks(
    program: &ProgramDB,
    start: &Address,
    end: &Address,
    monitor: &dyn TaskMonitor,
) -> Result<(), CancelledException> {
    let set = AddressSet::from_start_end(start.clone(), end.clone());
    program.get_bookmark_store().write().unwrap_or_else(|p| p.into_inner()).remove_bookmarks_in_set(
        &set,
        Some(bookmark_type::ERROR),
        Some(Disassembler::ERROR_BOOKMARK_CATEGORY),
        monitor,
    )
}

/// Removes the bad-instruction bookmarks from `set`, and from the places the code in `set` led
/// to wrongly: the data its last instructions fall through into, and the offcut destinations of
/// its references that nothing else flows to. Port of the static `clearBadBookmarks(Program,
/// AddressSetView, TaskMonitor)`.
///
/// # Errors
/// [`CancelledException`] if the monitor is cancelled.
pub fn clear_bad_bookmarks_in_set(
    program: &ProgramDB,
    set: &AddressSet,
    monitor: &dyn TaskMonitor,
) -> Result<(), CancelledException> {
    let bookmarks = program.get_bookmark_store();

    // check data fall-through locations for bookmarks
    for range in set.address_ranges() {
        monitor.check_cancelled()?;
        let next_addr = {
            let handles = ProgramHandles::of(program);
            let view = handles.lock();
            let Some(last_instr) = view.instruction_containing(range.max_address()) else { continue };
            let Some(next_addr) = last_instr.fall_through else { continue };
            let is_data = view.instruction_containing(&next_addr).is_none()
                && (view.data_containing(&next_addr).is_some() || view.memory_contains(&next_addr));
            if !is_data {
                continue;
            }
            next_addr
        };
        let mut bookmarks = bookmarks.write().unwrap_or_else(|p| p.into_inner());
        let id = bookmarks.get_bookmark(&next_addr, bookmark_type::ERROR, Disassembler::ERROR_BOOKMARK_CATEGORY).map(|b| b.id());
        if let Some(id) = id {
            bookmarks.remove_bookmark(id);
        }
    }

    // check any offcut flows that are not part of the cleared set; this assumes that any
    // bookmark at the end of a to reference from the cleared set is not a good bookmark
    for address in reference_sources_in(program, set) {
        for reference in program.references_from(&address) {
            let to_addr = reference.to_address();
            if set.contains(&to_addr) {
                continue;
            }
            // if we aren't offcut, continue
            if instruction_at(program, &to_addr) {
                continue;
            }
            // no bookmark there, continue
            if bookmarks.read().unwrap_or_else(|p| p.into_inner()).get_bookmarks(&to_addr).is_empty() {
                continue;
            }
            // not the right references: if more than one ref, make sure all others are not data
            // refs
            let references_to = program.references_to(&to_addr);
            if references_to.len() > 1 {
                let flow_count = references_to.iter().filter(|r| r.reference_type().is_flow()).count();
                if flow_count != 1 {
                    continue;
                }
            }
            clear_bad_bookmarks(program, &to_addr, &to_addr, monitor)?;
        }
    }

    let result = bookmarks.write().unwrap_or_else(|p| p.into_inner()).remove_bookmarks_in_set(
        set,
        Some(bookmark_type::ERROR),
        Some(Disassembler::ERROR_BOOKMARK_CATEGORY),
        monitor,
    );
    result
}

/// `repairFunctions`: repairs the functions around the code in `clear_set`. Every subroutine
/// containing code in the set is checked: a function in it whose entry is not an entry of the
/// subroutine is removed, the body of one that is is recomputed, and a function is created at
/// each entry that has none.
///
/// # Errors
/// [`CancelledException`] if the monitor is cancelled.
pub(crate) fn repair_functions(program: &ProgramDB, clear_set: &AddressSet, monitor: &dyn TaskMonitor) -> Result<(), CancelledException> {
    let sub_model = MultEntModel::new(program);
    for sub in sub_model.code_blocks_overlapping(clear_set, monitor)? {
        let mut starts: Vec<Address> = sub.start_addresses().to_vec();

        for entry in overlapping_function_entries(program, sub.body()) {
            monitor.check_cancelled()?;
            if !starts.contains(&entry) {
                Msg::warn(ORIGINATOR, &format!("WARNING! Removing function with bad body at {entry}"));
                program.remove_function(&entry);
            }
        }

        for entry in overlapping_function_entries(program, sub.body()) {
            monitor.check_cancelled()?;
            let Some(position) = starts.iter().position(|s| *s == entry) else { continue };
            starts.remove(position);
            let Some(function) = function_at(program, &entry) else { continue };
            let old_body = function.body().clone();
            let mut new_body = old_body.subtract(clear_set);
            new_body.add_set(&get_function_body_including_functions(program, &entry));
            if old_body != new_body {
                Msg::warn(ORIGINATOR, &format!("WARNING! Repairing body of function at {entry}"));
                let result =
                    program.get_function_store().write().unwrap_or_else(|p| p.into_inner()).set_body(function.id(), &new_body);
                if let Err(FunctionError::Overlap(_)) = result {
                    Msg::error(
                        ORIGINATOR,
                        &format!("... function body repair failed due to overlap with another function: {entry}"),
                    );
                }
            }
        }

        for entry in starts {
            monitor.check_cancelled()?;
            CreateFunctionCmd::for_entry(entry).apply(program, monitor);
        }
    }
    Ok(())
}

/// The entry points of the functions overlapping `body`, in the order of the lowest address they
/// share with it.
fn overlapping_function_entries(program: &ProgramDB, body: &AddressSet) -> Vec<Address> {
    let functions = program.get_function_store();
    let functions = functions.read().unwrap_or_else(|p| p.into_inner());
    functions.functions_overlapping(body).into_iter().filter_map(|id| functions.function(id).map(|f| f.entry().clone())).collect()
}

#[cfg(test)]
mod tests;
