//! Port of `ghidra.app.cmd.analysis.SharedReturnAnalysisCmd`: identifies functions that jumps
//! refer to and converts the branching instruction to a CALL-RETURN (a call followed by an
//! immediate return, "shared return").
//!
//! For every function entry in the set, each unconditional jump that targets it from outside the
//! function gets a `CALL_RETURN` flow override, which retypes its reference to a call. With
//! `assume_contiguous_functions` the command also scans the code between neighbouring functions
//! for unconditional jumps that skip over another function (forward past the next function's
//! entry, backward past the previous function's), and creates a function at the destination.
//!
//! # Divergences
//!
//! * `AutoAnalysisManager.createFunction(entry, false)` queues a `CreateFunctionCmd`, so Java's
//!   scan sees the same functions throughout. Here the destinations are collected during the scan
//!   and the creation commands run, in the order they were queued, when it ends.
//! * `SetFlowOverrideCmd` is applied through [`ProgramDB::set_flow_override`], which is all the
//!   command does for a single instruction.
//! * Java caches the nearest function before/after a source address and marks "no function" with
//!   `Address.NO_ADDRESS`. `NO_ADDRESS` lives in its own address space, so the space-change reset
//!   that precedes every use always clears it again: the "no function" state never survives to a
//!   later source address, and the tests for it that follow the reset in Java can never be true.
//!   This port keeps the reset and omits those tests.

use crate::app::cmd::function::create_function_cmd::{function_at, function_containing, CreateFunctionCmd};
use crate::framework::cmd::background_command::{BackgroundCommand, BackgroundCommandBase};
use crate::program::database::program_db::ProgramDB;
use crate::program::database::references::reference_store::ReferenceRecord;
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::block::flow_view::ProgramHandles;
use crate::program::model::listing::{FlowOverride, COLD_ENTRY_MAP_NAME};
use std::collections::HashSet;
use crate::program::model::symbol::{RefType, Reference};
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// What the scan knows about the nearest function before or after the current source address.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Nearest {
    /// Not looked up, or none exists (Java's `null` and, after its reset, `NO_ADDRESS`).
    Unknown,
    /// The entry of the nearest function.
    At(Address),
}

/// The command. Port of `SharedReturnAnalysisCmd`.
pub struct SharedReturnAnalysisCmd {
    base: BackgroundCommandBase,
    set: AddressSet,
    assume_contiguous_functions: bool,
    consider_conditional_branches: bool,
}

impl SharedReturnAnalysisCmd {
    /// `SharedReturnAnalysisCmd(AddressSetView, boolean, boolean)`.
    ///
    /// `set` is the set of addresses over which destination functions are examined for jump
    /// references to them. With `assume_contiguous_functions`, any unconditional jump over
    /// another function triggers a call-return override and the creation of a function at its
    /// destination. With `consider_conditional_branches`, conditional jumps are also considered
    /// shared returns.
    pub fn new(set: &dyn AddressSetView, assume_contiguous_functions: bool, consider_conditional_branches: bool) -> Self {
        SharedReturnAnalysisCmd {
            base: BackgroundCommandBase::new("Shared Return Analysis", false, true, false),
            set: AddressSet::from_set(set),
            assume_contiguous_functions,
            consider_conditional_branches,
        }
    }

    /// `applyTo(Program, TaskMonitor)`: always true; cancellation just ends the analysis.
    pub fn apply(&self, program: &ProgramDB, monitor: &dyn TaskMonitor) -> bool {
        // a cancelled run is ended quietly, as Java's `catch (CancelledException)` does
        let _ = self.run(program, monitor);
        true
    }

    fn run(&self, program: &ProgramDB, monitor: &dyn TaskMonitor) -> Result<(), CancelledException> {
        // Check destination functions within set
        let entries = function_entries_in(program, &self.set);
        for entry in &entries {
            monitor.check_cancelled()?;
            self.process_function_jump_references(program, entry, monitor)?;
        }

        if !self.assume_contiguous_functions {
            return Ok(());
        }
        // assume if checkAllJumpReferences then set is much more than new function starts
        let mut jump_scan_set = AddressSet::new();
        for entry in &entries {
            monitor.check_cancelled()?;
            check_above_function(program, entry, &mut jump_scan_set);
            check_below_function(program, entry, &mut jump_scan_set);
        }
        self.scan_jumps_over_functions(program, &jump_scan_set, monitor)
    }

    /// The second half of `applyTo`: the unconditional jumps from the sources in `jump_scan_set`
    /// that skip over a function.
    fn scan_jumps_over_functions(
        &self,
        program: &ProgramDB,
        jump_scan_set: &AddressSet,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        // Used for caching forward/backward function lookups as we move forward through jump
        // references
        let mut function_after_src = Nearest::Unknown;
        let mut function_before_src = Nearest::Unknown;
        let mut to_create: Vec<Address> = Vec::new();

        // `.cold` parts of functions (marked by the ELF loader) are not function starts
        let cold_map = program.address_set_property(COLD_ENTRY_MAP_NAME);
        let mut conditional_jump_targets: HashSet<Address> = HashSet::new();
        let mut only_unconditional_jump_targets: HashSet<Address> = HashSet::new();

        for src_addr in reference_sources_in(program, jump_scan_set) {
            monitor.check_cancelled()?;
            let mut flow: Option<RefType> = None;
            let mut dest_addr: Option<Address> = None;
            for reference in references_from(program, &src_addr) {
                let ref_type = reference.reference_type();
                if ref_type.is_flow() {
                    if flow.is_some() {
                        // Java's `break` keeps the first flow it found
                        break;
                    }
                    flow = Some(ref_type);
                    dest_addr = Some(reference.to_address());
                }
            }
            let (Some(flow), Some(dest_addr)) = (flow, dest_addr) else { continue };
            if !flow.is_jump() || !flow.is_unconditional() {
                continue;
            }
            if !src_addr.same_address_space(&dest_addr) {
                continue; // can't handle flows between different spaces/overlays
            }

            // skip .cold targets
            if cold_map.contains(&dest_addr) {
                continue;
            }

            if !self.consider_conditional_branches {
                if conditional_jump_targets.contains(&dest_addr) {
                    // destAddr is a conditional jump target, skip
                    continue;
                }
                if !only_unconditional_jump_targets.contains(&dest_addr) {
                    // haven't checked the types of flow refs to destAddr yet
                    let references = program.get_reference_store();
                    let to_refs = references.read().unwrap_or_else(|p| p.into_inner()).references_to(&dest_addr);
                    let conditional_ref = to_refs
                        .iter()
                        .map(|r| r.reference_type())
                        .any(|t| t.is_flow() && t.is_conditional());
                    if conditional_ref {
                        // found a conditional jump, record destAddr and skip
                        conditional_jump_targets.insert(dest_addr);
                        continue;
                    }
                    // no conditional flow refs to destAddr
                    only_unconditional_jump_targets.insert(dest_addr.clone());
                }
            }

            // Reset cached functions if we transition to a different space/overlay
            for cached in [&mut function_after_src, &mut function_before_src] {
                if matches!(cached, Nearest::At(entry) if !entry.same_address_space(&src_addr)) {
                    *cached = Nearest::Unknown;
                }
            }

            if src_addr < dest_addr {
                // forward jump
                let stale = match &function_after_src {
                    Nearest::Unknown => true,
                    Nearest::At(entry) => *entry <= src_addr,
                };
                if stale {
                    match function_after(program, &src_addr) {
                        Some(next) => function_after_src = Nearest::At(next),
                        None => {
                            function_after_src = Nearest::Unknown;
                            continue; // no function after srcAddr
                        }
                    }
                }
                if let Nearest::At(after) = &function_after_src {
                    if dest_addr >= *after {
                        self.create_function(program, &dest_addr, monitor, &mut to_create)?;
                    }
                }
            } else {
                // prime lastFunctionAfterSrc if not previously set
                if function_after_src == Nearest::Unknown {
                    if let Some(next) = function_after(program, &src_addr) {
                        function_after_src = Nearest::At(next);
                    }
                }

                // backward jump: if we have not passed the function after, the function before
                // is unchanged
                let before_still_valid = function_before_src != Nearest::Unknown
                    && match &function_after_src {
                        Nearest::Unknown => true,
                        Nearest::At(after) => src_addr < *after,
                    };
                if !before_still_valid {
                    match function_before(program, &src_addr) {
                        Some(prev) => function_before_src = Nearest::At(prev),
                        None => {
                            function_before_src = Nearest::Unknown;
                            continue; // no function before srcAddr
                        }
                    }
                }
                if let Nearest::At(before) = &function_before_src {
                    if dest_addr < *before {
                        self.create_function(program, &dest_addr, monitor, &mut to_create)?;
                    }
                }
            }
        }

        for entry in to_create {
            CreateFunctionCmd::for_entry_finding(entry, false).apply(program, monitor);
        }
        Ok(())
    }

    /// `createFunction`: a destination that is already a function has its jump references
    /// examined; any other is queued for function creation unless code could still fall through
    /// to it.
    fn create_function(
        &self,
        program: &ProgramDB,
        entry: &Address,
        monitor: &dyn TaskMonitor,
        to_create: &mut Vec<Address>,
    ) -> Result<(), CancelledException> {
        if function_at(program, entry).is_some() {
            return self.process_function_jump_references(program, entry, monitor);
        }
        // check if there could be any fallthru flow to the potential entry point
        if check_if_could_have_fall_thru_to(program, entry) {
            // if there could be, even later in analysis, don't create the function
            return Ok(());
        }
        if !to_create.contains(entry) {
            to_create.push(entry.clone());
        }
        Ok(())
    }

    /// `processFunctionJumpReferences`: gives the jumps to the function at `entry` that come from
    /// outside it a `CALL_RETURN` override.
    fn process_function_jump_references(
        &self,
        program: &ProgramDB,
        entry: &Address,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        // since reference fixup will occur when flow override is done, avoid concurrent
        // modification during reference iterator use by building list of jump references
        let Some(fn_ref_list) = self.get_jump_refs_to_function(program, entry, monitor)? else { return Ok(()) };

        for reference in fn_ref_list {
            monitor.check_cancelled()?;
            let instr_addr = reference.from_address();
            let Some(current_override) = flow_override_at(program, &instr_addr) else { continue };
            let Some(check_ref) = get_single_flow_reference_from(program, &instr_addr) else { continue };

            // if there is a function at this address, this is a thunk
            //    Handle differently
            if function_at(program, &instr_addr).is_some() {
                continue;
            }

            // if this instruction is contained in the body of the function then it is just an
            // internal jump reference to the top of the function
            if function_containing(program, &instr_addr).is_some_and(|f| f.entry() == entry) {
                continue;
            }

            if check_ref.to_address() == reference.to_address() {
                if current_override != FlowOverride::None {
                    continue;
                }
                // `SetFlowOverrideCmd` for one instruction; the instruction exists, checked above
                let _ = program.set_flow_override(&instr_addr, FlowOverride::CallReturn);
            }
        }
        Ok(())
    }

    /// `getJumpRefsToFunction`: the jump references to `entry` (`None` when there are none).
    fn get_jump_refs_to_function(
        &self,
        program: &ProgramDB,
        entry: &Address,
        monitor: &dyn TaskMonitor,
    ) -> Result<Option<Vec<ReferenceRecord>>, CancelledException> {
        let mut fn_ref_list: Option<Vec<ReferenceRecord>> = None;
        let references = program.get_reference_store();
        let to_refs = references.read().unwrap_or_else(|p| p.into_inner()).references_to(entry);
        for reference in to_refs {
            monitor.check_cancelled()?;
            let ref_type = reference.reference_type();
            if !ref_type.is_jump() {
                continue;
            }
            if ref_type.is_conditional() && !self.consider_conditional_branches {
                // any conditional jumps don't count, only pure jumps are considered.
                continue;
            }
            fn_ref_list.get_or_insert_with(Vec::new).push(reference);
        }
        Ok(fn_ref_list)
    }
}

impl BackgroundCommand<ProgramDB> for SharedReturnAnalysisCmd {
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

/// The entry points of the memory functions inside `set`, in address order (the addresses of
/// `SymbolTable.getSymbols(set, SymbolType.FUNCTION, true)`).
fn function_entries_in(program: &ProgramDB, set: &dyn AddressSetView) -> Vec<Address> {
    let functions = program.get_function_store();
    let functions = functions.read().unwrap_or_else(|p| p.into_inner());
    let mut entries = Vec::new();
    let mut ranges = set.address_ranges();
    while let Some(range) = ranges.next() {
        let last = range.max_address();
        entries.extend(
            functions
                .functions_at_or_after(range.min_address())
                .take_while(|f| f.entry() <= last)
                .map(|f| f.entry().clone()),
        );
    }
    entries
}

/// `getFunctionBefore`: the entry of the nearest function below `addr` in its address space.
fn function_before(program: &ProgramDB, addr: &Address) -> Option<Address> {
    if *addr == addr.space().min_address() {
        return None;
    }
    let below = addr.subtract_no_wrap(1).ok()?;
    let functions = program.get_function_store();
    let functions = functions.read().unwrap_or_else(|p| p.into_inner());
    let nearest = functions.functions_at_or_before(&below).next()?;
    nearest.entry().same_address_space(addr).then(|| nearest.entry().clone())
}

/// `getFunctionAfter`: the entry of the nearest function above `addr` in its address space.
fn function_after(program: &ProgramDB, addr: &Address) -> Option<Address> {
    if *addr == addr.space().max_address() {
        return None;
    }
    let above = addr.add_no_wrap(1).ok()?;
    let functions = program.get_function_store();
    let functions = functions.read().unwrap_or_else(|p| p.into_inner());
    let nearest = functions.functions_at_or_after(&above).next()?;
    nearest.entry().same_address_space(addr).then(|| nearest.entry().clone())
}

/// `checkAboveFunction`: everything from the previous function (or the start of the space) down
/// to `fn_addr` must be scanned.
fn check_above_function(program: &ProgramDB, fn_addr: &Address, jump_scan_set: &mut AddressSet) {
    match function_before(program, fn_addr) {
        Some(prev_entry) => jump_scan_set.add_range(&prev_entry, fn_addr),
        None => jump_scan_set.add_range(&fn_addr.space().min_address(), fn_addr),
    }
}

/// `checkBelowFunction`: everything from `fn_addr` to the next function (or the end of the
/// space) must be scanned, and a function body of several ranges as well. A body of a single
/// range is left out: jumps inside it are not shared returns.
fn check_below_function(program: &ProgramDB, fn_addr: &Address, jump_scan_set: &mut AddressSet) {
    let Some(body) = function_at(program, fn_addr).map(|f| f.body().clone()) else { return };
    if body.num_address_ranges() > 1 {
        jump_scan_set.add_set(&body);
    }
    match function_after(program, fn_addr) {
        // Must scan everything from this function down to next function
        Some(next_entry) => jump_scan_set.add_range(fn_addr, &next_entry.subtract_wrap(1)),
        // Must scan everything below function
        None => jump_scan_set.add_range(fn_addr, &fn_addr.space().max_address()),
    }
    if body.num_address_ranges() <= 1 {
        jump_scan_set.delete_set(&body);
    }
}

/// `checkIfCouldHaveFallThruTo`: whether code at `location` is, or could later be, the
/// fall-through of another instruction.
fn check_if_could_have_fall_thru_to(program: &ProgramDB, location: &Address) -> bool {
    let handles = ProgramHandles::of(program);
    let view = handles.lock();
    let Some(instr) = view.instruction_at(location) else { return true };
    if let Some(fall_from) = view.fall_from(&instr) {
        if let Some(fall_instr) = view.instruction_containing(&fall_from) {
            if fall_instr.fall_through.as_ref() == Some(location) {
                // if there is no instruction yet, function may not be created yet
                return true;
            }
        }
    }
    // a single instruction that is terminal is considered as having a possible future fallthru to
    instr.flow_type == RefType::Terminator
}

/// The source addresses of references inside `set`, in address order
/// (`ReferenceManager.getReferenceSourceIterator(set, true)`).
fn reference_sources_in(program: &ProgramDB, set: &dyn AddressSetView) -> Vec<Address> {
    let references = program.get_reference_store();
    let references = references.read().unwrap_or_else(|p| p.into_inner());
    let mut sources = Vec::new();
    let mut ranges = set.address_ranges();
    while let Some(range) = ranges.next() {
        sources.extend(references.source_addresses(range.min_address(), range.max_address()).cloned());
    }
    sources
}

fn references_from(program: &ProgramDB, from: &Address) -> Vec<ReferenceRecord> {
    program.get_reference_store().read().unwrap_or_else(|p| p.into_inner()).references_from(from)
}

/// The flow override of the instruction at `addr`, `None` when no instruction starts there.
fn flow_override_at(program: &ProgramDB, addr: &Address) -> Option<FlowOverride> {
    let listing = program.get_listing_store();
    let listing = listing.read().unwrap_or_else(|p| p.into_inner());
    listing.instruction_at(addr).map(|id| listing.record(id).flow_override())
}

/// `getSingleFlowReferenceFrom`: the instruction's one memory flow reference, or `None` when it
/// has none or several.
fn get_single_flow_reference_from(program: &ProgramDB, instr_addr: &Address) -> Option<ReferenceRecord> {
    let mut found = None;
    let mut flow_count = 0;
    for from_ref in references_from(program, instr_addr) {
        if !from_ref.is_memory_reference() || !from_ref.reference_type().is_flow() {
            continue;
        }
        flow_count += 1;
        if flow_count > 1 {
            return None; // only change if single flow
        }
        found = Some(from_ref);
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{
        at, disassemble, function, function_entries, x86_program, Block,
    };
    use crate::util::task::DummyMonitor;

    /// The program the tests share: a block at 0x1000 of `int3` with `code` laid over it.
    fn program(test: &str, code: &[(usize, &[u8])]) -> Option<ProgramDB> {
        let mut bytes = vec![0xccu8; 0x100];
        for (offset, instruction) in code {
            bytes[*offset..*offset + instruction.len()].copy_from_slice(instruction);
        }
        x86_program(test, &[Block { name: ".text", start: 0x1000, bytes: &bytes, execute: true }])
    }

    fn make_function(program: &ProgramDB, offset: i64) {
        assert!(CreateFunctionCmd::for_entry(at(program, offset)).apply(program, &DummyMonitor));
    }

    fn entries(program: &ProgramDB, offsets: &[i64]) -> AddressSet {
        let mut set = AddressSet::new();
        for offset in offsets {
            set.add_address(&at(program, *offset));
        }
        set
    }

    fn run(program: &ProgramDB, entry_offsets: &[i64], contiguous: bool, conditional: bool) {
        let set = entries(program, entry_offsets);
        assert!(SharedReturnAnalysisCmd::new(&set, contiguous, conditional).apply(program, &DummyMonitor));
    }

    fn flow_ref_types(program: &ProgramDB, offset: i64) -> Vec<RefType> {
        program
            .get_reference_store()
            .read()
            .unwrap()
            .flow_references_from(&at(program, offset))
            .iter()
            .map(|r| r.reference_type())
            .collect()
    }

    fn override_at(program: &ProgramDB, offset: i64) -> FlowOverride {
        flow_override_at(program, &at(program, offset)).expect("an instruction")
    }

    fn body_offsets(program: &ProgramDB, entry: i64) -> Vec<i64> {
        function(program, entry).expect("function").body().addresses(true).map(|a| a.offset()).collect()
    }

    /// ```text
    /// 0x1000 A: push rbp; jmp 0x1020        0x1020 B: nop; ret
    /// ```
    fn jump_to_function() -> &'static [(usize, &'static [u8])] {
        &[(0x00, &[0x55, 0xe9, 0x1a, 0x00, 0x00, 0x00]), (0x20, &[0x90, 0xc3])]
    }

    #[test]
    fn a_jump_to_another_functions_entry_becomes_a_call_return() {
        let Some(program) = program("a_jump_to_another_functions_entry_becomes_a_call_return", jump_to_function()) else {
            return;
        };
        disassemble(&program, 0x1000);
        make_function(&program, 0x1020);
        make_function(&program, 0x1000);
        assert_eq!(function_entries(&program), vec![0x1000, 0x1020]);
        assert_eq!(flow_ref_types(&program, 0x1001), vec![RefType::UnconditionalJump]);

        run(&program, &[0x1020], false, false);

        assert_eq!(override_at(&program, 0x1001), FlowOverride::CallReturn);
        assert_eq!(flow_ref_types(&program, 0x1001), vec![RefType::UnconditionalCall]);
        // the caller ends at the jump: the target is not part of it
        assert_eq!(body_offsets(&program, 0x1000), (0x1000..=0x1005).collect::<Vec<_>>());
        assert_eq!(body_offsets(&program, 0x1020), vec![0x1020, 0x1021]);
    }

    #[test]
    fn the_jump_is_left_alone_when_the_target_is_not_in_the_set() {
        let Some(program) = program("the_jump_is_left_alone_when_the_target_is_not_in_the_set", jump_to_function()) else {
            return;
        };
        disassemble(&program, 0x1000);
        make_function(&program, 0x1020);
        make_function(&program, 0x1000);

        run(&program, &[0x1000], false, false);

        assert_eq!(override_at(&program, 0x1001), FlowOverride::None);
        assert_eq!(flow_ref_types(&program, 0x1001), vec![RefType::UnconditionalJump]);
    }

    #[test]
    fn an_existing_flow_override_is_kept() {
        let Some(program) = program("an_existing_flow_override_is_kept", jump_to_function()) else { return };
        disassemble(&program, 0x1000);
        make_function(&program, 0x1020);
        make_function(&program, 0x1000);
        program.set_flow_override(&at(&program, 0x1001), FlowOverride::Call).unwrap();

        run(&program, &[0x1020], false, false);

        assert_eq!(override_at(&program, 0x1001), FlowOverride::Call);
    }

    #[test]
    fn a_jump_back_to_its_own_function_is_untouched() {
        // 0x1000 A: nop; jmp 0x1000
        let Some(program) =
            program("a_jump_back_to_its_own_function_is_untouched", &[(0x00, &[0x90, 0xeb, 0xfd])])
        else {
            return;
        };
        disassemble(&program, 0x1000);
        make_function(&program, 0x1000);
        assert_eq!(flow_ref_types(&program, 0x1001), vec![RefType::UnconditionalJump]);

        run(&program, &[0x1000], false, false);

        assert_eq!(override_at(&program, 0x1001), FlowOverride::None);
        assert_eq!(flow_ref_types(&program, 0x1001), vec![RefType::UnconditionalJump]);
    }

    #[test]
    fn a_jump_that_is_a_functions_first_instruction_is_a_thunk_and_is_untouched() {
        // 0x1020 T: jmp 0x1040 (a thunk)    0x1040 B: ret
        let Some(program) = program(
            "a_jump_that_is_a_functions_first_instruction_is_a_thunk_and_is_untouched",
            &[(0x20, &[0xe9, 0x1b, 0x00, 0x00, 0x00]), (0x40, &[0xc3])],
        ) else {
            return;
        };
        disassemble(&program, 0x1020);
        make_function(&program, 0x1040);
        make_function(&program, 0x1020);
        assert!(function(&program, 0x1020).unwrap().is_thunk());

        run(&program, &[0x1040], false, false);

        assert_eq!(override_at(&program, 0x1020), FlowOverride::None);
        assert_eq!(flow_ref_types(&program, 0x1020), vec![RefType::UnconditionalJump]);
    }

    /// ```text
    /// 0x1000 A: push rbp; jz 0x1020; ret        0x1020 B: nop; ret
    /// ```
    fn conditional_jump_to_function() -> &'static [(usize, &'static [u8])] {
        &[(0x00, &[0x55, 0x74, 0x1d, 0xc3]), (0x20, &[0x90, 0xc3])]
    }

    #[test]
    fn conditional_jumps_count_only_when_the_option_allows() {
        let Some(program) = program("conditional_jumps_count_only_when_the_option_allows", conditional_jump_to_function())
        else {
            return;
        };
        disassemble(&program, 0x1000);
        make_function(&program, 0x1020);
        make_function(&program, 0x1000);
        let before = flow_ref_types(&program, 0x1001);
        assert!(before.iter().any(|t| t.is_jump() && t.is_conditional()), "{before:?}");

        run(&program, &[0x1020], false, false);
        assert_eq!(override_at(&program, 0x1001), FlowOverride::None);
        assert_eq!(flow_ref_types(&program, 0x1001), before);

        run(&program, &[0x1020], false, true);
        assert_eq!(override_at(&program, 0x1001), FlowOverride::CallReturn);
        // FlowOverride.getModifiedFlowType leaves a conditional jump's reference type alone
        assert_eq!(flow_ref_types(&program, 0x1001), before);
    }

    /// ```text
    /// 0x1000 A: push rbp; jmp 0x1050 (not a function)      0x1010 B: ret       0x1050: nop; ret
    /// ```
    fn jump_over_a_function() -> &'static [(usize, &'static [u8])] {
        &[(0x00, &[0x55, 0xe9, 0x4a, 0x00, 0x00, 0x00]), (0x10, &[0xc3]), (0x50, &[0x90, 0xc3])]
    }

    #[test]
    fn a_forward_jump_over_another_function_creates_a_function_at_its_destination() {
        let Some(program) = program(
            "a_forward_jump_over_another_function_creates_a_function_at_its_destination",
            jump_over_a_function(),
        ) else {
            return;
        };
        disassemble(&program, 0x1000);
        make_function(&program, 0x1010);
        make_function(&program, 0x1000);
        // A's body follows the jump to 0x1050
        assert_eq!(body_offsets(&program, 0x1000), vec![0x1000, 0x1001, 0x1002, 0x1003, 0x1004, 0x1005, 0x1050, 0x1051]);

        run(&program, &[0x1000, 0x1010], true, false);

        assert_eq!(function_entries(&program), vec![0x1000, 0x1010, 0x1050]);
        assert_eq!(body_offsets(&program, 0x1000), (0x1000..=0x1005).collect::<Vec<_>>());
        // the creation reports the new function, whose analysis then converts the jump
        run(&program, &[0x1050], true, false);
        assert_eq!(override_at(&program, 0x1001), FlowOverride::CallReturn);
        assert_eq!(flow_ref_types(&program, 0x1001), vec![RefType::UnconditionalCall]);
    }

    #[test]
    fn a_cold_part_of_a_function_is_not_made_a_function_start() {
        // the 12.2 release: a destination the ELF loader marked as a `.cold` entry is skipped
        let Some(program) = program("a_cold_part_of_a_function_is_not_made_a_function_start", jump_over_a_function())
        else {
            return;
        };
        disassemble(&program, 0x1000);
        make_function(&program, 0x1010);
        make_function(&program, 0x1000);
        program.add_to_address_set_property(COLD_ENTRY_MAP_NAME, &at(&program, 0x1050));

        run(&program, &[0x1000, 0x1010], true, false);

        assert_eq!(function_entries(&program), vec![0x1000, 0x1010]);
    }

    /// ```text
    /// 0x1000 A: push rbp; jmp 0x1050     0x1010 B: ret     0x1020: jz 0x1050     0x1050: nop; ret
    /// ```
    fn jump_over_a_function_that_a_conditional_jump_also_targets() -> &'static [(usize, &'static [u8])] {
        &[(0x00, &[0x55, 0xe9, 0x4a, 0x00, 0x00, 0x00]), (0x10, &[0xc3]), (0x20, &[0x74, 0x2e]), (0x50, &[0x90, 0xc3])]
    }

    #[test]
    fn a_destination_that_is_also_a_conditional_jump_target_is_not_a_function_start_unless_conditionals_count() {
        let Some(program) = program(
            "a_destination_that_is_also_a_conditional_jump_target",
            jump_over_a_function_that_a_conditional_jump_also_targets(),
        ) else {
            return;
        };
        disassemble(&program, 0x1000);
        disassemble(&program, 0x1020);
        make_function(&program, 0x1010);
        make_function(&program, 0x1000);

        // the release skips a destination that a conditional jump also reaches...
        run(&program, &[0x1000, 0x1010], true, false);
        assert_eq!(function_entries(&program), vec![0x1000, 0x1010]);

        // ...unless conditional branches are considered
        run(&program, &[0x1000, 0x1010], true, true);
        assert_eq!(function_entries(&program), vec![0x1000, 0x1010, 0x1050]);
    }

    #[test]
    fn without_the_contiguous_assumption_no_function_is_created() {
        let Some(program) =
            program("without_the_contiguous_assumption_no_function_is_created", jump_over_a_function())
        else {
            return;
        };
        disassemble(&program, 0x1000);
        make_function(&program, 0x1010);
        make_function(&program, 0x1000);

        run(&program, &[0x1000, 0x1010], false, false);

        assert_eq!(function_entries(&program), vec![0x1000, 0x1010]);
        assert_eq!(override_at(&program, 0x1001), FlowOverride::None);
    }

    #[test]
    fn a_jump_destination_that_is_a_bare_return_is_not_made_a_function() {
        // as jump_over_a_function, but the destination is a lone `ret`, which may be reached by
        // falling through later
        let Some(program) = program(
            "a_jump_destination_that_is_a_bare_return_is_not_made_a_function",
            &[(0x00, &[0x55, 0xe9, 0x4a, 0x00, 0x00, 0x00]), (0x10, &[0xc3]), (0x50, &[0xc3])],
        ) else {
            return;
        };
        disassemble(&program, 0x1000);
        make_function(&program, 0x1010);
        make_function(&program, 0x1000);

        run(&program, &[0x1000, 0x1010], true, false);

        assert_eq!(function_entries(&program), vec![0x1000, 0x1010]);
    }

    #[test]
    fn a_jump_to_a_label_inside_the_next_functions_range_is_not_a_function_start() {
        // 0x1000 A: push rbp; jmp 0x1008     0x1008: nop; ret   0x1010 B: ret
        // the destination is before the next function, so the jump does not skip over it
        let Some(program) = program(
            "a_jump_to_a_label_inside_the_next_functions_range_is_not_a_function_start",
            &[(0x00, &[0x55, 0xe9, 0x02, 0x00, 0x00, 0x00]), (0x08, &[0x90, 0xc3]), (0x10, &[0xc3])],
        ) else {
            return;
        };
        disassemble(&program, 0x1000);
        make_function(&program, 0x1010);
        make_function(&program, 0x1000);

        run(&program, &[0x1000, 0x1010], true, false);

        assert_eq!(function_entries(&program), vec![0x1000, 0x1010]);
    }

    #[test]
    fn a_backward_jump_before_its_own_function_creates_a_function_at_its_destination() {
        // 0x1000 F: ret    0x1020: nop; ret (not a function)    0x1050 A: push rbp; jmp 0x1020
        let Some(program) = program(
            "a_backward_jump_before_its_own_function_creates_a_function_at_its_destination",
            &[(0x00, &[0xc3]), (0x20, &[0x90, 0xc3]), (0x50, &[0x55, 0xe9, 0xca, 0xff, 0xff, 0xff])],
        ) else {
            return;
        };
        disassemble(&program, 0x1000);
        disassemble(&program, 0x1050);
        make_function(&program, 0x1000);
        make_function(&program, 0x1050);
        assert_eq!(function_entries(&program), vec![0x1000, 0x1050]);

        run(&program, &[0x1000, 0x1050], true, false);

        assert_eq!(function_entries(&program), vec![0x1000, 0x1020, 0x1050]);
    }

    #[test]
    fn it_is_a_cancellable_background_command_without_progress() {
        let Some(program) = program("it_is_a_cancellable_background_command_without_progress", jump_to_function()) else {
            return;
        };
        disassemble(&program, 0x1000);
        make_function(&program, 0x1020);
        make_function(&program, 0x1000);
        let monitor = DummyMonitor;
        let set = entries(&program, &[0x1020]);
        let mut cmd = SharedReturnAnalysisCmd::new(&set, false, false);
        assert_eq!(cmd.get_name(), "Shared Return Analysis");
        assert!(cmd.can_cancel());
        assert!(!cmd.has_progress());
        let mut program = program;
        assert!(cmd.apply_to(&mut program, &monitor));
        assert_eq!(override_at(&program, 0x1001), FlowOverride::CallReturn);
    }
}
