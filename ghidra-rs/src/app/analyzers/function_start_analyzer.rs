//! Port of `ghidra.app.analyzers.FunctionStartAnalyzer` ("Function Start Search"): searches
//! program memory for the architecture specific byte patterns that typically start functions and
//! acts on each match, together with the pattern actions it supplies (`funcstart`,
//! `possiblefuncstart`, `codeboundary`, `setcontext`) and its [`PatternFactory`].
//!
//! The four subclasses -- [`FunctionStartFuncAnalyzer`](super::function_start_func_analyzer),
//! [`FunctionStartPreFuncAnalyzer`](super::function_start_pre_func_analyzer),
//! [`FunctionStartPostAnalyzer`](super::function_start_post_analyzer) and
//! [`FunctionStartDataPostAnalyzer`](super::function_start_data_post_analyzer) -- are thin
//! wrappers over this type that differ in what they accept and when they run.
//!
//! # Method
//!
//! `added` runs a [`MemoryBytePatternSearcher`] over the added set. Each match applies its actions:
//!
//! * `funcstart` / `possiblefuncstart` check their prerequisites (section name, an existing
//!   function, the `after` constraint, `validcode` through the
//!   [`PseudoDisassembler`](crate::app::util::pseudo_disassembler::PseudoDisassembler)) and, when
//!   they hold, schedule the address: undefined bytes are scheduled for disassembly and a function
//!   start, an instruction outside every function is scheduled for a function start unless it is
//!   already part of the function above it. They can also make the function a thunk, mark it
//!   no-return, label it and bookmark it.
//! * `codeboundary` schedules undefined bytes for disassembly and records the address as code.
//! * `setcontext` collects register values to apply with the match's other actions.
//!
//! After the search, known function starts are disassembled and created as functions; possible
//! ones are disassembled and created later, once disassembly has settled, unless something
//! conditionally refers to them or a function already covers them.
//!
//! # Rust shape
//!
//! Java's actions are inner classes that read and write the analyzer's fields. Here those fields
//! are a [`SearchState`] behind an `Arc<Mutex<_>>` that the analyzer and its actions share, and
//! the actions are structs holding a handle to it. Java's `AutoAnalysisManager` calls
//! (`disassemble`, `createFunction`, `scheduleOneTimeAnalysis`, `setProtectedLocations`) are not
//! available to an analyzer here; disassembly happens immediately, and function creation and the
//! delayed creator are left on the program as [`DeferredAnalysis`] requests that the manager
//! queues at the priority Java schedules them at.
//!
//! Because `can_analyze` takes `&self`, the pattern searcher Java caches in the subclasses'
//! `canAnalyze` is cached behind a mutex, and for every analyzer rather than only the
//! subclasses (the patterns are read once per analyzer, not once per `added`).
//!
//! # Not ported
//!
//! * None of the vendored x86 pattern files has a `setcontext` action. The values one collects
//!   are used for the `validcode` pseudo disassembly (`setDisassemblerContext`) and applied to
//!   the program's register context at the match (`setCurrentContext`), where the disassembly
//!   that follows reads them.
//! * `AutoAnalysisManager.functionDefined` after a `label` renames a function: the manager is not
//!   reachable from an analyzer, so analyzers that react to function changes are not kicked by
//!   the rename.
//! * The ghidra `Application.findModuleSubDirectories` lookup of pattern files: patterns are the
//!   vendored x86 files ([`Patterns`]).

use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use regex::Regex;

use crate::app::analyzers::patterns::{
    load_patterns_with_tree, PatternActionKind, PatternDecisionTree, PatternProgramFacts, Patterns,
};
use crate::app::cmd::function::create_function_cmd::{function_at, function_containing, CreateFunctionCmd};
use crate::app::cmd::function::create_thunk_function_cmd::CreateThunkFunctionCmd;
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::importer::message_log::MessageLog;
use crate::app::util::pseudo_disassembler::PseudoDisassembler;
use crate::app::util::pseudo_disassembler_context::PseudoDisassemblerContext;
use crate::framework::options::Options;
use crate::program::database::program_db::{DeferredAnalysis, ProgramDB};
use crate::program::disassemble::disassembler::Disassembler;
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::block::flow_view::ProgramHandles;
use crate::program::model::lang::register_value::RegisterValue;
use crate::program::model::lang::Language;
use crate::program::model::listing::{bookmark_type, Program};
use crate::program::model::symbol::{Reference, SourceType, SymbolTable};
use crate::util::bytesearch::pattern::Pattern;
use crate::util::bytesearch::memory_byte_pattern_searcher::MatchHooks;
use crate::util::bytesearch::{
    BulkPatternSearcher, Match, MatchAction, MemoryBytePatternSearcher, PatternFactory, PatternXmlParser, PostRule,
};
use crate::util::bytesearch::align_rule::AlignRule;
use crate::util::exception::CancelledException;
use crate::util::msg::Msg;
use crate::util::task::{DummyMonitor, TaskMonitor};
use crate::util::xml::spec_xml_utils;
use crate::util::xml::xml_element::XmlElement;
use crate::util::xml::xml_exception::XmlException;

/// `FUNCTION_START_SEARCH`: the name of the base analyzer, and the stem of its subclasses' names.
pub const FUNCTION_START_SEARCH: &str = "Function Start Search";
/// `NAME`.
pub const NAME: &str = FUNCTION_START_SEARCH;
const DESCRIPTION: &str = "Search for architecture specific byte patterns: typically starts of functions";
/// `PRE_FUNCTION_MATCH_PROPERTY_NAME`: the address-set property marking matches that must wait
/// for a function to exist.
pub const PRE_FUNCTION_MATCH_PROPERTY_NAME: &str = "PreFunctionMatch";
/// `OPTION_NAME_DATABLOCKS`.
pub const OPTION_NAME_DATABLOCKS: &str = "Search Data Blocks";
const OPTION_DESCRIPTION_DATABLOCKS: &str = "Search for byte patterns in blocks that are not executable";
const OPTION_DEFAULT_DATABLOCKS: bool = false;
/// `OPTION_NAME_BOOKMARKS`.
pub const OPTION_NAME_BOOKMARKS: &str = "Bookmark Functions";
const OPTION_DESCRIPTION_BOOKMARKS: &str = "Place a bookmark at functions that were discovered by a pattern";
const OPTION_DEFAULT_BOOKMARKS: bool = false;

/// The state the analyzer and its pattern actions share while a search runs: Java's analyzer
/// fields `funcResult`, `potentialFuncResult`, `disassemResult`, `codeLocations`,
/// `postreqFailedResult`, `contextValueList`, the three `has*Constraints` flags and `setbookmark`.
#[derive(Default)]
struct SearchState {
    /// `getName()` of the analyzer the actions belong to.
    name: String,
    /// `setbookmark`.
    set_bookmark: bool,
    /// True if any pattern must follow new data.
    has_data_constraints: bool,
    /// True if any pattern must follow code.
    has_code_constraints: bool,
    /// True if any pattern must start at a function.
    has_function_start_constraints: bool,
    /// Discovered function starts.
    func_result: AddressSet,
    /// Discovered potential function starts.
    potential_func_result: AddressSet,
    /// Discovered code that needs disassembly.
    disassem_result: AddressSet,
    /// Discovered good code locations.
    code_locations: AddressSet,
    /// Discovered patterns whose post requirement failed (not following a defined thing).
    postreq_failed_result: AddressSet,
    /// Context values collected by `setcontext` actions for the match being applied.
    context_value_list: Option<Vec<RegisterValue>>,
}

type Shared = Arc<Mutex<SearchState>>;

fn lock(shared: &Shared) -> MutexGuard<'_, SearchState> {
    shared.lock().unwrap_or_else(|p| p.into_inner())
}

/// What `Listing.getCodeUnitContaining(addr)` finds.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CodeUnitKind {
    /// No code unit: the address is not in memory.
    None,
    /// An instruction.
    Instruction,
    /// Defined data.
    DefinedData,
    /// Undefined data.
    UndefinedData,
}

/// The queries the actions make of a program.
struct Queries<'a> {
    program: &'a ProgramDB,
    handles: ProgramHandles,
}

impl<'a> Queries<'a> {
    fn new(program: &'a ProgramDB) -> Self {
        Queries { program, handles: ProgramHandles::of(program) }
    }

    fn code_unit_containing(&self, addr: &Address) -> CodeUnitKind {
        let view = self.handles.lock();
        if view.instruction_containing(addr).is_some() {
            CodeUnitKind::Instruction
        } else if view.data_containing(addr).is_some() {
            CodeUnitKind::DefinedData
        } else if view.memory_contains(addr) {
            CodeUnitKind::UndefinedData
        } else {
            CodeUnitKind::None
        }
    }

    fn instruction_containing(&self, addr: &Address) -> bool {
        self.handles.lock().instruction_containing(addr).is_some()
    }

    fn defined_data_containing(&self, addr: &Address) -> bool {
        self.handles.lock().data_containing(addr).is_some()
    }

    fn memory_contains(&self, addr: &Address) -> bool {
        self.handles.memory().contains(addr)
    }

    /// `Memory.getBlock(addr)`: the block's name and start.
    fn block_at(&self, addr: &Address) -> Option<(String, Address)> {
        self.handles.memory().get_block(addr).map(|b| (b.get_name().to_string(), b.get_start()))
    }

    /// `FunctionManager.getFunctionContaining`.
    fn function_containing_entry(&self, addr: &Address) -> Option<Address> {
        function_containing(self.program, addr).map(|f| f.entry().clone())
    }
}

/// `Address.previous()`: `None` at the start of the address space.
fn previous(addr: &Address) -> Option<Address> {
    addr.previous().ok()
}

/// The `funcstart` and `possiblefuncstart` actions: a function starts (or possibly starts) at
/// the match. Port of the inner classes `FunctionStartAction` and `PossibleFunctionStartAction`,
/// which differ only in the set they schedule into, their bookmark category, and whether they
/// discard the collected context when the prerequisites fail.
struct FunctionStartAction {
    shared: Shared,
    /// `PossibleFunctionStartAction` rather than `FunctionStartAction`.
    possible: bool,
    /// `afterName`.
    after_name: Option<String>,
    valid_code_min: i32,
    valid_code_max: i32,
    label: Option<String>,
    /// True if this function should be turned into a thunk.
    is_thunk: bool,
    /// True to set the function non-returning.
    noreturn: bool,
    /// Required section name, as a regex pattern.
    section_name_pattern: Option<Regex>,
    /// Must be defined at a function.
    valid_function: bool,
    /// Require the validcode instructions to be contiguous.
    contiguous: bool,
}

const MUST_HAVE_VALID_INSTRUCTIONS_NO_MIN: i32 = -1;
const VALID_INSTRUCTIONS_NO_MAX: i32 = -1;
const NO_VALID_INSTRUCTIONS_REQUIRED: i32 = 0;

impl FunctionStartAction {
    fn new(shared: Shared, possible: bool) -> Self {
        FunctionStartAction {
            shared,
            possible,
            after_name: None,
            valid_code_min: NO_VALID_INSTRUCTIONS_REQUIRED,
            valid_code_max: VALID_INSTRUCTIONS_NO_MAX,
            label: None,
            is_thunk: false,
            noreturn: false,
            section_name_pattern: None,
            valid_function: false,
            contiguous: true,
        }
    }

    /// `checkPreRequisites`.
    fn check_pre_requisites(&self, queries: &Queries<'_>, addr: &Address) -> bool {
        // check required section name
        if let Some(pattern) = &self.section_name_pattern {
            let Some((block_name, _)) = queries.block_at(addr) else { return false };
            if !pattern.is_match(&block_name) {
                return false;
            }
        }

        // If the match's mark point occurs in undefined data, schedule disassembly and a function
        // start at that address. If it occurs at an instruction that isn't in a function body,
        // schedule a function start at that address
        if self.valid_function && function_at(queries.program, addr).is_none() {
            lock(&self.shared).postreq_failed_result.add_address(addr);
            // Drop a property breadcrumb to make sure only those functions that could match are checked.
            queries.program.add_to_address_set_property(PRE_FUNCTION_MATCH_PROPERTY_NAME, addr);
            return false;
        }

        if !self.check_after_name(queries, addr) {
            lock(&self.shared).postreq_failed_result.add_address(addr);
            return false;
        }

        // do we require some number of valid instructions
        if self.valid_code_min != 0 {
            let mut pseudo_disassembler = PseudoDisassembler::new(queries.program);
            let mut pcont = PseudoDisassemblerContext::for_program(queries.program);

            self.set_disassembler_context(&mut pcont, addr);
            let mut is_valid;
            if self.valid_code_min == -1 {
                if self.valid_code_max > 0 {
                    // check at most N instructions
                    pseudo_disassembler.set_max_instructions(self.valid_code_max);
                }
                is_valid = pseudo_disassembler.check_valid_subroutine_with_context_full(
                    addr,
                    &mut pcont,
                    true,
                    true,
                    self.contiguous,
                );
            } else {
                if self.valid_code_max > 0 {
                    // check at most N instructions
                    pseudo_disassembler.set_max_instructions(self.valid_code_max);
                }
                // disassemble only fallthru, must have validcode number of instructions
                is_valid = pseudo_disassembler.check_valid_subroutine_with_context_full(
                    addr,
                    &mut pcont,
                    true,
                    false,
                    self.contiguous,
                );
                let instr_count = pseudo_disassembler.get_last_check_valid_instruction_count();
                if instr_count < self.valid_code_min {
                    is_valid = false;
                }
            }
            return is_valid;
        }

        true
    }

    /// `setDisassemblerContext`: the collected context values, for the pseudo disassembly.
    fn set_disassembler_context(&self, pcont: &mut PseudoDisassemblerContext, addr: &Address) {
        let Some(values) = lock(&self.shared).context_value_list.clone() else { return };
        for value in values {
            pcont.set_value_at(&value.register(), addr, value.unsigned_value());
        }
    }

    /// `applyActionToSet`: schedule `addr` into the function start set (or the potential one).
    fn apply_action_to_set(&self, program: &dyn Program, queries: &Queries<'_>, addr: &Address, m: &Match<Pattern>) {
        if addr.offset() % i64::from(queries.handles.lock().alignment()) != 0 {
            return; // addr is not properly aligned
        }

        let cu = queries.code_unit_containing(addr);
        let func = function_containing(queries.program, addr);

        match cu {
            CodeUnitKind::UndefinedData => {
                set_current_context(&self.shared, program, addr);
                {
                    let mut state = lock(&self.shared);
                    state.disassem_result.add_address(addr); // Schedule for disassembly
                    state.code_locations.add_address(addr);
                    // Schedule for a function start
                    if self.possible {
                        state.potential_func_result.add_address(addr);
                    } else {
                        state.func_result.add_address(addr);
                    }
                }
                self.bookmark_action(queries.program, addr, m);
            }
            CodeUnitKind::Instruction => {
                // Instruction but not in a function body
                if func.is_none() {
                    // do a little more checking, could addr already be in a function, or part of other code flow?
                    if !self.check_already_in_function_above(queries, addr) {
                        {
                            let mut state = lock(&self.shared);
                            if self.possible {
                                state.potential_func_result.add_address(addr);
                            } else {
                                state.func_result.add_address(addr);
                            }
                        }
                        self.bookmark_action(queries.program, addr, m);
                    }
                }
                // Otherwise presumably this is already marked as a function start
                lock(&self.shared).code_locations.add_address(addr);
            }
            CodeUnitKind::DefinedData | CodeUnitKind::None => {}
        }

        // make the function non-returning
        if let Some(func) = &func {
            if self.noreturn {
                queries
                    .program
                    .get_function_store()
                    .write()
                    .unwrap_or_else(|p| p.into_inner())
                    .set_no_return(func.id(), true);
            }

            if self.is_thunk && !func.is_thunk() {
                CreateThunkFunctionCmd::for_entry(addr.clone(), false).apply(queries.program, &DummyMonitor);
            }
        }

        // pattern wants a name here, make it
        if let Some(label) = &self.label {
            // Java kicks the analysis manager (`functionDefined`) when this renames a function,
            // since naming it may change the nature of the function; the manager is not
            // reachable from an analyzer here (see the module docs).
            set_function_label(queries.program, addr, label);
        }
    }

    /// `checkAfterName`: check that this pattern occurs after something defined.
    fn check_after_name(&self, queries: &Queries<'_>, addr: &Address) -> bool {
        let Some(name) = &self.after_name else { return true };
        let addr_to_check = previous(addr);

        // if pattern found at first address in contiguous defined address range in program
        // allow after check to pass
        let Some(addr_to_check) = addr_to_check.filter(|a| queries.memory_contains(a)) else {
            // the previous address is not in memory, so addr must be at the start of a block
            return true;
        };
        // or this is the start of a defined memory block
        if let Some((_, start)) = queries.block_at(addr) {
            if start == *addr {
                // address is start of memory block so can't come after anything, must be OK
                return true;
            }
        }

        // if this place is already in a function, we shouldn't start one
        if name.starts_with("func") {
            let Some(func_above) = get_function_above(queries, addr) else { return false };
            if check_already_in_function_above_with(queries, addr, Some(&func_above)) {
                return false;
            }
        } else if name.starts_with("inst") {
            // make sure there is an end of function at location to check
            if !queries.instruction_containing(&addr_to_check) {
                return false;
            }
        } else if name.starts_with("data") {
            // make sure there is defined data at location to check
            if !queries.defined_data_containing(&addr_to_check) {
                return false;
            }
        } else if name.starts_with("ptr") {
            // if there are only pure data references to the location
            return pure_data_references_only(queries, addr);
        } else if name.starts_with("def") {
            // make sure there is something at location to check
            if queries.instruction_containing(&addr_to_check) {
                return !self.check_already_in_function_above(queries, addr);
            }
            if queries.defined_data_containing(&addr_to_check) {
                return true;
            }
            // if there are only pure data references to the location
            return pure_data_references_only(queries, addr);
        }
        true
    }

    /// `checkAlreadyInFunctionAbove(Program, Address)`.
    fn check_already_in_function_above(&self, queries: &Queries<'_>, addr: &Address) -> bool {
        let func_above = get_function_above(queries, addr);
        check_already_in_function_above_with(queries, addr, func_above.as_ref())
    }

    /// `bookmarkAction`.
    fn bookmark_action(&self, program: &ProgramDB, addr: &Address, m: &Match<Pattern>) {
        let state = lock(&self.shared);
        if state.set_bookmark {
            let category = if self.possible { format!("Possible {}", state.name) } else { state.name.clone() };
            drop(state);
            program.get_bookmark_store().write().unwrap_or_else(|p| p.into_inner()).set_bookmark(
                addr,
                bookmark_type::ANALYSIS,
                &category,
                &format!("Match pattern {}", m.get_pattern().sequence().get_index()),
            );
        }
    }

    /// `restoreXmlAttributes`.
    fn restore_xml_attributes(&mut self, el: &impl XmlElement) -> Result<(), XmlException> {
        for (attr_name, attr_value) in el.get_attribute_iter() {
            let attr_name = attr_name.to_lowercase();
            match attr_name.as_str() {
                "after" => {
                    let mut state = lock(&self.shared);
                    if attr_value.starts_with("func") || attr_value.starts_with("inst") {
                        state.has_code_constraints = true;
                    } else if attr_value.starts_with("data") || attr_value.starts_with("ptr") {
                        state.has_data_constraints = true;
                    } else if attr_value.starts_with("def") {
                        state.has_code_constraints = true;
                        state.has_data_constraints = true;
                    } else {
                        Msg::error(
                            "FunctionStartAnalyzer",
                            &"funcstart pattern attribute 'after' must be one of 'function', 'instruction', 'data', 'defined'",
                        );
                    }
                    drop(state);
                    self.after_name = Some(attr_value);
                }

                // set check for valid code and the minimum number of instructions required
                // if no maximum is set, then the instructions MUST be fallthru instructions, don't check branch flows
                "validcode" => {
                    let validcode_str = attr_value.as_str();
                    if validcode_str == "0" || validcode_str == "false" {
                        self.valid_code_min = NO_VALID_INSTRUCTIONS_REQUIRED;
                    } else if validcode_str.eq_ignore_ascii_case("true") || validcode_str.eq_ignore_ascii_case("subroutine") {
                        // must be a valid subroutine
                        self.valid_code_min = MUST_HAVE_VALID_INSTRUCTIONS_NO_MIN;
                    } else if validcode_str.eq_ignore_ascii_case("function") {
                        // must be at a defined function
                        self.valid_function = true;
                        lock(&self.shared).has_function_start_constraints = true; // enable FunctionStartFuncAnalyzer to run
                        self.valid_code_min = NO_VALID_INSTRUCTIONS_REQUIRED;
                    } else {
                        // must have <N> valid fallthru instruction to match
                        self.valid_code_min = parse_int(validcode_str)?;
                    }
                    if self.valid_code_max == VALID_INSTRUCTIONS_NO_MAX {
                        // if no maximum instructions to check, only check the minimum number
                        self.valid_code_max = self.valid_code_min;
                    }
                }

                // set the maximum number of instructions to check
                // if maximum is set, then allow non fallthru instructions while flowing
                "validcodemax" => {
                    // check up <N> instructions for valid code
                    self.valid_code_max = parse_int(&attr_value)?;
                    if self.valid_code_min == NO_VALID_INSTRUCTIONS_REQUIRED {
                        // if set a max and no minimum yet, must have some number of instructions
                        // if a validcode minimum is set later, will override this default
                        self.valid_code_min = MUST_HAVE_VALID_INSTRUCTIONS_NO_MIN;
                    }
                }

                // minimum number of instructions for validcode must be contiguous instructions
                "contiguous" => {
                    self.contiguous = true;
                    if attr_value.eq_ignore_ascii_case("false") {
                        self.contiguous = false;
                    } else if attr_value.eq_ignore_ascii_case("true") {
                        self.contiguous = true;
                    } else {
                        Msg::error(
                            "FunctionStartAnalyzer",
                            &format!("Bad contiguous option (true,false): {attr_name} = {attr_value}"),
                        );
                    }
                }

                "label" => self.label = Some(attr_value),

                "thunk" => self.is_thunk = true,

                "section" => {
                    let pattern = Regex::new(&format!("^(?:{attr_value})$")).map_err(|e| {
                        XmlException::with_message(format!("Bad section pattern {attr_value}: {e}"))
                    })?;
                    self.section_name_pattern = Some(pattern);
                }

                "noreturn" => self.noreturn = true,

                _ => {
                    Msg::error("FunctionStartAnalyzer", &format!("Unknown Patten option: {attr_name} = {attr_value}"));
                }
            }
        }
        Ok(())
    }
}

/// `Integer.parseInt`.
fn parse_int(text: &str) -> Result<i32, XmlException> {
    text.trim_start_matches('+')
        .parse::<i32>()
        .map_err(|_| XmlException::with_message(format!("For input string: \"{text}\"")))
}

impl MatchAction for FunctionStartAction {
    fn apply(&self, program: &dyn Program, addr: &Address, m: &Match<Pattern>) {
        let Some(db) = program.as_program_db() else { return };
        let queries = Queries::new(db);
        if !self.check_pre_requisites(&queries, addr) {
            if !self.possible {
                // didn't match, get rid of contextValueList
                lock(&self.shared).context_value_list = None;
            }
            return;
        }
        self.apply_action_to_set(program, &queries, addr, m);
        if !self.possible {
            lock(&self.shared).context_value_list = None;
        }
    }

    fn restore_xml(&mut self, parser: &mut PatternXmlParser) -> Result<(), XmlException> {
        let tag = if self.possible { PatternActionKind::PossibleFuncStart } else { PatternActionKind::FuncStart }.tag();
        let el = parser.start(&[tag])?;
        self.restore_xml_attributes(&el)?;
        parser.end()?;
        Ok(())
    }
}

/// `getFunctionAbove`: the function containing the address right before `addr`.
fn get_function_above(queries: &Queries<'_>, addr: &Address) -> Option<Address> {
    // make sure there is an end of function before this one, and addr is not in the function
    let addr_before = previous(addr)?;
    queries.function_containing_entry(&addr_before)
}

/// `checkAlreadyInFunctionAbove(Program, Address, Function)`: whether `addr` is part of the
/// function just preceding it (`func_above` is that function's entry). If the address is part of
/// another function than the one right above, the pattern should be applied, because it is most
/// likely a unique function that another function uses as a shared return.
fn check_already_in_function_above_with(queries: &Queries<'_>, addr: &Address, func_above: Option<&Address>) -> bool {
    // if no funcAbove, make sure an instruction, doesn't fall into this one.
    let Some(addr_before) = previous(addr) else { return false };
    if let Some(func_above) = func_above {
        // check if in function right above
        let my_func = queries.function_containing_entry(addr);
        // I could be in a different function, just not one above
        return my_func.is_some_and(|entry| entry == *func_above);
    }

    // no function above, but check for references, that would make this a function
    // or references that would imply it is part of another function.
    let view = queries.handles.lock();
    if let Some(instr) = view.instruction_containing(&addr_before) {
        if instr.fall_through.as_ref() == Some(addr) {
            return true;
        }
    }
    // check for references to this function, address
    for reference in view.references_to(addr) {
        // someone flows to or reads/writes this location, shouldn't be a start
        let reference_type = reference.reference_type();
        if reference_type.is_data() && !(reference_type.is_read() || reference_type.is_write()) {
            continue;
        }
        // any other reference to here is bad, since a function or other flow should
        //   have created the location
        return true;
    }
    false
}

/// `pureDataReferencesOnly`: true if there are only pure data references (no flow, or r/w) to
/// the location.
fn pure_data_references_only(queries: &Queries<'_>, addr_to_check: &Address) -> bool {
    let references = queries.handles.lock().references_to(addr_to_check);
    // An external entry point is a reference to the address too (`RefType.EXTERNAL_REF` from
    // `Address.NO_ADDRESS`), a data reference that neither reads nor writes.
    let entry_point = {
        let symbols = queries.program.get_symbol_table();
        let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
        symbols.is_external_entry_point(addr_to_check).unwrap_or(false)
    };
    if references.is_empty() {
        return entry_point;
    }
    for reference in references {
        let ref_type = reference.reference_type();
        if ref_type.is_flow() {
            return false;
        }
        if ref_type.is_read() || ref_type.is_write() {
            return false;
        }
        if ref_type.is_data() {
            continue;
        }
        return false;
    }
    true
}

/// `setFunctionLabel`: names `addr`, unless a symbol there already contains the label's text.
/// Answers whether a symbol was created.
fn set_function_label(program: &ProgramDB, addr: &Address, label: &str) -> bool {
    let symbol_table = program.get_symbol_table();
    // figure out if we've done this before.
    let existing = symbol_table.read().unwrap_or_else(|p| p.into_inner()).get_symbols(addr).unwrap_or_default();
    if existing.iter().any(|symbol| symbol.get_name().contains(label)) {
        return false;
    }
    let mut symbols = symbol_table.write().unwrap_or_else(|p| p.into_inner());
    match symbols.create_label(addr, label, SourceType::Analysis) {
        Ok(symbol) => {
            let _ = symbols.set_primary_symbol(symbol.get_id());
            true
        }
        // should not happen, unless there are bad characters in the name
        Err(_) => false,
    }
}

/// `setCurrentContext`: applies the collected context values at `addr` and throws them away.
/// Context that conflicts with what is laid down already loses.
fn set_current_context(shared: &Shared, program: &dyn Program, addr: &Address) {
    let Some(values) = lock(shared).context_value_list.take() else { return };
    let Some(mut program_context) = program.get_program_context() else { return };
    for value in values {
        // context conflicts cause problems, let already layed down context win.
        let _ = program_context.set_register_value(addr, addr, value);
    }
}

/// The `codeboundary` action: code starts or ends at the match. Port of `CodeBoundaryAction`.
struct CodeBoundaryAction {
    shared: Shared,
}

impl MatchAction for CodeBoundaryAction {
    fn apply(&self, program: &dyn Program, addr: &Address, _m: &Match<Pattern>) {
        let Some(db) = program.as_program_db() else { return };
        match Queries::new(db).code_unit_containing(addr) {
            CodeUnitKind::UndefinedData => {
                set_current_context(&self.shared, program, addr);
                let mut state = lock(&self.shared);
                state.disassem_result.add_address(addr); // Schedule for disassembly
                state.code_locations.add_address(addr);
            }
            CodeUnitKind::DefinedData | CodeUnitKind::None => {}
            CodeUnitKind::Instruction => {
                lock(&self.shared).code_locations.add_address(addr);
            }
        }
    }

    fn restore_xml(&mut self, parser: &mut PatternXmlParser) -> Result<(), XmlException> {
        parser.start(&["codeboundary"])?;
        parser.end()?;
        Ok(())
    }
}

/// The `setcontext` action: sets a context register at the match. Port of `ContextAction`.
pub(crate) struct ContextAction {
    shared: Shared,
    /// Name of the context register to be set.
    context_reg_name: Option<String>,
    value: Option<i64>,
}

impl ContextAction {
    /// `ContextAction(String, BigInteger)`.
    fn with_value(shared: Shared, register: &str, value: i64) -> Self {
        ContextAction { shared, context_reg_name: Some(register.to_string()), value: Some(value) }
    }

    /// `getName()`: the name of the register this action sets.
    pub(crate) fn get_name(&self) -> Option<&str> {
        self.context_reg_name.as_deref()
    }

    /// `getValue()`.
    pub(crate) fn get_value(&self) -> Option<i64> {
        self.value
    }
}

impl MatchAction for ContextAction {
    fn apply(&self, program: &dyn Program, addr: &Address, _m: &Match<Pattern>) {
        let Some(db) = program.as_program_db() else { return };
        if matches!(
            Queries::new(db).code_unit_containing(addr),
            CodeUnitKind::DefinedData | CodeUnitKind::Instruction
        ) {
            return;
        }
        let (Some(name), Some(value)) = (&self.context_reg_name, self.value) else { return };
        let register = db.get_language().get_registers().into_iter().find(|r| r.name() == name.as_str());
        if let Some(register) = register {
            lock(&self.shared)
                .context_value_list
                .get_or_insert_with(Vec::new)
                .push(RegisterValue::with_value(register, value as i128 as u128));
        }
    }

    fn restore_xml(&mut self, parser: &mut PatternXmlParser) -> Result<(), XmlException> {
        let el = parser.start(&["setcontext"])?;
        self.context_reg_name = el.get_attribute("name");
        self.value = Some(spec_xml_utils::decode_long(el.get_attribute("value").as_deref()));
        parser.end()?;
        Ok(())
    }
}

/// The [`PatternFactory`] of a [`FunctionStartAnalyzer`]: builds the actions that work on its
/// state, and the `align` post rule. Port of the analyzer's own `PatternFactory` implementation
/// (`getMatchActionByName`, `getPostRuleByName`).
#[derive(Clone)]
pub struct FunctionStartPatternFactory {
    shared: Shared,
}

impl PatternFactory for FunctionStartPatternFactory {
    fn get_match_action_by_name(&self, nm: &str) -> Option<Box<dyn MatchAction>> {
        match PatternActionKind::from_tag(nm)? {
            PatternActionKind::FuncStart => Some(Box::new(FunctionStartAction::new(self.shared.clone(), false))),
            PatternActionKind::PossibleFuncStart => {
                Some(Box::new(FunctionStartAction::new(self.shared.clone(), true)))
            }
            PatternActionKind::CodeBoundary => Some(Box::new(CodeBoundaryAction { shared: self.shared.clone() })),
            PatternActionKind::SetContext => {
                Some(Box::new(ContextAction { shared: self.shared.clone(), context_reg_name: None, value: None }))
            }
        }
    }

    fn get_post_rule_by_name(&self, nm: &str) -> Option<Box<dyn PostRule>> {
        (nm == "align").then(|| Box::new(AlignRule::new()) as Box<dyn PostRule>)
    }
}

/// Which pattern constraint file an analyzer reads its pattern files from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ConstraintsFile {
    /// `patternconstraints.xml`.
    Default,
    /// `prepatternconstraints.xml`: patterns better found before any code is disassembled.
    Pre,
}

impl ConstraintsFile {
    fn decision_tree(self) -> &'static PatternDecisionTree {
        static PRE: OnceLock<PatternDecisionTree> = OnceLock::new();
        match self {
            ConstraintsFile::Default => Patterns::get_pattern_decision_tree(),
            ConstraintsFile::Pre => PRE.get_or_init(|| {
                Patterns::get_pattern_decision_tree_for("prepatternconstraints.xml")
                    .expect("vendored prepatternconstraints.xml parses")
            }),
        }
    }
}

/// The hooks Java's anonymous `MemoryBytePatternSearcher` subclass overrides: context collected
/// by a pattern's `setcontext` actions applies only to that pattern's match.
struct FunctionStartHooks<'a> {
    program: &'a dyn Program,
    shared: &'a Shared,
}

impl MatchHooks for FunctionStartHooks<'_> {
    fn pre_match_apply(&mut self, _actions: &[Arc<dyn MatchAction>], _address: &Address) {
        lock(self.shared).context_value_list = None; // make sure, only context from these actions used
    }

    fn post_match_apply(&mut self, _actions: &[Arc<dyn MatchAction>], address: &Address) {
        // Actions might have set context, check if postcondition failed first
        let post_failed = lock(self.shared).postreq_failed_result.contains(address);
        if !post_failed {
            set_current_context(self.shared, self.program, address);
        }
        // get rid of the context list.
        lock(self.shared).context_value_list = None;
    }
}

/// The analyzer. Port of `FunctionStartAnalyzer`.
pub struct FunctionStartAnalyzer {
    base: AbstractAnalyzerBase,
    constraints: ConstraintsFile,
    shared: Shared,
    /// The searcher built from the pattern files: Java's `patternSearcher`.
    pattern_searcher: Mutex<Option<BulkPatternSearcher<Pattern>>>,
    /// Java's `explicitSearcher`, for dynamic function start pattern discovery.
    explicit_searcher: Option<BulkPatternSearcher<Pattern>>,
    /// True if we only analyze executable blocks.
    executable_blocks_only: bool,
}

impl FunctionStartAnalyzer {
    /// `FunctionStartAnalyzer()`: a byte analyzer named [`NAME`].
    pub fn new() -> Self {
        Self::with_name(NAME, AnalyzerType::ByteAnalyzer)
    }

    /// `FunctionStartAnalyzer(String, AnalyzerType)`.
    pub fn with_name(name: &str, analyzer_type: AnalyzerType) -> Self {
        Self::with_description(name, DESCRIPTION, analyzer_type)
    }

    /// `FunctionStartAnalyzer(String, String, AnalyzerType)`: runs just after the code analysis
    /// priority, enabled by default, and usable as a one-time analysis.
    pub fn with_description(name: &str, description: &str, analyzer_type: AnalyzerType) -> Self {
        let mut base = AbstractAnalyzerBase::new(name, description, analyzer_type);
        base.set_priority(AnalysisPriority::code_analysis().after().after());
        base.set_default_enablement(true);
        base.set_supports_one_time_analysis(true);
        let shared = Arc::new(Mutex::new(SearchState {
            name: name.to_string(),
            set_bookmark: OPTION_DEFAULT_BOOKMARKS,
            ..SearchState::default()
        }));
        FunctionStartAnalyzer {
            base,
            constraints: ConstraintsFile::Default,
            shared,
            pattern_searcher: Mutex::new(None),
            explicit_searcher: None,
            executable_blocks_only: true,
        }
    }

    /// Reads the patterns from `prepatternconstraints.xml` instead of `patternconstraints.xml`
    /// (`FunctionStartPreFuncAnalyzer`'s override of `getPatternDecisionTree`).
    pub(crate) fn use_pre_pattern_constraints(&mut self) {
        self.constraints = ConstraintsFile::Pre;
    }

    /// `getPatternDecisionTree`.
    pub fn get_pattern_decision_tree(&self) -> &'static PatternDecisionTree {
        self.constraints.decision_tree()
    }

    /// A factory for patterns whose actions work on this analyzer: what
    /// [`set_explicit_state`](Self::set_explicit_state)'s searcher is built from.
    pub fn pattern_factory(&self) -> FunctionStartPatternFactory {
        FunctionStartPatternFactory { shared: self.shared.clone() }
    }

    /// A `setcontext` action on this analyzer setting `register` to `value`
    /// (`new ContextAction(String, BigInteger)`).
    pub(crate) fn context_action(&self, register: &str, value: i64) -> ContextAction {
        ContextAction::with_value(self.shared.clone(), register, value)
    }

    /// `setExplicitState`: use `searcher`, which you created, instead of one made from the
    /// appropriate pattern files. Its actions should come from [`pattern_factory`](Self::pattern_factory).
    pub fn set_explicit_state(&mut self, searcher: BulkPatternSearcher<Pattern>) {
        self.explicit_searcher = Some(searcher);
    }

    /// `clearExplicitState`.
    pub fn clear_explicit_state(&mut self) {
        self.explicit_searcher = None;
    }

    /// `hasDataConstraints`: true if any pattern must follow new data. Known once patterns have
    /// been read ([`initialize`](Self::initialize), which `can_analyze` of the subclasses calls).
    pub fn has_data_constraints(&self) -> bool {
        lock(&self.shared).has_data_constraints
    }

    /// `hasCodeConstraints`: true if any pattern must follow code.
    pub fn has_code_constraints(&self) -> bool {
        lock(&self.shared).has_code_constraints
    }

    /// `hasFunctionStartConstraints`: true if any pattern must start at a function.
    pub fn has_function_start_constraints(&self) -> bool {
        lock(&self.shared).has_function_start_constraints
    }

    /// `canAnalyze`: whether any pattern file applies to the program.
    pub fn can_analyze_program(&self, program: &dyn Program) -> bool {
        let facts = PatternProgramFacts::of_program(program);
        Patterns::has_pattern_files(&facts, self.get_pattern_decision_tree())
    }

    /// The addresses of the program the potential matches were noted at
    /// (`getOrCreatePotentialMatchPropertyMap(program).getAddressSet()`).
    pub fn potential_matches(program: &ProgramDB) -> AddressSet {
        program.address_set_property(PRE_FUNCTION_MATCH_PROPERTY_NAME)
    }

    /// `initialize`: clears the running state and answers the searcher for the program's patterns,
    /// the explicit one if set. `None` when the pattern files cannot be read or hold no pattern.
    pub fn initialize(&self, program: &dyn Program) -> Option<BulkPatternSearcher<Pattern>> {
        {
            let mut state = lock(&self.shared);
            state.potential_func_result = AddressSet::new();
            state.disassem_result = AddressSet::new();
            state.code_locations = AddressSet::new();
            state.postreq_failed_result = AddressSet::new();
            state.func_result = AddressSet::new();
        }

        if let Some(explicit) = &self.explicit_searcher {
            return Some(explicit.clone());
        }

        let mut cached = self.pattern_searcher.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(searcher) = cached.as_ref() {
            return Some(searcher.clone());
        }

        let facts = PatternProgramFacts::of_program(program);
        let patterns = match load_patterns_with_tree(self.get_pattern_decision_tree(), &facts, &self.pattern_factory())
        {
            Ok(patterns) => patterns,
            Err(e) => {
                Msg::error("FunctionStartAnalyzer", &format!("Couldn't load pattern files: {e}"));
                return None;
            }
        };
        if patterns.is_empty() {
            return None;
        }
        let searcher = BulkPatternSearcher::new(patterns);
        *cached = Some(searcher.clone());
        Some(searcher)
    }

    /// `added`.
    pub fn added_impl(
        &mut self,
        program: &mut dyn Program,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        let program: &dyn Program = &*program;
        let Some(searcher) = self.initialize(program) else {
            let message = "Could not initialize a search state.";
            log.append_msg_from(Some(self.base.get_name()), message);
            log.set_status(message);
            return Ok(false);
        };
        let Some(db) = program.as_program_db() else { return Ok(false) };

        let do_executable_blocks_only = check_for_execute_block(db) && self.executable_blocks_only;

        // clear out any previous potential matches, because we are re-looking at these places
        // this will keep cruft from accumulating in the property map.
        db.remove_from_address_set_property(PRE_FUNCTION_MATCH_PROPERTY_NAME, set);

        let mut memory_searcher = MemoryBytePatternSearcher::with_searcher("Function Starts", searcher);
        memory_searcher.set_search_executable_only(do_executable_blocks_only);
        let mut hooks = FunctionStartHooks { program, shared: &self.shared };
        memory_searcher.search_borrowed(program, Some(set), monitor, &mut hooks)?;

        let (disassem_result, func_result, code_locations, potential_func_result) = {
            let state = lock(&self.shared);
            (
                state.disassem_result.clone(),
                state.func_result.clone(),
                state.code_locations.clone(),
                state.potential_func_result.clone(),
            )
        };

        if !disassem_result.is_empty() {
            // delay disassemble of possible function starts (AnalysisPriority.DISASSEMBLY)
            let delayed_disassembly = disassem_result.subtract(&func_result);
            disassemble(db, &delayed_disassembly);
            // disassemble known function starts now, at this analyzer's priority
            let do_now_disassembly = disassem_result.intersect(&func_result);
            disassemble(db, &do_now_disassembly);
        }
        db.set_analysis_protected_locations(&db.analysis_protected_locations().union(&code_locations));

        if !potential_func_result.is_empty() {
            // could be a pattern that said this is a function start, so it isn't potentially anymore
            let potential = potential_func_result.subtract(&func_result);

            // kick off a later analyzer to create the functions after all the fallout from disassemlby
            db.request_analysis(DeferredAnalysis {
                name: format!("{FUNCTION_START_SEARCH} delayed"),
                priority: AnalysisPriority::data_analysis().after().priority(),
                set: potential,
                run: Arc::new(possible_delayed_function_creator),
            });
        }

        if !func_result.is_empty() {
            // pattern said this is a functions start, kick off creation later: the function
            // priority is one after the disassembly priority, which is two before the running
            // analyzer's
            db.request_analysis(DeferredAnalysis {
                name: "Create Function".to_string(),
                priority: self.base.get_priority().priority() - 1,
                set: func_result,
                run: Arc::new(|program, set, monitor| CreateFunctionCmd::for_entries(set.clone()).apply(program, monitor)),
            });
        }
        Ok(true)
    }

    /// `registerOptions`.
    pub fn register_options_impl(&self, options: &mut dyn Options) {
        options.register_option(
            OPTION_NAME_DATABLOCKS,
            Box::new(OPTION_DEFAULT_DATABLOCKS),
            None,
            OPTION_DESCRIPTION_DATABLOCKS,
        );
        options.register_option(
            OPTION_NAME_BOOKMARKS,
            Box::new(lock(&self.shared).set_bookmark),
            None,
            OPTION_DESCRIPTION_BOOKMARKS,
        );
    }

    /// `optionsChanged`.
    pub fn options_changed_impl(&mut self, options: &dyn Options) {
        let datablocks = options.get_boolean(OPTION_NAME_DATABLOCKS, OPTION_DEFAULT_DATABLOCKS);
        self.executable_blocks_only = !datablocks;

        let mut state = lock(&self.shared);
        state.set_bookmark = options.get_boolean(OPTION_NAME_BOOKMARKS, state.set_bookmark);
    }
}

impl Default for FunctionStartAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for FunctionStartAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        &mut self.base
    }

    fn can_analyze(&self, program: &dyn Program) -> bool {
        self.can_analyze_program(program)
    }

    fn added(
        &mut self,
        program: &mut dyn Program,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        self.added_impl(program, set, monitor, log)
    }

    fn register_options(&self, options: &mut dyn Options, _program: &dyn Program) {
        self.register_options_impl(options);
    }

    fn options_changed(&mut self, options: &dyn Options, _program: &dyn Program) {
        self.options_changed_impl(options);
    }
}

/// `checkForExecuteBlock`: true if there are any blocks marked executable.
fn check_for_execute_block(program: &ProgramDB) -> bool {
    Program::get_memory(program).is_some_and(|memory| memory.get_blocks().iter().any(|block| block.is_execute()))
}

/// `analysisManager.disassemble(set)`: disassembles from each address of `set`, following flow.
fn disassemble(program: &ProgramDB, set: &AddressSet) {
    if set.is_empty() {
        return;
    }
    let mut disassembler = Disassembler::get_program_disassembler(program, Arc::new(DummyMonitor), None);
    disassembler.disassemble_program_set(program, set, None, true);
}

/// `PossibleDelayedFunctionCreator.added`: the one-time analysis that creates the functions the
/// patterns only said might start, after disassembly has settled.
fn possible_delayed_function_creator(program: &ProgramDB, set: &AddressSet, monitor: &dyn TaskMonitor) -> bool {
    let mut function_starts = AddressSet::new();
    for address in set.addresses(true) {
        if monitor.is_cancelled() {
            break;
        }
        // if there are any conditional references, then this can't be a function start
        if has_conditional_references(program, &address) {
            continue;
        }

        // Check for any function containing the potential start detected earlier in analysis
        if let Some(func_at) = function_containing(program, &address) {
            if *func_at.entry() == address {
                continue;
            }
            program.get_bookmark_store().write().unwrap_or_else(|p| p.into_inner()).set_bookmark(
                &address,
                bookmark_type::ANALYSIS,
                &format!("{FUNCTION_START_SEARCH} delayed Overlap"),
                "Function exists at probable good function start",
            );
            continue;
        }
        function_starts.add_address(&address);
    }

    // create functions that still don't exist/overlap
    CreateFunctionCmd::for_entries(function_starts).apply(program, monitor);
    true
}

/// `hasConditionalReferences`.
fn has_conditional_references(program: &ProgramDB, address: &Address) -> bool {
    let references = ProgramHandles::of(program).lock().references_to(address);
    references.iter().any(|reference| reference.reference_type().is_conditional())
}

#[cfg(test)]
mod tests;
