//! Port of `ghidra.app.plugin.core.function.FunctionAnalyzer` ("Subroutine References"): creates
//! functions at the destinations of direct calls in newly created code.
//!
//! `CreateThunkAnalyzer` extends this class in Java and reuses its `added` with
//! `createOnlyThunks` set; here that body is [`FunctionAnalyzer::create_functions_at_calls`], which
//! both analyzers call.
//!
//! # Divergences
//!
//! * `fallthroughCall` compares the instruction's fall-through address with the reference's
//!   destination using `==` on two `Address` objects, which in Java is an identity test that is
//!   never true for addresses read from different places, so Java creates a function at a call to
//!   the next instruction. The comment above the method says the call is to be ignored, and this port
//!   compares the addresses by value to do that.
//! * `AutoAnalysisManager.createFunction` queues a `CreateFunctionCmd` for the manager to run; here
//!   the command runs at once (nothing else is running).

use crate::app::cmd::function::create_function_cmd::{function_at, CreateFunctionCmd};
use crate::app::cmd::function::create_thunk_function_cmd::get_thunked_addr;
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::importer::message_log::MessageLog;
use crate::program::database::function::FunctionRecord;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::block::flow_view::ProgramHandles;
use crate::program::model::listing::Program;
use crate::program::model::symbol::Reference;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// `FunctionAnalyzer.NOTIFICATION_INTERVAL`.
const NOTIFICATION_INTERVAL: usize = 256;

/// The analyzer. Port of `FunctionAnalyzer`.
pub struct FunctionAnalyzer {
    base: AbstractAnalyzerBase,
}

impl FunctionAnalyzer {
    /// `FunctionAnalyzer.NAME`.
    pub const NAME: &'static str = "Subroutine References";
    /// `FunctionAnalyzer.DESCRIPTION`.
    pub const DESCRIPTION: &'static str = "Create Function definitions for code that is called.";
    /// `FunctionAnalyzer.FIND_FUNCTION_STARTS_MSG`.
    pub const FIND_FUNCTION_STARTS_MSG: &'static str = "Find Function Starts : ";

    /// `FunctionAnalyzer()`: an instruction analyzer at `CODE_ANALYSIS.before()`, enabled by default.
    pub fn new() -> Self {
        let mut base = AbstractAnalyzerBase::new(Self::NAME, Self::DESCRIPTION, AnalyzerType::InstructionAnalyzer);
        base.set_priority(AnalysisPriority::code_analysis().before());
        base.set_default_enablement(true);
        FunctionAnalyzer { base }
    }

    /// The body of `FunctionAnalyzer.added`: finds the direct calls from the instructions in `set`
    /// and creates functions at their destinations that are not functions yet. With
    /// `create_only_thunks`, only destinations that are thunks get a function. `message` prefixes
    /// the progress message.
    pub(crate) fn create_functions_at_calls(
        program: &ProgramDB,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        create_only_thunks: bool,
        message: &str,
    ) -> bool {
        let mut func_starts = AddressSet::new();
        monitor.initialize(set.num_addresses() as i64);

        // gather up all the locations that are referenced as calls
        {
            let handles = ProgramHandles::of(program);
            let view = handles.lock();
            let mut count = 0;
            let mut ranges = set.address_ranges();
            'ranges: while let Some(range) = ranges.next() {
                let sources: Vec<Address> =
                    view.references.source_addresses(range.min_address(), range.max_address()).cloned().collect();
                for addr in sources {
                    if monitor.is_cancelled() {
                        break 'ranges;
                    }
                    count += 1;
                    if count > NOTIFICATION_INTERVAL {
                        monitor.set_message(&format!("{message}{addr}"));
                        count = 0;
                    }
                    let Some(instr) = view.instruction_at(&addr) else { continue };
                    if !instr.flow_type.is_call() {
                        continue;
                    }
                    for reference in view.references.flow_references_from(&addr) {
                        if !reference.reference_type().is_call() {
                            continue;
                        }
                        // ignore calls to the code that follows the call
                        let entry = reference.to_address();
                        if instr.fall_through.as_ref() == Some(&entry) {
                            continue;
                        }
                        func_starts.add_range(&entry, &entry);
                    }
                }
            }
        }

        // create functions at all the locations that are called, removing any addresses that are
        // already functions (other than placeholders that should be fixed)
        let existing: Vec<Address> = func_starts
            .addresses(true)
            .filter(|entry| {
                function_at(program, entry)
                    .is_some_and(|function| !Self::is_placeholder_function_that_should_be_fixed(program, &function))
            })
            .collect();
        for entry in &existing {
            func_starts.delete_range(entry, entry);
        }

        // if only creating thunks, get rid of any function starts that aren't a thunk
        if create_only_thunks && !func_starts.is_empty() {
            let mut thunk_starts = AddressSet::new();
            for entry in func_starts.addresses(true) {
                if get_thunked_addr(program, &entry, true).is_some() {
                    thunk_starts.add_range(&entry, &entry);
                }
            }
            func_starts = thunk_starts;
        }

        if !func_starts.is_empty() && !monitor.is_cancelled() {
            CreateFunctionCmd::for_entries(func_starts).apply(program, monitor);
        }
        true
    }

    /// `isPlaceHolderFunctionThatShouldBeFixed`: whether the function's body is one address and the
    /// instruction at its entry is longer than that or does not end the flow.
    fn is_placeholder_function_that_should_be_fixed(program: &ProgramDB, function: &FunctionRecord) -> bool {
        if function.body().num_addresses() > 1 {
            return false;
        }
        let handles = ProgramHandles::of(program);
        let view = handles.lock();
        let Some(instr) = view.instruction_at(function.entry()) else { return false };
        // if instruction length longer than the body, or the instruction isn't terminal
        let length = instr.max.offset() - instr.min.offset() + 1;
        length > 1 || !instr.flow_type.is_terminal()
    }
}

impl Default for FunctionAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for FunctionAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        &mut self.base
    }

    fn added(
        &mut self,
        program: &mut dyn Program,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        _log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        let Some(program) = program.as_program_db() else { return Ok(false) };
        Ok(Self::create_functions_at_calls(program, set, monitor, false, Self::FIND_FUNCTION_STARTS_MSG))
    }
}

/// The code shared by the function-analyzer tests, laid out in a block at 0x1000:
///
/// ```text
/// 0x1000: call 0x1010        0x1010: nop; nop; ret
/// 0x1005: call 0x1020        0x1020: jmp 0x1030      (a thunk)
/// 0x100a: ret                0x1030: ret
/// 0x1040: call 0x1045        0x1045: ret              (a call to the next instruction)
/// ```
#[cfg(test)]
pub(crate) fn call_graph_program(test: &str) -> Option<ProgramDB> {
    use crate::app::plugin::core::analysis::test_support::{x86_program, Block};
    let mut code = vec![0xccu8; 0x100];
    for (offset, bytes) in [
        (0x00, &[0xe8, 0x0b, 0x00, 0x00, 0x00][..]),
        (0x05, &[0xe8, 0x16, 0x00, 0x00, 0x00]),
        (0x0a, &[0xc3]),
        (0x10, &[0x90, 0x90, 0xc3]),
        (0x20, &[0xe9, 0x0b, 0x00, 0x00, 0x00]),
        (0x30, &[0xc3]),
        (0x40, &[0xe8, 0x00, 0x00, 0x00, 0x00]),
        (0x45, &[0xc3]),
    ] {
        code[offset..offset + bytes.len()].copy_from_slice(bytes);
    }
    x86_program(test, &[Block { name: "text", start: 0x1000, bytes: &code, execute: true }])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{at, disassemble, function, function_entries, run_added};
    use crate::app::services::analyzer::Analyzer;
    use crate::app::services::analyzer_type::AnalyzerType;
    use crate::program::model::symbol::SourceType;

    #[test]
    fn it_is_the_subroutine_references_instruction_analyzer() {
        let analyzer = FunctionAnalyzer::new();
        let analyzer: &dyn Analyzer = &analyzer;
        assert_eq!(analyzer.get_name(), "Subroutine References");
        assert_eq!(analyzer.get_description(), "Create Function definitions for code that is called.");
        assert_eq!(analyzer.get_analysis_type(), AnalyzerType::InstructionAnalyzer);
        // CODE_ANALYSIS.before()
        assert_eq!(analyzer.get_priority().priority(), 399);
    }

    #[test]
    fn functions_are_created_at_direct_call_destinations() {
        let Some(mut program) = call_graph_program("functions_are_created_at_direct_call_destinations") else { return };
        disassemble(&program, 0x1000);
        disassemble(&program, 0x1040);
        let mut analyzer = FunctionAnalyzer::new();
        assert!(run_added(&mut analyzer, &mut program, None));

        // the callers get no function; each destination gets one, and the thunk's target too;
        // the call to the next instruction is ignored
        assert_eq!(function_entries(&program), vec![0x1010, 0x1020, 0x1030]);
        assert!(function(&program, 0x1020).unwrap().is_thunk());
        assert_eq!(function(&program, 0x1010).unwrap().body().num_addresses(), 3);
    }

    #[test]
    fn only_the_given_addresses_are_searched_for_calls() {
        let Some(mut program) = call_graph_program("only_the_given_addresses_are_searched_for_calls") else { return };
        disassemble(&program, 0x1000);
        let mut only_first_call = AddressSet::new();
        only_first_call.add_range(&at(&program, 0x1000), &at(&program, 0x1004));
        let mut analyzer = FunctionAnalyzer::new();
        run_added(&mut analyzer, &mut program, Some(&only_first_call));
        assert_eq!(function_entries(&program), vec![0x1010]);
    }

    #[test]
    fn a_placeholder_function_at_a_call_destination_gets_its_body() {
        let Some(mut program) = call_graph_program("a_placeholder_function_at_a_call_destination_gets_its_body") else {
            return;
        };
        disassemble(&program, 0x1000);
        let entry = at(&program, 0x1010);
        program.create_function("placeholder", &entry, &AddressSet::from_address(entry.clone()), SourceType::UserDefined).unwrap();
        let mut analyzer = FunctionAnalyzer::new();
        run_added(&mut analyzer, &mut program, None);
        assert_eq!(function(&program, 0x1010).unwrap().body().num_addresses(), 3);
    }

    #[test]
    fn an_existing_function_is_left_alone() {
        let Some(mut program) = call_graph_program("an_existing_function_is_left_alone") else { return };
        disassemble(&program, 0x1000);
        let entry = at(&program, 0x1010);
        let body = AddressSet::from_start_end(entry.clone(), at(&program, 0x1011));
        program.create_function("mine", &entry, &body, SourceType::UserDefined).unwrap();
        let mut analyzer = FunctionAnalyzer::new();
        run_added(&mut analyzer, &mut program, None);
        // a multi-address body is not a placeholder
        assert_eq!(function(&program, 0x1010).unwrap().body().num_addresses(), 2);
    }
}
