//! Port of `ghidra.app.plugin.core.function.ExternalEntryFunctionAnalyzer` ("External Entry
//! References"): creates functions at external entry points that already hold code.
//!
//! `AutoAnalysisManager.createFunction` queues the command for the manager to run; here it runs at
//! once.

use crate::app::cmd::function::create_function_cmd::{function_at, CreateFunctionCmd};
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::importer::message_log::MessageLog;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::block::flow_view::ProgramHandles;
use crate::program::model::listing::Program;
use crate::program::model::symbol::SymbolTable;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// The analyzer. Port of `ExternalEntryFunctionAnalyzer`.
pub struct ExternalEntryFunctionAnalyzer {
    base: AbstractAnalyzerBase,
}

impl ExternalEntryFunctionAnalyzer {
    /// `ExternalEntryFunctionAnalyzer.NAME`.
    pub const NAME: &'static str = "External Entry References";
    /// `ExternalEntryFunctionAnalyzer.DESCRIPTION`.
    pub const DESCRIPTION: &'static str =
        "Creates function definitions for external entry points where instructions already exist.";

    /// `ExternalEntryFunctionAnalyzer()`: a byte analyzer at `CODE_ANALYSIS.before().before()`,
    /// enabled by default.
    pub fn new() -> Self {
        let mut base = AbstractAnalyzerBase::new(Self::NAME, Self::DESCRIPTION, AnalyzerType::ByteAnalyzer);
        base.set_priority(AnalysisPriority::code_analysis().before().before());
        base.set_default_enablement(true);
        ExternalEntryFunctionAnalyzer { base }
    }

    /// Whether `addr` would be a good function start: an instruction starts there, and no
    /// instruction falls through into it (other code creates functions from references).
    /// Port of `isGoodFunctionStart(Program, Address)`.
    pub fn is_good_function_start(program: &ProgramDB, addr: &Address) -> bool {
        let handles = ProgramHandles::of(program);
        let view = handles.lock();
        // check location starts with an instruction
        if view.instruction_at(addr).is_none() {
            return false;
        }
        let Ok(before) = addr.previous() else { return true };
        // check if the instruction before falls into this one
        match view.instruction_containing(&before) {
            Some(instr) => instr.fall_through.as_ref() != Some(addr),
            None => true,
        }
    }
}

impl Default for ExternalEntryFunctionAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for ExternalEntryFunctionAnalyzer {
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
        let mut func_starts = AddressSet::new();

        monitor.set_message("Finding External Entry Functions");
        let entries: Vec<Address> = program
            .get_symbol_table()
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get_external_entry_point_iterator()
            .collect();
        for entry in entries {
            if monitor.is_cancelled() {
                break;
            }
            if !set.contains(&entry) {
                continue;
            }
            // must have an instruction at the entry, and not be part of another function
            if !Self::is_good_function_start(program, &entry) {
                continue;
            }
            // remove any addresses that are already functions
            if function_at(program, &entry).is_some() {
                continue;
            }
            func_starts.add_range(&entry, &entry);
        }

        if monitor.is_cancelled() {
            return Ok(false);
        }
        if !func_starts.is_empty() {
            CreateFunctionCmd::for_entries(func_starts).apply(program, monitor);
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{at, disassemble, external_entry, function_entries, run_added};
    use crate::app::plugin::core::function::function_analyzer::call_graph_program;
    use crate::app::services::analyzer::Analyzer;
    use crate::app::services::analyzer_type::AnalyzerType;

    #[test]
    fn it_is_the_external_entry_references_byte_analyzer() {
        let analyzer = ExternalEntryFunctionAnalyzer::new();
        let analyzer: &dyn Analyzer = &analyzer;
        assert_eq!(analyzer.get_name(), "External Entry References");
        assert_eq!(analyzer.get_analysis_type(), AnalyzerType::ByteAnalyzer);
        // CODE_ANALYSIS.before().before()
        assert_eq!(analyzer.get_priority().priority(), 398);
    }

    #[test]
    fn a_good_function_start_has_code_that_nothing_falls_into() {
        let Some(program) = call_graph_program("a_good_function_start_has_code_that_nothing_falls_into") else { return };
        disassemble(&program, 0x1000);
        let good = |offset| ExternalEntryFunctionAnalyzer::is_good_function_start(&program, &at(&program, offset));
        assert!(good(0x1000), "the first instruction");
        assert!(!good(0x1005), "the call before it falls through to it");
        assert!(!good(0x1001), "inside an instruction");
        assert!(good(0x1010), "the instruction before it ends the flow");
        assert!(!good(0x1050), "no code");
    }

    #[test]
    fn functions_are_created_at_external_entry_points_that_are_good_starts() {
        let Some(mut program) = call_graph_program("functions_are_created_at_external_entry_points_that_are_good_starts")
        else {
            return;
        };
        disassemble(&program, 0x1000);
        for entry in [0x1000, 0x1005, 0x1050] {
            external_entry(&program, entry);
        }
        let mut analyzer = ExternalEntryFunctionAnalyzer::new();
        assert!(run_added(&mut analyzer, &mut program, None));
        assert_eq!(function_entries(&program), vec![0x1000]);

        // running again changes nothing: the entry is a function now
        assert!(run_added(&mut analyzer, &mut program, None));
        assert_eq!(function_entries(&program), vec![0x1000]);
    }

    #[test]
    fn only_entry_points_in_the_given_set_are_considered() {
        let Some(mut program) = call_graph_program("only_entry_points_in_the_given_set_are_considered") else { return };
        disassemble(&program, 0x1000);
        external_entry(&program, 0x1000);
        external_entry(&program, 0x1010);
        let mut later = AddressSet::new();
        later.add_range(&at(&program, 0x1008), &at(&program, 0x1020));
        let mut analyzer = ExternalEntryFunctionAnalyzer::new();
        run_added(&mut analyzer, &mut program, Some(&later));
        assert_eq!(function_entries(&program), vec![0x1010]);
    }
}
