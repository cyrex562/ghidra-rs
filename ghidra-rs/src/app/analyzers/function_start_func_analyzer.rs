//! Port of `ghidra.app.analyzers.FunctionStartFuncAnalyzer`: the function analyzer that finishes
//! the patterns which may only match where a function already exists (`validcode="function"`).
//! The other function start analyzers note such a match's address and fail it; this one runs
//! after functions are created, over only the noted addresses, and acts on them.
//!
//! It is only registered for programs whose patterns have such a constraint (none of the 64-bit
//! x86 pattern files do).

use crate::app::analyzers::function_start_analyzer::FunctionStartAnalyzer;
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::importer::message_log::MessageLog;
use crate::framework::options::Options;
use crate::program::model::address::{AddressSetView};
use crate::program::model::listing::Program;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// The analyzer. Port of `FunctionStartFuncAnalyzer`.
pub struct FunctionStartFuncAnalyzer {
    inner: FunctionStartAnalyzer,
}

impl FunctionStartFuncAnalyzer {
    /// `FUNCTION_START_POST_SEARCH`.
    pub const FUNCTION_START_POST_SEARCH: &'static str = "Function Start Post Search";

    /// `FunctionStartFuncAnalyzer()`: a function analyzer named like the base analyzer, running
    /// two priorities before function analysis, not usable as a one-time analysis.
    pub fn new() -> Self {
        let mut inner = FunctionStartAnalyzer::with_name(
            crate::app::analyzers::function_start_analyzer::NAME,
            AnalyzerType::FunctionAnalyzer,
        );
        inner.base_mut().set_supports_one_time_analysis(false);
        inner.base_mut().set_priority(AnalysisPriority::function_analysis().before().before());
        FunctionStartFuncAnalyzer { inner }
    }

    /// The function start analyzer this one is built on.
    pub fn function_start_analyzer(&self) -> &FunctionStartAnalyzer {
        &self.inner
    }

    /// The function start analyzer this one is built on, mutably: for `set_explicit_state` and
    /// `clear_explicit_state`, which Java's subclasses inherit.
    pub fn function_start_analyzer_mut(&mut self) -> &mut FunctionStartAnalyzer {
        &mut self.inner
    }
}

impl Default for FunctionStartFuncAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for FunctionStartFuncAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        self.inner.base()
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        self.inner.base_mut()
    }

    /// Passes the matches whose address was noted by an earlier search (the function-existence
    /// prerequisite failed there) to the real search, which now takes the action.
    fn added(
        &mut self,
        program: &mut dyn Program,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        // check that the check function later property has been set at the functions start
        // before passing the cut down address set to the real search algorithm to take the correct action
        let Some(db) = program.as_program_db() else { return Ok(false) };
        let potential_pre_matches = FunctionStartAnalyzer::potential_matches(db);
        let set = set.intersect(&potential_pre_matches);

        // no previous no-function existing pre-requisites to check
        if set.is_empty() {
            return Ok(true);
        }

        self.inner.added_impl(program, &set, monitor, log)
    }

    fn can_analyze(&self, program: &dyn Program) -> bool {
        if !self.inner.can_analyze_program(program) {
            return false;
        }
        if self.inner.initialize(program).is_none() {
            return false;
        }
        self.inner.has_function_start_constraints()
    }

    fn register_options(&self, options: &mut dyn Options, _program: &dyn Program) {
        self.inner.register_options_impl(options);
    }

    fn options_changed(&mut self, options: &dyn Options, _program: &dyn Program) {
        self.inner.options_changed_impl(options);
    }
}
