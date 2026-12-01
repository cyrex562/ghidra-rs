//! Port of `ghidra.app.plugin.core.function.StackVariableAnalyzer` ("Stack"): creates the stack
//! variables of each function and a stack reference on every operand that uses one. The work is
//! [`NewFunctionStackAnalysisCmd`].
//!
//! # Differences from Java
//!
//! * **Single-threaded.** Java runs the per-function analyses on up to `Max Threads` worker
//!   threads (default 2); here they run one after another in address order, as the constant
//!   propagation analyzer does. The `Max Threads` option is registered and read, and has no
//!   further effect.

use std::collections::BTreeSet;

use crate::app::cmd::function::new_function_stack_analysis_cmd::NewFunctionStackAnalysisCmd;
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::importer::message_log::MessageLog;
use crate::framework::options::Options;
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::listing::Program;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// The analyzer. Port of `StackVariableAnalyzer`.
pub struct StackVariableAnalyzer {
    base: AbstractAnalyzerBase,
    max_thread_count: i32,
    do_create_local_stack_vars: bool,
    do_create_stack_params: bool,
}

impl StackVariableAnalyzer {
    /// `NAME`.
    pub const NAME: &'static str = "Stack";
    /// `DESCRIPTION`.
    pub const DESCRIPTION: &'static str = "Creates stack variables for a function.";
    /// `MAX_THREAD_COUNT_OPTION_NAME`.
    pub const MAX_THREAD_COUNT_OPTION_NAME: &'static str = "Max Threads";
    const MAX_THREAD_COUNT_OPTION_DESCRIPTION: &'static str =
        "Maximum threads for stack variable reference creation.  Too many threads causes thrashing in DB.";
    const MAX_THREAD_COUNT_OPTION_DEFAULT_VALUE: i32 = 2;
    /// The "Create Local Variables" option's name.
    pub const CREATE_LOCAL_VARIABLES_OPTION_NAME: &'static str = "Create Local Variables";
    /// The "Create Param Variables" option's name.
    pub const CREATE_PARAM_VARIABLES_OPTION_NAME: &'static str = "Create Param Variables";

    /// `StackVariableAnalyzer()`: a function analyzer that runs after data type propagation
    /// (`DATA_TYPE_PROPOGATION.after().after().after()`), enabled by default and supporting
    /// one-time analysis.
    pub fn new() -> Self {
        let mut base = AbstractAnalyzerBase::new(Self::NAME, Self::DESCRIPTION, AnalyzerType::FunctionAnalyzer);
        base.set_priority(AnalysisPriority::data_type_propagation().after().after().after());
        base.set_default_enablement(true);
        base.set_supports_one_time_analysis(true);
        StackVariableAnalyzer {
            base,
            max_thread_count: Self::MAX_THREAD_COUNT_OPTION_DEFAULT_VALUE,
            do_create_local_stack_vars: true,
            do_create_stack_params: false,
        }
    }

    /// `findDefinedFunctions`: the entry point of each function overlapping `set`.
    ///
    /// # Errors
    /// [`CancelledException`] when the monitor is cancelled.
    pub fn find_defined_functions(
        &self,
        program: &dyn Program,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
    ) -> Result<BTreeSet<Address>, CancelledException> {
        monitor.set_message("Finding function locations...");
        monitor.initialize(set.num_addresses() as i64);
        let mut locations = BTreeSet::new();
        let Some(db) = program.as_program_db() else { return Ok(locations) };
        let functions = db.get_function_store();
        let functions = functions.read().unwrap_or_else(|p| p.into_inner());
        for id in functions.functions_overlapping(set) {
            monitor.check_cancelled()?;
            if let Some(function) = functions.function(id) {
                locations.insert(function.entry().clone());
            }
        }
        Ok(locations)
    }
}

impl Default for StackVariableAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for StackVariableAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        &mut self.base
    }

    /// `added`: analyze the stack of every function in `set`.
    fn added(
        &mut self,
        program: &mut dyn Program,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        _log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        // first split out all the function locations, make those the starts
        let locations = self.find_defined_functions(program, set, monitor)?;

        monitor.initialize(locations.len() as i64);
        monitor.set_message(self.base.get_name());
        let mut analyzed = AddressSet::new();
        for location in &locations {
            monitor.check_cancelled()?;
            if analyzed.contains(location) {
                monitor.increment_progress(1);
                continue;
            }
            let result = self.analyze_location(program, location, None, monitor)?;
            analyzed.add_set(&result);
            monitor.increment_progress(1);
        }
        Ok(true)
    }

    /// `analyzeLocation`: analyze the stack of the function at `start`. Nothing is reported as
    /// flowed to.
    fn analyze_location(
        &self,
        program: &dyn Program,
        start: &Address,
        _set: Option<&AddressSet>,
        monitor: &dyn TaskMonitor,
    ) -> Result<AddressSet, CancelledException> {
        let Some(db) = program.as_program_db() else { return Ok(AddressSet::new()) };
        let entry = AddressSet::from_start_end(start.clone(), start.clone());
        let mut cmd =
            NewFunctionStackAnalysisCmd::with_options(&entry, self.do_create_stack_params, self.do_create_local_stack_vars, false);
        cmd.apply(db, monitor);
        Ok(AddressSet::new())
    }

    fn register_options(&self, options: &mut dyn Options, _program: &dyn Program) {
        options.register_option(
            Self::CREATE_LOCAL_VARIABLES_OPTION_NAME,
            Box::new(self.do_create_local_stack_vars),
            None,
            "Create Function Local stack variables and references",
        );
        options.register_option(
            Self::CREATE_PARAM_VARIABLES_OPTION_NAME,
            Box::new(self.do_create_stack_params),
            None,
            "Create Function Parameter stack variables and references",
        );
        options.register_option(
            Self::MAX_THREAD_COUNT_OPTION_NAME,
            Box::new(self.max_thread_count),
            None,
            Self::MAX_THREAD_COUNT_OPTION_DESCRIPTION,
        );
    }

    fn options_changed(&mut self, options: &dyn Options, _program: &dyn Program) {
        self.do_create_local_stack_vars =
            options.get_boolean(Self::CREATE_LOCAL_VARIABLES_OPTION_NAME, self.do_create_local_stack_vars);
        self.do_create_stack_params =
            options.get_boolean(Self::CREATE_PARAM_VARIABLES_OPTION_NAME, self.do_create_stack_params);
        self.max_thread_count = options.get_int(Self::MAX_THREAD_COUNT_OPTION_NAME, self.max_thread_count);
    }
}
