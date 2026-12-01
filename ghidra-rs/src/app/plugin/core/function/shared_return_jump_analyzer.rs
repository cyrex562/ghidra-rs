//! Port of `ghidra.app.plugin.core.function.SharedReturnJumpAnalyzer`: the instruction-analyzer
//! half of "Shared Return Calls". When code is added it finds the jumps in it whose destination
//! is already a function and hands those functions to the [`SharedReturnAnalyzer`] logic.
//!
//! The Java class extends `SharedReturnAnalyzer`; here it holds one (composition) and delegates
//! the options and enablement to it.

use crate::app::plugin::core::function::shared_return_analyzer::SharedReturnAnalyzer;
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::importer::message_log::MessageLog;
use crate::framework::options::Options;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::block::flow_view::ProgramHandles;
use crate::program::model::listing::Program;
use crate::program::model::symbol::Reference;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// `SharedReturnJumpAnalyzer.NOTIFICATION_INTERVAL`.
const NOTIFICATION_INTERVAL: usize = 4096;

/// The analyzer. Port of `SharedReturnJumpAnalyzer`.
pub struct SharedReturnJumpAnalyzer {
    inner: SharedReturnAnalyzer,
}

impl SharedReturnJumpAnalyzer {
    /// `SharedReturnJumpAnalyzer.NAME`: the parent's name, so that it only shows up once in the
    /// analysis options.
    pub const NAME: &'static str = SharedReturnAnalyzer::NAME;

    /// `SharedReturnJumpAnalyzer()`: an instruction analyzer that does not support one-time
    /// analysis.
    pub fn new() -> Self {
        let mut inner = SharedReturnAnalyzer::with_type(
            Self::NAME,
            SharedReturnAnalyzer::DESCRIPTION,
            AnalyzerType::InstructionAnalyzer,
        );
        inner.base_mut().set_supports_one_time_analysis(false);
        SharedReturnJumpAnalyzer { inner }
    }

    /// The jumps in `set` whose destinations are functions: those destinations, as one-address
    /// ranges. Cancellation is an error, as `monitor.checkCancelled()` throws in Java.
    fn jump_destination_functions(
        program: &ProgramDB,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
    ) -> Result<AddressSet, CancelledException> {
        let mut shared_return_set = AddressSet::new();

        let mut count = 0usize;
        let initial_count = set.num_addresses() as i64;
        monitor.initialize(initial_count);
        let mut left_set = AddressSet::from_set(set);

        let handles = ProgramHandles::of(program);
        let mut sources: Vec<Address> = Vec::new();
        {
            let view = handles.lock();
            let mut ranges = set.address_ranges();
            while let Some(range) = ranges.next() {
                sources.extend(view.references.source_addresses(range.min_address(), range.max_address()).cloned());
            }
        }

        // gather up all the locations that are referenced as calls
        for addr in sources {
            monitor.check_cancelled()?;

            count += 1;
            if count > NOTIFICATION_INTERVAL {
                if let Some(min) = left_set.min_address() {
                    left_set.delete_range(&min, &addr);
                }
                monitor.set_progress(initial_count - left_set.num_addresses() as i64);
                monitor.set_message(&format!("Find Shared Return : {addr}"));
                count = 0;
            }

            let jump_destinations: Vec<Address> = {
                let view = handles.lock();
                let Some(instr) = view.instruction_at(&addr) else { continue };
                if !instr.flow_type.is_jump() {
                    continue;
                }
                view.references
                    .flow_references_from(&addr)
                    .into_iter()
                    .filter(|reference| reference.reference_type().is_jump())
                    .map(|reference| reference.to_address())
                    .collect()
            };
            if jump_destinations.is_empty() {
                continue;
            }

            // check if the refto is a function; throw it on the jump to function list
            let functions = program.get_function_store();
            let functions = functions.read().unwrap_or_else(|p| p.into_inner());
            for entry_addr in jump_destinations {
                if functions.function_at(&entry_addr).is_some() {
                    shared_return_set.add_range(&entry_addr, &entry_addr);
                }
            }
        }
        Ok(shared_return_set)
    }
}

impl Default for SharedReturnJumpAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for SharedReturnJumpAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        self.inner.base()
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        self.inner.base_mut()
    }

    /// Called when code has been added. Looks at the instructions for jumps to functions that
    /// are shared returns.
    fn added(
        &mut self,
        program: &mut dyn Program,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        let shared_return_set = {
            let Some(db) = program.as_program_db() else { return Ok(false) };
            Self::jump_destination_functions(db, set, monitor)?
        };
        AbstractAnalyzer::added(&mut self.inner, program, &shared_return_set, monitor, log)
    }

    fn get_default_enablement(&self, program: &dyn Program) -> bool {
        AbstractAnalyzer::get_default_enablement(&self.inner, program)
    }

    fn register_options(&self, options: &mut dyn Options, program: &dyn Program) {
        AbstractAnalyzer::register_options(&self.inner, options, program);
    }

    fn options_changed(&mut self, options: &dyn Options, program: &dyn Program) {
        AbstractAnalyzer::options_changed(&mut self.inner, options, program);
    }
}
