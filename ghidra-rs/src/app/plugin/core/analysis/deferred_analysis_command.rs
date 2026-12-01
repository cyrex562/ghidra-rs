//! The command the analysis manager queues for an analysis an analyzer asked for while it ran
//! ([`DeferredAnalysis`]): Java's `OneShotAnalysisCommand` for `scheduleOneTimeAnalysis`, and the
//! `DisassembleCommand`/`CreateFunctionCmd` of `AutoAnalysisManager.disassemble`/`createFunction`.
//!
//! Java analyzers look the manager up (`AutoAnalysisManager.getAnalysisManager(program)`) and
//! schedule work on it. Analyzers here are not handed the manager, so they leave the request on
//! the program ([`ProgramDB::request_analysis`]) and the manager turns each into one of these
//! after the analyzer returns.

use crate::framework::cmd::background_command::{BackgroundCommand, BackgroundCommandBase};
use crate::program::database::program_db::{DeferredAnalysis, ProgramDB};
use crate::program::model::address::AddressSet;
use crate::program::model::listing::Program;
use crate::util::task::TaskMonitor;
use std::sync::Arc;

type Run = Arc<dyn Fn(&ProgramDB, &AddressSet, &dyn TaskMonitor) -> bool + Send + Sync>;

/// Runs one [`DeferredAnalysis`] over its address set.
pub struct DeferredAnalysisCommand {
    base: BackgroundCommandBase,
    set: AddressSet,
    run: Run,
}

impl DeferredAnalysisCommand {
    /// The command for `request`: named after it, with progress and cancellable, not modal.
    pub fn new(request: DeferredAnalysis) -> Self {
        DeferredAnalysisCommand {
            base: BackgroundCommandBase::new(request.name, true, true, false),
            set: request.set,
            run: request.run,
        }
    }
}

impl BackgroundCommand<dyn Program> for DeferredAnalysisCommand {
    fn base(&self) -> &BackgroundCommandBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut BackgroundCommandBase {
        &mut self.base
    }

    /// Runs the analysis on a [`ProgramDB`]; any other program has nothing to analyze.
    fn apply_to(&mut self, program: &mut (dyn Program + 'static), monitor: &dyn TaskMonitor) -> bool {
        match program.as_program_db() {
            Some(db) => (self.run)(db, &self.set, monitor),
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{at, x86_program, Block};
    use crate::program::model::address::AddressSetView;
    use crate::util::task::DummyMonitor;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn the_command_runs_the_request_over_its_set_on_a_program_db() {
        let Some(mut program) = x86_program(
            "the_command_runs_the_request_over_its_set_on_a_program_db",
            &[Block { name: ".text", start: 0x1000, bytes: &[0xc3; 4], execute: true }],
        ) else {
            return;
        };
        let seen = Arc::new(AtomicUsize::new(0));
        let counter = seen.clone();
        let request = DeferredAnalysis {
            name: "later".into(),
            priority: 5,
            set: AddressSet::from_address(at(&program, 0x1002)),
            run: Arc::new(move |_, set, _| {
                counter.store(set.num_addresses() as usize, Ordering::SeqCst);
                true
            }),
        };
        let mut command = DeferredAnalysisCommand::new(request);
        assert_eq!(command.get_name(), "later");
        assert!(command.apply_to(&mut program, &DummyMonitor));
        assert_eq!(seen.load(Ordering::SeqCst), 1);
    }
}
