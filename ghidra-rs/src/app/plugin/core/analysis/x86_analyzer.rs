//! Port of `ghidra.app.plugin.core.analysis.X86Analyzer` (from the x86 processor module): the
//! constant propagation analyzer for x86 programs, which claims the `x86` processor so the generic
//! analyzer steps aside.
//!
//! Its two overrides live in the analyzer's flavor and the evaluator's processor checks:
//! `canAnalyze` accepts programs whose processor is `x86`, and `flowConstants` flows with an
//! evaluator that gives a `LEA` that computed to a memory address a data reference and refuses
//! flow references to addresses outside memory (see
//! [`ProcessorChecks::X86`](crate::app::plugin::core::analysis::constant_propagation_context_evaluator::ProcessorChecks::X86)).
//! Java's x86 override builds its evaluator with `ConstantPropagationContextEvaluator(monitor,
//! trustWriteMemOption)` and then applies the same setters as the base class, so the two
//! evaluators agree on every option.

use crate::app::plugin::core::analysis::constant_propagation_analyzer::{ConstantPropagationAnalyzer, ProcessorFlavor};
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::util::importer::message_log::MessageLog;
use crate::framework::options::Options;
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::listing::Program;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// The x86 constant reference analyzer, `"x86 Constant Reference Analyzer"`.
pub struct X86Analyzer {
    inner: ConstantPropagationAnalyzer,
}

impl X86Analyzer {
    /// `PROCESSOR_NAME`.
    pub const PROCESSOR_NAME: &'static str = "x86";

    /// `X86Analyzer()`: claims the x86 processor.
    pub fn new() -> Self {
        X86Analyzer { inner: ConstantPropagationAnalyzer::for_flavor(ProcessorFlavor::X86) }
    }
}

impl Default for X86Analyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for X86Analyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        self.inner.base()
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        self.inner.base_mut()
    }

    fn can_analyze(&self, program: &dyn Program) -> bool {
        self.inner.can_analyze(program)
    }

    fn register_options(&self, options: &mut dyn Options, program: &dyn Program) {
        self.inner.register_options(options, program);
    }

    fn options_changed(&mut self, options: &dyn Options, program: &dyn Program) {
        self.inner.options_changed(options, program);
    }

    fn added(
        &mut self,
        program: &mut dyn Program,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        self.inner.added(program, set, monitor, log)
    }

    fn analyze_location(
        &self,
        program: &dyn Program,
        start: &Address,
        set: Option<&AddressSet>,
        monitor: &dyn TaskMonitor,
    ) -> Result<AddressSet, CancelledException> {
        self.inner.analyze_location(program, start, set, monitor)
    }
}

#[cfg(test)]
impl X86Analyzer {
    /// The wrapped analyzer, for tests that set its fields.
    pub(crate) fn inner_for_test(&mut self) -> &mut ConstantPropagationAnalyzer {
        &mut self.inner
    }
}
