//! Port of `ghidra.app.plugin.core.function.X86FunctionPurgeAnalyzer` ("X86 Function Callee
//! Purge"): figures out the purge of the functions of 32-bit (or smaller) x86 programs, the bytes
//! of parameters a callee pops from the stack (`__stdcall`). The work is
//! [`FunctionPurgeAnalysisCmd`].

use crate::app::cmd::function::function_purge_analysis_cmd::FunctionPurgeAnalysisCmd;
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::importer::message_log::MessageLog;
use crate::program::model::address::AddressSetView;
use crate::program::model::lang::language::Language as _;
use crate::program::model::listing::Program;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// The analyzer. Port of `X86FunctionPurgeAnalyzer`.
pub struct X86FunctionPurgeAnalyzer {
    base: AbstractAnalyzerBase,
}

impl X86FunctionPurgeAnalyzer {
    /// `NAME`.
    pub const NAME: &'static str = "X86 Function Callee Purge";
    /// `DESCRIPTION`.
    pub const DESCRIPTION: &'static str =
        "Figures out the function Purge value for Callee cleaned up function call parameters (stdcall) on X86 platforms.";

    /// `X86FunctionPurgeAnalyzer()`: a function analyzer at `FUNCTION_ANALYSIS`, enabled by
    /// default.
    pub fn new() -> Self {
        let mut base = AbstractAnalyzerBase::new(Self::NAME, Self::DESCRIPTION, AnalyzerType::FunctionAnalyzer);
        base.set_priority(AnalysisPriority::function_analysis());
        base.set_default_enablement(true);
        X86FunctionPurgeAnalyzer { base }
    }
}

impl Default for X86FunctionPurgeAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for X86FunctionPurgeAnalyzer {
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
        FunctionPurgeAnalysisCmd::new(set).apply(program, monitor);
        Ok(true)
    }

    /// Only 32-bit or smaller x86 programs are analyzed.
    fn can_analyze(&self, program: &dyn Program) -> bool {
        let Some(db) = program.as_program_db() else { return false };
        let language = db.get_language();
        language.get_default_space().size() <= 32 && language.processor_name().as_deref() == Some("x86")
    }
}

#[cfg(test)]
mod tests;
