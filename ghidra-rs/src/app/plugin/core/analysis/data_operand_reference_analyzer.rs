//! Port of `ghidra.app.plugin.core.analysis.DataOperandReferenceAnalyzer` ("Data Reference"):
//! [`OperandReferenceAnalyzer`] run on new *data* rather than new instructions, so a pointer the
//! program holds (a table entry, a vtable slot) has what it points at looked at for strings,
//! pointers and code, as the instructions' references are.
//!
//! Java extends `OperandReferenceAnalyzer` and overrides only `createFunctions` (never to make a
//! function from a data pointer), which `OperandReferenceAnalyzer` leaves empty in this port too;
//! here the subclass wraps one, as
//! [`ElfScalarOperandAnalyzer`](crate::app::plugin::core::analysis::elf_scalar_operand_analyzer::ElfScalarOperandAnalyzer)
//! does for its base.

use crate::app::plugin::core::analysis::operand_reference_analyzer::OperandReferenceAnalyzer;
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::importer::message_log::MessageLog;
use crate::framework::options::Options;
use crate::program::model::address::AddressSetView;
use crate::program::model::listing::Program;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// The analyzer. Port of `DataOperandReferenceAnalyzer`.
pub struct DataOperandReferenceAnalyzer {
    inner: OperandReferenceAnalyzer,
}

impl DataOperandReferenceAnalyzer {
    /// `DataOperandReferenceAnalyzer.NAME`.
    pub const NAME: &'static str = "Data Reference";
    /// `DataOperandReferenceAnalyzer.DESCRIPTION`.
    pub const DESCRIPTION: &'static str = "Analyzes data referenced by data.";

    /// `DataOperandReferenceAnalyzer()`: a data analyzer at `REFERENCE_ANALYSIS.after().after()`.
    pub fn new() -> Self {
        let mut inner = OperandReferenceAnalyzer::with_type(Self::NAME, Self::DESCRIPTION, AnalyzerType::DataAnalyzer);
        inner.base_mut().set_priority(AnalysisPriority::reference_analysis().after().after());
        DataOperandReferenceAnalyzer { inner }
    }
}

impl Default for DataOperandReferenceAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for DataOperandReferenceAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        self.inner.base()
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        self.inner.base_mut()
    }

    fn can_analyze(&self, program: &dyn Program) -> bool {
        self.inner.can_analyze(program)
    }

    fn get_default_enablement(&self, program: &dyn Program) -> bool {
        self.inner.get_default_enablement(program)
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

    fn register_options(&self, options: &mut dyn Options, program: &dyn Program) {
        self.inner.register_options(options, program);
    }

    fn options_changed(&mut self, options: &dyn Options, program: &dyn Program) {
        self.inner.options_changed(options, program);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{at, disassemble, run_added, x86_program, Block};
    use crate::app::services::analyzer::Analyzer;
    use crate::program::model::data::pointer_data_type::PointerDataType;

    #[test]
    fn it_is_the_data_analyzer_two_steps_after_reference_analysis() {
        let analyzer = DataOperandReferenceAnalyzer::new();
        let analyzer: &dyn Analyzer = &analyzer;
        assert_eq!(analyzer.get_name(), "Data Reference");
        assert_eq!(analyzer.get_description(), "Analyzes data referenced by data.");
        assert_eq!(analyzer.get_analysis_type(), AnalyzerType::DataAnalyzer);
        assert_eq!(
            analyzer.get_priority().priority(),
            AnalysisPriority::reference_analysis().after().after().priority()
        );
    }

    /// A pointer in `.data` to a string in `.rdata`: run over the pointer, the analyzer makes the
    /// string, which no instruction references.
    #[test]
    fn a_pointer_in_data_has_its_target_made_a_string() {
        let mut pointer = vec![0u8; 0x10];
        pointer[..8].copy_from_slice(&0x3000u64.to_le_bytes());
        let text = b"hello, world\0\0\0\0";
        let code = [0xc3u8];
        let Some(mut db) = x86_program(
            "a_pointer_in_data_has_its_target_made_a_string",
            &[
                Block { name: ".text", start: 0x401000, bytes: &code, execute: true },
                Block { name: ".data", start: 0x2000, bytes: &pointer, execute: false },
                Block { name: ".rdata", start: 0x3000, bytes: text, execute: false },
            ],
        ) else {
            return;
        };
        disassemble(&db, 0x401000);
        db.create_data(&at(&db, 0x2000), std::sync::Arc::new(PointerDataType::new(None))).unwrap();
        run_added(&mut DataOperandReferenceAnalyzer::new(), &mut db, None);
        let string = db.defined_data_at(&at(&db, 0x3000)).expect("a string");
        assert_eq!(string.data_type().get_name(), "string");
    }
}
