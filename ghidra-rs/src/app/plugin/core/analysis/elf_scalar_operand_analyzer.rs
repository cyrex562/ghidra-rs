//! Port of `ghidra.app.plugin.core.analysis.ElfScalarOperandAnalyzer` ("ELF Scalar Operand
//! References"): [`ScalarOperandAnalyzer`] for ELF programs, which refuses a scalar that is an
//! offset from the `.got` section and a `push` inside the `.plt` (neither is an address).
//!
//! Java extends `ScalarOperandAnalyzer`; here the subclass wraps one and asks it for the ELF
//! flavor of `addReference` (see [`ScalarOperandAnalyzer::analyze`]).

use crate::app::plugin::core::analysis::scalar_operand_analyzer::ScalarOperandAnalyzer;
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::util::importer::message_log::MessageLog;
use crate::app::util::opinion::elf_loader::ElfLoader;
use crate::framework::options::Options;
use crate::program::model::address::AddressSetView;
use crate::program::model::listing::Program;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// The analyzer. Port of `ElfScalarOperandAnalyzer`.
pub struct ElfScalarOperandAnalyzer {
    inner: ScalarOperandAnalyzer,
}

impl ElfScalarOperandAnalyzer {
    /// `ElfScalarOperandAnalyzer.NAME`.
    pub const NAME: &'static str = "ELF Scalar Operand References";
    /// `ElfScalarOperandAnalyzer.DESCRIPTION`.
    pub const DESCRIPTION: &'static str = "For ELF shared objects (.so) files that are based at zero, offsets relative to the .got offsets appear to be valid addresses and therefore invalid memory references get created by the analyzer. This analyzer will remove those bad references.";

    /// `ElfScalarOperandAnalyzer()`.
    pub fn new() -> Self {
        ElfScalarOperandAnalyzer { inner: ScalarOperandAnalyzer::with_name(Self::NAME, Self::DESCRIPTION) }
    }
}

impl Default for ElfScalarOperandAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for ElfScalarOperandAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        self.inner.base()
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        self.inner.base_mut()
    }

    fn can_analyze(&self, program: &dyn Program) -> bool {
        ElfLoader::is_elf_program(program)
    }

    fn get_default_enablement(&self, program: &dyn Program) -> bool {
        if !ElfLoader::is_elf_program(program) {
            return false;
        }
        ScalarOperandAnalyzer::default_enablement_2(program)
    }

    fn added(
        &mut self,
        program: &mut dyn Program,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        _log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        let Some(program) = program.as_program_db() else { return Ok(false) };
        self.inner.analyze(program, set, monitor, true)?;
        Ok(true)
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
    use crate::app::util::opinion::elf_loader::ELF_NAME;
    use crate::program::model::symbol::Reference as _;

    /// `add eax, 0x1ff0` at 0x401000 (lands at 0x402ff0, in `.got`), `mov ebx, 0x2000` after it.
    fn program(test: &str) -> Option<crate::program::database::program_db::ProgramDB> {
        let mut code = vec![0xccu8; 0x40];
        code[..5].copy_from_slice(&[0x05, 0xf0, 0x1f, 0x00, 0x00]);
        code[5..10].copy_from_slice(&[0xbb, 0x00, 0x20, 0x00, 0x00]);
        code[10] = 0xc3;
        let data = [0u8; 0x20];
        let got = [0u8; 0x20];
        let db = x86_program(
            test,
            &[
                Block { name: ".text", start: 0x401000, bytes: &code, execute: true },
                Block { name: ".data", start: 0x2000, bytes: &data, execute: false },
                Block { name: ".got", start: 0x402ff0, bytes: &got, execute: false },
            ],
        )?;
        db.set_executable_format(ELF_NAME);
        disassemble(&db, 0x401000);
        Some(db)
    }

    #[test]
    fn it_applies_to_elf_programs_only() {
        let Some(db) = program("it_applies_to_elf_programs_only") else { return };
        let analyzer = ElfScalarOperandAnalyzer::new();
        let analyzer: &dyn Analyzer = &analyzer;
        assert_eq!(analyzer.get_name(), "ELF Scalar Operand References");
        assert!(analyzer.can_analyze(&db));
        assert!(analyzer.get_default_enablement(&db));
        db.set_executable_format("Raw Binary");
        assert!(!analyzer.can_analyze(&db));
        assert!(!analyzer.get_default_enablement(&db));
    }

    #[test]
    fn an_add_into_got_is_not_a_reference_but_a_mov_of_an_address_is() {
        let Some(mut db) = program("an_add_into_got_is_not_a_reference_but_a_mov_of_an_address_is") else { return };
        assert!(run_added(&mut ElfScalarOperandAnalyzer::new(), &mut db, None));
        let add_refs: Vec<_> =
            db.references_from(&at(&db, 0x401000)).iter().filter(|r| r.operand_index() == 1).cloned().collect();
        assert!(add_refs.is_empty(), "{add_refs:?}");
        let mov_refs: Vec<i64> =
            db.references_from(&at(&db, 0x401005)).iter().map(|r| r.to_address().offset()).collect();
        assert_eq!(mov_refs, vec![0x2000]);
    }
}
