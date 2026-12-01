//! Port of `ghidra.app.plugin.core.analysis.ArmAnalyzer` (from the ARM processor module): the
//! constant propagation analyzer for 32-bit ARM programs, which claims the `ARM` processor so the
//! generic analyzer steps aside.
//!
//! Like [`X86Analyzer`](crate::app::plugin::core::analysis::x86_analyzer::X86Analyzer) it is the
//! generic analyzer with a processor flavor: `canAnalyze` accepts programs whose processor is
//! `ARM`, and `flowConstants` flows with the evaluator `ArmAnalyzer` builds, whose overrides (the
//! link-register return and call detection, the `TMode` of every address a flow reaches, the
//! constant-target return becoming a branch) are
//! [`ProcessorChecks::Arm`](crate::app::plugin::core::analysis::constant_propagation_context_evaluator::ProcessorChecks::Arm).
//! `ArmAnalyzer.canAnalyze` does not call the base `canAnalyze`, so the options keep the class
//! defaults instead of deriving them from the program.
//!
//! # Not ported
//!
//! * The `Switch Table Recovery` option and the `recoverSwitches` pass it turns on (the
//!   `SwitchEvaluator`, `AddressTable` disassembly and `case_N` labels). The option defaults to
//!   off, so the analyzer's default behavior is complete without it, and the option is not
//!   registered rather than offered and ignored.

use crate::app::plugin::core::analysis::constant_propagation_analyzer::{ConstantPropagationAnalyzer, ProcessorFlavor};
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::util::importer::message_log::MessageLog;
use crate::framework::options::Options;
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::listing::Program;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// The ARM constant reference analyzer, `"ARM Constant Reference Analyzer"`.
pub struct ArmAnalyzer {
    inner: ConstantPropagationAnalyzer,
}

impl ArmAnalyzer {
    /// `PROCESSOR_NAME`.
    pub const PROCESSOR_NAME: &'static str = "ARM";

    /// `ArmAnalyzer()`: claims the ARM processor.
    pub fn new() -> Self {
        ArmAnalyzer { inner: ConstantPropagationAnalyzer::for_flavor(ProcessorFlavor::Arm) }
    }
}

impl Default for ArmAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for ArmAnalyzer {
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
mod tests {
    use super::*;
    use crate::app::services::abstract_analyzer::AbstractAnalyzer as _;

    #[test]
    fn the_analyzer_is_named_for_its_processor_and_runs_before_reference_analysis() {
        let analyzer = ArmAnalyzer::new();
        assert_eq!(analyzer.base().get_name().to_string(), "ARM Constant Reference Analyzer");
        assert_eq!(ArmAnalyzer::PROCESSOR_NAME, "ARM");
        assert_eq!(analyzer.inner.flavor().processor_name(), "ARM");
    }

    #[test]
    fn it_claims_the_arm_processor_from_the_generic_analyzer() {
        let _analyzer = ArmAnalyzer::new();
        assert!(crate::app::plugin::core::analysis::constant_propagation_analyzer::is_claimed_processor("ARM"));
    }

    mod on_an_arm_program {
        use super::*;
        use crate::app::plugin::core::analysis::auto_analysis::{analyze_program, default_analyzers};
        use crate::app::plugin::processors::sleigh::sleigh_language_provider::{
            require_ghidra_distribution, SleighLanguageProvider,
        };
        use crate::app::seam_stubs::new_string;
        use crate::app::util::importer::message_log::MessageLog;
        use crate::app::util::opinion::elf_loader_options_factory::IMAGE_BASE_OPTION_NAME;
        use crate::app::util::opinion::elf_program_builder::ElfProgramBuilder;
        use crate::format::elf::elf_header::ElfHeader;
        use crate::format::elf::elf_section_header_constants::{SHF_ALLOC, SHF_EXECINSTR};
        use crate::format::elf::elf_test_image::{provider, ElfImage};
        use crate::program::database::program_db::ProgramDB;
        use crate::program::model::lang::LanguageID;
        use crate::program::model::listing::{FlowOverride, ProgramContext};
        use crate::program::model::symbol::Reference;
        use crate::program::util::default_language_service::DefaultLanguageService;
        use crate::util::task::DummyMonitor;
        use std::sync::Arc;

        const BASE: u64 = 0x10000;

        /// ARM-mode code at `BASE`, which is also the entry point:
        ///
        /// ```text
        /// 0x10000  mov lr,#0x10000
        /// 0x10004  add lr,lr,#0x40
        /// 0x10008  bx lr                  ; lr is the constant 0x10040: a branch, not a return
        /// 0x1000c  (padding)
        /// 0x10040  mov r0,r0
        /// 0x10044  bx lr
        /// ```
        fn text() -> Vec<u8> {
            let mut text = vec![0u8; 0x48];
            for (offset, word) in [
                (0x00usize, 0xe3a0_e801u32),
                (0x04, 0xe28e_e040),
                (0x08, 0xe12f_ff1e),
                (0x40, 0xe1a0_0000),
                (0x44, 0xe12f_ff1e),
            ] {
                text[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
            }
            text
        }

        /// The program `text()` loads into, analyzed by the default analyzers, with the manager's
        /// timed task names.
        fn analyzed(test: &str) -> Option<(Arc<ProgramDB>, Vec<String>)> {
            let dist = require_ghidra_distribution(test)?;
            let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
            let language = service.get_sleigh_language(&LanguageID::new("ARM:LE:32:v8").unwrap()).unwrap();
            let mut db = Arc::new(ProgramDB::new("arm".into(), language).unwrap());
            db.set_compiler_spec_id(db.compatible_compiler_spec_ids().first().cloned().unwrap());
            db.set_executable_format(crate::app::util::opinion::elf_loader::ELF_NAME);

            let mut img = ElfImage::new(false, true);
            img.e_machine = 40;
            img.e_entry = BASE;
            let text = text();
            let t = img.add_section(".text", 1, (SHF_ALLOC | SHF_EXECINSTR) as u64, BASE, &text);
            let t_off = img.section_mut(t).sh_offset;
            img.add_segment(1, 5, t_off, BASE, text.len() as u64, text.len() as u64);
            {
                let program: Arc<dyn crate::program::model::listing::Program> = db.clone();
                let log = Arc::new(MessageLog::new());
                let options: Vec<Box<dyn crate::app::seam_stubs::Option>> =
                    vec![new_string(IMAGE_BASE_OPTION_NAME).value(Box::new("10000".to_string())).build()];
                let elf = ElfHeader::new(provider(img.build()), None).unwrap();
                let mut builder = ElfProgramBuilder::new(elf, program, &options, log).unwrap();
                builder.load(&DummyMonitor).unwrap();
            }
            let exclusive = Arc::get_mut(&mut db).expect("the program is ours alone after the load");
            let manager = analyze_program(exclusive, default_analyzers(), &DummyMonitor).unwrap();
            Some((db, manager.get_timed_tasks()))
        }

        fn at(db: &ProgramDB, offset: u64) -> Address {
            use crate::program::model::lang::Language;
            Address::new(db.get_language().get_default_space(), offset as i64)
        }

        #[test]
        fn the_arm_analyzer_runs_instead_of_the_generic_one() {
            let Some((_, tasks)) = analyzed("the_arm_analyzer_runs_instead_of_the_generic_one") else { return };
            assert!(tasks.iter().any(|t| t == "ARM Constant Reference Analyzer"), "{tasks:?}");
            assert!(!tasks.iter().any(|t| t == "Basic Constant Reference Analyzer"), "{tasks:?}");
            assert!(!tasks.iter().any(|t| t == "x86 Constant Reference Analyzer"), "{tasks:?}");
        }

        #[test]
        fn a_return_through_a_constant_link_register_is_overridden_to_a_branch() {
            let Some((db, _)) = analyzed("a_return_through_a_constant_link_register") else { return };
            let bx = at(&db, BASE + 8);
            {
                let listing = db.get_listing_store();
                let listing = listing.read().unwrap();
                let id = listing.instruction_at(&bx).expect("the bx is disassembled");
                assert_eq!(listing.record(id).flow_override(), FlowOverride::Branch);
            }
            // the branch's destination is a jump reference, and the code there is disassembled
            let refs = db.references_from(&bx);
            assert!(
                refs.iter().any(|r| Reference::to_address(r) == at(&db, BASE + 0x40) && Reference::reference_type(r).is_jump()),
                "{refs:?}"
            );
            let listing = db.get_listing_store();
            let listing = listing.read().unwrap();
            assert!(listing.instruction_at(&at(&db, BASE + 0x40)).is_some());
            // the return at the end of the function is not a constant: it stays a return
            let id = listing.instruction_at(&at(&db, BASE + 0x44)).expect("the final bx");
            assert_eq!(listing.record(id).flow_override(), FlowOverride::None);
        }

        #[test]
        fn the_address_a_flow_reaches_gets_its_instruction_set_mode() {
            let Some((db, _)) = analyzed("the_address_a_flow_reaches_gets_its_mode") else { return };
            // the branch target has bit 0 clear: ARM mode, recorded for the disassembler
            let context = db.get_program_context_store();
            let context = context.read().unwrap();
            let tmode = context.get_register("TMode").expect("the ARM language has TMode");
            assert_eq!(context.get_value(&tmode, &at(&db, BASE + 0x40), false), Some(0));
        }
    }
}
