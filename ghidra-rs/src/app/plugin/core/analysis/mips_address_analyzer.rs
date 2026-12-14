//! Port of `ghidra.app.plugin.core.analysis.MipsAddressAnalyzer` (from the MIPS processor module): the
//! constant propagation analyzer for MIPS programs, which claims the `MIPS` processor so the generic
//! analyzer steps aside.
//!
//! It is the generic analyzer with a processor flavor
//! ([`ProcessorFlavor::Mips`]): `canAnalyze` accepts programs whose processor is `MIPS`, `added` first
//! works out the `gp` value the functions are assumed to start with (`checkForGlobalGP`), and
//! `flowConstants` flows from the function entry with the evaluator `MipsAddressAnalyzer` builds
//! ([`ProcessorChecks::Mips`](crate::app::plugin::core::analysis::constant_propagation_context_evaluator::ProcessorChecks::Mips)):
//! `t9` is assumed to be the function's entry when a prologue reads it unset, every call and return
//! records the `gp` it sees (`_gp_N` labels), and the targets of computed jumps and calls are
//! disassembled with their `ISA_MODE`. `canAnalyze` does not call the base `canAnalyze`, so the
//! options keep the class defaults instead of deriving them from the program.
//!
//! # Not ported
//!
//! * The `Attempt to recover switch tables` option and its `fixJumpTable` pass, and the `Mark dual
//!   instruction references` option. Both default to off, so the analyzer's default behavior is
//!   complete without them, and they are not registered rather than offered and ignored.
//! * The `GP Global Register Set` bookmark `evaluateContext` sets where `gp` is first assigned.

use crate::app::plugin::core::analysis::constant_propagation_analyzer::{ConstantPropagationAnalyzer, ProcessorFlavor};
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::util::importer::message_log::MessageLog;
use crate::framework::options::Options;
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::listing::Program;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// The MIPS constant reference analyzer, `"MIPS Constant Reference Analyzer"`.
pub struct MipsAddressAnalyzer {
    inner: ConstantPropagationAnalyzer,
}

impl MipsAddressAnalyzer {
    /// `PROCESSOR_NAME`.
    pub const PROCESSOR_NAME: &'static str = "MIPS";

    /// `MipsAddressAnalyzer()`: claims the MIPS processor.
    pub fn new() -> Self {
        MipsAddressAnalyzer { inner: ConstantPropagationAnalyzer::for_flavor(ProcessorFlavor::Mips) }
    }
}

impl Default for MipsAddressAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for MipsAddressAnalyzer {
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
    fn the_analyzer_is_named_for_its_processor() {
        let analyzer = MipsAddressAnalyzer::new();
        assert_eq!(analyzer.base().get_name().to_string(), "MIPS Constant Reference Analyzer");
        assert_eq!(MipsAddressAnalyzer::PROCESSOR_NAME, "MIPS");
        assert_eq!(analyzer.inner.flavor().processor_name(), "MIPS");
    }

    #[test]
    fn it_claims_the_mips_processor_from_the_generic_analyzer() {
        let _analyzer = MipsAddressAnalyzer::new();
        assert!(crate::app::plugin::core::analysis::constant_propagation_analyzer::is_claimed_processor("MIPS"));
    }

    mod on_a_mips_program {
        use super::*;
        use crate::app::plugin::core::analysis::auto_analysis::{analyze_program, default_analyzers};
        use crate::app::plugin::processors::sleigh::sleigh_language_provider::{
            require_ghidra_distribution, SleighLanguageProvider,
        };
        use crate::app::seam_stubs::new_string;
        use crate::app::util::opinion::elf_loader_options_factory::IMAGE_BASE_OPTION_NAME;
        use crate::app::util::opinion::elf_program_builder::ElfProgramBuilder;
        use crate::format::elf::elf_header::ElfHeader;
        use crate::format::elf::elf_section_header_constants::{SHF_ALLOC, SHF_EXECINSTR};
        use crate::format::elf::elf_test_image::{provider, ElfImage};
        use crate::program::database::program_db::ProgramDB;
        use crate::program::model::lang::LanguageID;
        use crate::program::model::listing::ProgramContext;
        use crate::program::model::symbol::{Symbol, SymbolTable};
        use crate::program::util::default_language_service::DefaultLanguageService;
        use crate::util::task::DummyMonitor;
        use std::sync::Arc;

        const BASE: u64 = 0x10000;

        /// A PIC prologue at `BASE`, the entry point (little endian):
        ///
        /// ```text
        /// 0x10000  lui   gp,0
        /// 0x10004  addiu gp,gp,0x20
        /// 0x10008  addu  gp,gp,t9      ; t9 is the function's own address: gp = 0x10020
        /// 0x1000c  jr    ra
        /// 0x10010  nop                 ; delay slot
        /// ```
        fn text() -> Vec<u8> {
            let mut text = vec![0u8; 0x48];
            for (offset, word) in
                [(0x00usize, 0x3c1c_0000u32), (0x04, 0x279c_0020), (0x08, 0x0399_e021), (0x0c, 0x03e0_0008), (0x10, 0)]
            {
                text[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
            }
            text
        }

        fn analyzed(test: &str) -> Option<(Arc<ProgramDB>, Vec<String>)> {
            let dist = require_ghidra_distribution(test)?;
            let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
            let language = service.get_sleigh_language(&LanguageID::new("MIPS:LE:32:default").unwrap()).unwrap();
            let mut db = Arc::new(ProgramDB::new("mips".into(), language).unwrap());
            db.set_compiler_spec_id(db.compatible_compiler_spec_ids().first().cloned().unwrap());
            db.set_executable_format(crate::app::util::opinion::elf_loader::ELF_NAME);

            let mut img = ElfImage::new(false, true);
            img.e_machine = 8;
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
        fn the_mips_analyzer_runs_instead_of_the_generic_one() {
            let Some((_, tasks)) = analyzed("the_mips_analyzer_runs_instead_of_the_generic_one") else { return };
            assert!(tasks.iter().any(|t| t == "MIPS Constant Reference Analyzer"), "{tasks:?}");
            assert!(!tasks.iter().any(|t| t == "Basic Constant Reference Analyzer"), "{tasks:?}");
        }

        #[test]
        fn t9_is_assumed_to_be_the_function_entry_and_gp_is_recorded_at_the_return() {
            let Some((db, _)) = analyzed("t9_is_assumed_to_be_the_function_entry") else { return };
            let context = db.get_program_context_store();
            let context = context.read().unwrap();
            let t9 = context.get_register("t9").expect("the MIPS language has t9");
            assert_eq!(context.get_value(&t9, &at(&db, BASE), false), Some(i128::from(BASE)));
            // gp = 0 + 0x20 + t9 = 0x10020, seen at the `jr ra`: the first `_gp_N` label is made there
            let table = db.get_symbol_table();
            let table = table.read().unwrap();
            let gp = table.get_symbols(&at(&db, BASE + 0x20)).unwrap().iter().any(|s| s.get_name() == "_gp_1");
            assert!(gp, "no _gp_1 label at the value of gp");
        }
    }
}
