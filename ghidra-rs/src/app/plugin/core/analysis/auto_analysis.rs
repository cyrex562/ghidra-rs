//! Running auto-analysis on a program without a tool: the headless path of
//! `AutoAnalysisManager` (`new` + `reAnalyzeAll` + `startAnalysis`), as `HeadlessAnalyzer` and
//! `AnalyzeHeadless` drive it after an import.
use crate::app::analyzers::{
    FunctionStartAnalyzer, FunctionStartDataPostAnalyzer, FunctionStartFuncAnalyzer, FunctionStartPostAnalyzer,
    FunctionStartPreFuncAnalyzer,
};
use crate::app::plugin::core::analysis::aarch64_plt_thunk_analyzer::AArch64PltThunkAnalyzer;
use crate::app::plugin::core::analysis::apply_data_archive_analyzer::ApplyDataArchiveAnalyzer;
use crate::app::plugin::core::analysis::analysis_scheduler::InvalidAnalyzerName;
use crate::app::plugin::core::analysis::arm_analyzer::ArmAnalyzer;
use crate::app::plugin::core::analysis::arm_symbol_analyzer::ArmSymbolAnalyzer;
use crate::app::plugin::core::analysis::mips_address_analyzer::MipsAddressAnalyzer;
use crate::app::plugin::core::analysis::mips_pre_analyzer::MipsPreAnalyzer;
use crate::app::plugin::core::analysis::sparc_early_address_analyzer::SparcEarlyAddressAnalyzer;
use crate::app::plugin::core::analysis::auto_analysis_manager::AutoAnalysisManager;
use crate::app::plugin::core::analysis::decompiler_call_convention_analyzer::DecompilerCallConventionAnalyzer;
use crate::app::plugin::core::analysis::decompiler_function_analyzer::DecompilerFunctionAnalyzer;
use crate::app::plugin::core::analysis::decompiler_switch_analyzer::DecompilerSwitchAnalyzer;
use crate::app::plugin::core::analysis::dwarf_analyzer::DWARFAnalyzer;
use crate::app::plugin::core::analysis::pdb_universal_analyzer::PdbUniversalAnalyzer;
use crate::app::plugin::core::analysis::elf_scalar_operand_analyzer::ElfScalarOperandAnalyzer;
use crate::app::plugin::core::analysis::data_operand_reference_analyzer::DataOperandReferenceAnalyzer;
use crate::app::plugin::core::analysis::operand_reference_analyzer::OperandReferenceAnalyzer;
use crate::app::plugin::core::analysis::external_symbol_resolver_analyzer::ExternalSymbolResolverAnalyzer;
use crate::app::plugin::core::analysis::gnu_demangler_analyzer::GnuDemanglerAnalyzer;
use crate::app::plugin::core::analysis::microsoft_demangler_analyzer::MicrosoftDemanglerAnalyzer;
use crate::app::plugin::core::analysis::scalar_operand_analyzer::ScalarOperandAnalyzer;
use crate::app::plugin::core::analysis::find_no_return_functions_analyzer::FindNoReturnFunctionsAnalyzer;
use crate::app::plugin::core::analysis::macho_function_starts_analyzer::MachoFunctionStartsAnalyzer;
use crate::feature::fid::analyzer::FidAnalyzer;
use crate::app::plugin::core::analysis::constant_propagation_analyzer::{ConstantPropagationAnalyzer, ProcessorFlavor};
use crate::app::plugin::core::analysis::no_return_function_analyzer::NoReturnFunctionAnalyzer;
use crate::app::plugin::core::analysis::x86_analyzer::X86Analyzer;
use crate::app::plugin::core::disassembler::address_table_analyzer::AddressTableAnalyzer;
use crate::app::plugin::core::disassembler::call_fixup_analyzer::{CallFixupAnalyzer, CallFixupChangeAnalyzer};
use crate::app::plugin::core::disassembler::entry_point_analyzer::EntryPointAnalyzer;
use crate::app::plugin::core::function::create_thunk_analyzer::CreateThunkAnalyzer;
use crate::app::plugin::core::function::external_entry_function_analyzer::ExternalEntryFunctionAnalyzer;
use crate::app::plugin::core::function::function_analyzer::FunctionAnalyzer;
use crate::app::plugin::core::function::shared_return_analyzer::SharedReturnAnalyzer;
use crate::app::plugin::core::function::shared_return_jump_analyzer::SharedReturnJumpAnalyzer;
use crate::app::plugin::core::function::stack_variable_analyzer::StackVariableAnalyzer;
use crate::app::plugin::core::function::x86_function_purge_analyzer::X86FunctionPurgeAnalyzer;
use crate::app::plugin::core::string::strings_analyzer::StringsAnalyzer;
use crate::app::plugin::core::string::variadic::FormatStringAnalyzer;
use crate::app::plugin::exceptionhandlers::gcc::gcc_exception_analyzer::GccExceptionAnalyzer;
use crate::app::plugin::prototype::microsoft_code_analyzer_plugin::pe_exception_analyzer::PeExceptionAnalyzer;
use crate::app::plugin::prototype::microsoft_code_analyzer_plugin::rtti_analyzer::RttiAnalyzer;
use crate::app::plugin::prototype::microsoft_code_analyzer_plugin::teb_analyzer::TebAnalyzer;
use crate::app::services::analyzer::Analyzer;
use crate::program::model::listing::Program;
use crate::util::task::TaskMonitor;

/// The analyzers registered by default, in the order their priorities run them. Java finds them by
/// classpath scanning (`ClassSearcher`); this crate lists the ported ones.
pub fn default_analyzers() -> Vec<Box<dyn Analyzer>> {
    vec![
        Box::new(ArmSymbolAnalyzer::new()),
        Box::new(NoReturnFunctionAnalyzer::new()),
        Box::new(AArch64PltThunkAnalyzer::new()),
        Box::new(DWARFAnalyzer::new()),
        Box::new(PdbUniversalAnalyzer::new()),
        Box::new(EntryPointAnalyzer::new()),
        Box::new(AddressTableAnalyzer::new()),
        Box::new(CreateThunkAnalyzer::new()),
        Box::new(CallFixupAnalyzer::new()),
        Box::new(CallFixupChangeAnalyzer::new()),
        Box::new(FindNoReturnFunctionsAnalyzer::new()),
        Box::new(SharedReturnAnalyzer::new()),
        Box::new(SharedReturnJumpAnalyzer::new()),
        Box::new(ExternalEntryFunctionAnalyzer::new()),
        Box::new(FunctionAnalyzer::new()),
        Box::new(X86FunctionPurgeAnalyzer::new()),
        Box::new(DecompilerSwitchAnalyzer::new()),
        Box::new(GccExceptionAnalyzer::new()),
        Box::new(FidAnalyzer::new()),
        Box::new(MachoFunctionStartsAnalyzer::new()),
        Box::new(TebAnalyzer::new()),
        Box::new(PeExceptionAnalyzer::new()),
        Box::new(ConstantPropagationAnalyzer::new()),
        Box::new(X86Analyzer::new()),
        Box::new(ArmAnalyzer::new()),
        Box::new(MipsPreAnalyzer::new()),
        Box::new(MipsAddressAnalyzer::new()),
        // PowerPCAddressAnalyzer: r2/r30 propagation into called functions and PowerPC reference filters
        Box::new(ConstantPropagationAnalyzer::for_flavor(ProcessorFlavor::PowerPc)),
        // RISCVAddressAnalyzer: the generic evaluator after assuming gp = __global_pointer$ at each function entry
        Box::new(ConstantPropagationAnalyzer::for_flavor(ProcessorFlavor::Riscv)),
        // LoongsonAnalyzer
        Box::new(ConstantPropagationAnalyzer::for_flavor(ProcessorFlavor::Loongarch)),
        // SparcAnalyzer and SparcEarlyAddressAnalyzer (the latter right after disassembly)
        Box::new(ConstantPropagationAnalyzer::for_flavor(ProcessorFlavor::Sparc)),
        Box::new(SparcEarlyAddressAnalyzer::new()),
        Box::new(FunctionStartPreFuncAnalyzer::new()),
        Box::new(FunctionStartAnalyzer::new()),
        Box::new(FunctionStartFuncAnalyzer::new()),
        Box::new(FunctionStartPostAnalyzer::new()),
        Box::new(FunctionStartDataPostAnalyzer::new()),
        Box::new(ScalarOperandAnalyzer::new()),
        Box::new(ElfScalarOperandAnalyzer::new()),
        Box::new(RttiAnalyzer::new()),
        Box::new(OperandReferenceAnalyzer::new()),
        Box::new(DataOperandReferenceAnalyzer::new()),
        Box::new(ApplyDataArchiveAnalyzer::new()),
        Box::new(DecompilerFunctionAnalyzer::new()),
        Box::new(DecompilerCallConventionAnalyzer::new()),
        Box::new(StackVariableAnalyzer::new()),
        Box::new(StringsAnalyzer::new()),
        Box::new(FormatStringAnalyzer::new()),
        Box::new(ExternalSymbolResolverAnalyzer::new()),
        Box::new(GnuDemanglerAnalyzer::new()),
        Box::new(MicrosoftDemanglerAnalyzer::new()),
    ]
}

/// Register `analyzers` on a new manager for `program` (those that cannot analyze it are
/// skipped, as in `initializeAnalyzers`), report everything the program holds to them
/// (`reAnalyzeAll`), and run analysis to completion: analyzers run in priority order and what
/// they create schedules further analysis until the queue is empty or `monitor` is cancelled.
///
/// Returns the finished manager, for its task times and message log.
///
/// # Errors
/// [`InvalidAnalyzerName`] if an analyzer's name contains a period.
pub fn analyze_program(
    program: &mut (dyn Program + 'static),
    analyzers: Vec<Box<dyn Analyzer>>,
    monitor: &dyn TaskMonitor,
) -> Result<AutoAnalysisManager, InvalidAnalyzerName> {
    let mut manager = AutoAnalysisManager::new();
    for analyzer in analyzers {
        manager.add_analyzer(analyzer, program)?;
    }
    manager.re_analyze_all(program, None);
    manager.start_analysis(program, monitor, false);
    Ok(manager)
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::app::plugin::processors::sleigh::sleigh_instruction_prototype::decode_tests;
    use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
    use crate::app::services::analysis_priority::AnalysisPriority;
    use crate::app::services::analyzer_type::AnalyzerType;
    use crate::app::util::importer::message_log::MessageLog;
    use crate::program::database::program_db::ProgramDB;
    use crate::program::disassemble::disassembler::Disassembler;
    use crate::program::model::address::{Address, AddressSetView};
    use crate::program::model::lang::Language;
    use crate::program::model::listing::AnalysisChanges;
    use crate::program::model::mem::Memory;
    use crate::util::exception::CancelledException;
    use crate::util::task::DummyMonitor;

    /// A [`Program`] over a shared `ProgramDB`, for analyzers that edit it through their own handle.
    struct SharedProgram(Arc<ProgramDB>);

    impl crate::framework::model::DomainObject for SharedProgram {}

    impl Program for SharedProgram {
        fn get_name(&self) -> String {
            Program::get_name(&*self.0)
        }
        fn get_language_id(&self) -> String {
            Program::get_language_id(&*self.0)
        }
        fn get_memory(&self) -> Option<Arc<dyn Memory>> {
            Program::get_memory(&*self.0)
        }
        fn take_analysis_changes(&self) -> AnalysisChanges {
            Program::take_analysis_changes(&*self.0)
        }
        fn get_num_instructions(&self) -> i64 {
            Program::get_num_instructions(&*self.0)
        }
        fn get_num_defined_data(&self) -> i64 {
            Program::get_num_defined_data(&*self.0)
        }
    }

    type Log = Arc<Mutex<Vec<String>>>;

    /// Disassembles from `entry` when told of new bytes, as the entry-point analyzer does.
    struct Disassemble {
        base: AbstractAnalyzerBase,
        db: Arc<ProgramDB>,
        entry: Address,
        log: Log,
    }

    impl AbstractAnalyzer for Disassemble {
        fn base(&self) -> &AbstractAnalyzerBase {
            &self.base
        }
        fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
            &mut self.base
        }
        fn added(
            &mut self,
            _program: &mut dyn Program,
            set: &dyn AddressSetView,
            _monitor: &dyn TaskMonitor,
            _log: &mut MessageLog,
        ) -> Result<bool, CancelledException> {
            self.log.lock().unwrap().push(format!("bytes {}", set.num_addresses()));
            let mut disassembler = Disassembler::get_program_disassembler(&self.db, Arc::new(DummyMonitor), None);
            disassembler.disassemble_program(&self.db, &self.entry, None, true);
            Ok(true)
        }
    }

    /// Logs the code it is told of and, the first time, disassembles `more` as well.
    struct CodeWatcher {
        base: AbstractAnalyzerBase,
        db: Arc<ProgramDB>,
        more: Option<Address>,
        log: Log,
    }

    impl AbstractAnalyzer for CodeWatcher {
        fn base(&self) -> &AbstractAnalyzerBase {
            &self.base
        }
        fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
            &mut self.base
        }
        fn added(
            &mut self,
            _program: &mut dyn Program,
            set: &dyn AddressSetView,
            _monitor: &dyn TaskMonitor,
            _log: &mut MessageLog,
        ) -> Result<bool, CancelledException> {
            let first = set.min_address().unwrap().offset();
            let last = set.max_address().unwrap().offset();
            self.log.lock().unwrap().push(format!("code {first:#x}..={last:#x}"));
            if let Some(more) = self.more.take() {
                let mut disassembler = Disassembler::get_program_disassembler(&self.db, Arc::new(DummyMonitor), None);
                disassembler.disassemble_program(&self.db, &more, None, true);
            }
            Ok(true)
        }
    }

    /// ```text
    /// 0x1000: bz r0, 0x1006 / mov / jmp 0x1008 / add / ret      (0x1000..=0x1009)
    /// 0x100a: mov r1, 0x7                                        (unreachable)
    /// ```
    const FLOWS: [u8; 12] = [0x70, 0x04, 0x11, 0x2a, 0x20, 0x02, 0x61, 0x00, 0x31, 0x00, 0x11, 0x07];

    #[test]
    fn analysis_runs_to_completion_over_code_the_analyzers_create() {
        let language = decode_tests::language();
        let db = Arc::new(ProgramDB::new("toy".into(), language.clone()).unwrap());
        let space = language.get_default_space();
        {
            let memory = db.get_memory();
            let mut memory = memory.write().unwrap();
            let start = Address::new(space.clone(), 0x1000);
            memory
                .create_initialized_block("code", &start, Some(&mut &FLOWS[..]), FLOWS.len() as i64, None, false)
                .unwrap();
        }
        let log = Log::default();
        let mut disassemble = AbstractAnalyzerBase::new("Disassemble", "", AnalyzerType::ByteAnalyzer);
        disassemble.set_default_enablement(true);
        disassemble.set_priority(AnalysisPriority::disassembly());
        let mut watch = AbstractAnalyzerBase::new("Watcher", "", AnalyzerType::InstructionAnalyzer);
        watch.set_default_enablement(true);
        watch.set_priority(AnalysisPriority::code_analysis());
        let analyzers: Vec<Box<dyn Analyzer>> = vec![
            Box::new(CodeWatcher {
                base: watch,
                db: db.clone(),
                more: Some(Address::new(space.clone(), 0x100a)),
                log: log.clone(),
            }),
            Box::new(Disassemble {
                base: disassemble,
                db: db.clone(),
                entry: Address::new(space.clone(), 0x1000),
                log: log.clone(),
            }),
        ];

        let mut program = SharedProgram(db.clone());
        let manager = analyze_program(&mut program, analyzers, &DummyMonitor).unwrap();

        assert_eq!(
            *log.lock().unwrap(),
            ["bytes 12", "code 0x1000..=0x1009", "code 0x100a..=0x100b"],
            "bytes first, then the code they produced, then the code the watcher itself produced"
        );
        assert_eq!(program.get_num_instructions(), 6);
        assert_eq!(manager.get_timed_tasks(), ["Disassemble", "Watcher"]);
        assert!(Program::take_analysis_changes(&program).is_empty(), "nothing is left unreported");
    }

    #[test]
    fn the_default_analyzers_are_registered_in_priority_order_and_skipped_when_they_cannot_analyze() {
        let analyzers = default_analyzers();
        let listed: Vec<(String, i32)> = analyzers.iter().map(|a| (a.get_name(), a.get_priority().priority())).collect();
        let reference = AnalysisPriority::reference_analysis().priority();
        assert_eq!(
            listed,
            [
                ("ARM Symbol".to_string(), AnalysisPriority::format_analysis().priority() - 4),
                ("Non-Returning Functions - Known".to_string(), 97),
                ("AARCH64 ELF PLT Thunks".to_string(), AnalysisPriority::format_analysis().priority()),
                ("DWARF".to_string(), AnalysisPriority::format_analysis().after().priority()),
                ("PDB Universal".to_string(), AnalysisPriority::format_analysis().after().priority()),
                ("Disassemble Entry Points".to_string(), 200),
                ("Create Address Tables".to_string(), AnalysisPriority::data_type_propagation().before().priority()),
                ("Subroutine References".to_string(), 202),
                ("Call-Fixup Installer".to_string(), 301),
                ("Call-Fixup Installer".to_string(), 301),
                ("Non-Returning Functions - Discovered".to_string(), 302),
                ("Shared Return Calls".to_string(), 398),
                ("Shared Return Calls".to_string(), 398),
                ("External Entry References".to_string(), 398),
                ("Subroutine References".to_string(), 399),
                ("X86 Function Callee Purge".to_string(), AnalysisPriority::function_analysis().priority()),
                ("Decompiler Switch Analysis".to_string(), AnalysisPriority::code_analysis().priority()),
                ("GCC Exception Handlers".to_string(), listed[17].1),
                ("Function ID".to_string(), AnalysisPriority::function_id_analysis().before().priority()),
                ("Mach-O Function Starts".to_string(), AnalysisPriority::function_id_analysis().after().priority()),
                (
                    "Windows x86 Thread Environment Block (TEB) Analyzer".to_string(),
                    AnalysisPriority::format_analysis().after().after().priority(),
                ),
                ("Windows x86 PE Exception Handling".to_string(), AnalysisPriority::format_analysis().after().after().priority()),
                ("Basic Constant Reference Analyzer".to_string(), 596),
                ("x86 Constant Reference Analyzer".to_string(), 596),
                ("ARM Constant Reference Analyzer".to_string(), 596),
                ("MIPS UnAlligned Instruction Fix".to_string(), AnalysisPriority::block_analysis().after().priority()),
                ("MIPS Constant Reference Analyzer".to_string(), 596),
                ("PowerPC Constant Reference Analyzer".to_string(), 596),
                ("RISCV Constant Reference Analyzer".to_string(), 596),
                ("Loongarch Constant Reference Analyzer".to_string(), 596),
                // SparcAnalyzer: FUNCTION_ANALYSIS.after(); SparcEarlyAddressAnalyzer: DISASSEMBLY (same name, as in Java)
                ("Sparc Constant Reference Analyzer".to_string(), AnalysisPriority::function_analysis().after().priority()),
                ("Sparc Constant Reference Analyzer".to_string(), AnalysisPriority::disassembly().priority()),
                ("Function Start Pre Search".to_string(), 199),
                ("Function Start Search".to_string(), 402),
                ("Function Start Search".to_string(), 498),
                ("Function Start Search After Code".to_string(), 898),
                ("Function Start Search After Data".to_string(), 898),
                ("Scalar Operand References".to_string(), reference - 2),
                ("ELF Scalar Operand References".to_string(), reference - 2),
                // REFERENCE_ANALYSIS.before(): runs before the operand references are made
                ("Windows x86 PE RTTI Analyzer".to_string(), AnalysisPriority::reference_analysis().before().priority()),
                ("Reference".to_string(), reference),
                ("Data Reference".to_string(), reference + 2),
                ("Apply Data Archives".to_string(), AnalysisPriority::function_id_analysis().after().priority()),
                (
                    "Decompiler Parameter ID".to_string(),
                    AnalysisPriority::data_type_propagation().after().after().priority(),
                ),
                (
                    "Call Convention ID".to_string(),
                    AnalysisPriority::function_id_analysis().after().after().after().priority(),
                ),
                ("Stack".to_string(), AnalysisPriority::data_type_propagation().after().after().after().priority()),
                (
                    "ASCII Strings".to_string(),
                    AnalysisPriority::data_type_propagation().after().after().after().after().after().priority(),
                ),
                ("Variadic Function Signature Override".to_string(), AnalysisPriority::low_priority().priority()),
                // before the demangler; only analyzes ELF and Mach-O programs saved in a project
                (
                    "External Symbol Resolver".to_string(),
                    AnalysisPriority::data_type_propagation().before().before().before().before().priority(),
                ),
                (
                    "Demangler GNU".to_string(),
                    AnalysisPriority::data_type_propagation().before().before().before().priority(),
                ),
                // the same priority as the GNU demangler; only analyzes PE and MS COFF programs
                (
                    "Demangler Microsoft".to_string(),
                    AnalysisPriority::data_type_propagation().before().before().before().priority(),
                ),
            ]
        );

        let mut db = ProgramDB::new("toy".into(), decode_tests::language()).unwrap();
        // no executable format and no .eh_frame: the known-no-return and GCC analyzers decline, as
        // does the AArch64 PLT thunk analyzer on a processor that is not AARCH64;
        // the x86 and ARM constant analyzers decline a toy program, the generic constant propagation
        // analyzer runs on a processor no specific analyzer claimed
        let manager = analyze_program(&mut db, default_analyzers(), &DummyMonitor).unwrap();
        // `Create Address Tables` analyzes any 32- or 64-bit space, and `Function ID` any program (its databases are checked when it runs)
        assert_eq!(manager.get_schedulers(AnalyzerType::ByteAnalyzer).len(), 5);
        assert_eq!(manager.get_schedulers(AnalyzerType::InstructionAnalyzer).len(), 8);
    }

    /// An ELF-like program: `_start` (an external entry) calls a thunk and then `exit`, which
    /// does not return, so the nop after that call is not code; `helper` is a label nothing calls.
    ///
    /// ```text
    /// 0x1000 _start: call 0x1020; call 0x1100 (exit); nop; ret
    /// 0x1020: jmp 0x1030      0x1030: ret      0x1100 exit: ret      0x1200 helper: ret
    /// ```
    #[test]
    fn the_default_analyzers_find_entry_code_functions_thunks_and_no_return_calls() {
        use crate::app::plugin::core::analysis::test_support::{
            analyze, external_entry, function, function_entries, instruction_offsets, label, x86_program, Block,
        };
        use crate::app::util::opinion::elf_loader::ELF_NAME;
        let mut code = vec![0xccu8; 0x300];
        for (offset, bytes) in [
            (0x00, &[0xe8, 0x1b, 0x00, 0x00, 0x00][..]),
            (0x05, &[0xe8, 0xf6, 0x00, 0x00, 0x00]),
            (0x0a, &[0x90, 0xc3]),
            (0x20, &[0xe9, 0x0b, 0x00, 0x00, 0x00]),
            (0x30, &[0xc3]),
            (0x100, &[0xc3]),
            (0x200, &[0xc3]),
        ] {
            code[offset..offset + bytes.len()].copy_from_slice(bytes);
        }
        let Some(mut program) = x86_program(
            "the_default_analyzers_find_entry_code_functions_thunks_and_no_return_calls",
            &[Block { name: ".text", start: 0x1000, bytes: &code, execute: true }],
        ) else {
            return;
        };
        program.set_executable_format(ELF_NAME);
        label(&program, 0x1000, "_start");
        external_entry(&program, 0x1000);
        label(&program, 0x1100, "exit");
        label(&program, 0x1200, "helper");

        let manager = analyze(&mut program, default_analyzers());

        // the entry flow stops after the call to exit; the label's code is disassembled
        assert_eq!(instruction_offsets(&program), vec![0x1000, 0x1005, 0x1020, 0x1030, 0x1100, 0x1200]);
        // functions: the entry, the thunk and what it thunks, and exit
        assert_eq!(function_entries(&program), vec![0x1000, 0x1020, 0x1030, 0x1100]);
        assert_eq!(function(&program, 0x1000).unwrap().body().num_addresses(), 10);
        assert!(function(&program, 0x1020).unwrap().is_thunk());
        assert!(function(&program, 0x1100).unwrap().is_no_return());
        assert_eq!(
            manager.get_timed_tasks(),
            [
                "ASCII Strings",
                "Apply Data Archives",
                // applying `exit`'s archive signature fires PARAMETERS_CHANGED (`FunctionDB.updateFunction`),
                // so the signature analyzers run
                "Call Convention ID",
                "Call-Fixup Installer",
                "Create Address Tables",
                "Decompiler Switch Analysis",
                "Demangler GNU",
                "Disassemble Entry Points",
                // the label's code is a one-time request at REFERENCE_ANALYSIS.before() (`processDoLaterSet`)
                "Disassemble Entry Points - One Time",
                "ELF Scalar Operand References",
                "External Entry References",
                "Function ID",
                "Function Start Search",
                "Non-Returning Functions - Discovered",
                "Non-Returning Functions - Known",
                "Reference",
                "Shared Return Calls",
                "Stack",
                "Subroutine References",
                "Variadic Function Signature Override",
                "x86 Constant Reference Analyzer"
            ]
        );
    }
}
