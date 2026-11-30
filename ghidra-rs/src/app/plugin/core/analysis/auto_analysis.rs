//! Running auto-analysis on a program without a tool: the headless path of
//! `AutoAnalysisManager` (`new` + `reAnalyzeAll` + `startAnalysis`), as `HeadlessAnalyzer` and
//! `AnalyzeHeadless` drive it after an import.
use crate::app::plugin::core::analysis::analysis_scheduler::InvalidAnalyzerName;
use crate::app::plugin::core::analysis::auto_analysis_manager::AutoAnalysisManager;
use crate::app::plugin::exceptionhandlers::gcc::gcc_exception_analyzer::GccExceptionAnalyzer;
use crate::app::services::analyzer::Analyzer;
use crate::program::model::listing::Program;
use crate::util::task::TaskMonitor;

/// The analyzers registered by default. Java finds them by classpath scanning
/// (`ClassSearcher`); this crate lists the ported ones.
pub fn default_analyzers() -> Vec<Box<dyn Analyzer>> {
    vec![Box::new(GccExceptionAnalyzer::new())]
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
    fn the_default_analyzers_are_registered_and_skipped_when_they_cannot_analyze() {
        let mut db = ProgramDB::new("toy".into(), decode_tests::language()).unwrap();
        // no .eh_frame or other GCC exception section: the one default analyzer declines
        let manager = analyze_program(&mut db, default_analyzers(), &DummyMonitor).unwrap();
        assert!(manager.get_schedulers(crate::app::services::analyzer_type::AnalyzerType::ByteAnalyzer).is_empty());
        assert_eq!(default_analyzers().len(), 1);
    }
}
