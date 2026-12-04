//! Port of `ghidra.app.plugin.core.analysis.ExternalSymbolResolverAnalyzer` ("External Symbol
//! Resolver"), from the Ghidra 12.2 release: links unresolved external symbols to the first symbol
//! found in the program's required libraries list (found in program properties).
//!
//! A byte analyzer, on by default, that supports one-time analysis and runs four steps before
//! `DATA_TYPE_PROPOGATION` (so before demangling). It only analyzes ELF and Mach-O programs that
//! are saved in a project -- it has to look around the project for the imported libraries -- so a
//! program with no domain file, or whose domain file has no parent folder, is not analyzed. The
//! work is [`ExternalSymbolResolver`].

use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::importer::message_log::MessageLog;
use crate::app::util::opinion::elf_loader::ElfLoader;
use crate::app::util::opinion::macho_loader::MACH_O_NAME;
use crate::program::model::address::AddressSetView;
use crate::program::model::listing::Program;
use crate::program::util::external_symbol_resolver::ExternalSymbolResolver;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;
use crate::util::Msg;

/// The analyzer. Port of `ExternalSymbolResolverAnalyzer`.
pub struct ExternalSymbolResolverAnalyzer {
    base: AbstractAnalyzerBase,
}

impl ExternalSymbolResolverAnalyzer {
    /// `NAME`.
    pub const NAME: &'static str = "External Symbol Resolver";
    /// `DESCRIPTION`.
    pub const DESCRIPTION: &'static str = "Links unresolved external symbols to the first symbol found in the program's required libraries list (found in program properties).";

    /// `ExternalSymbolResolverAnalyzer()`: a byte analyzer, on by default, supporting one-time
    /// analysis, at `DATA_TYPE_PROPOGATION` priority moved before four times.
    pub fn new() -> Self {
        let mut base = AbstractAnalyzerBase::new(Self::NAME, Self::DESCRIPTION, AnalyzerType::ByteAnalyzer);
        base.set_default_enablement(true);
        base.set_supports_one_time_analysis(true);
        // do it before demangling
        base.set_priority(AnalysisPriority::data_type_propagation().before().before().before().before());
        ExternalSymbolResolverAnalyzer { base }
    }
}

impl Default for ExternalSymbolResolverAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for ExternalSymbolResolverAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        &mut self.base
    }

    /// The program is saved in a project folder and is an ELF or Mach-O program.
    fn can_analyze(&self, program: &dyn Program) -> bool {
        // this analyzer needs to look around the project for imported libraries
        if program.get_domain_file().and_then(|f| f.get_parent()).is_none() {
            return false;
        }
        let format = program.get_executable_format();
        ElfLoader::is_elf(&format) || format == MACH_O_NAME
    }

    fn added(
        &mut self,
        program: &mut dyn Program,
        _set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        let program: &dyn Program = program;
        let Some(parent) = program.get_domain_file().and_then(|f| f.get_parent()) else {
            return Ok(false);
        };
        let mut esr = ExternalSymbolResolver::new(Some(parent.get_project_data()), monitor);
        if esr.add_program_to_fixup(program).is_err() {
            return Ok(false);
        }
        esr.fix_unresolved_external_symbols()?;
        esr.log_info(&mut |s| Msg::info(Self::NAME, &s), false);
        if esr.has_problem_libraries() {
            // causes a popup message at end of analysis session
            esr.log_info(&mut |s| log.append_msg(s), true);
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::services::analyzer::Analyzer;
    use crate::app::util::opinion::elf_loader::ELF_NAME;
    use crate::program::model::address::AddressSet;
    use crate::program::model::listing::library::UNKNOWN;
    use crate::program::model::symbol::SourceType;
    use crate::program::util::external_symbol_resolver::test_support::{FileSpec, Files, TestProgram};
    use crate::util::task::DummyMonitor;
    use std::sync::Arc;

    fn can_analyze(analyzer: &ExternalSymbolResolverAnalyzer, program: &TestProgram) -> bool {
        Analyzer::can_analyze(analyzer, program)
    }

    #[test]
    fn it_is_a_default_on_byte_analyzer_four_steps_before_data_type_propagation() {
        let analyzer = ExternalSymbolResolverAnalyzer::new();
        assert_eq!(Analyzer::get_name(&analyzer), "External Symbol Resolver");
        assert_eq!(Analyzer::get_analysis_type(&analyzer), AnalyzerType::ByteAnalyzer);
        assert!(analyzer.base().default_enablement());
        assert!(analyzer.base().supports_one_time_analysis());
        let priority = Analyzer::get_priority(&analyzer);
        assert_eq!(priority.priority(), AnalysisPriority::data_type_propagation().priority() - 4);
    }

    #[test]
    fn it_analyzes_only_elf_and_macho_programs_saved_in_a_project() {
        let analyzer = ExternalSymbolResolverAnalyzer::new();
        let mut elf = TestProgram::saved("/app", Files::default());
        assert!(!can_analyze(&analyzer, &elf), "no executable format");
        elf.format = ELF_NAME.to_string();
        assert!(can_analyze(&analyzer, &elf));
        let mut macho = elf.clone();
        macho.format = MACH_O_NAME.to_string();
        assert!(can_analyze(&analyzer, &macho));
        let mut pe = elf.clone();
        pe.format = "Portable Executable (PE)".to_string();
        assert!(!can_analyze(&analyzer, &pe));
        // the domain file is what finds the project: an unsaved program has none
        let mut unsaved = TestProgram::unsaved();
        unsaved.format = ELF_NAME.to_string();
        assert!(!can_analyze(&analyzer, &unsaved));
    }

    #[test]
    fn added_resolves_symbols_against_the_projects_libraries_and_reports_problem_libraries() {
        let lib = TestProgram::saved("/libs/libc", Files::default());
        lib.export(0x1000, "puts");
        let project: Files = Arc::new([("/libs/libc".to_string(), FileSpec::Program(lib))].into_iter().collect());
        let mut app = TestProgram::saved("/app", project);
        app.format = ELF_NAME.to_string();
        app.db.set_external_path("libc.so.6", Some("/libs/libc"), false).unwrap();
        app.db.add_ext_function(None, "puts", SourceType::Imported).unwrap();
        app.db.add_ext_function(None, "gone", SourceType::Imported).unwrap();
        app.db.set_external_path("missing.so", Some("/libs/missing"), false).unwrap();

        let mut analyzer = ExternalSymbolResolverAnalyzer::new();
        let mut log = MessageLog::new();
        let done = Analyzer::added(&mut analyzer, &mut app, &AddressSet::new(), &DummyMonitor, &mut log).unwrap();
        assert!(done);
        assert_eq!(app.library_of("puts").as_deref(), Some("libc.so.6"));
        assert_eq!(app.library_of("gone").as_deref(), Some(UNKNOWN));
        // a library that could not be opened is reported to the message log as a short summary
        let text = log.to_string();
        assert!(text.contains("Resolving External Symbols of [/app] - Summary"), "{text}");
        assert!(text.contains("[missing.so] -> /libs/missing, Dangling external path: /libs/missing"), "{text}");
    }

    #[test]
    fn added_with_no_problem_libraries_leaves_the_message_log_empty() {
        let lib = TestProgram::saved("/libs/libc", Files::default());
        lib.export(0x1000, "puts");
        let project: Files = Arc::new([("/libs/libc".to_string(), FileSpec::Program(lib))].into_iter().collect());
        let mut app = TestProgram::saved("/app", project);
        app.db.set_external_path("libc.so.6", Some("/libs/libc"), false).unwrap();
        app.db.add_ext_function(None, "puts", SourceType::Imported).unwrap();
        let mut analyzer = ExternalSymbolResolverAnalyzer::new();
        let mut log = MessageLog::new();
        assert!(Analyzer::added(&mut analyzer, &mut app, &AddressSet::new(), &DummyMonitor, &mut log).unwrap());
        assert_eq!(app.library_of("puts").as_deref(), Some("libc.so.6"));
        assert_eq!(log.to_string(), "");
    }
}
