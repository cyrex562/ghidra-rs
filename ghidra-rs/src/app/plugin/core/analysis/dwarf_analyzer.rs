//! Port of `ghidra.app.plugin.core.analysis.DWARFAnalyzer` ("DWARF"): imports the DWARF debug
//! information of an ELF or PE program -- function names, signatures and stack variables --
//! into the program.
//!
//! The analyzer is a byte analyzer that runs just after format analysis, on by default, and
//! supports one time analysis. It only analyzes a program once (the program records `DWARF
//! Loaded`).
//!
//! # Not ported
//!
//! * The external debug file section providers (`.dwo`/separate debug files and `.dSYM`
//!   bundles, compressed sections) that `DWARFSectionProviderFactory` also chooses between, and
//!   copying the symbols of an external debug file (`ExternalDebugFileSymbolImporter`): only the
//!   DWARF sections of the program itself are read.
//! * The old (pre 10.0) test for an already imported program, `DWARFFunctionImporter
//!   .hasDWARFProgModule`: there are no program trees.
//! * `lastTxId`, which keeps Java from running once per transaction of the same analysis session;
//!   the program's `DWARF Loaded` flag already does.

use std::sync::Arc;

use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::importer::message_log::MessageLog;
use crate::format::dwarf::dwarf_import_options::DWARFImportOptions;
use crate::format::dwarf::dwarf_importer::DWARFImporter;
use crate::format::dwarf::dwarf_program::{DWARFProgram, InitError};
use crate::framework::options::Options;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::AddressSetView;
use crate::program::model::lang::language::Language;
use crate::program::model::listing::Program;
use crate::util::exception::CancelledException;
use crate::util::msg::Msg;
use crate::util::task::TaskMonitor;

/// `DWARF_LOADED_OPTION_NAME`.
pub const DWARF_LOADED_OPTION_NAME: &str = "DWARF Loaded";
/// `DWARF_ANALYZER_NAME`.
pub const DWARF_ANALYZER_NAME: &str = "DWARF";
/// `DWARF_ANALYZER_DESCRIPTION`.
pub const DWARF_ANALYZER_DESCRIPTION: &str =
    "Automatically extracts DWARF info from ELF/MachO/PE files.\nCopies symbols from external debug files into the program.";

/// The DWARF analyzer. See the module docs.
pub struct DWARFAnalyzer {
    base: AbstractAnalyzerBase,
    import_options: DWARFImportOptions,
}

impl DWARFAnalyzer {
    /// `DWARFAnalyzer()`.
    pub fn new() -> Self {
        let mut base = AbstractAnalyzerBase::new(DWARF_ANALYZER_NAME, DWARF_ANALYZER_DESCRIPTION, AnalyzerType::ByteAnalyzer);
        base.set_default_enablement(true);
        base.set_priority(AnalysisPriority::format_analysis().after());
        base.set_supports_one_time_analysis(true);
        DWARFAnalyzer { base, import_options: DWARFImportOptions::new() }
    }

    /// `isAlreadyImported(Program)`: whether DWARF has already been imported into the program.
    pub fn is_already_imported(program: &ProgramDB) -> bool {
        program.is_program_info_flag_set(DWARF_LOADED_OPTION_NAME)
    }
}

impl Default for DWARFAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for DWARFAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        &mut self.base
    }

    /// Not for a Harvard architecture, whose DWARF addresses cannot be placed in the data space
    /// (the DWARF implementation does not handle them).
    fn get_default_enablement(&self, program: &dyn Program) -> bool {
        match program.get_language() {
            Some(language) => language.get_default_space().space_id() == language.get_default_data_space().space_id(),
            None => self.base.default_enablement(),
        }
    }

    fn added(
        &mut self,
        program: &mut dyn Program,
        _set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        let Some(db) = program.as_program_db() else { return Ok(false) };

        if Self::is_already_imported(db) {
            Msg::info("DWARFAnalyzer", &"DWARF already imported, skipping.");
            return Ok(false);
        }

        let Some(section_provider) = DWARFProgram::create_section_provider_for(db, monitor) else {
            Msg::info("DWARFAnalyzer", &"Unable to find DWARF information, skipping DWARF analysis");
            return Ok(false);
        };

        let prog = match DWARFProgram::new(db, self.import_options.copy_settings(), section_provider) {
            Ok(prog) => prog,
            Err(error) => {
                log.append_msg(format!("Error during DWARFAnalyzer import: {error}"));
                Msg::error("DWARFAnalyzer", &format!("Error during DWARFAnalyzer import: {error}"));
                return Ok(false);
            }
        };
        if prog.get_register_mappings().is_none() && prog.get_import_options().import_funcs {
            log.append_msg(format!(
                "No DWARF to Ghidra register mappings found for this program's language [{}], function information may be incorrect / incomplete.",
                program.get_language_id()
            ));
        }
        if let Err(error) = prog.init(monitor) {
            let _ = prog.close();
            return match error {
                InitError::Cancelled(cancelled) => Err(cancelled),
                InitError::Dwarf(error) => {
                    log.append_msg(format!("Error during DWARFAnalyzer import: {error}"));
                    Msg::error("DWARFAnalyzer", &format!("Error during DWARFAnalyzer import: {error}"));
                    Ok(false)
                }
            };
        }

        let imported = DWARFImporter::new(Arc::clone(&prog), db).perform_import(monitor);
        prog.get_import_summary().log_summary_results();
        let _ = prog.close();
        imported?;
        db.set_program_info_flag(DWARF_LOADED_OPTION_NAME);
        Ok(true)
    }

    fn can_analyze(&self, program: &dyn Program) -> bool {
        program.as_program_db().is_some_and(DWARFProgram::is_dwarf)
    }

    fn register_options(&self, options: &mut dyn Options, _program: &dyn Program) {
        self.import_options.register_options(options);
    }

    fn options_changed(&mut self, options: &dyn Options, _program: &dyn Program) {
        self.import_options.options_changed(options);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::services::analyzer::Analyzer;

    #[test]
    fn the_analyzer_is_a_default_on_one_time_byte_analyzer_just_after_format_analysis() {
        let analyzer = DWARFAnalyzer::new();
        assert_eq!(Analyzer::get_name(&analyzer), "DWARF");
        assert_eq!(Analyzer::get_analysis_type(&analyzer), AnalyzerType::ByteAnalyzer);
        assert!(analyzer.base().default_enablement());
        assert!(Analyzer::supports_one_time_analysis(&analyzer));
        assert_eq!(
            Analyzer::get_priority(&analyzer).priority(),
            AnalysisPriority::format_analysis().after().priority()
        );
        assert!(Analyzer::get_description(&analyzer).starts_with("Automatically extracts DWARF info"));
    }
}
