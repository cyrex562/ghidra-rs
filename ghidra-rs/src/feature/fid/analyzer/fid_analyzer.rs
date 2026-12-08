//! Port of `ghidra.feature.fid.analyzer.FidAnalyzer` ("Function ID"): finds known library
//! functions by hashing them, through [`ApplyFidEntriesCommand`].
//!
//! # Differences from Java
//!
//! * Java's `service = new FidService()` is [`FidService::standard`].
//! * `functionModifierChanged(cmd.getFIDLocations())` is recorded on the function store, from
//!   which the analysis manager drains it after the analyzer returns.

use crate::app::plugin::core::analysis::analysis_options_updater::AnalysisOptionsUpdater;
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::importer::message_log::MessageLog;
use crate::feature::fid::cmd::apply_fid_entries_command::ApplyFidEntriesCommand;
use crate::feature::fid::db::fid_program_id::FidProgramID;
use crate::feature::fid::service::fid_service::FidService;
use crate::framework::options::Options;
use crate::program::model::address::{AddressSet, AddressSetView};
use crate::program::model::listing::Program;
use crate::util::exception::CancelledException;
use crate::util::msg::Msg;
use crate::util::task::TaskMonitor;

/// The analyzer. Port of `FidAnalyzer`.
pub struct FidAnalyzer {
    base: AbstractAnalyzerBase,
    service: FidService,
    always_apply_fid_labels: bool,
    create_bookmarks_enabled: bool,
    ignore_filters: bool,
    score_threshold: f32,
    multi_score_threshold: f32,
}

impl FidAnalyzer {
    /// `NAME`.
    pub const NAME: &'static str = "Function ID";
    /// `DESCRIPTION`.
    pub const DESCRIPTION: &'static str = "Finds known functions by hashing.";
    /// `OPTION_NAME_CREATE_BOOKMARKS`.
    pub const OPTION_NAME_CREATE_BOOKMARKS: &'static str = "Create Analysis Bookmarks";
    /// `IGNORE_FILTERS_OPTION_NAME`.
    pub const IGNORE_FILTERS_OPTION_NAME: &'static str = "Ignore Database Filters";
    /// `APPLY_ALL_FID_LABELS_OPTION_NAME`.
    pub const APPLY_ALL_FID_LABELS_OPTION_NAME: &'static str = "Always Apply FID Labels";
    /// `SCORE_THRESHOLD_OPTION_NAME`.
    pub const SCORE_THRESHOLD_OPTION_NAME: &'static str = "Instruction Count Threshold";
    /// `MULTIMATCH_THRESHOLD_OPTION_NAME`.
    pub const MULTIMATCH_THRESHOLD_OPTION_NAME: &'static str = "Multiple Match Threshold";

    /// `FidAnalyzer()`: a byte analyzer (it wants as much of the call tree as possible, so it is
    /// not run for every new function), one-time capable, that runs just before
    /// `FUNCTION_ID_ANALYSIS`.
    pub fn new() -> Self {
        Self::with_service(FidService::standard())
    }

    /// `FidAnalyzer` over a given service.
    pub fn with_service(service: FidService) -> Self {
        let mut base = AbstractAnalyzerBase::new(Self::NAME, Self::DESCRIPTION, AnalyzerType::ByteAnalyzer);
        base.set_supports_one_time_analysis(true);
        base.set_priority(AnalysisPriority::function_id_analysis().before());
        let score_threshold = service.default_score_threshold();
        let multi_score_threshold = service.default_multi_name_threshold();
        FidAnalyzer {
            base,
            service,
            always_apply_fid_labels: false,
            create_bookmarks_enabled: true,
            ignore_filters: false,
            score_threshold,
            multi_score_threshold,
        }
    }

    /// `isFullExecutable`: whether `set` holds the whole executable memory, or, with none, the
    /// whole loaded and initialized memory.
    fn is_full_executable(program: &dyn Program, set: &dyn AddressSetView) -> bool {
        let execute_set = program
            .as_program_db()
            .map(crate::app::plugin::core::disassembler::entry_point_analyzer::execute_set)
            .unwrap_or_else(AddressSet::new);
        if !execute_set.is_empty() {
            return set.contains_set(&execute_set);
        }
        let load_set = program.get_loaded_and_initialized_address_set();
        set.contains_set(&*load_set)
    }
}

impl Default for FidAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for FidAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        &mut self.base
    }

    /// Loading the databases is slow: signal that it can be enabled and check later.
    fn get_default_enablement(&self, _program: &dyn Program) -> bool {
        true
    }

    /// Loading the databases is slow: signal that it can analyze and check later.
    fn can_analyze(&self, _program: &dyn Program) -> bool {
        true
    }

    fn added(
        &mut self,
        program: &mut dyn Program,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        _log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        let Some(db) = program.as_program_db() else { return Ok(false) };
        if !self.service.can_process(&FidProgramID::from_program(db, self.ignore_filters)) {
            // This can now happen, since we no longer check in canAnalyze()
            Msg::debug(&"FidAnalyzer", &"No FID Libraries apply for the language");
            return Ok(false);
        }

        if !Self::is_full_executable(db, set) {
            return Ok(true);
        }

        let mut cmd = ApplyFidEntriesCommand::new(
            self.score_threshold,
            self.multi_score_threshold,
            self.always_apply_fid_labels,
            self.create_bookmarks_enabled,
            self.ignore_filters,
        );
        cmd.apply_to_with_service(db, monitor, &self.service);

        // Name Change can change the nature of a function from a system library.
        let functions = db.get_function_store();
        let mut functions = functions.write().unwrap_or_else(|p| p.into_inner());
        for entry in cmd.get_fid_locations().addresses(true) {
            functions.record_function_modifier_changed(&entry);
        }
        Ok(true)
    }

    fn register_options(&self, options: &mut dyn Options, _program: &dyn Program) {
        options.register_option(
            Self::SCORE_THRESHOLD_OPTION_NAME,
            Box::new(self.service.default_score_threshold()),
            None,
            "The minimum score that a potential match must meet to be labeled by the analyzer. \
             Score corresponds roughly to the number of instructions in the function.",
        );
        options.register_option(
            Self::MULTIMATCH_THRESHOLD_OPTION_NAME,
            Box::new(self.service.default_multi_name_threshold()),
            None,
            "If there are multiple conflicting matches for a function, its score must exceed \
             this secondary threshold in order to be labeled by the analyzer",
        );
        options.register_option(
            Self::APPLY_ALL_FID_LABELS_OPTION_NAME,
            Box::new(false),
            None,
            "Enable this option to always apply FID labels at functions regardless of existing \
             labels at that function. When enabled, FID labels will always be added. When disabled, \
             FID labels will not be applied at functions where  there already exists a label with \
             type IMPORTED or USER_DEFINED.",
        );
        options.register_option(
            Self::OPTION_NAME_CREATE_BOOKMARKS,
            Box::new(self.create_bookmarks_enabled),
            None,
            "If checked, an analysis bookmark will be created for each function which was matched \
             against one or more known library functions.",
        );
        options.register_option(
            Self::IGNORE_FILTERS_OPTION_NAME,
            Box::new(self.ignore_filters),
            None,
            "If checked, the analyzer will try to apply labels from any FID file even if the \
             targeted compilers and source languages don't match the program.  Only the FID \
             file's language ID must match",
        );
    }

    /// The old option names stay for several major versions after 10.2.
    fn get_options_updater(&self) -> Option<AnalysisOptionsUpdater> {
        let mut updater = AnalysisOptionsUpdater::new();
        updater.register_replacement(Self::SCORE_THRESHOLD_OPTION_NAME, "Instruction count threshold");
        updater.register_replacement(Self::MULTIMATCH_THRESHOLD_OPTION_NAME, "Multiple match threshold");
        updater.register_replacement(Self::APPLY_ALL_FID_LABELS_OPTION_NAME, "Always apply FID labels");
        Some(updater)
    }

    fn options_changed(&mut self, options: &dyn Options, _program: &dyn Program) {
        self.score_threshold =
            options.get_float(Self::SCORE_THRESHOLD_OPTION_NAME, self.service.default_score_threshold());
        self.multi_score_threshold =
            options.get_float(Self::MULTIMATCH_THRESHOLD_OPTION_NAME, self.service.default_multi_name_threshold());
        self.always_apply_fid_labels = options.get_boolean(Self::APPLY_ALL_FID_LABELS_OPTION_NAME, false);
        self.create_bookmarks_enabled =
            options.get_boolean(Self::OPTION_NAME_CREATE_BOOKMARKS, self.create_bookmarks_enabled);
        self.ignore_filters = options.get_boolean(Self::IGNORE_FILTERS_OPTION_NAME, self.ignore_filters);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::services::analyzer::Analyzer;
    use crate::feature::fid::db::fid_file_manager::FidFileManager;
    use crate::feature::fid::hash::test_support::toy_address;
    use crate::feature::fid::service::test_support::Fixture;
    use crate::program::database::program_db::ProgramDB;
    use std::sync::Arc;

    fn analyzer() -> FidAnalyzer {
        FidAnalyzer::with_service(FidService::new(Arc::new(FidFileManager::for_distribution(None)), Vec::new()))
    }

    #[test]
    fn the_analyzer_is_a_default_on_byte_analyzer_just_before_function_id_analysis() {
        let analyzer = analyzer();
        let program = Fixture::new().program;
        assert_eq!(Analyzer::get_name(&analyzer), "Function ID");
        assert_eq!(Analyzer::get_description(&analyzer), "Finds known functions by hashing.");
        assert_eq!(Analyzer::get_analysis_type(&analyzer), AnalyzerType::ByteAnalyzer);
        assert_eq!(Analyzer::get_priority(&analyzer), AnalysisPriority::function_id_analysis().before());
        assert!(Analyzer::supports_one_time_analysis(&analyzer));
        assert!(Analyzer::get_default_enablement(&analyzer, &*program));
        // the databases are checked when it runs, not here
        assert!(Analyzer::can_analyze(&analyzer, &*program));
    }

    #[test]
    fn the_old_option_names_are_replaced() {
        let updater = Analyzer::get_options_updater(&analyzer()).expect("an updater");
        let mut pairs: Vec<(String, String)> = updater
            .get_replaceable_options()
            .iter()
            .map(|o| (o.get_new_name().to_string(), o.get_old_name().to_string()))
            .collect();
        pairs.sort();
        assert_eq!(
            pairs,
            [
                ("Always Apply FID Labels", "Always apply FID labels"),
                ("Instruction Count Threshold", "Instruction count threshold"),
                ("Multiple Match Threshold", "Multiple match threshold"),
            ]
            .map(|(a, b)| (a.to_string(), b.to_string()))
        );
    }

    #[test]
    fn the_defaults_are_the_services() {
        let analyzer = analyzer();
        assert_eq!(analyzer.score_threshold, 14.6);
        assert_eq!(analyzer.multi_score_threshold, 30.0);
        assert!(!analyzer.always_apply_fid_labels);
        assert!(analyzer.create_bookmarks_enabled);
        assert!(!analyzer.ignore_filters);
    }

    /// The set the analyzer runs over must hold the whole executable memory, or, with none,
    /// the loaded and initialized memory.
    #[test]
    fn only_a_set_holding_all_of_memory_is_a_full_executable() {
        let program: Arc<ProgramDB> = Fixture::new().program;
        let whole = program.get_loaded_and_initialized_address_set();
        assert!(FidAnalyzer::is_full_executable(&*program, &*whole));
        let part = AddressSet::from_address(toy_address(&program, 0x1000));
        assert!(!FidAnalyzer::is_full_executable(&*program, &part));
        assert!(!FidAnalyzer::is_full_executable(&*program, &AddressSet::new()));
    }
}
