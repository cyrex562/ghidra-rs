//! Port of `ghidra.app.plugin.core.analysis.DecompilerFunctionAnalyzer` ("Decompiler Parameter
//! ID"): creates the parameters and return value of functions from what the decompiler recovers.
//! The work is [`DecompilerParameterIdCmd`].
//!
//! # Enablement
//!
//! Off by default, as in Java, except for a Windows PE program of under two megabytes
//! (`MEDIUM_SIZE_PROGRAM`), "as Windows has good type info"; the system property
//! `DecompilerParameterAnalyzer.enabled` (here the environment variable of that name) set to
//! `false` turns even that off.
//!
//! # Differences from Java
//!
//! * The "Analysis Clear Level" option is an enum in Java. `Options::get_enum` cannot be called
//!   through `dyn Options`, so the option is registered and read as the constant's name
//!   (`ANALYSIS`, `DEFAULT`, `IMPORTED`, `USER_DEFINED`).

use crate::app::cmd::function::decompiler_parameter_id_cmd::DecompilerParameterIdCmd;
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::importer::message_log::MessageLog;
use crate::framework::options::Options;
use crate::program::model::address::AddressSetView;
use crate::program::model::listing::Program;
use crate::program::model::symbol::SourceType;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// `PeLoader.PE_NAME`.
const PE_NAME: &str = "Portable Executable (PE)";

/// The Java constant name of a source type (`SourceType.name()`).
fn source_type_enum_name(source: SourceType) -> &'static str {
    match source {
        SourceType::Default => "DEFAULT",
        SourceType::Analysis => "ANALYSIS",
        SourceType::Imported => "IMPORTED",
        SourceType::UserDefined => "USER_DEFINED",
        SourceType::AI => "AI",
    }
}

/// The source type of a Java constant name, `None` for any other string.
fn source_type_from_enum_name(name: &str) -> Option<SourceType> {
    [SourceType::Default, SourceType::Analysis, SourceType::AI, SourceType::Imported, SourceType::UserDefined]
        .into_iter()
        .find(|source| source_type_enum_name(*source) == name)
}

/// The analyzer. Port of `DecompilerFunctionAnalyzer`.
pub struct DecompilerFunctionAnalyzer {
    base: AbstractAnalyzerBase,
    source_type_clear_level_option: SourceType,
    commit_data_types_option: bool,
    commit_void_return_option: bool,
    decompiler_timeout_seconds_option: i32,
}

impl DecompilerFunctionAnalyzer {
    /// `NAME`.
    pub const NAME: &'static str = "Decompiler Parameter ID";
    /// `DESCRIPTION`.
    pub const DESCRIPTION: &'static str = "Creates parameter and local variables for a Function using Decompiler.\nWARNING: This can take a SIGNIFICANT Amount of Time!\n         Turned off by default for large programs\nYou can run this later using \"Analysis->Decompiler Parameter ID\"";
    /// `MEDIUM_SIZE_PROGRAM`: programs of at least this many addresses are not analyzed by default.
    pub const MEDIUM_SIZE_PROGRAM: u64 = 2 * 1024 * 1024;
    /// `ENABLED_PROPERTY`.
    pub const ENABLED_PROPERTY: &'static str = "DecompilerParameterAnalyzer.enabled";
    /// `OPTION_NAME_CLEAR_LEVEL`.
    pub const OPTION_NAME_CLEAR_LEVEL: &'static str = "Analysis Clear Level";
    /// `OPTION_NAME_COMMIT_DATA_TYPES`.
    pub const OPTION_NAME_COMMIT_DATA_TYPES: &'static str = "Commit Data Types";
    /// `OPTION_NAME_COMMIT_VOID_RETURN`.
    pub const OPTION_NAME_COMMIT_VOID_RETURN: &'static str = "Commit Void Return Values";
    /// `OPTION_NAME_DECOMPILER_TIMEOUT_SECS`.
    pub const OPTION_NAME_DECOMPILER_TIMEOUT_SECS: &'static str = "Analysis Decompiler Timeout (sec)";
    /// `OPTION_DEFAULT_DECOMPILER_TIMEOUT_SECS`.
    pub const OPTION_DEFAULT_DECOMPILER_TIMEOUT_SECS: i32 = 60;

    /// `DecompilerFunctionAnalyzer()`: a function analyzer that runs after data type propagation
    /// (`DATA_TYPE_PROPOGATION.after().after()`) and supports one-time analysis.
    pub fn new() -> Self {
        let mut base = AbstractAnalyzerBase::new(Self::NAME, Self::DESCRIPTION, AnalyzerType::FunctionAnalyzer);
        base.set_priority(AnalysisPriority::data_type_propagation().after().after());
        base.set_supports_one_time_analysis(true);
        DecompilerFunctionAnalyzer {
            base,
            source_type_clear_level_option: SourceType::Analysis,
            commit_data_types_option: true,
            commit_void_return_option: false,
            decompiler_timeout_seconds_option: Self::OPTION_DEFAULT_DECOMPILER_TIMEOUT_SECS,
        }
    }

    /// The "Analysis Clear Level" option's current value.
    pub fn source_type_clear_level(&self) -> SourceType {
        self.source_type_clear_level_option
    }

    /// The "Commit Data Types" option's current value.
    pub fn commit_data_types(&self) -> bool {
        self.commit_data_types_option
    }

    /// The "Commit Void Return Values" option's current value.
    pub fn commit_void_return(&self) -> bool {
        self.commit_void_return_option
    }

    /// The "Analysis Decompiler Timeout (sec)" option's current value.
    pub fn decompiler_timeout_seconds(&self) -> i32 {
        self.decompiler_timeout_seconds_option
    }

    /// `isDisabledFromProperty`: the property is set, and to anything but `true`.
    fn is_disabled_from_property() -> bool {
        match std::env::var(Self::ENABLED_PROPERTY) {
            Ok(value) => !value.trim().eq_ignore_ascii_case("true"),
            Err(_) => false,
        }
    }

    /// The default enablement for a program of `num_addresses` addresses in `executable_format`
    /// (`getDefaultEnablement` without the property): only a small PE.
    pub fn default_enablement_for(num_addresses: u64, executable_format: &str) -> bool {
        num_addresses < Self::MEDIUM_SIZE_PROGRAM && executable_format == PE_NAME
    }
}

impl Default for DecompilerFunctionAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for DecompilerFunctionAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        &mut self.base
    }

    /// `added`: identify the parameters of the functions of `set`.
    fn added(
        &mut self,
        program: &mut dyn Program,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        _log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        let Some(db) = program.as_program_db() else { return Ok(true) };
        let mut cmd = DecompilerParameterIdCmd::new(
            Self::NAME,
            set,
            self.source_type_clear_level_option,
            self.commit_data_types_option,
            self.commit_void_return_option,
            self.decompiler_timeout_seconds_option,
        );
        cmd.apply_to(db, monitor);
        Ok(true)
    }

    /// `canAnalyze`: the language supports p-code. A program of this crate is built on a Sleigh
    /// language, which does.
    fn can_analyze(&self, program: &dyn Program) -> bool {
        program.as_program_db().is_some()
    }

    /// `getDefaultEnablement`: see the module documentation.
    fn get_default_enablement(&self, program: &dyn Program) -> bool {
        if Self::is_disabled_from_property() {
            return false;
        }
        let Some(db) = program.as_program_db() else { return false };
        let num_addresses = db.get_memory().read().unwrap_or_else(|p| p.into_inner()).get_num_addresses();
        Self::default_enablement_for(num_addresses, &program.get_executable_format())
    }

    fn register_options(&self, options: &mut dyn Options, _program: &dyn Program) {
        options.register_option(
            Self::OPTION_NAME_CLEAR_LEVEL,
            Box::new(source_type_enum_name(SourceType::Analysis).to_string()),
            None,
            "Set level for amount of existing parameter data to clear",
        );
        options.register_option(
            Self::OPTION_NAME_COMMIT_DATA_TYPES,
            Box::new(self.commit_data_types_option),
            None,
            "Turn on to commit data types",
        );
        options.register_option(
            Self::OPTION_NAME_COMMIT_VOID_RETURN,
            Box::new(self.commit_void_return_option),
            None,
            "Turn on to lock in 'void' return values",
        );
        options.register_option(
            Self::OPTION_NAME_DECOMPILER_TIMEOUT_SECS,
            Box::new(self.decompiler_timeout_seconds_option),
            None,
            "Set timeout in seconds for analyzer decompiler calls.",
        );
    }

    fn options_changed(&mut self, options: &dyn Options, _program: &dyn Program) {
        let level = options.get_string(Self::OPTION_NAME_CLEAR_LEVEL, source_type_enum_name(SourceType::Analysis));
        self.source_type_clear_level_option = source_type_from_enum_name(&level).unwrap_or(SourceType::Analysis);
        self.decompiler_timeout_seconds_option =
            options.get_int(Self::OPTION_NAME_DECOMPILER_TIMEOUT_SECS, self.decompiler_timeout_seconds_option);
        self.commit_data_types_option = options.get_boolean(Self::OPTION_NAME_COMMIT_DATA_TYPES, self.commit_data_types_option);
        self.commit_void_return_option =
            options.get_boolean(Self::OPTION_NAME_COMMIT_VOID_RETURN, self.commit_void_return_option);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::services::analyzer::Analyzer;

    struct TestProgram;
    impl crate::framework::model::DomainObject for TestProgram {}
    impl Program for TestProgram {
        fn get_name(&self) -> String {
            "prog".to_string()
        }
        fn get_language_id(&self) -> String {
            "x86:LE:64:default".to_string()
        }
    }

    /// An `Options` that answers from a map, as `get_string`/`get_int`/`get_boolean` need.
    #[derive(Default)]
    struct MapOptions {
        strings: std::collections::HashMap<String, String>,
        ints: std::collections::HashMap<String, i32>,
        booleans: std::collections::HashMap<String, bool>,
        registered: Vec<String>,
    }

    impl Options for MapOptions {
        fn register_option(
            &mut self,
            option_name: &str,
            _default_value: Box<dyn std::any::Any>,
            _help: Option<Box<dyn crate::framework::seam_stubs::HelpLocation>>,
            _description: &str,
        ) {
            self.registered.push(option_name.to_string());
        }

        fn get_string(&self, option_name: &str, default_value: &str) -> String {
            self.strings.get(option_name).cloned().unwrap_or_else(|| default_value.to_string())
        }

        fn get_int(&self, option_name: &str, default_value: i32) -> i32 {
            self.ints.get(option_name).copied().unwrap_or(default_value)
        }

        fn get_boolean(&self, option_name: &str, default_value: bool) -> bool {
            self.booleans.get(option_name).copied().unwrap_or(default_value)
        }
    }

    #[test]
    fn identity_priority_and_one_time_support_are_javas() {
        let analyzer = DecompilerFunctionAnalyzer::new();
        assert_eq!(Analyzer::get_name(&analyzer), "Decompiler Parameter ID");
        assert_eq!(Analyzer::get_analysis_type(&analyzer), AnalyzerType::FunctionAnalyzer);
        assert!(Analyzer::supports_one_time_analysis(&analyzer));
        assert_eq!(
            Analyzer::get_priority(&analyzer).priority(),
            AnalysisPriority::data_type_propagation().after().after().priority()
        );
        // before the stack analyzer, which runs one step after it
        assert!(
            Analyzer::get_priority(&analyzer).priority()
                < AnalysisPriority::data_type_propagation().after().after().after().priority()
        );
    }

    #[test]
    fn it_is_on_by_default_only_for_a_small_pe() {
        let size = DecompilerFunctionAnalyzer::MEDIUM_SIZE_PROGRAM;
        assert!(DecompilerFunctionAnalyzer::default_enablement_for(size - 1, PE_NAME));
        assert!(!DecompilerFunctionAnalyzer::default_enablement_for(size, PE_NAME));
        assert!(!DecompilerFunctionAnalyzer::default_enablement_for(1, "Executable and Linking Format (ELF)"));
        assert!(!DecompilerFunctionAnalyzer::default_enablement_for(1, ""));
    }

    #[test]
    fn options_default_to_javas_and_are_read_back() {
        let mut analyzer = DecompilerFunctionAnalyzer::new();
        assert_eq!(analyzer.source_type_clear_level(), SourceType::Analysis);
        assert!(analyzer.commit_data_types());
        assert!(!analyzer.commit_void_return());
        assert_eq!(analyzer.decompiler_timeout_seconds(), 60);

        let mut options = MapOptions::default();
        options.strings.insert("Analysis Clear Level".into(), "USER_DEFINED".into());
        options.ints.insert("Analysis Decompiler Timeout (sec)".into(), 5);
        options.booleans.insert("Commit Data Types".into(), false);
        options.booleans.insert("Commit Void Return Values".into(), true);
        let program = TestProgram;
        AbstractAnalyzer::options_changed(&mut analyzer, &options, &program);
        assert_eq!(analyzer.source_type_clear_level(), SourceType::UserDefined);
        assert!(!analyzer.commit_data_types());
        assert!(analyzer.commit_void_return());
        assert_eq!(analyzer.decompiler_timeout_seconds(), 5);

        // an unknown level is the default one
        options.strings.insert("Analysis Clear Level".into(), "NOPE".into());
        AbstractAnalyzer::options_changed(&mut analyzer, &options, &program);
        assert_eq!(analyzer.source_type_clear_level(), SourceType::Analysis);
    }

    #[test]
    fn the_four_options_are_registered() {
        let analyzer = DecompilerFunctionAnalyzer::new();
        let mut options = MapOptions::default();
        let program = TestProgram;
        Analyzer::register_options(&analyzer, &mut options, &program);
        assert_eq!(
            options.registered,
            ["Analysis Clear Level", "Commit Data Types", "Commit Void Return Values", "Analysis Decompiler Timeout (sec)"]
        );
    }

    #[test]
    fn source_type_names_round_trip() {
        for source in [SourceType::Default, SourceType::Analysis, SourceType::AI, SourceType::Imported, SourceType::UserDefined] {
            assert_eq!(source_type_from_enum_name(source_type_enum_name(source)), Some(source));
        }
        assert_eq!(source_type_from_enum_name("analysis"), None);
    }
}
