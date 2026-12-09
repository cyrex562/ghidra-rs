//! Port of `ghidra.app.plugin.core.analysis.ApplyDataArchiveAnalyzer` ("Apply Data Archives"):
//! applies the function definitions of the known data type archives to the program's functions,
//! by name.
//!
//! The archives are chosen from the program's executable format and address size
//! ([`archive_list`](crate::app::plugin::core::datamgr::util::data_type_archive_utility::archive_list)):
//! an ELF program gets `generic_clib_64` or `generic_clib`, which gives `printf`, `exit`, `abort`
//! and the like their prototypes (and `_init` its `__stdcall`). Each archive's function
//! definitions are applied by an [`ApplyFunctionDataTypesCmd`] with the `IMPORTED` source, so a
//! signature an importer or a user set stays.
//!
//! # Rust shape
//!
//! Java opens each archive as a `DataTypeManager` through the `DataTypeManagerService`; here an
//! archive is a [`DataTypeArchiveReader`] over the `.gdt` file, and only its function
//! definitions are read, which is all the command takes from the managers. The built-in archive
//! choice list is the `.gdt` files of the Ghidra distribution the language data comes from.
//!
//! # Not ported
//!
//! * `[User-Project-Archive]` (an archive in the project): there is no project to ask.
//! * `SourceLanguageService.getDataArchives` (archives of the languages a program was compiled
//!   from, `Program.getSourceLanguageIDs`): no program here has source languages.
//! * The options' file chooser and project path editors: the user archive path is a plain
//!   string option.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::OnceLock;

use crate::app::cmd::function::apply_function_data_types_cmd::ApplyFunctionDataTypesCmd;
use crate::app::plugin::core::datamgr::util::data_type_archive_utility::{
    archive_list, find_archive_file, ghidra_archives,
};
use crate::app::plugin::processors::sleigh::sleigh_language_provider::ghidra_distribution;
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::importer::message_log::MessageLog;
use crate::framework::options::Options;
use crate::program::database::data::data_type_archive_reader::DataTypeArchiveReader;
use crate::program::model::address::{AddressSet, AddressSetView};
use crate::program::model::data::function_definition_value::FunctionDefinitionValue;
use crate::program::model::data::named_type_store::NamedTypeStore;
use crate::program::model::listing::Program;
use crate::program::model::symbol::SourceType;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// The analyzer. Port of `ApplyDataArchiveAnalyzer`.
pub struct ApplyDataArchiveAnalyzer {
    base: AbstractAnalyzerBase,
    create_bookmarks_enabled: bool,
    archive_chooser: String,
    user_gdt_file_archive: Option<PathBuf>,
    /// The built-in archives to choose from; `None` reads the distribution's, once (see
    /// [`ApplyDataArchiveAnalyzer::builtin_gdts`]).
    builtin_gdts: Option<BTreeMap<String, PathBuf>>,
}

impl ApplyDataArchiveAnalyzer {
    /// `NAME`.
    pub const NAME: &'static str = "Apply Data Archives";
    /// `DESCRIPTION`.
    pub const DESCRIPTION: &'static str = "Apply known data type archives based on program information.";

    /// `OPTION_NAME_CREATE_BOOKMARKS`.
    pub const OPTION_NAME_CREATE_BOOKMARKS: &'static str = "Create Analysis Bookmarks";
    /// `OPTION_DESCRIPTION_CREATE_BOOKMARKS`.
    pub const OPTION_DESCRIPTION_CREATE_BOOKMARKS: &'static str = "If checked, an analysis bookmark will be created at each symbol address where multiple function definitions were found and not applied.";
    /// `OPTION_NAME_ARCHIVE_CHOOSER`.
    pub const OPTION_NAME_ARCHIVE_CHOOSER: &'static str = "Archive Chooser";
    /// `OPTION_DESCRIPTION_ARCHIVE_CHOOSER`.
    pub const OPTION_DESCRIPTION_ARCHIVE_CHOOSER: &'static str = "Specifies the data type archive to apply";
    /// `OPTION_NAME_GDT_FILEPATH`.
    pub const OPTION_NAME_GDT_FILEPATH: &'static str = "GDT User File Archive Path";
    /// `OPTION_DESCRIPTION_GDT_FILEPATH`.
    pub const OPTION_DESCRIPTION_GDT_FILEPATH: &'static str = "Path to a user-supplied data type archive .gdt file, only valid when 'Archive Chooser' is '[User-File-Archive]'";

    /// `CHOOSER_AUTO_DETECT`.
    pub const CHOOSER_AUTO_DETECT: &'static str = "[Auto-Detect]";
    /// `CHOOSER_USER_FILE_ARCHIVE`.
    pub const CHOOSER_USER_FILE_ARCHIVE: &'static str = "[User-File-Archive]";
    /// `CHOOSER_USER_PROJECT_ARCHIVE`.
    pub const CHOOSER_USER_PROJECT_ARCHIVE: &'static str = "[User-Project-Archive]";

    /// `ApplyDataArchiveAnalyzer()`: a byte analyzer that runs after function ID analysis, on by
    /// default, over the built-in archives of the Ghidra distribution (none if there is none).
    pub fn new() -> Self {
        Self::build(None)
    }

    /// As [`ApplyDataArchiveAnalyzer::new`], over the given built-in archives (by file name).
    pub fn with_builtin_archives(builtin_gdts: BTreeMap<String, PathBuf>) -> Self {
        Self::build(Some(builtin_gdts))
    }

    /// `getBuiltInGdts`: the built-in archives by file name. The distribution's are found the
    /// first time they are needed (a scan of its module data directories), and kept.
    fn builtin_gdts(&self) -> &BTreeMap<String, PathBuf> {
        static DISTRIBUTION_GDTS: OnceLock<BTreeMap<String, PathBuf>> = OnceLock::new();
        match &self.builtin_gdts {
            Some(gdts) => gdts,
            None => DISTRIBUTION_GDTS
                .get_or_init(|| ghidra_distribution().map(|dist| ghidra_archives(&dist)).unwrap_or_default()),
        }
    }

    fn build(builtin_gdts: Option<BTreeMap<String, PathBuf>>) -> Self {
        let mut base = AbstractAnalyzerBase::new(Self::NAME, Self::DESCRIPTION, AnalyzerType::ByteAnalyzer);
        base.set_priority(AnalysisPriority::function_id_analysis().after());
        base.set_default_enablement(true);
        ApplyDataArchiveAnalyzer {
            base,
            create_bookmarks_enabled: true,
            archive_chooser: Self::CHOOSER_AUTO_DETECT.to_string(),
            user_gdt_file_archive: None,
            builtin_gdts,
        }
    }

    /// `getDataTypeArchives`: the function definitions of the archives to apply, one list each.
    fn get_data_type_archives(
        &self,
        program: &dyn Program,
        log: &mut MessageLog,
    ) -> Vec<(Vec<FunctionDefinitionValue>, NamedTypeStore)> {
        let files: Vec<(String, PathBuf)> = match self.archive_chooser.as_str() {
            Self::CHOOSER_AUTO_DETECT => self.auto_archive_files(program, log),
            Self::CHOOSER_USER_FILE_ARCHIVE => match &self.user_gdt_file_archive {
                None => Vec::new(),
                Some(path) if !path.is_file() => {
                    log.append_msg(&format!("Missing archive: {}", path.display()));
                    Vec::new()
                }
                Some(path) => vec![(path.display().to_string(), path.clone())],
            },
            Self::CHOOSER_USER_PROJECT_ARCHIVE => Vec::new(),
            builtin => match self.builtin_gdts().get(builtin) {
                Some(path) => vec![(builtin.to_string(), path.clone())],
                None => {
                    log.append_msg(&format!("Unknown built-in archive: {builtin}"));
                    Vec::new()
                }
            },
        };

        let mut archives = Vec::new();
        for (name, path) in files {
            let read = DataTypeArchiveReader::open(&path).and_then(|reader| {
                let definitions = reader.function_definitions()?;
                let named_types = reader.named_types_of(&definitions)?;
                Ok((definitions, named_types))
            });
            match read {
                Ok(archive) => archives.push(archive),
                Err(error) => {
                    log.append_msg_from(
                        Some("Apply Data Archives"),
                        &format!("Unexpected Error opening archive {name}: {error}"),
                    );
                }
            }
        }
        archives
    }

    /// `getAutoDTMs`: the archives named for the program's format that the distribution holds.
    fn auto_archive_files(&self, program: &dyn Program, log: &mut MessageLog) -> Vec<(String, PathBuf)> {
        let mut files = Vec::new();
        for archive_name in archive_list(program) {
            match find_archive_file(self.builtin_gdts(), &archive_name) {
                Some(path) => files.push((archive_name, path)),
                None => {
                    log.append_msg_from(
                        Some("Apply Data Archives"),
                        &format!("Failed to locate data type archive: {archive_name}"),
                    );
                }
            }
        }
        files
    }
}

impl Default for ApplyDataArchiveAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for ApplyDataArchiveAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        &mut self.base
    }

    /// Not for a Go program (whose function names are not C library names).
    fn get_default_enablement(&self, program: &dyn Program) -> bool {
        if crate::format::golang::rtti::go_rtti_mapper::is_golang_program(program) {
            return false;
        }
        self.base.default_enablement()
    }

    fn added(
        &mut self,
        program: &mut dyn Program,
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        let archives = self.get_data_type_archives(&*program, log);
        let Some(db) = program.as_program_db() else { return Ok(false) };
        if !archives.is_empty() {
            monitor.set_message("Applying Function Signatures...");
            // the source type is not exactly right here: the signatures are not imported, but
            // there is no other source of this standing (as Java's comment says)
            let mut definitions: Vec<FunctionDefinitionValue> = Vec::new();
            let mut named_types = NamedTypeStore::new();
            for (archive_definitions, archive_types) in archives {
                definitions.extend(archive_definitions);
                // the first archive to define a name keeps it (the archives are applied in order)
                for (category, name, body) in archive_types.iter() {
                    named_types.insert_if_absent(category, name, body.clone());
                }
            }
            ApplyFunctionDataTypesCmd::new(
                definitions,
                Some(AddressSet::from_set(set)),
                SourceType::Imported,
                false,
                self.create_bookmarks_enabled,
            )
            .with_named_types(named_types)
            .apply(db, monitor);
        }
        Ok(true)
    }

    fn register_options(&self, options: &mut dyn Options, _program: &dyn Program) {
        options.register_option(
            Self::OPTION_NAME_CREATE_BOOKMARKS,
            Box::new(self.create_bookmarks_enabled),
            None,
            Self::OPTION_DESCRIPTION_CREATE_BOOKMARKS,
        );
        options.register_option(
            Self::OPTION_NAME_ARCHIVE_CHOOSER,
            Box::new(Self::CHOOSER_AUTO_DETECT.to_string()),
            None,
            Self::OPTION_DESCRIPTION_ARCHIVE_CHOOSER,
        );
        options.register_option(
            Self::OPTION_NAME_GDT_FILEPATH,
            Box::new(String::new()),
            None,
            Self::OPTION_DESCRIPTION_GDT_FILEPATH,
        );
    }

    fn options_changed(&mut self, options: &dyn Options, _program: &dyn Program) {
        self.create_bookmarks_enabled =
            options.get_boolean(Self::OPTION_NAME_CREATE_BOOKMARKS, self.create_bookmarks_enabled);
        self.archive_chooser = options.get_string(Self::OPTION_NAME_ARCHIVE_CHOOSER, &self.archive_chooser);
        let path = options.get_string(Self::OPTION_NAME_GDT_FILEPATH, "");
        self.user_gdt_file_archive = (!path.is_empty()).then(|| PathBuf::from(path));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::services::analyzer::Analyzer;

    #[test]
    fn the_analyzer_is_a_default_on_byte_analyzer_after_function_id_analysis() {
        let analyzer = ApplyDataArchiveAnalyzer::with_builtin_archives(BTreeMap::new());
        assert_eq!(Analyzer::get_name(&analyzer), "Apply Data Archives");
        assert_eq!(Analyzer::get_analysis_type(&analyzer), AnalyzerType::ByteAnalyzer);
        assert!(analyzer.base().default_enablement());
        assert_eq!(
            Analyzer::get_priority(&analyzer).priority(),
            AnalysisPriority::function_id_analysis().after().priority()
        );
        assert!(Analyzer::get_priority(&analyzer).priority() > AnalysisPriority::function_id_analysis().priority());
    }
}
