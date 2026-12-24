//! Port of `ghidra.feature.fid.db.FidFilter`.

use std::cmp::Ordering;
use std::collections::{BTreeMap, HashSet};

use crate::app::util::sourcelanguage::source_language_id::{SourceLanguageId, SourceLanguageIdValue};
use crate::feature::fid::db::fid_db::FidDB;
use crate::feature::fid::db::fid_program_id::FidProgramID;
use crate::feature::fid::db::library_record::LibraryRecord;
use crate::program::model::lang::compiler_spec_id::CompilerSpecID;
use crate::program::model::lang::language_id::LanguageID;
use crate::program::model::listing::Program;

/// A language id, ordered so that a target language "matches" the architecture of a library:
/// processor family, endianness and size must match (everything before the last `:`), but the
/// variant may differ. Two ids that compare equal are the same key of the filter's map, as with
/// Java's `ProcessorSizeComparator`.
#[derive(Debug, Clone)]
struct ProcessorSizeKey(LanguageID);

impl ProcessorSizeKey {
    /// The id up to its last `:`, if it has one.
    fn front(&self) -> Option<&str> {
        let id = self.0.get_id_as_string();
        id.rfind(':').map(|position| &id[..position])
    }
}

impl PartialEq for ProcessorSizeKey {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for ProcessorSizeKey {}

impl PartialOrd for ProcessorSizeKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ProcessorSizeKey {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self.front(), other.front()) {
            (Some(a), Some(b)) => a.cmp(b),
            (Some(_), None) => Ordering::Greater,
            (None, Some(_)) => Ordering::Less,
            (None, None) => self.0.get_id_as_string().cmp(other.0.get_id_as_string()),
        }
    }
}

/// The compiler specs named by a comma or space separated list. A missing list, like an empty
/// one, is the empty set, which stands for all compiler specs.
fn build_compiler_spec_id_set(raw: Option<&str>) -> HashSet<CompilerSpecID> {
    raw.map(|raw| {
        raw.split([' ', ','])
            .filter(|id| !id.is_empty())
            .map(|id| CompilerSpecID::new(Some(id)))
            .collect()
    })
    .unwrap_or_default()
}

/// The source languages named by a comma or space separated list; `None` for a missing or empty
/// list, which stands for all source languages. Names that are not valid source language ids are
/// left out (Java's constructor throws on them).
fn build_source_language_id_set(raw: Option<&str>) -> Option<HashSet<SourceLanguageIdValue>> {
    let set: HashSet<SourceLanguageIdValue> = raw?
        .split([' ', ','])
        .filter(|id| !id.is_empty())
        .filter_map(|id| SourceLanguageIdValue::new(id).ok())
        .collect();
    (!set.is_empty()).then_some(set)
}

/// A filter on the programs that may be ingested into or queried against a single FID database
/// file: the languages (each with the compiler specs it allows, none meaning all) and the source
/// languages (none meaning all) of its libraries.
///
/// Port of `ghidra.feature.fid.db.FidFilter`.
#[derive(Debug, Clone)]
pub struct FidFilter {
    languages: BTreeMap<ProcessorSizeKey, HashSet<CompilerSpecID>>,
    sources: Option<HashSet<SourceLanguageIdValue>>,
}

impl Default for FidFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl FidFilter {
    /// A filter that matches no programs.
    pub fn new() -> Self {
        Self { languages: BTreeMap::new(), sources: None }
    }

    /// The filter that matches the programs described by the libraries of `fid_db`.
    pub fn for_database(fid_db: &FidDB) -> Self {
        Self::for_libraries(&fid_db.get_all_libraries())
    }

    /// The filter that matches the programs described by `libraries`.
    pub fn for_libraries(libraries: &[LibraryRecord]) -> Self {
        let mut filter = Self { languages: BTreeMap::new(), sources: Some(HashSet::new()) };
        for library in libraries {
            filter.add_library(library);
        }
        filter
    }

    /// A filter from id strings: `compiler_specs` is a comma separated list of compiler specs
    /// (`None` for all) and `source_languages` a comma separated list of source languages
    /// (`None` for all).
    ///
    /// # Errors
    /// If `language_id` is empty.
    pub fn from_ids(
        language_id: &str,
        compiler_specs: Option<&str>,
        source_languages: Option<&str>,
    ) -> Result<Self, &'static str> {
        let language = LanguageID::new(language_id)?;
        let mut languages = BTreeMap::new();
        languages.insert(ProcessorSizeKey(language), build_compiler_spec_id_set(compiler_specs));
        Ok(Self { languages, sources: build_source_language_id_set(source_languages) })
    }

    /// Adds the program properties used to create `record` to this filter.
    fn add_library(&mut self, record: &LibraryRecord) {
        let source_set = build_source_language_id_set(record.get_ghidra_source_language_id());
        if let Some(sources) = &mut self.sources {
            match source_set {
                Some(source_set) => sources.extend(source_set),
                None => self.sources = None, // all source languages are supported
            }
        }
        let key = ProcessorSizeKey(record.get_ghidra_language_id());
        let compiler_set = build_compiler_spec_id_set(record.get_ghidra_compiler_spec_id());
        match self.languages.get_mut(&key) {
            // an empty set means all compiler specs are allowed, and stays that way
            Some(existing) => {
                if !existing.is_empty() {
                    existing.extend(compiler_set);
                }
            }
            None => {
                self.languages.insert(key, compiler_set);
            }
        }
    }

    /// Tests whether a program with the given properties passes this filter.
    pub fn test(&self, program_id: &FidProgramID) -> bool {
        let Some(language) = &program_id.language else {
            return true; // matches everything
        };
        if let (Some(sources), Some(program_sources)) = (&self.sources, &program_id.sources) {
            // there must be at least one match
            if !program_sources.iter().any(|id| sources.contains(id)) {
                return false;
            }
        }
        let Some(specs) = self.languages.get(&ProcessorSizeKey(language.clone())) else {
            return false;
        };
        if specs.is_empty() {
            return true; // an empty set means all compiler specs are supported
        }
        match &program_id.compiler {
            None => true, // apply this file even if the compiler spec doesn't match
            Some(compiler) => specs.contains(compiler),
        }
    }

    /// Tests whether `program` passes this filter.
    pub fn test_program(&self, program: &dyn Program) -> bool {
        self.test(&FidProgramID::from_program(program, false))
    }

    /// The language this filter is on, if it is on just one.
    pub fn get_language_id(&self) -> Option<LanguageID> {
        if self.languages.len() != 1 {
            return None;
        }
        self.languages.keys().next().map(|key| key.0.clone())
    }

    /// The comma separated, sorted names of the compiler specs that pass for `language`; empty
    /// if the language passes with all compiler specs or does not pass.
    pub fn get_compiler_spec_string(&self, language: &LanguageID) -> String {
        let Some(specs) = self.languages.get(&ProcessorSizeKey(language.clone())) else {
            return String::new();
        };
        let mut names: Vec<&str> = specs.iter().map(CompilerSpecID::get_id_as_string).collect();
        names.sort_unstable();
        names.join(",")
    }

    /// The compiler specs that pass for `language` (empty for all), or `None` if the language
    /// does not pass this filter.
    pub fn get_compiler_specs(&self, language: &LanguageID) -> Option<&HashSet<CompilerSpecID>> {
        self.languages.get(&ProcessorSizeKey(language.clone()))
    }

    /// The comma separated, sorted names of the source languages of this filter; empty if it
    /// allows all of them.
    pub fn get_source_language_string(&self) -> String {
        let Some(sources) = &self.sources else {
            return String::new();
        };
        let mut names: Vec<&str> = sources.iter().map(|id| id.get_id_as_string()).collect();
        names.sort_unstable();
        names.join(",")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(language: &str, compiler: Option<&str>, sources: Option<&[&str]>) -> FidProgramID {
        FidProgramID::new(
            LanguageID::new(language).unwrap(),
            compiler.map(|c| CompilerSpecID::new(Some(c))),
            sources.map(|s| s.iter().map(|s| SourceLanguageIdValue::new(*s).unwrap()).collect()),
        )
    }

    #[test]
    fn an_empty_filter_matches_only_the_match_everything_program() {
        let filter = FidFilter::new();
        assert!(filter.test(&FidProgramID::matching_all()));
        assert!(!filter.test(&id("x86:LE:64:default", None, None)));
        assert_eq!(filter.get_language_id(), None);
    }

    #[test]
    fn the_language_variant_is_ignored_but_processor_endian_and_size_must_match() {
        let filter = FidFilter::from_ids("x86:LE:64:default", Some("windows"), None).unwrap();
        assert!(filter.test(&id("x86:LE:64:default", Some("windows"), None)));
        assert!(filter.test(&id("x86:LE:64:compat32", Some("windows"), None)));
        assert!(!filter.test(&id("x86:LE:32:default", Some("windows"), None)));
        assert!(!filter.test(&id("x86:BE:64:default", Some("windows"), None)));
        assert!(!filter.test(&id("ARM:LE:64:v8", Some("windows"), None)));
    }

    #[test]
    fn compiler_spec_must_be_listed_unless_the_program_has_none_or_the_filter_lists_none() {
        let restricted = FidFilter::from_ids("x86:LE:64:default", Some("windows, gcc"), None).unwrap();
        assert!(restricted.test(&id("x86:LE:64:default", Some("gcc"), None)));
        assert!(!restricted.test(&id("x86:LE:64:default", Some("clang"), None)));
        assert!(restricted.test(&id("x86:LE:64:default", None, None)));
        let all = FidFilter::from_ids("x86:LE:64:default", None, None).unwrap();
        assert!(all.test(&id("x86:LE:64:default", Some("clang"), None)));
        let blank = FidFilter::from_ids("x86:LE:64:default", Some(" , "), None).unwrap();
        assert!(blank.test(&id("x86:LE:64:default", Some("clang"), None)));
    }

    #[test]
    fn source_languages_need_one_match_when_both_sides_list_some() {
        let filter = FidFilter::from_ids("x86:LE:64:default", None, Some("objc,swift")).unwrap();
        assert!(filter.test(&id("x86:LE:64:default", None, Some(&["swift", "other"]))));
        assert!(!filter.test(&id("x86:LE:64:default", None, Some(&["rust"]))));
        // a program that lists none, or a filter that lists none, does not restrict
        assert!(filter.test(&id("x86:LE:64:default", None, None)));
        let unrestricted = FidFilter::from_ids("x86:LE:64:default", None, None).unwrap();
        assert!(unrestricted.test(&id("x86:LE:64:default", None, Some(&["rust"]))));
    }

    #[test]
    fn the_strings_describing_a_filter_are_sorted() {
        let filter = FidFilter::from_ids("x86:LE:64:default", Some("windows gcc"), Some("swift,objc")).unwrap();
        let language = LanguageID::new("x86:LE:64:default").unwrap();
        assert_eq!(filter.get_compiler_spec_string(&language), "gcc,windows");
        assert_eq!(filter.get_source_language_string(), "objc,swift");
        assert_eq!(filter.get_language_id(), Some(language.clone()));
        assert_eq!(filter.get_compiler_specs(&language).unwrap().len(), 2);
        let other = LanguageID::new("ARM:LE:32:v8").unwrap();
        assert_eq!(filter.get_compiler_spec_string(&other), "");
        assert!(filter.get_compiler_specs(&other).is_none());
        let all = FidFilter::from_ids("x86:LE:64:default", None, None).unwrap();
        assert_eq!(all.get_compiler_spec_string(&language), "");
        assert_eq!(all.get_source_language_string(), "");
    }

    #[test]
    fn an_empty_language_id_is_rejected() {
        assert!(FidFilter::from_ids("", None, None).is_err());
    }

    fn library(language: &str, metadata: Option<&str>) -> LibraryRecord {
        use crate::framework::db::field::{Field, FieldType};
        use crate::framework::db::record::DBRecord;
        use crate::framework::db::schema::Schema;
        let schema = std::sync::Arc::new(Schema::new(
            6,
            FieldType::Long,
            "Library ID".to_string(),
            vec![
                FieldType::String,
                FieldType::String,
                FieldType::String,
                FieldType::String,
                FieldType::String,
                FieldType::Int,
                FieldType::Int,
                FieldType::String,
            ],
            ["a", "b", "c", "d", "e", "f", "g", "h"].iter().map(|s| s.to_string()).collect(),
            vec![],
        ));
        let mut record = DBRecord::new(schema, Field::Long(Some(1)));
        record.set_string(4, Some(language.to_string()));
        record.set_string(7, metadata.map(str::to_string));
        LibraryRecord::new(record)
    }

    #[test]
    fn libraries_of_one_language_merge_their_compiler_specs() {
        let mut filter = FidFilter { languages: BTreeMap::new(), sources: Some(HashSet::new()) };
        filter.add_library(&library("x86:LE:64:default", Some("windows:")));
        filter.add_library(&library("x86:LE:64:default", Some("gcc:")));
        filter.add_library(&library("ARM:LE:32:v8", Some(":")));
        let x86 = LanguageID::new("x86:LE:64:default").unwrap();
        assert_eq!(filter.get_compiler_spec_string(&x86), "gcc,windows");
        assert!(filter.test(&id("ARM:LE:32:v8", Some("anything"), None)));
        assert!(filter.test(&id("x86:LE:64:default", Some("gcc"), None)));
        assert!(!filter.test(&id("x86:LE:64:default", Some("clang"), None)));
        // a library listing no source languages allows all of them
        assert_eq!(filter.sources, None);
        assert!(filter.test(&id("x86:LE:64:default", Some("gcc"), Some(&["rust"]))));
    }

    #[test]
    fn a_filter_of_no_libraries_has_an_empty_source_set_that_no_listed_source_matches() {
        let mut filter = FidFilter::from_ids("x86:LE:64:default", None, None).unwrap();
        filter.sources = Some(HashSet::new());
        assert!(!filter.test(&id("x86:LE:64:default", None, Some(&["rust"]))));
        assert!(filter.test(&id("x86:LE:64:default", None, None)));
    }

    #[test]
    fn a_library_allowing_all_compiler_specs_first_keeps_all_allowed() {
        let mut filter = FidFilter { languages: BTreeMap::new(), sources: Some(HashSet::new()) };
        filter.add_library(&library("x86:LE:64:default", Some(":")));
        filter.add_library(&library("x86:LE:64:default", Some("gcc:")));
        assert!(filter.test(&id("x86:LE:64:default", Some("clang"), None)));
    }

    #[test]
    fn a_library_without_source_languages_drops_the_source_restriction() {
        let mut filter = FidFilter { languages: BTreeMap::new(), sources: Some(HashSet::new()) };
        filter.add_library(&library("x86:LE:64:default", Some("windows:objc")));
        assert_eq!(filter.get_source_language_string(), "objc");
        filter.add_library(&library("x86:LE:64:default", Some("windows:")));
        assert_eq!(filter.sources, None);
        assert!(filter.test(&id("x86:LE:64:default", Some("windows"), Some(&["rust"]))));
    }
}
