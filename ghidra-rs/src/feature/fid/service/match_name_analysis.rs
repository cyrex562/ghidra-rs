//! Port of `ghidra.feature.fid.service.MatchNameAnalysis`.

use std::collections::{BTreeMap, BTreeSet};

use crate::feature::fid::service::fid_match::FidMatch;
use crate::feature::fid::service::fid_match_score::FidMatchScore;
use crate::feature::fid::service::name_versions::NameVersions;
use crate::program::model::listing::Program;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// Analysis of the names (and libraries) of the matches one function has: how many different
/// names they come to once underscores and demangling are discounted, and which library
/// descriptors they come from.
///
/// Port of `ghidra.feature.fid.service.MatchNameAnalysis`. Java's `TreeSet`/`TreeMap` are
/// `BTreeSet`/`BTreeMap`; a set Java holds as `null` is `None`.
#[derive(Debug, Default)]
pub struct MatchNameAnalysis {
    final_name_list: Vec<String>,
    version_map: BTreeMap<String, NameVersions>,
    raw_names: BTreeSet<String>,
    similar_base_names: BTreeSet<String>,
    demangled_name_no_template: Option<BTreeSet<String>>,
    exact_demangled_base_names: Option<BTreeSet<String>>,
    libraries: BTreeSet<String>,
    overall_score: f32,
}

impl MatchNameAnalysis {
    /// A new analysis, with no matches analyzed.
    pub fn new() -> Self {
        Self::default()
    }

    /// The number of deduped symbol names.
    pub fn num_names(&self) -> usize {
        self.final_name_list.len()
    }

    /// The deduped list of raw names (similar names are not collapsed), in order.
    pub fn raw_names(&self) -> impl Iterator<Item = &str> {
        self.raw_names.iter().map(String::as_str)
    }

    /// Whether `name` is in the list of matches.
    pub fn contains_raw_name(&self, name: &str) -> bool {
        self.raw_names.contains(name)
    }

    /// The final list of deduped symbol names, in order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.final_name_list.iter().map(String::as_str)
    }

    /// The number of the deduped matching libraries.
    pub fn num_libraries(&self) -> usize {
        self.libraries.len()
    }

    /// The deduped list of matching libraries, in order.
    pub fn libraries(&self) -> impl Iterator<Item = &str> {
        self.libraries.iter().map(String::as_str)
    }

    /// All the given versions of the given raw name.
    pub fn get_versions(&self, raw: &str) -> Option<&NameVersions> {
        self.version_map.get(raw)
    }

    /// Runs through all deduping strategies and returns the number of unique symbols given by the
    /// best strategy.
    pub fn get_most_optimistic_count(&self) -> usize {
        let mut count = self.raw_names.len();
        count = count.min(self.similar_base_names.len());
        if let Some(names) = &self.demangled_name_no_template {
            count = count.min(names.len());
        }
        if let Some(names) = &self.exact_demangled_base_names {
            count = count.min(names.len());
        }
        count
    }

    /// Runs through all deduping strategies and, if one results in a single label, returns that
    /// label; otherwise `None`.
    pub fn get_most_optimistic_name(&self) -> Option<&str> {
        if self.raw_names.len() == 1 {
            return self.raw_names.first().map(String::as_str);
        }
        if self.similar_base_names.len() == 1 {
            return self.similar_base_names.first().map(String::as_str);
        }
        if let Some(names) = self.demangled_name_no_template.as_ref().filter(|names| names.len() == 1) {
            return names.first().map(String::as_str);
        }
        if let Some(names) = self.exact_demangled_base_names.as_ref().filter(|names| names.len() == 1) {
            return names.first().map(String::as_str);
        }
        None
    }

    /// The overall score of the best match.
    pub fn get_overall_score(&self) -> f32 {
        self.overall_score
    }

    /// Analyzes a list of FID matches from a single address, deciding on the final list of symbols
    /// that will be associated with the address by deduping and omitting similar names. The final
    /// list is [`names`](Self::names). Demangling and template stripping can produce an even
    /// shorter list than that, which [`get_most_optimistic_name`](Self::get_most_optimistic_name)
    /// offers.
    ///
    /// # Errors
    /// [`CancelledException`] if the user cancels the task.
    pub fn analyze_names(
        &mut self,
        matches: &[Box<dyn FidMatch>],
        program: &dyn Program,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        self.version_map = BTreeMap::new();
        self.raw_names = BTreeSet::new();
        self.similar_base_names = BTreeSet::new();
        self.demangled_name_no_template = Some(BTreeSet::new());
        self.exact_demangled_base_names = Some(BTreeSet::new());

        for fid_match in matches {
            monitor.check_cancelled()?;
            let function = fid_match.get_function_record();
            let name_versions = NameVersions::generate(&function.get_name(), program);
            self.add_versions(name_versions);
        }
        self.finish(matches.first().map(|m| m.get_overall_score()));
        Ok(())
    }

    /// The body of the loop of [`analyze_names`](Self::analyze_names): files one name's versions.
    pub(crate) fn add_versions(&mut self, name_versions: NameVersions) {
        // Put exact base names in a set
        let Some(raw_name) = name_versions.raw_name.clone() else { return };
        self.raw_names.insert(raw_name.clone()); // Dedup the raw names
        if let Some(similar) = &name_versions.similar_name {
            self.similar_base_names.insert(similar.clone()); // Dedup names with underscores removed
        }
        let stripped = name_versions.demangled_no_template.clone();
        match (stripped, self.demangled_name_no_template.as_mut()) {
            (Some(name), Some(names)) => {
                names.insert(name);
            }
            _ => self.demangled_name_no_template = None, // Get rid of container if we can't strip everything
        }
        let base = name_versions.demangled_base_name.clone();
        match (base, self.exact_demangled_base_names.as_mut()) {
            (Some(name), Some(names)) => {
                names.insert(name); // Dedup demangled base name
            }
            _ => self.exact_demangled_base_names = None, // Get rid of container if we can't demangle everything
        }
        self.version_map.insert(raw_name, name_versions);
    }

    /// The end of [`analyze_names`](Self::analyze_names): chooses the final list.
    pub(crate) fn finish(&mut self, first_overall_score: Option<f32>) {
        self.final_name_list = self.raw_names.iter().cloned().collect();
        if let Some(single_name) = self.find_common_base_name() {
            self.final_name_list = vec![single_name];
        } else if self.raw_names.len() > self.similar_base_names.len() {
            // if names are the same except for underscores use the similar name list to remove
            // dupes
            self.final_name_list = self.similar_base_names.iter().cloned().collect();
        }
        if let Some(score) = first_overall_score {
            self.overall_score = score;
        }
    }

    /// Collects strings describing the library descriptor of a set of FID matches. Dedups the
    /// list trying to get the size down below `library_limit`, stripping version and variant, then
    /// version, information from the library string if necessary.
    ///
    /// # Errors
    /// [`CancelledException`] if the user cancels the task.
    pub fn analyze_libraries(
        &mut self,
        matches: &[Box<dyn FidMatch>],
        library_limit: usize,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        self.libraries = BTreeSet::new();

        for fid_match in matches {
            // Put libraries in a set
            self.libraries.insert(fid_match.get_library_record().to_string());
            if self.libraries.len() >= library_limit {
                break;
            }
        }
        if self.libraries.len() >= library_limit {
            // Too many libraries to directly display. Try getting rid of the variant field, to
            // see if we can reduce the count
            self.libraries.clear();
            for fid_match in matches {
                monitor.check_cancelled()?;
                let library = fid_match.get_library_record();
                self.libraries
                    .insert(format!("{} {}", library.get_library_family_name(), library.get_library_version()));
                if self.libraries.len() >= library_limit {
                    break; // Don't bother trying to add any more, there are too many
                }
            }
        }
        if self.libraries.len() >= library_limit {
            // Still too many libraries. Try just listing the library family
            self.libraries.clear();
            for fid_match in matches {
                monitor.check_cancelled()?;
                self.libraries.insert(fid_match.get_library_record().get_library_family_name().to_string());
            }
        }
        Ok(())
    }

    /// Makes a final decision, based on the deduping strategies, whether a single matching name
    /// describes all matches.
    fn find_common_base_name(&self) -> Option<String> {
        if self.raw_names.len() == 1 || self.similar_base_names.len() == 1 {
            return self.raw_names.first().cloned();
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feature::fid::db::fid_db::test_support::empty_fid_db;
    use crate::feature::fid::db::fid_db::FidDB;
    use crate::feature::fid::db::function_record::FunctionRecord;
    use crate::feature::fid::db::library_record::LibraryRecord;
    use crate::feature::fid::hash::FidHashQuadImpl;
    use crate::feature::fid::plugin::hash_lookup_list_mode::HashLookupListMode;
    use crate::feature::fid::service::fid_match_impl::FidMatchImpl;
    use crate::feature::fid::service::hash_match::HashMatch;
    use crate::framework::model::DomainObject;
    use crate::program::model::address::{Address, AddressSpace, AddressSpaceType};
    use crate::program::model::lang::language_id::LanguageID;
    use crate::util::task::DummyMonitor;
    use std::sync::Arc;

    struct PeProgram;
    impl DomainObject for PeProgram {}
    impl Program for PeProgram {
        fn get_name(&self) -> String {
            "pe".to_string()
        }
        fn get_language_id(&self) -> String {
            "x86:LE:32:default".to_string()
        }
        fn get_executable_format(&self) -> String {
            "Portable Executable (PE)".to_string()
        }
    }

    fn fid_db() -> Arc<FidDB> {
        empty_fid_db(true)
    }

    fn library(db: &FidDB, family: &str, version: &str, variant: &str) -> LibraryRecord {
        db.create_new_library(family, version, variant, "12.2", &LanguageID::new("x86:LE:32:default").unwrap(), 1, 0, "", "")
            .expect("a library")
    }

    fn function(db: &FidDB, library: &LibraryRecord, name: &str, entry: i64) -> Arc<FunctionRecord> {
        db.create_new_function(library, &FidHashQuadImpl::new(20, 1, 0, 2), name, entry, "/lib.obj", false)
            .expect("a function")
    }

    fn fid_match(library: LibraryRecord, function: Arc<FunctionRecord>, score: f32) -> Box<dyn FidMatch> {
        let entry = Address::new(AddressSpace::new("ram", 32, 1, AddressSpaceType::Ram, 0), 0x1000);
        Box::new(FidMatchImpl::new(
            library,
            entry,
            Box::new(HashMatch::new(function, score, HashLookupListMode::Full, 0.0, 0.0)),
        ))
    }

    fn analyze(names: &[(&str, &str, f32)]) -> MatchNameAnalysis {
        let db = fid_db();
        let lib = library(&db, "vs2019", "x86", "release");
        let matches: Vec<Box<dyn FidMatch>> = names
            .iter()
            .enumerate()
            .map(|(i, (name, _, score))| fid_match(lib.clone(), function(&db, &lib, name, i as i64), *score))
            .collect();
        let mut analysis = MatchNameAnalysis::new();
        analysis.analyze_names(&matches, &PeProgram, &DummyMonitor).unwrap();
        analysis
    }

    #[test]
    fn one_name_is_the_single_final_name() {
        let analysis = analyze(&[("snprintf", "", 30.0)]);
        assert_eq!(analysis.num_names(), 1);
        assert_eq!(analysis.names().collect::<Vec<_>>(), ["snprintf"]);
        assert_eq!(analysis.get_most_optimistic_count(), 1);
        assert_eq!(analysis.get_most_optimistic_name(), Some("snprintf"));
        assert_eq!(analysis.get_overall_score(), 30.0);
        assert!(analysis.contains_raw_name("snprintf"));
        assert_eq!(analysis.get_versions("snprintf").unwrap().similar_name.as_deref(), Some("snprintf"));
    }

    #[test]
    fn names_that_differ_only_in_leading_underscores_collapse_to_the_first_raw_name() {
        // raw names sort "_snprintf" before "snprintf"; the common base name is the first of them
        let analysis = analyze(&[("snprintf", "", 30.0), ("_snprintf", "", 29.0), ("__snprintf", "", 28.0)]);
        assert_eq!(analysis.raw_names().collect::<Vec<_>>(), ["__snprintf", "_snprintf", "snprintf"]);
        assert_eq!(analysis.names().collect::<Vec<_>>(), ["__snprintf"]);
        assert_eq!(analysis.num_names(), 1);
        assert_eq!(analysis.get_most_optimistic_count(), 1);
        assert_eq!(analysis.get_most_optimistic_name(), Some("snprintf"), "the similar name");
        assert_eq!(analysis.get_overall_score(), 30.0, "the score of the first match");
    }

    #[test]
    fn different_names_stay_different() {
        let analysis = analyze(&[("_vfprintf_l", "", 40.0), ("fprintf", "", 39.0)]);
        assert_eq!(analysis.num_names(), 2);
        assert_eq!(analysis.names().collect::<Vec<_>>(), ["_vfprintf_l", "fprintf"]);
        assert_eq!(analysis.get_most_optimistic_count(), 2);
        assert_eq!(analysis.get_most_optimistic_name(), None);
    }

    #[test]
    fn some_names_that_differ_in_underscores_and_some_that_do_not_use_the_similar_names() {
        // raw: _a, a, b -> 3; similar: a, b -> 2; no common base name, so the similar names are final
        let analysis = analyze(&[("_a", "", 10.0), ("a", "", 10.0), ("b", "", 10.0)]);
        assert_eq!(analysis.num_names(), 2);
        assert_eq!(analysis.names().collect::<Vec<_>>(), ["a", "b"]);
        assert_eq!(analysis.get_most_optimistic_count(), 2);
    }

    #[test]
    fn a_name_the_demanglers_cannot_demangle_removes_the_demangled_strategies() {
        let analysis = analyze(&[("?foo@A@@QAEXXZ", "", 10.0), ("plain", "", 10.0)]);
        assert!(analysis.demangled_name_no_template.is_none());
        assert!(analysis.exact_demangled_base_names.is_none());
        assert_eq!(analysis.get_most_optimistic_count(), 2);
    }

    #[test]
    fn mangled_names_that_demangle_to_one_base_name_make_the_most_optimistic_name() {
        // two different overloads of one method: two raw and similar names, one demangled base name
        let analysis = analyze(&[("?foo@A@@QAEXH@Z", "", 10.0), ("?foo@A@@QAEXXZ", "", 10.0)]);
        assert_eq!(analysis.num_names(), 2);
        assert_eq!(analysis.get_most_optimistic_count(), 1);
        assert_eq!(analysis.get_most_optimistic_name(), Some("foo"));
    }

    #[test]
    fn libraries_are_listed_in_full_while_there_are_fewer_than_the_limit() {
        let db = fid_db();
        let a = library(&db, "vs2019", "x86", "release");
        let b = library(&db, "vs2017", "x86", "debug");
        let f = function(&db, &a, "foo", 1);
        let matches = vec![fid_match(a.clone(), f.clone(), 1.0), fid_match(b.clone(), f, 1.0)];
        let mut analysis = MatchNameAnalysis::new();
        analysis.analyze_libraries(&matches, 5, &DummyMonitor).unwrap();
        assert_eq!(analysis.num_libraries(), 2);
        assert_eq!(analysis.libraries().collect::<Vec<_>>(), ["vs2017 x86 debug", "vs2019 x86 release"]);
    }

    #[test]
    fn libraries_lose_their_variant_then_their_version_when_there_are_too_many() {
        let db = fid_db();
        let libs = [
            library(&db, "vs2019", "x86", "release"),
            library(&db, "vs2019", "x86", "debug"),
            library(&db, "vs2019", "x64", "release"),
            library(&db, "vs2017", "x86", "release"),
        ];
        let f = function(&db, &libs[0], "foo", 1);
        let matches: Vec<Box<dyn FidMatch>> =
            libs.iter().map(|l| fid_match(l.clone(), f.clone(), 1.0)).collect();

        // limit 4: four full descriptors reach the limit; without variants there are three
        let mut analysis = MatchNameAnalysis::new();
        analysis.analyze_libraries(&matches, 4, &DummyMonitor).unwrap();
        assert_eq!(analysis.libraries().collect::<Vec<_>>(), ["vs2017 x86", "vs2019 x64", "vs2019 x86"]);

        // limit 3: three of those still reach it; just the families remain
        analysis.analyze_libraries(&matches, 3, &DummyMonitor).unwrap();
        assert_eq!(analysis.libraries().collect::<Vec<_>>(), ["vs2017", "vs2019"]);
    }
}
