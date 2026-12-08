//! Port of `ghidra.feature.fid.service.FidProgramSeeker`.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use crate::feature::fid::db::fid_query_service::FidQueryService;
use crate::feature::fid::db::function_record::FunctionRecord;
use crate::feature::fid::hash::{FidHashQuad, FidHasher};
use crate::feature::fid::plugin::hash_lookup_list_mode::HashLookupListMode;
use crate::feature::fid::service::fid_fixed_size_mru_caching_factory::FidFixedSizeMruCachingFactory;
use crate::feature::fid::service::fid_hasher_factory::FidHasherFactory;
use crate::feature::fid::service::fid_match::FidMatch;
use crate::feature::fid::service::fid_match_impl::FidMatchImpl;
use crate::feature::fid::service::fid_match_score::FidMatchScore;
use crate::feature::fid::service::fid_search_result::FidSearchResult;
use crate::feature::fid::service::hash_family::HashFamily;
use crate::feature::fid::service::hash_match::HashMatch;
use crate::generic::cache::Factory;
use crate::program::database::function::function_store::{FunctionId, FunctionStore};
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSetView};
use crate::program::model::symbol::Reference;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// Limit on the number of (useless) parent (caller) functions that score a match.
pub const MAX_NUM_PARENTS_FOR_SCORE: usize = 500;

/// Maximum number of function hashes cached.
const MAX_CACHE_SIZE: usize = 2_000_000;

/// The searcher of one program's functions in the FID databases: hashes each function with its
/// callers and callees (a [`HashFamily`]), looks up the library functions of the same full hash,
/// scores them, and keeps the best.
///
/// Port of `ghidra.feature.fid.service.FidProgramSeeker`. Java holds the `Program`; this holds
/// the [`ProgramDB`], and names functions by [`FunctionId`].
pub struct FidProgramSeeker<'a> {
    /// Code unit score a function must achieve to be considered a match.
    score_threshold: f32,
    medium_hash_code_unit_length_limit: i32,
    fid_query_service: &'a FidQueryService,
    program: &'a ProgramDB,
    cache_factory: FidFixedSizeMruCachingFactory<FidHasherFactory<'a>>,
    /// The entry points of the thunks of each function (`Function.getFunctionThunkAddresses(false)`),
    /// as the program has them when the seeker is made.
    thunk_addresses: BTreeMap<FunctionId, Vec<Address>>,
}

/// The entry points of the functions that thunk each function directly, in entry point order.
fn thunk_index(functions: &FunctionStore) -> BTreeMap<FunctionId, Vec<Address>> {
    let mut index: BTreeMap<FunctionId, Vec<Address>> = BTreeMap::new();
    for function in functions.functions() {
        if let Some(target) = function.thunk_target() {
            index.entry(target).or_default().push(function.entry().clone());
        }
    }
    index
}

/// `Function.getThunkedFunction(true)`: the end of the chain of thunks that starts at `id`.
fn end_of_thunk_chain(functions: &FunctionStore, mut id: FunctionId) -> FunctionId {
    while let Some(target) = functions.function(id).and_then(|f| f.thunk_target()) {
        id = target;
    }
    id
}

impl<'a> FidProgramSeeker<'a> {
    /// Creates a seeker.
    ///
    /// `fid_query_service` is the FID databases, `program` the program for which to resolve
    /// names, `hasher` the FID hasher, `medium_hash_code_unit_length_limit` the medium hash size,
    /// `score_threshold` the code unit score a function must achieve to be considered a match.
    /// (Java also takes the short hash size, which it does not use.)
    pub fn new(
        fid_query_service: &'a FidQueryService,
        program: &'a ProgramDB,
        hasher: Arc<dyn FidHasher>,
        medium_hash_code_unit_length_limit: i8,
        score_threshold: f32,
    ) -> Self {
        let factory = FidHasherFactory::new(program, hasher);
        let (function_count, thunk_addresses) = {
            let functions = program.get_function_store();
            let functions = functions.read().unwrap_or_else(|p| p.into_inner());
            (functions.function_count(), thunk_index(&functions))
        };
        let cache_size = function_count.clamp(100, MAX_CACHE_SIZE);
        Self {
            score_threshold,
            medium_hash_code_unit_length_limit: i32::from(medium_hash_code_unit_length_limit),
            fid_query_service,
            program,
            cache_factory: FidFixedSizeMruCachingFactory::new(factory, cache_size),
            thunk_addresses,
        }
    }

    /// The code unit score a function must achieve to be considered a match.
    pub fn score_threshold(&self) -> f32 {
        self.score_threshold
    }

    /// The medium-hash length limit (in code units).
    pub fn medium_hash_code_unit_length_limit(&self) -> i32 {
        self.medium_hash_code_unit_length_limit
    }

    /// The functions `function` calls, once each by the address called (`getChildren`): the
    /// function containing each call reference's target, a thunk replaced by the end of its chain
    /// when `follow_thunks`.
    pub fn get_children(program: &ProgramDB, function: FunctionId, follow_thunks: bool) -> Vec<FunctionId> {
        let functions = program.get_function_store();
        let functions = functions.read().unwrap_or_else(|p| p.into_inner());
        let references = program.get_reference_store();
        let references = references.read().unwrap_or_else(|p| p.into_inner());
        let Some(record) = functions.function(function) else { return Vec::new() };
        let mut already_done: HashSet<Address> = HashSet::new();
        let mut func_list = Vec::new();
        for range in record.body().address_ranges() {
            for address in references.source_addresses(range.min_address(), range.max_address()) {
                for reference in references.references_from(address) {
                    let to_address = reference.to_address();
                    if reference.reference_type().is_call() && !already_done.contains(&to_address) {
                        if let Some(child) = functions.function_containing(&to_address) {
                            let mut child_id = child.id();
                            if follow_thunks && child.is_thunk() {
                                child_id = end_of_thunk_chain(&functions, child_id);
                            }
                            func_list.push(child_id);
                            already_done.insert(to_address);
                        }
                    }
                }
            }
        }
        func_list
    }

    /// The functions that call `function`, once each (`getParents`): the function containing each
    /// call reference to its entry point and, when `follow_thunks`, to the entry point of each
    /// function that thunks it.
    pub fn get_parents(program: &ProgramDB, function: FunctionId, follow_thunks: bool) -> Vec<FunctionId> {
        let thunks = {
            let functions = program.get_function_store();
            let functions = functions.read().unwrap_or_else(|p| p.into_inner());
            thunk_index(&functions)
        };
        Self::parents_through(program, function, follow_thunks, &thunks)
    }

    fn parents_through(
        program: &ProgramDB,
        function: FunctionId,
        follow_thunks: bool,
        thunks: &BTreeMap<FunctionId, Vec<Address>>,
    ) -> Vec<FunctionId> {
        let functions = program.get_function_store();
        let functions = functions.read().unwrap_or_else(|p| p.into_inner());
        let references = program.get_reference_store();
        let references = references.read().unwrap_or_else(|p| p.into_inner());
        let Some(record) = functions.function(function) else { return Vec::new() };
        let mut already_done: HashSet<Address> = HashSet::new();
        let mut func_list = Vec::new();
        let mut addresses = vec![record.entry().clone()];
        if follow_thunks {
            if let Some(thunk_addresses) = thunks.get(&function) {
                addresses.extend(thunk_addresses.iter().cloned());
            }
        }
        for cur_addr in &addresses {
            let mut references_to = references.references_to(cur_addr);
            references_to.sort_by_key(|reference| reference.from_address());
            for reference in references_to {
                let from_address = reference.from_address();
                if reference.reference_type().is_call() {
                    if let Some(par) = functions.function_containing(&from_address) {
                        let entry_point = par.entry().clone();
                        if !already_done.contains(&entry_point) {
                            func_list.push(par.id());
                            already_done.insert(entry_point);
                        }
                    }
                }
            }
        }
        func_list
    }

    /// The hash of `function` (cached), `None` when it cannot be hashed.
    fn hash_of(&self, function: FunctionId) -> Option<Arc<dyn FidHashQuad>> {
        self.cache_factory.get(function).map(|quad| Arc::new(quad) as Arc<dyn FidHashQuad>)
    }

    /// Adds the children of the function to the hash family.
    fn add_children(
        &self,
        family: &mut HashFamily,
        function: FunctionId,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        for relation in Self::get_children(self.program, function, true) {
            monitor.check_cancelled()?;
            if let Some(hash) = self.hash_of(relation) {
                family.add_child(hash);
            }
        }
        Ok(())
    }

    /// Adds the parents of the function to the hash family.
    fn add_parents(
        &self,
        family: &mut HashFamily,
        function: FunctionId,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        for relation in Self::parents_through(self.program, function, true, &self.thunk_addresses) {
            monitor.check_cancelled()?;
            if let Some(hash) = self.hash_of(relation) {
                family.add_parent(hash);
            }
        }
        Ok(())
    }

    /// Given the [`HashFamily`] for a function, looks up possible matches and makes the
    /// [`FidSearchResult`].
    fn process_matches(
        &self,
        function: FunctionId,
        entry: &Address,
        family: &HashFamily,
        monitor: &dyn TaskMonitor,
    ) -> Result<Option<FidSearchResult>, CancelledException> {
        let hash_matches = self.lookup_family(family, monitor)?;
        if hash_matches.is_empty() {
            return Ok(None);
        }
        if hash_matches.len() == 1 {
            let hash_match = hash_matches.into_iter().next().expect("one match");
            return Ok(Some(self.make_singleton_match(function, entry, family, hash_match)));
        }
        let max_overall = hash_matches[0].get_overall_score();
        let mut culled_hash_matches = Vec::new();
        for hash_match in hash_matches {
            monitor.check_cancelled()?;
            if !culled_hash_matches.is_empty() && hash_match.get_overall_score() < max_overall {
                break;
            }
            culled_hash_matches.push(hash_match);
        }
        if culled_hash_matches.len() == 1 {
            let hash_match = culled_hash_matches.pop().expect("one match");
            return Ok(Some(self.make_singleton_match(function, entry, family, hash_match)));
        }
        self.make_all_matches(function, entry, family, culled_hash_matches, monitor).map(Some)
    }

    /// The library of a match: a record without one is not a match to report.
    fn make_match(&self, entry: &Address, hash_match: HashMatch) -> Option<Box<dyn FidMatch>> {
        let library = self.fid_query_service.get_library_for_function(hash_match.get_function_record())?;
        Some(Box::new(FidMatchImpl::new(library, entry.clone(), Box::new(hash_match))))
    }

    /// We couldn't disambiguate, but it's OK to return multiple results to the analyzer (which
    /// may decide to throw them all out, or mark all of them, or something in between).
    fn make_all_matches(
        &self,
        function: FunctionId,
        entry: &Address,
        family: &HashFamily,
        culled_hash_matches: Vec<HashMatch>,
        monitor: &dyn TaskMonitor,
    ) -> Result<FidSearchResult, CancelledException> {
        let mut fid_matches = Vec::new();
        for hash_match in culled_hash_matches {
            monitor.check_cancelled()?;
            fid_matches.extend(self.make_match(entry, hash_match));
        }
        Ok(FidSearchResult::new(function, family.hash(), fid_matches))
    }

    /// Makes a singleton match, since only one function record matched (either outright at the
    /// beginning, or through elimination of less likely possibilities).
    fn make_singleton_match(
        &self,
        function: FunctionId,
        entry: &Address,
        family: &HashFamily,
        hash_match: HashMatch,
    ) -> FidSearchResult {
        let matches: Vec<Box<dyn FidMatch>> = self.make_match(entry, hash_match).into_iter().collect();
        FidSearchResult::new(function, family.hash(), matches)
    }

    /// Generates the hash family around a function (used for searching); `None` when the function
    /// cannot be hashed.
    fn get_family(
        &self,
        function: FunctionId,
        entry: &Address,
        monitor: &dyn TaskMonitor,
    ) -> Result<Option<HashFamily>, CancelledException> {
        let Some(hash) = self.hash_of(function) else { return Ok(None) };
        let mut family = HashFamily::new(entry.clone(), hash);
        self.add_children(&mut family, function, monitor)?;
        self.add_parents(&mut family, function, monitor)?;
        Ok(Some(family))
    }

    /// Scores a potential match: its [`HashMatch`], `None` when it is excluded or too weak.
    fn score_match(
        &self,
        function_record: &Arc<FunctionRecord>,
        family: &HashFamily,
        monitor: &dyn TaskMonitor,
    ) -> Result<Option<HashMatch>, CancelledException> {
        if function_record.auto_fail() {
            return Ok(None);
        }
        let mut function_code_units = i32::from(function_record.code_unit_size());
        let mut specific_code_units: i32 = 0;
        let mut mode = HashLookupListMode::Full;
        if function_record.specific_hash() == family.hash().specific_hash() {
            specific_code_units = i32::from(function_record.specific_hash_additional_size());
            mode = HashLookupListMode::Specific;
        }

        if function_record.is_force_specific() && mode != HashLookupListMode::Specific {
            return Ok(None);
        }
        if function_record.auto_pass() && function_code_units < self.medium_hash_code_unit_length_limit {
            function_code_units = self.medium_hash_code_unit_length_limit;
        }

        let mut child_code_units: i32 = 0;
        for fid_hash_quad in family.children() {
            monitor.check_cancelled()?;
            if self.fid_query_service.get_superior_full_relation(function_record, &*fid_hash_quad) {
                child_code_units += i32::from(fid_hash_quad.code_unit_size());
            }
        }

        if function_record.is_force_relation() && child_code_units == 0 {
            return Ok(None);
        }

        let mut parent_code_units: i32 = 0;
        let parents = family.parents();
        if parents.len() < MAX_NUM_PARENTS_FOR_SCORE {
            for fid_hash_quad in parents {
                monitor.check_cancelled()?;
                if self.fid_query_service.get_inferior_full_relation(&*fid_hash_quad, function_record) {
                    parent_code_units += i32::from(fid_hash_quad.code_unit_size());
                }
            }
        }

        // Each specific constant count is worth 2/3 of a whole code unit. Java adds in double
        // precision and narrows to float.
        let mut function_score = function_code_units as f32;
        function_score = (f64::from(function_score) + 0.67 * f64::from(specific_code_units)) as f32;
        let child_score = child_code_units as f32;
        let parent_score = parent_code_units as f32;
        if function_score + child_score + parent_score < self.score_threshold {
            return Ok(None);
        }

        Ok(Some(HashMatch::new(Arc::clone(function_record), function_score, mode, child_score, parent_score)))
    }

    /// Given a hash family, finds raw matches in the FID service, most significant first.
    fn lookup_family(
        &self,
        family: &HashFamily,
        monitor: &dyn TaskMonitor,
    ) -> Result<Vec<HashMatch>, CancelledException> {
        let mut result = Vec::new();
        let functions_by_full_hash = self.fid_query_service.find_functions_by_full_hash(family.hash().full_hash());
        for function_record in &functions_by_full_hash {
            monitor.check_cancelled()?;
            if let Some(hash_match) = self.score_match(function_record, family, monitor)? {
                result.push(hash_match);
            }
        }
        // decreasing significance (the sort is stable, as Java's)
        result.sort_by(|a, b| {
            b.get_overall_score().partial_cmp(&a.get_overall_score()).unwrap_or(std::cmp::Ordering::Equal)
        });
        Ok(result)
    }

    /// Searches for matches to a single function. `None` only if the function cannot be hashed;
    /// a function that hashed and matched nothing has a result with no matches.
    ///
    /// # Errors
    /// [`CancelledException`] if the user cancels.
    pub fn search_function(
        &self,
        function: FunctionId,
        monitor: &dyn TaskMonitor,
    ) -> Result<Option<FidSearchResult>, CancelledException> {
        let Some(entry) = self.entry_of(function) else { return Ok(None) };
        let Some(family) = self.get_family(function, &entry, monitor)? else { return Ok(None) };
        let result = self.process_matches(function, &entry, &family, monitor)?;
        Ok(Some(result.unwrap_or_else(|| FidSearchResult::new(function, family.hash(), Vec::new()))))
    }

    fn entry_of(&self, function: FunctionId) -> Option<Address> {
        let functions = self.program.get_function_store();
        let functions = functions.read().unwrap_or_else(|p| p.into_inner());
        functions.function(function).map(|f| f.entry().clone())
    }

    /// Searches the databases for function names: the results for every function that matched.
    ///
    /// # Errors
    /// [`CancelledException`] if the user cancels.
    pub fn search(&self, monitor: &dyn TaskMonitor) -> Result<Vec<FidSearchResult>, CancelledException> {
        let mut result = Vec::new();
        let functions: Vec<(FunctionId, Address)> = {
            let functions = self.program.get_function_store();
            let functions = functions.read().unwrap_or_else(|p| p.into_inner());
            monitor.initialize(functions.function_count() as i64);
            functions.functions().map(|f| (f.id(), f.entry().clone())).collect()
        };
        for (function, entry) in functions {
            monitor.check_cancelled()?;
            monitor.increment_progress(1);
            if let Some(family) = self.get_family(function, &entry, monitor)? {
                if let Some(search_result) = self.process_matches(function, &entry, &family, monitor)? {
                    result.push(search_result);
                }
            }
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feature::fid::hash::FidHashQuadImpl;
    use crate::feature::fid::service::test_support::{hasher, Fixture};
    use crate::util::task::DummyMonitor;

    fn seeker<'a>(fixture: &'a Fixture, threshold: f32) -> FidProgramSeeker<'a> {
        FidProgramSeeker::new(&fixture.query_service, &fixture.program, Arc::new(hasher()), 24, threshold)
    }

    fn search(fixture: &Fixture, threshold: f32) -> Vec<FidSearchResult> {
        seeker(fixture, threshold).search(&DummyMonitor).unwrap()
    }

    fn names(result: &FidSearchResult) -> Vec<String> {
        result.matches.iter().map(|m| m.get_function_record().get_name()).collect()
    }

    #[test]
    fn a_function_whose_hash_is_in_a_database_is_matched() {
        let f = Fixture::new();
        f.add("foo", &f.a_plain);
        let results = search(&f, 3.0);
        assert_eq!(results.len(), 1, "only a is in the database");
        assert_eq!(results[0].function, f.a);
        assert_eq!(names(&results[0]), ["foo"]);
        let m = &results[0].matches[0];
        assert_eq!(m.get_primary_function_code_unit_score(), 5.0);
        assert_eq!(m.get_child_function_code_unit_score(), 0.0);
        assert_eq!(m.get_overall_score(), 5.0);
        assert_eq!(m.get_matched_function_entry_point(), crate::feature::fid::hash::test_support::toy_address(&f.program, 0x1000));
        assert_eq!(m.get_library_record().get_library_family_name(), "lib");
    }

    #[test]
    fn a_match_must_reach_the_score_threshold() {
        let f = Fixture::new();
        f.add("foo", &f.a_plain);
        assert_eq!(search(&f, 5.0).len(), 1, "the score may equal the threshold");
        assert!(search(&f, 5.5).is_empty());
        assert!(search(&f, 14.6).is_empty(), "the default threshold needs a larger function");
    }

    #[test]
    fn an_auto_fail_record_is_never_a_match() {
        let f = Fixture::new();
        let record = f.add("foo", &f.a_plain);
        f.db.set_auto_fail_on_function(&record, true).unwrap();
        assert!(search(&f, 3.0).is_empty());
    }

    #[test]
    fn an_auto_pass_record_scores_the_medium_hash_length_at_least() {
        let f = Fixture::new();
        let record = f.add("foo", &f.a_plain);
        f.db.set_auto_pass_on_function(&record, true).unwrap();
        let results = search(&f, 14.6);
        assert_eq!(results.len(), 1, "5 code units are raised to the limit of 24");
        assert_eq!(results[0].matches[0].get_primary_function_code_unit_score(), 24.0);
    }

    #[test]
    fn matching_the_specific_hash_is_worth_two_thirds_of_a_code_unit_each() {
        let f = Fixture::new();
        let quad = FidHashQuadImpl::new(5, f.a_quad.full_hash(), 3, f.a_quad.specific_hash());
        f.add("foo", &quad);
        let results = search(&f, 3.0);
        let m = &results[0].matches[0];
        assert_eq!(m.get_primary_function_code_unit_score(), (5.0_f64 + 0.67 * 3.0) as f32);
        assert_eq!(m.get_primary_function_match_mode(), HashLookupListMode::Specific);
    }

    #[test]
    fn a_different_specific_hash_is_a_full_match_with_no_bonus() {
        let f = Fixture::new();
        let quad = FidHashQuadImpl::new(5, f.a_quad.full_hash(), 3, f.a_quad.specific_hash() ^ 1);
        f.add("foo", &quad);
        let m = &search(&f, 3.0)[0].matches[0];
        assert_eq!(m.get_primary_function_code_unit_score(), 5.0);
        assert_eq!(m.get_primary_function_match_mode(), HashLookupListMode::Full);
    }

    #[test]
    fn a_force_specific_record_needs_the_specific_hash_to_match() {
        let f = Fixture::new();
        let off = FidHashQuadImpl::new(5, f.a_quad.full_hash(), 3, f.a_quad.specific_hash() ^ 1);
        let record = f.add("foo", &off);
        f.db.set_force_specific_on_function(&record, true).unwrap();
        assert!(search(&f, 3.0).is_empty());

        let same = FidHashQuadImpl::new(5, f.a_quad.full_hash(), 3, f.a_quad.specific_hash());
        let record = f.add("bar", &same);
        f.db.set_force_specific_on_function(&record, true).unwrap();
        assert_eq!(names(&search(&f, 3.0)[0]), ["bar"]);
    }

    #[test]
    fn equally_scored_matches_are_all_kept() {
        let f = Fixture::new();
        f.add("foo", &f.a_plain);
        let other = f.another_library("other");
        f.add_in(&other, "bar", &f.a_plain);
        let results = search(&f, 3.0);
        let mut found = names(&results[0]);
        found.sort();
        assert_eq!(found, ["bar", "foo"]);
    }

    #[test]
    fn the_lower_scored_matches_are_culled() {
        let f = Fixture::new();
        f.add("foo", &f.a_plain);
        let other = f.another_library("other");
        let strong = f.add_in(&other, "bar", &f.a_plain);
        f.db.set_auto_pass_on_function(&strong, true).unwrap();
        let results = search(&f, 3.0);
        assert_eq!(names(&results[0]), ["bar"], "24 beats 5");
    }

    #[test]
    fn a_child_that_the_database_relates_adds_its_size_to_the_score() {
        let f = Fixture::new();
        let a = f.add("caller", &f.a_plain);
        let b = f.add("callee", &f.b_plain);
        f.db.create_relation(&a, &b, crate::feature::fid::db::relation_type::RelationType::DirectCall);
        // b scores 6 alone, a scores 5 + the 6 of its related child
        let results = search(&f, 10.0);
        let for_a = results.iter().find(|r| r.function == f.a).expect("a matches");
        let m = &for_a.matches[0];
        assert_eq!(m.get_child_function_code_unit_score(), 6.0);
        assert_eq!(m.get_overall_score(), 11.0);
    }

    #[test]
    fn a_parent_that_the_database_relates_adds_its_size_to_the_score() {
        let f = Fixture::new();
        let a = f.add("caller", &f.a_plain);
        let b = f.add("callee", &f.b_plain);
        f.db.create_relation(&a, &b, crate::feature::fid::db::relation_type::RelationType::DirectCall);
        let results = search(&f, 3.0);
        let for_b = results.iter().find(|r| r.function == f.b).expect("b matches");
        let m = &for_b.matches[0];
        assert_eq!(m.get_parent_function_code_unit_score(), 5.0);
        assert_eq!(m.get_overall_score(), 11.0);
    }

    #[test]
    fn a_force_relation_record_needs_a_related_child() {
        let f = Fixture::new();
        let a = f.add("caller", &f.a_plain);
        f.db.set_force_relation_on_function(&a, true).unwrap();
        assert!(search(&f, 3.0).is_empty(), "no related child is known");
        let b = f.add("callee", &f.b_plain);
        let a = f.query_service.get_function_by_id(a.get_id()).unwrap();
        f.db.create_relation(&a, &b, crate::feature::fid::db::relation_type::RelationType::DirectCall);
        assert!(search(&f, 3.0).iter().any(|r| r.function == f.a));
    }

    #[test]
    fn the_children_and_parents_of_a_function_follow_call_references() {
        let f = Fixture::new();
        assert_eq!(FidProgramSeeker::get_children(&f.program, f.a, true), [f.b]);
        assert!(FidProgramSeeker::get_children(&f.program, f.b, true).is_empty());
        assert_eq!(FidProgramSeeker::get_parents(&f.program, f.b, true), [f.a]);
        assert!(FidProgramSeeker::get_parents(&f.program, f.a, true).is_empty());
    }

    #[test]
    fn a_function_that_is_not_in_the_program_has_no_result() {
        let f = Fixture::new();
        f.add("foo", &f.a_plain);
        let s = seeker(&f, 3.0);
        let found = s.search_function(f.a, &DummyMonitor).unwrap().expect("hashed");
        assert_eq!(found.matches.len(), 1);
        let none = s.search_function(f.b, &DummyMonitor).unwrap().expect("hashed, nothing matched");
        assert!(none.matches.is_empty());
    }
}
