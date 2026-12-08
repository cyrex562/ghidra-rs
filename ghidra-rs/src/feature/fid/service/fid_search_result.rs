//! Port of `ghidra.feature.fid.service.FidSearchResult`.

use std::sync::Arc;

use crate::feature::fid::hash::fid_hash_quad::FidHashQuad;
use crate::feature::fid::service::fid_match::FidMatch;
use crate::program::database::function::function_store::FunctionId;

/// Represents the result of a search operation on the FID libraries.
///
/// Port of `ghidra.feature.fid.service.FidSearchResult`. Java's `Function` is the function of
/// the searched program, which is an arena entry here: the [`FunctionId`] names it in that
/// program. Java's `matches` is `null` for a function that was hashed and matched nothing; that
/// is an empty list here.
pub struct FidSearchResult {
    /// The searched function.
    pub function: FunctionId,
    /// The hashes of the searched function.
    pub hash_quad: Arc<dyn FidHashQuad>,
    /// The library functions that match it, best first.
    pub matches: Vec<Box<dyn FidMatch>>,
}

impl FidSearchResult {
    /// Java: `FidSearchResult(Function func, FidHashQuad hashQuad, List<FidMatch> matches)`.
    pub fn new(
        func: FunctionId,
        hash_quad: Arc<dyn FidHashQuad>,
        matches: Vec<Box<dyn FidMatch>>,
    ) -> Self {
        Self { function: func, hash_quad, matches }
    }

    /// Removes every match whose function's name starts with `prefix`, keeping the rest.
    ///
    /// Java: `void filterBySymbolPrefix(String prefix)`.
    ///
    /// # Deviations from Java
    ///
    /// Java's method is misleadingly named: reading the body (`if
    /// (!function.getName().startsWith(prefix)) { result.add(match); }`), it actually *removes*
    /// matches whose function name starts with `prefix` and *keeps* the rest -- the opposite of
    /// what "filter by symbol prefix" suggests at first glance (one might expect it to keep only
    /// matches *matching* the prefix). Reproduced faithfully here rather than fixed.
    pub fn filter_by_symbol_prefix(&mut self, prefix: &str) {
        let mut result = Vec::new();
        for m in self.matches.drain(..) {
            let function = m.get_function_record();
            if !function.get_name().starts_with(prefix) {
                result.push(m);
            }
        }
        // Replace old matches list with filtered list.
        self.matches = result;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feature::fid::db::fid_db::test_support::minimal_fid_db;
    use crate::feature::fid::db::function_record::FunctionRecord;
    use crate::feature::fid::db::library_record::LibraryRecord;
    use crate::feature::fid::plugin::hash_lookup_list_mode::HashLookupListMode;
    use crate::feature::fid::service::fid_match_score::FidMatchScore;
    use crate::framework::db::field::{Field, FieldType};
    use crate::framework::db::record::DBRecord;
    use crate::framework::db::schema::Schema;
    use crate::program::model::address::{Address, AddressSpace, AddressSpaceType};

    /// The id of a function of a toy program.
    fn function_id() -> FunctionId {
        use crate::feature::fid::hash::test_support::{function_with_body, toy_program};
        let program = toy_program(&[0x31, 0x00]);
        function_with_body(&program, 0x1000, &[(0x1000, 0x1001)]).id()
    }

    fn mock_address(offset: i64) -> Address {
        let space = AddressSpace::new("ram", 32, 1, AddressSpaceType::Ram, 1);
        Address::new(space, offset)
    }

    struct TestQuad;
    impl FidHashQuad for TestQuad {
        fn code_unit_size(&self) -> i16 {
            4
        }
        fn full_hash(&self) -> i64 {
            0x1234
        }
        fn specific_hash_additional_size(&self) -> i8 {
            0
        }
        fn specific_hash(&self) -> i64 {
            0x5678
        }
    }

    fn function_record_schema() -> Arc<Schema> {
        Arc::new(Schema::new(
            0,
            FieldType::Long,
            "Function ID".to_string(),
            vec![
                FieldType::Short,
                FieldType::Long,
                FieldType::Byte,
                FieldType::Long,
                FieldType::Long,
                FieldType::Long,
                FieldType::Long,
                FieldType::Long,
                FieldType::Byte,
            ],
            vec![
                "Code Unit Size".to_string(),
                "Full Hash".to_string(),
                "Specific Hash Additional Size".to_string(),
                "Specific Hash".to_string(),
                "Library ID".to_string(),
                "Name ID".to_string(),
                "Entry Point".to_string(),
                "Domain Path ID".to_string(),
                "Flags".to_string(),
            ],
            vec![],
        ))
    }

    /// Builds a `FunctionRecord` named `name`, using the same approach established by
    /// [`crate::feature::fid::db::function_record`]'s own tests.
    fn function_record(id: i64, name: &str) -> FunctionRecord {
        let fid_db = minimal_fid_db(&[(1, name)]);
        let mut record = DBRecord::new(function_record_schema(), Field::Long(Some(id)));
        record.set_long(5, 1); // NAME_ID_COL -> string id 1
        FunctionRecord::new(fid_db, record)
    }

    fn library_record(id: i64) -> LibraryRecord {
        let schema = Arc::new(Schema::new(
            0,
            FieldType::Long,
            "Key".to_string(),
            vec![FieldType::String; 8],
            vec![
                "LibraryFamilyName".to_string(),
                "LibraryVersion".to_string(),
                "LibraryVariant".to_string(),
                "GhidraVersion".to_string(),
                "GhidraLanguageID".to_string(),
                "GhidraLanguageVersion".to_string(),
                "GhidraLanguageMinorVersion".to_string(),
                "GhidraCompilerSpecID".to_string(),
            ],
            vec![],
        ));
        let record = DBRecord::new(schema, Field::Long(Some(id)));
        LibraryRecord::new(record)
    }

    struct TestMatch {
        function_record: FunctionRecord,
        library: LibraryRecord,
        entry: Address,
    }

    impl FidMatchScore for TestMatch {
        fn get_function_record(&self) -> &FunctionRecord {
            &self.function_record
        }
        fn get_primary_function_code_unit_score(&self) -> f32 {
            1.0
        }
        fn get_primary_function_match_mode(&self) -> HashLookupListMode {
            HashLookupListMode::Full
        }
        fn get_child_function_code_unit_score(&self) -> f32 {
            0.0
        }
        fn get_parent_function_code_unit_score(&self) -> f32 {
            0.0
        }
        fn get_overall_score(&self) -> f32 {
            1.0
        }
    }

    impl FidMatch for TestMatch {
        fn get_matched_function_entry_point(&self) -> Address {
            self.entry.clone()
        }
        fn get_library_record(&self) -> &LibraryRecord {
            &self.library
        }
    }

    fn make_match(id: i64, name: &str) -> Box<dyn FidMatch> {
        Box::new(TestMatch {
            function_record: function_record(id, name),
            library: library_record(id),
            entry: mock_address(id),
        })
    }

    fn make_result(matches: Vec<Box<dyn FidMatch>>) -> FidSearchResult {
        FidSearchResult::new(function_id(), Arc::new(TestQuad), matches)
    }

    #[test]
    fn constructor_stores_all_three_fields() {
        let result = make_result(vec![make_match(1, "foo")]);
        assert_eq!(result.function, function_id());
        assert_eq!(result.hash_quad.full_hash(), 0x1234);
        assert_eq!(result.matches.len(), 1);
    }

    #[test]
    fn filter_by_symbol_prefix_removes_matches_whose_name_starts_with_the_prefix() {
        // Java quirk (see the method's own doc comment): this *removes* matches whose function
        // name starts with `prefix`, and *keeps* the rest -- despite the method's name suggesting
        // the opposite. Reproduced faithfully.
        let mut result = make_result(vec![
            make_match(1, "prefix_foo"),
            make_match(2, "other"),
            make_match(3, "prefix_bar"),
        ]);

        result.filter_by_symbol_prefix("prefix_");

        assert_eq!(result.matches.len(), 1);
        assert_eq!(result.matches[0].get_function_record().get_name(), "other");
    }

    #[test]
    fn filter_by_symbol_prefix_keeps_everything_when_nothing_matches() {
        let mut result = make_result(vec![make_match(1, "alpha"), make_match(2, "beta")]);

        result.filter_by_symbol_prefix("zzz");

        assert_eq!(result.matches.len(), 2);
    }

    #[test]
    fn filter_by_symbol_prefix_removes_everything_when_all_match() {
        let mut result = make_result(vec![make_match(1, "pfx_a"), make_match(2, "pfx_b")]);

        result.filter_by_symbol_prefix("pfx_");

        assert!(result.matches.is_empty());
    }

    #[test]
    fn filter_by_symbol_prefix_on_empty_matches_stays_empty() {
        let mut result = make_result(vec![]);
        result.filter_by_symbol_prefix("anything");
        assert!(result.matches.is_empty());
    }
}
