use std::any::Any;
use std::collections::HashMap;

use super::*;
use crate::app::plugin::core::analysis::test_support::{all_memory, at, x86_program, Block};
use crate::app::services::analyzer::Analyzer;
use crate::program::model::data::string_data_type::StringDataType;
use crate::program::model::symbol::{RefType, SourceType};
use crate::util::task::DummyMonitor;

/// `0x1000`: `"Unknown error"`, its terminator and two zero bytes of padding to the end
/// alignment of 4, then bytes that are no part of a string.
const UNKNOWN_ERROR: &[u8] = b"Unknown error\0\0\0\xff\xff\xff\xff\xff\xff\xff\xff";

fn program(test: &str, data: &[u8]) -> Option<ProgramDB> {
    x86_program(test, &[Block { name: ".data", start: 0x1000, bytes: data, execute: false }])
}

/// Runs the analyzer over all of the program's memory.
fn run(analyzer: &mut StringsAnalyzer, db: &mut ProgramDB) -> (bool, MessageLog) {
    let set = all_memory(db);
    let mut log = MessageLog::new();
    let done = AbstractAnalyzer::added(analyzer, db, &set, &DummyMonitor, &mut log).unwrap();
    (done, log)
}

/// `(offset, length, data type name)` of the program's defined data.
fn defined(db: &ProgramDB) -> Vec<(i64, usize, String)> {
    let listing = db.get_listing_store();
    let listing = listing.read().unwrap();
    listing.defined_data().map(|d| (d.address().offset(), d.length(), d.data_type().get_name())).collect()
}

fn string(offset: i64, length: usize) -> (i64, usize, String) {
    (offset, length, "string".to_string())
}

/// Options that keep what is registered, by type, and answer with it.
#[derive(Default)]
struct TestOptions {
    registered: Vec<String>,
    bools: HashMap<String, bool>,
    ints: HashMap<String, i32>,
    strings: HashMap<String, String>,
    enums: HashMap<String, EnumOptionValue>,
}

impl Options for TestOptions {
    fn register_option(
        &mut self,
        option_name: &str,
        default_value: Box<dyn Any>,
        _help: Option<Box<dyn crate::framework::seam_stubs::HelpLocation>>,
        _description: &str,
    ) {
        self.registered.push(option_name.to_string());
        let name = option_name.to_string();
        let value = match default_value.downcast::<bool>() {
            Ok(b) => return drop(self.bools.insert(name, *b)),
            Err(other) => other,
        };
        let value = match value.downcast::<i32>() {
            Ok(i) => return drop(self.ints.insert(name, *i)),
            Err(other) => other,
        };
        let value = match value.downcast::<String>() {
            Ok(s) => return drop(self.strings.insert(name, *s)),
            Err(other) => other,
        };
        let e = value.downcast::<EnumOptionValue>().expect("a registered option is a bool, int, string or enum");
        self.enums.insert(name, *e);
    }

    fn get_object(&self, option_name: &str, default_value: Box<dyn Any>) -> Box<dyn Any> {
        match self.enums.get(option_name) {
            Some(value) => Box::new(value.clone()),
            None => default_value,
        }
    }

    fn get_boolean(&self, option_name: &str, default_value: bool) -> bool {
        self.bools.get(option_name).copied().unwrap_or(default_value)
    }

    fn get_int(&self, option_name: &str, default_value: i32) -> i32 {
        self.ints.get(option_name).copied().unwrap_or(default_value)
    }

    fn get_string(&self, option_name: &str, default_value: &str) -> String {
        self.strings.get(option_name).cloned().unwrap_or_else(|| default_value.to_string())
    }
}

#[test]
fn the_analyzer_is_described_and_defaults_as_java_does() {
    let analyzer = StringsAnalyzer::new();
    let base = analyzer.base();
    assert_eq!(base.get_name(), "ASCII Strings");
    assert_eq!(
        base.get_description(),
        "This analyzer searches for valid ASCII strings and automatically creates them in the binary."
    );
    assert_eq!(base.get_analysis_type(), AnalyzerType::ByteAnalyzer);
    assert!(base.default_enablement());
    assert!(base.supports_one_time_analysis());
    assert!(!base.is_prototype());
    assert_eq!(
        base.get_priority().priority(),
        AnalysisPriority::data_type_propagation().priority() + 5
    );

    assert_eq!(analyzer.model_name, "StringModel.sng");
    assert_eq!(analyzer.trigram_file, "StringModel.sng");
    assert!(!analyzer.force_model_reload);
    assert_eq!(analyzer.min_string_length, 5);
    assert!(analyzer.require_null_end);
    assert_eq!(analyzer.start_alignment, 1);
    assert_eq!(analyzer.end_alignment, 4);
    assert!(analyzer.allow_string_creation_with_offcut_references);
    assert!(analyzer.allow_string_creation_with_existing_substring);
    assert!(analyzer.search_only_accessible_mem_blocks);
    assert!(!analyzer.all_char_widths);
}

#[test]
fn the_setters_validate_as_java_does() {
    let mut analyzer = StringsAnalyzer::new();
    analyzer.set_string_start_alignment(2);
    assert_eq!(analyzer.start_alignment, 2);
    analyzer.set_string_start_alignment(3); // not 1, 2 or 4: the default
    assert_eq!(analyzer.start_alignment, 1);
    analyzer.set_string_end_alignment(8);
    assert_eq!(analyzer.end_alignment, 8);
    analyzer.set_string_end_alignment(0);
    assert_eq!(analyzer.end_alignment, 1);
    analyzer.set_string_end_alignment(-4);
    assert_eq!(analyzer.end_alignment, 1);
    analyzer.set_model_name("Other");
    assert_eq!((analyzer.model_name.as_str(), analyzer.trigram_file.as_str()), ("Other", "Other.sng"));
    analyzer.set_model_name("Third.sng");
    assert_eq!(analyzer.trigram_file, "Third.sng");
}

#[test]
fn the_enum_options_have_java_names_and_values() {
    assert_eq!(MinStringLen::of(3), None);
    assert_eq!(MinStringLen::of(4).unwrap().name(), "LEN_4");
    assert_eq!(MinStringLen::of(25).unwrap().get_min_length(), 25);
    assert_eq!(MinStringLen::of(26), None);
    assert_eq!(MinStringLen::from_name("LEN_17").map(MinStringLen::get_min_length), Some(17));
    assert_eq!(MinStringLen::from_name("LEN_3"), None);
    assert_eq!(MinStringLen::from_name("seven"), None);
    assert_eq!(Alignment::CHOICES.map(Alignment::get_alignment), [1, 2, 4]);
    assert_eq!(Alignment::from_name("ALIGN_2"), Some(Alignment::Align2));
    assert_eq!(Alignment::from_name("ALIGN_3"), None);
}

#[test]
fn the_options_register_their_java_defaults_and_are_read_back() {
    let Some(db) = program("the_options_register_their_java_defaults_and_are_read_back", UNKNOWN_ERROR) else {
        return;
    };
    let mut options = TestOptions::default();
    AbstractAnalyzer::register_options(&StringsAnalyzer::new(), &mut options, &db);
    assert_eq!(
        options.registered,
        [
            "Model File",
            "Minimum String Length",
            "Require Null Termination for String",
            "String Start Alignment",
            "String end alignment",
            "Force Model Reload",
            "Create Strings Containing References",
            "Create Strings Containing Existing Strings",
            "Search Only in Accessible Memory Blocks",
        ]
    );
    assert_eq!(options.enums["Minimum String Length"].name, "LEN_5");
    assert_eq!(options.enums["String Start Alignment"].name, "ALIGN_1");

    // the registered defaults restore a changed analyzer to the defaults
    let mut analyzer = StringsAnalyzer::new();
    analyzer.set_min_string_length(12);
    analyzer.set_require_null_termination(false);
    analyzer.set_string_start_alignment(4);
    analyzer.set_string_end_alignment(2);
    analyzer.set_model_name("Other");
    analyzer.set_search_accessible_memory_blocks(false);
    AbstractAnalyzer::options_changed(&mut analyzer, &options, &db);
    let fresh = StringsAnalyzer::new();
    assert_eq!(analyzer.min_string_length, fresh.min_string_length);
    assert_eq!(analyzer.require_null_end, fresh.require_null_end);
    assert_eq!(analyzer.start_alignment, fresh.start_alignment);
    assert_eq!(analyzer.end_alignment, fresh.end_alignment);
    assert_eq!(analyzer.trigram_file, "StringModel.sng");
    assert!(analyzer.search_only_accessible_mem_blocks);

    // and the options' values are taken
    options.enums.insert(
        "Minimum String Length".to_string(),
        EnumOptionValue { class_name: MIN_STRING_LEN_CLASS.to_string(), name: "LEN_9".to_string() },
    );
    options.enums.insert(
        "String Start Alignment".to_string(),
        EnumOptionValue { class_name: ALIGNMENT_CLASS.to_string(), name: "ALIGN_4".to_string() },
    );
    options.ints.insert("String end alignment".to_string(), 0);
    options.bools.insert("Require Null Termination for String".to_string(), false);
    options.bools.insert("Force Model Reload".to_string(), true);
    options.bools.insert("Create Strings Containing References".to_string(), false);
    options.bools.insert("Create Strings Containing Existing Strings".to_string(), false);
    options.bools.insert("Search Only in Accessible Memory Blocks".to_string(), false);
    options.strings.insert("Model File".to_string(), "Mine".to_string());
    AbstractAnalyzer::options_changed(&mut analyzer, &options, &db);
    assert_eq!(analyzer.min_string_length, 9);
    assert_eq!(analyzer.start_alignment, 4);
    assert_eq!(analyzer.end_alignment, 1);
    assert!(!analyzer.require_null_end && analyzer.force_model_reload);
    assert!(!analyzer.allow_string_creation_with_offcut_references);
    assert!(!analyzer.allow_string_creation_with_existing_substring);
    assert!(!analyzer.search_only_accessible_mem_blocks);
    assert_eq!((analyzer.model_name.as_str(), analyzer.trigram_file.as_str()), ("Mine", "Mine.sng"));
}

#[test]
fn a_program_with_memory_can_be_analyzed() {
    let test = "a_program_with_memory_can_be_analyzed";
    let (Some(with), Some(without)) = (program(test, UNKNOWN_ERROR), x86_program(test, &[])) else { return };
    let analyzer: &dyn Analyzer = &StringsAnalyzer::new();
    assert!(analyzer.can_analyze(&with));
    assert!(!analyzer.can_analyze(&without));
    assert!(analyzer.get_default_enablement(&with));
}

#[test]
fn a_missing_model_file_fails_the_analysis_with_a_message() {
    let test = "a_missing_model_file_fails_the_analysis_with_a_message";
    let Some(mut db) = program(test, UNKNOWN_ERROR) else { return };
    let mut analyzer = StringsAnalyzer::new();
    analyzer.set_model_name("NoSuchModel");
    let (done, log) = run(&mut analyzer, &mut db);
    assert!(!done);
    let message = "Error accessing string model file: NoSuchModel.sng: Was not able to load the strings model file (NoSuchModel.sng)";
    assert_eq!(log.messages(), [message]);
    assert_eq!(log.get_status(), message);
    assert!(defined(&db).is_empty());
}

#[test]
fn a_string_is_defined_with_its_terminator_and_zero_padding_to_the_end_alignment() {
    let test = "a_string_is_defined_with_its_terminator_and_zero_padding_to_the_end_alignment";
    let Some(mut db) = program(test, UNKNOWN_ERROR) else { return };
    let (done, _) = run(&mut StringsAnalyzer::new(), &mut db);
    assert!(done);
    // 13 characters and a terminator end at 0x100d; two zero bytes pad to a multiple of 4
    assert_eq!(defined(&db), [string(0x1000, 16)]);
}

#[test]
fn padding_is_only_added_where_it_is_zero_and_free() {
    let test = "padding_is_only_added_where_it_is_zero_and_free";
    // a non-zero byte after the terminator: no padding
    let Some(mut db) = program(test, b"Unknown error\0\x01\0\xff\xff\xff\xff\xff\xff\xff\xff\xff") else { return };
    run(&mut StringsAnalyzer::new(), &mut db);
    assert_eq!(defined(&db), [string(0x1000, 14)]);

    // data in the way of the padding: only the string
    let Some(mut db) = program(test, UNKNOWN_ERROR) else { return };
    let byte = crate::program::model::data::byte_data_type::ByteDataType::data_type();
    db.create_data(&at(&db, 0x100f), byte).unwrap();
    run(&mut StringsAnalyzer::new(), &mut db);
    assert_eq!(defined(&db), [string(0x1000, 14), (0x100f, 1, "byte".to_string())]);

    // an end alignment of 1 asks for none, and 2 needs none: 0x100e is aligned
    for alignment in [1, 2] {
        let Some(mut db) = program(test, UNKNOWN_ERROR) else { return };
        let mut analyzer = StringsAnalyzer::new();
        analyzer.set_string_end_alignment(alignment);
        run(&mut analyzer, &mut db);
        assert_eq!(defined(&db), [string(0x1000, 14)], "alignment {alignment}");
    }

    // padding is only for strings that must be null terminated: without the requirement the
    // string (still found with its terminator) ends at it
    let Some(mut db) = program(test, UNKNOWN_ERROR) else { return };
    let mut analyzer = StringsAnalyzer::new();
    analyzer.set_require_null_termination(false);
    run(&mut analyzer, &mut db);
    assert_eq!(defined(&db), [string(0x1000, 14)]);
}

#[test]
fn the_minimum_length_counts_characters_without_the_terminator() {
    let test = "the_minimum_length_counts_characters_without_the_terminator";
    let Some(mut db) = program(test, UNKNOWN_ERROR) else { return };
    let mut analyzer = StringsAnalyzer::new();
    analyzer.set_min_string_length(14); // "Unknown error" is 13 characters
    run(&mut analyzer, &mut db);
    assert!(defined(&db).is_empty());
    analyzer.set_min_string_length(13);
    run(&mut analyzer, &mut db);
    assert_eq!(defined(&db), [string(0x1000, 16)]);
}

#[test]
fn a_run_needs_a_terminator_only_if_required() {
    let test = "a_run_needs_a_terminator_only_if_required";
    let data = b"Unknown error\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff";
    let Some(mut db) = program(test, data) else { return };
    run(&mut StringsAnalyzer::new(), &mut db);
    assert!(defined(&db).is_empty());

    let mut analyzer = StringsAnalyzer::new();
    analyzer.set_require_null_termination(false);
    run(&mut analyzer, &mut db);
    assert_eq!(defined(&db), [string(0x1000, 13)]);
}

#[test]
fn text_the_model_scores_as_noise_is_not_defined() {
    let test = "text_the_model_scores_as_noise_is_not_defined";
    // "xq#7zz" scores -5.60, under the threshold of -3.52 for six characters
    let Some(mut db) = program(test, b"xq#7zz\0\0\xff\xff\xff\xff\xff\xff\xff\xff") else { return };
    let (done, _) = run(&mut StringsAnalyzer::new(), &mut db);
    assert!(done);
    assert!(defined(&db).is_empty());
}

#[test]
fn a_table_of_two_digit_numbers_scores_below_the_threshold_of_its_length() {
    let test = "a_table_of_two_digit_numbers_scores_below_the_threshold_of_its_length";
    // the `"00010203...99"` table of the MSVC runtime's integer printing (`classes-msvc-O2.exe` `140004270`): 200 characters
    // that score -6.57 against the threshold of -6.3 for 100 characters or more, so stock Ghidra leaves them undefined
    let mut data: Vec<u8> = (0..100).flat_map(|n| format!("{n:02}").into_bytes()).collect();
    data.extend_from_slice(b"\0\0\0\0\0\0\0\0\xff\xff\xff\xff\xff\xff\xff\xff");
    let Some(mut db) = program(test, &data) else { return };
    run(&mut StringsAnalyzer::new(), &mut db);
    assert!(defined(&db).is_empty());
}

#[test]
fn a_string_containing_an_existing_string_that_ends_with_it_replaces_it() {
    let test = "a_string_containing_an_existing_string_that_ends_with_it_replaces_it";
    let make = || -> Option<ProgramDB> {
        let db = program(test, UNKNOWN_ERROR)?;
        // "error" and its terminator: 0x1008 to 0x100d, ending where "Unknown error" does
        db.create_data_with_length(&at(&db, 0x1008), StringDataType::data_type(), 6).unwrap();
        Some(db)
    };

    let Some(mut db) = make() else { return };
    assert_eq!(defined(&db), [string(0x1008, 6)]);
    run(&mut StringsAnalyzer::new(), &mut db);
    assert_eq!(defined(&db), [string(0x1000, 16)]);

    // not if the option is off
    let Some(mut db) = make() else { return };
    let mut analyzer = StringsAnalyzer::new();
    analyzer.set_create_string_over_existing_string(false);
    run(&mut analyzer, &mut db);
    assert_eq!(defined(&db), [string(0x1008, 6)]);
}

#[test]
fn existing_data_that_is_not_a_string_ending_with_the_new_one_is_left() {
    let test = "existing_data_that_is_not_a_string_ending_with_the_new_one_is_left";
    // a string that ends before the new one does
    let Some(mut db) = program(test, UNKNOWN_ERROR) else { return };
    db.create_data_with_length(&at(&db, 0x1008), StringDataType::data_type(), 3).unwrap();
    run(&mut StringsAnalyzer::new(), &mut db);
    assert_eq!(defined(&db), [string(0x1008, 3)]);

    // data of another type
    let Some(mut db) = program(test, UNKNOWN_ERROR) else { return };
    let dword = crate::program::model::data::dword_data_type::DWordDataType::data_type();
    db.create_data(&at(&db, 0x100a), dword).unwrap();
    run(&mut StringsAnalyzer::new(), &mut db);
    assert_eq!(defined(&db).len(), 1);
    assert_eq!(defined(&db)[0].0, 0x100a);

    // a string starting at the same address
    let Some(mut db) = program(test, UNKNOWN_ERROR) else { return };
    db.create_data_with_length(&at(&db, 0x1000), StringDataType::data_type(), 14).unwrap();
    run(&mut StringsAnalyzer::new(), &mut db);
    assert_eq!(defined(&db), [string(0x1000, 14)]);
}

#[test]
fn undefined_typed_data_in_the_way_does_not_prevent_a_string() {
    let test = "undefined_typed_data_in_the_way_does_not_prevent_a_string";
    let Some(mut db) = program(test, UNKNOWN_ERROR) else { return };
    let undefined4 = crate::program::model::data::undefined4_data_type::Undefined4DataType::data_type();
    db.create_data(&at(&db, 0x1004), undefined4).unwrap();
    run(&mut StringsAnalyzer::new(), &mut db);
    assert_eq!(defined(&db), [string(0x1000, 16)]);
}

#[test]
fn a_reference_into_the_string_prevents_it_unless_allowed() {
    let test = "a_reference_into_the_string_prevents_it_unless_allowed";
    let make = || -> Option<ProgramDB> {
        let db = program(test, UNKNOWN_ERROR)?;
        let references = db.get_reference_store();
        // to the middle of the string
        references
            .write()
            .unwrap()
            .add_memory_reference(at(&db, 0x2000), at(&db, 0x1004), RefType::Data, SourceType::Default, 0)
            .unwrap();
        Some(db)
    };

    let Some(mut db) = make() else { return };
    let mut analyzer = StringsAnalyzer::new();
    analyzer.set_create_string_over_existing_reference(false);
    run(&mut analyzer, &mut db);
    assert!(defined(&db).is_empty());

    let Some(mut db) = make() else { return };
    run(&mut StringsAnalyzer::new(), &mut db);
    assert_eq!(defined(&db), [string(0x1000, 16)]);

    // a reference to its start is no reason to leave it
    let Some(mut db) = program(test, UNKNOWN_ERROR) else { return };
    db.get_reference_store()
        .write()
        .unwrap()
        .add_memory_reference(at(&db, 0x2000), at(&db, 0x1000), RefType::Data, SourceType::Default, 0)
        .unwrap();
    let mut analyzer = StringsAnalyzer::new();
    analyzer.set_create_string_over_existing_reference(false);
    run(&mut analyzer, &mut db);
    assert_eq!(defined(&db), [string(0x1000, 16)]);
}

#[test]
fn blocks_without_permissions_are_searched_only_if_asked() {
    let test = "blocks_without_permissions_are_searched_only_if_asked";
    let Some(mut db) = program(test, UNKNOWN_ERROR) else { return };
    {
        let memory = db.get_memory();
        let memory = memory.write().unwrap();
        for handle in memory.get_block_handles() {
            let mut block = handle.write().unwrap();
            block.set_read(false);
            block.set_write(false);
            block.set_execute(false);
        }
    }
    run(&mut StringsAnalyzer::new(), &mut db);
    assert!(defined(&db).is_empty());

    let mut analyzer = StringsAnalyzer::new();
    analyzer.set_search_accessible_memory_blocks(false);
    run(&mut analyzer, &mut db);
    assert_eq!(defined(&db), [string(0x1000, 16)]);
}

#[test]
fn only_the_addresses_given_are_searched() {
    let test = "only_the_addresses_given_are_searched";
    let data = b"Unknown error\0\0\0\xff\xffThis program cannot be run in DOS mode.\0\0\xff";
    let Some(mut db) = program(test, data) else { return };
    // 0x1012: "This program cannot be run in DOS mode." is 39 characters + terminator
    let set = AddressSet::from_start_end(at(&db, 0x1010), at(&db, 0x1040));
    let mut log = MessageLog::new();
    let done = AbstractAnalyzer::added(&mut StringsAnalyzer::new(), &mut db, &set, &DummyMonitor, &mut log).unwrap();
    assert!(done);
    let found = defined(&db);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!((found[0].0, found[0].2.as_str()), (0x1012, "string"));
}

#[test]
fn the_analyzer_runs_in_the_default_analysis_after_the_data_analyzers() {
    let test = "the_analyzer_runs_in_the_default_analysis_after_the_data_analyzers";
    let Some(mut db) = program(test, UNKNOWN_ERROR) else { return };
    let manager = crate::app::plugin::core::analysis::auto_analysis::analyze_program(
        &mut db,
        vec![Box::new(StringsAnalyzer::new())],
        &DummyMonitor,
    )
    .unwrap();
    assert_eq!(manager.get_schedulers(AnalyzerType::ByteAnalyzer).len(), 1);
    assert_eq!(defined(&db), [string(0x1000, 16)]);
}
