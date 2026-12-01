use super::*;
use crate::app::plugin::core::analysis::test_support::{x86_program, Block};
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{AddressSet, AddressSetView};
use crate::program::model::data::data_type::DataType;
use crate::program::model::lang::Language;
use crate::program::util::string::FoundString;
use crate::util::task::DummyMonitor;

/// `0x1000`: `ff 'hello' 00 ff 'world!' 00 ff 'tail'` (the last unterminated, at the end of the
/// block).
const DATA: &[u8] = b"\xffhello\0\xffworld!\0\xfftail";

fn program(test: &str, data: &[u8]) -> Option<ProgramDB> {
    x86_program(test, &[Block { name: ".data", start: 0x1000, bytes: data, execute: false }])
}

/// `(offset, length, data type name)` of every string found.
fn search(
    db: &ProgramDB,
    min: i32,
    alignment: i32,
    all_char_sizes: bool,
    null_terminated: bool,
    set: Option<&dyn AddressSetView>,
) -> Vec<(i64, i32, String)> {
    let searcher = StringSearcher::new(db, min, alignment, all_char_sizes, null_terminated);
    let mut found = Vec::new();
    let mut callback = |s: &FoundString| {
        found.push((s.get_address().offset(), s.get_length(), s.get_data_type().get_name()));
    };
    searcher.search(set, &mut callback, true, &DummyMonitor);
    found
}

fn string(offset: i64, length: i32) -> (i64, i32, String) {
    (offset, length, "string".to_string())
}

#[test]
fn null_terminated_strings_are_found_with_their_terminator() {
    let Some(db) = program("null_terminated_strings_are_found_with_their_terminator", DATA) else { return };
    assert_eq!(search(&db, 4, 1, false, true, None), [string(0x1001, 6), string(0x1008, 7)]);
}

#[test]
fn without_the_termination_requirement_a_run_ending_the_block_is_found() {
    let Some(db) = program("without_the_termination_requirement_a_run_ending_the_block_is_found", DATA) else {
        return;
    };
    assert_eq!(
        search(&db, 4, 1, false, false, None),
        [string(0x1001, 6), string(0x1008, 7), string(0x1010, 4)]
    );
}

#[test]
fn a_run_ended_by_another_byte_has_no_terminator() {
    let Some(db) = program("a_run_ended_by_another_byte_has_no_terminator", b"\xffabcde\xff\xff\xff") else {
        return;
    };
    assert!(search(&db, 4, 1, false, true, None).is_empty());
    assert_eq!(search(&db, 4, 1, false, false, None), [string(0x1001, 5)]);
}

#[test]
fn the_minimum_length_does_not_count_the_terminator() {
    let Some(db) = program("the_minimum_length_does_not_count_the_terminator", DATA) else { return };
    // "hello" has 5 characters, "world!" 6
    let offsets = |min| -> Vec<i64> { search(&db, min, 1, false, true, None).iter().map(|f| f.0).collect() };
    assert_eq!(offsets(6), [0x1008]);
    assert_eq!(offsets(5), [0x1001, 0x1008]);
    assert!(offsets(7).is_empty());
}

#[test]
fn the_start_alignment_moves_a_string_to_its_first_aligned_character() {
    let Some(db) = program("the_start_alignment_moves_a_string_to_its_first_aligned_character", DATA) else {
        return;
    };
    // "hello" begins at an odd offset, so a string starts at its "ello"
    assert_eq!(search(&db, 4, 2, false, true, None), [string(0x1002, 5), string(0x1008, 7)]);
    // aligned to 4: "lo" at 4 is too short, and "world!" is at 8
    let offsets: Vec<i64> = search(&db, 4, 4, false, true, None).iter().map(|f| f.0).collect();
    assert_eq!(offsets, [0x1008]);
}

#[test]
fn utf16_strings_are_found_when_all_character_sizes_are_wanted() {
    let Some(db) = program("utf16_strings_are_found_when_all_character_sizes_are_wanted", b"\xffw\0i\0d\0e\0\0\0\xff")
    else {
        return;
    };
    // the one byte matcher sees only single characters between the zero bytes; the 16 bit
    // matcher that starts one byte in sees "wide" and its terminator
    assert_eq!(search(&db, 4, 1, true, true, None), [(0x1001, 10, "unicode".to_string())]);
}

#[test]
fn only_the_given_addresses_of_initialized_memory_are_searched() {
    let Some(db) = program("only_the_given_addresses_of_initialized_memory_are_searched", DATA) else { return };
    let space = db.get_language().get_default_space();
    let at = |offset: i64| crate::program::model::address::Address::new(space.clone(), offset);
    let tail = AddressSet::from_start_end(at(0x1008), at(0x1020));
    assert_eq!(search(&db, 4, 1, false, true, Some(&tail)), [string(0x1008, 7)]);
    let elsewhere = AddressSet::from_start_end(at(0x8000), at(0x8100));
    assert!(search(&db, 4, 1, false, true, Some(&elsewhere)).is_empty());
}

#[test]
fn a_found_string_reads_its_value_from_memory() {
    let Some(db) = program("a_found_string_reads_its_value_from_memory", DATA) else { return };
    let searcher = StringSearcher::new(&db, 4, 1, false, true);
    let memory = crate::program::model::listing::Program::get_memory(&db).unwrap();
    let mut values = Vec::new();
    let mut callback = |s: &FoundString| values.push(s.get_string(&memory));
    searcher.search(None, &mut callback, true, &DummyMonitor);
    assert_eq!(values, [Some("hello".to_string()), Some("world!".to_string())]);
}
