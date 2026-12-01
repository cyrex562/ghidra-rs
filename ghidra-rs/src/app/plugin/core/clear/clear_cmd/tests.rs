//! `ClearCmd` over hand-assembled programs on the toy sleigh language (always available). The
//! program builders here are shared with the `ClearFlowAndRepairCmd` tests.

use std::sync::Arc;

use super::*;
use crate::app::cmd::disassemble::disassemble_command::DisassembleCommand;
use crate::app::cmd::function::create_function_cmd::{function_at, CreateFunctionCmd};
use crate::app::plugin::processors::sleigh::sleigh_instruction_prototype::decode_tests;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::pointer_data_type::PointerDataType;
use crate::program::model::lang::language::Language;
use crate::program::model::lang::sleigh::SleighLanguage;
use crate::program::model::listing::bookmark_type;
use crate::program::model::symbol::RefType;
use crate::util::task::DummyMonitor;

pub(crate) fn toy() -> Arc<SleighLanguage> {
    decode_tests::language()
}

pub(crate) fn at(program: &ProgramDB, offset: i64) -> Address {
    Address::new(program.get_language().get_default_space(), offset)
}

pub(crate) fn range(program: &ProgramDB, start: i64, end: i64) -> AddressSet {
    AddressSet::from_start_end(at(program, start), at(program, end))
}

/// A program with `code` at `base`, disassembled (following flow when `follow_flow`) from each
/// of `entries`.
pub(crate) fn program_with(
    language: Arc<SleighLanguage>,
    base: i64,
    code: &[u8],
    entries: &[i64],
    follow_flow: bool,
) -> ProgramDB {
    let program = ProgramDB::new("clear".into(), language.clone()).unwrap();
    let start = Address::new(language.get_default_space(), base);
    program
        .get_memory()
        .write()
        .unwrap()
        .create_initialized_block("code", &start, Some(&mut &code[..]), code.len() as i64, None, false)
        .unwrap();
    for entry in entries {
        disassemble(&program, *entry, follow_flow);
    }
    program
}

pub(crate) fn disassemble(program: &ProgramDB, offset: i64, follow_flow: bool) {
    let mut cmd = DisassembleCommand::new(at(program, offset), None, follow_flow);
    assert!(cmd.apply(program, &DummyMonitor));
}

pub(crate) fn has_instruction(program: &ProgramDB, offset: i64) -> bool {
    program.get_listing_store().read().unwrap().instruction_at(&at(program, offset)).is_some()
}

pub(crate) fn has_data(program: &ProgramDB, offset: i64) -> bool {
    program.defined_data_at(&at(program, offset)).is_some()
}

pub(crate) fn bookmark_count(program: &ProgramDB, offset: i64) -> usize {
    program.get_bookmark_store().read().unwrap().get_bookmarks(&at(program, offset)).len()
}

pub(crate) fn add_bookmark(program: &ProgramDB, offset: i64, type_name: &str, category: &str) {
    program.get_bookmark_store().write().unwrap().set_bookmark(&at(program, offset), type_name, category, "test");
}

/// ```text
/// 0x1000: bz r0, 0x1006
/// 0x1002: mov r1, 0x2a
/// 0x1004: jmp 0x1008
/// 0x1006: add r1, r0
/// 0x1008: ret
/// 0x1010: a 4-byte pointer to 0x1008
/// ```
fn toy_program() -> ProgramDB {
    let mut code = vec![0x70, 0x04, 0x11, 0x2a, 0x20, 0x02, 0x61, 0x00, 0x31, 0x00];
    code.resize(0x10, 0);
    code.extend_from_slice(&0x1008u32.to_le_bytes());
    code.resize(0x20, 0);
    let program = program_with(toy(), 0x1000, &code, &[0x1000], true);
    let pointer = PointerDataType::new_with(None::<Arc<dyn DataType>>, 4, None).unwrap();
    program.create_data(&at(&program, 0x1010), Arc::new(pointer)).unwrap();
    program
}

fn options_for(types: &[ClearType]) -> ClearOptions {
    let mut options = ClearOptions::with_default_state(false);
    for t in types {
        options.set_should_clear(*t, true);
    }
    options
}

fn clear(program: &ProgramDB, view: AddressSet, options: ClearOptions) {
    assert!(ClearCmd::new(view, options).apply(program, &DummyMonitor));
}

#[test]
fn the_test_program_has_the_code_and_data_the_tests_expect() {
    let program = toy_program();
    for offset in [0x1000, 0x1002, 0x1004, 0x1006, 0x1008] {
        assert!(has_instruction(&program, offset), "{offset:#x}");
    }
    assert!(has_data(&program, 0x1010));
}

#[test]
fn clearing_code_clears_instructions_and_data_and_their_references() {
    let program = toy_program();
    assert!(!program.references_from(&at(&program, 0x1004)).is_empty());
    assert!(!program.references_from(&at(&program, 0x1010)).is_empty());
    assert!(ClearCmd::code_only(range(&program, 0x1000, 0x1013)).apply(&program, &DummyMonitor));
    for offset in [0x1000, 0x1002, 0x1004, 0x1006, 0x1008] {
        assert!(!has_instruction(&program, offset), "{offset:#x}");
    }
    assert!(!has_data(&program, 0x1010));
    assert!(program.references_from(&at(&program, 0x1004)).is_empty());
    assert!(program.references_from(&at(&program, 0x1010)).is_empty());
}

#[test]
fn clearing_only_part_of_the_range_leaves_the_rest() {
    let program = toy_program();
    clear(&program, range(&program, 0x1000, 0x1003), options_for(&[ClearType::Instructions, ClearType::Data]));
    assert!(!has_instruction(&program, 0x1000));
    assert!(!has_instruction(&program, 0x1002));
    assert!(has_instruction(&program, 0x1004));
    assert!(has_data(&program, 0x1010));
    // the references from the cleared instructions went, those of the others stay
    assert!(program.references_from(&at(&program, 0x1000)).is_empty());
    assert!(!program.references_from(&at(&program, 0x1004)).is_empty());
}

#[test]
fn clearing_instructions_alone_leaves_the_data() {
    let program = toy_program();
    clear(&program, range(&program, 0x1000, 0x101f), options_for(&[ClearType::Instructions]));
    assert!(!has_instruction(&program, 0x1004));
    assert!(!has_instruction(&program, 0x1008));
    assert!(has_data(&program, 0x1010));
}

#[test]
fn clearing_data_alone_leaves_the_instructions() {
    let program = toy_program();
    clear(&program, range(&program, 0x1000, 0x101f), options_for(&[ClearType::Data]));
    assert!(has_instruction(&program, 0x1000));
    assert!(has_instruction(&program, 0x1008));
    assert!(!has_data(&program, 0x1010));
    assert!(program.references_from(&at(&program, 0x1010)).is_empty());
}

#[test]
fn clearing_a_range_of_more_than_a_chunk_clears_all_of_it() {
    // a ret at the start and at the end of a range several chunks long
    let mut code = vec![0u8; 0x8010];
    code[0] = 0x31;
    code[0x8000] = 0x31;
    let program = program_with(toy(), 0x1000, &code, &[0x1000, 0x9000], false);
    assert!(has_instruction(&program, 0x1000) && has_instruction(&program, 0x9000));
    assert!(ClearCmd::code_only(range(&program, 0x1000, 0x9005)).apply(&program, &DummyMonitor));
    assert!(!has_instruction(&program, 0x1000));
    assert!(!has_instruction(&program, 0x9000));
}

#[test]
fn clearing_a_code_unit_by_range_clears_that_unit() {
    let program = toy_program();
    let mut cmd = ClearCmd::for_range(at(&program, 0x1002), at(&program, 0x1003), options_for(&[ClearType::Instructions]));
    assert!(cmd.apply(&program, &DummyMonitor));
    assert!(!has_instruction(&program, 0x1002));
    assert!(has_instruction(&program, 0x1000));
    assert_eq!(cmd.get_name(), "Clear with Options");
}

#[test]
fn the_code_only_command_has_its_own_name() {
    let program = toy_program();
    assert_eq!(ClearCmd::code_only(range(&program, 0x1000, 0x1001)).get_name(), "Clear code");
}

fn labels_at(program: &ProgramDB, offset: i64) -> Vec<String> {
    let symbols = program.get_symbol_table();
    let symbols = symbols.read().unwrap();
    let found = symbols.get_symbols(&at(program, offset)).unwrap();
    found.iter().filter(|s| s.get_symbol_type() == SymbolType::Label).map(|s| s.get_name().to_string()).collect()
}

#[test]
fn clearing_symbols_deletes_unpinned_labels_only() {
    let program = toy_program();
    {
        let symbols = program.get_symbol_table();
        let mut symbols = symbols.write().unwrap();
        symbols.create_label(&at(&program, 0x1002), "gone", SourceType::UserDefined).unwrap();
        let pinned = symbols.create_label(&at(&program, 0x1004), "kept", SourceType::UserDefined).unwrap();
        symbols.set_symbol_pinned(pinned.get_id(), true).unwrap();
        symbols.create_label(&at(&program, 0x1008), "outside", SourceType::UserDefined).unwrap();
    }
    clear(&program, range(&program, 0x1000, 0x1007), options_for(&[ClearType::Symbols]));
    assert!(labels_at(&program, 0x1002).is_empty());
    assert_eq!(labels_at(&program, 0x1004), vec!["kept"]);
    assert_eq!(labels_at(&program, 0x1008), vec!["outside"]);
    // symbols alone leave the code
    assert!(has_instruction(&program, 0x1002));
}

#[test]
fn clearing_functions_removes_the_ones_entered_in_the_view() {
    let program = toy_program();
    assert!(CreateFunctionCmd::for_entry(at(&program, 0x1000)).apply(&program, &DummyMonitor));
    assert!(CreateFunctionCmd::for_entry(at(&program, 0x1006)).apply(&program, &DummyMonitor));
    // a view over the inside of a function does not remove it; one over the entry does
    clear(&program, range(&program, 0x1001, 0x1003), options_for(&[ClearType::Functions]));
    assert!(function_at(&program, &at(&program, 0x1000)).is_some());
    clear(&program, range(&program, 0x1000, 0x1001), options_for(&[ClearType::Functions]));
    assert!(function_at(&program, &at(&program, 0x1000)).is_none());
    assert!(function_at(&program, &at(&program, 0x1006)).is_some());
    assert!(has_instruction(&program, 0x1000));
}

#[test]
fn clearing_bookmarks_removes_those_in_the_view() {
    let program = toy_program();
    add_bookmark(&program, 0x1002, bookmark_type::ERROR, "Bad Instruction");
    add_bookmark(&program, 0x1002, bookmark_type::NOTE, "mine");
    add_bookmark(&program, 0x1006, bookmark_type::NOTE, "mine");
    clear(&program, range(&program, 0x1000, 0x1003), options_for(&[ClearType::Bookmarks]));
    assert_eq!(bookmark_count(&program, 0x1002), 0);
    assert_eq!(bookmark_count(&program, 0x1006), 1);
    assert!(has_instruction(&program, 0x1002));
}

#[test]
fn clearing_references_clears_only_the_selected_source_types() {
    let program = toy_program();
    {
        let references = program.get_reference_store();
        let mut references = references.write().unwrap();
        for (to, source) in [(0x1010, SourceType::UserDefined), (0x1011, SourceType::Analysis), (0x1012, SourceType::Imported)] {
            references.add_memory_reference(at(&program, 0x1002), at(&program, to), RefType::Data, source, 0).unwrap();
        }
    }
    let sources = |program: &ProgramDB| -> Vec<SourceType> {
        program.references_from(&at(program, 0x1002)).iter().map(|r| r.source()).collect()
    };
    // the bz at 0x1000 has a default reference to its target
    let jump_sources = |program: &ProgramDB| -> Vec<SourceType> {
        program.references_from(&at(program, 0x1000)).iter().map(|r| r.source()).collect()
    };
    assert_eq!(jump_sources(&program), vec![SourceType::Default]);
    assert!(sources(&program).contains(&SourceType::UserDefined));

    clear(&program, range(&program, 0x1000, 0x1003), options_for(&[ClearType::UserReferences, ClearType::ImportReferences]));
    let left = sources(&program);
    assert!(!left.contains(&SourceType::UserDefined));
    assert!(!left.contains(&SourceType::Imported));
    assert!(left.contains(&SourceType::Analysis));
    // the default reference of the bz is not selected either
    assert_eq!(jump_sources(&program), vec![SourceType::Default]);
    assert!(has_instruction(&program, 0x1002));

    clear(&program, range(&program, 0x1000, 0x1003), options_for(&[ClearType::AnalysisReferences, ClearType::DefaultReferences]));
    assert!(sources(&program).is_empty());
    assert!(jump_sources(&program).is_empty());
    assert!(has_instruction(&program, 0x1002));
}

#[test]
fn clearing_nothing_changes_nothing() {
    let program = toy_program();
    clear(&program, range(&program, 0x1000, 0x101f), ClearOptions::with_default_state(false));
    assert!(has_instruction(&program, 0x1000));
    assert!(has_data(&program, 0x1010));
    clear(&program, AddressSet::new(), ClearOptions::new());
    assert!(has_instruction(&program, 0x1000));
}

#[test]
fn clearing_everything_clears_code_functions_symbols_and_bookmarks() {
    let program = toy_program();
    assert!(CreateFunctionCmd::for_entry(at(&program, 0x1000)).apply(&program, &DummyMonitor));
    program.get_symbol_table().write().unwrap().create_label(&at(&program, 0x1004), "lbl", SourceType::UserDefined).unwrap();
    add_bookmark(&program, 0x1004, bookmark_type::NOTE, "mine");
    clear(&program, range(&program, 0x1000, 0x101f), ClearOptions::new());
    assert!(!has_instruction(&program, 0x1000));
    assert!(!has_data(&program, 0x1010));
    assert!(function_at(&program, &at(&program, 0x1000)).is_none());
    assert!(labels_at(&program, 0x1004).is_empty());
    assert_eq!(bookmark_count(&program, 0x1004), 0);
}
