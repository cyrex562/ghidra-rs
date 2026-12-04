//! `ClearFlowAndRepairCmd` over hand-assembled x86-64 programs (the Ghidra distribution's
//! language; the tests pass vacuously, with a message, when it is absent).

use std::sync::Arc;

use super::*;
use crate::app::cmd::function::create_function_cmd::function_at;
use crate::app::plugin::core::clear::clear_cmd::tests::{
    add_bookmark, at, bookmark_count, disassemble, has_data, has_instruction, program_with, range,
};
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::pointer_data_type::PointerDataType;
use crate::program::model::lang::sleigh::SleighLanguage;
use crate::program::model::listing::Program;
use crate::util::task::DummyMonitor;

const BAD: &str = "Bad Instruction";

/// x86-64 from the Ghidra distribution, or `None` (the test then passes vacuously).
fn x86() -> Option<Arc<SleighLanguage>> {
    use crate::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution;
    use crate::app::plugin::processors::sleigh::sleigh_language_provider::SleighLanguageProvider;
    use crate::program::model::lang::LanguageID;
    use crate::program::util::default_language_service::DefaultLanguageService;
    let dist = require_ghidra_distribution("clear_flow_and_repair_cmd")?;
    let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
    Some(service.get_sleigh_language(&LanguageID::new("x86:LE:64:default").unwrap()).unwrap())
}

/// Code at 0x405000 whose call is to a function that never returns, so what follows it is bad
/// flow:
///
/// ```text
/// 0x405000: call 0x405030
/// 0x405005: mov eax,1       <- bad flow from here
/// 0x40500a: jz 0x405010
/// 0x40500c: xor eax,eax
/// 0x40500e: ret
/// 0x405010: ret
/// 0x405020: jmp 0x405010    (code outside the bad flow)
/// 0x405030: xor eax,eax     (the callee)
/// 0x405032: ret
/// ```
fn bad_flow_code() -> Vec<u8> {
    let mut code = vec![0xcc; 0x40];
    code[0x00..0x05].copy_from_slice(&[0xe8, 0x2b, 0, 0, 0]);
    code[0x05..0x0a].copy_from_slice(&[0xb8, 1, 0, 0, 0]);
    code[0x0a..0x0c].copy_from_slice(&[0x74, 0x04]);
    code[0x0c..0x0e].copy_from_slice(&[0x31, 0xc0]);
    code[0x0e] = 0xc3;
    code[0x10] = 0xc3;
    code[0x20..0x22].copy_from_slice(&[0xeb, 0xee]);
    code[0x30..0x33].copy_from_slice(&[0x31, 0xc0, 0xc3]);
    code
}

/// The bad-flow program with only the caller and callee disassembled (the call's flow follows
/// into the bad code too), plus the outside jump when `with_outside_jump`.
fn bad_flow_program(language: Arc<SleighLanguage>, with_outside_jump: bool) -> ProgramDB {
    let entries: &[i64] = if with_outside_jump { &[0x405000, 0x405020] } else { &[0x405000] };
    program_with(language, 0x405000, &bad_flow_code(), entries, true)
}

fn bad_flow_instructions() -> [i64; 5] {
    [0x405005, 0x40500a, 0x40500c, 0x40500e, 0x405010]
}

fn one(program: &ProgramDB, offset: i64) -> AddressSet {
    AddressSet::from_address(at(program, offset))
}

fn run(cmd: &mut ClearFlowAndRepairCmd, program: &ProgramDB) {
    assert!(cmd.apply(program, &DummyMonitor));
}

#[test]
fn the_bad_flow_program_is_disassembled_as_described() {
    let Some(language) = x86() else { return };
    let program = bad_flow_program(language, true);
    for offset in [0x405000, 0x405005, 0x40500a, 0x40500c, 0x40500e, 0x405010, 0x405020, 0x405030, 0x405032] {
        assert!(has_instruction(&program, offset), "{offset:#x}");
    }
    assert!(!program.references_from(&at(&program, 0x40500a)).is_empty());
}

#[test]
fn clearing_the_bad_flow_after_a_call_keeps_the_call_and_the_callee() {
    let Some(language) = x86() else { return };
    let program = bad_flow_program(language, false);
    let protected = one(&program, 0x405000);
    let mut cmd = ClearFlowAndRepairCmd::with_protected(one(&program, 0x405005), Some(protected), false, false, false);
    run(&mut cmd, &program);

    for offset in bad_flow_instructions() {
        assert!(!has_instruction(&program, offset), "{offset:#x} is cleared");
    }
    assert!(has_instruction(&program, 0x405000), "the protected call stays");
    assert!(has_instruction(&program, 0x405030));
    assert!(has_instruction(&program, 0x405032));
    // the references from the cleared code went with it
    assert!(program.references_from(&at(&program, 0x40500a)).is_empty());
    assert!(program.references_to(&at(&program, 0x40500c)).is_empty());
    assert!(program.references_to(&at(&program, 0x405010)).is_empty());
    // the call's own references are untouched
    assert!(program.references_from(&at(&program, 0x405000)).iter().any(|r| r.to_address() == at(&program, 0x405030)));
    let clear_set = cmd.get_clear_set().unwrap();
    assert!(clear_set.contains(&at(&program, 0x40500e)));
    assert!(!clear_set.contains(&at(&program, 0x405000)));
}

#[test]
fn a_protected_location_inside_the_flow_is_not_cleared() {
    let Some(language) = x86() else { return };
    let program = bad_flow_program(language, false);
    let mut cmd = ClearFlowAndRepairCmd::with_protected(
        one(&program, 0x405005),
        Some(one(&program, 0x40500c)),
        false,
        false,
        false,
    );
    run(&mut cmd, &program);

    assert!(!has_instruction(&program, 0x405005));
    assert!(!has_instruction(&program, 0x40500a));
    assert!(!has_instruction(&program, 0x405010));
    // the protected block, and what is only reached through it, stays
    assert!(has_instruction(&program, 0x40500c));
    assert!(has_instruction(&program, 0x40500e));
}

#[test]
fn a_location_still_reached_from_outside_the_flow_is_not_cleared() {
    let Some(language) = x86() else { return };
    let program = bad_flow_program(language, true);
    let mut cmd =
        ClearFlowAndRepairCmd::with_protected(one(&program, 0x405005), Some(one(&program, 0x405000)), false, false, false);
    run(&mut cmd, &program);

    for offset in [0x405005, 0x40500a, 0x40500c, 0x40500e] {
        assert!(!has_instruction(&program, offset), "{offset:#x} is cleared");
    }
    // 0x405010 is also the target of the jump at 0x405020
    assert!(has_instruction(&program, 0x405010));
    assert!(has_instruction(&program, 0x405020));
    assert!(program.references_to(&at(&program, 0x405010)).iter().any(|r| r.from_address() == at(&program, 0x405020)));
}

/// The bad flow reaches a function entry that something outside it also refers to by data (so it
/// is neither pruned as flow from outside nor cleared as only-dereferenced code).
fn function_entry_flow(language: Arc<SleighLanguage>, name_source: SourceType) -> ProgramDB {
    let program = bad_flow_program(language, false);
    let mut create = CreateFunctionCmd::with_entry(Some("fn_at_target"), at(&program, 0x405010), None, name_source, false, false);
    assert!(create.apply(&program, &DummyMonitor));
    program
        .get_reference_store()
        .write()
        .unwrap()
        .add_memory_reference(at(&program, 0x405020), at(&program, 0x405010), RefType::Data, SourceType::Analysis, 0)
        .unwrap();
    let mut cmd =
        ClearFlowAndRepairCmd::with_protected(one(&program, 0x405005), Some(one(&program, 0x405000)), false, false, false);
    run(&mut cmd, &program);
    program
}

#[test]
fn an_imported_function_entry_is_not_cleared() {
    let Some(language) = x86() else { return };
    let program = function_entry_flow(language, SourceType::Imported);
    assert!(!has_instruction(&program, 0x405005));
    assert!(!has_instruction(&program, 0x40500c));
    assert!(has_instruction(&program, 0x405010));
    assert!(function_at(&program, &at(&program, 0x405010)).is_some());
}

#[test]
fn a_function_entry_named_by_default_is_cleared_with_the_flow() {
    let Some(language) = x86() else { return };
    let program = function_entry_flow(language, SourceType::Default);
    assert!(!has_instruction(&program, 0x405010));
    assert!(function_at(&program, &at(&program, 0x405010)).is_none());
}

#[test]
fn labels_in_the_cleared_flow_go_only_when_asked() {
    let Some(language) = x86() else { return };
    for clear_labels in [false, true] {
        let program = bad_flow_program(language.clone(), false);
        program
            .get_symbol_table()
            .write()
            .unwrap()
            .create_label(&at(&program, 0x40500c), "inner", SourceType::UserDefined)
            .unwrap();
        let mut cmd =
            ClearFlowAndRepairCmd::with_protected(one(&program, 0x405005), Some(one(&program, 0x405000)), false, clear_labels, false);
        run(&mut cmd, &program);
        let symbols = program.get_symbol_table();
        let symbols = symbols.read().unwrap();
        let labels = symbols.get_symbols(&at(&program, 0x40500c)).unwrap();
        assert_eq!(labels.is_empty(), clear_labels, "clear_labels = {clear_labels}");
    }
}

#[test]
fn bad_flow_bookmarks_are_cleared_with_the_flow() {
    let Some(language) = x86() else { return };
    let program = bad_flow_program(language, false);
    add_bookmark(&program, 0x40500c, bookmark_type::ERROR, BAD);
    add_bookmark(&program, 0x405000, bookmark_type::ERROR, BAD);
    let mut cmd =
        ClearFlowAndRepairCmd::with_protected(one(&program, 0x405005), Some(one(&program, 0x405000)), false, false, true);
    run(&mut cmd, &program);

    assert_eq!(bookmark_count(&program, 0x40500c), 0);
    // the protected location keeps its bookmark
    assert_eq!(bookmark_count(&program, 0x405000), 1);
}

/// The repair that follows the clear re-disassembles what the clear took out when a flow from
/// code that stays still runs into it.
#[test]
fn repair_disassembles_again_the_locations_still_referenced_from_outside() {
    let Some(language) = x86() else { return };
    let program = bad_flow_program(language, false);
    // two starts: the flow into either is repaired (a lone start's own flow is not)
    let mut starts = one(&program, 0x40500c);
    starts.add_address(&at(&program, 0x405010));
    let mut cmd = ClearFlowAndRepairCmd::for_set(starts, false, false, true);
    run(&mut cmd, &program);

    // the jz at 0x40500a stays, and falls through to and jumps to what was cleared
    for offset in bad_flow_instructions() {
        assert!(has_instruction(&program, offset), "{offset:#x} is disassembled again");
    }
    assert!(program.references_to(&at(&program, 0x405010)).iter().any(|r| r.from_address() == at(&program, 0x40500a)));
}

#[test]
fn repair_does_not_redisassemble_the_flow_into_a_lone_start() {
    let Some(language) = x86() else { return };
    let program = bad_flow_program(language, false);
    let mut cmd = ClearFlowAndRepairCmd::new(at(&program, 0x40500c), false, false, true);
    run(&mut cmd, &program);

    // the jz falls through into the cleared start, which the command was asked to clear
    assert!(has_instruction(&program, 0x40500a));
    assert!(!has_instruction(&program, 0x40500c));
    assert!(!has_instruction(&program, 0x40500e));
}

#[test]
fn without_repair_nothing_is_disassembled_again() {
    let Some(language) = x86() else { return };
    let program = bad_flow_program(language, false);
    let mut starts = one(&program, 0x40500c);
    starts.add_address(&at(&program, 0x405010));
    let mut cmd = ClearFlowAndRepairCmd::for_set(starts, false, false, false);
    run(&mut cmd, &program);

    assert!(has_instruction(&program, 0x40500a));
    assert!(!has_instruction(&program, 0x40500c));
    assert!(!has_instruction(&program, 0x405010));
}

#[test]
fn repair_fixes_the_body_of_the_function_around_the_cleared_code() {
    let Some(language) = x86() else { return };
    let program = bad_flow_program(language, false);
    let mut first = CreateFunctionCmd::for_entry(at(&program, 0x405000));
    assert!(first.apply(&program, &DummyMonitor));
    // a function wrongly made inside the first one's body takes the bytes it covers from it
    let mut inner = CreateFunctionCmd::for_entry(at(&program, 0x40500c));
    assert!(inner.apply(&program, &DummyMonitor));
    let full = {
        let mut body = range(&program, 0x405000, 0x40500e);
        body.add_address(&at(&program, 0x405010));
        body
    };
    let shrunk = function_at(&program, &at(&program, 0x405000)).unwrap().body().clone();
    assert!(!shrunk.contains(&at(&program, 0x40500c)), "the inner function took 0x40500c");

    // (a start that is a function entry is left to the flow into it, so the starts are the two
    // places before it)
    let mut starts = one(&program, 0x405005);
    starts.add_address(&at(&program, 0x405010));
    let mut cmd = ClearFlowAndRepairCmd::for_set(starts, false, false, true);
    run(&mut cmd, &program);

    assert!(function_at(&program, &at(&program, 0x40500c)).is_none(), "the inner function is gone");
    let repaired = function_at(&program, &at(&program, 0x405000)).unwrap();
    assert_eq!(*repaired.body(), full);
    assert_eq!(program.get_function_store().read().unwrap().function_count(), 1);
}

#[test]
fn repair_creates_the_function_a_subroutine_lacks() {
    let Some(language) = x86() else { return };
    let program = bad_flow_program(language, false);
    assert_eq!(program.get_function_store().read().unwrap().function_count(), 0);
    let mut starts = one(&program, 0x40500c);
    starts.add_address(&at(&program, 0x405010));
    let mut cmd = ClearFlowAndRepairCmd::for_set(starts, false, false, true);
    run(&mut cmd, &program);

    let created = function_at(&program, &at(&program, 0x405000)).expect("a function at the subroutine's entry");
    assert!(created.body().contains(&at(&program, 0x40500c)));
    assert!(created.body().contains(&at(&program, 0x405010)));
}

/// ```text
/// 0x407000: mov eax,1
/// 0x407005: nop ...          (undefined until repaired)
/// 0x4070xx: ret              (the clear start)
/// ```
fn gap_program(language: Arc<SleighLanguage>, ret_at: usize) -> ProgramDB {
    let mut code = vec![0x90; 0x20];
    code[0..5].copy_from_slice(&[0xb8, 1, 0, 0, 0]);
    code[ret_at] = 0xc3;
    // (disassembly follows the fall-through, so the whole run is code; take the gap back out)
    let program = program_with(language, 0x407000, &code, &[0x407000], false);
    assert!(has_instruction(&program, 0x407000 + ret_at as i64));
    undefine(&program, 0x407005, 0x407000 + ret_at as i64 - 1);
    program
}

/// Clears the code units over `start..=end`, leaving undefined bytes.
fn undefine(program: &ProgramDB, start: i64, end: i64) {
    program.get_listing_store().write().unwrap().clear_code_units(&at(program, start), &at(program, end));
}

#[test]
fn the_fall_through_search_looks_back_over_at_most_12_undefined_bytes() {
    let Some(language) = x86() else { return };
    // 11 undefined bytes between the mov and the ret: the mov's fall-through is found
    let near = gap_program(language.clone(), 0x10);
    let mut cmd = ClearFlowAndRepairCmd::new(at(&near, 0x407010), false, false, true);
    run(&mut cmd, &near);
    assert!(has_instruction(&near, 0x407005), "the fall-through from the mov was repaired");

    // 12 undefined bytes: the search gives up before reaching the mov
    let far = gap_program(language, 0x11);
    assert!(has_instruction(&far, 0x407011));
    let mut cmd = ClearFlowAndRepairCmd::new(at(&far, 0x407011), false, false, true);
    run(&mut cmd, &far);
    assert!(!has_instruction(&far, 0x407005));
    assert!(!has_instruction(&far, 0x407011));
}

/// ```text
/// 0x408000: pointer to 0x408020
/// 0x408020: ret
/// 0x408030: ret             (not disassembled)
/// ```
fn pointer_program(language: Arc<SleighLanguage>) -> ProgramDB {
    let mut code = vec![0xcc; 0x40];
    code[0..8].copy_from_slice(&0x408020u64.to_le_bytes());
    code[0x20] = 0xc3;
    code[0x30] = 0xc3;
    let program = program_with(language, 0x408000, &code, &[], false);
    disassemble(&program, 0x408020, false);
    let pointer = PointerDataType::new_with(None::<Arc<dyn DataType>>, 8, None).unwrap();
    program.create_data(&at(&program, 0x408000), Arc::new(pointer)).unwrap();
    program
}

#[test]
fn clearing_a_pointer_clears_the_code_only_it_refers_to() {
    let Some(language) = x86() else { return };
    let program = pointer_program(language);
    assert!(has_data(&program, 0x408000) && has_instruction(&program, 0x408020));
    let mut cmd = ClearFlowAndRepairCmd::new(at(&program, 0x408000), true, false, false);
    run(&mut cmd, &program);
    assert!(!has_data(&program, 0x408000));
    assert!(!has_instruction(&program, 0x408020));
}

/// `repairFlowsInto` hands the sources of the data references to the cleared code to the analysis
/// (`analysisMgr.codeDefined(dataRefSet)`), so the `Reference` analyzer looks at what the pointer
/// refers to again. A flow reference to the cleared code is disassembled at once instead.
#[test]
fn repair_reports_the_sources_of_data_references_to_the_cleared_code() {
    let Some(language) = x86() else { return };
    let program = pointer_program(language);
    // a second start, so that the repair does not skip the data reference to the first one
    disassemble(&program, 0x408030, false);
    let _ = Program::take_analysis_changes(&program);
    let mut starts = one(&program, 0x408020);
    starts.add_address(&at(&program, 0x408030));
    let mut cmd = ClearFlowAndRepairCmd::for_set(starts, false, false, true);
    run(&mut cmd, &program);

    assert!(!has_instruction(&program, 0x408020), "the code the pointer refers to is cleared");
    let changes = Program::take_analysis_changes(&program);
    assert!(changes.code_added.contains(&at(&program, 0x408000)), "the pointer's cell is reported as code defined");
}

#[test]
fn repair_does_not_report_a_data_reference_to_the_lone_start() {
    let Some(language) = x86() else { return };
    let program = pointer_program(language);
    let _ = Program::take_analysis_changes(&program);
    let mut cmd = ClearFlowAndRepairCmd::new(at(&program, 0x408020), false, false, true);
    run(&mut cmd, &program);

    // the start the command was asked to clear is not repaired: a data reference that is neither a read nor a write
    // to it is not analyzed again
    assert!(!has_instruction(&program, 0x408020));
    let changes = Program::take_analysis_changes(&program);
    assert!(!changes.code_added.contains(&at(&program, 0x408000)));
}

#[test]
fn clearing_flow_without_clearing_data_keeps_the_data() {
    let Some(language) = x86() else { return };
    let program = pointer_program(language);
    let mut cmd = ClearFlowAndRepairCmd::new(at(&program, 0x408000), false, false, false);
    run(&mut cmd, &program);
    assert!(has_data(&program, 0x408000), "the data stays");
    assert!(!has_instruction(&program, 0x408020), "the code it referred to is still cleared");
}

#[test]
fn a_start_inside_an_instruction_clears_the_whole_instruction_flow() {
    let Some(language) = x86() else { return };
    let program = bad_flow_program(language, false);
    // 0x405007 is in the middle of the mov at 0x405005
    let mut cmd = ClearFlowAndRepairCmd::with_protected(one(&program, 0x405007), Some(one(&program, 0x405000)), false, false, false);
    run(&mut cmd, &program);
    for offset in bad_flow_instructions() {
        assert!(!has_instruction(&program, offset), "{offset:#x} is cleared");
    }
}

#[test]
fn an_undefined_start_is_reported_cleared() {
    let Some(language) = x86() else { return };
    let program = bad_flow_program(language, false);
    let mut cmd = ClearFlowAndRepairCmd::new(at(&program, 0x405015), false, false, false);
    run(&mut cmd, &program);
    assert!(cmd.get_clear_set().unwrap().contains(&at(&program, 0x405015)));
    assert!(has_instruction(&program, 0x405005), "nothing else is touched");
}

/// ```text
/// 0x406000: mov eax,1
/// 0x406005: (undefined)
/// 0x406010: jmp 0x406021
/// 0x406021: (undefined, offcut)
/// ```
fn bookmark_program(language: Arc<SleighLanguage>) -> ProgramDB {
    let mut code = vec![0xcc; 0x30];
    code[0..5].copy_from_slice(&[0xb8, 1, 0, 0, 0]);
    code[0x10..0x12].copy_from_slice(&[0xeb, 0x0f]);
    let program = program_with(language, 0x406000, &code, &[0x406000, 0x406010], false);
    assert!(has_instruction(&program, 0x406000) && has_instruction(&program, 0x406010));
    // (disassembly follows the fall-through, so the bytes after the mov are code; take them out)
    undefine(&program, 0x406005, 0x40600f);
    program
}

#[test]
fn clearing_bad_bookmarks_in_a_set_removes_those_in_it_and_where_it_falls_through() {
    let Some(language) = x86() else { return };
    let program = bookmark_program(language);
    // a bad-instruction bookmark where the mov falls through into undefined bytes
    add_bookmark(&program, 0x406005, bookmark_type::ERROR, BAD);
    // bookmarks that are not bad-instruction errors stay
    add_bookmark(&program, 0x406005, bookmark_type::ERROR, "Other");
    add_bookmark(&program, 0x406005, bookmark_type::NOTE, BAD);
    // one inside the set
    add_bookmark(&program, 0x406000, bookmark_type::ERROR, BAD);
    clear_bad_bookmarks_in_set(&program, &range(&program, 0x406000, 0x406004), &DummyMonitor).unwrap();
    assert_eq!(bookmark_count(&program, 0x406000), 0);
    assert_eq!(bookmark_count(&program, 0x406005), 2);
}

#[test]
fn clearing_bad_bookmarks_in_a_set_removes_those_at_offcut_destinations_nothing_else_flows_to() {
    let Some(language) = x86() else { return };
    let program = bookmark_program(language);
    add_bookmark(&program, 0x406021, bookmark_type::ERROR, BAD);
    clear_bad_bookmarks_in_set(&program, &range(&program, 0x406010, 0x406011), &DummyMonitor).unwrap();
    assert_eq!(bookmark_count(&program, 0x406021), 0);

    // another flow reaches the destination: its bookmark is not a result of this code
    let program = bookmark_program(x86().unwrap());
    add_bookmark(&program, 0x406021, bookmark_type::ERROR, BAD);
    program
        .get_reference_store()
        .write()
        .unwrap()
        .add_memory_reference(at(&program, 0x406000), at(&program, 0x406021), RefType::UnconditionalJump, SourceType::Analysis, 0)
        .unwrap();
    clear_bad_bookmarks_in_set(&program, &range(&program, 0x406010, 0x406011), &DummyMonitor).unwrap();
    assert_eq!(bookmark_count(&program, 0x406021), 1);
}

#[test]
fn clearing_bad_bookmarks_in_a_range_removes_only_the_disassemblers_errors() {
    let Some(language) = x86() else { return };
    let program = bookmark_program(language);
    add_bookmark(&program, 0x406001, bookmark_type::ERROR, BAD);
    add_bookmark(&program, 0x406001, bookmark_type::WARNING, BAD);
    add_bookmark(&program, 0x406006, bookmark_type::ERROR, BAD);
    clear_bad_bookmarks(&program, &at(&program, 0x406000), &at(&program, 0x406004), &DummyMonitor).unwrap();
    assert_eq!(bookmark_count(&program, 0x406001), 1);
    assert_eq!(bookmark_count(&program, 0x406006), 1);
}

#[test]
fn a_cancelled_command_reports_failure_and_leaves_no_clear_set() {
    let Some(language) = x86() else { return };
    let program = bad_flow_program(language, false);
    struct Cancelled;
    impl TaskMonitor for Cancelled {
        fn is_cancelled(&self) -> bool {
            true
        }
        fn set_show_progress_value(&self, _show: bool) {}
        fn set_message(&self, _message: &str) {}
        fn get_message(&self) -> String {
            String::new()
        }
        fn set_progress(&self, _value: i64) {}
        fn initialize(&self, _max: i64) {}
        fn set_maximum(&self, _max: i64) {}
        fn get_maximum(&self) -> i64 {
            0
        }
        fn set_indeterminate(&self, _indeterminate: bool) {}
        fn is_indeterminate(&self) -> bool {
            false
        }
        fn check_cancelled(&self) -> Result<(), CancelledException> {
            Err(CancelledException::default())
        }
        fn increment_progress(&self, _amount: i64) {}
        fn get_progress(&self) -> i64 {
            0
        }
        fn cancel(&self) {}
        fn add_cancelled_listener(&self, _listener: Box<dyn crate::util::task::CancelledListener>) {}
        fn remove_cancelled_listener(&self, _listener: &dyn crate::util::task::CancelledListener) {}
        fn set_cancel_enabled(&self, _enabled: bool) {}
        fn is_cancel_enabled(&self) -> bool {
            true
        }
        fn clear_cancelled(&self) {}
    }
    let mut cmd = ClearFlowAndRepairCmd::new(at(&program, 0x405005), false, false, false);
    assert!(!cmd.apply(&program, &Cancelled));
    assert!(cmd.get_clear_set().is_none());
    assert!(has_instruction(&program, 0x405005), "nothing was cleared");
}
