//! `FindNoReturnFunctionsAnalyzer` over hand-assembled x86-64 programs (the Ghidra
//! distribution's language; the tests pass vacuously, with a message, when it is absent).

use super::*;
use crate::app::plugin::core::analysis::test_support::{
    at, disassemble, external_entry, function, function_entries, run_added, x86_program, Block,
};
use crate::app::services::analyzer::Analyzer;
use crate::program::model::symbol::SourceType;

/// Bytes the disassembler cannot decode in 64-bit mode (`PUSH ES`): code that falls into them
/// falls into data.
const JUNK: u8 = 0x06;

/// `call target` at `offset` in `code` (the block starts at 0x1000).
fn put_call(code: &mut [u8], offset: usize, target: usize) {
    let rel = (target as i64 - (0x1000 + offset as i64 + 5)) as i32;
    code[offset] = 0xe8;
    code[offset + 1..offset + 5].copy_from_slice(&rel.to_le_bytes());
}

/// The test program, nothing disassembled yet:
///
/// ```text
/// 0x1000, 0x1010, 0x1020: call F, then junk      0x1100 F: ret
/// 0x1200 G: call F; int3; ret
/// 0x1280 W: call M                                0x1300 M: ret
/// ```
///
/// `edit` changes the bytes before the program is made.
fn program_with(test: &str, edit: impl FnOnce(&mut [u8])) -> Option<ProgramDB> {
    let mut code = vec![JUNK; 0x400];
    for offset in [0x00, 0x10, 0x20] {
        put_call(&mut code, offset, 0x1100);
    }
    code[0x100] = 0xc3;
    put_call(&mut code, 0x200, 0x1100);
    code[0x205] = 0xcc;
    code[0x206] = 0xc3;
    put_call(&mut code, 0x280, 0x1300);
    code[0x300] = 0xc3;
    edit(&mut code);
    x86_program(test, &[Block { name: "text", start: 0x1000, bytes: &code, execute: true }])
}

/// [`program_with`] with `callers` of the three callers of F disassembled, and F.
fn program(test: &str, callers: usize) -> Option<ProgramDB> {
    let program = program_with(test, |_| {})?;
    disassemble(&program, 0x1100);
    for offset in [0x1000, 0x1010, 0x1020].into_iter().take(callers) {
        disassemble(&program, offset);
    }
    Some(program)
}

fn flow_override_at(program: &ProgramDB, offset: i64) -> FlowOverride {
    let listing = program.get_listing_store();
    let listing = listing.read().unwrap();
    let id = listing.instruction_at(&at(program, offset)).expect("instruction");
    listing.record(id).flow_override()
}

fn has_instruction(program: &ProgramDB, offset: i64) -> bool {
    program.get_listing_store().read().unwrap().instruction_at(&at(program, offset)).is_some()
}

fn is_no_return(program: &ProgramDB, offset: i64) -> bool {
    // `Function.hasNoReturn`: a thunk reads the flag of the function it thunks
    function(program, offset)
        .is_some_and(|f| program.get_function_store().read().unwrap().has_no_return(f.id()))
}

fn analyze(analyzer: &mut FindNoReturnFunctionsAnalyzer, program: &mut ProgramDB) -> bool {
    run_added(analyzer, program, None)
}

fn has_bookmark(program: &ProgramDB, offset: i64) -> bool {
    program
        .get_bookmark_store()
        .read()
        .unwrap()
        .get_bookmark(&at(program, offset), bookmark_type::ANALYSIS, "Non-Returning Function")
        .is_some_and(|b| b.comment() == "Non-Returning Function Found")
}

fn create_function(program: &ProgramDB, offset: i64) {
    let entry = at(program, offset);
    program.create_function("f", &entry, &AddressSet::from_address(entry.clone()), SourceType::UserDefined).unwrap();
}

#[test]
fn it_is_the_discovered_non_returning_functions_instruction_analyzer() {
    let analyzer = FindNoReturnFunctionsAnalyzer::new();
    let analyzer: &dyn Analyzer = &analyzer;
    assert_eq!(analyzer.get_name(), "Non-Returning Functions - Discovered");
    assert_eq!(analyzer.get_analysis_type(), AnalyzerType::InstructionAnalyzer);
    // DISASSEMBLY.after().after()
    assert_eq!(analyzer.get_priority().priority(), AnalysisPriority::disassembly().priority() + 2);
    assert!(analyzer.supports_one_time_analysis());
    assert!(analyzer.get_description().starts_with("As code is disassembled"));
}

#[test]
fn it_is_enabled_by_default_unless_the_language_says_otherwise() {
    let Some(program) = program("it_is_enabled_by_default_unless_the_language_says_otherwise", 0) else { return };
    let analyzer = FindNoReturnFunctionsAnalyzer::new();
    assert!(Analyzer::get_default_enablement(&analyzer, &program));
}

#[test]
fn a_function_called_from_three_places_that_fall_into_data_is_no_return() {
    let Some(mut program) = program("a_function_called_from_three_places_that_fall_into_data_is_no_return", 3) else {
        return;
    };
    for offset in [0x1005, 0x1015, 0x1025] {
        assert!(!has_instruction(&program, offset), "junk after the call is not code");
    }
    assert!(function(&program, 0x1100).is_none());
    assert!(analyze(&mut FindNoReturnFunctionsAnalyzer::new(), &mut program));

    // the function is created and marked
    assert_eq!(function_entries(&program), vec![0x1100]);
    assert!(is_no_return(&program, 0x1100));
    // every call site no longer falls through
    for offset in [0x1000, 0x1010, 0x1020] {
        assert_eq!(flow_override_at(&program, offset), FlowOverride::CallReturn, "{offset:#x}");
    }
    // and the function is bookmarked
    assert!(has_bookmark(&program, 0x1100));
}

#[test]
fn bookmarks_are_only_created_when_the_option_is_on() {
    let Some(mut program) = program("bookmarks_are_only_created_when_the_option_is_on", 3) else { return };
    let mut analyzer = FindNoReturnFunctionsAnalyzer::new();
    analyzer.create_bookmarks_enabled = false;
    analyze(&mut analyzer, &mut program);
    assert!(is_no_return(&program, 0x1100));
    assert!(!has_bookmark(&program, 0x1100));
}

#[test]
fn evidence_below_the_threshold_leaves_the_function_returning() {
    let Some(mut program) = program("evidence_below_the_threshold_leaves_the_function_returning", 2) else { return };
    analyze(&mut FindNoReturnFunctionsAnalyzer::new(), &mut program);
    assert!(function(&program, 0x1100).is_none());
    assert_eq!(flow_override_at(&program, 0x1000), FlowOverride::None);
    assert!(!has_bookmark(&program, 0x1100));
}

#[test]
fn a_lower_threshold_accepts_less_evidence() {
    let Some(mut program) = program("a_lower_threshold_accepts_less_evidence", 2) else { return };
    let mut analyzer = FindNoReturnFunctionsAnalyzer::new();
    analyzer.evidence_threshold_functions = 2;
    analyze(&mut analyzer, &mut program);
    assert!(is_no_return(&program, 0x1100));
}

#[test]
fn a_function_defined_right_after_the_call_is_evidence() {
    let Some(mut program) = program_with("a_function_defined_right_after_the_call_is_evidence", |code| {
        for offset in [0x00, 0x10, 0x20] {
            code[offset + 5] = 0xc3;
        }
    }) else {
        return;
    };
    disassemble(&program, 0x1100);
    for offset in [0x1000, 0x1010, 0x1020] {
        disassemble(&program, offset);
        create_function(&program, offset + 5);
    }
    analyze(&mut FindNoReturnFunctionsAnalyzer::new(), &mut program);
    assert!(is_no_return(&program, 0x1100));
    // the functions that follow the calls are not damaged by the repair
    for offset in [0x1005, 0x1015, 0x1025] {
        assert!(function(&program, offset).is_some(), "{offset:#x}");
        assert!(has_instruction(&program, offset), "{offset:#x}");
    }
}

#[test]
fn a_function_that_only_calls_no_return_functions_is_no_return_on_one_call_of_evidence() {
    // the first caller calls W (0x1280) instead of F
    let Some(mut program) = program_with("a_function_that_only_calls_no_return_functions", |code| {
        put_call(code, 0x00, 0x1280);
    }) else {
        return;
    };
    // W calls M (0x1300), which is no-return; as the disassembler leaves it, the call from W
    // does not fall through
    create_function(&program, 0x1300);
    let m = function(&program, 0x1300).unwrap().id();
    program.get_function_store().write().unwrap().set_no_return(m, true);
    disassemble(&program, 0x1300);
    disassemble(&program, 0x1280);
    program.set_flow_override(&at(&program, 0x1280), FlowOverride::CallReturn).unwrap();
    // one indication for W: the call at 0x1000, followed by junk
    disassemble(&program, 0x1000);

    analyze(&mut FindNoReturnFunctionsAnalyzer::new(), &mut program);
    assert!(is_no_return(&program, 0x1280), "W only calls a no-return function");
    assert!(function(&program, 0x1100).is_none(), "F has no evidence");
}

#[test]
fn a_call_followed_by_int3_is_evidence_on_x86_and_the_caller_body_is_trimmed() {
    let Some(mut program) = program("a_call_followed_by_int3_is_evidence_on_x86_and_the_caller_body", 2) else {
        return;
    };
    disassemble(&program, 0x1200);
    assert!(has_instruction(&program, 0x1205), "INT3 follows the call");
    CreateFunctionCmd::for_entry(at(&program, 0x1200)).apply(&program, &DummyMonitor);
    let before = function(&program, 0x1200).expect("G").body().num_addresses();
    assert!(before > 5, "G runs on after its call: {before}");

    let mut analyzer = FindNoReturnFunctionsAnalyzer::new();
    analyzer.repair_damage_enabled = false;
    analyze(&mut analyzer, &mut program);

    assert!(is_no_return(&program, 0x1100));
    assert_eq!(flow_override_at(&program, 0x1200), FlowOverride::CallReturn);
    // the body now ends with the call
    assert_eq!(function(&program, 0x1200).unwrap().body().num_addresses(), 5);
    // repair was off: the INT3 is still code
    assert!(has_instruction(&program, 0x1205));
}

#[test]
fn repair_clears_the_code_after_a_call_to_a_no_return_function() {
    let Some(mut program) = program("repair_clears_the_code_after_a_call_to_a_no_return_function", 2) else { return };
    disassemble(&program, 0x1200);
    assert!(has_instruction(&program, 0x1205));
    analyze(&mut FindNoReturnFunctionsAnalyzer::new(), &mut program);
    assert!(is_no_return(&program, 0x1100));
    assert!(!has_instruction(&program, 0x1205), "the INT3 after the call is cleared");
    assert!(has_instruction(&program, 0x1200), "the call itself stays");
}

#[test]
fn repair_leaves_protected_locations_alone() {
    let Some(mut program) = program("repair_leaves_protected_locations_alone", 2) else { return };
    disassemble(&program, 0x1200);
    // the analysis manager's protected locations, as it publishes them before running analyzers
    program.set_analysis_protected_locations(&AddressSet::from_address(at(&program, 0x1205)));
    analyze(&mut FindNoReturnFunctionsAnalyzer::new(), &mut program);
    assert!(is_no_return(&program, 0x1100));
    assert!(has_instruction(&program, 0x1205), "protected code is not cleared");
}

#[test]
fn repair_leaves_external_entry_points_alone() {
    let Some(mut program) = program("repair_leaves_external_entry_points_alone", 2) else { return };
    disassemble(&program, 0x1200);
    external_entry(&program, 0x1205);
    analyze(&mut FindNoReturnFunctionsAnalyzer::new(), &mut program);
    assert!(is_no_return(&program, 0x1100));
    assert!(has_instruction(&program, 0x1205), "an external entry point is not cleared");
}

#[test]
fn the_analysis_manager_protects_locations_from_the_repair() {
    use crate::app::plugin::core::analysis::auto_analysis_manager::AutoAnalysisManager;
    let Some(mut program) = program("the_analysis_manager_protects_locations_from_the_repair", 2) else { return };
    disassemble(&program, 0x1200);
    let mut manager = AutoAnalysisManager::new();
    manager.add_analyzer(Box::new(FindNoReturnFunctionsAnalyzer::new()), &program).unwrap();
    manager.set_protected_location(&at(&program, 0x1205));
    manager.re_analyze_all(&program, None);
    manager.start_analysis(&mut program, &DummyMonitor, false);
    assert!(is_no_return(&program, 0x1100));
    assert!(has_instruction(&program, 0x1205), "the manager's protected location survives");
}

/// `funcs-O2` imported and analyzed with the default analyzers: `die` (which ends in a call to
/// `exit`) is no-return and `main` (whose last instruction is the call to `die`) ends at that
/// call, with the bodies stock Ghidra computes.
#[test]
fn funcs_o2_die_is_no_return_and_main_ends_at_the_call_to_it() {
    use crate::app::plugin::core::analysis::auto_analysis::{analyze_program, default_analyzers};
    use crate::app::plugin::core::analysis::parity::{parse_functions_tsv, rows_from_store};
    use crate::program::disassemble::disassembler::listing_tests::load_funcs_fixture;

    let Some((program, dyn_program, _entry)) =
        load_funcs_fixture("funcs-O2", "funcs_o2_die_is_no_return_and_main_ends_at_the_call_to_it")
    else {
        return;
    };
    drop(dyn_program);
    let Ok(mut program) = std::sync::Arc::try_unwrap(program) else { panic!("the loader kept the program") };
    // the importer records the loader's name once the load is done
    program.set_executable_format(crate::app::util::opinion::elf_loader::ELF_NAME);
    analyze_program(&mut program, default_analyzers(), &DummyMonitor).unwrap();

    let golden_text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/elf/funcs-O2.ghidra-functions.tsv"),
    )
    .unwrap();
    let golden = parse_functions_tsv(&golden_text).unwrap();
    let ours = {
        let functions = program.get_function_store();
        let functions = functions.read().unwrap();
        let externals = program.get_external_store();
        let externals = externals.read().unwrap();
        let symbols = program.get_symbol_table();
        let symbols = symbols.read().unwrap();
        rows_from_store(&functions, &symbols, &externals)
    };
    for entry in [0x401250u64, 0x401070] {
        let want = golden.iter().find(|r| r.entry == entry).expect("golden row");
        let got = ours.iter().find(|r| r.entry == entry).unwrap_or_else(|| panic!("no function at {entry:#x}"));
        assert_eq!(got.name, want.name, "{entry:#x}");
        assert_eq!(got.no_return, want.no_return, "{entry:#x} no-return");
        assert_eq!(got.body, want.body, "{entry:#x} body");
    }
    assert!(ours.iter().find(|r| r.entry == 0x401250).unwrap().no_return);
    assert_eq!(ours.iter().find(|r| r.entry == 0x401070).unwrap().body, vec![(0x401070, 0x4010d8)]);
    assert_eq!(ours.iter().find(|r| r.entry == 0x401250).unwrap().body, vec![(0x401250, 0x401272)]);
}
