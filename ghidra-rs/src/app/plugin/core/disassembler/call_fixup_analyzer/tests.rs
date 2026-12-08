//! `CallFixupAnalyzer` over a hand-assembled x86-64 program (the Ghidra distribution's language;
//! the tests pass vacuously, with a message, when it is absent). The stripped `funcs-O0` build it
//! repairs end to end is pinned in `ghidra-ui-model`'s `program_import` tests.

use super::*;
use crate::app::plugin::core::analysis::test_support::{at, disassemble, function, run_added, x86_program, Block};
use crate::app::services::analyzer::Analyzer;

fn flow_override_at(program: &ProgramDB, offset: i64) -> FlowOverride {
    let listing = program.get_listing_store();
    let listing = listing.read().unwrap();
    let id = listing.instruction_at(&at(program, offset)).expect("instruction");
    listing.record(id).flow_override()
}

fn has_instruction(program: &ProgramDB, offset: i64) -> bool {
    program.get_listing_store().read().unwrap().instruction_at(&at(program, offset)).is_some()
}

#[test]
fn it_is_the_call_fixup_installer_function_analyzer() {
    let analyzer = CallFixupAnalyzer::new();
    let analyzer: &dyn Analyzer = &analyzer;
    assert_eq!(analyzer.get_name(), "Call-Fixup Installer");
    assert_eq!(analyzer.get_analysis_type(), AnalyzerType::FunctionAnalyzer);
    // DISASSEMBLY.after()
    assert_eq!(analyzer.get_priority().priority(), AnalysisPriority::disassembly().priority() + 1);
    assert!(analyzer.supports_one_time_analysis());
}

/// ```text
/// 0x1000 G: call 0x1100      0x1005: ret (what the call falls through into)
/// 0x1100 F: ret              0x1200 T: jmp 0x1100 (a thunk of F)   0x1300 H: call 0x1200; 0x1305: ret
/// ```
fn program(test: &str) -> Option<ProgramDB> {
    let mut code = vec![0xcc_u8; 0x400];
    code[0x00] = 0xe8;
    code[0x01..0x05].copy_from_slice(&(0x100i32 - 5).to_le_bytes());
    code[0x05] = 0xc3;
    code[0x100] = 0xc3;
    code[0x200] = 0xe9;
    code[0x201..0x205].copy_from_slice(&(-0x105i32).to_le_bytes());
    code[0x300] = 0xe8;
    code[0x301..0x305].copy_from_slice(&(-0x105i32).to_le_bytes());
    code[0x305] = 0xc3;
    x86_program(test, &[Block { name: "text", start: 0x1000, bytes: &code, execute: true }])
}

fn make_function(program: &ProgramDB, offset: i64, end: i64) {
    let entry = at(program, offset);
    let body = AddressSet::from_start_end(entry.clone(), at(program, end));
    program.create_function("f", &entry, &body, SourceType::UserDefined).unwrap();
}

#[test]
fn calls_to_a_non_returning_function_and_its_thunks_stop_falling_through() {
    let Some(mut program) = program("calls_to_a_non_returning_function_and_its_thunks_stop_falling_through") else { return };
    for offset in [0x1100, 0x1200, 0x1000, 0x1300] {
        disassemble(&program, offset);
    }
    make_function(&program, 0x1100, 0x1100);
    make_function(&program, 0x1200, 0x1204);
    make_function(&program, 0x1000, 0x1005);
    make_function(&program, 0x1300, 0x1305);
    let f = function(&program, 0x1100).unwrap();
    let thunk = function(&program, 0x1200).unwrap();
    {
        let store = program.get_function_store();
        let mut store = store.write().unwrap();
        store.set_thunked_function(thunk.id(), Some(f.id())).unwrap();
        assert!(store.set_no_return(f.id(), true));
    }
    assert_eq!(flow_override_at(&program, 0x1000), FlowOverride::None);

    let mut analyzer = CallFixupAnalyzer::new();
    // only F was added: the thunk is found through it, so its callers are repaired as well
    let added = AddressSet::from_address(at(&program, 0x1100));
    assert!(run_added(&mut analyzer, &mut program, Some(&added)));

    assert_eq!(flow_override_at(&program, 0x1000), FlowOverride::CallReturn);
    assert_eq!(flow_override_at(&program, 0x1300), FlowOverride::CallReturn);
    assert!(!has_instruction(&program, 0x1005), "what the call used to fall through into is cleared");
    assert!(!has_instruction(&program, 0x1305));
    for caller in [0x1000, 0x1300] {
        let body = function(&program, caller).unwrap().body().clone();
        assert!(body.contains(&at(&program, caller)));
        assert!(!body.contains(&at(&program, caller + 5)), "the body of {caller:#x} ends at the call");
    }
}

#[test]
fn a_returning_function_is_left_alone() {
    let Some(mut program) = program("a_returning_function_is_left_alone") else { return };
    for offset in [0x1100, 0x1000] {
        disassemble(&program, offset);
    }
    make_function(&program, 0x1100, 0x1100);
    make_function(&program, 0x1000, 0x1005);
    let mut analyzer = CallFixupAnalyzer::new();
    let added = AddressSet::from_address(at(&program, 0x1100));
    assert!(run_added(&mut analyzer, &mut program, Some(&added)));
    assert_eq!(flow_override_at(&program, 0x1000), FlowOverride::None);
    assert!(has_instruction(&program, 0x1005));
}

#[test]
fn it_is_also_the_call_fixup_installer_function_modifiers_analyzer() {
    let analyzer = CallFixupChangeAnalyzer::new();
    let analyzer: &dyn Analyzer = &analyzer;
    assert_eq!(analyzer.get_name(), "Call-Fixup Installer");
    assert_eq!(analyzer.get_analysis_type(), AnalyzerType::FunctionModifiersAnalyzer);
    assert_eq!(analyzer.get_priority().priority(), AnalysisPriority::disassembly().priority() + 1);
    assert!(!analyzer.supports_one_time_analysis());
}

/// A call through the import table of an external no-return function (`longjmp`): the call has a
/// computed-call reference to the external address. Marking the external function no-return
/// reports a modifier change at its entry; the analyzer reaches the call from that set alone.
#[test]
fn a_call_to_an_external_no_return_function_stops_falling_through() {
    use crate::program::model::address::AddressSetView as _;
    use crate::program::model::symbol::RefType;
    let Some(mut program) = program("a_call_to_an_external_no_return_function_stops_falling_through") else { return };
    disassemble(&program, 0x1000);
    make_function(&program, 0x1000, 0x1005);
    let location = {
        let factory = program.get_language().get_address_factory();
        let externals = program.get_external_store();
        let mut externals = externals.write().unwrap();
        externals.add_location(Some("MSVCRT.DLL"), Some("longjmp"), None, SourceType::Imported, &*factory).unwrap().0
    };
    let external = program.create_ext_location_function(location).unwrap();
    let entry = program.get_function_store().read().unwrap().function(external).unwrap().entry().clone();
    assert!(entry.is_external_address());
    program
        .get_reference_store()
        .write()
        .unwrap()
        .add_memory_reference(at(&program, 0x1000), entry.clone(), RefType::ComputedCall, SourceType::Analysis, 0)
        .unwrap();

    // the function is not marked yet: nothing to repair
    let modifiers = AddressSet::from_address(entry.clone());
    let mut analyzer = CallFixupChangeAnalyzer::new();
    assert!(run_added(&mut analyzer, &mut program, Some(&modifiers)));
    assert_eq!(flow_override_at(&program, 0x1000), FlowOverride::None);
    assert!(has_instruction(&program, 0x1005));

    assert!(program.get_function_store().write().unwrap().set_no_return(external, true));
    // a set that does not hold the external entry does not reach it
    let elsewhere = AddressSet::from_address(at(&program, 0x1000));
    assert!(run_added(&mut analyzer, &mut program, Some(&elsewhere)));
    assert_eq!(flow_override_at(&program, 0x1000), FlowOverride::None);

    assert!(run_added(&mut analyzer, &mut program, Some(&modifiers)));
    assert_eq!(flow_override_at(&program, 0x1000), FlowOverride::CallReturn);
    assert!(!has_instruction(&program, 0x1005), "what the call used to fall through into is cleared");
    let end = function(&program, 0x1000).unwrap().body().max_address().unwrap().offset();
    assert_eq!(end, 0x1004, "the body of the caller ends at the call");
}

fn make_named_function(program: &ProgramDB, name: &str, offset: i64, end: i64) {
    let entry = at(program, offset);
    let body = AddressSet::from_start_end(entry.clone(), at(program, end));
    program.create_function(name, &entry, &body, SourceType::UserDefined).unwrap();
}

fn call_fixup_of(program: &ProgramDB, offset: i64) -> Option<String> {
    let id = function(program, offset).unwrap().id();
    program.get_function_store().read().unwrap().call_fixup(id).map(str::to_string)
}

/// A function the compiler spec (x86-64 `windows`) names as a call-fixup target gets the fixup;
/// that fixup (`security_check_cookie`) falls through, so its calls are left alone, as in Java.
#[test]
fn a_function_named_by_a_call_fixup_target_gets_the_fixup() {
    let Some(mut program) = program("a_function_named_by_a_call_fixup_target_gets_the_fixup") else { return };
    for offset in [0x1100, 0x1000] {
        disassemble(&program, offset);
    }
    make_named_function(&program, "__security_check_cookie", 0x1100, 0x1100);
    make_named_function(&program, "caller", 0x1000, 0x1005);
    make_named_function(&program, "unrelated", 0x1300, 0x1305);
    assert_eq!(call_fixup_of(&program, 0x1100), None);

    let mut analyzer = CallFixupAnalyzer::new();
    let added = AddressSet::from_start_end(at(&program, 0x1000), at(&program, 0x1305));
    assert!(run_added(&mut analyzer, &mut program, Some(&added)));

    assert_eq!(call_fixup_of(&program, 0x1100).as_deref(), Some("security_check_cookie"));
    assert_eq!(call_fixup_of(&program, 0x1000), None);
    assert_eq!(call_fixup_of(&program, 0x1300), None);
    assert_eq!(flow_override_at(&program, 0x1000), FlowOverride::None, "the fixup falls through");
    assert!(has_instruction(&program, 0x1005));
}

/// `getCallFixupNameForFunction`: the name as it is, with one or two underscores put in front, and
/// without a library-ID conflict prefix.
#[test]
fn the_call_fixup_name_of_a_function_tries_the_underscore_forms_and_drops_the_conflict_prefix() {
    let map: HashMap<String, String> =
        [("__chkstk", "alloca_probe"), ("_guard_dispatch_icall", "guard_dispatch_icall"), ("exact", "x")]
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
    assert_eq!(call_fixup_name_for_function(&map, "exact").as_deref(), Some("x"));
    assert_eq!(call_fixup_name_for_function(&map, "guard_dispatch_icall").as_deref(), Some("guard_dispatch_icall"));
    assert_eq!(call_fixup_name_for_function(&map, "chkstk").as_deref(), Some("alloca_probe"));
    assert_eq!(call_fixup_name_for_function(&map, "libID_conflict_exact").as_deref(), Some("x"));
    assert_eq!(call_fixup_name_for_function(&map, "a_libID_conflict_exact"), None);
    assert_eq!(call_fixup_name_for_function(&map, "other"), None);
}
