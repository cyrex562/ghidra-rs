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
