use super::*;
use crate::app::plugin::core::analysis::test_support::{
    all_memory, at, create_function, disassemble, function, program_of_language, x86_program, Block,
};
use crate::program::model::listing::function::UNKNOWN_STACK_DEPTH_CHANGE;
use crate::program::model::listing::FlowOverride;
use crate::util::task::DummyMonitor;

const X86_32: &str = "x86:LE:32:default";

/// Runs the command over all of the program's memory.
fn run(program: &ProgramDB) -> bool {
    FunctionPurgeAnalysisCmd::new(&all_memory(program)).apply(program, &DummyMonitor)
}

fn purge_at(program: &ProgramDB, offset: i64) -> i32 {
    let id = function(program, offset).expect("a function").id();
    program.get_function_store().read().unwrap().stack_purge_size(id).unwrap()
}

#[test]
fn a_ret_with_an_operand_gives_the_function_its_purge() {
    // 0x1000: ret 8        0x1010: ret
    let mut code = vec![0xccu8; 0x20];
    code[0x00..0x03].copy_from_slice(&[0xc2, 0x08, 0x00]);
    code[0x10] = 0xc3;
    let Some(program) = program_of_language(
        "a_ret_with_an_operand_gives_the_function_its_purge",
        X86_32,
        &[Block { name: ".text", start: 0x1000, bytes: &code, execute: true }],
    ) else {
        return;
    };
    disassemble(&program, 0x1000);
    disassemble(&program, 0x1010);
    create_function(&program, 0x1000);
    create_function(&program, 0x1010);
    assert_eq!(purge_at(&program, 0x1000), UNKNOWN_STACK_DEPTH_CHANGE);
    assert_eq!(purge_at(&program, 0x1010), UNKNOWN_STACK_DEPTH_CHANGE);

    assert!(run(&program));

    // `ret 8` pops eight bytes of parameters (stdcall); a plain `ret` has no scalar and pops none (cdecl)
    assert_eq!(purge_at(&program, 0x1000), 8);
    assert_eq!(purge_at(&program, 0x1010), 0);
}

#[test]
fn a_known_purge_within_128_bytes_is_kept() {
    let mut code = vec![0xccu8; 0x10];
    code[0..3].copy_from_slice(&[0xc2, 0x08, 0x00]);
    let Some(program) = program_of_language(
        "a_known_purge_within_128_bytes_is_kept",
        X86_32,
        &[Block { name: ".text", start: 0x1000, bytes: &code, execute: true }],
    ) else {
        return;
    };
    disassemble(&program, 0x1000);
    create_function(&program, 0x1000);
    let id = function(&program, 0x1000).unwrap().id();
    program.get_function_store().write().unwrap().set_stack_purge_size(id, 4);

    assert!(run(&program));

    assert_eq!(purge_at(&program, 0x1000), 4, "only an unknown or out-of-range purge is recomputed");

    // beyond 128 bytes it is recomputed
    program.get_function_store().write().unwrap().set_stack_purge_size(id, 200);
    assert!(run(&program));
    assert_eq!(purge_at(&program, 0x1000), 8);
}

#[test]
fn a_function_with_no_return_keeps_its_unknown_purge() {
    // jmp $ (an endless loop): no terminal instruction
    let code = [0xebu8, 0xfe, 0xcc, 0xcc];
    let Some(program) = program_of_language(
        "a_function_with_no_return_keeps_its_unknown_purge",
        X86_32,
        &[Block { name: ".text", start: 0x1000, bytes: &code, execute: true }],
    ) else {
        return;
    };
    disassemble(&program, 0x1000);
    create_function(&program, 0x1000);

    assert!(run(&program));

    assert_eq!(purge_at(&program, 0x1000), UNKNOWN_STACK_DEPTH_CHANGE);
}

#[test]
fn a_terminal_call_takes_the_purge_of_the_function_it_calls() {
    // 0x1000: jmp 0x1010 (made a call-return)    0x1010: ret 12
    let mut code = vec![0xccu8; 0x20];
    code[0..5].copy_from_slice(&[0xe9, 0x0b, 0x00, 0x00, 0x00]);
    code[0x10..0x13].copy_from_slice(&[0xc2, 0x0c, 0x00]);
    let Some(program) = program_of_language(
        "a_terminal_call_takes_the_purge_of_the_function_it_calls",
        X86_32,
        &[Block { name: ".text", start: 0x1000, bytes: &code, execute: true }],
    ) else {
        return;
    };
    disassemble(&program, 0x1000);
    disassemble(&program, 0x1010);
    create_function(&program, 0x1010);
    create_function(&program, 0x1000);
    program.set_flow_override(&at(&program, 0x1000), FlowOverride::CallReturn).unwrap();
    // the callee first
    let mut callee = AddressSet::new();
    callee.add_range(&at(&program, 0x1010), &at(&program, 0x1012));
    assert!(FunctionPurgeAnalysisCmd::new(&callee).apply(&program, &DummyMonitor));
    assert_eq!(purge_at(&program, 0x1010), 12);

    let mut caller = AddressSet::new();
    caller.add_range(&at(&program, 0x1000), &at(&program, 0x1004));
    assert!(FunctionPurgeAnalysisCmd::new(&caller).apply(&program, &DummyMonitor));

    assert_eq!(purge_at(&program, 0x1000), 12, "the call's target's purge");
}

#[test]
fn only_functions_with_an_entry_point_in_the_set_are_analyzed() {
    let mut code = vec![0xccu8; 0x20];
    code[0x00..0x03].copy_from_slice(&[0xc2, 0x04, 0x00]);
    code[0x10..0x13].copy_from_slice(&[0xc2, 0x08, 0x00]);
    let Some(program) = program_of_language(
        "only_functions_with_an_entry_point_in_the_set_are_analyzed",
        X86_32,
        &[Block { name: ".text", start: 0x1000, bytes: &code, execute: true }],
    ) else {
        return;
    };
    disassemble(&program, 0x1000);
    disassemble(&program, 0x1010);
    create_function(&program, 0x1000);
    create_function(&program, 0x1010);

    let second = AddressSet::from_start_end(at(&program, 0x1010), at(&program, 0x1012));
    assert!(FunctionPurgeAnalysisCmd::new(&second).apply(&program, &DummyMonitor));

    assert_eq!(purge_at(&program, 0x1000), UNKNOWN_STACK_DEPTH_CHANGE);
    assert_eq!(purge_at(&program, 0x1010), 8);
}

#[test]
fn a_64_bit_program_is_refused() {
    let code = [0xc2u8, 0x08, 0x00, 0xcc];
    let Some(program) =
        x86_program("a_64_bit_program_is_refused", &[Block { name: ".text", start: 0x1000, bytes: &code, execute: true }])
    else {
        return;
    };
    disassemble(&program, 0x1000);
    create_function(&program, 0x1000);

    assert!(!run(&program));

    assert_eq!(purge_at(&program, 0x1000), UNKNOWN_STACK_DEPTH_CHANGE);
}

#[test]
fn a_cancelled_run_reports_false() {
    let code = [0xc2u8, 0x08, 0x00, 0xcc];
    let Some(program) = program_of_language(
        "a_cancelled_run_reports_false",
        X86_32,
        &[Block { name: ".text", start: 0x1000, bytes: &code, execute: true }],
    ) else {
        return;
    };
    disassemble(&program, 0x1000);
    create_function(&program, 0x1000);

    let mut cmd = FunctionPurgeAnalysisCmd::new(&all_memory(&program));
    assert!(!cmd.apply(&program, &crate::app::plugin::core::analysis::test_support::CancelledMonitor));
    assert_eq!(cmd.status_msg(), Some("Function Purge analysis cancelled"));
    assert_eq!(purge_at(&program, 0x1000), UNKNOWN_STACK_DEPTH_CHANGE);
}
