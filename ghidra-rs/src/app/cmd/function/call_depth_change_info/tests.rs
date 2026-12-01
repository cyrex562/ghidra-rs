use super::*;
use crate::app::plugin::core::analysis::test_support::{at, disassemble, x86_program, Block};
use crate::program::model::lang::Language;
use crate::program::model::symbol::SourceType;

/// ```text
/// 1000: push rbp
/// 1001: mov rbp,rsp
/// 1004: sub rsp,0x20
/// 1008: mov [rbp-0xc],edi
/// 100b: call 0x1100
/// 1010: add rsp,0x20
/// 1014: pop rbp
/// 1015: ret
/// ```
const CODE: [u8; 22] = [
    0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x20, 0x89, 0x7d, 0xf4, 0xe8, 0xf0, 0x00, 0x00, 0x00, 0x48, 0x83, 0xc4,
    0x20, 0x5d, 0xc3,
];

fn program_with_function(test: &str, code: &[u8]) -> Option<(ProgramDB, FunctionId)> {
    let mut callee = vec![0xccu8; 0x10];
    callee[0] = 0xc3;
    let program = x86_program(
        test,
        &[
            Block { name: ".text", start: 0x1000, bytes: code, execute: true },
            Block { name: ".callee", start: 0x1100, bytes: &callee, execute: true },
        ],
    )?;
    program.set_compiler_spec_id(crate::program::model::lang::CompilerSpecID::new(Some("gcc")));
    disassemble(&program, 0x1000);
    let entry = at(&program, 0x1000);
    let body = AddressSet::from_start_end(entry.clone(), at(&program, 0x1000 + code.len() as i64 - 1));
    let id = program.create_function("f", &entry, &body, SourceType::Analysis).unwrap();
    Some((program, id))
}

fn instruction_at(program: &ProgramDB, offset: i64) -> Arc<dyn Instruction> {
    let mut propagator = SymbolicPropogator::new(Arc::new(program.shared_handle()));
    propagator.get_instruction_at(&at(program, offset)).expect("an instruction")
}

#[test]
fn the_depth_before_each_instruction_follows_push_sub_call_add_and_pop() {
    let Some((program, id)) =
        program_with_function("the_depth_before_each_instruction_follows_push_sub_call_add_and_pop", &CODE)
    else {
        return;
    };
    let info = CallDepthChangeInfo::with_depth_tracking(&program, id, true);
    let depth = |offset: i64| info.get_depth(&at(&program, offset));
    assert_eq!(depth(0x1000), 0, "at the entry");
    assert_eq!(depth(0x1001), -8, "after push rbp");
    assert_eq!(depth(0x1004), -8, "mov rbp,rsp does not move rsp");
    assert_eq!(depth(0x1008), -40, "after sub rsp,0x20");
    assert_eq!(depth(0x100b), -40);
    assert_eq!(depth(0x1010), -40, "a call returns with the stack as it was");
    assert_eq!(depth(0x1014), -8, "after add rsp,0x20");
    assert_eq!(depth(0x1015), 0, "after pop rbp, at the ret");
    assert_eq!(depth(0x2000), UNKNOWN_STACK_DEPTH_CHANGE, "no instruction there");
}

#[test]
fn registers_are_measured_against_the_entry_stack_pointer() {
    let Some((program, id)) =
        program_with_function("registers_are_measured_against_the_entry_stack_pointer", &CODE)
    else {
        return;
    };
    let info = CallDepthChangeInfo::with_depth_tracking(&program, id, true);
    let spec = program.basic_compiler_spec().unwrap();
    let rsp = spec.get_stack_pointer().unwrap();
    let rbp = program.get_language().get_register_by_name("RBP").unwrap();

    assert_eq!(info.get_sp_depth(&at(&program, 0x1008)), -40);
    assert_eq!(info.get_reg_depth(&at(&program, 0x1008), &rsp), -40);
    // rbp holds the stack depth the frame was set up with from the instruction after mov rbp,rsp
    assert_eq!(info.get_reg_depth(&at(&program, 0x1004), &rbp), -8);
    // before the mov rbp still holds the caller's value, which is not stack relative
    assert_eq!(info.get_reg_depth(&at(&program, 0x1001), &rbp), INVALID_STACK_DEPTH_CHANGE);
    assert_ne!(info.get_reg_value_representation(&at(&program, 0x1008), &rsp), "-");
}

#[test]
fn the_stack_offset_of_an_operand_adds_the_register_depth_to_the_scalar() {
    let Some((program, id)) =
        program_with_function("the_stack_offset_of_an_operand_adds_the_register_depth_to_the_scalar", &CODE)
    else {
        return;
    };
    let info = CallDepthChangeInfo::with_depth_tracking(&program, id, true);
    // mov [rbp-0xc],edi: rbp is -8 there
    let store = instruction_at(&program, 0x1008);
    assert_eq!(info.get_stack_offset(&*store, 0), -20);
    // the register operand has no scalar
    assert_eq!(info.get_stack_offset(&*store, 1), INVALID_STACK_DEPTH_CHANGE);
}

#[test]
fn instructions_report_their_own_change_to_the_stack_pointer() {
    let Some((program, id)) =
        program_with_function("instructions_report_their_own_change_to_the_stack_pointer", &CODE)
    else {
        return;
    };
    let info = CallDepthChangeInfo::new(&program, id);
    let change = |offset: i64| info.get_instruction_stack_depth_change(&*instruction_at(&program, offset));
    assert_eq!(change(0x1000), -8, "push");
    assert_eq!(change(0x1001), 0, "mov rbp,rsp");
    assert_eq!(change(0x1004), -0x20, "sub rsp,0x20");
    assert_eq!(change(0x100b), 0, "a call leaves the stack as it found it");
    assert_eq!(change(0x1010), 0x20, "add rsp,0x20");
    assert_eq!(change(0x1014), 8, "pop");
    assert_eq!(change(0x1015), 0, "ret pops the return address, which the stack shift accounts for");
}

#[test]
fn the_purge_of_a_ret_is_only_looked_for_when_the_convention_does_not_know_it() {
    // ret 8
    let Some((program, id)) = program_with_function("the_purge_of_a_ret_is_only_looked_for", &[0xc2, 0x08, 0x00]) else {
        return;
    };
    // x86-64's default convention knows its extrapop, so no purge is read from the ret
    let info = CallDepthChangeInfo::new(&program, id);
    assert_eq!(info.get_stack_purge(), UNKNOWN_STACK_DEPTH_CHANGE);
}

#[test]
fn a_thunk_is_not_tracked() {
    let Some((program, target)) = program_with_function("a_thunk_is_not_tracked", &CODE) else { return };
    disassemble(&program, 0x1100);
    let thunk_entry = at(&program, 0x1100);
    let thunk_body = AddressSet::from_start_end(thunk_entry.clone(), thunk_entry.clone());
    let thunk = {
        let store = program.get_function_store();
        let mut store = store.write().unwrap();
        let symbols = program.get_symbol_table();
        let mut symbols = symbols.write().unwrap();
        store
            .create_thunk_function(
                "thunk",
                &thunk_entry,
                &thunk_body,
                target,
                SourceType::Analysis,
                &mut symbols,
                &crate::program::database::external::ExternalStore::new(),
            )
            .unwrap()
    };
    let info = CallDepthChangeInfo::with_depth_tracking(&program, thunk, true);
    assert_eq!(info.get_depth(&thunk_entry), UNKNOWN_STACK_DEPTH_CHANGE);
}
