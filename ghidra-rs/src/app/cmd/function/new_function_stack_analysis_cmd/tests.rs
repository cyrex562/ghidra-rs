use super::*;
use crate::app::plugin::core::analysis::test_support::{at, disassemble, x86_program, Block};
use crate::program::model::listing::function::UNKNOWN_STACK_DEPTH_CHANGE;
use crate::util::task::DummyMonitor;

/// A program with `code` at 0x1000 (executable) and one function covering all of it, already
/// disassembled; `None` without a Ghidra distribution.
fn program_with_function(test: &str, code: &[u8]) -> Option<ProgramDB> {
    let program = x86_program(test, &[Block { name: ".text", start: 0x1000, bytes: code, execute: true }])?;
    program.set_compiler_spec_id(crate::program::model::lang::CompilerSpecID::new(Some("gcc")));
    disassemble(&program, 0x1000);
    let entry = at(&program, 0x1000);
    let body = AddressSet::from_start_end(entry.clone(), at(&program, 0x1000 + code.len() as i64 - 1));
    program.create_function("f", &entry, &body, SourceType::Analysis).unwrap();
    Some(program)
}

fn analyze(program: &ProgramDB, force: bool) -> bool {
    NewFunctionStackAnalysisCmd::for_entry(&at(program, 0x1000), force).apply(program, &DummyMonitor)
}

fn frame_of(program: &ProgramDB) -> FunctionFrame {
    let store = program.get_function_store();
    let store = store.read().unwrap();
    store.function_at(&at(program, 0x1000)).unwrap().frame().clone()
}

/// `(offset, length, name)` of each stack variable.
fn variables(program: &ProgramDB) -> Vec<(i32, i32, String)> {
    let frame = frame_of(program);
    let geometry = program.frame_geometry(None);
    frame.variables().iter().map(|v| (v.offset(), v.length(), frame.variable_name(v, &geometry))).collect()
}

/// `push rbp; mov rbp,rsp; sub rsp,0x20; mov [rbp-0xc],edi; mov eax,[rbp-0xc]; leave; ret`
const RBP_FRAME: [u8; 20] = [
    0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x20, 0x89, 0x7d, 0xf4, 0x8b, 0x45, 0xf4, 0xc9, 0xc3, 0x90, 0x90, 0x90,
    0x90,
];

#[test]
fn an_rbp_frame_gets_a_local_at_the_offset_the_propagator_tracked() {
    let Some(program) = program_with_function("an_rbp_frame_gets_a_local_at_the_offset_the_propagator_tracked", &RBP_FRAME)
    else {
        return;
    };
    assert!(analyze(&program, false));

    // push rbp leaves rsp at -8, mov rbp,rsp makes rbp -8, [rbp-0xc] is -0x14
    assert_eq!(variables(&program), vec![(-20, 4, "local_14".to_string())]);
    let frame = frame_of(&program);
    let geometry = program.frame_geometry(None);
    // the return address (8 bytes, the convention's stack-parameter offset) plus 20 below it
    assert_eq!(geometry, FrameGeometry { grows_negative: true, base_param_offset: Some(8) });
    assert_eq!(frame.local_size(&geometry), 28);
    assert_eq!(frame.variables()[0].data_type_name(), "undefined4");
    assert_eq!(frame.variables()[0].source(), SourceType::Default);
    // both operands that use the slot carry a stack reference
    let references: Vec<(i64, i32, i32)> =
        frame.references().iter().map(|r| (r.from.offset(), r.op_index, r.offset)).collect();
    assert_eq!(references, vec![(0x1008, 0, -20), (0x100b, 1, -20)]);
}

/// `sub rsp,0x18; mov [rsp+8],edi; mov eax,[rsp+8]; add rsp,0x18; ret`
const RSP_FRAME: [u8; 18] =
    [0x48, 0x83, 0xec, 0x18, 0x89, 0x7c, 0x24, 0x08, 0x8b, 0x44, 0x24, 0x08, 0x48, 0x83, 0xc4, 0x18, 0xc3, 0x90];

#[test]
fn rsp_relative_accesses_are_resolved_against_the_tracked_stack_depth() {
    let Some(program) =
        program_with_function("rsp_relative_accesses_are_resolved_against_the_tracked_stack_depth", &RSP_FRAME)
    else {
        return;
    };
    assert!(analyze(&program, false));
    assert_eq!(variables(&program), vec![(-16, 4, "local_10".to_string())]);
    let frame = frame_of(&program);
    assert_eq!(frame.local_size(&program.frame_geometry(None)), 24);
}

#[test]
fn accesses_of_different_sizes_merge_into_one_variable() {
    // sub rsp,0x18; mov [rsp+8],edi; mov [rsp+8],rdi; add rsp,0x18; ret
    let code = [0x48, 0x83, 0xec, 0x18, 0x89, 0x7c, 0x24, 0x08, 0x48, 0x89, 0x7c, 0x24, 0x08, 0x48, 0x83, 0xc4, 0x18, 0xc3];
    let Some(program) = program_with_function("accesses_of_different_sizes_merge_into_one_variable", &code) else {
        return;
    };
    assert!(analyze(&program, false));
    assert_eq!(variables(&program), vec![(-16, 8, "local_10".to_string())]);
    assert_eq!(frame_of(&program).variables()[0].data_type_name(), "undefined8");
}

#[test]
fn a_function_with_no_stack_access_has_an_empty_frame_and_an_unknown_purge() {
    let Some(program) = program_with_function("a_function_with_no_stack_access_has_an_empty_frame", &[0xc3, 0x90]) else {
        return;
    };
    assert!(analyze(&program, false));
    assert!(variables(&program).is_empty());
    let store = program.get_function_store();
    let store = store.read().unwrap();
    let id = store.function_at(&at(&program, 0x1000)).unwrap().id();
    // the stack analysis computes the purge but, as in Java, does not store it
    assert_eq!(store.stack_purge_size(id), Some(UNKNOWN_STACK_DEPTH_CHANGE));
    assert_eq!(store.function(id).unwrap().frame().local_size(&program.frame_geometry(None)), 8);
}

#[test]
fn parameters_are_only_created_when_asked_for() {
    // mov eax,[rsp+8]; ret   -- offset +8 is the first stack parameter
    let code = [0x8b, 0x44, 0x24, 0x08, 0xc3, 0x90];
    let Some(program) = program_with_function("parameters_are_only_created_when_asked_for", &code) else { return };
    assert!(analyze(&program, false));
    assert!(variables(&program).is_empty(), "stack parameters are off by default");

    let entry = AddressSet::from_start_end(at(&program, 0x1000), at(&program, 0x1000));
    assert!(NewFunctionStackAnalysisCmd::with_options(&entry, true, true, true).apply(&program, &DummyMonitor));
    let frame = frame_of(&program);
    assert_eq!(frame.parameters().count(), 1);
    assert_eq!(variables(&program), vec![(8, 4, "param_1".to_string())]);
    assert_eq!(frame.parameter_size(&program.frame_geometry(None)), 4);
}

#[test]
fn locals_can_be_turned_off() {
    let Some(program) = program_with_function("locals_can_be_turned_off", &RSP_FRAME) else { return };
    let entry = AddressSet::from_start_end(at(&program, 0x1000), at(&program, 0x1000));
    assert!(NewFunctionStackAnalysisCmd::with_options(&entry, false, false, false).apply(&program, &DummyMonitor));
    assert!(variables(&program).is_empty());
}

#[test]
fn a_second_run_leaves_a_referenced_frame_alone_and_a_forced_run_reproduces_it() {
    let Some(program) = program_with_function("a_second_run_leaves_a_referenced_frame_alone", &RBP_FRAME) else {
        return;
    };
    assert!(analyze(&program, false));
    let first = frame_of(&program);
    assert!(analyze(&program, false));
    assert_eq!(frame_of(&program), first, "a frame whose variables are referenced is not analyzed again");
    assert!(analyze(&program, true));
    assert_eq!(frame_of(&program), first, "re-analysis finds the same variables");
}

#[test]
fn a_variable_with_a_defined_type_is_protected_and_blocks_a_conflicting_local() {
    let Some(program) = program_with_function("a_variable_with_a_defined_type_is_protected", &RSP_FRAME) else {
        return;
    };
    {
        let store = program.get_function_store();
        let mut store = store.write().unwrap();
        let id = store.function_at(&at(&program, 0x1000)).unwrap().id();
        let mut protected = StackVariable::new(
            StackVariableKind::Local,
            -20,
            8,
            FrameDataType::Defined("long".to_string()),
            SourceType::UserDefined,
        );
        protected.set_name(Some("counter".to_string()), SourceType::UserDefined);
        store.frame_mut(id).unwrap().add_variable(protected).unwrap();
    }
    assert!(analyze(&program, true));
    // the undefined4 the analysis found at -16 overlaps counter (-20..-13) and is dropped
    let frame = frame_of(&program);
    assert_eq!(frame.variables().len(), 1);
    assert_eq!(frame.variables()[0].explicit_name(), Some("counter"));
}

#[test]
fn a_thunk_is_not_analyzed() {
    let Some(program) = x86_program(
        "a_thunk_is_not_analyzed",
        &[
            Block { name: ".text", start: 0x1000, bytes: &RSP_FRAME, execute: true },
            Block { name: ".thunk", start: 0x1100, bytes: &[0xe9, 0xfb, 0xfe, 0xff, 0xff], execute: true },
        ],
    ) else {
        return;
    };
    program.set_compiler_spec_id(crate::program::model::lang::CompilerSpecID::new(Some("gcc")));
    disassemble(&program, 0x1000);
    disassemble(&program, 0x1100);
    let target = at(&program, 0x1000);
    let target_body = AddressSet::from_start_end(target.clone(), at(&program, 0x1011));
    let id = program.create_function("target", &target, &target_body, SourceType::Analysis).unwrap();
    let thunk_entry = at(&program, 0x1100);
    let thunk_body = AddressSet::from_start_end(thunk_entry.clone(), at(&program, 0x1104));
    {
        let store = program.get_function_store();
        let mut store = store.write().unwrap();
        let symbols = program.get_symbol_table();
        let mut symbols = symbols.write().unwrap();
        store
            .create_thunk_function(
                "thunk",
                &thunk_entry,
                &thunk_body,
                id,
                SourceType::Analysis,
                &mut symbols,
                &crate::program::database::external::ExternalStore::new(),
            )
            .unwrap();
    }
    let entries = AddressSet::from_start_end(thunk_entry.clone(), thunk_entry.clone());
    assert!(NewFunctionStackAnalysisCmd::with_options(&entries, false, true, true).apply(&program, &DummyMonitor));
    let store = program.get_function_store();
    let store = store.read().unwrap();
    assert!(store.function_at(&thunk_entry).unwrap().frame().variables().is_empty());
    assert!(store.function(id).unwrap().frame().variables().is_empty());
}

fn local(offset: i32, length: i32) -> StackVariable {
    StackVariable::new(StackVariableKind::Local, offset, length, FrameDataType::Undefined, SourceType::Default)
}

fn param(offset: i32, length: i32) -> StackVariable {
    StackVariable::new(StackVariableKind::Parameter, offset, length, FrameDataType::Undefined, SourceType::Default)
}

#[test]
fn storage_conflicts_follow_variable_storage_conflicts() {
    let sorted = [local(-24, 4), local(-16, 8), local(-4, 4), param(8, 4), param(16, 4)];

    // nothing protected: nothing conflicts
    assert_eq!(stack_conflicts(&sorted, &[]), vec![false; 5]);

    // an identical protected variable matches and never conflicts
    assert_eq!(stack_conflicts(&sorted, &[local(-16, 8)]), vec![false; 5]);

    // an overlapping one conflicts, and only the overlapped variable does
    assert_eq!(stack_conflicts(&sorted, &[local(-14, 2)]), vec![false, true, false, false, false]);

    // a protected variable spanning two of the new ones conflicts with both
    assert_eq!(stack_conflicts(&sorted, &[local(-22, 10)]), vec![true, true, false, false, false]);

    // a conflicted parameter pulls in every parameter
    assert_eq!(stack_conflicts(&sorted, &[param(10, 2)]), vec![false, false, false, true, true]);
}

#[test]
fn the_default_options_and_command_name_match_java() {
    let cmd = NewFunctionStackAnalysisCmd::new(&AddressSet::new(), false);
    assert_eq!(BackgroundCommand::<ProgramDB>::get_name(&cmd), "Create Function Stack Variables");
    assert!(!cmd.create_stack_params);
    assert!(cmd.create_local_stack_vars);
    assert!(!cmd.force_processing);
}

#[test]
fn offsets_extend_by_the_stack_pointer_width() {
    assert_eq!(extend_offset(0xffff_ffff_ffff_fff0u64 as i64, 64), -16);
    assert_eq!(extend_offset(0xfff0, 16), -16);
    assert_eq!(extend_offset(0x10, 64), 16);
    assert_eq!(extend_offset(0xffff_fff0, 32), -16);
}

/// MIPS32 (little endian): `addiu sp,sp,-16; jal 0x2000; sw v0,4(sp); jr ra; nop`. The store that gives the
/// frame its only variable is in the delay slot of the call.
const MIPS_DELAY_SLOT_STORE: [u8; 20] = [
    0xf0, 0xff, 0xbd, 0x27, // addiu sp,sp,-16
    0x00, 0x08, 0x00, 0x0c, // jal 0x2000
    0x04, 0x00, 0xa2, 0xaf, // sw v0,4(sp)   (delay slot)
    0x08, 0x00, 0xe0, 0x03, // jr ra
    0x00, 0x00, 0x00, 0x00, // nop           (delay slot)
];

/// `checkForStackOffset`: when the instruction the propagator reports the stack offset for (`jal`) has no operand
/// with that offset, the instruction in its delay slot is the one that is looked at (`instr.getNext()`), and the
/// variable and the reference are the delay slot's.
#[test]
fn a_stack_store_in_a_delay_slot_is_found_through_the_next_instruction() {
    use crate::app::plugin::core::analysis::test_support::program_of_language;
    let test = "a_stack_store_in_a_delay_slot_is_found_through_the_next_instruction";
    let Some(program) = program_of_language(
        test,
        "MIPS:LE:32:default",
        &[Block { name: ".text", start: 0x1000, bytes: &MIPS_DELAY_SLOT_STORE, execute: true }],
    ) else {
        return;
    };
    disassemble(&program, 0x1000);
    let entry = at(&program, 0x1000);
    let body = AddressSet::from_start_end(entry.clone(), at(&program, 0x1013));
    program.create_function("f", &entry, &body, SourceType::Analysis).unwrap();
    assert!(analyze(&program, false));

    // sp is -16 after the addiu, so 4(sp) is -12
    assert_eq!(variables(&program), vec![(-12, 4, "local_c".to_string())]);
    let references: Vec<(i64, i32, i32)> =
        frame_of(&program).references().iter().map(|r| (r.from.offset(), r.op_index, r.offset)).collect();
    assert_eq!(references, vec![(0x1008, 1, -12)], "the reference is on the store at 0x1008, not on the jal");
}

/// `push rbp; mov rbp,rsp; mov [rbp+4],rax; mov [rbp-0x10],rax; pop rbp; ret`: the 8-byte store at stack offset -4
/// spans the 0 offset, which `VariableStorage` refuses (locals and parameters stay separate), so no variable is made
/// for it -- the stack reference stays -- while the store at -0x18 is an ordinary local.
const SPANNING_STORE: [u8; 13] = [0x55, 0x48, 0x89, 0xe5, 0x48, 0x89, 0x45, 0x04, 0x48, 0x89, 0x45, 0xf0, 0x5d];

#[test]
fn a_stack_access_spanning_the_zero_offset_makes_no_variable() {
    let mut code = SPANNING_STORE.to_vec();
    code.extend_from_slice(&[0xc3, 0x90, 0x90]);
    let Some(program) = program_with_function("a_stack_access_spanning_the_zero_offset_makes_no_variable", &code) else {
        return;
    };
    assert!(analyze(&program, false));
    // rbp = -8: [rbp+4] is -4 (8 bytes spans 0), [rbp-0x10] is -24
    assert_eq!(variables(&program), vec![(-24, 8, "local_18".to_string())]);
    let frame = frame_of(&program);
    let offsets: Vec<i32> = frame.references().iter().map(|r| r.offset).collect();
    assert!(offsets.contains(&-4), "the reference of the spanning store stays: {offsets:?}");
}
