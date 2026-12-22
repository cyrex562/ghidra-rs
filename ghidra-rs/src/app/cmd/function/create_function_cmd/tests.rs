//! `CreateFunctionCmd` and `CreateThunkFunctionCmd` over hand-assembled programs: the toy sleigh
//! language (always available) and x86-64 from the Ghidra distribution (skipped when absent).

use std::sync::Arc;

use super::*;
use crate::app::cmd::disassemble::disassemble_command::DisassembleCommand;
use crate::app::cmd::function::create_thunk_function_cmd::{get_thunked_addr, is_thunk, CreateThunkFunctionCmd, ThunkTarget};
use crate::app::plugin::processors::sleigh::sleigh_instruction_prototype::decode_tests;
use crate::program::model::lang::language::Language;
use crate::program::model::lang::sleigh::SleighLanguage;

/// A program with `code` at `base`, disassembled (following flow) from each of `entries`.
fn program_with(language: Arc<SleighLanguage>, base: i64, code: &[u8], entries: &[i64]) -> ProgramDB {
    let program = ProgramDB::new("functions".into(), language.clone()).unwrap();
    let start = Address::new(language.get_default_space(), base);
    program
        .get_memory()
        .write()
        .unwrap()
        .create_initialized_block("code", &start, Some(&mut &code[..]), code.len() as i64, None, false)
        .unwrap();
    for entry in entries {
        disassemble(&program, *entry, true);
    }
    program
}

fn disassemble(program: &ProgramDB, offset: i64, follow_flow: bool) {
    let mut cmd = DisassembleCommand::new(at(program, offset), None, follow_flow);
    assert!(cmd.apply(program, &DummyMonitor));
}

fn at(program: &ProgramDB, offset: i64) -> Address {
    Address::new(program.get_language().get_default_space(), offset)
}

fn range(program: &ProgramDB, start: i64, end: i64) -> AddressSet {
    AddressSet::from_start_end(at(program, start), at(program, end))
}

fn toy() -> Arc<SleighLanguage> {
    decode_tests::language()
}

/// x86-64 from the Ghidra distribution, or `None` (the test then passes vacuously).
fn x86() -> Option<Arc<SleighLanguage>> {
    use crate::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution;
    use crate::app::plugin::processors::sleigh::sleigh_language_provider::SleighLanguageProvider;
    use crate::program::model::lang::LanguageID;
    use crate::program::util::default_language_service::DefaultLanguageService;
    let dist = require_ghidra_distribution("create_function_cmd")?;
    let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
    Some(service.get_sleigh_language(&LanguageID::new("x86:LE:64:default").unwrap()).unwrap())
}

/// Creates a function at `entry` with a computed body; its ID, or the status message.
fn create(program: &ProgramDB, entry: i64) -> Result<FunctionId, String> {
    let mut cmd = CreateFunctionCmd::for_entry(at(program, entry));
    if cmd.apply(program, &DummyMonitor) {
        Ok(cmd.get_function().expect("a function was created"))
    } else {
        Err(cmd.get_status_msg().unwrap_or_default())
    }
}

fn record(program: &ProgramDB, id: FunctionId) -> FunctionRecord {
    program.get_function_store().read().unwrap().function(id).cloned().expect("function exists")
}

fn body_of(program: &ProgramDB, id: FunctionId) -> AddressSet {
    record(program, id).body().clone()
}

fn function_count(program: &ProgramDB) -> usize {
    program.get_function_store().read().unwrap().function_count()
}

fn name_of(program: &ProgramDB, id: FunctionId) -> String {
    function_name(program, id).unwrap()
}

/// ```text
/// 0x1000: bz r0, 0x1006
/// 0x1002: mov r1, 0x2a
/// 0x1004: jmp 0x1008
/// 0x1006: add r1, r0
/// 0x1008: ret
/// ```
const TOY_FLOWS: [u8; 10] = [0x70, 0x04, 0x11, 0x2a, 0x20, 0x02, 0x61, 0x00, 0x31, 0x00];

#[test]
fn the_body_follows_a_conditional_and_a_jump_to_the_return() {
    let program = program_with(toy(), 0x1000, &TOY_FLOWS, &[0x1000]);
    let id = create(&program, 0x1000).unwrap();
    assert_eq!(body_of(&program, id), range(&program, 0x1000, 0x1009));
    assert_eq!(*record(&program, id).entry(), at(&program, 0x1000));
    assert!(!record(&program, id).is_thunk());
    assert_eq!(name_of(&program, id), "FUN_00001000");
}

#[test]
fn a_function_named_by_its_label_keeps_the_name_and_source() {
    let program = program_with(toy(), 0x1000, &TOY_FLOWS, &[0x1000]);
    let mut cmd = CreateFunctionCmd::with_entry(Some("main"), at(&program, 0x1000), None, SourceType::UserDefined, false, false);
    assert!(cmd.apply(&program, &DummyMonitor));
    assert_eq!(name_of(&program, cmd.get_function().unwrap()), "main");
}

#[test]
fn a_function_replacing_a_label_keeps_its_namespace_unless_it_is_a_functions() {
    // A switch's `caseD_<n>` label lives in `switchD_<addr>`; the function created over it is `switchD_<addr>::caseD_<n>`
    // (CreateFunctionCmd: `nameSpace = oldParentNamespace`).
    let program = program_with(toy(), 0x1000, &TOY_FLOWS, &[0x1000]);
    let switch_id = {
        let table = program.get_symbol_table();
        let mut symbols = table.write().unwrap();
        let global = symbols.get_namespace_by_id(0).unwrap().unwrap();
        let switch = symbols.get_or_create_name_space(global, "switchD_00001800", SourceType::Analysis).unwrap();
        symbols.create_label_in_namespace(&at(&program, 0x1000), "caseD_0", switch.clone(), SourceType::Analysis).unwrap();
        switch.get_id()
    };
    let id = create(&program, 0x1000).unwrap();
    assert_eq!(name_of(&program, id), "caseD_0");
    let table = program.get_symbol_table();
    let symbols = table.read().unwrap();
    let symbol = symbols.get_symbol(record(&program, id).symbol_id().unwrap()).unwrap().unwrap();
    assert_eq!(symbol.get_parent_id(), switch_id);
    assert_eq!(symbol.get_symbol_type(), SymbolType::Function);
    let at_entry = symbols.get_symbols(&at(&program, 0x1000)).unwrap();
    assert_eq!(at_entry.len(), 1, "the label was promoted, not kept beside the function");
}

#[test]
fn an_explicit_body_is_used_as_given() {
    let program = program_with(toy(), 0x1000, &TOY_FLOWS, &[0x1000]);
    let body = range(&program, 0x1000, 0x1005);
    let mut cmd = CreateFunctionCmd::with_entry(None, at(&program, 0x1000), Some(body.clone()), SourceType::Default, false, false);
    assert!(cmd.apply(&program, &DummyMonitor));
    assert_eq!(body_of(&program, cmd.get_function().unwrap()), body);
}

#[test]
fn an_explicit_body_overlapping_a_function_takes_the_overlap_from_it() {
    let program = program_with(toy(), 0x1000, &TOY_FLOWS, &[0x1000]);
    let first = create(&program, 0x1000).unwrap();
    let mut cmd = CreateFunctionCmd::with_entry(None, at(&program, 0x1004), Some(range(&program, 0x1004, 0x1007)), SourceType::Default, false, false);
    assert!(cmd.apply(&program, &DummyMonitor), "{:?}", cmd.get_status_msg());
    assert_eq!(body_of(&program, cmd.get_function().unwrap()), range(&program, 0x1004, 0x1007));
    // the earlier function keeps what comes before the new entry, and what the new body does not use
    let mut kept = range(&program, 0x1000, 0x1003);
    kept.add_range(&at(&program, 0x1008), &at(&program, 0x1009));
    assert_eq!(body_of(&program, first), kept);
}

#[test]
fn creating_where_no_function_can_start_fails_like_java() {
    let program = program_with(toy(), 0x1000, &TOY_FLOWS, &[0x1000]);
    // no memory: no code unit at all
    let msg = create(&program, 0x9000).unwrap_err();
    assert_eq!(msg, format!("Unable to create function at {}", at(&program, 0x9000)));
    assert_eq!(function_count(&program), 0);

    // defined data cannot be a function entry
    let pointer = crate::program::model::data::pointer_data_type::PointerDataType::new_with(
        None::<Arc<dyn crate::program::model::data::data_type::DataType>>,
        2,
        None,
    )
    .unwrap();
    let data_program = ProgramDB::new("data".into(), toy()).unwrap();
    let start = at(&data_program, 0x1000);
    data_program
        .get_memory()
        .write()
        .unwrap()
        .create_initialized_block("data", &start, Some(&mut &[0u8; 8][..]), 8, None, false)
        .unwrap();
    data_program.create_data(&start, Arc::new(pointer)).unwrap();
    let msg = create(&data_program, 0x1000).unwrap_err();
    assert_eq!(msg, "Function entryPoint may not be created on defined data");
    assert_eq!(function_count(&data_program), 0);
}

#[test]
fn undefined_memory_makes_a_one_address_placeholder_function() {
    let program = program_with(toy(), 0x1000, &TOY_FLOWS, &[]);
    let id = create(&program, 0x1000).unwrap();
    assert_eq!(body_of(&program, id), range(&program, 0x1000, 0x1000));
    // once the code is there, re-creating grows the placeholder
    disassemble(&program, 0x1000, true);
    let mut cmd = CreateFunctionCmd::for_entry(at(&program, 0x1000));
    assert!(cmd.apply(&program, &DummyMonitor));
    assert_eq!(body_of(&program, id), range(&program, 0x1000, 0x1009));
    assert_eq!(function_count(&program), 1);
}

#[test]
fn an_existing_function_is_left_alone_unless_recreated() {
    let program = program_with(toy(), 0x1000, &TOY_FLOWS, &[0x1000]);
    let id = create(&program, 0x1000).unwrap();
    // shrink it behind the command's back
    let small = range(&program, 0x1000, 0x1003);
    program.get_function_store().write().unwrap().set_body(id, &small).unwrap();

    let mut plain = CreateFunctionCmd::for_entry(at(&program, 0x1000));
    assert!(plain.apply(&program, &DummyMonitor));
    assert_eq!(body_of(&program, id), small);

    let mut again = CreateFunctionCmd::with_entry(None, at(&program, 0x1000), None, SourceType::Default, false, true);
    assert!(again.apply(&program, &DummyMonitor));
    assert_eq!(body_of(&program, id), range(&program, 0x1000, 0x1009));
    assert_eq!(function_count(&program), 1);

    // nothing changed: re-creating still succeeds
    let mut third = CreateFunctionCmd::with_entry(None, at(&program, 0x1000), None, SourceType::Default, false, true);
    assert!(third.apply(&program, &DummyMonitor));
}

#[test]
fn finding_the_entry_inside_an_existing_function_creates_nothing() {
    let program = program_with(toy(), 0x1000, &TOY_FLOWS, &[0x1000]);
    let id = create(&program, 0x1000).unwrap();
    let mut cmd = CreateFunctionCmd::for_entry_finding(at(&program, 0x1006), true);
    assert!(cmd.apply(&program, &DummyMonitor));
    assert_eq!(function_count(&program), 1);
    assert_eq!(body_of(&program, id), range(&program, 0x1000, 0x1009));
}

#[test]
fn finding_the_entry_walks_back_to_the_function_that_flows_here() {
    let program = program_with(toy(), 0x1000, &TOY_FLOWS, &[0x1000]);
    let id = create(&program, 0x1000).unwrap();
    // re-creating from a place inside the function finds the entry by following flow back into it
    let mut cmd = CreateFunctionCmd::with_entry(None, at(&program, 0x1006), None, SourceType::Default, true, true);
    assert!(cmd.apply(&program, &DummyMonitor), "{:?}", cmd.get_status_msg());
    assert_eq!(function_count(&program), 1);
    assert_eq!(body_of(&program, id), range(&program, 0x1000, 0x1009));
    // outside any function, the address itself is the entry
    let outside = program_with(toy(), 0x1000, &TOY_FLOWS, &[0x1000]);
    let mut cmd = CreateFunctionCmd::for_entry_finding(at(&outside, 0x1006), true);
    assert!(cmd.apply(&outside, &DummyMonitor), "{:?}", cmd.get_status_msg());
    assert_eq!(*record(&outside, cmd.get_function().unwrap()).entry(), at(&outside, 0x1006));
}

#[test]
fn a_new_function_takes_the_shared_tail_from_an_earlier_one() {
    let program = program_with(toy(), 0x1000, &TOY_FLOWS, &[0x1000]);
    let first = create(&program, 0x1000).unwrap();
    // the return at 0x1008 is in the first function; a function that starts there takes it
    let second = create(&program, 0x1008).unwrap();
    assert_eq!(body_of(&program, second), range(&program, 0x1008, 0x1009));
    assert_eq!(body_of(&program, first), {
        let mut body = range(&program, 0x1000, 0x1007);
        body.delete_range(&at(&program, 0x1008), &at(&program, 0x1009));
        body
    });
}

#[test]
fn the_body_stops_at_another_functions_entry() {
    let program = program_with(toy(), 0x1000, &TOY_FLOWS, &[0x1000]);
    // a function at 0x1006 first: the first function's flow runs into its entry and stops there
    let inner = create(&program, 0x1006).unwrap();
    let outer = create(&program, 0x1000).unwrap();
    assert_eq!(body_of(&program, inner), range(&program, 0x1006, 0x1009));
    // the flow does not enter the other function; the jump's target 0x1008 is inside it too
    assert_eq!(body_of(&program, outer), range(&program, 0x1000, 0x1005));
    // following into other functions is the option that brings them in
    let all = get_function_body(&program, &at(&program, 0x1000), true, &DummyMonitor);
    assert_eq!(all, range(&program, 0x1000, 0x1009));
    assert_eq!(get_function_body_including_functions(&program, &at(&program, 0x1000)), all);
}

/// ```text
/// 0x2000: jmp 0x2004
/// 0x2004: ret
/// ```
const TOY_THUNK: [u8; 6] = [0x20, 0x02, 0x00, 0x00, 0x31, 0x00];

#[test]
fn a_jump_to_an_existing_function_creates_a_thunk() {
    let program = program_with(toy(), 0x2000, &TOY_THUNK, &[0x2000, 0x2004]);
    let target = create(&program, 0x2004).unwrap();
    assert_eq!(
        get_thunked_addr(&program, &at(&program, 0x2000), true),
        Some(ThunkTarget::Address(at(&program, 0x2004)))
    );
    let thunk = create(&program, 0x2000).unwrap();
    let thunk_record = record(&program, thunk);
    assert!(thunk_record.is_thunk());
    assert_eq!(thunk_record.thunk_target(), Some(target));
    assert_eq!(*thunk_record.body(), range(&program, 0x2000, 0x2001));
    assert_eq!(name_of(&program, thunk), "thunk_FUN_00002004");
    assert!(is_thunk(&program, &at(&program, 0x2000)));
    assert!(!is_thunk(&program, &at(&program, 0x2004)));
}

#[test]
fn a_thunk_to_code_without_a_function_creates_that_function() {
    let program = program_with(toy(), 0x2000, &TOY_THUNK, &[0x2000, 0x2004]);
    let thunk = create(&program, 0x2000).unwrap();
    let target = function_at(&program, &at(&program, 0x2004)).expect("the thunked function was created").id();
    assert_eq!(record(&program, thunk).thunk_target(), Some(target));
    assert_eq!(function_count(&program), 2);
}

#[test]
fn a_thunk_command_converts_an_existing_function() {
    let program = program_with(toy(), 0x2000, &TOY_THUNK, &[0x2000, 0x2004]);
    let target = create(&program, 0x2004).unwrap();
    program.create_function("", &at(&program, 0x2000), &range(&program, 0x2000, 0x2001), SourceType::Default).unwrap();
    let mut cmd = CreateThunkFunctionCmd::new(at(&program, 0x2000), None, Some(at(&program, 0x2004)), &[]);
    assert!(cmd.apply(&program, &DummyMonitor));
    assert_eq!(cmd.get_referenced_function(), Some(target));
    let thunk = cmd.get_thunk_function().unwrap();
    assert_eq!(record(&program, thunk).thunk_target(), Some(target));
    assert_eq!(function_count(&program), 2);
}

#[test]
fn a_thunk_command_without_a_jump_needs_a_body() {
    let program = program_with(toy(), 0x1000, &TOY_FLOWS, &[0x1000]);
    // the first instruction is a conditional branch: not a thunk, and nowhere to find a target
    let mut cmd = CreateThunkFunctionCmd::for_entry(at(&program, 0x1000), true);
    assert!(!cmd.apply(&program, &DummyMonitor));
    assert!(cmd.get_status_msg().unwrap().starts_with("Failed to create thunk at"));
    assert!(cmd.get_thunk_function().is_none());
    assert_eq!(function_count(&program), 0);
    // a thunk to an address outside memory thunks the external function for that address
    let mut external = CreateThunkFunctionCmd::new(at(&program, 0x1004), Some(range(&program, 0x1004, 0x1005)), Some(at(&program, 0x9000)), &[]);
    assert!(external.apply(&program, &DummyMonitor), "{:?}", external.get_status_msg());
    let target = external.get_referenced_function().unwrap();
    let functions = program.get_function_store();
    assert!(functions.read().unwrap().is_external(target));
    assert_eq!(record(&program, external.get_thunk_function().unwrap()).thunk_target(), Some(target));
    assert_eq!(program.external_function_for_address(&at(&program, 0x9000)).unwrap(), target, "the same address is the same function");
}

#[test]
fn fixing_up_a_body_grows_it_as_code_is_disassembled() {
    // 0x1000: bz r0, 0x1006 ; 0x1002: mov ; 0x1004: jmp 0x1008 ; 0x1006: add ; 0x1008: ret
    let program = program_with(toy(), 0x1000, &TOY_FLOWS, &[]);
    let mut first_only = DisassembleCommand::new(at(&program, 0x1000), Some(range(&program, 0x1000, 0x1001)), true);
    assert!(first_only.apply(&program, &DummyMonitor));
    let id = create(&program, 0x1000).unwrap();
    assert_eq!(body_of(&program, id), range(&program, 0x1000, 0x1001));
    // nothing new: nothing changes
    assert!(!fixup_function_body(&program, Some(id), &DummyMonitor).unwrap());

    disassemble(&program, 0x1002, true);
    disassemble(&program, 0x1006, true);
    assert!(fixup_function_body(&program, Some(id), &DummyMonitor).unwrap());
    assert_eq!(body_of(&program, id), range(&program, 0x1000, 0x1009));
    assert!(!fixup_function_body(&program, Some(id), &DummyMonitor).unwrap());

    // through an instruction inside the function; no instruction is a success
    assert!(!fixup_function_body_containing(&program, Some(&at(&program, 0x1002)), &DummyMonitor).unwrap());
    assert!(fixup_function_body_containing(&program, None, &DummyMonitor).unwrap());
    assert!(!fixup_function_body(&program, None, &DummyMonitor).unwrap());
}

#[test]
fn fixing_up_makes_a_function_a_thunk_once_its_code_is_a_jump() {
    let program = program_with(toy(), 0x2000, &TOY_THUNK, &[0x2004]);
    let target = create(&program, 0x2004).unwrap();
    // a placeholder at 0x2000 (no code yet), then the jump is disassembled
    let placeholder = create(&program, 0x2000).unwrap();
    assert!(!record(&program, placeholder).is_thunk());
    disassemble(&program, 0x2000, false);
    assert!(fixup_function_body(&program, Some(placeholder), &DummyMonitor).unwrap());
    let fixed = record(&program, placeholder);
    assert_eq!(fixed.thunk_target(), Some(target));
    assert_eq!(*fixed.body(), range(&program, 0x2000, 0x2001));
}

/// `fixupFunctionBody` only makes a function a thunk while its signature source is DEFAULT: a function with an imported
/// signature (a DWARF function) stays a function.
#[test]
fn fixing_up_leaves_a_function_with_a_set_signature_alone() {
    let program = program_with(toy(), 0x2000, &TOY_THUNK, &[0x2004]);
    let target = create(&program, 0x2004).unwrap();
    let placeholder = create(&program, 0x2000).unwrap();
    disassemble(&program, 0x2000, false);
    assert!(program.get_function_store().write().unwrap().set_signature_source(placeholder, SourceType::Imported));
    assert!(fixup_function_body(&program, Some(placeholder), &DummyMonitor).unwrap(), "the body was fixed");
    assert_ne!(Some(target), record(&program, placeholder).thunk_target());
    assert!(!record(&program, placeholder).is_thunk());
    // the body is still computed from the flow
    assert_eq!(*record(&program, placeholder).body(), range(&program, 0x2000, 0x2001));
}

/// A monitor whose user has already cancelled.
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
        -1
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

#[test]
fn cancelling_stops_creating() {
    let program = program_with(toy(), 0x1000, &TOY_FLOWS, &[0x1000]);
    let monitor = Cancelled;
    let mut cmd = CreateFunctionCmd::for_entry(at(&program, 0x1000));
    assert!(!cmd.apply(&program, &monitor));
    assert_eq!(function_count(&program), 0);
}

/// ```text
/// 0x401000: xor eax,eax
/// 0x401002: inc eax          <- loop
/// 0x401004: cmp eax,5
/// 0x401007: jnz 0x401002
/// 0x401009: ret
/// ```
const X86_LOOP: [u8; 0xa] = [0x31, 0xc0, 0xff, 0xc0, 0x83, 0xf8, 0x05, 0x75, 0xf9, 0xc3];

#[test]
fn an_x86_loop_function_has_the_whole_loop_as_its_body() {
    let Some(language) = x86() else { return };
    let program = program_with(language, 0x401000, &X86_LOOP, &[0x401000]);
    let id = create(&program, 0x401000).unwrap();
    assert_eq!(body_of(&program, id), range(&program, 0x401000, 0x401009));
    assert!(!record(&program, id).is_thunk());
}

/// ```text
/// 0x402000: push rbp
/// 0x402001: nop
/// 0x402002: nop
/// 0x402003: xor eax,eax      <- another function
/// 0x402005: ret
/// ```
const X86_FALLS_INTO_FUNCTION: [u8; 6] = [0x55, 0x90, 0x90, 0x31, 0xc0, 0xc3];

#[test]
fn an_x86_body_stops_where_it_falls_into_another_function() {
    let Some(language) = x86() else { return };
    let program = program_with(language, 0x402000, &X86_FALLS_INTO_FUNCTION, &[0x402000, 0x402003]);
    let next = create(&program, 0x402003).unwrap();
    let first = create(&program, 0x402000).unwrap();
    assert_eq!(body_of(&program, first), range(&program, 0x402000, 0x402002));
    assert_eq!(body_of(&program, next), range(&program, 0x402003, 0x402005));
}

/// ```text
/// 0x403000: call 0x403010
/// 0x403005: ret
/// 0x403010: xor eax,eax
/// 0x403012: ret
/// ```
const X86_CALL: [u8; 0x13] = [0xe8, 0x0b, 0, 0, 0, 0xc3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x31, 0xc0, 0xc3];

#[test]
fn an_x86_call_does_not_pull_the_callee_into_the_body() {
    let Some(language) = x86() else { return };
    let program = program_with(language, 0x403000, &X86_CALL, &[0x403000, 0x403010]);
    let id = create(&program, 0x403000).unwrap();
    assert_eq!(body_of(&program, id), range(&program, 0x403000, 0x403005));
    assert!(!record(&program, id).is_thunk());
    // the callee has no function until asked for
    assert!(function_at(&program, &at(&program, 0x403010)).is_none());
    assert_eq!(function_count(&program), 1);
    // even a body that follows into other functions does not follow the call
    assert!(!get_function_body(&program, &at(&program, 0x403000), true, &DummyMonitor).contains(&at(&program, 0x403010)));
}

/// ```text
/// 0x404000: jmp 0x404010
/// 0x404010: xor eax,eax
/// 0x404012: ret
/// ```
const X86_JMP: [u8; 0x13] = [0xe9, 0x0b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x31, 0xc0, 0xc3];

#[test]
fn an_x86_jmp_rel32_to_a_function_is_a_thunk() {
    let Some(language) = x86() else { return };
    let program = program_with(language, 0x404000, &X86_JMP, &[0x404000, 0x404010]);
    let target = create(&program, 0x404010).unwrap();
    assert_eq!(
        get_thunked_addr(&program, &at(&program, 0x404000), true),
        Some(ThunkTarget::Address(at(&program, 0x404010)))
    );
    let thunk = create(&program, 0x404000).unwrap();
    let thunk_record = record(&program, thunk);
    assert_eq!(thunk_record.thunk_target(), Some(target));
    assert_eq!(*thunk_record.body(), range(&program, 0x404000, 0x404004));
    assert_eq!(name_of(&program, thunk), "thunk_FUN_00404010");
    // the function it thunks is not one
    assert_eq!(get_thunked_addr(&program, &at(&program, 0x404010), true), None);
}

/// ```text
/// 0x405000: jmp qword ptr [0x405010]
/// 0x405007: ret
/// 0x405010: pointer to 0x405020
/// 0x405020: xor eax,eax
/// 0x405022: ret
/// ```
fn x86_pointer_program(language: Arc<SleighLanguage>, instruction_ref: RefType) -> ProgramDB {
    use crate::program::model::data::data_type::DataType;
    let mut code = vec![0xff, 0x24, 0x25, 0x10, 0x50, 0x40, 0x00, 0xc3];
    code.resize(0x10, 0);
    code.extend_from_slice(&0x405020u64.to_le_bytes());
    code.resize(0x20, 0);
    code.extend_from_slice(&[0x31, 0xc0, 0xc3]);
    let program = program_with(language, 0x405000, &code, &[0x405000, 0x405020]);
    let pointer = crate::program::model::data::pointer_data_type::PointerDataType::new_with(None::<Arc<dyn DataType>>, 8, None).unwrap();
    program.create_data(&at(&program, 0x405010), Arc::new(pointer)).unwrap();
    let references = program.get_reference_store();
    let mut references = references.write().unwrap();
    references
        .add_memory_reference(at(&program, 0x405000), at(&program, 0x405010), instruction_ref, SourceType::Analysis, 0)
        .unwrap();
    references
        .add_memory_reference(at(&program, 0x405010), at(&program, 0x405020), RefType::Data, SourceType::Analysis, 0)
        .unwrap();
    drop(references);
    program
}

#[test]
fn an_x86_jmp_through_a_pointer_is_a_thunk_to_the_pointed_function() {
    let Some(language) = x86() else { return };
    for instruction_ref in [RefType::Data, RefType::Indirection] {
        let program = x86_pointer_program(language.clone(), instruction_ref);
        let target = create(&program, 0x405020).unwrap();
        assert_eq!(
            get_thunked_addr(&program, &at(&program, 0x405000), true),
            Some(ThunkTarget::Address(at(&program, 0x405020))),
            "{instruction_ref:?}"
        );
        let thunk = create(&program, 0x405000).unwrap();
        let thunk_record = record(&program, thunk);
        assert_eq!(thunk_record.thunk_target(), Some(target), "{instruction_ref:?}");
        assert_eq!(*thunk_record.body(), range(&program, 0x405000, 0x405006), "{instruction_ref:?}");
    }
}

#[test]
fn an_x86_jump_to_itself_is_not_a_thunk() {
    let Some(language) = x86() else { return };
    // 0x407000: jmp 0x407000
    let program = program_with(language, 0x407000, &[0xe9, 0xfb, 0xff, 0xff, 0xff], &[0x407000]);
    assert_eq!(get_thunked_addr(&program, &at(&program, 0x407000), true), Some(ThunkTarget::Address(at(&program, 0x407000))));
    let id = create(&program, 0x407000).unwrap();
    assert!(!record(&program, id).is_thunk());
    assert_eq!(body_of(&program, id), range(&program, 0x407000, 0x407004));
}

#[test]
fn an_x86_store_or_unset_register_use_is_not_a_thunk() {
    let Some(language) = x86() else { return };
    // 0x406000: mov [0x406100], eax ; jmp 0x406010   -- a store is a side effect
    // 0x406010: ret
    let mut code = vec![0x89, 0x04, 0x25, 0x00, 0x61, 0x40, 0x00, 0xe9, 0x04, 0, 0, 0];
    code.resize(0x10, 0);
    code.push(0xc3);
    let program = program_with(language, 0x406000, &code, &[0x406000, 0x406010]);
    assert_eq!(get_thunked_addr(&program, &at(&program, 0x406000), true), None);
    // without the side-effect check the jump is found
    assert_eq!(
        get_thunked_addr(&program, &at(&program, 0x406000), false),
        Some(ThunkTarget::Address(at(&program, 0x406010)))
    );
    let id = create(&program, 0x406000).unwrap();
    assert!(!record(&program, id).is_thunk());
}

/// Every function of `funcs.c` (an ELF built by gcc, checked in with the `objdump`/`readelf`
/// dumps of it) gets a body that starts at its symbol, stays inside its symbol's extent, and
/// holds every direct jump target of its instructions; calls do not widen it.
#[test]
fn funcs_o0_functions_get_the_bodies_objdump_shows() {
    use crate::program::disassemble::disassembler::listing_tests::{disassemble_funcs, load_funcs_fixture, objdump_funcs, objdump_insns};
    let Some((program, _, entry)) = load_funcs_fixture("funcs-O0", "funcs_o0_functions_get_the_bodies_objdump_shows") else {
        return;
    };
    disassemble_funcs(&program, &entry);
    let at = |o: i64| entry.add_wrap(o - entry.offset());
    let insns = objdump_insns();
    let funcs = objdump_funcs();
    for (addr, size, name) in &funcs {
        // the loader has made a one-byte function at each function symbol
        let mut cmd = CreateFunctionCmd::for_entry(at(*addr));
        assert!(cmd.apply(&program, &DummyMonitor), "{name}: {:?}", cmd.get_status_msg());
        let id = program.get_function_store().read().unwrap().function_at(&at(*addr)).unwrap().id();
        let created = record(&program, id);
        assert_eq!(*created.entry(), at(*addr), "{name}");
        let body = created.body();
        assert_eq!(body.min_address(), Some(at(*addr)), "{name}");
        assert!(body.max_address().unwrap() <= at(addr + size - 1), "{name} stays inside its symbol");
        for insn in insns.iter().filter(|i| i.addr >= *addr && i.addr < addr + size) {
            let inside = |t: &i64| *t >= *addr && *t < addr + size;
            if let Some(target) = insn.target {
                if insn.mnemonic != "CALL" && inside(&target) {
                    assert!(body.contains(&at(target)), "{name}: jump target {target:#x} in the body");
                }
                if insn.mnemonic == "CALL" && !inside(&target) {
                    assert!(!body.contains(&at(target)), "{name}: callee {target:#x} is not in the body");
                }
            }
        }
        // a second command finds the function and changes nothing
        let mut again = CreateFunctionCmd::for_entry(at(*addr));
        assert!(again.apply(&program, &DummyMonitor));
        assert_eq!(*record(&program, id).body(), *body, "{name}");
    }
    // the loader made a function of every function symbol in the file (15, crt ones included) and
    // a linkage function for each import (__libc_start_main, printf, exit), which thunks the
    // import's external function (`getFunctionCount` counts external functions too)
    assert_eq!(function_count(&program), 15 + 3 + 3);
}

// ---- thunks to the external functions of the EXTERNAL block -----------------------------------

/// Two GOT-style stubs and the pointers they jump through, with an EXTERNAL block of 0x20 bytes
/// at 0x500000:
///
/// ```text
/// 0x405000: jmp qword ptr [0x405010]     0x405010: pointer to 0x500000
/// 0x405008: jmp qword ptr [0x405018]     0x405018: pointer to `second`
/// ```
fn x86_external_program(language: Arc<SleighLanguage>, second: i64) -> ProgramDB {
    use crate::program::model::data::data_type::DataType;
    use crate::program::model::mem::memory_block::EXTERNAL_BLOCK_NAME;
    let mut code = vec![0xff, 0x24, 0x25, 0x10, 0x50, 0x40, 0x00, 0xc3, 0xff, 0x24, 0x25, 0x18, 0x50, 0x40, 0x00, 0xc3];
    code.extend_from_slice(&0x500000u64.to_le_bytes());
    code.extend_from_slice(&(second as u64).to_le_bytes());
    let program = program_with(language, 0x405000, &code, &[0x405000, 0x405008]);
    program
        .get_memory()
        .write()
        .unwrap()
        .create_uninitialized_block(EXTERNAL_BLOCK_NAME, &at(&program, 0x500000), 0x20, false)
        .unwrap();
    let pointer = crate::program::model::data::pointer_data_type::PointerDataType::new_with(None::<Arc<dyn DataType>>, 8, None).unwrap();
    let pointer: Arc<dyn DataType> = Arc::new(pointer);
    let mut references = Vec::new();
    for (stub, got, to) in [(0x405000, 0x405010, 0x500000), (0x405008, 0x405018, second)] {
        program.create_data(&at(&program, got), pointer.clone()).unwrap();
        references.push((stub, got, RefType::Data));
        references.push((got, to, RefType::Data));
    }
    let store = program.get_reference_store();
    let mut store = store.write().unwrap();
    for (from, to, ref_type) in references {
        store.add_memory_reference(at(&program, from), at(&program, to), ref_type, SourceType::Analysis, 0).unwrap();
    }
    drop(store);
    program
}

use crate::program::model::symbol::SymbolTable;

fn labels_at(program: &ProgramDB, offset: i64) -> Vec<String> {
    let symbols = program.get_symbol_table();
    let symbols = symbols.read().unwrap();
    symbols
        .get_symbols(&at(program, offset))
        .unwrap()
        .iter()
        .filter(|s| s.get_symbol_type() == crate::program::model::symbol::SymbolType::Label)
        .map(|s| s.get_name().to_string())
        .collect()
}

fn label(program: &ProgramDB, offset: i64, name: &str) {
    program.get_symbol_table().write().unwrap().create_label(&at(program, offset), name, SourceType::Imported).unwrap();
}

fn external_function_count(program: &ProgramDB) -> usize {
    program.get_function_store().read().unwrap().external_functions().count()
}

#[test]
fn a_stub_thunks_the_existing_thunk_in_the_external_block() {
    let Some(language) = x86() else { return };
    let program = x86_external_program(language, 0x500008);
    let (_, puts) = program.add_ext_function(None, "puts", SourceType::Imported).unwrap();
    let in_block = program
        .create_thunk_function("", &at(&program, 0x500000), &AddressSet::from_start_end(at(&program, 0x500000), at(&program, 0x500000)), puts, SourceType::Default)
        .unwrap();
    let stub = create(&program, 0x405000).unwrap();
    let stub_record = record(&program, stub);
    assert_eq!(stub_record.thunk_target(), Some(in_block));
    assert_eq!(*stub_record.body(), range(&program, 0x405000, 0x405006));
    assert_eq!(external_function_count(&program), 1);
    assert_eq!(name_of(&program, stub), "puts");
}

#[test]
fn a_lone_label_in_the_external_block_becomes_an_external_function_with_a_thunk_chain() {
    let Some(language) = x86() else { return };
    let program = x86_external_program(language, 0x500008);
    label(&program, 0x500000, "__gmon_start__");
    let stub = create(&program, 0x405000).unwrap();

    // the label became an external function in <EXTERNAL>
    assert_eq!(external_function_count(&program), 1);
    let externals = program.get_external_store();
    let (ext_addr, external) = {
        let externals = externals.read().unwrap();
        let location = externals.unique_location(None, "__gmon_start__").expect("one location");
        (location.ext_addr(), location.function().expect("it is a function"))
    };
    assert_eq!(ext_addr, 1);
    assert_eq!(externals.read().unwrap().library_names(), vec!["<EXTERNAL>"]);
    // the label is gone from the block, where a one-address thunk to the external function stands
    assert!(labels_at(&program, 0x500000).is_empty());
    let in_block = function_at(&program, &at(&program, 0x500000)).expect("a thunk in the EXTERNAL block");
    assert_eq!(in_block.thunk_target(), Some(external));
    assert_eq!(*in_block.body(), range(&program, 0x500000, 0x500000));
    // and the stub thunks that
    assert_eq!(record(&program, stub).thunk_target(), Some(in_block.id()));
    assert_eq!(name_of(&program, stub), "__gmon_start__");
    assert_eq!(name_of(&program, in_block.id()), "__gmon_start__");
    assert!(program.get_function_store().read().unwrap().is_external(external));
}

#[test]
fn a_second_reference_reuses_the_external_location() {
    let Some(language) = x86() else { return };
    let program = x86_external_program(language, 0x500008);
    label(&program, 0x500000, "puts");
    label(&program, 0x500008, "puts");
    let first = create(&program, 0x405000).unwrap();
    let second = create(&program, 0x405008).unwrap();
    assert_eq!(external_function_count(&program), 1, "one external function for both labels");
    let external = program.get_external_store().read().unwrap().unique_location(None, "puts").unwrap().function().unwrap();
    for offset in [0x500000, 0x500008] {
        assert!(labels_at(&program, offset).is_empty());
        let in_block = function_at(&program, &at(&program, offset)).unwrap();
        assert_eq!(in_block.thunk_target(), Some(external), "{offset:#x}");
    }
    assert_ne!(first, second);
    assert_eq!(name_of(&program, first), "puts");
    assert_eq!(name_of(&program, second), "puts");
}

#[test]
fn an_ambiguous_or_non_lone_label_is_left_alone() {
    use crate::app::cmd::function::create_thunk_function_cmd::get_thunked_external_function_address;
    let Some(language) = x86() else { return };
    let program = x86_external_program(language, 0x500008);
    // not in the EXTERNAL block
    label(&program, 0x405020, "puts");
    assert_eq!(get_thunked_external_function_address(&program, &at(&program, 0x405020)), None);
    // two labels at one address
    label(&program, 0x500000, "a");
    label(&program, 0x500000, "b");
    assert_eq!(get_thunked_external_function_address(&program, &at(&program, 0x500000)), None);
    assert_eq!(labels_at(&program, 0x500000).len(), 2);
    // a name two libraries already have
    program.add_ext_function(Some("liba.so"), "dup", SourceType::Imported).unwrap();
    program.add_ext_function(Some("libb.so"), "dup", SourceType::Imported).unwrap();
    label(&program, 0x500008, "dup");
    assert_eq!(get_thunked_external_function_address(&program, &at(&program, 0x500008)), None);
    assert_eq!(labels_at(&program, 0x500008), vec!["dup"]);
    assert_eq!(external_function_count(&program), 2);
}

#[test]
fn creating_a_function_at_a_lone_external_block_label_makes_an_external_thunk() {
    let Some(language) = x86() else { return };
    let program = x86_external_program(language, 0x500008);
    label(&program, 0x500010, "exit");
    let function = create(&program, 0x500010).unwrap();
    let thunk = record(&program, function);
    assert_eq!(*thunk.entry(), at(&program, 0x500010));
    let external = program.get_external_store().read().unwrap().unique_location(None, "exit").unwrap().function().unwrap();
    assert_eq!(thunk.thunk_target(), Some(external));
    assert!(labels_at(&program, 0x500010).is_empty());
    assert_eq!(name_of(&program, function), "exit");
}

/// A program with one external location, `name` in `KERNEL32.DLL`, that is not a function (as the PE
/// loader leaves an import), and the location's address in the external space.
fn program_with_external_location(name: &str) -> (ProgramDB, Address) {
    let program = ProgramDB::new("externals".into(), toy()).unwrap();
    let factory = program.get_language().get_address_factory();
    let location = {
        let store = program.get_external_store();
        let mut store = store.write().unwrap();
        store.add_location(Some("KERNEL32.DLL"), Some(name), None, SourceType::Imported, &*factory).unwrap().0
    };
    let ext_addr = {
        let store = program.get_external_store();
        let store = store.read().unwrap();
        crate::program::database::external::ExternalStore::external_address(store.location(location).unwrap().ext_addr())
    };
    (program, ext_addr)
}

#[test]
fn creating_a_function_at_an_external_location_makes_it_an_external_function() {
    // `CreateFunctionCmd.applyTo`, `origEntry.isExternalAddress()`: `ExternalLocation.createFunction()`
    let (program, ext_addr) = program_with_external_location("Sleep");
    assert_eq!(external_function_count(&program), 0);
    let mut cmd = CreateFunctionCmd::for_entry(ext_addr.clone());
    // as in Java the external branch counts no created function and sets none
    assert!(!cmd.apply(&program, &DummyMonitor));
    assert_eq!(cmd.get_function(), None);
    assert_eq!(external_function_count(&program), 1);
    let store = program.get_external_store();
    let store = store.read().unwrap();
    let location = store.location_at(&ext_addr).unwrap().expect("the location");
    assert!(location.function().is_some());
    assert_eq!(location.label(), Some("Sleep"));

    // a second command keeps the function that is there
    drop(store);
    let mut again = CreateFunctionCmd::for_entry(ext_addr);
    again.apply(&program, &DummyMonitor);
    assert_eq!(external_function_count(&program), 1);
}

#[test]
fn creating_a_named_function_at_an_external_location_names_the_location() {
    let (program, ext_addr) = program_with_external_location("Sleep");
    let mut cmd = CreateFunctionCmd::with_entry(Some("SleepEx"), ext_addr.clone(), None, SourceType::UserDefined, false, false);
    cmd.apply(&program, &DummyMonitor);
    assert_eq!(external_function_count(&program), 1);
    let store = program.get_external_store();
    let store = store.read().unwrap();
    assert_eq!(store.location_at(&ext_addr).unwrap().unwrap().label(), Some("SleepEx"));
}

#[test]
fn an_external_address_without_a_location_is_skipped() {
    // `oldSym == null` -- "skip bad external address"
    let (program, _) = program_with_external_location("Sleep");
    let bad = crate::program::database::external::ExternalStore::external_address(0x7000);
    let mut cmd = CreateFunctionCmd::for_entry(bad);
    assert!(!cmd.apply(&program, &DummyMonitor));
    assert_eq!(external_function_count(&program), 0);
}
