//! A `ProgramDB`'s register context (`ProgramRegisterContextDB`) over the x86-64 language of the
//! local Ghidra distribution (a test that cannot find one says so and returns): its defaults,
//! values set over ranges, and the consumers that read and write it -- the disassembler, the
//! pseudo disassembler and its context, and the constant propagator's start values.
//!
//! x86's context register carries the operand size (`opsize`: 1 is 32 bit, 0 is 16 bit) and the
//! address size (`addrsize`), so a value set before disassembly changes what the bytes decode to:
//! `b8 01 00 c3 cc` is `MOV EAX,0xc3cc0001`... under the default and `MOV AX,0x1` (three bytes)
//! with `opsize` 0.

use std::sync::Arc;

use crate::app::plugin::core::analysis::test_support::{at, x86_program, Block};
use crate::app::util::pseudo_disassembler::PseudoDisassembler;
use crate::app::util::pseudo_disassembler_context::PseudoDisassemblerContext;
use crate::program::database::program_db::ProgramDB;
use crate::program::disassemble::disassembler::Disassembler;
use crate::program::model::address::{AddressSet, AddressSetView};
use crate::program::model::lang::processor_context_view::ProcessorContextView;
use crate::program::model::lang::instruction_error::{InstructionError, InstructionErrorType};
use crate::program::model::lang::register::Register;
use crate::program::model::lang::register_value::RegisterValue;
use crate::program::model::lang::Language;
use crate::program::model::listing::{CodeUnit, Program, ProgramContext};
use crate::program::util::symbolic_propogator::SymbolicPropogator;
use crate::util::task::DummyMonitor;

const TEXT: i64 = 0x1000;

/// `mov eax, 0xc3cc0001` -- or, with a 16 bit operand size, `mov ax, 1; ret`.
const MOV_THEN_RET: [u8; 8] = [0xb8, 0x01, 0x00, 0xc3, 0xcc, 0xcc, 0xcc, 0xcc];

fn program(test: &str, bytes: &[u8]) -> Option<ProgramDB> {
    x86_program(test, &[Block { name: ".text", start: TEXT, bytes, execute: true }])
}

fn register(program: &ProgramDB, name: &str) -> Register {
    program.get_language().get_register_by_name(name).unwrap_or_else(|| panic!("no register {name}"))
}

/// The ranges of `name`'s values in the program's context, as offsets.
fn ranges(program: &ProgramDB, name: &str) -> Vec<(i64, i64)> {
    let register = register(program, name);
    let context = program.get_program_context().expect("a program context");
    context
        .get_register_value_address_ranges(&register)
        .map(|r| (r.min_address().offset(), r.max_address().offset()))
        .collect()
}

fn value(program: &ProgramDB, name: &str, offset: i64) -> Option<i128> {
    let register = register(program, name);
    let context = program.get_program_context().expect("a program context");
    context.get_value(&register, &at(program, offset), false)
}

fn set(program: &ProgramDB, name: &str, from: i64, to: i64, value: Option<i128>) {
    let register = register(program, name);
    let mut context = program.get_program_context().expect("a program context");
    context.set_value(&register, &at(program, from), &at(program, to), value).expect("context written");
}

/// The length and text of the instructions the program's listing holds in the first sixteen bytes.
fn listing(program: &ProgramDB) -> Vec<(i64, usize, String)> {
    program
        .instruction_summaries(&at(program, TEXT), &at(program, TEXT + 15))
        .into_iter()
        .map(|u| (u.address.offset(), u.length, format!("{} {}", u.mnemonic, u.operand_text)))
        .collect()
}

fn disassemble_at_text(program: &ProgramDB, follow_flow: bool) {
    let mut disassembler = Disassembler::get_program_disassembler(program, Arc::new(DummyMonitor), None);
    disassembler.disassemble_program(program, &at(program, TEXT), None, follow_flow);
}

#[test]
fn a_programs_context_starts_with_the_language_defaults() {
    let Some(program) = program("a_programs_context_starts_with_the_language_defaults", &MOV_THEN_RET) else {
        return;
    };
    let context = program.get_program_context().expect("a ProgramDB has a program context");
    assert_eq!(context.get_base_context_register().name(), "contextreg");
    drop(context);

    // x86-64.pspec: <set name="addrsize" val="2"/> <set name="opsize" val="1"/> and longMode=1
    assert_eq!(value(&program, "addrsize", TEXT), Some(2));
    assert_eq!(value(&program, "opsize", TEXT), Some(1));
    assert_eq!(value(&program, "longMode", TEXT), Some(1));
    // ... which are defaults, not set values
    let context = program.get_program_context().unwrap();
    let opsize = register(&program, "opsize");
    assert!(context.get_non_default_value(&opsize, &at(&program, TEXT)).is_none());
    assert!(context.get_default_value(&opsize, &at(&program, TEXT)).is_some());
    assert!(context.get_registers_with_values().iter().any(|r| r.name() == "opsize"));
    drop(context);
    assert!(ranges(&program, "opsize").is_empty());
}

#[test]
fn values_set_over_ranges_split_merge_and_clear() {
    let Some(program) = program("values_set_over_ranges_split_merge_and_clear", &MOV_THEN_RET) else { return };

    set(&program, "opsize", TEXT, TEXT + 0xf, Some(0));
    assert_eq!(ranges(&program, "opsize"), vec![(TEXT, TEXT + 0xf)]);
    assert_eq!(value(&program, "opsize", TEXT + 7), Some(0));
    assert_eq!(value(&program, "opsize", TEXT + 0x10), Some(1), "past the range the default answers");
    // a field that was not set has no stored range, whatever its default
    assert!(ranges(&program, "addrsize").is_empty());

    // another field over the middle splits the stored range in three...
    set(&program, "addrsize", TEXT + 4, TEXT + 7, Some(1));
    assert_eq!(ranges(&program, "addrsize"), vec![(TEXT + 4, TEXT + 7)]);
    assert_eq!(value(&program, "addrsize", TEXT + 5), Some(1));
    assert_eq!(value(&program, "addrsize", TEXT + 8), Some(2), "outside it, the default");
    assert_eq!(value(&program, "opsize", TEXT + 5), Some(0), "the neighbouring field is kept");
    let opsize_ranges = ranges(&program, "opsize");
    assert_eq!((opsize_ranges.first().unwrap().0, opsize_ranges.last().unwrap().1), (TEXT, TEXT + 0xf));
    assert_eq!(opsize_ranges.len(), 3);

    // ... and removing it merges them again
    {
        let addrsize = register(&program, "addrsize");
        let mut context = program.get_program_context().unwrap();
        context.remove(&at(&program, TEXT + 4), &at(&program, TEXT + 7), &addrsize).unwrap();
    }
    assert!(ranges(&program, "addrsize").is_empty());
    assert_eq!(ranges(&program, "opsize"), vec![(TEXT, TEXT + 0xf)]);
    assert_eq!(value(&program, "addrsize", TEXT + 5), Some(2));

    // the range containing an address, and the non default value there
    let opsize = register(&program, "opsize");
    let context = program.get_program_context().unwrap();
    let containing = context.get_register_value_range_containing(&opsize, &at(&program, TEXT + 3));
    assert_eq!((containing.min_address().offset(), containing.max_address().offset()), (TEXT, TEXT + 0xf));
    assert_eq!(
        context.get_non_default_value(&opsize, &at(&program, TEXT + 3)).and_then(|v| v.unsigned_value()),
        Some(0)
    );
    let mut whole = AddressSet::new();
    whole.add_range(&at(&program, TEXT), &at(&program, TEXT + 0xf));
    assert!(context.has_value_over_range(&opsize, 0, &whole));
    assert!(!context.has_value_over_range(&opsize, 1, &whole));
}

#[test]
fn the_context_is_shared_between_handles_on_the_program() {
    let Some(program) = program("the_context_is_shared_between_handles_on_the_program", &MOV_THEN_RET) else {
        return;
    };
    let shared = program.shared_handle();
    set(&shared, "opsize", TEXT, TEXT, Some(0));
    assert_eq!(value(&program, "opsize", TEXT), Some(0));
    let mut handle = program.program_context_handle();
    let addrsize = register(&program, "addrsize");
    handle.set_value(&addrsize, &at(&program, TEXT), &at(&program, TEXT), Some(1)).unwrap();
    assert_eq!(value(&shared, "addrsize", TEXT), Some(1));
}

#[test]
fn the_disassembler_decodes_with_the_default_context() {
    let Some(program) = program("the_disassembler_decodes_with_the_default_context", &MOV_THEN_RET) else { return };
    disassemble_at_text(&program, false);

    let listing = listing(&program);
    assert_eq!((listing[0].0, listing[0].1), (TEXT, 5), "a 32 bit operand: `b8 imm32`");
    assert!(listing[0].2.starts_with("MOV EAX,"), "{}", listing[0].2);
    // the instruction was decoded under the default context: nothing is stored for it
    let opsize = register(&program, "opsize");
    let context = program.get_program_context().unwrap();
    assert!(context.get_non_default_value(&opsize, &at(&program, TEXT)).is_none());
}

#[test]
fn the_disassembler_honours_a_context_value_set_before_disassembly() {
    let Some(program) = program("the_disassembler_honours_a_context_value_set_before_disassembly", &MOV_THEN_RET)
    else {
        return;
    };
    set(&program, "opsize", TEXT, TEXT, Some(0));

    disassemble_at_text(&program, false);

    let listing = listing(&program);
    assert_eq!((listing[0].0, listing[0].1), (TEXT, 3), "a 16 bit operand: `b8 imm16`");
    assert_eq!(listing[0].2, "MOV AX,0x1");
    // the context the instruction was decoded under was written back over its range
    assert_eq!(value(&program, "opsize", TEXT + 2), Some(0));
    let opsize = register(&program, "opsize");
    let context = program.get_program_context().unwrap();
    assert!(context.get_non_default_value(&opsize, &at(&program, TEXT + 2)).is_some());
}

#[test]
fn a_context_value_set_before_disassembly_reaches_the_following_instructions() {
    // `opsize` flows: the `ret` after the 16 bit move is decoded under the same context
    let Some(program) = program("a_context_value_set_before_disassembly_reaches_the_following_instructions", &MOV_THEN_RET)
    else {
        return;
    };
    set(&program, "opsize", TEXT, TEXT, Some(0));

    disassemble_at_text(&program, true);

    let listing = listing(&program);
    assert_eq!(listing.iter().map(|l| (l.0, l.1)).collect::<Vec<_>>()[..2], [(TEXT, 3), (TEXT + 3, 1)]);
    assert_eq!(value(&program, "opsize", TEXT + 3), Some(0));
}

#[test]
fn context_written_over_instructions_is_refused_but_not_over_undefined_bytes() {
    let Some(program) = program(
        "context_written_over_instructions_is_refused_but_not_over_undefined_bytes",
        &MOV_THEN_RET,
    ) else {
        return;
    };
    disassemble_at_text(&program, false);
    let opsize = register(&program, "opsize");
    let mut context = program.get_program_context().unwrap();

    // over the instruction: conflict
    let error = context.set_value(&opsize, &at(&program, TEXT + 1), &at(&program, TEXT + 1), Some(0)).unwrap_err();
    assert!(error.to_string().contains("conflicts with one or more instructions"), "{error}");
    assert!(context.remove(&at(&program, TEXT), &at(&program, TEXT + 4), &opsize).is_err());
    // nothing was written
    assert_eq!(context.get_value(&opsize, &at(&program, TEXT + 1), false), Some(1));

    // a register that is not the context register is not guarded
    let rbx = register(&program, "RBX");
    context.set_value(&rbx, &at(&program, TEXT), &at(&program, TEXT + 4), Some(7)).unwrap();
    // ... and neither is anywhere outside the program's memory
    context.set_value(&opsize, &at(&program, 0x900000), &at(&program, 0x900001), Some(0)).unwrap();
}

#[test]
fn context_written_over_undefined_bytes_before_an_instruction_is_allowed_up_to_it() {
    // `int3; int3; ret`, with only the `ret` disassembled
    let Some(program) = program(
        "context_written_over_undefined_bytes_before_an_instruction_is_allowed_up_to_it",
        &[0xcc, 0xcc, 0xc3],
    ) else {
        return;
    };
    let mut disassembler = Disassembler::get_program_disassembler(&program, Arc::new(DummyMonitor), None);
    disassembler.disassemble_program(&program, &at(&program, TEXT + 2), None, false);
    assert_eq!(listing(&program).iter().map(|l| l.0).collect::<Vec<_>>(), vec![TEXT + 2]);
    let opsize = register(&program, "opsize");
    let mut context = program.get_program_context().unwrap();

    // the bytes before it are free; a range that reaches the instruction is not
    context.set_value(&opsize, &at(&program, TEXT), &at(&program, TEXT + 1), Some(0)).unwrap();
    assert!(context.set_value(&opsize, &at(&program, TEXT), &at(&program, TEXT + 2), Some(0)).is_err());
    assert!(context.set_value(&opsize, &at(&program, TEXT + 1), &at(&program, TEXT + 2), Some(0)).is_err());
}

#[test]
fn a_parse_failure_retains_its_context_at_the_failing_address() {
    let Some(program) = program("a_parse_failure_retains_its_context_at_the_failing_address", &[0x06]) else { return };
    let opsize = register(&program, "opsize");
    let contextreg = register(&program, "contextreg");
    let narrow = RegisterValue::new(contextreg).combine_values(&RegisterValue::with_value(opsize, 0));
    let mut disassembler = Disassembler::get_program_disassembler(&program, Arc::new(DummyMonitor), None);

    // a failure that is not a parse failure keeps nothing
    let conflict = InstructionError::new(
        InstructionErrorType::InstructionConflict,
        at(&program, TEXT),
        Some(at(&program, TEXT)),
        None,
        "conflict".to_string(),
    );
    disassembler.retain_parse_context(&conflict);
    assert_eq!(value(&program, "opsize", TEXT), Some(1));

    // the context the failed parse used is kept where it failed, and only there
    let error = InstructionError::new_parse_error(Some(narrow), at(&program, TEXT), None, "bad".to_string());
    disassembler.retain_parse_context(&error);
    assert_eq!(value(&program, "opsize", TEXT), Some(0));
    assert_eq!(value(&program, "opsize", TEXT + 1), Some(1));
    assert_eq!(ranges(&program, "opsize"), vec![(TEXT, TEXT)]);
}

#[test]
fn a_pseudo_disassembler_context_over_a_program_is_seeded_from_its_context() {
    let Some(program) = program(
        "a_pseudo_disassembler_context_over_a_program_is_seeded_from_its_context",
        &MOV_THEN_RET,
    ) else {
        return;
    };
    let opsize = register(&program, "opsize");
    set(&program, "opsize", TEXT, TEXT, Some(0));

    let mut over_program = PseudoDisassemblerContext::for_program(&program);
    over_program.flow_start(&at(&program, TEXT));
    assert_eq!(ProcessorContextView::get_value(&over_program, &opsize, false), Some(0));

    // a context over the language alone knows nothing of what the program stores
    let mut over_language = PseudoDisassemblerContext::for_language(program.get_language());
    over_language.flow_start(&at(&program, TEXT));
    assert_eq!(ProcessorContextView::get_value(&over_language, &opsize, false), Some(1));
}

#[test]
fn the_pseudo_disassembler_honours_the_program_context() {
    let Some(program) = program("the_pseudo_disassembler_honours_the_program_context", &MOV_THEN_RET) else {
        return;
    };
    let mut pseudo = PseudoDisassembler::new(&program);
    let default = pseudo.disassemble(&at(&program, TEXT)).unwrap().expect("an instruction");
    assert_eq!(default.get_length(), 5);

    set(&program, "opsize", TEXT, TEXT, Some(0));
    let mut pseudo = PseudoDisassembler::new(&program);
    let narrow = pseudo.disassemble(&at(&program, TEXT)).unwrap().expect("an instruction");
    assert_eq!(narrow.get_length(), 3);
    // pseudo disassembly does not touch the listing
    assert!(listing(&program).is_empty());
}

#[test]
fn the_propagator_starts_a_flow_with_the_registers_the_program_context_holds() {
    // `nop; ret`, with RBX given a value in the program's context before the flow
    let Some(program) = program("the_propagator_starts_a_flow_with_the_registers_the_program_context_holds", &[0x90, 0xc3])
    else {
        return;
    };
    disassemble_at_text(&program, true);
    let rbx = register(&program, "RBX");
    {
        let mut context = program.get_program_context().unwrap();
        context.set_value(&rbx, &at(&program, TEXT), &at(&program, TEXT + 1), Some(0x77)).unwrap();
    }

    let program = Arc::new(program);
    let mut propagator = SymbolicPropogator::new(program.clone());
    let mut evaluator = crate::program::util::context_evaluator_adapter::ContextEvaluatorAdapter::new();
    propagator.flow_constants(&at(&program, TEXT), None, &mut evaluator, true, &DummyMonitor).unwrap();

    let at_text = propagator.get_register_value(&at(&program, TEXT), &rbx).expect("RBX has a value at the start");
    assert!(!at_text.is_register_relative_value());
    assert_eq!(at_text.get_value(), 0x77);
    // a register the context holds nothing for is unknown
    let rcx = register(&program, "RCX");
    assert!(propagator.get_register_value(&at(&program, TEXT), &rcx).is_none());
}
