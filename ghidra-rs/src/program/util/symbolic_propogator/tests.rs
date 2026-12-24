//! Tests for [`SymbolicPropogator`](super::SymbolicPropogator).
//!
//! Hand-assembled x86-64 sequences in a [`ProgramDB`] of the local Ghidra distribution (see
//! `x86_program`); a test that cannot find one says so and returns. The sequences are
//! disassembled with the real disassembler, then constants are flowed through them with an
//! evaluator that accepts every reference.

use std::sync::Arc;

use super::*;
use crate::app::plugin::core::analysis::test_support::{at, disassemble, x86_program, Block};
use crate::program::model::lang::Language;
use crate::program::model::pcode::Varnode;
use crate::program::model::symbol::Reference;
use crate::program::util::context_evaluator_adapter::ContextEvaluatorAdapter;
use crate::util::task::DummyMonitor;

const TEXT: i64 = 0x401000;
const CALLEE: i64 = 0x401100;
const RODATA: i64 = 0x402000;
const DATA: i64 = 0x403000;

/// `mov ebx, 3; ret`: what the callee/jump target of most tests does.
const CALLEE_CODE: [u8; 6] = [0xbb, 0x03, 0, 0, 0, 0xc3];

/// Sixteen bytes of data.
const DATA_BYTES: [u8; 16] = [0x78, 0x56, 0x34, 0x12, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];

/// An evaluator that accepts every reference and records what it was asked.
struct TestEvaluator {
    follow_false: bool,
    /// Stop (from `evaluate_context_before`) at this address.
    stop_at: Option<Address>,
    references: Vec<(Address, RefType)>,
    instructions_seen: Vec<Address>,
    returns_seen: usize,
    /// Like the MIPS analyzer's `jalr t9` handling: on a computed call, clear this register and
    /// add the operand-0 reference to the program before the propagator makes its own.
    operand_ref_for_call: Option<(Arc<ProgramDB>, Register)>,
}

impl TestEvaluator {
    fn new(follow_false: bool) -> Self {
        TestEvaluator {
            follow_false,
            stop_at: None,
            references: Vec::new(),
            instructions_seen: Vec::new(),
            returns_seen: 0,
            operand_ref_for_call: None,
        }
    }
}

impl ContextEvaluator for TestEvaluator {
    fn evaluate_context_before(&mut self, _context: &mut VarnodeContext, instr: &dyn Instruction) -> bool {
        self.instructions_seen.push(instr.get_min_address());
        self.stop_at.as_ref().is_some_and(|stop| *stop == instr.get_min_address())
    }

    fn evaluate_context(&mut self, _context: &mut VarnodeContext, _instr: &dyn Instruction) -> bool {
        false
    }

    fn evaluate_reference(
        &mut self,
        context: &mut VarnodeContext,
        instr: &dyn Instruction,
        _pcodeop: i32,
        address: &Address,
        _size: i32,
        _data_type: Option<&dyn crate::program::model::data::data_type::DataType>,
        ref_type: RefType,
    ) -> bool {
        if let (Some((program, register)), RefType::ComputedCall) = (&self.operand_ref_for_call, ref_type) {
            let _ = crate::program::model::lang::ProcessorContext::clear_register(context, register);
            let store = program.get_reference_store();
            let mut store = store.write().unwrap();
            store
                .add_memory_reference(instr.get_min_address(), address.clone(), ref_type, crate::program::model::symbol::SourceType::Analysis, 0)
                .unwrap();
        }
        self.references.push((address.clone(), ref_type));
        true
    }

    fn evaluate_constant(
        &mut self,
        _context: &mut VarnodeContext,
        _instr: &dyn Instruction,
        _pcodeop: i32,
        constant: &Address,
        _size: i32,
        _data_type: Option<&dyn crate::program::model::data::data_type::DataType>,
        _ref_type: RefType,
    ) -> Option<Address> {
        Some(constant.clone())
    }

    fn evaluate_destination(&mut self, _context: &mut VarnodeContext, _instruction: &dyn Instruction) -> bool {
        false
    }

    fn evaluate_return(&mut self, _ret_vn: &Varnode, _context: &mut VarnodeContext, _instruction: &dyn Instruction) -> bool {
        self.returns_seen += 1;
        false
    }

    fn unknown_value(&mut self, _context: &mut VarnodeContext, _instruction: &dyn Instruction, _node: &Varnode) -> Option<i64> {
        None
    }

    fn follow_false_conditional_branches(&self) -> bool {
        self.follow_false
    }

    fn evaluate_symbolic_reference(&mut self, _context: &mut VarnodeContext, _instr: &dyn Instruction, _address: &Address) -> bool {
        true
    }

    fn allow_access(&mut self, _context: &mut VarnodeContext, _addr: &Address) -> bool {
        true
    }
}

/// A program with `code` at [`TEXT`], the callee at [`CALLEE`], and read-only/writable data.
/// Code from `TEXT` and (when `disassemble_callee`) from `CALLEE` is disassembled.
fn program_with(code: &[u8], callee: &[u8], disassemble_callee: bool) -> Option<Arc<ProgramDB>> {
    let program = x86_program(
        "symbolic_propogator",
        &[
            Block { name: "text", start: TEXT, bytes: code, execute: true },
            Block { name: "callee", start: CALLEE, bytes: callee, execute: true },
            Block { name: "rodata", start: RODATA, bytes: &DATA_BYTES, execute: false },
            Block { name: "data", start: DATA, bytes: &DATA_BYTES, execute: false },
        ],
    )?;
    disassemble(&program, TEXT);
    if disassemble_callee {
        disassemble(&program, CALLEE);
    }
    Some(Arc::new(program))
}

/// Defines a function over the callee's code.
fn make_callee_function(program: &ProgramDB) {
    let mut body = AddressSet::new();
    body.add_range(&at(program, CALLEE), &at(program, CALLEE + CALLEE_CODE.len() as i64 - 1));
    program
        .create_function("callee", &at(program, CALLEE), &body, crate::program::model::symbol::SourceType::Analysis)
        .expect("function created");
}

fn propagator(program: &Arc<ProgramDB>) -> SymbolicPropogator {
    SymbolicPropogator::new(program.clone())
}

fn register(program: &ProgramDB, name: &str) -> Register {
    program.get_language().get_register_by_name(name).unwrap_or_else(|| panic!("no register {name}"))
}

fn flow(
    propagator: &mut SymbolicPropogator,
    program: &ProgramDB,
    start: i64,
    eval: &mut dyn ContextEvaluator,
) -> AddressSet {
    propagator.flow_constants(&at(program, start), None, eval, true, &DummyMonitor).expect("flow completes")
}

/// The references from `from`: `(to offset, type, operand index)`.
fn refs_from(program: &ProgramDB, from: i64) -> Vec<(i64, RefType, i32)> {
    program
        .references_from(&at(program, from))
        .into_iter()
        .map(|r| (r.to_address().offset(), r.reference_type(), r.operand_index()))
        .collect()
}

fn constant_at(propagator: &SymbolicPropogator, program: &ProgramDB, addr: i64, name: &str) -> Option<i64> {
    let value = propagator.get_register_value(&at(program, addr), &register(program, name))?;
    (!value.is_register_relative_value()).then(|| value.get_value())
}

fn relative_at(propagator: &SymbolicPropogator, program: &ProgramDB, addr: i64, name: &str) -> Option<(String, i64)> {
    let value = propagator.get_register_value(&at(program, addr), &register(program, name))?;
    value.get_relative_register().map(|r| (r.name().to_string(), value.get_value()))
}

#[test]
fn mov_constant_then_indirect_call_makes_a_computed_call_reference() {
    // 401000: mov eax, 0x401100 ; 401005: call rax ; 401007: ret
    let code = [0xb8, 0x00, 0x11, 0x40, 0x00, 0xff, 0xd0, 0xc3];
    let Some(program) = program_with(&code, &CALLEE_CODE, true) else { return };
    let mut propagator = propagator(&program);
    let mut eval = TestEvaluator::new(false);

    let body = flow(&mut propagator, &program, TEXT, &mut eval);

    assert!(body.contains(&at(&program, TEXT + 5)), "the call was followed");
    assert!(body.contains(&at(&program, TEXT + 7)), "flow continued past the call");
    let refs = refs_from(&program, TEXT + 5);
    assert!(
        refs.iter().any(|(to, ty, op)| *to == CALLEE && *ty == RefType::ComputedCall && *op == 0),
        "computed call reference on operand 0: {refs:?}"
    );
    assert_eq!(constant_at(&propagator, &program, TEXT + 5, "RAX"), Some(CALLEE));
}

/// The MIPS analyzer clears `t9` and adds the operand-0 reference of a `jalr t9` itself. The
/// propagator then looks for the operand the reference belongs to: `InstructionDB` reports the
/// operand the new reference sits on as an address operand, so the propagator's own reference
/// lands on the same operand and is the same reference. Without that it found no operand (the
/// register no longer holds the target) and made a second, mnemonic reference beside it, which
/// a later `CALL_RETURN` override did not retype.
#[test]
fn a_computed_call_reference_added_by_the_evaluator_is_not_duplicated_on_the_mnemonic() {
    let code = [0xb8, 0x00, 0x11, 0x40, 0x00, 0xff, 0xd0, 0xc3];
    let Some(program) = program_with(&code, &CALLEE_CODE, true) else { return };
    let mut propagator = propagator(&program);
    let mut eval = TestEvaluator::new(false);
    eval.operand_ref_for_call = Some((program.clone(), register(&program, "RAX")));

    flow(&mut propagator, &program, TEXT, &mut eval);

    assert_eq!(refs_from(&program, TEXT + 5), vec![(CALLEE, RefType::ComputedCall, 0)]);
}

/// `Instruction.getNext()` of the propagator's instruction is the listing's next instruction
/// (the delay-slot instruction after a MIPS `jalr`), which `makeReference` falls back to.
#[test]
fn get_next_instruction_is_the_instruction_after() {
    let code = [0xb8, 0x00, 0x11, 0x40, 0x00, 0xff, 0xd0, 0xc3];
    let Some(program) = program_with(&code, &CALLEE_CODE, true) else { return };
    let mut propagator = propagator(&program);
    let mov = propagator.get_instruction_at(&at(&program, TEXT)).expect("mov");
    let call = propagator.get_next_instruction(&mov).expect("the call follows the mov");
    assert_eq!(call.get_min_address(), at(&program, TEXT + 5));
    let ret = propagator.get_next_instruction(&call).expect("the ret follows the call");
    assert_eq!(ret.get_min_address(), at(&program, TEXT + 7));
    let callee = propagator.get_next_instruction(&ret).expect("the callee's first instruction is the next one by address");
    assert_eq!(callee.get_min_address(), at(&program, CALLEE));
}

#[test]
fn rejecting_evaluator_creates_no_references() {
    let code = [0xb8, 0x00, 0x11, 0x40, 0x00, 0xff, 0xd0, 0xc3];
    let Some(program) = program_with(&code, &CALLEE_CODE, true) else { return };
    let mut propagator = propagator(&program);
    // the adapter vetoes every reference (Java's default evaluator)
    let mut adapter = ContextEvaluatorAdapter::new();

    flow(&mut propagator, &program, TEXT, &mut adapter);

    assert!(refs_from(&program, TEXT + 5).is_empty());
}

/// `lea rdi, [rip+X] ; lea rcx, [rip+X] ; call callee ; ret` with X = [`RODATA`]. Both registers
/// are loaded because the program's default calling convention (SysV: RDI, Windows: RCX)
/// depends on the compiler spec the program was created with.
const LEA_CALL: [u8; 20] = [
    0x48, 0x8d, 0x3d, 0xf9, 0x0f, 0, 0, // 401000 lea rdi, [rip+0xff9]
    0x48, 0x8d, 0x0d, 0xf2, 0x0f, 0, 0, // 401007 lea rcx, [rip+0xff2]
    0xe8, 0xed, 0, 0, 0, // 40100e call 0x401100
    0xc3, // 401013 ret
];

#[test]
fn lea_rip_relative_then_call_creates_a_param_reference() {
    let Some(program) = program_with(&LEA_CALL, &CALLEE_CODE, true) else { return };
    let mut propagator = propagator(&program);
    // check the first argument locations of the calling convention, as the constant-propagation
    // analyzer does
    propagator.set_param_pointer_ref_check(false);
    let mut eval = TestEvaluator::new(false);

    flow(&mut propagator, &program, TEXT, &mut eval);

    assert_eq!(constant_at(&propagator, &program, 0x40100e, "RDI"), Some(RODATA));
    assert_eq!(constant_at(&propagator, &program, 0x40100e, "RCX"), Some(RODATA));
    // the reference goes on the instruction that set the argument register
    let refs: Vec<_> = [TEXT, 0x401007].iter().flat_map(|&at_| refs_from(&program, at_)).collect();
    assert!(
        refs.iter().any(|(to, ty, _)| *to == RODATA && *ty == RefType::Param),
        "param reference on the instruction that set the argument: {refs:?}"
    );
    assert!(eval.references.iter().any(|(a, ty)| a.offset() == RODATA && *ty == RefType::Param));
}

#[test]
fn param_references_are_off_without_the_pointer_check_option() {
    let Some(program) = program_with(&LEA_CALL, &CALLEE_CODE, true) else { return };
    let mut propagator = propagator(&program);
    let mut eval = TestEvaluator::new(false);

    flow(&mut propagator, &program, TEXT, &mut eval);

    // by default only parameters known to be pointers get references, and there are none known
    assert!(!refs_from(&program, TEXT).iter().any(|(_, ty, _)| *ty == RefType::Param));
    assert!(!refs_from(&program, 0x401007).iter().any(|(_, ty, _)| *ty == RefType::Param));

    let Some(program) = program_with(&LEA_CALL, &CALLEE_CODE, true) else { return };
    let mut propagator = SymbolicPropogator::new(program.clone());
    propagator.set_param_ref_check(false);
    propagator.set_param_pointer_ref_check(false);
    let mut eval = TestEvaluator::new(false);
    flow(&mut propagator, &program, TEXT, &mut eval);
    assert!(refs_from(&program, TEXT).is_empty(), "param checking disabled");
}

#[test]
fn constants_fold_through_add_shift_and_and() {
    // 401000: mov rax, 0x1234 ; add rax, 0x10 ; shl rax, 4 ; and rax, 0xff0 ; ret
    let code = [
        0x48, 0xc7, 0xc0, 0x34, 0x12, 0, 0, // 401000 mov rax, 0x1234
        0x48, 0x83, 0xc0, 0x10, // 401007 add rax, 0x10
        0x48, 0xc1, 0xe0, 0x04, // 40100b shl rax, 4
        0x48, 0x25, 0xf0, 0x0f, 0, 0, // 40100f and rax, 0xff0
        0xc3, // 401015 ret
    ];
    let Some(program) = program_with(&code, &CALLEE_CODE, false) else { return };
    let mut propagator = propagator(&program);
    let mut eval = TestEvaluator::new(false);

    let body = flow(&mut propagator, &program, TEXT, &mut eval);

    assert!(body.contains(&at(&program, 0x401015)));
    // the register value at an address is its value before that instruction runs
    assert_eq!(constant_at(&propagator, &program, 0x401007, "RAX"), Some(0x1234));
    assert_eq!(constant_at(&propagator, &program, 0x40100b, "RAX"), Some(0x1244));
    assert_eq!(constant_at(&propagator, &program, 0x40100f, "RAX"), Some(0x12440));
    assert_eq!(constant_at(&propagator, &program, 0x401015, "RAX"), Some(0x440));
    // before the first instruction nothing is known
    assert_eq!(constant_at(&propagator, &program, TEXT, "RAX"), None);

    // the end-of-instruction state is recorded too
    let end = propagator.get_end_register_value(&at(&program, 0x40100f), &register(&program, "RAX")).unwrap();
    assert_eq!(end.get_value(), 0x440);
    assert_eq!(propagator.get_register_value_representation(&at(&program, 0x401015), &register(&program, "RAX")).contains("0x0000000000000440"), true);
    assert_eq!(propagator.get_register_value_representation(&at(&program, TEXT), &register(&program, "RAX")), "-");
}

#[test]
fn right_shifts_are_logical_for_shr_and_arithmetic_for_sar_as_in_the_release() {
    // 401000: mov rax, -16 ; shr rax, 4 ; mov rbx, -16 ; sar rbx, 4 ; ret
    let code = [
        0x48, 0xc7, 0xc0, 0xf0, 0xff, 0xff, 0xff, // 401000 mov rax, -16
        0x48, 0xc1, 0xe8, 0x04, // 401007 shr rax, 4
        0x48, 0xc7, 0xc3, 0xf0, 0xff, 0xff, 0xff, // 40100b mov rbx, -16
        0x48, 0xc1, 0xfb, 0x04, // 401012 sar rbx, 4
        0xc3, // 401016 ret
    ];
    let Some(program) = program_with(&code, &CALLEE_CODE, false) else { return };
    let mut propagator = propagator(&program);
    let mut eval = TestEvaluator::new(false);

    flow(&mut propagator, &program, TEXT, &mut eval);

    // INT_RIGHT is `>>>` and INT_SRIGHT `>>` (the development snapshot had them the other way round)
    assert_eq!(constant_at(&propagator, &program, 0x40100b, "RAX"), Some(0x0fff_ffff_ffff_ffff));
    assert_eq!(constant_at(&propagator, &program, 0x401016, "RBX"), Some(-1));
}

#[test]
fn xor_of_a_register_with_itself_is_zero_and_sub_folds() {
    // 401000: mov ecx, 9 ; sub ecx, 4 ; xor edx, edx ; ret
    let code = [0xb9, 9, 0, 0, 0, 0x83, 0xe9, 0x04, 0x31, 0xd2, 0xc3];
    let Some(program) = program_with(&code, &CALLEE_CODE, false) else { return };
    let mut propagator = propagator(&program);
    let mut eval = TestEvaluator::new(false);

    flow(&mut propagator, &program, TEXT, &mut eval);

    assert_eq!(constant_at(&propagator, &program, 0x40100a, "RCX"), Some(5));
    assert_eq!(constant_at(&propagator, &program, 0x40100a, "RDX"), Some(0));
}

#[test]
fn load_from_a_constant_address_makes_a_read_reference() {
    // 401000: mov ebx, 0x402000 ; 401005: mov eax, [rbx] (a LOAD through a computed pointer) ; ret
    let code = [0xbb, 0x00, 0x20, 0x40, 0x00, 0x8b, 0x03, 0xc3];
    let Some(program) = program_with(&code, &CALLEE_CODE, false) else { return };
    let mut propagator = propagator(&program);
    let mut eval = TestEvaluator::new(false);

    flow(&mut propagator, &program, TEXT, &mut eval);

    let refs = refs_from(&program, TEXT + 5);
    assert!(refs.iter().any(|(to, ty, _)| *to == RODATA && *ty == RefType::Read), "read reference: {refs:?}");
    assert_eq!(constant_at(&propagator, &program, TEXT + 7, "RAX"), Some(0x12345678), "the value read from memory");
}

#[test]
fn store_to_a_constant_address_makes_a_write_reference() {
    // 401000: mov ebx, 0x403000 ; 401005: mov [rbx], eax (a STORE through a computed pointer) ; ret
    let code = [0xbb, 0x00, 0x30, 0x40, 0x00, 0x89, 0x03, 0xc3];
    let Some(program) = program_with(&code, &CALLEE_CODE, false) else { return };
    let mut propagator = propagator(&program);
    let mut eval = TestEvaluator::new(false);

    flow(&mut propagator, &program, TEXT, &mut eval);

    let refs = refs_from(&program, TEXT + 5);
    assert!(refs.iter().any(|(to, ty, _)| *to == DATA && *ty == RefType::Write), "write reference: {refs:?}");
}

#[test]
fn storing_a_constant_pointer_makes_a_data_reference() {
    // 401000: mov ebx, 0x403000 ; 401005: mov eax, 0x402000 ; 40100a: mov [rbx], eax ; ret
    let code = [0xbb, 0x00, 0x30, 0x40, 0x00, 0xb8, 0x00, 0x20, 0x40, 0x00, 0x89, 0x03, 0xc3];
    let Some(program) = program_with(&code, &CALLEE_CODE, false) else { return };
    let mut propagator = propagator(&program);
    let mut eval = TestEvaluator::new(false);

    flow(&mut propagator, &program, TEXT, &mut eval);

    // the stored value is a pointer into the read-only data; the store itself writes DATA
    let refs = refs_from(&program, 0x40100a);
    assert!(refs.iter().any(|(to, ty, _)| *to == DATA && *ty == RefType::Write), "{refs:?}");
    assert!(refs.iter().any(|(to, ty, _)| *to == RODATA && *ty == RefType::Data), "{refs:?}");

    // switching the stored-value check off drops the pointer reference only
    let Some(program) = program_with(&code, &CALLEE_CODE, false) else { return };
    let mut propagator = SymbolicPropogator::new(program.clone());
    propagator.set_stored_ref_check(false);
    let mut eval = TestEvaluator::new(false);
    flow(&mut propagator, &program, TEXT, &mut eval);
    let refs = refs_from(&program, 0x40100a);
    assert!(refs.iter().any(|(to, ty, _)| *to == DATA && *ty == RefType::Write), "{refs:?}");
    assert!(!refs.iter().any(|(to, ty, _)| *to == RODATA && *ty == RefType::Data), "{refs:?}");
}

/// `test edi, edi ; jz arm ; mov eax, <fall> ; jmp join ; nop x3 ; arm: mov eax, <arm> ; join: ret`.
fn diamond(fall_value: u8, arm_value: u8) -> Vec<u8> {
    vec![
        0x85, 0xff, // 401000 test edi, edi
        0x74, 0x0a, // 401002 jz 40100e
        0xb8, fall_value, 0, 0, 0, // 401004 mov eax, fall_value
        0xeb, 0x08, // 401009 jmp 401013
        0x90, 0x90, 0x90, // 40100b padding
        0xb8, arm_value, 0, 0, 0, // 40100e mov eax, arm_value
        0xc3, // 401013 ret
    ]
}

#[test]
fn both_arms_of_an_unknown_condition_are_followed_when_false_branches_are_followed() {
    let Some(program) = program_with(&diamond(5, 5), &CALLEE_CODE, false) else { return };
    let mut propagator = propagator(&program);
    let mut eval = TestEvaluator::new(true);

    let body = flow(&mut propagator, &program, TEXT, &mut eval);

    for addr in [0x401000, 0x401002, 0x401004, 0x401009, 0x40100e, 0x401013] {
        assert!(body.contains(&at(&program, addr)), "{addr:#x} was followed");
    }
    // the branch instruction was seen, so a branch was encountered
    assert!(propagator.encountered_branch());
    // both paths reach the join with the same constant
    assert_eq!(constant_at(&propagator, &program, 0x401013, "RAX"), Some(5));
    // and each arm's own value is visible at the instruction after it
    assert_eq!(constant_at(&propagator, &program, 0x401009, "RAX"), Some(5));
}

#[test]
fn paths_that_disagree_record_the_flow_that_ran_last_at_the_join() {
    let Some(program) = program_with(&diamond(5, 6), &CALLEE_CODE, false) else { return };
    let mut propagator = propagator(&program);
    let mut eval = TestEvaluator::new(true);

    let body = flow(&mut propagator, &program, TEXT, &mut eval);

    assert!(body.contains(&at(&program, 0x401004)) && body.contains(&at(&program, 0x40100e)));
    // each arm computes its own constant...
    assert_eq!(constant_at(&propagator, &program, 0x401009, "RAX"), Some(5));
    // ...and the join keeps the state of the flow that reached it last: the branch arm, which
    // was pushed first and so runs last
    assert_eq!(constant_at(&propagator, &program, 0x401013, "RAX"), Some(6));
}

#[test]
fn only_the_fall_through_arm_is_followed_when_false_branches_are_not() {
    let Some(program) = program_with(&diamond(5, 6), &CALLEE_CODE, false) else { return };
    let mut propagator = propagator(&program);
    let mut eval = TestEvaluator::new(false);

    let body = flow(&mut propagator, &program, TEXT, &mut eval);

    assert!(body.contains(&at(&program, 0x401004)));
    assert!(!body.contains(&at(&program, 0x40100e)), "the unknown condition is treated as false");
    assert_eq!(constant_at(&propagator, &program, 0x401013, "RAX"), Some(5));
}

#[test]
fn a_known_true_condition_takes_the_branch() {
    // 401000: xor eax, eax ; 401002: test eax, eax ; 401004: jz 40100b ; 401006: mov ebx, 1 ; 40100b: ret
    let code = [
        0x31, 0xc0, // xor eax, eax
        0x85, 0xc0, // test eax, eax
        0x74, 0x05, // jz +5 -> 40100b
        0xbb, 1, 0, 0, 0, // 401006 mov ebx, 1
        0xc3, // 40100b ret
    ];
    let Some(program) = program_with(&code, &CALLEE_CODE, false) else { return };
    let mut propagator = propagator(&program);
    let mut eval = TestEvaluator::new(false);

    let body = flow(&mut propagator, &program, TEXT, &mut eval);

    assert!(body.contains(&at(&program, 0x40100b)));
    assert!(!body.contains(&at(&program, 0x401006)), "ZF is known set, the mov is jumped over");
}

#[test]
fn evaluator_can_stop_the_flow() {
    let code = [0xb8, 1, 0, 0, 0, 0xb9, 2, 0, 0, 0, 0xc3];
    let Some(program) = program_with(&code, &CALLEE_CODE, false) else { return };
    let mut propagator = propagator(&program);
    let mut eval = TestEvaluator::new(false);
    eval.stop_at = Some(at(&program, 0x401005));

    let body = flow(&mut propagator, &program, TEXT, &mut eval);

    assert!(body.contains(&at(&program, TEXT)));
    assert!(!body.contains(&at(&program, 0x401005)));
    assert!(!body.contains(&at(&program, 0x40100a)));
    assert_eq!(eval.instructions_seen, vec![at(&program, TEXT), at(&program, 0x401005)]);
}

#[test]
fn restrict_set_bounds_the_flow() {
    let code = [0xb8, 1, 0, 0, 0, 0xb9, 2, 0, 0, 0, 0xc3];
    let Some(program) = program_with(&code, &CALLEE_CODE, false) else { return };
    let mut propagator = propagator(&program);
    let mut eval = TestEvaluator::new(false);
    let mut restrict = AddressSet::new();
    restrict.add_range(&at(&program, TEXT), &at(&program, 0x401004));

    let body = propagator
        .flow_constants(&at(&program, TEXT), Some(&restrict), &mut eval, true, &DummyMonitor)
        .unwrap();

    assert!(body.contains(&at(&program, TEXT)));
    assert!(!body.contains(&at(&program, 0x401005)));
}

#[test]
fn cancelled_monitor_stops_the_flow_with_an_error() {
    struct Cancelled;
    impl TaskMonitor for Cancelled {
        fn is_cancelled(&self) -> bool {
            true
        }
        fn check_cancelled(&self) -> Result<(), CancelledException> {
            Err(CancelledException::new("cancelled"))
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
    let code = [0xc3];
    let Some(program) = program_with(&code, &CALLEE_CODE, false) else { return };
    let mut propagator = propagator(&program);
    let mut eval = TestEvaluator::new(false);

    let result = propagator.flow_constants(&at(&program, TEXT), None, &mut eval, true, &Cancelled);

    assert!(result.is_err());
}

#[test]
fn stack_pointer_is_tracked_relative_to_its_entry_value_across_push_and_pop() {
    // 401000: push rbp ; 401001: mov rbp, rsp ; 401004: push rbx ; 401005: pop rbx ; 401006: pop rbp ; 401007: ret
    let code = [0x55, 0x48, 0x89, 0xe5, 0x53, 0x5b, 0x5d, 0xc3];
    let Some(program) = program_with(&code, &CALLEE_CODE, false) else { return };
    let mut propagator = propagator(&program);
    let mut eval = TestEvaluator::new(false);

    let body = flow(&mut propagator, &program, TEXT, &mut eval);

    assert!(body.contains(&at(&program, 0x401007)));
    assert_eq!(relative_at(&propagator, &program, 0x401001, "RSP"), Some(("RSP".to_string(), -8)));
    // rbp captured the pushed stack pointer
    assert_eq!(relative_at(&propagator, &program, 0x401004, "RBP"), Some(("RSP".to_string(), -8)));
    assert_eq!(relative_at(&propagator, &program, 0x401005, "RSP"), Some(("RSP".to_string(), -16)));
    assert_eq!(relative_at(&propagator, &program, 0x401006, "RSP"), Some(("RSP".to_string(), -8)));
    // balanced: back to the entry value
    assert_eq!(relative_at(&propagator, &program, 0x401007, "RSP"), Some(("RSP".to_string(), 0)));
    assert_eq!(propagator.get_register_value_representation(&at(&program, 0x401005), &register(&program, "RSP")), "RSP + -16");
}

#[test]
fn call_to_a_function_keeps_the_stack_balanced_and_clears_the_return_register() {
    // 401000: mov eax, 7 ; 401005: push rbp ; 401006: call 0x401100 ; 40100b: pop rbp ; 40100c: ret
    let code = [0xb8, 7, 0, 0, 0, 0x55, 0xe8, 0xf5, 0, 0, 0, 0x5d, 0xc3];
    let Some(program) = program_with(&code, &CALLEE_CODE, true) else { return };
    make_callee_function(&program);
    let mut propagator = propagator(&program);
    let mut eval = TestEvaluator::new(false);

    let body = flow(&mut propagator, &program, TEXT, &mut eval);

    assert!(body.contains(&at(&program, 0x40100c)));
    // the call's return address push is undone by the callee's purge
    assert_eq!(relative_at(&propagator, &program, 0x40100b, "RSP"), Some(("RSP".to_string(), -8)));
    assert_eq!(relative_at(&propagator, &program, 0x40100c, "RSP"), Some(("RSP".to_string(), 0)));
    // RAX is a return register: whatever the call did, it is no longer 7
    assert_ne!(constant_at(&propagator, &program, 0x40100b, "RAX"), Some(7));
}

/// A call to a function with a call-fixup is replaced by the fixup's p-code (`checkForCallFixup`), so the
/// callee's purge does not undo the push of the return address and the stack pointer after the call is 8
/// lower than for the same call without the fixup (stock Ghidra's stack references after
/// `__security_check_cookie` are 8 below the real ones; slice 15, X1).
#[test]
fn a_call_with_a_call_fixup_is_replaced_by_the_fixup_pcode_and_leaves_the_return_address_pushed() {
    // 401000: call 0x401100 ; 401005: nop ; 401006: ret
    let code = [0xe8, 0xfb, 0, 0, 0, 0x90, 0xc3];
    for (fixup, expected) in [(None, 0), (Some("security_check_cookie"), -8)] {
        let Some(program) = program_with(&code, &CALLEE_CODE, true) else { return };
        make_callee_function(&program);
        {
            let functions = program.get_function_store();
            let mut functions = functions.write().unwrap();
            let id = functions.function_at(&at(&program, CALLEE)).expect("function created").id();
            assert!(functions.set_call_fixup(id, fixup));
        }
        let mut propagator = propagator(&program);
        let mut eval = TestEvaluator::new(false);

        flow(&mut propagator, &program, TEXT, &mut eval);

        assert_eq!(relative_at(&propagator, &program, 0x401005, "RSP"), Some(("RSP".to_string(), expected)), "fixup {fixup:?}");
        assert_eq!(relative_at(&propagator, &program, 0x401006, "RSP"), Some(("RSP".to_string(), expected)), "fixup {fixup:?}");
    }
}

#[test]
fn flow_runs_on_past_a_call_to_a_no_return_function_as_the_listing_has_a_fall_through() {
    // 401000: call 0x401100 ; 401005: mov ebx, 9 ; 40100a: ret
    let code = [0xe8, 0xfb, 0, 0, 0, 0xbb, 9, 0, 0, 0, 0xc3];
    let Some(program) = program_with(&code, &CALLEE_CODE, true) else { return };
    make_callee_function(&program);
    {
        let functions = program.get_function_store();
        let mut functions = functions.write().unwrap();
        let id = functions.function_at(&at(&program, CALLEE)).expect("function created").id();
        assert!(functions.set_no_return(id, true));
        assert!(functions.has_no_return(id));
    }
    let mut propagator = propagator(&program);
    let mut eval = TestEvaluator::new(false);

    let body = flow(&mut propagator, &program, TEXT, &mut eval);

    // `SymbolicPropogator` itself does not end the flow at a no-return call (only a removed
    // fall-through does, which is the listing's business): the instruction after is followed
    assert!(body.contains(&at(&program, 0x401005)));
    assert_eq!(constant_at(&propagator, &program, 0x40100a, "RBX"), Some(9));
}

#[test]
fn flow_ends_where_the_listing_has_no_instruction() {
    // a call as the last instruction before undefined bytes: nothing follows it
    let code = [0xe8, 0xfb, 0, 0, 0, 0xff, 0xff, 0xff];
    let Some(program) = program_with(&code, &CALLEE_CODE, true) else { return };
    let mut propagator = propagator(&program);
    let mut eval = TestEvaluator::new(false);

    let body = flow(&mut propagator, &program, TEXT, &mut eval);

    assert!(body.contains(&at(&program, TEXT)));
    assert!(!body.contains(&at(&program, 0x401005)));
}

#[test]
fn indirect_jump_through_a_constant_follows_the_computed_target() {
    // 401000: mov eax, 0x401100 ; 401005: jmp rax ; callee: mov ebx, 3 ; ret
    let code = [0xb8, 0x00, 0x11, 0x40, 0x00, 0xff, 0xe0];
    let Some(program) = program_with(&code, &CALLEE_CODE, false) else { return };
    let mut propagator = propagator(&program);
    let mut eval = TestEvaluator::new(false);
    // the jump target has to be code the flow can read
    disassemble(&program, CALLEE);

    let body = flow(&mut propagator, &program, TEXT, &mut eval);

    let refs = refs_from(&program, 0x401005);
    assert!(
        refs.iter().any(|(to, ty, _)| *to == CALLEE && *ty == RefType::ComputedJump),
        "computed jump reference: {refs:?}"
    );
    // the flow followed the jump into the target and ran it
    assert!(body.contains(&at(&program, CALLEE)));
    assert_eq!(constant_at(&propagator, &program, CALLEE + 5, "RBX"), Some(3));
}

#[test]
fn set_register_points_a_register_at_offset_zero_of_its_own_space() {
    let code = [0xc3];
    let Some(program) = program_with(&code, &CALLEE_CODE, false) else { return };
    let mut propagator = propagator(&program);
    let rsp = register(&program, "RSP");

    propagator.set_register(&at(&program, TEXT), &rsp);

    let end = propagator.get_end_register_value(&at(&program, TEXT), &rsp).expect("value recorded");
    assert!(end.is_register_relative_value());
    assert_eq!(end.get_relative_register().unwrap().name(), "RSP");
    assert_eq!(end.get_value(), 0);
}

#[test]
fn return_gives_the_evaluator_a_chance_and_sets_the_branch_flag() {
    let code = [0xb8, 1, 0, 0, 0, 0xc3];
    let Some(program) = program_with(&code, &CALLEE_CODE, false) else { return };
    let mut propagator = propagator(&program);
    let mut eval = TestEvaluator::new(false);

    assert!(!propagator.encountered_branch());
    flow(&mut propagator, &program, TEXT, &mut eval);

    assert_eq!(eval.returns_seen, 1);
    assert!(propagator.encountered_branch(), "a return is flow");
    assert!(!propagator.read_executable());
}

#[test]
fn flow_without_saving_context_leaves_values_for_the_fresh_context() {
    let code = [0xb8, 5, 0, 0, 0, 0xc3];
    let Some(program) = program_with(&code, &CALLEE_CODE, false) else { return };
    let mut propagator = propagator(&program);
    let mut eval = TestEvaluator::new(false);

    let body = propagator
        .flow_constants(&at(&program, TEXT), None, &mut eval, false, &DummyMonitor)
        .unwrap();

    assert!(body.contains(&at(&program, 0x401005)));
    // the fresh context is the propagator's from then on
    assert_eq!(constant_at(&propagator, &program, 0x401005, "RAX"), Some(5));
}

#[test]
fn flow_constants_with_context_uses_the_given_context() {
    let code = [0xb8, 5, 0, 0, 0, 0xc3];
    let Some(program) = program_with(&code, &CALLEE_CODE, false) else { return };
    let mut propagator = propagator(&program);
    let mut eval = TestEvaluator::new(false);
    let mut context = VarnodeContext::new(program.clone(), None, true);

    let body = propagator
        .flow_constants_with_context(&at(&program, TEXT), None, &mut eval, &mut context, &DummyMonitor)
        .unwrap();

    assert!(body.contains(&at(&program, 0x401005)));
    let rax = register(&program, "RAX");
    let value = context.get_register_varnode_value_at(&rax, &SpecialAddress::no_address(), &at(&program, 0x401005), false).unwrap();
    assert!(value.is_constant());
    assert_eq!(value.get_offset(), 5);
}

#[test]
fn symbolic_value_sign_extends_register_relative_offset() {
    // A 32-bit register holding offset -1 (0xFFFFFFFF) should sign-extend to a full -1 when read
    // back as an i64, mirroring `Value.getValue()`'s shift-based sign extension.
    let Some(program) = program_with(&[0xc3], &CALLEE_CODE, false) else { return };
    let eax = register(&program, "EAX");
    let value = SymbolicValue::new_relative(eax.clone(), 0xFFFF_FFFFi64);

    assert!(value.is_register_relative_value());
    assert_eq!(value.get_relative_register(), Some(eax));
    assert_eq!(value.get_value(), -1);
}

#[test]
fn symbolic_value_plain_constant_is_not_relative() {
    let value = SymbolicValue::new_constant(0x1234);

    assert!(!value.is_register_relative_value());
    assert_eq!(value.get_relative_register(), None);
    assert_eq!(value.get_value(), 0x1234);
}

/// A 32-bit `__stdcall` callee has an unknown `extrapop`, so the stack the propagator sees after the call
/// depends on the callee's stack purge size (`getFunctionPurge`, `isStackPurgeSizeValid`): with `ret 8` the call
/// leaves the pushed return address and the eight bytes of arguments popped, and with no valid purge the stack
/// pointer is no longer known. Before, the purge was never read, so every stdcall or thiscall lost the stack
/// (and with it the values stored there; slice 17, X2).
#[test]
fn a_stdcall_callee_pops_its_purge_and_without_one_the_stack_pointer_is_lost() {
    use crate::app::plugin::core::analysis::test_support::program_of_language;
    // 401000: push ebp ; 401001: call 0x401100 ; 401006: nop ; 401007: ret      callee: ret 8
    let code = [0x55, 0xe8, 0xfa, 0, 0, 0, 0x90, 0xc3];
    let callee = [0xc2, 0x08, 0x00];
    for (purge, expected) in [(Some(8), Some(("ESP".to_string(), 4))), (Some(0), Some(("ESP".to_string(), -4))), (None, None)] {
        let Some(program) = program_of_language(
            "a_stdcall_callee_pops_its_purge_and_without_one_the_stack_pointer_is_lost",
            "x86:LE:32:default",
            &[
                Block { name: "text", start: TEXT, bytes: &code, execute: true },
                Block { name: "callee", start: CALLEE, bytes: &callee, execute: true },
            ],
        ) else {
            return;
        };
        disassemble(&program, TEXT);
        disassemble(&program, CALLEE);
        let program = Arc::new(program);
        let mut body = AddressSet::new();
        body.add_range(&at(&program, CALLEE), &at(&program, CALLEE + 2));
        program
            .create_function("callee", &at(&program, CALLEE), &body, crate::program::model::symbol::SourceType::Analysis)
            .expect("function created");
        {
            let functions = program.get_function_store();
            let mut functions = functions.write().unwrap();
            let id = functions.function_at(&at(&program, CALLEE)).expect("function created").id();
            assert!(functions.set_calling_convention(id, Some("__stdcall")));
            if let Some(purge) = purge {
                assert!(functions.set_stack_purge_size(id, purge));
            }
        }
        let mut propagator = propagator(&program);
        let mut eval = TestEvaluator::new(false);

        flow(&mut propagator, &program, TEXT, &mut eval);

        assert_eq!(relative_at(&propagator, &program, 0x401006, "ESP"), expected, "purge {purge:?}");
    }
}

// ---- a callee in custom storage mode (slice 17, X1) ----

/// A 32-bit x86 program (the `windows` compiler spec, whose default model is `__stdcall`) with `code` at [`TEXT`] and a callee at [`CALLEE`], which is
/// defined as a function with the given convention and purge.
fn program32_with_callee(test: &str, code: &[u8], callee: &[u8], convention: &str, purge: i32) -> Option<Arc<ProgramDB>> {
    use crate::app::plugin::core::analysis::test_support::program_of_language;
    let program = program_of_language(
        test,
        "x86:LE:32:default",
        &[Block { name: "text", start: TEXT, bytes: code, execute: true }, Block { name: "callee", start: CALLEE, bytes: callee, execute: true }],
    )?;
    disassemble(&program, TEXT);
    disassemble(&program, CALLEE);
    let mut body = AddressSet::new();
    body.add_range(&at(&program, CALLEE), &at(&program, CALLEE + callee.len() as i64 - 1));
    program
        .create_function("callee", &at(&program, CALLEE), &body, crate::program::model::symbol::SourceType::Analysis)
        .expect("function created");
    {
        let functions = program.get_function_store();
        let mut functions = functions.write().unwrap();
        let id = functions.function_at(&at(&program, CALLEE)).expect("function created").id();
        assert!(functions.set_calling_convention(id, Some(convention)));
        assert!(functions.set_stack_purge_size(id, purge));
    }
    Some(Arc::new(program))
}

/// A function in custom storage mode (`Function.hasCustomVariableStorage`) clears only the storage of its own return (`getReturnVarnode`): a function
/// whose return has no storage keeps `EAX` across the call, which is how stock tracks `lea eax, [esp+0xec]; push eax; call f; mov esi, eax`
/// (`features-msvc32-O2` `004018bb`).
#[test]
fn a_call_to_a_function_in_custom_storage_clears_only_its_own_return() {
    use crate::program::database::function::function_store::CommittedStorage;
    // 401000: mov eax, 7 ; 401005: call 0x401100 ; 40100a: nop ; 40100b: ret      callee: 401100: ret
    let code = [0xb8, 7, 0, 0, 0, 0xe8, 0xf6, 0, 0, 0, 0x90, 0xc3];
    for (custom, kept) in [(true, true), (false, false)] {
        let Some(program) = program32_with_callee("a_call_to_a_function_in_custom_storage_clears_only_its_own_return", &code, &[0xc3], "__cdecl", 0) else { return };
        {
            let functions = program.get_function_store();
            let mut functions = functions.write().unwrap();
            let id = functions.function_at(&at(&program, CALLEE)).expect("function created").id();
            assert!(functions.set_committed_storage(id, Some(CommittedStorage { output: None, inputs: Vec::new(), custom })));
        }
        let mut propagator = propagator(&program);
        let mut eval = TestEvaluator::new(false);

        flow(&mut propagator, &program, TEXT, &mut eval);

        assert_eq!(constant_at(&propagator, &program, 0x401005, "EAX"), Some(7));
        let eax = constant_at(&propagator, &program, 0x40100a, "EAX");
        assert_eq!(eax == Some(7), kept, "custom storage {custom}: EAX is {eax:?}");
    }
}

/// The storage the calling convention assigns a returned pointer is the return register, and a function in custom storage mode
/// whose signature returns a value but whose committed storage names none (a DWARF function: "its storage isn't typically
/// specified in dwarf info") is cleared in that register by a call.
#[test]
fn a_returned_pointer_has_the_return_register_of_the_calling_convention() {
    use crate::program::model::data::function_definition_value::SignatureDataType;
    let Some(program) = program_with(&LEA_CALL, &CALLEE_CODE, true) else { return };
    let propagator = propagator(&program);
    let conv = propagator.calling_convention_of(None).expect("a default calling convention");
    let pointer = SignatureDataType::Pointer { target: Some(Box::new(SignatureDataType::BuiltIn("void".into()))), length: 8 };
    let varnodes = propagator.dynamic_return_varnodes(&conv, &pointer);
    assert_eq!(varnodes.len(), 1, "{varnodes:?}");
    assert_eq!((varnodes[0].get_address().offset(), varnodes[0].get_size()), (register(&program, "RAX").address().offset(), 8));
    assert!(propagator.dynamic_return_varnodes(&conv, &SignatureDataType::BuiltIn("void".into())).is_empty());
}

/// A function with a signature has its parameters checked, not the first eight argument locations: with only pointers
/// checked (the option default) the pointer parameter in the first argument register gets the reference, and the argument
/// register of a parameter the signature does not have does not.
#[test]
fn a_function_with_a_signature_has_only_its_own_parameters_checked() {
    use crate::program::database::function::function_store::StoredSignature;
    use crate::program::model::data::function_definition_value::{ParameterValue, SignatureDataType};
    for (parameter_type, referenced) in [
        (SignatureDataType::Pointer { target: Some(Box::new(SignatureDataType::BuiltIn("char".into()))), length: 8 }, true),
        (SignatureDataType::BuiltIn("char".into()), false),
        (SignatureDataType::BuiltIn("int".into()), true),
    ] {
        let Some(program) = program_with(&LEA_CALL, &CALLEE_CODE, true) else { return };
        make_callee_function(&program);
        {
            let functions = program.get_function_store();
            let mut functions = functions.write().unwrap();
            let id = functions.function_at(&at(&program, CALLEE)).expect("function created").id();
            let signature = StoredSignature {
                return_type: SignatureDataType::BuiltIn("void".into()),
                parameters: vec![ParameterValue { name: "p".into(), data_type: parameter_type.clone(), comment: None }],
                has_var_args: false,
            };
            assert!(functions.set_signature(id, signature, crate::program::model::symbol::SourceType::Imported));
        }
        let mut propagator = propagator(&program);
        // the pointer check is on (the default) except for the integer parameter, which a pointer-only check skips
        propagator.set_param_pointer_ref_check(matches!(parameter_type, SignatureDataType::Pointer { .. }));
        let mut eval = TestEvaluator::new(false);

        flow(&mut propagator, &program, TEXT, &mut eval);

        // the parameter is in the first argument register of the program's convention; the other register loaded for the call is not a parameter
        let params: Vec<_> = [TEXT, 0x401007, 0x40100e].iter().flat_map(|&at_| refs_from(&program, at_)).filter(|(_, ty, _)| *ty == RefType::Param).collect();
        let want = usize::from(referenced);
        assert_eq!(params.len(), want, "{parameter_type:?}: {params:?}");
    }
}
