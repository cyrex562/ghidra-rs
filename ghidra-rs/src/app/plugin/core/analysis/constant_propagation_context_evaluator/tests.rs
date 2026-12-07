use super::*;
use crate::program::model::address::AddressSetView;
use crate::app::plugin::core::analysis::test_support::{at, disassemble, instruction_offsets, x86_program, Block};
use crate::program::model::mem::memory_block::EXTERNAL_BLOCK_NAME;
use crate::program::util::symbolic_propogator::SymbolicPropogator;
use crate::util::task::DummyMonitor;

const COPY: i32 = OpCode::Copy as i32;
const LOAD: i32 = OpCode::Load as i32;

/// ```text
/// 0x1000: push rbp      0x1001: jmp rax      0x1003: call rax      0x1005: ret
/// 0x1100: ret           (executable, not disassembled)
/// 0x3000: data          0x500000: the EXTERNAL block
/// ```
struct Fixture {
    program: Arc<ProgramDB>,
    context: VarnodeContext,
    propagator: SymbolicPropogator,
}

impl Fixture {
    fn new(test: &str) -> Option<Fixture> {
        let mut text = vec![0xccu8; 0x200];
        text[..6].copy_from_slice(&[0x55, 0xff, 0xe0, 0xff, 0xd0, 0xc3]);
        text[0x100] = 0xc3;
        let data = vec![0u8; 0x20];
        let program = x86_program(
            test,
            &[
                Block { name: ".text", start: 0x1000, bytes: &text, execute: true },
                Block { name: ".data", start: 0x3000, bytes: &data, execute: false },
            ],
        )?;
        program
            .get_memory()
            .write()
            .unwrap()
            .create_uninitialized_block(EXTERNAL_BLOCK_NAME, &at(&program, 0x50_0000), 0x20, false)
            .unwrap();
        disassemble(&program, 0x1000);
        disassemble(&program, 0x1003);
        let program = Arc::new(program);
        Some(Fixture {
            context: VarnodeContext::new(program.clone(), None, false),
            propagator: SymbolicPropogator::new(program.clone()),
            program,
        })
    }

    fn at(&self, offset: i64) -> Address {
        at(&self.program, offset)
    }

    /// Defines `undefined1[count]` at `offset` and returns its address.
    fn undefined_array_at(&self, offset: i64, count: i32) -> Address {
        use crate::program::model::data::array_data_type::ArrayDataType;
        use crate::program::model::data::undefined::get_undefined_data_type;
        let address = self.at(offset);
        let array = ArrayDataType::with_element_length(get_undefined_data_type(1), count, 1).expect("array");
        self.program.create_data(&address, Arc::new(array)).expect("array data");
        address
    }

    fn instruction(&mut self, offset: i64) -> Arc<dyn Instruction> {
        let address = self.at(offset);
        self.propagator.get_instruction_at(&address).expect("an instruction")
    }

    fn evaluator(&self) -> ConstantPropagationContextEvaluator<'static> {
        ConstantPropagationContextEvaluator::new(self.program.clone(), &DummyMonitor)
    }
}

#[test]
fn constants_near_either_end_of_the_address_space_or_all_ones_are_not_references() {
    let Some(mut f) = Fixture::new("constants_near_either_end") else { return };
    let instr = f.instruction(0x1000);
    let mut eval = f.evaluator();
    let mut ask = |eval: &mut ConstantPropagationContextEvaluator<'_>, address: Address| {
        eval.evaluate_constant(&mut f.context, &*instr, COPY, &address, 8, None, RefType::Data)
    };
    let ok = at(&f.program, 0x40_1000);
    assert_eq!(ask(&mut eval, ok.clone()), Some(ok));
    // below the speculative minimum (1024)
    assert_eq!(ask(&mut eval, at(&f.program, 0x100)), None);
    assert_eq!(ask(&mut eval, at(&f.program, 0x3ff)), None);
    assert!(ask(&mut eval, at(&f.program, 0x400)).is_some());
    // sign-extended -1 and the 32- and 16-bit all-ones
    assert_eq!(ask(&mut eval, at(&f.program, -1)), None);
    assert_eq!(ask(&mut eval, at(&f.program, 0xffff_ffff)), None);
    assert_eq!(ask(&mut eval, at(&f.program, 0xffff)), None);
    // within the speculative maximum of the end of the space
    assert_eq!(ask(&mut eval, at(&f.program, -100)), None);
    assert!(ask(&mut eval, at(&f.program, -300)).is_some());
}

#[test]
fn the_speculative_offsets_are_settable() {
    let Some(mut f) = Fixture::new("the_speculative_offsets_are_settable") else { return };
    let instr = f.instruction(0x1000);
    let mut eval = f.evaluator().set_min_speculative_offset(0x10).set_max_speculative_offset(0);
    let low = at(&f.program, 0x100);
    assert_eq!(
        eval.evaluate_constant(&mut f.context, &*instr, COPY, &low, 8, None, RefType::Data),
        Some(low.clone())
    );
    let near_end = at(&f.program, -100);
    assert_eq!(
        eval.evaluate_constant(&mut f.context, &*instr, COPY, &near_end, 8, None, RefType::Data),
        Some(near_end)
    );
}

#[test]
fn set_min_store_load_offset_sets_the_store_load_minimum_as_the_release_does() {
    let Some(f) = Fixture::new("set_min_store_load_offset_sets_the_store_load_minimum") else { return };
    let before = f.evaluator().max_speculative_offset();
    let eval = f.evaluator().set_min_store_load_offset(7);
    assert_eq!(eval.min_store_load_offset(), 7);
    assert_eq!(eval.max_speculative_offset(), before, "the maximum speculative offset is left alone");
    assert_eq!(eval.min_speculative_offset(), 1024);
    let eval = ConstantPropagationContextEvaluator::with_offsets(f.program.clone(), &DummyMonitor, true, 9, 8, 7);
    assert_eq!((eval.min_store_load_offset(), eval.min_speculative_offset(), eval.max_speculative_offset()), (9, 8, 7));
}

#[test]
fn a_computed_access_to_a_tiny_address_is_refused_unless_it_is_a_copy_or_simple() {
    let Some(mut f) = Fixture::new("a_computed_access_to_a_tiny_address") else { return };
    let push = f.instruction(0x1000);
    assert!(push.get_pcode().len() > 1, "push has more than one p-code op");
    let mut eval = f.evaluator();
    let tiny = at(&f.program, 2);
    // not a COPY, below the store/load minimum, more than one p-code op
    assert!(!eval.evaluate_reference(&mut f.context, &*push, LOAD, &tiny, 4, None, RefType::Read));
    // a direct copy of the address is fine
    assert!(eval.evaluate_reference(&mut f.context, &*push, COPY, &tiny, 4, None, RefType::Read));
    // so is anything above the minimum
    let above = at(&f.program, 0x3000);
    assert!(eval.evaluate_reference(&mut f.context, &*push, LOAD, &above, 4, None, RefType::Read));
}

#[test]
fn an_uncomputed_call_for_its_parameters_is_always_accepted() {
    let Some(mut f) = Fixture::new("an_uncomputed_call_for_its_parameters") else { return };
    let push = f.instruction(0x1000);
    let mut eval = f.evaluator();
    let tiny = at(&f.program, 2);
    assert!(eval.evaluate_reference(
        &mut f.context,
        &*push,
        OpCode::Unimplemented as i32,
        &tiny,
        4,
        None,
        RefType::UnconditionalCall
    ));
}

#[test]
fn a_data_reference_records_the_access_size_as_undefined_data() {
    let Some(mut f) = Fixture::new("a_data_reference_records_the_access_size") else { return };
    let push = f.instruction(0x1000);
    let mut eval = f.evaluator();
    let target = f.at(0x3000);
    assert!(eval.evaluate_reference(&mut f.context, &*push, COPY, &target, 4, None, RefType::Data));
    assert_eq!(f.program.defined_data_at(&target).expect("data").length(), 4);
    // a later access of another size does not replace defined (non-undefined) data, but
    // undefined data of another size is replaced
    let other = f.at(0x3008);
    assert!(eval.evaluate_reference(&mut f.context, &*push, COPY, &other, 2, None, RefType::Data));
    assert_eq!(f.program.defined_data_at(&other).unwrap().length(), 2);
    assert!(eval.evaluate_reference(&mut f.context, &*push, COPY, &other, 8, None, RefType::Data));
    assert_eq!(f.program.defined_data_at(&other).unwrap().length(), 8);
    // sizes outside 1..=8 make nothing
    let big = f.at(0x3010);
    assert!(eval.evaluate_reference(&mut f.context, &*push, COPY, &big, 16, None, RefType::Data));
    assert!(f.program.defined_data_at(&big).is_none());
}

#[test]
fn an_undefined_array_is_replaced_by_the_first_access_and_the_rest_of_it_is_free() {
    let Some(mut f) = Fixture::new("an_undefined_array_is_replaced_by_the_first_access") else { return };
    // the ELF loader's `undefined1[16]` for a sized `.bss` object symbol: `Undefined.isUndefined`
    // is true of it, so a reference to its start replaces the whole array ...
    let start = f.undefined_array_at(0x3000, 16);
    let push = f.instruction(0x1000);
    let mut eval = f.evaluator();
    assert!(eval.evaluate_reference(&mut f.context, &*push, COPY, &start, 4, None, RefType::Data));
    assert_eq!(f.program.defined_data_at(&start).unwrap().length(), 4);
    // ... and the bytes behind it are undefined again, so a later access in it creates data
    let inside = f.at(0x3008);
    assert!(eval.evaluate_reference(&mut f.context, &*push, COPY, &inside, 4, None, RefType::Data));
    assert_eq!(f.program.defined_data_at(&inside).unwrap().length(), 4);
    // a wider access at the same address replaces the narrower undefined one
    assert!(eval.evaluate_reference(&mut f.context, &*push, COPY, &inside, 8, None, RefType::Data));
    assert_eq!(f.program.defined_data_at(&inside).unwrap().length(), 8);
    // as in Java the latest access of an address sets the cell, so a narrower one replaces it ...
    assert!(eval.evaluate_reference(&mut f.context, &*push, COPY, &inside, 4, None, RefType::Data));
    assert_eq!(f.program.defined_data_at(&inside).unwrap().length(), 4);
    // ... and the bytes it freed are undefined again
    let behind = f.at(0x300c);
    assert!(eval.evaluate_reference(&mut f.context, &*push, COPY, &behind, 4, None, RefType::Data));
    assert_eq!(f.program.defined_data_at(&behind).unwrap().length(), 4);
    // an access inside a cell (not at its start) makes nothing
    assert!(eval.evaluate_reference(&mut f.context, &*push, COPY, &inside, 8, None, RefType::Data));
    let offcut = f.at(0x300c);
    assert!(eval.evaluate_reference(&mut f.context, &*push, COPY, &offcut, 2, None, RefType::Data));
    assert_eq!(f.program.defined_data_at(&inside).unwrap().length(), 8);
    assert!(f.program.defined_data_at(&offcut).is_none());
}

#[test]
fn no_data_is_made_in_the_external_block_in_an_instruction_or_outside_memory() {
    let Some(mut f) = Fixture::new("no_data_is_made_in_the_external_block") else { return };
    let push = f.instruction(0x1000);
    let mut eval = f.evaluator();
    for offset in [0x50_0000, 0x1000, 0x90_0000] {
        let target = f.at(offset);
        assert!(eval.evaluate_reference(&mut f.context, &*push, COPY, &target, 4, None, RefType::Data), "{offset:#x}");
        assert!(f.program.defined_data_at(&target).is_none(), "{offset:#x}");
    }
}

#[test]
fn a_flow_into_undefined_executable_memory_is_disassembled() {
    let Some(mut f) = Fixture::new("a_flow_into_undefined_executable_memory") else { return };
    let jump = f.instruction(0x1001);
    let mut eval = f.evaluator();
    let target = f.at(0x1100);
    assert!(!instruction_offsets(&f.program).contains(&0x1100));
    assert!(eval.evaluate_reference(&mut f.context, &*jump, COPY, &target, 8, None, RefType::ComputedJump));
    assert!(instruction_offsets(&f.program).contains(&0x1100), "disassembled at the flow destination");

    // not into non-executable memory, the EXTERNAL block, or over an indirect flow
    let data = f.at(0x3000);
    assert!(eval.evaluate_reference(&mut f.context, &*jump, COPY, &data, 8, None, RefType::ComputedCall));
    let external = f.at(0x50_0000);
    assert!(eval.evaluate_reference(&mut f.context, &*jump, COPY, &external, 8, None, RefType::ComputedCall));
    assert!(!instruction_offsets(&f.program).contains(&0x3000));
}

#[test]
fn only_the_x86_checks_refuse_flows_to_addresses_outside_memory() {
    let Some(mut f) = Fixture::new("only_the_x86_checks_refuse_flows") else { return };
    let jump = f.instruction(0x1001);
    let outside = f.at(0x90_0000);
    let mut generic = f.evaluator();
    assert!(generic.evaluate_reference(&mut f.context, &*jump, COPY, &outside, 8, None, RefType::ComputedCall));
    let mut x86 = f.evaluator().with_checks(ProcessorChecks::X86);
    assert!(!x86.evaluate_reference(&mut f.context, &*jump, COPY, &outside, 8, None, RefType::ComputedCall));
    // data references and addresses in memory are not refused
    assert!(x86.evaluate_reference(&mut f.context, &*jump, COPY, &outside, 8, None, RefType::Data));
    let inside = f.at(0x1100);
    assert!(x86.evaluate_reference(&mut f.context, &*jump, COPY, &inside, 8, None, RefType::ComputedCall));
}

#[test]
fn a_jump_with_no_computed_reference_is_a_potential_switch() {
    let Some(mut f) = Fixture::new("a_jump_with_no_computed_reference") else { return };
    let jump = f.instruction(0x1001);
    let call = f.instruction(0x1003);
    let mut eval = f.evaluator();
    assert!(!eval.evaluate_destination(&mut f.context, &*call), "a call is not a jump");
    assert!(eval.get_destination_set().is_empty());
    assert!(!eval.evaluate_destination(&mut f.context, &*jump));
    assert!(eval.get_destination_set().contains(&f.at(0x1001)));

    // a jump that already has a flow reference is resolved
    f.program
        .get_reference_store()
        .write()
        .unwrap()
        .add_memory_reference(f.at(0x1001), f.at(0x1100), RefType::ComputedJump, SourceType::Analysis, -1)
        .unwrap();
    let mut eval = f.evaluator();
    eval.evaluate_destination(&mut f.context, &*jump);
    assert!(eval.get_destination_set().is_empty());
}

#[test]
fn access_to_writable_memory_follows_the_trust_option() {
    let Some(mut f) = Fixture::new("access_to_writable_memory_follows_the_trust_option") else { return };
    let address = f.at(0x3000);
    assert!(!f.evaluator().allow_access(&mut f.context, &address));
    assert!(f.evaluator().set_trust_writable_memory(true).allow_access(&mut f.context, &address));
    assert!(ConstantPropagationContextEvaluator::with_trust(f.program.clone(), &DummyMonitor, true)
        .allow_access(&mut f.context, &address));
}

#[test]
fn the_remaining_callbacks_are_the_adapters() {
    let Some(mut f) = Fixture::new("the_remaining_callbacks_are_the_adapters") else { return };
    let push = f.instruction(0x1000);
    let mut eval = f.evaluator();
    assert!(!eval.evaluate_context_before(&mut f.context, &*push));
    assert!(!eval.evaluate_context(&mut f.context, &*push));
    assert!(eval.follow_false_conditional_branches());
    let node = Varnode::new(f.at(0x3000), 4);
    assert!(!eval.evaluate_return(&node, &mut f.context, &*push));
    assert_eq!(eval.unknown_value(&mut f.context, &*push, &node), None);
    let data = f.at(0x3000);
    assert!(!eval.evaluate_symbolic_reference(&mut f.context, &*push, &data));
}
