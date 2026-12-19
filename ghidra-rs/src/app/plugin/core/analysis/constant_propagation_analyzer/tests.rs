use super::*;
use crate::app::plugin::core::analysis::test_support::{
    all_memory, at, disassemble, function_entries, run_added, x86_program, Block,
};
use crate::app::plugin::core::analysis::x86_analyzer::X86Analyzer;
use crate::app::services::analyzer::Analyzer;
use crate::program::model::mem::memory_block::EXTERNAL_BLOCK_NAME;
use crate::program::model::symbol::{RefType, SourceType};
use crate::util::task::DummyMonitor;
use std::any::Any;
use std::collections::HashMap;

const GOT: i64 = 0x3000;
const EXTERNAL: i64 = 0x50_0000;

/// A program with `code` at 0x1000 (executable, padded with `int3` to 0x100 bytes), a 0x20-byte
/// data block at 0x3000 holding `data`, and optionally a low data block at 0x200.
fn program(test: &str, code: &[(usize, &[u8])], data: &[u8], low_block: bool) -> Option<ProgramDB> {
    let mut text = vec![0xccu8; 0x100];
    for (offset, bytes) in code {
        text[*offset..*offset + bytes.len()].copy_from_slice(bytes);
    }
    let mut got = vec![0u8; 0x20];
    got[..data.len()].copy_from_slice(data);
    let low = vec![0u8; 0x100];
    let mut blocks = vec![
        Block { name: ".text", start: 0x1000, bytes: &text, execute: true },
        Block { name: ".data", start: GOT, bytes: &got, execute: false },
    ];
    if low_block {
        blocks.push(Block { name: ".low", start: 0x200, bytes: &low, execute: false });
    }
    x86_program(test, &blocks)
}

fn with_external_block(program: &ProgramDB) {
    program
        .get_memory()
        .write()
        .unwrap()
        .create_uninitialized_block(EXTERNAL_BLOCK_NAME, &at(program, EXTERNAL), 0x20, false)
        .unwrap();
}

fn function_over(program: &ProgramDB, from: i64, to: i64) {
    let entry = at(program, from);
    let body = AddressSet::from_start_end(entry.clone(), at(program, to));
    program.create_function("f", &entry, &body, SourceType::Analysis).unwrap();
}

/// The references from `offset`: `(operand index, destination offset, type)`.
fn refs_from(program: &ProgramDB, offset: i64) -> Vec<(i32, i64, RefType)> {
    program
        .references_from(&at(program, offset))
        .iter()
        .map(|r| (r.operand_index(), r.to_address().offset(), r.reference_type()))
        .collect()
}

/// `mov rax,[rip+0x1ff9]; call rax; ret` with the GOT slot holding an EXTERNAL-block address.
fn got_call(test: &str) -> Option<ProgramDB> {
    let program = program(
        test,
        &[(0, &[0x48, 0x8b, 0x05, 0xf9, 0x1f, 0x00, 0x00, 0xff, 0xd0, 0xc3])],
        &(EXTERNAL as u64).to_le_bytes(),
        false,
    )?;
    with_external_block(&program);
    disassemble(&program, 0x1000);
    function_over(&program, 0x1000, 0x1009);
    Some(program)
}

#[test]
fn the_analyzers_are_named_for_their_processor_and_run_just_before_reference_analysis() {
    let x86 = X86Analyzer::new();
    let basic = ConstantPropagationAnalyzer::new();
    let (x86, basic): (&dyn Analyzer, &dyn Analyzer) = (&x86, &basic);
    assert_eq!(x86.get_name(), "x86 Constant Reference Analyzer");
    assert_eq!(basic.get_name(), "Basic Constant Reference Analyzer");
    assert!(x86.get_description().starts_with("x86 Constant Propagation Analyzer"));
    assert_eq!(x86.get_analysis_type(), AnalyzerType::InstructionAnalyzer);
    let expected = AnalysisPriority::reference_analysis().priority() - 4;
    assert_eq!(x86.get_priority().priority(), expected);
    assert_eq!(basic.get_priority().priority(), expected);
}

#[test]
fn the_basic_analyzer_steps_aside_for_a_claimed_processor() {
    let Some(program) = got_call("the_basic_analyzer_steps_aside_for_a_claimed_processor") else { return };
    let x86 = X86Analyzer::new();
    let basic = ConstantPropagationAnalyzer::new();
    assert!(is_claimed_processor("x86"));
    assert!(is_claimed_processor("Basic"));
    assert!(Analyzer::can_analyze(&x86, &program));
    assert!(!Analyzer::can_analyze(&basic, &program), "x86 is claimed by the x86 analyzer");
    assert!(Analyzer::get_default_enablement(&basic, &program));
}

#[test]
fn program_defaults_follow_the_address_space() {
    let Some(program) = got_call("program_defaults_follow_the_address_space") else { return };
    let defaults = ProgramDefaults::of(&program);
    // a 64-bit flat space: 16 and 8 times its size in bits
    assert_eq!(defaults.min_speculative_ref_address, 1024);
    assert_eq!(defaults.max_speculative_ref_address, 512);
    assert!(defaults.check_stored_refs);
    assert!(!defaults.check_pointer_param_refs);
    assert!(defaults.check_param_refs);
}

#[test]
fn a_call_through_a_got_slot_gets_a_computed_call_reference_to_the_external_block() {
    let Some(mut program) = got_call("a_call_through_a_got_slot_gets_a_computed_call_reference") else { return };
    let mut analyzer = X86Analyzer::new();
    assert!(run_added(&mut analyzer, &mut program, None));
    let refs = refs_from(&program, 0x1007);
    assert!(refs.iter().any(|(_, to, ty)| *to == EXTERNAL && *ty == RefType::ComputedCall), "{refs:?}");
    // the load itself reads the GOT slot
    assert!(refs_from(&program, 0x1000).iter().any(|(_, to, _)| *to == GOT));
    // nothing was disassembled or made a function in the EXTERNAL block
    assert_eq!(function_entries(&program), vec![0x1000]);
}

#[test]
fn the_x86_analyzer_gives_an_lea_that_computed_to_memory_a_data_reference() {
    let Some(mut program) = program(
        "the_x86_analyzer_gives_an_lea_that_computed_to_memory_a_data_reference",
        &[(0, &[0x48, 0x8d, 0x05, 0xf9, 0x1f, 0x00, 0x00, 0xc3])],
        &[],
        false,
    ) else {
        return;
    };
    disassemble(&program, 0x1000);
    function_over(&program, 0x1000, 0x1007);
    let mut analyzer = X86Analyzer::new();
    run_added(&mut analyzer, &mut program, None);
    let refs = refs_from(&program, 0x1000);
    assert!(refs.iter().any(|(op, to, ty)| *op == 1 && *to == GOT && ty.is_data()), "{refs:?}");
}

/// `mov ebx,0x3020; mov eax,<value>; mov [rbx],eax; ret` -- stores the constant into the data
/// block through a register, which p-code makes a STORE (a store to a constant address is a COPY).
fn store_program(test: &str, value: u32) -> Option<ProgramDB> {
    let mut mov = vec![0xb8];
    mov.extend_from_slice(&value.to_le_bytes());
    let program = program(
        test,
        &[(0, &[0xbb, 0x20, 0x30, 0x00, 0x00]), (5, &mov), (10, &[0x89, 0x03]), (12, &[0xc3])],
        &[],
        true,
    )?;
    disassemble(&program, 0x1000);
    function_over(&program, 0x1000, 0x100c);
    Some(program)
}

#[test]
fn a_stored_constant_that_points_into_memory_gets_a_data_reference() {
    let Some(mut program) = store_program("a_stored_constant_that_points_into_memory", 0x3010) else { return };
    let mut analyzer = X86Analyzer::new();
    run_added(&mut analyzer, &mut program, None);
    let refs = refs_from(&program, 0x100a);
    assert!(refs.iter().any(|(_, to, ty)| *to == 0x3010 && ty.is_data()), "{refs:?}");
}

#[test]
fn a_constant_below_the_speculative_minimum_is_not_a_reference_until_the_minimum_is_lowered() {
    let Some(mut program) = store_program("a_constant_below_the_speculative_minimum", 0x210) else { return };
    let mut analyzer = X86Analyzer::new();
    run_added(&mut analyzer, &mut program, None);
    assert!(program.references_to(&at(&program, 0x210)).is_empty());

    let Some(mut program) = store_program("a_constant_below_the_speculative_minimum_lowered", 0x210) else { return };
    let mut analyzer = X86Analyzer::new();
    analyzer.inner_for_test().min_speculative_ref_address = 0x100;
    analyzer.inner_for_test().program_defaults_applied = true;
    run_added(&mut analyzer, &mut program, None);
    let refs = refs_from(&program, 0x100a);
    assert!(refs.iter().any(|(_, to, ty)| *to == 0x210 && ty.is_data()), "{refs:?}");
}

#[test]
fn code_in_no_function_is_analyzed_from_the_start_of_each_range_and_then_one_by_one() {
    // 0x1000: ret    0x1020: mov ebx,0x3020; mov eax,0x3010; mov [rbx],eax; ret   (not reachable from 0x1000)
    let Some(mut program) = program(
        "code_in_no_function_is_analyzed_from_the_start_of_each_range",
        &[
            (0, &[0xc3]),
            (0x20, &[0xbb, 0x20, 0x30, 0x00, 0x00]),
            (0x25, &[0xb8, 0x10, 0x30, 0x00, 0x00]),
            (0x2a, &[0x89, 0x03]),
            (0x2c, &[0xc3]),
        ],
        &[],
        false,
    ) else {
        return;
    };
    disassemble(&program, 0x1000);
    disassemble(&program, 0x1020);
    let mut analyzer = X86Analyzer::new();
    let mut text = AddressSet::new();
    text.add_range(&at(&program, 0x1000), &at(&program, 0x10ff));
    assert!(run_added(&mut analyzer, &mut program, Some(&text)));
    let refs = refs_from(&program, 0x102a);
    assert!(refs.iter().any(|(_, to, ty)| *to == 0x3010 && ty.is_data()), "{refs:?}");
}

#[test]
fn locations_are_function_entries_call_destinations_and_the_start_of_what_is_left() {
    // 0x1000: call 0x1020; ret   -- a function 0x1000..=0x1005
    // 0x1020: nop; ret           -- called, in no function
    // 0x1030: ret                -- in no function, not called
    let Some(program) = program(
        "locations_are_function_entries_call_destinations",
        &[(0, &[0xe8, 0x1b, 0x00, 0x00, 0x00, 0xc3]), (0x20, &[0x90, 0xc3]), (0x30, &[0xc3])],
        &[],
        false,
    ) else {
        return;
    };
    disassemble(&program, 0x1000);
    disassemble(&program, 0x1030);
    function_over(&program, 0x1000, 0x1005);
    let analyzer = ConstantPropagationAnalyzer::new();
    let mut set = AddressSet::new();
    set.add_range(&at(&program, 0x1000), &at(&program, 0x10ff));
    let mut locations = Vec::new();
    analyzer.find_locations_remove_function_bodies(&program, &mut set, &mut locations, &DummyMonitor).unwrap();
    locations.sort();
    let offsets: Vec<i64> = locations.iter().map(|a| a.offset()).collect();
    assert_eq!(offsets, vec![0x1000, 0x1006, 0x1020, 0x1021]);
    // the function body, the call destination and each range's first address left the set
    assert!(!set.contains(&at(&program, 0x1000)) && !set.contains(&at(&program, 0x1005)));
    assert!(!set.contains(&at(&program, 0x1020)) && !set.contains(&at(&program, 0x1006)));
    assert!(set.contains(&at(&program, 0x1007)) && set.contains(&at(&program, 0x1022)));
}

#[test]
fn uninitialized_blocks_leave_the_set() {
    let Some(program) = got_call("uninitialized_blocks_leave_the_set") else { return };
    let mut set = all_memory(&program);
    assert!(set.contains(&at(&program, EXTERNAL)));
    ConstantPropagationAnalyzer::new().remove_uninitialized_blocks(&program, &mut set);
    assert!(!set.contains(&at(&program, EXTERNAL)), "the EXTERNAL block has no bytes");
    assert!(set.contains(&at(&program, 0x1000)) && set.contains(&at(&program, GOT)));
}

#[test]
fn create_data_makes_undefined_data_unless_something_longer_is_there() {
    let Some(program) = got_call("create_data_makes_undefined_data_unless_something_longer_is_there") else { return };
    let analyzer = ConstantPropagationAnalyzer::new();
    let target = at(&program, GOT + 8);
    analyzer.create_data(&program, &target, 9); // too big: ignored
    assert!(program.defined_data_at(&target).is_none());
    analyzer.create_data(&program, &target, 2);
    assert_eq!(program.defined_data_at(&target).unwrap().length(), 2);
    analyzer.create_data(&program, &target, 1); // already holds that much
    assert_eq!(program.defined_data_at(&target).unwrap().length(), 2);
    analyzer.create_data(&program, &target, 4); // grows
    assert_eq!(program.defined_data_at(&target).unwrap().length(), 4);
    // never over an instruction
    let instruction = at(&program, 0x1000);
    analyzer.create_data(&program, &instruction, 4);
    assert!(program.defined_data_at(&instruction).is_none());
}

/// An `Options` that remembers what was registered and answers from fixed values.
#[derive(Default)]
struct TestOptions {
    registered: HashMap<String, Box<dyn Any>>,
    bools: HashMap<&'static str, bool>,
    longs: HashMap<&'static str, i64>,
}

impl Options for TestOptions {
    fn register_option(
        &mut self,
        option_name: &str,
        default_value: Box<dyn Any>,
        _help: Option<Box<dyn crate::framework::seam_stubs::HelpLocation>>,
        _description: &str,
    ) {
        self.registered.insert(option_name.to_string(), default_value);
    }
    fn get_boolean(&self, name: &str, default: bool) -> bool {
        self.bools.get(name).copied().unwrap_or(default)
    }
    fn get_long(&self, name: &str, default: i64) -> i64 {
        self.longs.get(name).copied().unwrap_or(default)
    }
}

#[test]
fn options_are_registered_with_the_programs_defaults_and_read_back() {
    let Some(program) = got_call("options_are_registered_with_the_programs_defaults_and_read_back") else { return };
    let mut analyzer = X86Analyzer::new();
    let mut options = TestOptions::default();
    Analyzer::register_options(&analyzer, &mut options, &program);
    let boolean = |name: &str| *options.registered[name].downcast_ref::<bool>().unwrap();
    assert!(boolean(ConstantPropagationAnalyzer::OPTION_NAME));
    assert!(boolean(ConstantPropagationAnalyzer::STORED_OPTION_NAME));
    assert!(boolean(ConstantPropagationAnalyzer::TRUST_WRITEMEM_OPTION_NAME));
    assert!(!boolean(ConstantPropagationAnalyzer::POINTER_PARAM_OPTION_NAME));
    assert!(!boolean(ConstantPropagationAnalyzer::CREATE_COMPLEX_DATA_FROM_POINTERS_OPTION_NAME));
    assert_eq!(
        options.registered[ConstantPropagationAnalyzer::MAX_THREAD_COUNT_OPTION_NAME].downcast_ref::<i32>(),
        Some(&2)
    );
    assert_eq!(
        options.registered[ConstantPropagationAnalyzer::MIN_KNOWN_REFADDRESS_OPTION_NAME].downcast_ref::<i64>(),
        Some(&4)
    );
    assert_eq!(
        options.registered[ConstantPropagationAnalyzer::MIN_SPECULATIVE_REFADDRESS_OPTION_NAME].downcast_ref::<i64>(),
        Some(&1024)
    );
    assert_eq!(
        options.registered[ConstantPropagationAnalyzer::MAX_SPECULATIVE_REFADDRESS_OPTION_NAME].downcast_ref::<i64>(),
        Some(&512)
    );

    options.bools.insert(ConstantPropagationAnalyzer::TRUST_WRITEMEM_OPTION_NAME, false);
    options.longs.insert(ConstantPropagationAnalyzer::MIN_SPECULATIVE_REFADDRESS_OPTION_NAME, 77);
    Analyzer::options_changed(&mut analyzer, &options, &program);
    let inner = analyzer.inner_for_test();
    assert!(!inner.trust_write_mem_option);
    assert_eq!(inner.min_speculative_ref_address, 77);
    assert_eq!(inner.max_speculative_ref_address, 512, "the program's default where nothing was set");
}

mod java_hash_set_order_tests {
    use super::super::java_hash_set_order;
    use crate::program::model::address::{Address, AddressSpace, AddressSpaceType};
    use std::sync::Arc;

    fn ram() -> Arc<AddressSpace> {
        AddressSpace::new("ram", 32, 1, AddressSpaceType::Ram, 0)
    }

    /// `HashSet<Address>` of 16 buckets: `ram` hashes to `(112670 ^ 1) << 16`, so with offsets under
    /// 0x10000 the bucket is `(hash ^ hash >>> 16) & 15`. Duplicates keep their first place, and
    /// addresses in one bucket stay in insertion order.
    #[test]
    fn small_set_orders_by_bucket_then_insertion() {
        let space = ram();
        let addr = |o: i64| Address::new(space.clone(), o);
        let order = java_hash_set_order(vec![addr(0x30), addr(0x21), addr(0x30), addr(0x10), addr(0x20)]);
        let offsets: Vec<i64> = order.iter().map(|a| a.offset()).collect();
        // buckets: 0x21 -> 14; 0x30, 0x10 and 0x20 -> 15
        assert_eq!(offsets, vec![0x21, 0x30, 0x10, 0x20]);
    }

    /// The order stock's thread pool took the `__*v*` compiler-rt leaf functions of `shapes-mips-O0` in:
    /// the chained ones (`0x78c8c`, `0x78d14`, `0x78d68`, `0x78da4`) come after `0x78c40`, whose flow
    /// covers them, and `0x78a14` comes before `0x78a70`..`0x78bc0`; that is why stock's `t9`
    /// context is set at exactly `0x78a14`, `0x78c40` and `0x78e04`.
    #[test]
    fn shapes_mips_o0_function_entries_come_in_the_order_stock_flowed_them() {
        let space = ram();
        let entries: Vec<Address> = include_str!("../../../../../../tests/fixtures/elf/shapes-mips-O0.ghidra-functions.tsv")
            .lines()
            .filter(|l| !l.starts_with('#'))
            .map(|l| Address::new(space.clone(), i64::from_str_radix(l.split('\t').next().unwrap(), 16).unwrap()))
            .collect();
        assert_eq!(entries.len(), 508);
        let order: Vec<i64> = java_hash_set_order(entries).iter().map(|a| a.offset()).collect();
        let pos = |o: i64| order.iter().position(|x| *x == o).unwrap();
        let expected = [0x78c40, 0x78c8c, 0x78d14, 0x78d68, 0x78da4, 0x78a14, 0x78e04, 0x78a70];
        let positions: Vec<usize> = expected.iter().map(|o| pos(*o)).collect();
        assert!(positions.windows(2).all(|w| w[0] < w[1]), "{positions:?}");
        assert_eq!(positions[0], 45);
    }
}
