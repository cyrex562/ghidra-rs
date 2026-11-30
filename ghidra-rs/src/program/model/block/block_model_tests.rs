//! `SimpleBlockModel`, `BasicBlockModel` and `FollowFlow` over hand-assembled programs: the toy
//! sleigh language (always available) and x86-64 from the Ghidra distribution (skipped when
//! absent).

use std::sync::Arc;

use crate::app::cmd::disassemble::disassemble_command::DisassembleCommand;
use crate::app::plugin::processors::sleigh::sleigh_instruction_prototype::decode_tests;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::block::{basic_block_model, BlockReference, CodeBlockImpl, FollowFlow, SimpleBlockModel};
use crate::program::model::lang::sleigh::SleighLanguage;
use crate::program::model::lang::language::Language;
use crate::program::model::symbol::{RefType, SourceType};
use crate::util::task::DummyMonitor;

/// A program with `code` at `base`, disassembled from each of `entries`.
fn program_with(language: Arc<SleighLanguage>, base: i64, code: &[u8], entries: &[i64]) -> ProgramDB {
    let program = ProgramDB::new("blocks".into(), language.clone()).unwrap();
    let start = Address::new(language.get_default_space(), base);
    program
        .get_memory()
        .write()
        .unwrap()
        .create_initialized_block("code", &start, Some(&mut &code[..]), code.len() as i64, None, false)
        .unwrap();
    for entry in entries {
        let mut cmd = DisassembleCommand::new(at(&program, *entry), None, true);
        assert!(cmd.apply(&program, &DummyMonitor));
    }
    program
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

/// x86-64 from the Ghidra distribution, or `None` (the test then reports SKIPPED and passes).
fn x86() -> Option<Arc<SleighLanguage>> {
    use crate::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution;
    use crate::app::plugin::processors::sleigh::sleigh_language_provider::SleighLanguageProvider;
    use crate::program::model::lang::LanguageID;
    use crate::program::util::default_language_service::DefaultLanguageService;
    let dist = require_ghidra_distribution("block_model_tests")?;
    let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
    Some(service.get_sleigh_language(&LanguageID::new("x86:LE:64:default").unwrap()).unwrap())
}

/// The (first start, max) address offsets of each instruction block, in order.
fn block_spans(model: &SimpleBlockModel, program: &ProgramDB) -> Vec<(i64, i64)> {
    let set = range(program, 0, 0xffffff);
    model
        .code_blocks_overlapping(&set, &DummyMonitor)
        .map(|b| b.unwrap())
        .map(|b| (b.first_start_address().offset(), b.max_address().offset()))
        .collect()
}

/// (flow type, source offset, destination offset) of each flow, by source block start.
fn flows(refs: &[BlockReference]) -> Vec<(RefType, i64, i64)> {
    refs.iter()
        .map(|r| (r.flow_type, r.source_address().offset(), r.destination_address().offset()))
        .collect()
}

fn block_at(model: &SimpleBlockModel, program: &ProgramDB, offset: i64) -> CodeBlockImpl {
    model.code_block_at(&at(program, offset), &DummyMonitor).unwrap().expect("a block starts here")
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
fn conditional_branches_and_jumps_split_blocks_with_their_flows() {
    let program = program_with(toy(), 0x1000, &TOY_FLOWS, &[0x1000]);
    let model = SimpleBlockModel::new(&program);
    assert_eq!(
        block_spans(&model, &program),
        vec![(0x1000, 0x1001), (0x1002, 0x1005), (0x1006, 0x1007), (0x1008, 0x1009)]
    );

    let head = block_at(&model, &program, 0x1000);
    assert_eq!(model.flow_type(&head), RefType::ConditionalJump);
    // two successors: the branch target, then the fall-through
    assert_eq!(
        flows(&model.destinations(&head, &DummyMonitor).unwrap()),
        vec![(RefType::ConditionalJump, 0x1000, 0x1006), (RefType::FallThrough, 0x1000, 0x1002)]
    );
    let jumper = block_at(&model, &program, 0x1002);
    assert_eq!(model.flow_type(&jumper), RefType::UnconditionalJump);
    assert_eq!(flows(&model.destinations(&jumper, &DummyMonitor).unwrap()), vec![(RefType::UnconditionalJump, 0x1002, 0x1008)]);
    // the join block is entered by the jump and the fall-through
    let ret = block_at(&model, &program, 0x1008);
    assert_eq!(model.flow_type(&ret), RefType::Terminator);
    let mut sources = flows(&model.sources(&ret, &DummyMonitor).unwrap());
    sources.sort_by_key(|f| f.1);
    assert_eq!(sources, vec![(RefType::UnconditionalJump, 0x1002, 0x1008), (RefType::FallThrough, 0x1006, 0x1008)]);
    // the entry block has no sources
    assert!(model.sources(&head, &DummyMonitor).unwrap().is_empty());
    assert!(model.destinations(&ret, &DummyMonitor).unwrap().is_empty());
}

#[test]
fn blocks_are_found_by_containing_address_and_are_none_without_code() {
    let program = program_with(toy(), 0x1000, &TOY_FLOWS, &[0x1000]);
    let model = SimpleBlockModel::new(&program);
    let containing = model.first_code_block_containing(&at(&program, 0x1005), &DummyMonitor).unwrap().unwrap();
    assert_eq!(*containing.first_start_address(), at(&program, 0x1002));
    assert_eq!(containing.max_address(), at(&program, 0x1005));
    assert!(containing.contains(&at(&program, 0x1003)));
    assert_eq!(model.code_blocks_containing(&at(&program, 0x1005), &DummyMonitor).unwrap(), vec![containing]);
    // mid-block is not a start; undefined memory has no block
    assert!(model.code_block_at(&at(&program, 0x1004), &DummyMonitor).unwrap().is_none());
    assert!(model.first_code_block_containing(&at(&program, 0x1f00), &DummyMonitor).unwrap().is_none());
    assert!(model.code_blocks_containing(&at(&program, 0x1f00), &DummyMonitor).unwrap().is_empty());
    assert!(model.is_block_start(&at(&program, 0x1002)));
    assert!(!model.is_block_start(&at(&program, 0x1004)));
    assert_eq!(model.name(), "Simple Block");
    assert!(!model.allows_block_overlap());
    assert!(!model.externals_included());
}

#[test]
fn a_block_is_named_by_its_label_else_its_address() {
    let program = program_with(toy(), 0x1000, &TOY_FLOWS, &[0x1000]);
    let model = SimpleBlockModel::new(&program);
    let join = block_at(&model, &program, 0x1008);
    // referenced, so it has a dynamic label
    assert!(model.block_name(&join).ends_with("1008"), "{}", model.block_name(&join));
    crate::program::model::symbol::SymbolTable::create_label(
        &mut *program.get_symbol_table().write().unwrap(),
        &at(&program, 0x1008),
        "done",
        SourceType::UserDefined,
    )
    .unwrap();
    assert_eq!(model.block_name(&block_at(&model, &program, 0x1008)), "done");
}

/// A loop: the back edge's target starts a block, and the loop block is its own source and
/// destination.
/// ```text
/// 0x1000: mov r1, 1
/// 0x1002: add r1, r1     <- loop
/// 0x1004: bz r0, 0x1002  (back edge)
/// 0x1006: ret
/// ```
#[test]
fn a_loop_back_edge_starts_a_block_at_its_target() {
    // bz rel: target = start + 2 + rel; 0x1004 + 2 + (-4) = 0x1002
    let code = [0x11, 0x01, 0x61, 0x10, 0x70, 0xfc, 0x31, 0x00];
    let program = program_with(toy(), 0x1000, &code, &[0x1000]);
    let model = SimpleBlockModel::new(&program);
    assert_eq!(block_spans(&model, &program), vec![(0x1000, 0x1001), (0x1002, 0x1005), (0x1006, 0x1007)]);
    let body = block_at(&model, &program, 0x1002);
    assert_eq!(
        flows(&model.destinations(&body, &DummyMonitor).unwrap()),
        vec![(RefType::ConditionalJump, 0x1002, 0x1002), (RefType::FallThrough, 0x1002, 0x1006)]
    );
    let mut sources = flows(&model.sources(&body, &DummyMonitor).unwrap());
    sources.sort_by_key(|f| f.1);
    assert_eq!(sources, vec![(RefType::FallThrough, 0x1000, 0x1002), (RefType::ConditionalJump, 0x1002, 0x1002)]);
}

#[test]
fn a_jump_into_the_middle_of_a_block_splits_it() {
    // four fall-through instructions then a return: one block
    let code = [0x11, 0x01, 0x11, 0x02, 0x11, 0x03, 0x11, 0x04, 0x31, 0x00];
    let program = program_with(toy(), 0x1000, &code, &[0x1000]);
    let model = SimpleBlockModel::new(&program);
    assert_eq!(block_spans(&model, &program), vec![(0x1000, 0x1009)]);
    assert_eq!(
        model.first_code_block_containing(&at(&program, 0x1006), &DummyMonitor).unwrap().unwrap().first_start_address().offset(),
        0x1000
    );

    // a flow reference into the middle: the target now starts its own block
    program
        .get_reference_store()
        .write()
        .unwrap()
        .add_memory_reference(at(&program, 0x1008), at(&program, 0x1004), RefType::UnconditionalJump, SourceType::Analysis, -1)
        .unwrap();
    assert_eq!(block_spans(&model, &program), vec![(0x1000, 0x1003), (0x1004, 0x1009)]);
    let containing = model.first_code_block_containing(&at(&program, 0x1006), &DummyMonitor).unwrap().unwrap();
    assert_eq!(*containing.first_start_address(), at(&program, 0x1004));
    // the upper block now falls into the split
    assert_eq!(
        flows(&model.destinations(&block_at(&model, &program, 0x1000), &DummyMonitor).unwrap()),
        vec![(RefType::FallThrough, 0x1000, 0x1004)]
    );
}

/// The toy `jd` has a delay slot: the slot instruction belongs to the jump's block, and the
/// block's flow is the jump's.
/// ```text
/// 0x1000: jd 0x1004
/// 0x1002: mov r1, 0x2a    (delay slot)
/// 0x1004: ret
/// ```
#[test]
fn a_delay_slot_belongs_to_the_block_of_its_delayed_instruction() {
    let code = [0x40, 0x02, 0x11, 0x2a, 0x31, 0x00];
    let program = program_with(toy(), 0x1000, &code, &[0x1000]);
    let model = SimpleBlockModel::new(&program);
    assert_eq!(block_spans(&model, &program), vec![(0x1000, 0x1003), (0x1004, 0x1005)]);
    let block = block_at(&model, &program, 0x1000);
    assert_eq!(model.flow_type(&block), RefType::UnconditionalJump);
    // a block never starts on a delay slot
    assert!(!model.is_block_start(&at(&program, 0x1002)));
    assert_eq!(
        *model.first_code_block_containing(&at(&program, 0x1002), &DummyMonitor).unwrap().unwrap().first_start_address(),
        at(&program, 0x1000)
    );
    assert_eq!(flows(&model.destinations(&block, &DummyMonitor).unwrap()), vec![(RefType::UnconditionalJump, 0x1000, 0x1004)]);
}

#[test]
fn follow_flow_collects_the_reachable_code_and_stops_at_excluded_flow_types() {
    let program = program_with(toy(), 0x1000, &TOY_FLOWS, &[0x1000]);
    let start = range(&program, 0x1000, 0x1000);
    let all = FollowFlow::new(&program, start.clone(), &[]);
    assert_eq!(all.flow_address_set(&DummyMonitor), range(&program, 0x1000, 0x1009));
    // not following the conditional jump: only the fall-through path to the unconditional jump
    let no_cond = FollowFlow::new(&program, start.clone(), &[RefType::ConditionalJump]);
    let mut expected = range(&program, 0x1000, 0x1005);
    expected.add_range(&at(&program, 0x1008), &at(&program, 0x1009));
    assert_eq!(no_cond.flow_address_set(&DummyMonitor), expected);
    // nor the unconditional one: the jump's target is left out
    let none = FollowFlow::new(&program, start.clone(), &[RefType::ConditionalJump, RefType::UnconditionalJump]);
    assert_eq!(none.flow_address_set(&DummyMonitor), range(&program, 0x1000, 0x1005));
    // flow to the return: everything that reaches it
    let to_ret = FollowFlow::new(&program, range(&program, 0x1008, 0x1008), &[]);
    assert_eq!(to_ret.flow_to_address_set(&DummyMonitor), range(&program, 0x1000, 0x1009));
    let to_ret_no_jumps = FollowFlow::new(&program, range(&program, 0x1008, 0x1008), &[RefType::UnconditionalJump]);
    // the jump is not followed back, so the fall-through path through 0x1006 and the
    // conditional jump from 0x1000 remain, but not the block at 0x1002
    let mut expected = range(&program, 0x1000, 0x1001);
    expected.add_range(&at(&program, 0x1006), &at(&program, 0x1009));
    assert_eq!(to_ret_no_jumps.flow_to_address_set(&DummyMonitor), expected);
}

#[test]
fn follow_flow_without_start_addresses_is_empty() {
    let program = program_with(toy(), 0x1000, &TOY_FLOWS, &[0x1000]);
    assert!(FollowFlow::new(&program, AddressSet::new(), &[]).flow_address_set(&DummyMonitor).is_empty());
}

#[test]
fn follow_flow_from_a_single_address_can_stay_in_one_space() {
    let program = program_with(toy(), 0x1000, &TOY_FLOWS, &[0x1000]);
    let flow = FollowFlow::for_address(&program, &at(&program, 0x1000), &[], true, true, true);
    assert_eq!(flow.flow_address_set(&DummyMonitor), range(&program, 0x1000, 0x1009));
}

/// ```text
/// 401000: push rbp
/// 401001: call 0x401010
/// 401006: nop
/// 401007: ret
/// 401010: ret
/// ```
const X86_CALL: [u8; 0x11] = [0x55, 0xe8, 0x0a, 0, 0, 0, 0x90, 0xc3, 0, 0, 0, 0, 0, 0, 0, 0, 0xc3];

#[test]
fn a_call_ends_a_simple_block_but_not_a_basic_one() {
    let Some(language) = x86() else { return };
    let program = program_with(language, 0x401000, &X86_CALL, &[0x401000]);
    let simple = SimpleBlockModel::new(&program);
    assert_eq!(
        block_spans(&simple, &program),
        vec![(0x401000, 0x401005), (0x401006, 0x401007), (0x401010, 0x401010)]
    );
    let caller = block_at(&simple, &program, 0x401000);
    assert_eq!(simple.flow_type(&caller), RefType::UnconditionalCall);
    assert_eq!(
        flows(&simple.destinations(&caller, &DummyMonitor).unwrap()),
        vec![(RefType::UnconditionalCall, 0x401000, 0x401010), (RefType::FallThrough, 0x401000, 0x401006)]
    );
    let callee = block_at(&simple, &program, 0x401010);
    assert_eq!(flows(&simple.sources(&callee, &DummyMonitor).unwrap()), vec![(RefType::UnconditionalCall, 0x401000, 0x401010)]);

    // the basic model treats a call as local flow that returns: one block to the return
    let basic = basic_block_model::new(&program);
    assert_eq!(basic.name(), "Basic Block");
    assert_eq!(block_spans(&basic, &program), vec![(0x401000, 0x401007), (0x401010, 0x401010)]);
    let block = block_at(&basic, &program, 0x401000);
    assert_eq!(basic.flow_type(&block), RefType::Terminator);
    // the call is still a flow out of the block (every flow reference in it is), but the block
    // runs on to the return rather than ending at the call
    assert_eq!(flows(&basic.destinations(&block, &DummyMonitor).unwrap()), vec![(RefType::UnconditionalCall, 0x401000, 0x401010)]);
}

#[test]
fn follow_flow_follows_calls_unless_told_not_to() {
    let Some(language) = x86() else { return };
    let program = program_with(language, 0x401000, &X86_CALL, &[0x401000]);
    let start = AddressSet::from_start_end(at(&program, 0x401000), at(&program, 0x401000));
    let with_calls = FollowFlow::new(&program, start.clone(), &[]).flow_address_set(&DummyMonitor);
    let mut expected = range(&program, 0x401000, 0x401007);
    expected.add_range(&at(&program, 0x401010), &at(&program, 0x401010));
    assert_eq!(with_calls, expected);
    // not following calls still falls through the call
    let no_calls = FollowFlow::new(&program, start.clone(), &[RefType::UnconditionalCall]).flow_address_set(&DummyMonitor);
    assert_eq!(no_calls, range(&program, 0x401000, 0x401007));
    // flowing to the callee: the call site and what falls into it
    let callee = AddressSet::from_start_end(at(&program, 0x401010), at(&program, 0x401010));
    assert_eq!(
        FollowFlow::new(&program, callee.clone(), &[]).flow_to_address_set(&DummyMonitor),
        {
            let mut s = range(&program, 0x401000, 0x401005);
            s.add_range(&at(&program, 0x401010), &at(&program, 0x401010));
            s
        }
    );
    assert_eq!(
        FollowFlow::new(&program, callee, &[RefType::UnconditionalCall]).flow_to_address_set(&DummyMonitor),
        range(&program, 0x401010, 0x401010)
    );
}

/// A counted loop and a computed jump.
/// ```text
/// 402000: xor eax,eax
/// 402002: inc eax          <- loop
/// 402004: cmp eax,5
/// 402007: jnz 0x402002
/// 402009: jmp rax
/// ```
const X86_LOOP: [u8; 0xb] = [0x31, 0xc0, 0xff, 0xc0, 0x83, 0xf8, 0x05, 0x75, 0xf9, 0xff, 0xe0];

#[test]
fn an_x86_loop_and_a_computed_jump() {
    let Some(language) = x86() else { return };
    let program = program_with(language, 0x402000, &X86_LOOP, &[0x402000]);
    let model = SimpleBlockModel::new(&program);
    assert_eq!(
        block_spans(&model, &program),
        vec![(0x402000, 0x402001), (0x402002, 0x402008), (0x402009, 0x40200a)]
    );
    let body = block_at(&model, &program, 0x402002);
    assert_eq!(model.flow_type(&body), RefType::ConditionalJump);
    assert_eq!(
        flows(&model.destinations(&body, &DummyMonitor).unwrap()),
        vec![(RefType::ConditionalJump, 0x402002, 0x402002), (RefType::FallThrough, 0x402002, 0x402009)]
    );
    let computed = block_at(&model, &program, 0x402009);
    assert_eq!(model.flow_type(&computed), RefType::ComputedJump);
    // nowhere known to go
    assert!(model.destinations(&computed, &DummyMonitor).unwrap().is_empty());
    // following the loop's flow from its head, the computed jump ends it
    let flow = FollowFlow::new(&program, range(&program, 0x402000, 0x402000), &[]).flow_address_set(&DummyMonitor);
    assert_eq!(flow, range(&program, 0x402000, 0x40200a));
}

#[test]
fn a_computed_jump_through_a_pointer_table_flows_to_the_pointed_code() {
    let Some(language) = x86() else { return };
    // 403000: jmp qword ptr [0x403010]   (ff 24 25 10 30 40 00)
    // 403007: ret
    // 403010: pointer to 0x403007
    let mut code = vec![0xff, 0x24, 0x25, 0x10, 0x30, 0x40, 0x00, 0xc3];
    code.resize(0x10, 0);
    code.extend_from_slice(&0x403007u64.to_le_bytes());
    let program = program_with(language, 0x403000, &code, &[0x403000, 0x403007]);
    let pointer = crate::program::model::data::pointer_data_type::PointerDataType::new_with(None::<Arc<dyn crate::program::model::data::data_type::DataType>>, 8, None).unwrap();
    program.create_data(&at(&program, 0x403010), Arc::new(pointer)).unwrap();
    // the jump reads the pointer: a data reference from the jump to the pointer cell
    program
        .get_reference_store()
        .write()
        .unwrap()
        .add_memory_reference(at(&program, 0x403000), at(&program, 0x403010), RefType::Indirection, SourceType::Analysis, 0)
        .unwrap();
    // the pointer cell references its target
    program
        .get_reference_store()
        .write()
        .unwrap()
        .add_memory_reference(at(&program, 0x403010), at(&program, 0x403007), RefType::Data, SourceType::Analysis, 0)
        .unwrap();
    let model = SimpleBlockModel::new(&program);
    let jump = block_at(&model, &program, 0x403000);
    assert_eq!(
        flows(&model.destinations(&jump, &DummyMonitor).unwrap()),
        vec![(RefType::ComputedJump, 0x403000, 0x403007)]
    );
    // and the flow reaches the ret through the pointer
    let flow = FollowFlow::new(&program, range(&program, 0x403000, 0x403000), &[]).flow_address_set(&DummyMonitor);
    assert!(flow.contains(&at(&program, 0x403007)));
    // not following pointers leaves it out
    let no_pointers = FollowFlow::new(&program, range(&program, 0x403000, 0x403000), &[RefType::Indirection]);
    assert!(!no_pointers.flow_address_set(&DummyMonitor).contains(&at(&program, 0x403007)));
}

/// Two subroutines, `a` at 0x1000 (calls `b`) and `b` at 0x1010:
/// ```text
/// 0x1000: mov r1, 0x2a    (a call reference to 0x1010 is added here)
/// 0x1002: ret
/// 0x1010: ret
/// ```
fn two_subroutines() -> ProgramDB {
    let mut code = vec![0x11, 0x2a, 0x31, 0x00];
    code.resize(0x10, 0);
    code.extend([0x31, 0x00]);
    let program = program_with(toy(), 0x1000, &code, &[0x1000, 0x1010]);
    program
        .get_reference_store()
        .write()
        .unwrap()
        .add_memory_reference(at(&program, 0x1000), at(&program, 0x1010), RefType::UnconditionalCall, SourceType::Analysis, -1)
        .unwrap();
    program
}

fn span(block: &CodeBlockImpl) -> (i64, i64) {
    (block.min_address().offset(), block.max_address().offset())
}

#[test]
fn a_subroutine_gathers_the_blocks_joined_by_jumps_and_fall_throughs() {
    use crate::program::model::block::MultEntModel;
    let program = program_with(toy(), 0x1000, &TOY_FLOWS, &[0x1000]);
    let model = MultEntModel::new(&program);
    assert_eq!((model.name(), model.allows_block_overlap(), model.externals_included()), ("Multiple Entry", false, false));
    // the branch, jump and join are one subroutine, whichever address finds it
    let sub = model.first_code_block_containing(&at(&program, 0x1005), &DummyMonitor).unwrap().unwrap();
    assert_eq!(span(&sub), (0x1000, 0x1009));
    assert_eq!(sub.start_addresses(), [at(&program, 0x1000)]);
    assert_eq!(model.code_blocks_containing(&at(&program, 0x1008), &DummyMonitor).unwrap(), vec![sub.clone()]);
    assert_eq!(model.code_block_at(&at(&program, 0x1000), &DummyMonitor).unwrap(), Some(sub.clone()));
    // an address that is not an entry point has no block *at* it
    assert_eq!(model.code_block_at(&at(&program, 0x1006), &DummyMonitor).unwrap(), None);
    // no instruction, no subroutine
    assert_eq!(model.first_code_block_containing(&at(&program, 0x1fff), &DummyMonitor).unwrap(), None);
    assert_eq!(model.code_blocks(&DummyMonitor).unwrap(), vec![sub.clone()]);
    // unlabelled: named for its address; the flow is the generic one
    assert_eq!(model.block_name(&sub), "SOURCE_SUBram:0x1000");
    assert_eq!(model.flow_type(&sub), RefType::Flow);
    assert_eq!(model.address_set(&sub), *sub.body());
    assert!(model.sources(&sub, &DummyMonitor).unwrap().is_empty());
    assert!(model.destinations(&sub, &DummyMonitor).unwrap().is_empty());
}

#[test]
fn a_call_separates_subroutines_and_makes_the_callee_an_entry() {
    use crate::program::model::block::MultEntModel;
    let program = two_subroutines();
    let model = MultEntModel::new(&program);
    let spans: Vec<_> = model.code_blocks(&DummyMonitor).unwrap().iter().map(span).collect();
    assert_eq!(spans, vec![(0x1000, 0x1003), (0x1010, 0x1011)]);

    let a = model.code_block_at(&at(&program, 0x1000), &DummyMonitor).unwrap().unwrap();
    let b = model.code_block_at(&at(&program, 0x1010), &DummyMonitor).unwrap().unwrap();
    // `a` has no sources: its first block is the entry; `b` is called
    assert_eq!(a.start_addresses(), [at(&program, 0x1000)]);
    assert_eq!(b.start_addresses(), [at(&program, 0x1010)]);
    assert_eq!(model.code_block_at(&at(&program, 0x1002), &DummyMonitor).unwrap(), None);

    let out = model.destinations(&a, &DummyMonitor).unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].flow_type, RefType::UnconditionalCall);
    assert_eq!((out[0].referent.clone(), out[0].reference.clone()), (at(&program, 0x1000), at(&program, 0x1010)));
    assert_eq!(out[0].source_block.as_ref(), Some(&a));
    assert_eq!(out[0].destination_block.as_ref(), Some(&b));
    assert_eq!(out[0].destination_address(), &at(&program, 0x1010));

    let into = model.sources(&b, &DummyMonitor).unwrap();
    assert_eq!(into.len(), 1);
    assert_eq!(into[0].flow_type, RefType::UnconditionalCall);
    assert_eq!(into[0].source_block.as_ref(), Some(&a));
    assert_eq!(into[0].source_address(), &at(&program, 0x1000));
    assert!(model.sources(&a, &DummyMonitor).unwrap().is_empty());
    assert!(model.destinations(&b, &DummyMonitor).unwrap().is_empty());

    // overlapping a set returns each subroutine once, in address order
    let set = range(&program, 0x1001, 0x1010);
    let spans: Vec<_> = model.code_blocks_overlapping(&set, &DummyMonitor).unwrap().iter().map(span).collect();
    assert_eq!(spans, vec![(0x1000, 0x1003), (0x1010, 0x1011)]);
    let only_b = range(&program, 0x1008, 0x1010);
    let spans: Vec<_> = model.code_blocks_overlapping(&only_b, &DummyMonitor).unwrap().iter().map(span).collect();
    assert_eq!(spans, vec![(0x1010, 0x1011)]);
    assert!(model.code_blocks_overlapping(&range(&program, 0x1004, 0x100f), &DummyMonitor).unwrap().is_empty());
}

#[test]
fn a_subroutine_called_in_its_middle_has_several_entry_points() {
    use crate::program::model::block::MultEntModel;
    let program = two_subroutines();
    // `b` also calls into the middle of `a`
    program
        .get_reference_store()
        .write()
        .unwrap()
        .add_memory_reference(at(&program, 0x1010), at(&program, 0x1002), RefType::UnconditionalCall, SourceType::Analysis, -1)
        .unwrap();
    let model = MultEntModel::new(&program);
    let a = model.first_code_block_containing(&at(&program, 0x1003), &DummyMonitor).unwrap().unwrap();
    assert_eq!(span(&a), (0x1000, 0x1003));
    assert_eq!(a.start_addresses(), [at(&program, 0x1000), at(&program, 0x1002)]);
    // each entry point finds the same subroutine
    assert_eq!(model.code_block_at(&at(&program, 0x1002), &DummyMonitor).unwrap(), Some(a.clone()));
    assert_eq!(model.code_block_at(&at(&program, 0x1000), &DummyMonitor).unwrap(), Some(a.clone()));
    // the only flow into it from outside is the call from the other subroutine
    let mut into: Vec<_> = model.sources(&a, &DummyMonitor).unwrap().iter().map(|r| r.referent.offset()).collect();
    into.sort();
    assert_eq!(into, vec![0x1010]);
}
