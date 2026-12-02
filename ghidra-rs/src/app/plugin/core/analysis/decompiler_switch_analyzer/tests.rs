//! `DecompilerSwitchAnalyzer` over hand-assembled x86-64 functions with a jump table (see
//! [`switch_program`]): the decompiles are real, so a test that cannot find the Ghidra
//! distribution says so and returns.

use super::*;
use crate::app::plugin::core::analysis::test_support::{
    all_memory, at, create_function, switch_program, SwitchTable,
};
use crate::program::model::pcode::SequenceNumber;
use crate::program::model::symbol::Reference;
use crate::util::task::DummyMonitor;

fn run(analyzer: &mut DecompilerSwitchAnalyzer, program: &mut ProgramDB) -> bool {
    let set = all_memory(program);
    AbstractAnalyzer::added(analyzer, program, &set, &DummyMonitor, &mut MessageLog::new()).unwrap()
}

#[test]
fn the_analyzer_is_an_enabled_code_analysis_instruction_analyzer_for_one_time_use() {
    let analyzer = DecompilerSwitchAnalyzer::new();
    assert_eq!(analyzer.base().get_name(), "Decompiler Switch Analysis");
    assert_eq!(analyzer.base().get_description(), "Creates switch statements for dynamic instructions using Decompiler.");
    assert_eq!(analyzer.base().get_analysis_type(), AnalyzerType::InstructionAnalyzer);
    assert_eq!(*analyzer.base().get_priority(), AnalysisPriority::code_analysis());
    assert!(analyzer.base().default_enablement());
    assert!(analyzer.base().supports_one_time_analysis());
    assert_eq!(analyzer.decompiler_timeout_seconds_option, 60);
}

#[test]
fn the_analyzer_can_analyze_a_program_whose_language_has_pcode() {
    let Some(db) = switch_program("the_analyzer_can_analyze_a_program_whose_language_has_pcode", SwitchTable::Pointers) else {
        return;
    };
    let analyzer = DecompilerSwitchAnalyzer::new();
    assert!(AbstractAnalyzer::can_analyze(&analyzer, &db));
    assert!(AbstractAnalyzer::get_default_enablement(&analyzer, &db));
}

#[test]
fn only_computed_jumps_are_locations() {
    for (table, jump) in [(SwitchTable::Pointers, 0x1007), (SwitchTable::Dwords, 0x100e)] {
        let Some(db) = switch_program("only_computed_jumps_are_locations", table) else { return };
        let mut analyzer = DecompilerSwitchAnalyzer::new();
        let locations = analyzer.find_locations(&db, &all_memory(&db), &DummyMonitor).unwrap();
        // the `ja` and the `ret`s are not computed jumps
        assert_eq!(locations, [at(&db, jump)], "{table:?}");
    }
}

#[test]
fn locations_are_found_only_in_the_set() {
    let Some(db) = switch_program("locations_are_found_only_in_the_set", SwitchTable::Pointers) else { return };
    let mut analyzer = DecompilerSwitchAnalyzer::new();
    let before = AddressSet::from_start_end(at(&db, 0x1000), at(&db, 0x1006));
    assert!(analyzer.find_locations(&db, &before, &DummyMonitor).unwrap().is_empty());
}

fn varnode(program: &ProgramDB, offset: i64, size: i32) -> Varnode {
    Varnode::new(at(program, offset), size)
}

fn op(program: &ProgramDB, opcode: OpCode, inputs: Vec<Varnode>, output: Option<Varnode>) -> PcodeOp {
    PcodeOp::new(opcode, SequenceNumber::new(at(program, 0x1000), 0), inputs, output)
}

#[test]
fn a_branch_to_the_output_of_a_callother_without_injection_is_unrecoverable() {
    let Some(db) = switch_program("a_branch_to_the_output_of_a_callother_without_injection_is_unrecoverable", SwitchTable::Pointers)
    else {
        return;
    };
    let mut analyzer = DecompilerSwitchAnalyzer::new();
    // an index that no callotherfixup of the language names
    let index = (0..4096).find(|i| !analyzer.find_pcode_injection(&db, *i)).expect("some op has no injection");
    let unknown = varnode(&db, 0x40, 8);
    let derived = varnode(&db, 0x48, 8);
    let callother = op(&db, OpCode::CallOther, vec![varnode(&db, index, 4)], Some(unknown.clone()));
    // the output of the callother is carried through other ops to the branch
    let copy = op(&db, OpCode::Copy, vec![unknown.clone()], Some(derived.clone()));
    let branch = op(&db, OpCode::BranchInd, vec![derived.clone()], None);

    assert!(analyzer.has_unrecoverable_call_other(&db, &[callother.clone(), copy.clone(), branch.clone()]));
    // a branch to something else is recoverable
    let other = op(&db, OpCode::BranchInd, vec![varnode(&db, 0x50, 8)], None);
    assert!(!analyzer.has_unrecoverable_call_other(&db, &[callother.clone(), copy.clone(), other]));
    // without the callother nothing blocks the branch
    assert!(!analyzer.has_unrecoverable_call_other(&db, &[copy, branch]));
    // the lookup is cached
    assert_eq!(analyzer.inject_payload_cache.get(&index), Some(&false));
}

#[test]
fn a_callother_with_an_injection_does_not_block_the_branch() {
    let Some(db) = switch_program("a_callother_with_an_injection_does_not_block_the_branch", SwitchTable::Pointers) else {
        return;
    };
    let mut analyzer = DecompilerSwitchAnalyzer::new();
    let Some(index) = (0..4096).find(|i| analyzer.find_pcode_injection(&db, *i)) else {
        // the language injects no callother: nothing to check
        return;
    };
    let unknown = varnode(&db, 0x40, 8);
    let callother = op(&db, OpCode::CallOther, vec![varnode(&db, index, 4)], Some(unknown.clone()));
    let branch = op(&db, OpCode::BranchInd, vec![unknown], None);
    assert!(!analyzer.has_unrecoverable_call_other(&db, &[callother, branch]));
}

#[test]
fn the_analysis_recovers_the_switch_of_a_defined_function() {
    for table in [SwitchTable::Pointers, SwitchTable::Dwords] {
        let Some(mut db) = switch_program("the_analysis_recovers_the_switch_of_a_defined_function", table) else { return };
        create_function(&db, 0x1000);
        let jump = at(&db, if table == SwitchTable::Pointers { 0x1007 } else { 0x100e });
        let cases: Vec<Address> = [0x1010, 0x1018, 0x1020, 0x1028].iter().map(|c| at(&db, *c)).collect();
        // before: the cases are not code, not in the body, and the jump has no references
        assert!(db.references_from(&jump).is_empty());
        for case in &cases {
            assert!(!db.get_function_store().read().unwrap().function_at(&at(&db, 0x1000)).unwrap().body().contains(case));
        }

        assert!(run(&mut DecompilerSwitchAnalyzer::new(), &mut db));

        let targets: Vec<Address> = db.references_from(&jump).iter().map(|r| r.to_address()).collect();
        for case in &cases {
            assert!(targets.contains(case), "{table:?}: no reference to {case}: {targets:?}");
        }
        assert!(db.references_from(&jump).iter().all(|r| r.reference_type() == RefType::ComputedJump));
        let body = db.get_function_store().read().unwrap().function_at(&at(&db, 0x1000)).unwrap().body().clone();
        for case in &cases {
            assert!(body.contains(case), "{table:?}: {case} is not in the body");
        }
    }
}

#[test]
fn the_analysis_finds_the_function_of_code_that_is_in_none() {
    let Some(mut db) = switch_program("the_analysis_finds_the_function_of_code_that_is_in_none", SwitchTable::Pointers) else {
        return;
    };
    let jump = at(&db, 0x1007);
    assert!(run(&mut DecompilerSwitchAnalyzer::new(), &mut db));
    // the undefined function's switch is applied: its cases are code reached by the jump
    let targets: Vec<Address> = db.references_from(&jump).iter().map(|r| r.to_address()).collect();
    assert_eq!(targets.len(), 4, "{targets:?}");
    assert!(db.get_function_store().read().unwrap().function_at(&at(&db, 0x1000)).is_none(), "no function is created");
    let handles = ProgramHandles::of(&db);
    for case in [0x1010, 0x1018, 0x1020, 0x1028] {
        assert!(handles.lock().instruction_at(&at(&db, case)).is_some(), "no code at {case:x}");
    }
}

#[test]
fn a_switch_that_is_recovered_is_left_alone_the_second_time() {
    let Some(mut db) = switch_program("a_switch_that_is_recovered_is_left_alone_the_second_time", SwitchTable::Pointers) else {
        return;
    };
    create_function(&db, 0x1000);
    let mut analyzer = DecompilerSwitchAnalyzer::new();
    assert!(run(&mut analyzer, &mut db));
    let jump = at(&db, 0x1007);
    let refs = db.references_from(&jump);
    let mut locations = analyzer.find_locations(&db, &all_memory(&db), &DummyMonitor).unwrap();
    assert_eq!(locations, [jump.clone()]);
    // the location has computed flow references now: it is not a function to decompile
    let found = find_function_for_location(&db, &locations.remove(0), &DummyMonitor).unwrap();
    assert!(found.is_none());
    assert!(run(&mut analyzer, &mut db));
    assert_eq!(db.references_from(&jump), refs);
}

#[test]
fn a_thunk_that_does_not_return_restarts_the_analysis_later() {
    use crate::program::model::symbol::SourceType;
    let Some(mut db) = switch_program("a_thunk_that_does_not_return_restarts_the_analysis_later", SwitchTable::Pointers) else {
        return;
    };
    // the function that holds the switch is a thunk of a function that does not return
    let target = at(&db, 0x1040);
    let target_id = db
        .create_function("", &target, &AddressSet::from_start_end(at(&db, 0x1040), at(&db, 0x1045)), SourceType::Default)
        .unwrap();
    let body = AddressSet::from_start_end(at(&db, 0x1000), at(&db, 0x100d));
    db.create_thunk_function("", &at(&db, 0x1000), &body, target_id, SourceType::Default).unwrap();
    assert!(db.get_function_store().write().unwrap().set_no_return(target_id, true));

    let jump = at(&db, 0x1007);
    assert!(run(&mut DecompilerSwitchAnalyzer::new(), &mut db));
    // nothing was decompiled: the switch is untouched and the analysis is requested for later
    assert!(db.references_from(&jump).is_empty());
    let requests = db.take_deferred_analyses();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].name, "Decompiler Switch Analysis - One Time");
    assert_eq!(requests[0].priority, AnalysisPriority::code_analysis().priority());
    // the thunk itself is dropped: the set is the bodies of the other functions found, of which
    // there are none here
    assert!(requests[0].set.is_empty());
    // the request runs the analysis (over the thunk: it asks again, with the same priority)
    assert!((requests[0].run)(&db, &body, &DummyMonitor));
    assert_eq!(db.take_deferred_analyses().len(), 1);
}

#[test]
fn the_restart_covers_the_bodies_of_the_defined_and_undefined_functions_found() {
    let Some(db) = switch_program("the_restart_covers_the_bodies_of_the_defined_and_undefined_functions_found", SwitchTable::Pointers)
    else {
        return;
    };
    let defined = Candidate { entry: at(&db, 0x1000), body: AddressSet::from_start_end(at(&db, 0x1000), at(&db, 0x100d)) };
    let undefined = Candidate { entry: at(&db, 0x1040), body: AddressSet::from_address(at(&db, 0x1040)) };
    let mut analyzer = DecompilerSwitchAnalyzer::new();
    analyzer.decompiler_timeout_seconds_option = 7;
    analyzer.restart_remaining_later(&db, &[defined.clone()], &[undefined.clone()]);
    let requests = db.take_deferred_analyses();
    assert_eq!(requests.len(), 1);
    let mut expected = defined.body.clone();
    expected.add_set(&undefined.body);
    assert_eq!(requests[0].set, expected);
}

#[test]
fn a_thunk_that_returns_is_not_decompiled_and_does_not_restart_the_analysis() {
    use crate::program::model::symbol::SourceType;
    let Some(mut db) = switch_program("a_thunk_that_returns_is_not_decompiled_and_does_not_restart_the_analysis", SwitchTable::Pointers)
    else {
        return;
    };
    let target = at(&db, 0x1040);
    let target_id = db
        .create_function("", &target, &AddressSet::from_start_end(at(&db, 0x1040), at(&db, 0x1045)), SourceType::Default)
        .unwrap();
    let body = AddressSet::from_start_end(at(&db, 0x1000), at(&db, 0x100d));
    db.create_thunk_function("", &at(&db, 0x1000), &body, target_id, SourceType::Default).unwrap();

    assert!(run(&mut DecompilerSwitchAnalyzer::new(), &mut db));
    assert!(db.references_from(&at(&db, 0x1007)).is_empty());
    assert!(db.take_deferred_analyses().is_empty());
}

#[test]
fn a_cancelled_monitor_cancels_the_analysis() {
    use crate::app::plugin::core::analysis::test_support::CancelledMonitor;
    let Some(mut db) = switch_program("a_cancelled_monitor_cancels_the_analysis", SwitchTable::Pointers) else { return };
    create_function(&db, 0x1000);
    let set = all_memory(&db);
    let result = AbstractAnalyzer::added(
        &mut DecompilerSwitchAnalyzer::new(),
        &mut db,
        &set,
        &CancelledMonitor,
        &mut MessageLog::new(),
    );
    assert!(result.is_err());
    assert!(db.references_from(&at(&db, 0x1007)).is_empty());
}
