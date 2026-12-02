//! `DecompilerSwitchAnalysisCmd` over hand-assembled x86-64 functions with a jump table (see
//! [`switch_program`]): the decompile is real, so a test that cannot find the Ghidra
//! distribution says so and returns.

use super::*;
use crate::app::decompiler::decomp_interface::DecompInterface;
use crate::app::decompiler::decompile_results::DecompileStatus;
use crate::app::plugin::core::analysis::switch_analysis_decompile_configurer::SwitchAnalysisDecompileConfigurer;
use crate::app::plugin::core::analysis::test_support::{at, create_function, switch_program, CancelledMonitor, SwitchTable};
use crate::program::model::symbol::Symbol;
use crate::util::task::DummyMonitor;

fn decompile(program: &ProgramDB, entry: i64) -> DecompileResults {
    let mut decompiler = DecompInterface::new();
    SwitchAnalysisDecompileConfigurer::new().configure(&mut decompiler);
    assert!(decompiler.open_program(program));
    decompiler.decompile_function_at(&at(program, entry), 60, &DummyMonitor)
}

fn offsets(addresses: impl IntoIterator<Item = Address>) -> Vec<i64> {
    addresses.into_iter().map(|a| a.offset()).collect()
}

fn reference_targets(program: &ProgramDB, from: i64) -> Vec<(i64, RefType)> {
    program
        .references_from(&at(program, from))
        .iter()
        .map(|r| (r.to_address().offset(), r.reference_type()))
        .collect()
}

/// `(name, address, parent id)` of every stored symbol, namespaces excluded.
fn labels(program: &ProgramDB) -> Vec<(String, i64, i64)> {
    let symbols = program.get_symbol_table();
    let symbols = symbols.read().unwrap();
    let mut all = symbols.get_all_symbols(false);
    let mut out = Vec::new();
    while let Some(symbol) = all.next_symbol() {
        if symbol.get_address().is_memory_address() {
            out.push((symbol.get_name().to_string(), symbol.get_address().offset(), symbol.get_parent_id()));
        }
    }
    out
}

fn namespace_id(program: &ProgramDB, name: &str) -> Option<i64> {
    let symbols = program.get_symbol_table();
    let symbols = symbols.read().unwrap();
    let mut all = symbols.get_all_symbols(false);
    while let Some(symbol) = all.next_symbol() {
        if symbol.get_name() == name && !symbol.get_address().is_memory_address() {
            return Some(symbol.get_id());
        }
    }
    None
}

fn body(program: &ProgramDB) -> Vec<(i64, i64)> {
    let functions = program.get_function_store();
    let functions = functions.read().unwrap();
    let body = functions.function_at(&at(program, 0x1000)).unwrap().body().clone();
    let mut ranges = body.address_ranges();
    let mut out = Vec::new();
    while let Some(range) = ranges.next() {
        out.push((range.min_address().offset(), range.max_address().offset()));
    }
    out
}

fn has_instruction(program: &ProgramDB, offset: i64) -> bool {
    ProgramHandles::of(program).lock().instruction_at(&at(program, offset)).is_some()
}

const CASES: [i64; 4] = [0x1010, 0x1018, 0x1020, 0x1028];

#[test]
fn the_decompile_finds_the_table_with_the_default_case_last_and_unlabeled() {
    let Some(db) = switch_program("the_decompile_finds_the_table_with_the_default_case_last_and_unlabeled", SwitchTable::Pointers)
    else {
        return;
    };
    create_function(&db, 0x1000);
    let results = decompile(&db, 0x1000);
    assert!(results.decompile_completed());
    let tables = &results.high_function().unwrap().jump_tables;
    assert_eq!(tables.len(), 1);
    assert_eq!(tables[0].get_switch_address(), Some(&at(&db, 0x1007)));
    assert_eq!(offsets(tables[0].get_cases()), [0x1010, 0x1018, 0x1020, 0x1028, 0x1040]);
    // four case values: the fifth case, the default, has none
    assert_eq!(tables[0].get_label_values(), [0, 1, 2, 3]);
    assert!(is_default_case(&tables[0].get_label_values(), 4));
    assert!(!is_default_case(&tables[0].get_label_values(), 3));
}

#[test]
fn a_table_of_pointers_is_labeled_given_references_data_and_its_cases_are_disassembled() {
    let Some(db) = switch_program("a_table_of_pointers_is_labeled_given_references_data_and_its_cases_are_disassembled", SwitchTable::Pointers)
    else {
        return;
    };
    create_function(&db, 0x1000);
    for case in CASES {
        assert!(!has_instruction(&db, case));
    }
    assert!(reference_targets(&db, 0x1007).is_empty());

    let mut cmd = DecompilerSwitchAnalysisCmd::new(decompile(&db, 0x1000));
    assert!(cmd.apply(&db, &DummyMonitor));
    assert_eq!(BackgroundCommand::<dyn Program>::get_status_msg(&cmd), None);

    // the switching instruction references each case but the default
    assert_eq!(
        reference_targets(&db, 0x1007),
        CASES.iter().map(|c| (*c, RefType::ComputedJump)).collect::<Vec<_>>()
    );
    assert!(db.references_from(&at(&db, 0x1007)).iter().all(|r| r.operand_index() == RefType::MNEMONIC));

    // the cases (and the default, which the body reaches through the guard) are code
    for case in CASES {
        assert!(has_instruction(&db, case), "no code at {case:x}");
    }

    // the namespace of the switch, and the labels in it
    let space = namespace_id(&db, "switchD_00001007").expect("the switch namespace");
    let labels = labels(&db);
    for (name, offset) in [
        ("switchD", 0x1007),
        ("caseD_0", 0x1010),
        ("caseD_1", 0x1018),
        ("caseD_2", 0x1020),
        ("caseD_3", 0x1028),
        ("default", 0x1040),
        ("switchdataD_00002000", 0x2000),
    ] {
        assert!(labels.contains(&(name.to_string(), offset, space)), "{name} at {offset:x} in {space}: {labels:x?}");
    }

    // the table is four pointers, which carry their own references to the cases
    let units: Vec<(i64, usize, String)> = db
        .data_summaries(&at(&db, 0x2000), &at(&db, 0x201f))
        .into_iter()
        .map(|u| (u.address.offset(), u.length, u.mnemonic))
        .collect();
    assert_eq!(
        units,
        [(0x2000, 8, "addr".to_string()), (0x2008, 8, "addr".to_string()), (0x2010, 8, "addr".to_string()), (0x2018, 8, "addr".to_string())]
    );
    assert_eq!(reference_targets(&db, 0x2008), [(0x1018, RefType::Data)]);

    // the body of the function has the cases
    assert_eq!(body(&db), [(0x1000, 0x100d), (0x1010, 0x1015), (0x1018, 0x101d), (0x1020, 0x1025), (0x1028, 0x102d), (0x1040, 0x1045)]);
}

#[test]
fn a_table_of_four_byte_entries_is_uint_data_with_references_to_the_cases() {
    let Some(db) = switch_program("a_table_of_four_byte_entries_is_uint_data_with_references_to_the_cases", SwitchTable::Dwords)
    else {
        return;
    };
    create_function(&db, 0x1000);
    let mut cmd = DecompilerSwitchAnalysisCmd::new(decompile(&db, 0x1000));
    assert!(cmd.apply(&db, &DummyMonitor));

    assert_eq!(
        reference_targets(&db, 0x100e),
        CASES.iter().map(|c| (*c, RefType::ComputedJump)).collect::<Vec<_>>()
    );
    let units: Vec<(i64, usize, String)> = db
        .data_summaries(&at(&db, 0x2000), &at(&db, 0x200f))
        .into_iter()
        .map(|u| (u.address.offset(), u.length, u.mnemonic))
        .collect();
    assert_eq!(
        units,
        [(0x2000, 4, "uint".to_string()), (0x2004, 4, "uint".to_string()), (0x2008, 4, "uint".to_string()), (0x200c, 4, "uint".to_string())]
    );
    // the entries are not pointers, so the command lays the references down itself
    for (slot, case) in [0x2000, 0x2004, 0x2008, 0x200c].into_iter().zip(CASES) {
        assert_eq!(reference_targets(&db, slot), [(case, RefType::Data)], "{slot:x}");
        assert_eq!(db.references_from(&at(&db, slot))[0].operand_index(), 0);
    }
    assert!(labels(&db).iter().any(|(name, offset, _)| name == "switchdataD_00002000" && *offset == 0x2000));
}

#[test]
fn applying_a_recovered_switch_again_changes_nothing() {
    let Some(db) = switch_program("applying_a_recovered_switch_again_changes_nothing", SwitchTable::Pointers) else { return };
    create_function(&db, 0x1000);
    assert!(DecompilerSwitchAnalysisCmd::new(decompile(&db, 0x1000)).apply(&db, &DummyMonitor));
    let (refs, labels_before, body_before) = (reference_targets(&db, 0x1007), labels(&db), body(&db));

    let results = decompile(&db, 0x1000);
    let table = results.high_function().unwrap().jump_tables[0].clone();
    let instr = ProgramHandles::of(&db).lock().instruction_at(&at(&db, 0x1007)).unwrap();
    let function = function_containing(&db, &at(&db, 0x1007));
    assert!(DecompilerSwitchAnalysisCmd::new(results.clone())
        .has_all_references(&db, &DummyMonitor, &table, &instr, function.as_ref())
        .unwrap());

    assert!(DecompilerSwitchAnalysisCmd::new(results).apply(&db, &DummyMonitor));
    assert_eq!(reference_targets(&db, 0x1007), refs);
    assert_eq!(labels(&db), labels_before);
    assert_eq!(body(&db), body_before);
}

#[test]
fn a_reference_to_the_default_case_means_the_references_are_not_all_there() {
    let Some(db) = switch_program("a_reference_to_the_default_case_means_the_references_are_not_all_there", SwitchTable::Pointers)
    else {
        return;
    };
    create_function(&db, 0x1000);
    let results = decompile(&db, 0x1000);
    let table = results.high_function().unwrap().jump_tables[0].clone();
    // every case but the default is referenced, and so is the default
    {
        let references = db.get_reference_store();
        let mut references = references.write().unwrap();
        for case in [0x1010, 0x1018, 0x1020, 0x1028, 0x1040] {
            references.add_memory_reference(at(&db, 0x1007), at(&db, case), RefType::ComputedJump, SourceType::Analysis, RefType::MNEMONIC).unwrap();
        }
    }
    let instr = ProgramHandles::of(&db).lock().instruction_at(&at(&db, 0x1007)).unwrap();
    // the body does not have the cases yet: that alone says the references are not all there
    let function = function_containing(&db, &at(&db, 0x1007));
    let cmd = DecompilerSwitchAnalysisCmd::new(results.clone());
    assert!(!cmd.has_all_references(&db, &DummyMonitor, &table, &instr, function.as_ref()).unwrap());
    // without a function to own them, the default's reference is what is wrong
    assert!(!cmd.has_all_references(&db, &DummyMonitor, &table, &instr, None).unwrap());

    // applying the table replaces the references: the default is not among them
    assert!(DecompilerSwitchAnalysisCmd::new(results).apply(&db, &DummyMonitor));
    assert_eq!(
        reference_targets(&db, 0x1007),
        CASES.iter().map(|c| (*c, RefType::ComputedJump)).collect::<Vec<_>>()
    );
}

#[test]
fn a_missing_case_reference_means_the_references_are_not_all_there() {
    let Some(db) = switch_program("a_missing_case_reference_means_the_references_are_not_all_there", SwitchTable::Pointers) else {
        return;
    };
    create_function(&db, 0x1000);
    let results = decompile(&db, 0x1000);
    let table = results.high_function().unwrap().jump_tables[0].clone();
    let instr = ProgramHandles::of(&db).lock().instruction_at(&at(&db, 0x1007)).unwrap();
    let cmd = DecompilerSwitchAnalysisCmd::new(results);
    assert!(!cmd.has_all_references(&db, &DummyMonitor, &table, &instr, None).unwrap());
    {
        let references = db.get_reference_store();
        let mut references = references.write().unwrap();
        for case in CASES {
            references.add_memory_reference(at(&db, 0x1007), at(&db, case), RefType::ComputedJump, SourceType::Analysis, RefType::MNEMONIC).unwrap();
        }
    }
    // with every case but the default referenced, and no function that could miss them
    assert!(cmd.has_all_references(&db, &DummyMonitor, &table, &instr, None).unwrap());
    // but the function does miss them in its body
    let function = function_containing(&db, &at(&db, 0x1007));
    assert!(!cmd.has_all_references(&db, &DummyMonitor, &table, &instr, function.as_ref()).unwrap());
    // and a cancelled monitor stops the check
    assert!(cmd.has_all_references(&db, &CancelledMonitor, &table, &instr, None).is_err());
}

#[test]
fn an_analysis_label_of_the_address_table_analyzer_on_a_case_is_replaced() {
    let Some(db) = switch_program("an_analysis_label_of_the_address_table_analyzer_on_a_case_is_replaced", SwitchTable::Pointers)
    else {
        return;
    };
    create_function(&db, 0x1000);
    {
        let symbols = db.get_symbol_table();
        let mut symbols = symbols.write().unwrap();
        symbols.create_label(&at(&db, 0x1010), "AddrTable_1010", SourceType::Analysis).unwrap();
        symbols.create_label(&at(&db, 0x1018), "Addr_not_analysis", SourceType::UserDefined).unwrap();
    }
    assert!(DecompilerSwitchAnalysisCmd::new(decompile(&db, 0x1000)).apply(&db, &DummyMonitor));
    let names: Vec<String> = labels(&db).into_iter().filter(|(_, offset, _)| *offset == 0x1010).map(|l| l.0).collect();
    assert_eq!(names, ["caseD_0"]);
    // a user's label is kept
    let names: Vec<String> = labels(&db).into_iter().filter(|(_, offset, _)| *offset == 0x1018).map(|l| l.0).collect();
    assert_eq!(names, ["Addr_not_analysis", "caseD_1"]);
}

#[test]
fn a_switch_of_an_undefined_function_is_applied_and_makes_no_function() {
    let Some(db) = switch_program("a_switch_of_an_undefined_function_is_applied_and_makes_no_function", SwitchTable::Pointers) else {
        return;
    };
    let results = decompile(&db, 0x1000);
    assert!(results.is_undefined_function());
    assert!(DecompilerSwitchAnalysisCmd::new(results).apply(&db, &DummyMonitor));
    assert_eq!(
        reference_targets(&db, 0x1007),
        CASES.iter().map(|c| (*c, RefType::ComputedJump)).collect::<Vec<_>>()
    );
    for case in CASES {
        assert!(has_instruction(&db, case));
    }
    assert!(db.get_function_store().read().unwrap().function_at(&at(&db, 0x1000)).is_none());
}

#[test]
fn a_switch_owned_by_a_defined_function_is_skipped_for_an_undefined_one() {
    let Some(db) = switch_program("a_switch_owned_by_a_defined_function_is_skipped_for_an_undefined_one", SwitchTable::Pointers)
    else {
        return;
    };
    let results = decompile(&db, 0x1000);
    let high = results.high_function().unwrap().clone();
    // the switch lies in a defined function by the time the results are applied
    create_function(&db, 0x1000);
    let stale = DecompileResults::completed(at(&db, 0x1000), "UndefinedFunction_00001000".to_string(), true, high.clone(), None);
    assert!(DecompilerSwitchAnalysisCmd::new(stale).apply(&db, &DummyMonitor));
    assert!(reference_targets(&db, 0x1007).is_empty());

    // and by another defined function
    let other = DecompileResults::completed(at(&db, 0x1040), "other".to_string(), false, high, None);
    assert!(DecompilerSwitchAnalysisCmd::new(other).apply(&db, &DummyMonitor));
    assert!(reference_targets(&db, 0x1007).is_empty());
}

#[test]
fn results_that_did_not_complete_change_nothing_and_a_cancelled_monitor_stops_the_command() {
    let Some(db) = switch_program(
        "results_that_did_not_complete_change_nothing_and_a_cancelled_monitor_stops_the_command",
        SwitchTable::Pointers,
    ) else {
        return;
    };
    create_function(&db, 0x1000);
    let failed = DecompileResults::failed(
        DecompileStatus::TimedOut,
        Some(at(&db, 0x1000)),
        "FUN_00001000".to_string(),
        false,
        "timed out".to_string(),
    );
    assert!(DecompilerSwitchAnalysisCmd::new(failed).apply(&db, &DummyMonitor));
    assert!(reference_targets(&db, 0x1007).is_empty());

    let mut cmd = DecompilerSwitchAnalysisCmd::new(decompile(&db, 0x1000));
    assert!(!cmd.apply(&db, &CancelledMonitor));
    assert!(reference_targets(&db, 0x1007).is_empty());
}

#[test]
fn the_command_applies_through_a_program_trait_object() {
    let Some(mut db) = switch_program("the_command_applies_through_a_program_trait_object", SwitchTable::Pointers) else { return };
    create_function(&db, 0x1000);
    let mut cmd = DecompilerSwitchAnalysisCmd::new(decompile(&db, 0x1000));
    assert!(BackgroundCommand::<dyn Program>::apply_to(&mut cmd, &mut db, &DummyMonitor));
    assert_eq!(reference_targets(&db, 0x1007).len(), 4);
}

#[test]
fn the_default_case_is_the_first_without_a_value_or_the_magic_value() {
    assert!(is_default_case(&[0, 1, 2], 3));
    assert!(!is_default_case(&[0, 1, 2], 2));
    assert!(!is_default_case(&[0, 1, 2], 4), "only the first case without a value is the default");
    assert!(is_default_case(&[0, DEFAULT_CASE_VALUE, 2], 1));
    assert!(!is_default_case(&[0, DEFAULT_CASE_VALUE, 2], 2));
    assert!(is_default_case(&[], 0));
    assert_eq!(DEFAULT_CASE_VALUE as u32, 0xbad1abe1);
}

#[test]
fn a_pointer_table_needs_every_entry_to_be_a_case() {
    let Some(db) = switch_program("a_pointer_table_needs_every_entry_to_be_a_case", SwitchTable::Dwords) else { return };
    let cmd = DecompilerSwitchAnalysisCmd::new(DecompileResults::failed(
        DecompileStatus::Failed,
        None,
        String::new(),
        false,
        String::new(),
    ));
    let cases: Vec<Address> = [0x1010, 0x1018, 0x1020, 0x1028, 0x1040].iter().map(|c| at(&db, *c)).collect();
    // four 4-byte entries at 0x2000 that are the cases
    let table = LoadTable::new(at(&db, 0x2000), 4, 4);
    let pointers = cmd.get_pointer_table(&db, &table, &cases).unwrap().expect("a pointer table");
    assert_eq!(offsets(pointers), CASES);
    // a fifth entry is past the end of the block holding the table
    let longer = LoadTable::new(at(&db, 0x2000), 4, 5);
    assert!(cmd.get_pointer_table(&db, &longer, &cases).is_err(), "the table block ends at 0x2010");
    // entries that are not cases make no pointer table
    let shifted = LoadTable::new(at(&db, 0x2002), 4, 2);
    assert!(cmd.get_pointer_table(&db, &shifted, &cases).unwrap().is_none());
    // entries wider than a long are not pointers
    assert!(cmd.get_pointer_table(&db, &LoadTable::new(at(&db, 0x2000), 16, 1), &cases).unwrap().is_none());
    // eight-byte entries over the same bytes read as pairs of entries, which are not cases
    assert!(cmd.get_pointer_table(&db, &LoadTable::new(at(&db, 0x2000), 8, 2), &cases).unwrap().is_none());
}
