//! Jump-table recovery during flow (D24a, D24b): a hand-written x86-64 switch followed end to end, and
//! the switch data tests of `orig_src/.../datatests` followed with the real `jumptable` root of the
//! standard action database (`actions::standard_database`).

use std::sync::Arc;

use crate::decompiler::core::action::ActionDatabase;
use crate::decompiler::core::actions::{run_root, standard_database};
use crate::decompiler::core::address::Address;
use crate::decompiler::core::arch::{Architecture, XmlTestProgram};
use crate::decompiler::core::database::{Database, Scope};
use crate::decompiler::core::error::CoreResult;
use crate::decompiler::core::fspec::tests::factory_with_data_organization;
use crate::decompiler::core::fspec::ProtoEnvMut;
use crate::decompiler::core::funcdata::Funcdata;
use crate::decompiler::core::testing::FunctionTestCollection;
use crate::decompiler::opcodes::op_code::OpCode;

use super::tests::{datatests_dir, describe, entry_points, funcid, xml_program};
use super::{FlowOptions, NoFunctions};
use crate::app::plugin::processors::sleigh::sleigh_language_provider::{
    require_ghidra_distribution, SleighLanguageProvider,
};
use crate::program::model::pcode::packed::PackedDecode;
use crate::program::util::default_language_service::DefaultLanguageService;

// ------------------------------------------------------------------------------------------
// The jumptable root
// ------------------------------------------------------------------------------------------

/// An action database with every ported action registered, whose `jumptable` root is current.
fn jumptable_db(arch: &Architecture<'_>) -> ActionDatabase {
    let mut db = standard_database(arch, Arc::new(NoFunctions), FlowOptions::default()).unwrap();
    let skipped = db.derive_action_allow_missing("jumptable").unwrap();
    // classes other ports own (D18b/c, the type and merge actions) are left out of the root
    eprintln!("jumptable root: classes without a constructor: {skipped:?}");
    db.set_current("jumptable").unwrap().expect("the jumptable root is not empty");
    db
}

// ------------------------------------------------------------------------------------------
// Following a function with the root
// ------------------------------------------------------------------------------------------

/// What recovery of the tables of one function left.
#[derive(Debug, Default)]
struct Report {
    /// For each table: its destinations, in table order, and the label of each (`NO_LABEL` as 0xBAD1ABE1BAD1ABE1).
    tables: Vec<Vec<u64>>,
    /// The number of `BRANCHIND`s still in the function, `CALLIND`s that used to be one, and `RETURN`s from one.
    branchind: usize,
    warnings: Vec<String>,
    /// The out-degree of every switch block.
    switch_out: Vec<usize>,
    /// For each table: the label of each entry.
    labels: Vec<Vec<u64>>,
    /// The number of tables whose labels are recovered.
    labelled: usize,
    /// For each table: `(label, destination)` of every entry that is a printed `case`, i.e. whose label is
    /// real and whose block is not the default block.
    cases: Vec<Vec<(u64, u64)>>,
    /// The messages of the action framework.
    messages: Vec<String>,
}

fn follow_with_root(program: &XmlTestProgram, entry: u64, readonly: bool) -> CoreResult<Report> {
    let mut arch = Architecture::from_program(program)?;
    arch.set_readonly_propagate(readonly);
    let mut types = factory_with_data_organization(&arch, program);
    let mut db = Database::new(false);
    let glb = db.attach_scope(Scope::new_internal(0, ""), None)?;
    arch.fill_in_read_only_from_loader(&mut db);
    let code = arch.default_code_space();
    let mut adb = jumptable_db(&arch);
    let root = adb.get_current_mut();
    let mut env = ProtoEnvMut::new(&mut arch, &mut db, &mut types);
    let mut fd = Funcdata::new(funcid(), "func", "func", glb, Address::new(code, entry), None, 0, &mut env)?;
    let (lo, hi) = (Address::new(code, 0), Address::new(code, u64::MAX));
    fd.follow_flow_with_jump_tables(&mut env, &NoFunctions, &FlowOptions::default(), lo, hi, root)?;
    let mut report = Report::default();
    for jt in fd.jump_tables() {
        report.tables.push((0..jt.num_entries()).map(|i| jt.address_by_index(i).offset).collect());
    }
    fill_report(&mut report, &fd);
    // the recovered function is consistent
    fd.graph.ir.verify_integrity()?;
    Ok(report)
}

/// Run the whole `decompile` root over the function at `entry` (`ActionStart` recovers the tables during
/// flow with its own `jumptable` root; `ActionSwitchNorm` labels and folds them, restarting for a
/// multistage table) and report the tables that are left.
fn decompile_with_root(program: &XmlTestProgram, entry: u64, readonly: bool) -> CoreResult<(Report, Vec<String>)> {
    let mut arch = Architecture::from_program(program)?;
    arch.set_readonly_propagate(readonly);
    let mut types = factory_with_data_organization(&arch, program);
    let mut db = Database::new(false);
    let glb = db.attach_scope(Scope::new_internal(0, ""), None)?;
    arch.fill_in_read_only_from_loader(&mut db);
    let code = arch.default_code_space();
    let mut adb = standard_database(&arch, Arc::new(NoFunctions), FlowOptions::default()).unwrap();
    let mut env = ProtoEnvMut::new(&mut arch, &mut db, &mut types);
    let mut fd = Funcdata::new(funcid(), "func", "func", glb, Address::new(code, entry), None, 0, &mut env)?;
    let run = run_root(&mut adb, "decompile", &mut fd, &mut env).map_err(|e| crate::decompiler::core::error::CoreError::low(e.to_string()))?;
    let mut report = Report::default();
    fill_report(&mut report, &fd);
    report.messages = run.messages;
    Ok((report, run.skipped))
}

/// The tables, `BRANCHIND`s and warnings `fd` has.
fn fill_report(report: &mut Report, fd: &Funcdata) {
    for jt in fd.jump_tables() {
        if jt.is_labelled() {
            report.labels.push((0..jt.num_entries()).map(|i| jt.label_by_index(i)).collect());
        }
    }
    report.labelled = fd.jump_tables().filter(|jt| jt.is_labelled()).count();
    for jt in fd.jump_tables().filter(|jt| jt.is_labelled()) {
        let Ok(sj) = jt.to_switch_jump(&fd.graph) else { continue };
        let default = jt.indirect_op().and_then(|op| {
            let parent = fd.graph.ir.obank[op].parent()?;
            Some(fd.graph.blocks[parent].out_block(jt.default_block()?))
        });
        let cases = (0..jt.num_entries())
            .filter(|&i| sj.labels[i] != crate::decompiler::core::jumptable::NO_LABEL && Some(sj.block_of_index[i]) != default)
            .map(|i| (sj.labels[i], jt.address_by_index(i).offset))
            .collect();
        report.cases.push(cases);
    }
    report.branchind = fd.ops_alive().filter(|&o| fd.graph.ir.obank[o].code() == OpCode::CpuiBranchind).count();
    report.warnings = fd.warnings().iter().map(|w| w.text.clone()).collect();
    for op in fd.ops_alive().collect::<Vec<_>>() {
        if fd.graph.ir.obank[op].code() == OpCode::CpuiBranchind {
            if let Some(b) = fd.graph.ir.obank[op].parent() {
                report.switch_out.push(fd.graph.blocks[b].size_out());
            }
        }
    }
}

// ------------------------------------------------------------------------------------------
// A hand-written switch
// ------------------------------------------------------------------------------------------

/// ```text
/// 1000: cmp edi,5
/// 1003: jae 1020              out of range
/// 1005: mov eax,edi
/// 1007: jmp qword [rax*8+0x2000]
/// 100e: mov eax,1 ; ret       A
/// 1014: mov eax,2 ; ret       B
/// 101a: mov eax,3 ; ret       C
/// 1020: mov eax,-1 ; ret      default
/// ```
/// and at 0x2000 the table `A B C A B`.
const SWITCH: &[u8] = &[
    0x83, 0xff, 0x05, 0x73, 0x1b, 0x89, 0xf8, 0xff, 0x24, 0xc5, 0x00, 0x20, 0x00, 0x00, //
    0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3, //
    0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3, //
    0xb8, 0x03, 0x00, 0x00, 0x00, 0xc3, //
    0xb8, 0xff, 0xff, 0xff, 0xff, 0xc3,
];

fn table_bytes(entries: &[u64]) -> Vec<u8> {
    entries.iter().flat_map(|e| e.to_le_bytes()).collect()
}

#[test]
fn a_guarded_indirect_jump_is_recovered_during_flow_and_gets_its_edges() {
    let table = table_bytes(&[0x100e, 0x1014, 0x101a, 0x100e, 0x1014]);
    let Some(program) = xml_program("jump_flow_x86", "x86:LE:64:default:gcc", &[(0x1000, SWITCH), (0x2000, &table)]) else { return };
    let report = follow_with_root(&program, 0x1000, false).map_err(describe).unwrap();
    assert_eq!(report.tables, vec![vec![0x100e, 0x1014, 0x101a, 0x100e, 0x1014]], "{report:?}");
    assert_eq!(report.branchind, 1, "the jump stays a jump: {report:?}");
    // three distinct destinations: A, B, C
    assert_eq!(report.switch_out, vec![3]);
    assert!(!report.warnings.iter().any(|w| w.contains("Treating indirect jump")), "{report:?}");
}

#[test]
fn a_switch_whose_cases_all_go_to_one_place_becomes_a_branch() {
    // `RuleSwitchSingle`: five table entries, one destination; the guard's exit (`jae`) goes there too,
    // so the switch block has a single out-edge
    let table = table_bytes(&[0x100e; 5]);
    let mut code = SWITCH.to_vec();
    code[4] = 0x09; // jae 0x100e
    let Some(program) = xml_program("jump_flow_x86_single", "x86:LE:64:default:gcc", &[(0x1000, &code), (0x2000, &table)]) else { return };
    let (report, _) = decompile_with_root(&program, 0x1000, false).map_err(describe).unwrap();
    assert!(report.labels.is_empty(), "the table is removed: {report:?}");
    assert_eq!(report.branchind, 0, "{report:?}");
    assert!(
        report.warnings.iter().any(|w| w.contains("Switch with 1 destination removed at") && w.contains("5 cases all go to same destination")),
        "{report:?}"
    );
}

#[test]
fn without_a_jumptable_root_the_same_jump_is_treated_as_a_call() {
    let table = table_bytes(&[0x100e, 0x1014, 0x101a, 0x100e, 0x1014]);
    let Some(program) = xml_program("jump_flow_x86_norecover", "x86:LE:64:default:gcc", &[(0x1000, SWITCH), (0x2000, &table)]) else { return };
    let mut arch = Architecture::from_program(&program).unwrap();
    let mut types = factory_with_data_organization(&arch, &program);
    let mut db = Database::new(false);
    let glb = db.attach_scope(Scope::new_internal(0, ""), None).unwrap();
    let code = arch.default_code_space();
    let mut env = ProtoEnvMut::new(&mut arch, &mut db, &mut types);
    let mut fd = Funcdata::new(funcid(), "func", "func", glb, Address::new(code, 0x1000), None, 0, &mut env).unwrap();
    let (lo, hi) = (Address::new(code, 0), Address::new(code, u64::MAX));
    fd.follow_flow(&mut env, &NoFunctions, &FlowOptions::default(), lo, hi).unwrap();
    assert_eq!(fd.num_jump_tables(), 0);
    assert!(fd.warnings().iter().any(|w| w.text.contains("Treating indirect jump as call")));
}

#[test]
fn a_switch_with_the_recovered_table_can_be_cloned_for_a_truncated_flow() {
    let table = table_bytes(&[0x100e, 0x1014, 0x101a, 0x100e, 0x1014]);
    let Some(program) = xml_program("jump_flow_x86_clone", "x86:LE:64:default:gcc", &[(0x1000, SWITCH), (0x2000, &table)]) else { return };
    let mut arch = Architecture::from_program(&program).unwrap();
    let mut types = factory_with_data_organization(&arch, &program);
    let mut db = Database::new(false);
    let glb = db.attach_scope(Scope::new_internal(0, ""), None).unwrap();
    let code = arch.default_code_space();
    let bytes = encoded_list(&arch, 0x1007, &[0x100e, 0x1014, 0x101a, 0x100e, 0x1014]); // the jmp is at 0x1007
    let mut env = ProtoEnvMut::new(&mut arch, &mut db, &mut types);
    let entry = Address::new(code, 0x1000);
    let (lo, hi) = (Address::new(code, 0), Address::new(code, u64::MAX));
    let opts = FlowOptions::default();

    // the function already has the table (as if decoded), so flow follows it without any analysis
    let mut partial = Funcdata::new(funcid(), "partial", "partial", glb, entry, None, 0, &mut env).unwrap();
    let dec = PackedDecode::new(env.arch.spaces().marshal_factory(), bytes);
    let regs = env.arch.program();
    partial.decode_jump_table(&dec, env.arch.spaces_mut(), regs).unwrap();
    assert_eq!(partial.num_jump_tables(), 1);
    let mut flow = super::FlowInfo::new(entry, false, &opts);
    flow.set_range(lo, hi);
    {
        let mut cx = super::FlowCx { fd: &mut partial, env: &mut env, funcs: &NoFunctions, jump_root: None };
        flow.generate_ops(&mut cx).unwrap();
    }
    // flow followed all three destinations and the out-of-range branch
    let visited: Vec<u64> = flow.visited_instructions().map(|(a, _)| a.offset).collect();
    for want in [0x100e, 0x1014, 0x101a, 0x1020] {
        assert!(visited.contains(&want), "{want:#x} not followed: {visited:x?}");
    }
    // the table was linked to its op, and the BRANCHIND was not made a call
    let br = partial.ops_dead().find(|&o| partial.graph.ir.obank[o].code() == OpCode::CpuiBranchind).unwrap();
    assert_eq!(partial.find_jump_table(br).and_then(|jt| jt.indirect_op()), Some(br));

    // a truncated flow clones the table, linked to the clone's own op, and makes the edges
    let mut clone = Funcdata::new(funcid(), "clone", "clone", glb, Address::new(code, 0x3000), None, 0, &mut env).unwrap();
    clone.truncated_flow(&mut env, &NoFunctions, &partial, &flow).unwrap();
    assert_eq!(clone.num_jump_tables(), 1);
    let cbr = clone.ops_alive().find(|&o| clone.graph.ir.obank[o].code() == OpCode::CpuiBranchind).unwrap();
    let jt = clone.find_jump_table(cbr).unwrap();
    assert_eq!(jt.indirect_op(), Some(cbr), "the clone's table is linked to the clone's op");
    assert_eq!(jt.num_entries(), 5);
    let blk = clone.graph.ir.obank[cbr].parent().unwrap();
    assert_eq!(clone.graph.blocks[blk].size_out(), 3, "an edge to each distinct destination");
}

/// A `<jumptablelist>` with one `<jumptable>` of the given destinations for the `BRANCHIND` at `op_addr`.
fn encoded_list(arch: &Architecture<'_>, op_addr: u64, dests: &[u64]) -> Vec<u8> {
    use crate::program::model::pcode::encoder::Encoder;
    use crate::program::model::pcode::ids::{ELEM_DEST, ELEM_JUMPTABLE, ELEM_JUMPTABLELIST};
    use crate::program::model::pcode::packed::PackedEncode;
    let code = arch.default_code_space();
    let sp = arch.spaces();
    let mut e = PackedEncode::new(Vec::new());
    e.open_element(ELEM_JUMPTABLELIST).unwrap();
    e.open_element(ELEM_JUMPTABLE).unwrap();
    Address::new(code, op_addr).encode(&mut e, sp).unwrap();
    for &d in dests {
        e.open_element(ELEM_DEST).unwrap();
        sp.encode_attributes(&mut e, code, d, None).unwrap();
        e.close_element(ELEM_DEST).unwrap();
    }
    e.close_element(ELEM_JUMPTABLE).unwrap();
    e.close_element(ELEM_JUMPTABLELIST).unwrap();
    e.into_inner()
}

// ------------------------------------------------------------------------------------------
// The switch data tests
// ------------------------------------------------------------------------------------------

/// `(file, the case labels its stringmatch patterns expect, the table size flow recovers before the
/// first normalization, `None` when flow recovers none)`. The labels are the values of the `case` lines of
/// the C++ test's expected output. `switchmulti`/`switchloop` start from a one-entry table that
/// `ActionSwitchNorm` finds incomplete (a multistage switch) and recovers again after a restart.
const SWITCH_TESTS: &[(&str, &[u64], Option<usize>)] = &[
    ("switchind.xml", &[0, 1, 2, 3, 4, 5, 10], Some(11)),
    ("switchmulti.xml", &[0, 1, 2, 3, 4, 5, 6], Some(1)),
    ("switchloop.xml", &[1, 2, 3, 4, 5, 6, 7, 8, 9], Some(1)),
    ("switchhide.xml", &[], Some(16)),
    ("ifswitch.xml", &[], Some(21)),
    ("switchreturn.xml", &[], None),
];

/// Load one data test: its program, the entry points of its script and the readonly option.
fn load_switch_test(service: &DefaultLanguageService, file: &str) -> (XmlTestProgram, Vec<u64>, bool) {
    let path = datatests_dir().join(file);
    let collection = FunctionTestCollection::load_test(&path).unwrap();
    let image = FunctionTestCollection::load_test(&path).unwrap().into_image();
    let mut program = XmlTestProgram::from_image(service, image).unwrap();
    for c in collection.script_contexts() {
        program.set_context(&c.name, c.value, &c.space, c.first, c.last).unwrap();
    }
    let entries = entry_points(&collection, &program).into_iter().map(|a| a.offset).collect();
    (program, entries, collection.script_option_on("readonly"))
}

#[test]
fn the_switch_data_tests_are_followed_with_the_jumptable_root() {
    let Some(dist) = require_ghidra_distribution("jump_datatests") else { return };
    let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
    for (file, _, flow_size) in SWITCH_TESTS {
        let (program, entries, readonly) = load_switch_test(&service, file);
        assert_eq!(entries.len(), 1, "{file}");
        let report = follow_with_root(&program, entries[0], readonly).map_err(describe).unwrap();
        match flow_size {
            Some(n) => {
                assert_eq!(report.tables.iter().map(Vec::len).collect::<Vec<_>>(), vec![*n], "{file}: {report:?}");
                assert_eq!(report.branchind, 1, "{file}");
                assert!(!report.warnings.iter().any(|w| w.contains("Treating indirect jump")), "{file}: {report:?}");
            }
            None => {
                // `switchreturn`: the jump target is the return address
                assert!(report.tables.is_empty(), "{file}");
                assert_eq!(report.branchind, 0, "{file}");
                assert!(report.warnings.iter().any(|w| w.contains("Treating indirect jump as return")), "{file}: {report:?}");
            }
        }
    }
}

#[test]
fn the_switch_data_tests_recover_their_cases_through_the_decompile_root() {
    let Some(dist) = require_ghidra_distribution("jump_datatests_decompile") else { return };
    let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
    // the number of `case .*:` lines the C++ test expects (min = max), 0 where it checks the `case N:` lines
    let expected_count = [("switchind.xml", 7), ("switchmulti.xml", 7), ("switchloop.xml", 9), ("switchhide.xml", 9), ("ifswitch.xml", 11)];
    for (file, labels, _) in SWITCH_TESTS {
        let (program, entries, readonly) = load_switch_test(&service, file);
        let (report, skipped) = decompile_with_root(&program, entries[0], readonly).map_err(describe).unwrap();
        eprintln!(
            "{file}: tables {:?} cases {:x?} warnings {:?} (classes left out of the root: {skipped:?})",
            report.labels.iter().map(Vec::len).collect::<Vec<_>>(),
            report.cases,
            report.warnings
        );
        if *file == "switchreturn.xml" {
            assert!(report.labels.is_empty() && report.branchind == 0, "{report:?}");
            continue;
        }
        assert_eq!(report.cases.len(), 1, "{file}: {report:?}");
        assert_eq!(report.labelled, 1, "{file}");
        let (_, count) = expected_count.iter().find(|(f, _)| f == file).unwrap();
        assert_eq!(report.cases[0].len(), *count, "{file}: {report:?}");
        if !labels.is_empty() {
            let got: Vec<u64> = report.cases[0].iter().map(|c| c.0).collect();
            assert_eq!(&got, labels, "{file}: case labels");
        }
        // each destination is a code address inside the image
        for (_, dest) in &report.cases[0] {
            assert!((0x100000..0x120000).contains(dest), "{file}: destination {dest:#x}");
        }
    }
}
