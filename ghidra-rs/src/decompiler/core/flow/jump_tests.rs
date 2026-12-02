//! Jump-table recovery during flow (D24a): a hand-written x86-64 switch followed end to end, and
//! the switch data tests of `orig_src/.../datatests` followed with the best `jumptable` root the
//! tree has today.
//!
//! The root is the real `jumptable` group of the universal action
//! ([`ActionDatabase::set_current`]`("jumptable")`) with the registered rules of batches a and b,
//! and with every other member either a no-op or one of the five small stand-ins below for
//! `ActionStart`, `ActionUnreachable`, `ActionHeritage`, `ActionNonzeroMask` (which are D18's).
//! A switch that needs an action not in that list (the stack-pointer and spacebase actions, dead
//! code removal, the rules of batches c and d) is not recovered here; the data-test report says so
//! rather than asserting it. When D18 lands, registering its constructors instead of the stand-ins
//! (`register_stand_ins`) is the whole change.

use crate::decompiler::core::action::{Action, ActionDatabase, ActionLeaf, ArchFacts, Rule, RuleBase};
use crate::decompiler::core::address::Address;
use crate::decompiler::core::arch::{Architecture, XmlTestProgram};
use crate::decompiler::core::database::{Database, Scope};
use crate::decompiler::core::error::CoreResult;
use crate::decompiler::core::fspec::tests::factory_with_data_organization;
use crate::decompiler::core::fspec::ProtoEnvMut;
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::OpId;
use crate::decompiler::core::rules::{register_batch_a, register_batch_b};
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

struct Nop;

impl ActionLeaf for Nop {
    fn apply(&mut self, _data: &mut Funcdata, _env: &mut FuncEnvMut<'_, '_>) -> Result<i32, crate::decompiler::core::error::CoreError> {
        Ok(0)
    }
}

struct NopRule(RuleBase);

impl Rule for NopRule {
    fn base(&self) -> &RuleBase {
        &self.0
    }
    fn base_mut(&mut self) -> &mut RuleBase {
        &mut self.0
    }
    fn op_list(&self) -> Vec<OpCode> {
        Vec::new()
    }
    fn apply_op(&mut self, _op: OpId, _data: &mut Funcdata, _env: &mut FuncEnvMut<'_, '_>) -> Result<i32, crate::decompiler::core::error::CoreError> {
        Ok(0)
    }
}

/// What `Funcdata::startProcessing` does to a partial function whose flow is already followed:
/// loops and dominators, the call order, the heritage information and the dead-code delays.
struct Start;

impl ActionLeaf for Start {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> Result<i32, crate::decompiler::core::error::CoreError> {
        data.structure_reset()?;
        data.sort_call_specs();
        data.build_heritage_info_list(&env.view());
        data.apply_dead_code_delay()?;
        Ok(0)
    }
}

/// `ActionUnreachable`.
struct Unreachable;

impl ActionLeaf for Unreachable {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> Result<i32, crate::decompiler::core::error::CoreError> {
        Ok(i32::from(data.remove_unreachable_blocks(env, true, false)?))
    }
}

/// `ActionHeritage`: one pass.
struct Heritage;

impl ActionLeaf for Heritage {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> Result<i32, crate::decompiler::core::error::CoreError> {
        data.op_heritage(env)?;
        Ok(0)
    }
}

/// `ActionNonzeroMask`.
struct NzMask;

impl ActionLeaf for NzMask {
    fn apply(&mut self, data: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> Result<i32, crate::decompiler::core::error::CoreError> {
        data.calc_nz_mask(&env.view());
        Ok(0)
    }
}

/// Register the stand-ins and no-ops for every class the real batches do not provide.
fn register_stand_ins(db: &mut ActionDatabase) {
    let stand_in = |class: &str| -> Option<fn() -> Box<dyn ActionLeaf>> {
        match class {
            "ActionStart" => Some(|| Box::new(Start)),
            "ActionUnreachable" => Some(|| Box::new(Unreachable)),
            "ActionHeritage" => Some(|| Box::new(Heritage)),
            "ActionNonzeroMask" => Some(|| Box::new(NzMask)),
            _ => None,
        }
    };
    let leaves = db.spec().leaf_classes();
    let rules = db.spec().rule_classes();
    for class in db.unregistered_classes() {
        if leaves.contains(&class.as_str()) {
            let make = stand_in(&class);
            let name = class.clone();
            db.register_action(
                &class,
                Box::new(move |ctx| {
                    let leaf: Box<dyn ActionLeaf> = make.map_or_else(|| Box::new(Nop) as Box<dyn ActionLeaf>, |m| m());
                    Action::leaf(0, &name, ctx.group, leaf)
                }),
            )
            .unwrap();
        } else if rules.contains(&class.as_str()) {
            let name = class.clone();
            db.register_rule(&class, Box::new(move |ctx| Box::new(NopRule(RuleBase::new(ctx.group, 0, &name))))).unwrap();
        }
    }
}

/// An action database whose `jumptable` root is current.
fn jumptable_db(arch: &Architecture<'_>) -> ActionDatabase {
    let mut db = ActionDatabase::new();
    register_batch_a(&mut db).unwrap();
    register_batch_b(&mut db).unwrap();
    register_stand_ins(&mut db);
    db.universal_action(ArchFacts::from_architecture(arch));
    db.reset_defaults().unwrap();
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
}

fn follow_with_root(program: &XmlTestProgram, entry: u64) -> CoreResult<Report> {
    let mut arch = Architecture::from_program(program)?;
    let mut types = factory_with_data_organization(&arch, program);
    let mut db = Database::new(false);
    let glb = db.attach_scope(Scope::new_internal(0, ""), None)?;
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
    report.branchind = fd.ops_alive().filter(|&o| fd.graph.ir.obank[o].code() == OpCode::CpuiBranchind).count();
    report.warnings = fd.warnings().iter().map(|w| w.text.clone()).collect();
    for op in fd.ops_alive().collect::<Vec<_>>() {
        if fd.graph.ir.obank[op].code() == OpCode::CpuiBranchind {
            if let Some(b) = fd.graph.ir.obank[op].parent() {
                report.switch_out.push(fd.graph.blocks[b].size_out());
            }
        }
    }
    // the recovered function is consistent
    fd.graph.ir.verify_integrity()?;
    Ok(report)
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
    let report = follow_with_root(&program, 0x1000).map_err(describe).unwrap();
    assert_eq!(report.tables, vec![vec![0x100e, 0x1014, 0x101a, 0x100e, 0x1014]], "{report:?}");
    assert_eq!(report.branchind, 1, "the jump stays a jump: {report:?}");
    // three distinct destinations: A, B, C
    assert_eq!(report.switch_out, vec![3]);
    assert!(!report.warnings.iter().any(|w| w.contains("Treating indirect jump")), "{report:?}");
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

/// `(file, number of distinct case labels the test's patterns expect)`.
const SWITCH_TESTS: &[(&str, usize)] = &[
    ("switchind.xml", 7),
    ("switchmulti.xml", 7),
    ("switchloop.xml", 9),
    ("switchhide.xml", 9),
    ("ifswitch.xml", 11),
    ("switchreturn.xml", 0),
];

#[test]
fn the_switch_data_tests_are_followed_with_the_jumptable_root() {
    let Some(dist) = require_ghidra_distribution("jump_datatests") else { return };
    let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
    let mut recovered = 0;
    for (file, expected_cases) in SWITCH_TESTS {
        let path = datatests_dir().join(file);
        let collection = FunctionTestCollection::load_test(&path).unwrap();
        let image = FunctionTestCollection::load_test(&path).unwrap().into_image();
        let mut program = XmlTestProgram::from_image(&service, image).unwrap();
        for c in collection.script_contexts() {
            program.set_context(&c.name, c.value, &c.space, c.first, c.last).unwrap();
        }
        for addr in entry_points(&collection, &program) {
            match follow_with_root(&program, addr.offset) {
                Ok(report) => {
                    let entries: usize = report.tables.iter().map(Vec::len).sum();
                    let mut distinct: Vec<u64> = report.tables.iter().flatten().copied().collect();
                    distinct.sort_unstable();
                    distinct.dedup();
                    let verdict = if report.tables.is_empty() {
                        "NOT RECOVERED"
                    } else if entries >= *expected_cases {
                        recovered += 1;
                        "recovered"
                    } else {
                        "TOO SMALL"
                    };
                    eprintln!(
                        "{file} @ {:#x}: {verdict}: {} table(s), {entries} entries, {} distinct targets (the test expects {expected_cases} case labels); BRANCHIND left: {}; warnings: {:?}",
                        addr.offset,
                        report.tables.len(),
                        distinct.len(),
                        report.branchind,
                        report.warnings
                    );
                    assert!(
                        report.tables.is_empty() || entries >= *expected_cases,
                        "{file}: a recovered table has fewer entries ({entries}) than the test has case labels ({expected_cases})"
                    );
                }
                Err(e) => panic!("{file} @ {:#x}: {}", addr.offset, describe(e)),
            }
        }
    }
    eprintln!("switch data tests with their jump table recovered: {recovered} of {}", SWITCH_TESTS.len());
}
