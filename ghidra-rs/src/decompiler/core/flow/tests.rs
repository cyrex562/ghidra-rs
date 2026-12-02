//! Tests of flow generation.
//!
//! The C++ has no unit tests of `FlowInfo`; it is exercised by the data tests through the whole
//! decompiler. These follow flow over real code and check the raw result:
//!
//! * the 84 data-test images (`XmlTestProgram`), every function their scripts name;
//! * small x86-64, x86 and ARM functions in an `XmlTestProgram`, whose block structure is known
//!   by hand (checked against the instruction-level control-flow graph); the real ELF fixture is
//!   followed in `ghidra-ui-model/tests/decompiler_flow.rs`;
//! * call fixups, call-other fixups, no-return callees, bad and unimplemented data, bounds.
//!
//! The tests that need a compiled language use the installed Ghidra distribution and skip (with
//! a message) without one.

use std::collections::BTreeMap;
use std::path::PathBuf;

use slotmap::SlotMap;

use crate::app::plugin::processors::sleigh::sleigh_language_provider::{
    require_ghidra_distribution, SleighLanguageProvider,
};
use crate::decompiler::core::address::Address;
use crate::decompiler::core::arch::{Architecture, DecompilerProgram, ProgramDbDecompilerProgram, XmlTestProgram};
use crate::decompiler::core::database::{Database, FuncId, Scope};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::app::cmd::disassemble::DisassembleCommand;
use crate::decompiler::core::fspec::tests::{factory_with_data_organization, program_for};
use crate::decompiler::core::fspec::{FuncProto, ProtoEnvMut};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::inject::InjectKind;
use crate::decompiler::core::ir::{pcode_op_flags as of, OpId};
use crate::decompiler::core::load_image::LoadImage;
use crate::decompiler::core::load_image_xml::LoadImageXml;
use crate::decompiler::core::space::SpaceType;
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::core::testing::{FunctionTestCollection, ScriptFunction};
use crate::decompiler::opcodes::op_code::OpCode;
use crate::program::database::ProgramDB;
use crate::program::model::address::Address as ModelAddress;
use crate::program::model::lang::Language;
use crate::program::util::default_language_service::DefaultLanguageService;
use crate::util::task::DummyMonitor;

use super::{flow_flags, FlowCallee, FlowFunctions, FlowOptions, NoFunctions};

// ------------------------------------------------------------------------------------------
// Fixtures
// ------------------------------------------------------------------------------------------

/// The functions of the program, by entry address.
struct Table(Vec<FlowCallee>);

impl FlowFunctions for Table {
    fn query_function(&self, _env: &mut FuncEnvMut<'_, '_>, addr: &Address) -> CoreResult<Option<FlowCallee>> {
        Ok(self.0.iter().find(|c| c.address == *addr).cloned())
    }
}

pub(super) fn funcid() -> FuncId {
    let mut m: SlotMap<FuncId, ()> = SlotMap::with_key();
    m.insert(())
}

/// A program of the named architecture (`<language id>:<compiler spec id>`) whose `ram` holds the
/// given byte runs, or `None` (with a message) if there is no Ghidra distribution.
pub(super) fn xml_program(test: &str, arch: &str, chunks: &[(u64, &[u8])]) -> Option<XmlTestProgram> {
    let dist = require_ghidra_distribution(test)?;
    let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
    let mut xml = format!(r#"<binaryimage arch="{arch}">"#);
    for (offset, bytes) in chunks {
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        xml.push_str(&format!(r#"<bytechunk space="ram" offset="0x{offset:x}">{hex}</bytechunk>"#));
    }
    xml.push_str("</binaryimage>");
    Some(XmlTestProgram::from_image(&service, LoadImageXml::new("flow.xml", &xml).unwrap()).unwrap())
}

/// A `ProgramDB` of the language and compiler specification (`language`, `cspec`) holding `bytes` at
/// `at` in the default space, disassembled from `at`, so that its listing has real instructions.
/// `None` (with a message) if there is no Ghidra distribution.
fn disassembled_program(test: &str, language: &str, cspec: &str, at: i64, bytes: &[u8]) -> Option<ProgramDB> {
    let program = program_for(test, language, cspec)?;
    let space = Language::get_default_space(&**program.get_language());
    let start = ModelAddress::new(space, at);
    program
        .get_memory()
        .write()
        .unwrap()
        .create_initialized_block(".text", &start, Some(&mut &bytes[..]), bytes.len() as i64, None, false)
        .unwrap();
    assert!(DisassembleCommand::new(start, None, true).apply(&program, &DummyMonitor));
    Some(program)
}

/// Follow the flow of the function at `entry` of `program`, bounded by `[0, eaddr]` (the whole
/// space if `None`), and hand the function and its environment to `check`.
fn follow<R>(
    program: &dyn DecompilerProgram,
    entry: u64,
    funcs: &dyn FlowFunctions,
    opts: &FlowOptions,
    eaddr: Option<u64>,
    check: impl FnOnce(&Funcdata, &FuncEnvMut<'_, '_>) -> R,
) -> CoreResult<R> {
    let mut arch = Architecture::from_program(program)?;
    let mut types = factory_with_data_organization(&arch, program);
    let mut db = Database::new(false);
    let glb = db.attach_scope(Scope::new_internal(0, ""), None)?;
    let code = arch.default_code_space();
    let addr = Address::new(code, entry);
    let mut env = ProtoEnvMut::new(&mut arch, &mut db, &mut types);
    let mut fd = Funcdata::new(funcid(), "func", "func", glb, addr, None, 0, &mut env)?;
    let end = Address::new(code, eaddr.unwrap_or(u64::MAX));
    fd.follow_flow(&mut env, funcs, opts, Address::new(code, 0), end)?;
    Ok(check(&fd, &env))
}

/// The number of ops and of basic blocks of a function, after the consistency checks of
/// [`check_flow`].
#[derive(Debug)]
struct Shape {
    ops: usize,
    blocks: usize,
}

/// Check the invariants of the raw flow of a function: the ops are all in blocks and
/// every block's ops are contiguous; every branch target starts a block; a `CBRANCH` block has
/// two out-edges, a `RETURN` block none, a `BRANCH` block one, any other block falls through to
/// one; the entry block has no in-edges; every call has a call specification.
fn check_flow(fd: &Funcdata, spaces: &AddrSpaceManager) -> Result<Shape, String> {
    let obank = &fd.graph.ir.obank;
    let vbank = &fd.graph.ir.vbank;
    let blocks = &fd.graph.blocks;
    let g = fd.basic_blocks();
    let comps = blocks.components(g).to_vec();
    if comps.is_empty() {
        return Err("no basic blocks".into());
    }
    if obank.num_dead() != 0 {
        return Err(format!("{} ops left on the dead list", obank.num_dead()));
    }
    if blocks[comps[0]].size_in() != 0 {
        return Err("the entry block has in-edges".into());
    }
    // The ops of the blocks, in block order, are the alive list: each block's ops are contiguous
    let alive: Vec<OpId> = obank.iter_alive().collect();
    let mut concat: Vec<OpId> = Vec::new();
    for (i, &b) in comps.iter().enumerate() {
        let ops: Vec<OpId> = blocks.iter_ops(b, obank).collect();
        if ops.is_empty() {
            // Only the entry block that flow adds in front of a block with in-edges is empty
            if i == 0 && blocks[b].size_out() == 1 {
                continue;
            }
            return Err(format!("block {i} is empty"));
        }
        if !obank[ops[0]].is_block_start() {
            return Err(format!("block {i} does not start with a block-start op"));
        }
        for &op in &ops {
            if obank[op].parent() != Some(b) {
                return Err(format!("op of block {i} has another parent"));
            }
        }
        if ops[1..].iter().any(|&op| obank[op].is_block_start()) {
            return Err(format!("block {i} holds a second block-start op"));
        }
        blocks.check_edges(b).map_err(|e| e.to_string())?;
        concat.extend(ops);
    }
    if alive != concat {
        return Err("the ops of the blocks are not the alive list".into());
    }
    for (i, &b) in comps.iter().enumerate() {
        let Some(last) = blocks.iter_ops(b, obank).last() else { continue };
        let fb = &blocks[b];
        let (code, out) = (obank[last].code(), fb.size_out());
        let expected = match code {
            OpCode::CpuiCbranch => 2,
            OpCode::CpuiReturn => 0,
            OpCode::CpuiBranchind => return Err(format!("block {i} ends in an unresolved BRANCHIND")),
            _ => 1, // BRANCH, or a fall-through into the next block
        };
        if out != expected {
            return Err(format!("block {i} ends in {code:?} and has {out} out-edges, not {expected}"));
        }
        if matches!(code, OpCode::CpuiBranch | OpCode::CpuiCbranch) {
            let dest = vbank[obank[last].input(0).ok_or("branch without a target")?].addr();
            let target_block = fb.out_edges()[out - 1].point;
            if dest.is_constant(spaces) {
                continue; // a relative branch inside the instruction; the op it reaches starts a block
            }
            // The first op at or after the target address starts the target block
            let first = obank.iter_from_addr(dest).next().ok_or("branch target has no op")?;
            if obank[first].parent() != Some(target_block) || blocks.iter_ops(target_block, obank).next() != Some(first) {
                return Err(format!("the target {:#x} of block {i} is not the start of a block", dest.offset));
            }
        }
    }
    // Every call has a call specification, and the other way round
    let mut calls = 0;
    for &op in &alive {
        if matches!(obank[op].code(), OpCode::CpuiCall | OpCode::CpuiCallind) {
            calls += 1;
            let id = fd.get_call_specs(op, spaces).ok_or("a call without a call specification")?;
            let in0 = vbank[obank[op].input(0).ok_or("call without a target")?].space();
            let tp = spaces.space(in0).space_type();
            if obank[op].code() == OpCode::CpuiCall && tp != SpaceType::Fspec {
                return Err("a CALL whose target is not its call specification".into());
            }
            if fd.call_spec(id).map(|c| c.op()) != Some(op) {
                return Err("a call specification of another op".into());
            }
        }
    }
    if calls != fd.num_calls() {
        return Err(format!("{calls} calls but {} call specifications", fd.num_calls()));
    }
    Ok(Shape { ops: alive.len(), blocks: comps.len() })
}

fn ops_of(fd: &Funcdata) -> Vec<OpCode> {
    fd.graph.ir.obank.iter_alive().map(|o| fd.graph.ir.obank[o].code()).collect()
}

/// The blocks and ops of a function, for failure messages.
fn dump(fd: &Funcdata) -> String {
    let obank = &fd.graph.ir.obank;
    let blocks = &fd.graph.blocks;
    let comps = blocks.components(fd.basic_blocks()).to_vec();
    let mut s = String::new();
    for (i, &b) in comps.iter().enumerate() {
        let outs: Vec<usize> = blocks[b].out_edges().iter().map(|e| comps.iter().position(|&c| c == e.point).unwrap_or(99)).collect();
        s.push_str(&format!("block {i} -> {outs:?}
"));
        for op in blocks.iter_ops(b, obank) {
            s.push_str(&format!("    {:#x}:{} {:?} halt={:#x}
", obank[op].addr().offset, obank[op].time(), obank[op].code(), obank[op].halt_type()));
        }
    }
    s
}

pub(super) fn describe(e: CoreError) -> String {
    e.to_string()
}

// ------------------------------------------------------------------------------------------
// The data tests
// ------------------------------------------------------------------------------------------

pub(super) fn datatests_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("orig_src/Ghidra/Features/Decompiler/src/decompile/datatests")
}

fn datatest_files() -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(datatests_dir())
        .expect("orig_src datatests directory")
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "xml"))
        .collect();
    files.sort();
    files
}

/// The entry points a test's script names that its image knows (the console's `load function`).
pub(super) fn entry_points(c: &FunctionTestCollection, program: &XmlTestProgram) -> Vec<Address> {
    let mapped = |address: &str| {
        let offset = address.strip_prefix("r0x").and_then(|h| u64::from_str_radix(h, 16).ok())?;
        Some(Address::new(program.space_by_name("ram")?, offset))
    };
    let functions = c.script_functions();
    let mut found = Vec::new();
    let mut loaded = false;
    for f in &functions {
        if let ScriptFunction::Load(name) = f {
            loaded = true;
            let symbol = program.image().symbols().find(|s| &s.name == name).map(|s| s.address);
            let declared = functions.iter().find_map(|g| match g {
                ScriptFunction::Map { address, name: n, .. } if n == name => mapped(address),
                _ => None,
            });
            found.extend(symbol.or(declared));
        }
    }
    if !loaded {
        for f in &functions {
            if let ScriptFunction::Map { address, no_code: false, .. } = f {
                found.extend(mapped(address));
            }
        }
    }
    found
}

#[test]
fn flow_over_the_functions_of_the_data_tests() {
    let Some(dist) = require_ghidra_distribution("flow_over_the_functions_of_the_data_tests") else { return };
    let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));

    // arch -> (functions followed, succeeded, ops, blocks)
    let mut by_arch: BTreeMap<String, (usize, usize, usize, usize)> = BTreeMap::new();
    let mut failures: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for file in datatest_files() {
        let name = file.file_name().unwrap().to_string_lossy().to_string();
        let collection = FunctionTestCollection::load_test(&file).unwrap();
        let arch_name = collection.image().arch_type();
        let image = FunctionTestCollection::load_test(&file).unwrap().into_image();
        let Ok(mut program) = XmlTestProgram::from_image(&service, image) else { continue };
        for c in collection.script_contexts() {
            program.set_context(&c.name, c.value, &c.space, c.first, c.last).unwrap();
        }
        if Architecture::from_program(&program).is_err() {
            continue; // reported by the XmlTestProgram tests
        }
        for addr in entry_points(&collection, &program) {
            let entry = by_arch.entry(arch_name.clone()).or_default();
            entry.0 += 1;
            let result = follow(&program, addr.offset, &NoFunctions, &FlowOptions::default(), None, |fd, env| {
                check_flow(fd, env.arch.spaces())
            });
            match result.map_err(describe).and_then(|r| r) {
                Ok(shape) => {
                    entry.1 += 1;
                    entry.2 += shape.ops;
                    entry.3 += shape.blocks;
                }
                Err(e) => failures.entry(arch_name.clone()).or_default().push(format!("{name} at {:#x}: {e}", addr.offset)),
            }
        }
    }
    let (mut total, mut ok) = (0, 0);
    for (arch, (n, s, ops, blocks)) in &by_arch {
        eprintln!("{arch:34} functions={n:3} followed={s:3} ops={ops:6} blocks={blocks:5}");
        total += n;
        ok += s;
    }
    for (arch, list) in &failures {
        for f in list {
            eprintln!("FAILED {arch}: {f}");
        }
    }
    eprintln!("flow succeeded on {ok} of {total} data-test functions");
    // Every function, ARM and MIPS included: the call-other fixups (`setISAMode`) expand through
    // the `XmlTestProgram`'s own compiler spec (F2). Before F2 these 20 failed with "Could not
    // retrieve injection" (ARM 5, MIPS 15) and 160 passed.
    assert_eq!((ok, total), (180, 180));
    let followed = |prefix: &str| by_arch.iter().filter(|(a, _)| a.starts_with(prefix)).map(|(_, v)| v.1).sum::<usize>();
    assert_eq!((followed("ARM:"), followed("MIPS:")), (5, 15));
    // The x86-64 functions must all succeed
    let x86_64: Vec<&String> = failures.iter().filter(|(a, _)| a.starts_with("x86:LE:64")).flat_map(|(_, l)| l).collect();
    assert!(x86_64.is_empty(), "x86-64 failures:\n{}", x86_64.into_iter().cloned().collect::<Vec<_>>().join("\n"));
    let (n64, s64) = by_arch.iter().filter(|(a, _)| a.starts_with("x86:LE:64")).fold((0, 0), |t, (_, v)| (t.0 + v.0, t.1 + v.1));
    assert!(n64 > 30, "only {n64} x86-64 functions found");
    assert_eq!(n64, s64);
    // Any architecture that does not follow all its functions is reported above; none may fail
    let all: Vec<&String> = failures.values().flatten().collect();
    assert!(all.is_empty(), "{} failures:\n{}", all.len(), all.into_iter().cloned().collect::<Vec<_>>().join("\n"));
}

// ------------------------------------------------------------------------------------------
// x86-64 by hand
// ------------------------------------------------------------------------------------------

/// ```text
/// 1000: push rbp
/// 1001: mov rbp,rsp
/// 1004: cmp edi,0
/// 1007: je 1010
/// 1009: mov eax,1
/// 100e: jmp 1015
/// 1010: mov eax,2
/// 1015: pop rbp
/// 1016: ret
/// ```
const DIAMOND: &[u8] = &[
    0x55, 0x48, 0x89, 0xe5, 0x83, 0xff, 0x00, 0x74, 0x07, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xeb, 0x05, 0xb8, 0x02, 0x00, 0x00,
    0x00, 0x5d, 0xc3,
];

#[test]
fn a_diamond_has_four_blocks_and_the_edges_of_its_instruction_graph() {
    let Some(decomp) = xml_program("flow_diamond", "x86:LE:64:default:gcc", &[(0x1000, DIAMOND)]) else { return };
    follow(&decomp, 0x1000, &NoFunctions, &FlowOptions::default(), None, |fd, env| {
        let shape = check_flow(fd, env.arch.spaces()).unwrap();
        let obank = &fd.graph.ir.obank;
        let blocks = &fd.graph.blocks;
        let comps = blocks.components(fd.basic_blocks()).to_vec();
        assert_eq!(shape.blocks, 4);
        // The first op of each block is the first op of the instruction at the block's address
        let starts: Vec<u64> =
            comps.iter().map(|&b| obank[blocks.iter_ops(b, obank).next().unwrap()].addr().offset).collect();
        // (blocks are in the order flow generated their ops: the branch target 0x1010 waits on a stack)
        assert_eq!(starts, [0x1000, 0x1009, 0x1015, 0x1010]);
        // The instruction-level CFG: (from block, to block)
        let edge = |from: usize, to: usize| blocks[comps[from]].out_edges().iter().any(|e| e.point == comps[to]);
        // 0x1000 -> 0x1009 (false), 0x1010 (true); 0x1009 -> 0x1015; 0x1010 -> 0x1015
        assert!(edge(0, 1) && edge(0, 3) && edge(1, 2) && edge(3, 2));
        assert_eq!(blocks[comps[0]].out_edges()[0].point, comps[1], "the false edge is the fall-through");
        assert_eq!(blocks[comps[2]].size_out(), 0);
        assert_eq!(blocks[comps[2]].size_in(), 2);
        // Coverage: every instruction contributed ops, and no op lies outside an instruction
        let addrs: std::collections::BTreeSet<u64> = obank.iter_alive().map(|o| obank[o].addr().offset).collect();
        for insn in [0x1000, 0x1001, 0x1004, 0x1007, 0x1009, 0x100e, 0x1010, 0x1015, 0x1016] {
            assert!(addrs.contains(&insn), "no op at {insn:#x}");
        }
        assert_eq!(addrs.len(), 9);
        // The size of the function is what flow covered
        assert_eq!(fd.size(), 0x17);
        assert!(!fd.has_bad_data() && !fd.has_unimplemented());
        assert!(fd.warnings().is_empty(), "{:?}", fd.warnings());
        // The block ranges follow the instructions (`setInitialRange`)
        let range = |i: usize| (blocks.get_start(comps[i]).offset, blocks.get_stop(comps[i]).offset);
        assert_eq!(range(0), (0x1000, 0x1007));
        assert_eq!(range(2), (0x1015, 0x1016));
        assert_eq!(range(3), (0x1010, 0x1010));
    })
    .unwrap();
}

#[test]
fn flow_over_a_loop_gives_the_entry_block_no_in_edges() {
    // 1000: dec edi; 1002: jne 1000; 1004: ret  -- the entry is the target of a branch
    let Some(decomp) = xml_program("flow_loop", "x86:LE:64:default:gcc", &[(0x1000, &[0xff, 0xcf, 0x75, 0xfc, 0xc3])]) else { return };
    follow(&decomp, 0x1000, &NoFunctions, &FlowOptions::default(), None, |fd, env| {
        let shape = check_flow(fd, env.arch.spaces()).unwrap();
        // A new empty entry block flows into the loop block
        assert_eq!(shape.blocks, 3);
        let blocks = &fd.graph.blocks;
        let comps = blocks.components(fd.basic_blocks()).to_vec();
        assert!(blocks.iter_ops(comps[0], &fd.graph.ir.obank).next().is_none());
        assert_eq!(blocks[comps[0]].size_out(), 1);
        assert_eq!(blocks[comps[1]].size_in(), 2, "the entry and the back edge");
    })
    .unwrap();
}

#[test]
fn a_direct_call_gets_a_call_spec_that_knows_its_callee() {
    // 1000: call 2000; 1005: ret
    let Some(decomp) = xml_program("flow_call", "x86:LE:64:default:gcc", &[(0x1000, &[0xe8, 0xfb, 0x0f, 0x00, 0x00, 0xc3])]) else { return };
    let callee_addr = Address::new(Architecture::from_program(&decomp).unwrap().default_code_space(), 0x2000);
    let table = Table(vec![FlowCallee { id: funcid(), address: callee_addr, display_name: "callee".into(), proto: FuncProto::new() }]);
    follow(&decomp, 0x1000, &table, &FlowOptions::default(), None, |fd, env| {
        let shape = check_flow(fd, env.arch.spaces()).unwrap();
        assert_eq!(shape.blocks, 1);
        assert_eq!(fd.num_calls(), 1);
        let fc = fd.call_spec(fd.call_specs_at(0)).unwrap();
        assert_eq!(*fc.entry_address(), callee_addr);
        assert_eq!(fc.name(), "callee");
        assert!(fc.funcdata().is_some());
        assert_eq!(fd.graph.ir.obank[fc.op()].code(), OpCode::CpuiCall);
    })
    .unwrap();
}

#[test]
fn an_indirect_call_has_no_entry_address() {
    // 1000: call rax; 1002: ret
    let Some(decomp) = xml_program("flow_callind", "x86:LE:64:default:gcc", &[(0x1000, &[0xff, 0xd0, 0xc3])]) else { return };
    follow(&decomp, 0x1000, &NoFunctions, &FlowOptions::default(), None, |fd, env| {
        check_flow(fd, env.arch.spaces()).unwrap();
        assert_eq!(fd.num_calls(), 1);
        let fc = fd.call_spec(fd.call_specs_at(0)).unwrap();
        assert!(fc.entry_address().is_invalid());
        assert_eq!(fd.graph.ir.obank[fc.op()].code(), OpCode::CpuiCallind);
    })
    .unwrap();
}

#[test]
fn a_noreturn_callee_ends_the_flow_with_a_halt() {
    // 1000: call 2000; 1005: ret  -- never reached
    let Some(decomp) = xml_program("flow_noreturn", "x86:LE:64:default:gcc", &[(0x1000, &[0xe8, 0xfb, 0x0f, 0x00, 0x00, 0xc3])]) else { return };
    let callee_addr = Address::new(Architecture::from_program(&decomp).unwrap().default_code_space(), 0x2000);
    let mut proto = FuncProto::new();
    proto.set_no_return(true);
    let table = Table(vec![FlowCallee { id: funcid(), address: callee_addr, display_name: "exit".into(), proto }]);
    follow(&decomp, 0x1000, &table, &FlowOptions::default(), None, |fd, env| {
        let shape = check_flow(fd, env.arch.spaces()).unwrap();
        // the call's return address is stored (INT_SUB, STORE), then the CALL, then the halt
        assert_eq!((shape.blocks, shape.ops), (1, 4));
        assert_eq!(ops_of(fd), [OpCode::CpuiIntSub, OpCode::CpuiStore, OpCode::CpuiCall, OpCode::CpuiReturn]);
        let halt = fd.graph.ir.obank.iter_alive().last().unwrap();
        assert_eq!(fd.graph.ir.obank[halt].halt_type(), of::NORETURN);
        assert!(fd.warnings().iter().any(|w| w.text.contains("Subroutine does not return")));
    })
    .unwrap();
}

#[test]
fn an_indirect_jump_without_a_table_becomes_a_call_and_a_halt() {
    // 1000: jmp rax
    let Some(decomp) = xml_program("flow_branchind", "x86:LE:64:default:gcc", &[(0x1000, &[0xff, 0xe0])]) else { return };
    follow(&decomp, 0x1000, &NoFunctions, &FlowOptions::default(), None, |fd, env| {
        let shape = check_flow(fd, env.arch.spaces()).unwrap();
        assert_eq!(shape.blocks, 1);
        assert_eq!(ops_of(fd), [OpCode::CpuiCallind, OpCode::CpuiReturn]);
        let fc = fd.call_spec(fd.call_specs_at(0)).unwrap();
        assert!(fc.is_bad_jump_table());
        assert!(fd.warnings().iter().any(|w| w.text.contains("Treating indirect jump as call")));
    })
    .unwrap();
}

#[test]
fn an_indirect_jump_is_left_alone_when_flow_is_for_in_lining() {
    let Some(decomp) = xml_program("flow_branchind_inline", "x86:LE:64:default:gcc", &[(0x1000, &[0xff, 0xe0])]) else { return };
    let opts = FlowOptions { flags: flow_flags::FLOW_FORINLINE, ..FlowOptions::default() };
    follow(&decomp, 0x1000, &NoFunctions, &opts, None, |fd, _| {
        assert_eq!(ops_of(fd).last(), Some(&OpCode::CpuiBranchind));
    })
    .unwrap();
}

#[test]
fn flow_that_leaves_the_bounds_is_an_error_when_the_edge_is_made() {
    let Some(decomp) = xml_program("flow_bounds", "x86:LE:64:default:gcc", &[(0x1000, DIAMOND)]) else { return };
    // The branch to 0x1010 is out of bounds. C++ warns, makes a `missing` halt for the target and
    // goes on, but the stub is not in `visited`, so making the edge cannot find the target op.
    let e = follow(&decomp, 0x1000, &NoFunctions, &FlowOptions::default(), Some(0x100f), |_, _| ()).unwrap_err();
    assert_eq!(e.to_string(), "Could not find op at target address: (ram,0x00001010)");
    let opts = FlowOptions { flags: flow_flags::IGNORE_OUTOFBOUNDS, ..FlowOptions::default() };
    let e = follow(&decomp, 0x1000, &NoFunctions, &opts, Some(0x100f), |_, _| ()).unwrap_err();
    assert!(e.to_string().contains("Could not find op at target address"), "{e}");
    // As an error, at the branch
    let opts = FlowOptions { flags: flow_flags::ERROR_OUTOFBOUNDS, ..FlowOptions::default() };
    let e = follow(&decomp, 0x1000, &NoFunctions, &opts, Some(0x100f), |_, _| ()).unwrap_err();
    assert!(e.to_string().starts_with("Function flow out of bounds: r"), "{e}");
    assert!(e.to_string().contains("flows to r"), "{e}");
    // A bound that holds the function changes nothing
    follow(&decomp, 0x1000, &NoFunctions, &FlowOptions::default(), Some(0x1017), |fd, env| {
        assert_eq!(check_flow(fd, env.arch.spaces()).unwrap().blocks, 4);
        assert!(fd.warnings().is_empty());
    })
    .unwrap();
}

#[test]
fn bad_instruction_data_becomes_a_halt_or_an_error() {
    // 1000: push rbp; 1001: (invalid in 64-bit mode)
    let Some(decomp) = xml_program("flow_baddata", "x86:LE:64:default:gcc", &[(0x1000, &[0x55, 0x06])]) else { return };
    follow(&decomp, 0x1000, &NoFunctions, &FlowOptions::default(), None, |fd, env| {
        check_flow(fd, env.arch.spaces()).unwrap();
        assert!(fd.has_bad_data());
        let obank = &fd.graph.ir.obank;
        let halt = obank.iter_alive().last().unwrap();
        assert_eq!((obank[halt].code(), obank[halt].halt_type(), obank[halt].addr().offset), (OpCode::CpuiReturn, of::BADINSTRUCTION, 0x1001));
        assert!(fd.warnings().iter().any(|w| w.header && w.text.contains("bad instruction data")));
    })
    .unwrap();
    let opts = FlowOptions { flags: flow_flags::ERROR_BADDATA, ..FlowOptions::default() };
    assert!(follow(&decomp, 0x1000, &NoFunctions, &opts, None, |_, _| ()).is_err());
}

#[test]
fn too_many_instructions_truncate_or_fail() {
    let Some(decomp) = xml_program("flow_toomany", "x86:LE:64:default:gcc", &[(0x1000, DIAMOND)]) else { return };
    let e = follow(&decomp, 0x1000, &NoFunctions, &FlowOptions { max_instructions: 3, ..FlowOptions::default() }, None, |_, _| ())
        .unwrap_err();
    assert!(e.to_string().contains("exceeded maximum allowable instructions"), "{e}");
    let opts = FlowOptions { flags: 0, max_instructions: 3, max_baddata: 4 };
    follow(&decomp, 0x1000, &NoFunctions, &opts, None, |fd, env| {
        // C++ puts the halt of the truncated instruction in front of that instruction's own ops
        // without making it a block start, so the blocks it leaves are odd (a halt in the middle
        // of a block); only the flow's own bookkeeping is checked
        let _ = env;
        assert!(fd.warnings().iter().any(|w| w.header && w.text.contains("Exceeded maximum allowable instructions")));
        let obank = &fd.graph.ir.obank;
        let halts: Vec<u64> = obank
            .iter_alive()
            .filter(|&o| obank[o].halt_type() == of::BADINSTRUCTION)
            .map(|o| obank[o].addr().offset)
            .collect();
        assert_eq!(halts, [0x1007, 0x1009, 0x100e, 0x1015, 0x1016, 0x1010], "{}", dump(fd));
        assert!(fd.warnings().iter().any(|w| w.text.contains("Too many instructions -- Truncating flow here")));
    })
    .unwrap();
}

#[test]
fn flow_into_the_middle_of_an_instruction_is_reinterpreted() {
    // 1000: je 1006
    // 1002: mov eax,0xc3909090   (b8 90 90 90 c3: the last byte is a `ret`)
    // 1007: ret
    let Some(decomp) = xml_program("flow_reinterpreted", "x86:LE:64:default:gcc", &[(0x1000, &[0x74, 0x04, 0xb8, 0x90, 0x90, 0x90, 0xc3, 0xc3])]) else { return };
    follow(&decomp, 0x1000, &NoFunctions, &FlowOptions::default(), None, |fd, env| {
        check_flow(fd, env.arch.spaces()).unwrap();
        let w: Vec<_> = fd.warnings().iter().filter(|w| w.text.contains("overlaps instruction at")).collect();
        assert_eq!(w.len(), 1, "{:?}", fd.warnings());
        assert!(w[0].header && w[0].text.contains("0x00001006") && w[0].text.contains("0x00001002"), "{}", w[0].text);
        // the overlapping bytes were still followed: an op at 1006
        let obank = &fd.graph.ir.obank;
        assert!(obank.iter_alive().any(|o| obank[o].addr().offset == 0x1006));
    })
    .unwrap();
    let opts = FlowOptions { flags: flow_flags::ERROR_REINTERPRETED, ..FlowOptions::default() };
    let e = follow(&decomp, 0x1000, &NoFunctions, &opts, None, |_, _| ()).unwrap_err();
    assert!(e.to_string().contains("overlaps instruction at"), "{e}");
    // more overlaps than `max_baddata` allows is an error as well
    let opts = FlowOptions { max_baddata: 0, ..FlowOptions::default() };
    let e = follow(&decomp, 0x1000, &NoFunctions, &opts, None, |_, _| ()).unwrap_err();
    assert!(e.to_string().contains("Bad instruction count exceeded"), "{e}");
}

// ------------------------------------------------------------------------------------------
// Injection
// ------------------------------------------------------------------------------------------

#[test]
fn an_x86_64_windows_call_fixup_replaces_the_call_with_its_p_code() {
    // 1000: call 2000; 1005: ret
    let Some(program) = disassembled_program("flow_alloca_probe", "x86:LE:64:default", "windows", 0x1000, &[0xe8, 0xfb, 0x0f, 0x00, 0x00, 0xc3]) else { return };
    let decomp = ProgramDbDecompilerProgram::new(&program).unwrap();
    let arch = Architecture::from_program(&decomp).unwrap();
    let id = arch.inject_library().payload_id(InjectKind::CallFixup, "alloca_probe").unwrap();
    let callee_addr = Address::new(arch.default_code_space(), 0x2000);
    let mut proto = FuncProto::new();
    proto.set_inject_id(id);
    let table = Table(vec![FlowCallee { id: funcid(), address: callee_addr, display_name: "__alloca_probe".into(), proto }]);
    drop(arch);
    follow(&decomp, 0x1000, &table, &FlowOptions::default(), None, |fd, env| {
        let shape = check_flow(fd, env.arch.spaces()).unwrap();
        // the call pushed its return address (INT_SUB, STORE); the fixup is RSP = RSP + 8; then the ret
        let expected = [OpCode::CpuiIntSub, OpCode::CpuiStore, OpCode::CpuiIntAdd, OpCode::CpuiLoad, OpCode::CpuiIntAdd, OpCode::CpuiReturn];
        assert_eq!(ops_of(fd), expected, "{shape:?}");
        assert_eq!(fd.num_calls(), 0, "the call specification of the replaced call is deleted");
        assert!(fd.warnings().iter().any(|w| w.header && w.text.contains("replaced with injection: alloca_probe")));
        // the injected op has the address of the call, and is not the start of an instruction
        let obank = &fd.graph.ir.obank;
        let injected = obank.iter_alive().nth(2).unwrap();
        assert_eq!(obank[injected].addr().offset, 0x1000);
        assert!(!obank[injected].is_instruction_start() && !obank[injected].is_block_start());
    })
    .unwrap();
}

#[test]
fn an_x86_gcc_get_pc_thunk_is_injected() {
    // 1000: call 2000; 1005: ret
    let Some(program) = disassembled_program("flow_get_pc_thunk", "x86:LE:32:default", "gcc", 0x1000, &[0xe8, 0xfb, 0x0f, 0x00, 0x00, 0xc3]) else { return };
    let decomp = ProgramDbDecompilerProgram::new(&program).unwrap();
    let arch = Architecture::from_program(&decomp).unwrap();
    let id = arch.inject_library().payload_id(InjectKind::CallFixup, "get_pc_thunk_bx").unwrap();
    let callee_addr = Address::new(arch.default_code_space(), 0x2000);
    let mut proto = FuncProto::new();
    proto.set_inject_id(id);
    let table = Table(vec![FlowCallee { id: funcid(), address: callee_addr, display_name: "thunk".into(), proto }]);
    drop(arch);
    follow(&decomp, 0x1000, &table, &FlowOptions::default(), None, |fd, env| {
        check_flow(fd, env.arch.spaces()).unwrap();
        // the call's INT_SUB and STORE, then EBX = *ESP; ESP = ESP + 4; then the ret
        let ops = ops_of(fd);
        assert_eq!(&ops[..4], &[OpCode::CpuiIntSub, OpCode::CpuiStore, OpCode::CpuiLoad, OpCode::CpuiIntAdd]);
        assert!(!ops.contains(&OpCode::CpuiCall));
        assert_eq!(fd.num_calls(), 0);
    })
    .unwrap();
}

#[test]
fn a_call_fixup_does_not_recurse_into_a_call_to_itself() {
    // The injected p-code of a fixup that calls the same address has its inject id cancelled:
    // here simply the same call twice is processed without looping (one injection each)
    let Some(program) = disassembled_program("flow_two_fixups", "x86:LE:32:default", "gcc", 0x1000, &[0xe8, 0xfb, 0x0f, 0x00, 0x00, 0xe8, 0xf6, 0x0f, 0x00, 0x00, 0xc3]) else { return };
    let decomp = ProgramDbDecompilerProgram::new(&program).unwrap();
    let arch = Architecture::from_program(&decomp).unwrap();
    let id = arch.inject_library().payload_id(InjectKind::CallFixup, "get_pc_thunk_bx").unwrap();
    let callee_addr = Address::new(arch.default_code_space(), 0x2000);
    let mut proto = FuncProto::new();
    proto.set_inject_id(id);
    let table = Table(vec![FlowCallee { id: funcid(), address: callee_addr, display_name: "thunk".into(), proto }]);
    drop(arch);
    follow(&decomp, 0x1000, &table, &FlowOptions::default(), None, |fd, env| {
        check_flow(fd, env.arch.spaces()).unwrap();
        let loads = ops_of(fd).iter().filter(|&&o| o == OpCode::CpuiLoad).count();
        assert_eq!(loads, 3, "one per fixup and the ret's");
        assert_eq!(fd.num_calls(), 0);
    })
    .unwrap();
}

#[test]
fn an_injected_call_other_is_replaced_by_its_payload() {
    let Some(program) = disassembled_program("flow_set_isa_mode", "ARM:LE:32:v8", "default", 0x1000, &[0x1e, 0xff, 0x2f, 0xe1]) else { return };
    let decomp = ProgramDbDecompilerProgram::new(&program).unwrap();
    // the instruction's own p-code has the CALLOTHER
    let raw = decomp.instruction_pcode(&Address::new(Architecture::from_program(&decomp).unwrap().default_code_space(), 0x1000)).unwrap();
    assert!(raw.ops.iter().any(|o| o.opcode() == OpCode::CpuiCallother), "bx lr has a setISAMode CALLOTHER");
    follow(&decomp, 0x1000, &NoFunctions, &FlowOptions::default(), None, |fd, env| {
        check_flow(fd, env.arch.spaces()).unwrap();
        let ops = ops_of(fd);
        assert!(!ops.contains(&OpCode::CpuiCallother), "{ops:?}");
        // r0 = r0 (an incidental copy), then the return
        let obank = &fd.graph.ir.obank;
        let copies: Vec<OpId> = obank.iter_alive().filter(|&o| obank[o].code() == OpCode::CpuiCopy).collect();
        assert!(copies.iter().any(|&c| obank[c].is_incidental_copy()), "the payload is an incidental copy");
    })
    .unwrap();
}

// ------------------------------------------------------------------------------------------
// Overrides, the shape of the XML, truncated flow
// ------------------------------------------------------------------------------------------

#[test]
fn a_flow_override_turns_a_call_into_a_branch() {
    use crate::decompiler::core::database::FlowOverride;
    // 1000: call 1006; 1005: ret; 1006: ret
    let Some(decomp) = xml_program("flow_override", "x86:LE:64:default:gcc", &[(0x1000, &[0xe8, 0x01, 0x00, 0x00, 0x00, 0xc3, 0xc3])]) else { return };
    let mut arch = Architecture::from_program(&decomp).unwrap();
    let mut types = factory_with_data_organization(&arch, &decomp);
    let mut db = Database::new(false);
    let glb = db.attach_scope(Scope::new_internal(0, ""), None).unwrap();
    let code = arch.default_code_space();
    let mut env = ProtoEnvMut::new(&mut arch, &mut db, &mut types);
    let mut fd = Funcdata::new(funcid(), "func", "func", glb, Address::new(code, 0x1000), None, 0, &mut env).unwrap();
    fd.override_mut().insert_flow_override(Address::new(code, 0x1000), FlowOverride::Branch);
    fd.follow_flow(&mut env, &NoFunctions, &FlowOptions::default(), Address::new(code, 0), Address::new(code, u64::MAX)).unwrap();
    check_flow(&fd, env.arch.spaces()).unwrap();
    assert_eq!(
        ops_of(&fd),
        [OpCode::CpuiIntSub, OpCode::CpuiStore, OpCode::CpuiBranch, OpCode::CpuiLoad, OpCode::CpuiIntAdd, OpCode::CpuiReturn]
    );
    assert_eq!(fd.num_calls(), 0);
    // `ret` at 1005 is not reachable: it is not followed
    assert!(fd.graph.ir.obank.iter_alive().all(|o| fd.graph.ir.obank[o].addr().offset != 0x1005));
}

#[test]
fn truncated_flow_clones_the_ops_and_the_call_specifications() {
    // 1000: call 2000; 1005: ret
    let Some(decomp) = xml_program("flow_truncated", "x86:LE:64:default:gcc", &[(0x1000, &[0xe8, 0xfb, 0x0f, 0x00, 0x00, 0xc3])]) else { return };
    let mut arch = Architecture::from_program(&decomp).unwrap();
    let mut types = factory_with_data_organization(&arch, &decomp);
    let mut db = Database::new(false);
    let glb = db.attach_scope(Scope::new_internal(0, ""), None).unwrap();
    let code = arch.default_code_space();
    let mut env = ProtoEnvMut::new(&mut arch, &mut db, &mut types);
    let (lo, hi) = (Address::new(code, 0), Address::new(code, u64::MAX));
    let entry = Address::new(code, 0x1000);
    let opts = FlowOptions::default();

    let before = [OpCode::CpuiIntSub, OpCode::CpuiStore, OpCode::CpuiCall, OpCode::CpuiLoad, OpCode::CpuiIntAdd, OpCode::CpuiReturn];

    // A truncated clone: generate only the ops (partial flow), then clone them into a new function
    let mut partial = Funcdata::new(funcid(), "partial", "partial", glb, entry, None, 0, &mut env).unwrap();
    let mut flow = super::FlowInfo::new(entry, false, &opts);
    flow.set_range(lo, hi);
    {
        let mut cx = super::FlowCx { fd: &mut partial, env: &mut env, funcs: &NoFunctions, jump_root: None };
        flow.generate_ops(&mut cx).unwrap();
    }
    assert_eq!(flow.visited_instructions().count(), 2);
    let mut clone = Funcdata::new(funcid(), "clone", "clone", glb, Address::new(code, 0x3000), None, 0, &mut env).unwrap();
    clone.truncated_flow(&mut env, &NoFunctions, &partial, &flow).unwrap();
    check_flow(&clone, env.arch.spaces()).unwrap();
    assert_eq!(ops_of(&clone), before);
    assert_eq!(clone.address(), Address::new(code, 0x3000));
    assert_eq!(clone.num_calls(), 1);
    assert_eq!(*clone.call_spec(clone.call_specs_at(0)).unwrap().entry_address(), Address::new(code, 0x2000));
    // The clone's call op reads the clone's own call specification
    let op = clone.call_spec(clone.call_specs_at(0)).unwrap().op();
    assert_eq!(clone.get_call_specs(op, env.arch.spaces()), Some(clone.call_specs_at(0)));
    // and an existing body is refused
    let e = clone.truncated_flow(&mut env, &NoFunctions, &partial, &flow).unwrap_err();
    assert!(e.to_string().contains("pre-existing pcode"));
}

#[test]
fn an_image_with_no_function_fails_cleanly() {
    let Some(dist) = require_ghidra_distribution("flow_empty_image") else { return };
    let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
    let xml = r#"<binaryimage arch="x86:LE:64:default:gcc"><bytechunk space="ram" offset="0x1000" readonly="true">c3</bytechunk></binaryimage>"#;
    let program = XmlTestProgram::from_image(&service, LoadImageXml::new("t.xml", xml).unwrap()).unwrap();
    follow(&program, 0x1000, &NoFunctions, &FlowOptions::default(), None, |fd, env| {
        let shape = check_flow(fd, env.arch.spaces()).unwrap();
        // `ret` is a LOAD of the return address, an INT_ADD of the stack pointer and the RETURN
        assert_eq!((shape.blocks, shape.ops), (1, 3));
        assert_eq!(fd.size(), 1);
    })
    .unwrap();
}

#[test]
fn following_flow_twice_is_a_no_op() {
    let Some(decomp) = xml_program("flow_twice", "x86:LE:64:default:gcc", &[(0x1000, &[0xc3])]) else { return };
    let mut arch = Architecture::from_program(&decomp).unwrap();
    let mut types = factory_with_data_organization(&arch, &decomp);
    let mut db = Database::new(false);
    let glb = db.attach_scope(Scope::new_internal(0, ""), None).unwrap();
    let code = arch.default_code_space();
    let mut env = ProtoEnvMut::new(&mut arch, &mut db, &mut types);
    let (lo, hi) = (Address::new(code, 0), Address::new(code, u64::MAX));
    let mut fd = Funcdata::new(funcid(), "f", "f", glb, Address::new(code, 0x1000), None, 0, &mut env).unwrap();
    fd.follow_flow(&mut env, &NoFunctions, &FlowOptions::default(), lo, hi).unwrap();
    let before = ops_of(&fd);
    fd.follow_flow(&mut env, &NoFunctions, &FlowOptions::default(), lo, hi).unwrap();
    assert_eq!(before, ops_of(&fd));
}

// ------------------------------------------------------------------------------------------
// Heritage over the data tests (D16)
// ------------------------------------------------------------------------------------------

/// Like [`follow`], but the check may change the function (it runs the heritage passes).
fn follow_mut<R>(
    program: &dyn DecompilerProgram,
    entry: u64,
    check: impl FnOnce(&mut Funcdata, &mut FuncEnvMut<'_, '_>) -> R,
) -> CoreResult<R> {
    let mut arch = Architecture::from_program(program)?;
    let mut types = factory_with_data_organization(&arch, program);
    let mut db = Database::new(false);
    let glb = db.attach_scope(Scope::new_internal(0, ""), None)?;
    let code = arch.default_code_space();
    let addr = Address::new(code, entry);
    let mut env = ProtoEnvMut::new(&mut arch, &mut db, &mut types);
    let mut fd = Funcdata::new(funcid(), "func", "func", glb, addr, None, 0, &mut env)?;
    let end = Address::new(code, u64::MAX);
    fd.follow_flow(&mut env, &NoFunctions, &FlowOptions::default(), Address::new(code, 0), end)?;
    Ok(check(&mut fd, &mut env))
}

/// Run the heritage passes of a followed function and check the result is SSA form: no read of
/// a heritaged space is free, every definition dominates its use (for a `MULTIEQUAL` input, the
/// matching predecessor), and each `MULTIEQUAL` has an input per in-edge. Returns the number of
/// `MULTIEQUAL`s.
fn heritage_and_check(fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> Result<usize, String> {
    // ActionUnreachable runs before heritage
    fd.remove_unreachable_blocks(env, false, true).map_err(describe)?;
    fd.build_heritage_info_list(&env.view());
    for _ in 0..2 {
        fd.op_heritage(env).map_err(describe)?;
    }
    fd.graph.ir.verify_integrity().map_err(describe)?;
    let spaces = env.arch.spaces();
    let (obank, vbank, blocks) = (&fd.graph.ir.obank, &fd.graph.ir.vbank, &fd.graph.blocks);
    let mut phis = 0;
    for op in fd.ops_alive() {
        let o = &obank[op];
        let use_block = o.parent().ok_or("op without block")?;
        if o.code() == OpCode::CpuiMultiequal {
            phis += 1;
            if o.num_input() != blocks[use_block].size_in() {
                return Err("MULTIEQUAL with the wrong number of inputs".into());
            }
        }
        for (slot, inp) in o.inputs().iter().enumerate() {
            let Some(vn) = *inp else { continue };
            let v = &vbank[vn];
            if !spaces.space(v.space()).is_heritaged() || v.is_annotation() || v.is_constant() {
                continue; // code references and the like are not data-flow
            }
            if !(v.is_written() || v.is_input()) {
                return Err(format!("free read of {:?} in slot {slot} of {:?}", v.addr(), o.code()));
            }
            let Some(def) = v.def() else { continue };
            let def_block = obank[def].parent().ok_or("definition without block")?;
            let at = if o.code() == OpCode::CpuiMultiequal { blocks[use_block].in_block(slot) } else { use_block };
            if !blocks.dominates(def_block, at) {
                return Err(format!("definition of {:?} does not dominate its use", v.addr()));
            }
        }
    }
    Ok(phis)
}

#[test]
fn heritage_over_the_x86_64_functions_of_the_data_tests() {
    let Some(dist) = require_ghidra_distribution("heritage_over_the_x86_64_functions_of_the_data_tests") else { return };
    let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
    let (mut functions, mut phis) = (0usize, 0usize);
    let mut failures: Vec<String> = Vec::new();
    for file in datatest_files() {
        let name = file.file_name().unwrap().to_string_lossy().to_string();
        let collection = FunctionTestCollection::load_test(&file).unwrap();
        if !collection.image().arch_type().starts_with("x86:LE:64") {
            continue;
        }
        let image = FunctionTestCollection::load_test(&file).unwrap().into_image();
        let Ok(mut program) = XmlTestProgram::from_image(&service, image) else { continue };
        for c in collection.script_contexts() {
            program.set_context(&c.name, c.value, &c.space, c.first, c.last).unwrap();
        }
        if Architecture::from_program(&program).is_err() {
            continue;
        }
        for addr in entry_points(&collection, &program) {
            functions += 1;
            match follow_mut(&program, addr.offset, heritage_and_check).map_err(describe).and_then(|r| r) {
                Ok(n) => phis += n,
                Err(e) => failures.push(format!("{name} at {:#x}: {e}", addr.offset)),
            }
        }
    }
    eprintln!("heritage ran on {functions} x86-64 data-test functions, placing {phis} MULTIEQUALs");
    assert!(functions > 30, "only {functions} x86-64 functions found");
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}

// ------------------------------------------------------------------------------------------
// Merging over the data tests (DM)
// ------------------------------------------------------------------------------------------

/// Run flow, heritage and the merge actions in the order of the `merge` group of the universal
/// action (required merges, `COPY`s, the trim clean-up, speculative merges, internal copies) and
/// check that every variable has no cover intersection that is not a copy shadow, and that the
/// inputs and output of every `MULTIEQUAL` and `INDIRECT` share a variable. Returns the number of
/// marker ops and the number of `COPY`s the trimming added.
fn merge_and_check(fd: &mut Funcdata, env: &mut FuncEnvMut<'_, '_>) -> Result<(usize, usize), String> {
    fd.remove_unreachable_blocks(env, false, true).map_err(describe)?;
    fd.build_heritage_info_list(&env.view());
    for _ in 0..2 {
        fd.op_heritage(env).map_err(describe)?;
    }
    fd.set_high_level(&env.view()).map_err(describe)?;
    let ops = env.arch.build_type_ops(env.types);
    fd.merge_addr_tied(env).map_err(|e| format!("mergeAddrTied: {}", describe(e)))?;
    fd.group_partials(&env.view()).map_err(describe)?;
    fd.merge_marker(env).map_err(|e| format!("mergeMarker: {}", describe(e)))?;
    let trims = fd.merge_state().copy_trims().len();
    fd.merge_multi_entry(env).map_err(describe)?;
    fd.merge_opcode(&env.view(), OpCode::CpuiCopy).map_err(describe)?;
    fd.process_copy_trims(env).map_err(|e| format!("processCopyTrims: {}", describe(e)))?;
    fd.merge_adjacent(env, &ops).map_err(describe)?;
    fd.merge_by_datatype(&env.view()).map_err(describe)?;
    fd.mark_internal_copies(&env.view()).map_err(|e| format!("markInternalCopies: {}", describe(e)))?;
    fd.verify_high_covers().map_err(|e| format!("verifyHighCovers: {}", describe(e)))?;
    fd.graph.ir.verify_integrity().map_err(describe)?;
    let (obank, vbank) = (&fd.graph.ir.obank, &fd.graph.ir.vbank);
    let mut markers = 0;
    for op in fd.ops_alive() {
        let o = &obank[op];
        if !o.is_marker() || o.is_indirect_creation() {
            continue;
        }
        markers += 1;
        let out_high = vbank[o.output().ok_or("marker without output")?].high();
        let ninputs = if o.code() == OpCode::CpuiIndirect { 1 } else { o.num_input() };
        for i in 0..ninputs {
            let vn = o.input(i).ok_or("marker with an empty input")?;
            if vbank[vn].high() != out_high {
                return Err(format!("{:?} input {i} is not in the variable of its output", o.code()));
            }
        }
    }
    Ok((markers, trims))
}

#[test]
fn merging_the_x86_64_functions_of_the_data_tests() {
    let Some(dist) = require_ghidra_distribution("merging_the_x86_64_functions_of_the_data_tests") else { return };
    let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
    let (mut functions, mut markers, mut trims) = (0usize, 0usize, 0usize);
    let mut failures: Vec<String> = Vec::new();
    for file in datatest_files() {
        let name = file.file_name().unwrap().to_string_lossy().to_string();
        let collection = FunctionTestCollection::load_test(&file).unwrap();
        if !collection.image().arch_type().starts_with("x86:LE:64") {
            continue;
        }
        let image = FunctionTestCollection::load_test(&file).unwrap().into_image();
        let Ok(mut program) = XmlTestProgram::from_image(&service, image) else { continue };
        for c in collection.script_contexts() {
            program.set_context(&c.name, c.value, &c.space, c.first, c.last).unwrap();
        }
        if Architecture::from_program(&program).is_err() {
            continue;
        }
        for addr in entry_points(&collection, &program) {
            functions += 1;
            match follow_mut(&program, addr.offset, merge_and_check).map_err(describe).and_then(|r| r) {
                Ok((m, t)) => {
                    markers += m;
                    trims += t;
                }
                Err(e) => failures.push(format!("{name} at {:#x}: {e}", addr.offset)),
            }
        }
    }
    eprintln!("merged {functions} x86-64 data-test functions: {markers} marker ops, {trims} trim COPYs");
    assert!(functions > 30, "only {functions} x86-64 functions found");
    assert!(failures.is_empty(), "{} failures:\n{}", failures.len(), failures.join("\n"));
}
