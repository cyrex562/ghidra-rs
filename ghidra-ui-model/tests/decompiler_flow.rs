//! Flow generation (`ghidra_rs::decompiler::core::flow`) over a real imported ELF: for every function
//! of `funcs-O0` that stock Ghidra found, follow flow from the entry point and compare with
//! Ghidra's answer (the function body in `funcs-O0.ghidra-functions.tsv`) and with the
//! instruction-level control-flow graph built from `objdump` (`funcs-O0.insns.txt`):
//!
//! * the instructions flow visited are exactly the instructions of Ghidra's body;
//! * the basic blocks start at the leaders of the instruction-level graph, and have its edges;
//! * a call gets a call specification, a call to a no-return function ends its block.
//!
//! An indirect jump (`deregister_tm_clones` ends in one) has no jump table to recover: as in C++ it
//! becomes a call and a halt, which the expected graph below accounts for.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution;
use ghidra_rs::decompiler::core::address::Address;
use ghidra_rs::decompiler::core::arch::{Architecture, ProgramDbDecompilerProgram};
use ghidra_rs::decompiler::core::database::{Database, FuncId, Scope};
use ghidra_rs::decompiler::core::error::CoreResult;
use ghidra_rs::decompiler::core::flow::{FlowCallee, FlowCx, FlowFunctions, FlowInfo, FlowOptions};
use ghidra_rs::decompiler::core::fspec::{FuncProto, ProtoEnvMut};
use ghidra_rs::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use ghidra_rs::decompiler::core::types::{CoreTypeSet, TypeEnvironment, TypeFactory};
use ghidra_rs::decompiler::opcodes::op_code::OpCode;
use ghidra_ui_model::program_import::{import_elf, AnalysisMode};

fn fixture(name: &str) -> PathBuf {
    ghidra_rs::app::decompiler::decomp_interface::deterministic_decompile_limits();
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ghidra-rs/tests/fixtures/elf").join(name)
}

/// A function of Ghidra's export.
#[derive(Debug)]
struct GoldFunction {
    entry: u64,
    name: String,
    is_thunk: bool,
    no_return: bool,
    body: Vec<(u64, u64)>,
}

fn hex(s: &str) -> u64 {
    u64::from_str_radix(s, 16).unwrap_or_else(|_| panic!("bad hex {s}"))
}

fn golden_functions(name: &str) -> Vec<GoldFunction> {
    let text = std::fs::read_to_string(fixture(&format!("{name}.ghidra-functions.tsv"))).unwrap();
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            GoldFunction {
                entry: hex(f[0]),
                name: f[1].to_string(),
                is_thunk: f[2] == "true",
                no_return: f[4] == "true",
                body: f[5]
                    .split(',')
                    .map(|r| {
                        let (a, b) = r.split_once('-').unwrap();
                        (hex(a), hex(b))
                    })
                    .collect(),
            }
        })
        .collect()
}

/// One instruction of the objdump listing.
#[derive(Debug, Clone)]
struct Insn {
    len: u64,
    mnemonic: String,
    target: Option<u64>,
}

fn objdump_instructions(name: &str) -> BTreeMap<u64, Insn> {
    let text = std::fs::read_to_string(fixture(&format!("{name}.insns.txt"))).unwrap();
    text.lines()
        .filter(|l| !l.is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (hex(f[0]), Insn { len: f[1].parse().unwrap(), mnemonic: f[2].to_string(), target: (f[3] != "-").then(|| hex(f[3])) })
        })
        .collect()
}

/// The functions Ghidra knows, as flow's view of the other functions of the program.
struct GoldTable(Vec<(Address, String, bool)>);

impl FlowFunctions for GoldTable {
    fn query_function(&self, _env: &mut FuncEnvMut<'_, '_>, addr: &Address) -> CoreResult<Option<FlowCallee>> {
        Ok(self.0.iter().find(|(a, _, _)| a == addr).map(|(a, name, no_return)| {
            let mut proto = FuncProto::new();
            proto.set_no_return(*no_return);
            FlowCallee { id: FuncId::default(), address: *a, display_name: name.clone(), proto }
        }))
    }
}

fn is_jump(m: &str) -> bool {
    m.starts_with('J')
}

/// The leaders of the instruction-level graph of the function: the instructions that start a
/// basic block, and the number of edges, given the instructions of its body.
fn leaders_and_edges(
    body: &BTreeMap<u64, Insn>,
    entry: u64,
    noreturn: &BTreeSet<u64>,
) -> (BTreeSet<u64>, usize) {
    let mut leaders = BTreeSet::from([entry]);
    let next = |a: u64| a + body[&a].len;
    for (&a, i) in body {
        if is_jump(&i.mnemonic) {
            if let Some(t) = i.target {
                leaders.insert(t);
            }
            leaders.insert(next(a));
        } else if i.mnemonic == "HLT" {
            // x86 `hlt` is p-code `goto inst_start`: a block of its own, looping on itself
            leaders.insert(a);
            leaders.insert(next(a));
        } else if i.mnemonic == "RET" || (i.mnemonic == "CALL" && i.target.is_some_and(|t| noreturn.contains(&t))) {
            leaders.insert(next(a));
        }
    }
    leaders.retain(|l| body.contains_key(l));
    // edges: from the last instruction of each block
    let mut edges = 0;
    for &l in &leaders {
        let mut a = l;
        loop {
            let i = &body[&a];
            let n = next(a);
            let ends = is_jump(&i.mnemonic)
                || i.mnemonic == "HLT"
                || i.mnemonic == "RET"
                || (i.mnemonic == "CALL" && i.target.is_some_and(|t| noreturn.contains(&t)));
            if ends {
                edges += match i.mnemonic.as_str() {
                    "HLT" => 1,
                    // an indirect jump has no table: it is truncated into a call and a halt
                    "JMP" => usize::from(i.target.is_some()),
                    "RET" => 0,
                    "CALL" => 0,
                    _ => 2,
                };
                break;
            }
            if leaders.contains(&n) || !body.contains_key(&n) {
                edges += usize::from(body.contains_key(&n)); // falls into the next block
                break;
            }
            a = n;
        }
    }
    (leaders, edges)
}

struct Followed {
    visited: BTreeMap<u64, i32>,
    block_starts: BTreeSet<u64>,
    edges: usize,
    num_blocks: usize,
    calls: Vec<(u64, Option<u64>, OpCode)>,
    ops: Vec<(u64, OpCode)>,
    warnings: Vec<String>,
}

fn follow(decomp: &ProgramDbDecompilerProgram<'_>, entry: u64, table: &GoldTable) -> Followed {
    let mut arch = Architecture::from_program(decomp).unwrap();
    let mut types = TypeFactory::new(TypeEnvironment::from_spaces(arch.spaces()).unwrap());
    types.setup_sizes();
    types.setup_core_types(CoreTypeSet::Sleigh).unwrap();
    let mut db = Database::new(false);
    let glb = db.attach_scope(Scope::new_internal(0, ""), None).unwrap();
    let code = arch.default_code_space();
    let mut env = ProtoEnvMut::new(&mut arch, &mut db, &mut types);
    let addr = Address::new(code, entry);
    let mut fd = Funcdata::new(FuncId::default(), "func", "func", glb, addr, None, 0, &mut env).unwrap();
    let mut flow = FlowInfo::new(addr, false, &FlowOptions::default());
    flow.set_range(Address::new(code, 0), Address::new(code, u64::MAX));
    {
        let mut cx = FlowCx { fd: &mut fd, env: &mut env, funcs: table, jump_root: None };
        flow.generate_ops(&mut cx).unwrap();
        flow.generate_blocks(&mut cx).unwrap();
    }
    let obank = &fd.graph.ir.obank;
    let blocks = &fd.graph.blocks;
    let comps = blocks.components(fd.basic_blocks()).to_vec();
    let mut block_starts = BTreeSet::new();
    let (mut edges, mut num_blocks) = (0, 0);
    for &b in &comps {
        let Some(first) = blocks.iter_ops(b, obank).next() else { continue }; // the empty entry block
        num_blocks += 1;
        block_starts.insert(obank[first].addr().offset);
        edges += blocks[b].size_out();
    }
    let spaces = env.arch.spaces();
    let calls = obank
        .iter_alive()
        .filter(|&o| matches!(obank[o].code(), OpCode::CpuiCall | OpCode::CpuiCallind))
        .map(|o| {
            let id = fd.get_call_specs(o, spaces).expect("a call specification");
            let target = fd.call_spec(id).map(|c| *c.entry_address()).filter(|a| !a.is_invalid()).map(|a| a.offset);
            (obank[o].addr().offset, target, obank[o].code())
        })
        .collect();
    Followed {
        visited: flow.visited_instructions().map(|(a, n)| (a.offset, n)).collect(),
        block_starts,
        edges,
        num_blocks,
        calls,
        ops: obank.iter_alive().map(|o| (obank[o].addr().offset, obank[o].code())).collect(),
        warnings: fd.warnings().iter().map(|w| w.text.clone()).collect(),
    }
}

#[test]
fn flow_over_the_x86_64_elf_functions_matches_ghidra() {
    let Some(dist) = require_ghidra_distribution("flow_over_the_x86_64_elf_functions_matches_ghidra") else { return };
    let imported = import_elf(&fixture("funcs-O0"), &dist, AnalysisMode::Default).unwrap();
    let program = imported.live.as_ref().expect("a live program").program();
    let decomp = ProgramDbDecompilerProgram::new(program).unwrap();
    let code = Architecture::from_program(&decomp).unwrap().default_code_space();

    let gold = golden_functions("funcs-O0");
    let insns = objdump_instructions("funcs-O0");
    let table = GoldTable(gold.iter().map(|f| (Address::new(code, f.entry), f.name.clone(), f.no_return)).collect());
    let noreturn: BTreeSet<u64> = gold.iter().filter(|f| f.no_return).map(|f| f.entry).collect();

    let (mut followed, mut compared_blocks) = (0, 0);
    for f in gold.iter().filter(|f| !f.is_thunk) {
        let in_body = |a: u64| f.body.iter().any(|&(lo, hi)| a >= lo && a <= hi);
        let body: BTreeMap<u64, Insn> = insns.iter().filter(|(&a, _)| in_body(a)).map(|(&a, i)| (a, i.clone())).collect();
        if body.is_empty() {
            continue; // `_init`, `_fini`: objdump's listing covers only `.text`
        }
        let got = follow(&decomp, f.entry, &table);
        followed += 1;

        // The instructions visited are the instructions of Ghidra's body
        let visited: BTreeSet<u64> = got.visited.keys().copied().collect();
        let expected: BTreeSet<u64> = body.keys().copied().collect();
        assert_eq!(visited, expected, "{}: instructions", f.name);
        for (&a, &len) in &got.visited {
            assert_eq!(len as u64, body[&a].len, "{}: length of the instruction at {a:#x}", f.name);
        }

        // The basic blocks and their edges are those of the instruction-level graph. A block that
        // starts at an instruction without p-code (endbr64, nop) starts at the next with p-code.
        let (leaders, edges) = leaders_and_edges(&body, f.entry, &noreturn);
        let has_ops: BTreeSet<u64> = got.ops.iter().map(|o| o.0).collect();
        let normalized: BTreeSet<u64> = leaders
            .iter()
            .map(|&l| *has_ops.range(l..).next().unwrap_or_else(|| panic!("{}: no ops from {l:#x}", f.name)))
            .collect();
        assert_eq!(got.block_starts, normalized, "{}: block starts", f.name);
        assert_eq!(got.num_blocks, leaders.len(), "{}: block count", f.name);
        // Every edge is accounted for, plus the edge of the empty entry block that a function
        // whose entry is a branch target gets
        let entry_is_target = body.values().any(|i| is_jump(&i.mnemonic) && i.target == Some(f.entry));
        assert_eq!(got.edges, edges + usize::from(entry_is_target), "{}: edges", f.name);
        compared_blocks += got.num_blocks;

        // Calls: one call specification each, with the entry address of a direct call
        let expected_calls: Vec<(u64, Option<u64>)> = body
            .iter()
            .filter(|(_, i)| i.mnemonic == "CALL" || (i.mnemonic == "JMP" && i.target.is_none()))
            .map(|(&a, i)| (a, i.target))
            .collect();
        let got_calls: Vec<(u64, Option<u64>)> = got.calls.iter().map(|c| (c.0, c.1)).collect();
        assert_eq!(got_calls, expected_calls, "{}: calls", f.name);
    }
    eprintln!("flow followed {followed} functions of funcs-O0, {compared_blocks} basic blocks compared");
    assert!(followed >= 10 && compared_blocks > 20);
}
