//! The decompiler pipeline (`ghidra_rs::decompiler::core::actions`: flow, heritage and the
//! simplification actions) over a real imported x86-64 ELF: every function of `funcs-O0` that stock
//! Ghidra found is run through the `jumptable` and `decompile` roots, and the p-code of a small
//! function is printed after simplification.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution;
use ghidra_rs::decompiler::core::actions::{run_root, standard_database};
use ghidra_rs::decompiler::core::address::Address;
use ghidra_rs::decompiler::core::arch::{Architecture, ProgramDbDecompilerProgram};
use ghidra_rs::decompiler::core::database::{Database, FuncId, Scope};
use ghidra_rs::decompiler::core::error::CoreResult;
use ghidra_rs::decompiler::core::flow::{FlowCallee, FlowFunctions, FlowOptions};
use ghidra_rs::decompiler::core::fspec::{FuncProto, ProtoEnvMut};
use ghidra_rs::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use ghidra_rs::decompiler::core::types::{CoreTypeSet, TypeEnvironment, TypeFactory};
use ghidra_rs::decompiler::opcodes::op_code::OpCode;
use ghidra_ui_model::program_import::{import_elf, AnalysisMode};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ghidra-rs/tests/fixtures/elf").join(name)
}

struct GoldFunction {
    entry: u64,
    name: String,
    is_thunk: bool,
    no_return: bool,
}

fn golden_functions(name: &str) -> Vec<GoldFunction> {
    let text = std::fs::read_to_string(fixture(&format!("{name}.ghidra-functions.tsv"))).unwrap();
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            GoldFunction {
                entry: u64::from_str_radix(f[0], 16).unwrap(),
                name: f[1].to_string(),
                is_thunk: f[2] == "true",
                no_return: f[4] == "true",
            }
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

struct Result1 {
    ops_before: usize,
    ops_after: usize,
    skipped: Vec<String>,
    listing: String,
    /// The structured block tree and the high-level variables (only for the `decompile` root).
    structured: String,
}

fn run(
    decomp: &ProgramDbDecompilerProgram<'_>,
    entry: u64,
    table: &Arc<GoldTable>,
    root: &str,
) -> Result<Result1, String> {
    let mut arch = Architecture::from_program(decomp).map_err(|e| e.to_string())?;
    let mut types = TypeFactory::new(TypeEnvironment::from_spaces(arch.spaces()).map_err(|e| e.to_string())?);
    types.setup_sizes();
    types.setup_core_types(CoreTypeSet::Sleigh).map_err(|e| e.to_string())?;
    let mut db = Database::new(false);
    let glb = db.attach_scope(Scope::new_internal(0, ""), None).map_err(|e| e.to_string())?;
    let code = arch.default_code_space();
    let addr = Address::new(code, entry);
    let mut adb = standard_database(&arch, table.clone(), FlowOptions::default()).map_err(|e| e.to_string())?;
    let mut env = ProtoEnvMut::new(&mut arch, &mut db, &mut types);
    let mut fd = Funcdata::new(FuncId::default(), "func", "func", glb, addr, None, 0, &mut env).map_err(|e| e.to_string())?;
    let report = run_root(&mut adb, root, &mut fd, &mut env).map_err(|e| e.to_string())?;
    fd.graph.ir.verify_integrity().map_err(|e| e.to_string())?;
    let ops_after = fd.ops_alive().count();
    let ops = env.arch.build_type_ops(env.types);
    let mut listing = String::new();
    fd.print_raw(&mut env, &ops, &mut listing).map_err(|e| e.to_string())?;
    let mut structured = String::new();
    if root == "decompile" {
        fd.verify_high_covers().map_err(|e| format!("verify_high_covers: {e}"))?;
        let sblocks = fd.structure();
        if fd.graph.blocks.graph_size(sblocks) == 0 {
            return Err("no structured block tree".to_string());
        }
        fd.graph.blocks.print_tree(sblocks, 0, env.arch.spaces(), &mut structured).map_err(|e| e.to_string())?;
        let view = env.view();
        let ids: Vec<_> = fd.highs.ids().collect();
        structured.push_str("---- high-level variables ----
");
        for h in ids {
            if fd.highs[h].num_instances() == 0 {
                continue;
            }
            let ty = fd.high_type_of(&view, h).map_err(|e| e.to_string())?;
            let name = match fd.high_symbol(&view, h).map_err(|e| e.to_string())? {
                Some(sym) => env.db.symbol(sym).name().to_string(),
                None => "(implied)".to_string(),
            };
            let rep = fd.highs.name_representative(h, &fd.graph.ir.vbank, env.arch.spaces()).map_err(|e| e.to_string())?;
            let rv = &fd.graph.ir.vbank[rep];
            structured.push_str(&format!(
                "{name:<14} {:<12} {} instance(s), {} bytes at {:?}
",
                env.types.get(ty).name(),
                fd.highs[h].num_instances(),
                rv.size(),
                rv.addr(),
            ));
        }
    }
    Ok(Result1 { ops_before: 0, ops_after, skipped: report.skipped, listing, structured })
}

#[test]
fn the_roots_run_over_the_x86_64_elf_functions() {
    let Some(dist) = require_ghidra_distribution("the_roots_run_over_the_x86_64_elf_functions") else { return };
    let imported = import_elf(&fixture("funcs-O0"), &dist, AnalysisMode::Default).unwrap();
    let program = imported.live.as_ref().expect("a live program").program();
    let decomp = ProgramDbDecompilerProgram::new(program).unwrap();
    let code = Architecture::from_program(&decomp).unwrap().default_code_space();
    let gold = golden_functions("funcs-O0");
    let table = Arc::new(GoldTable(gold.iter().map(|f| (Address::new(code, f.entry), f.name.clone(), f.no_return)).collect()));

    for root in ["jumptable", "decompile"] {
        let (mut ran, mut failed) = (0, Vec::new());
        let mut smallest: Option<(usize, String, String)> = None;
        let mut one_structured = String::new();
        let mut skipped = Vec::new();
        for f in gold.iter().filter(|f| !f.is_thunk) {
            match run(&decomp, f.entry, &table, root) {
                Ok(r) => {
                    ran += 1;
                    let _ = r.ops_before;
                    skipped = r.skipped;
                    if r.ops_after > 12 && smallest.as_ref().map_or(true, |s| r.ops_after < s.0) {
                        smallest = Some((r.ops_after, f.name.clone(), r.listing));
                        one_structured = r.structured;
                    }
                }
                Err(e) => failed.push(format!("{}: {e}", f.name)),
            }
        }
        eprintln!("root {root}: {ran} functions of funcs-O0 ran, {} failed; skipped classes: {skipped:?}", failed.len());
        for f in &failed {
            eprintln!("  FAIL {f}");
        }
        if let Some((n, name, listing)) = smallest {
            eprintln!("---- {name} after root {root} ({n} ops) ----\n{listing}");
            if root == "decompile" {
                eprintln!("---- {name}: structured block tree ----\n{one_structured}");
            }
        }
        assert!(ran >= 10, "only {ran} functions ran");
        assert!(failed.is_empty(), "{} failures for root {root}", failed.len());
    }
    let _ = OpCode::CpuiCopy;
}
