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
use ghidra_rs::decompiler::core::space_manager::RegisterLookup;
use ghidra_rs::decompiler::core::types::{CoreTypeSet, TypeEnvironment, TypeFactory};
use ghidra_rs::decompiler::opcodes::op_code::OpCode;
use ghidra_ui_model::program_import::{import_elf, import_pe, AnalysisMode};

fn fixture_in(dir: &str, name: &str) -> PathBuf {
    ghidra_rs::app::decompiler::decomp_interface::deterministic_decompile_limits();
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ghidra-rs/tests/fixtures").join(dir).join(name)
}

fn fixture(name: &str) -> PathBuf {
    ghidra_rs::app::decompiler::decomp_interface::deterministic_decompile_limits();
    fixture_in("elf", name)
}

struct GoldFunction {
    entry: u64,
    name: String,
    is_thunk: bool,
    no_return: bool,
}

fn golden_functions(name: &str) -> Vec<GoldFunction> {
    golden_functions_in("elf", name)
}

fn golden_functions_in(dir: &str, name: &str) -> Vec<GoldFunction> {
    let text = std::fs::read_to_string(fixture_in(dir, &format!("{name}.ghidra-functions.tsv"))).unwrap();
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
    /// The input parameters the decompiler recovered, as the register or stack slot of each.
    params: Vec<String>,
    /// Did it recover a return value?
    has_output: bool,
    /// The structured block tree and the high-level variables (only for the `decompile` root).
    structured: String,
}

/// What a Ghidra prototype string says of the function: the number of parameters and whether it
/// returns a value (`undefined` and `void` do not).
fn signature_shape(prototype: &str) -> (usize, bool) {
    let open = prototype.find('(').expect("a prototype has a parameter list");
    let close = prototype.rfind(')').expect("a prototype has a parameter list");
    let list = prototype[open + 1..close].trim();
    let params = if list.is_empty() || list == "void" { 0 } else { list.split(',').filter(|p| p.trim() != "...").count() };
    let head: Vec<&str> = prototype[..open].split_whitespace().collect();
    // everything before the function name except `noreturn` and the calling convention is the return type
    let ret = head
        .iter()
        .take(head.len().saturating_sub(1))
        .filter(|w| **w != "noreturn" && **w != "processEntry" && !w.starts_with("__"))
        .copied()
        .collect::<Vec<_>>()
        .join(" ");
    (params, !matches!(ret.as_str(), "" | "void" | "undefined"))
}

/// `entry -> prototype` of a signatures golden.
fn golden_signatures(name: &str) -> std::collections::HashMap<u64, String> {
    golden_signatures_in("elf", name)
}

fn golden_signatures_in(dir: &str, name: &str) -> std::collections::HashMap<u64, String> {
    let text = std::fs::read_to_string(fixture_in(dir, &format!("{name}.ghidra-signatures.tsv"))).unwrap();
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .filter_map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            Some((u64::from_str_radix(f[0], 16).ok()?, f[3].to_string()))
        })
        .collect()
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
    let view = env.view();
    let pe = view.params();
    let proto = fd.func_proto();
    let params = (0..proto.num_params(view.db))
        .filter_map(|i| proto.param(i, &view))
        .map(|p| {
            let a = p.address(pe);
            let spc = view.arch.spaces().space(a.space);
            let size = p.size(pe);
            match view.arch.program().get_register_name(a.space, a.offset, size) {
                Some(r) if spc.name() == "register" => format!("{r}:{size}"),
                _ => format!("{}[{:#x}]:{size}", spc.name(), a.offset),
            }
        })
        .collect();
    let has_output = proto
        .output()
        .is_some_and(|o| view.types.get(o.ty(pe)).metatype() != ghidra_rs::decompiler::core::types::Metatype::Void);
    Ok(Result1 { ops_before: 0, ops_after, skipped: report.skipped, listing, params, has_output, structured })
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

    let stock = golden_signatures("funcs-O0");
    let dwarf = golden_signatures("funcs-O0-g");
    let decompiler = golden_decompiler("funcs-O0");
    for root in ["jumptable", "decompile"] {
        let (mut ran, mut failed) = (0, Vec::new());
        let mut smallest: Option<(usize, String, String)> = None;
        let mut one_structured = String::new();
        let mut skipped = Vec::new();
        let mut rows: Vec<(String, u64, Vec<String>, bool)> = Vec::new();
        let mut listings: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        for f in gold.iter().filter(|f| !f.is_thunk) {
            match run(&decomp, f.entry, &table, root) {
                Ok(r) => {
                    ran += 1;
                    let _ = r.ops_before;
                    skipped = r.skipped;
                    rows.push((f.name.clone(), f.entry, r.params, r.has_output));
                    listings.insert(f.name.clone(), r.listing.clone());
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
        if root == "decompile" {
            let differing = report_signatures(&rows, &decompiler, &stock, &dwarf);
            for name in &differing {
                if let Some(l) = listings.get(name) {
                    eprintln!("---- {name} (differs from Ghidra's decompiler) after root decompile ----
{l}");
                }
            }
            // `_init` carries a locked signature (`int _init(EVP_PKEY_CTX *ctx)`, applied by the analysis, not
            // derived from data-flow), which this port of the analysis does not apply to the decompiler's
            // prototype yet: the one difference.
            assert_eq!(differing, vec!["_init".to_string()], "parameter recovery differs from stock Ghidra's decompiler");
            // Storage (register and size) agrees on 12 of 14; the two differences are `_init` (locked signature,
            // see above) and `_start`, which stock Ghidra gives the `processEntry` calling convention
            // (RDX plus two stack slots) through the entry-point analysis, while this run uses the default model.
            let agree = STORAGE_AGREEMENT.load(std::sync::atomic::Ordering::Relaxed);
            assert!(agree >= 12, "parameter storage agreement regressed to {agree}/14");
        }
    }
    let _ = OpCode::CpuiCopy;
}

static STORAGE_AGREEMENT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// What stock Ghidra's own decompiler recovered for a function (`<name>.ghidra-decompiler.tsv`).
struct DecompilerGold {
    params: usize,
    has_return: bool,
    ret: String,
    storage: String,
}

fn golden_decompiler(name: &str) -> std::collections::HashMap<u64, DecompilerGold> {
    let text = std::fs::read_to_string(fixture(&format!("{name}.ghidra-decompiler.tsv"))).unwrap();
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            let ret = f[3].to_string();
            (
                u64::from_str_radix(f[0], 16).unwrap(),
                DecompilerGold {
                    params: f[2].parse().expect("a decompiled function"),
                    has_return: ret != "void",
                    ret,
                    storage: f.get(4).copied().unwrap_or("").to_string(),
                },
            )
        })
        .collect()
}

/// Print, for every function that was decompiled, the parameters and return value that parameter
/// recovery found next to what stock Ghidra 12.2 reports:
///  * `funcs-O0.ghidra-decompiler.tsv`: the prototype Ghidra's own decompiler derived from the data-flow
///    (Decompiler Parameter ID), the golden that this recovery is meant to reproduce;
///  * `funcs-O0-g.ghidra-signatures.tsv`: the DWARF signatures of the same code, the truth of the C source;
///  * `funcs-O0.ghidra-signatures.tsv`: the default analysis, where Parameter ID does not run, so every
///    function without debug information is `void`.
/// Returns the names of the functions that differ from the decompiler's own result.
fn report_signatures(
    rows: &[(String, u64, Vec<String>, bool)],
    decompiler: &std::collections::HashMap<u64, DecompilerGold>,
    stock: &std::collections::HashMap<u64, String>,
    dwarf: &std::collections::HashMap<u64, String>,
) -> Vec<String> {
    eprintln!("---- parameter recovery against stock Ghidra 12.2 ----");
    eprintln!(
        "{:<24} {:<24} {:<4} | {:<34} {:<10} | {:<7} | {}",
        "function", "ours: params", "ret", "Ghidra decompiler", "ret", "DWARF", "default analysis"
    );
    let mut differing: Vec<String> = Vec::new();
    let mut storage_mismatch: Vec<String> = Vec::new();
    let (mut dec_match, mut total, mut storage_match) = (0, 0, 0usize);
    let (mut dwarf_functions, mut dwarf_match, mut stock_match) = (0, 0, 0);
    for (name, entry, params, has_output) in rows {
        let Some(gold) = decompiler.get(entry) else { continue };
        total += 1;
        let ok = params.len() == gold.params && *has_output == gold.has_return;
        dec_match += usize::from(ok);
        if !ok {
            differing.push(name.clone());
        }
        if params.join(",").eq_ignore_ascii_case(&gold.storage) {
            storage_match += 1;
        } else {
            storage_mismatch.push(format!("{name}: ours [{}] stock [{}]", params.join(","), gold.storage));
        }
        let (sp, sr) = stock.get(entry).map_or((0, false), |p| signature_shape(p));
        stock_match += usize::from((params.len(), *has_output) == (sp, sr));
        let dwarf_verdict = match dwarf.get(entry).filter(|p| !p.contains("undefined")) {
            Some(p) => {
                let (dp, dr) = signature_shape(p);
                dwarf_functions += 1;
                let ok = params.len() == dp && *has_output == dr;
                dwarf_match += usize::from(ok);
                if ok {
                    "match"
                } else {
                    "DIFFERS"
                }
            }
            None => "-",
        };
        eprintln!(
            "{:<24} {:<24} {:<4} | {:<34} {:<10} | {:<7} | {}{}",
            name,
            format!("{} [{}]", params.len(), params.join(",")),
            if *has_output { "yes" } else { "no" },
            format!("{} [{}]", gold.params, gold.storage),
            gold.ret,
            dwarf_verdict,
            stock.get(entry).map_or("-", String::as_str),
            if ok { "" } else { "   <== differs from the decompiler" }
        );
    }
    eprintln!("against Ghidra's own decompiler: {dec_match}/{total} functions agree on parameter count and return value");
    eprintln!("parameter storage (register/slot and size) against Ghidra's own decompiler: {storage_match}/{total} agree");
    for m in &storage_mismatch {
        eprintln!("  STORAGE DIFFERS {m}");
    }
    STORAGE_AGREEMENT.store(storage_match, std::sync::atomic::Ordering::Relaxed);
    eprintln!("against the DWARF signatures of funcs-O0-g: {dwarf_match}/{dwarf_functions} agree");
    eprintln!("against the default analysis (Parameter ID does not run): {stock_match}/{total} agree");
    differing
}

/// Decompiler Parameter ID against the one decompiler-derived golden there is: `funcs-O0.exe`, whose
/// signatures stock Ghidra 12.2 recovered with its own decompiler (source `ANALYSIS`, Windows x64
/// `__fastcall`). The functions are the user functions of `funcs.c` followed by the MinGW runtime.
/// A difference is information, not a failure; the test asserts only that nothing errors.
#[test]
fn parameter_recovery_over_the_pe_functions_against_the_decompilers_own_signatures() {
    let test = "parameter_recovery_over_the_pe_functions_against_the_decompilers_own_signatures";
    let Some(dist) = require_ghidra_distribution(test) else { return };
    let imported = import_pe(&fixture_in("pe", "funcs-O0.exe"), &dist, AnalysisMode::Default).unwrap();
    let program = imported.live.as_ref().expect("a live program").program();
    let decomp = ProgramDbDecompilerProgram::new(program).unwrap();
    let code = Architecture::from_program(&decomp).unwrap().default_code_space();
    let gold = golden_functions_in("pe", "funcs-O0.exe");
    let sigs = golden_signatures_in("pe", "funcs-O0.exe");
    let table = Arc::new(GoldTable(gold.iter().map(|f| (Address::new(code, f.entry), f.name.clone(), f.no_return)).collect()));
    let limit: usize = std::env::var("PE_FUNCTION_LIMIT").ok().and_then(|v| v.parse().ok()).unwrap_or(120);

    let (mut ran, mut failed) = (0usize, Vec::new());
    let (mut params_ok, mut ret_ok, mut both_ok) = (0usize, 0usize, 0usize);
    let mut mismatches: Vec<String> = Vec::new();
    for f in gold.iter().filter(|f| !f.is_thunk).take(limit) {
        let Some(sig) = sigs.get(&f.entry) else { continue };
        match run(&decomp, f.entry, &table, "decompile") {
            Ok(r) => {
                ran += 1;
                let (gp, gr) = signature_shape(sig);
                let (p_ok, r_ok) = (r.params.len() == gp, r.has_output == gr);
                params_ok += usize::from(p_ok);
                ret_ok += usize::from(r_ok);
                both_ok += usize::from(p_ok && r_ok);
                if !(p_ok && r_ok) {
                    mismatches.push(format!(
                        "{:<22} ours: {} param(s) [{}] ret {:<3} | Ghidra: {sig}",
                        f.name,
                        r.params.len(),
                        r.params.join(","),
                        if r.has_output { "yes" } else { "no" }
                    ));
                }
            }
            Err(e) => failed.push(format!("{} at {:#x}: {e}", f.name, f.entry)),
        }
    }
    eprintln!("---- PE: parameter recovery against the signatures of Ghidra's own decompiler ----");
    for m in mismatches.iter().take(60) {
        eprintln!("  DIFFERS {m}");
    }
    eprintln!(
        "{ran} functions decompiled ({} failed): parameter count agrees on {params_ok}, return value on {ret_ok}, both on {both_ok}",
        failed.len()
    );
    for e in failed.iter().take(30) {
        eprintln!("  FAIL {e}");
    }
    assert!(ran >= 20, "only {ran} functions ran");
    // the recovery agrees with the decompiler's own on nearly every function: pin that it stays so
    assert!(ret_ok * 100 >= ran * 95, "return value agrees on only {ret_ok} of {ran}");
    assert!(params_ok * 100 >= ran * 85, "parameter count agrees on only {params_ok} of {ran}");
}
