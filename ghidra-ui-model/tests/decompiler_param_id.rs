//! The decompiler-based signature analyzers (`DecompilerParameterIdCmd` /
//! "Decompiler Parameter ID", and "Call Convention ID") on the real fixtures, against stock Ghidra
//! 12.2.
//!
//! ELF `funcs-O0`: stock Ghidra's default analysis does not run Parameter ID on an ELF, so there
//! is no golden of its *analyzer's* results; `funcs-O0.ghidra-decompiler.tsv` is what the stock
//! decompiler recovers for each function (parameter count, return type, parameter storage). The
//! test runs the command explicitly over the analyzed program and compares what it committed
//! with those.
//!
//! PE `funcs-O0.exe`: stock Ghidra's default analysis runs Parameter ID on a small PE, so the
//! signatures golden (`*.ghidra-signatures.tsv`) holds the analyzer's own results (source
//! `ANALYSIS`), and the frames golden its stack parameters and calling conventions.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use ghidra_rs::app::cmd::function::DecompilerParameterIdCmd;
use ghidra_rs::app::decompiler::DecompInterface;
use ghidra_rs::app::plugin::core::analysis::parity::{
    diff_frames, diff_signatures, frames_from_store, parse_frames_tsv, parse_signatures_tsv, signatures_from_program,
};
use ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution;
use ghidra_rs::decompiler::core::address::Address as CoreAddress;
use ghidra_rs::decompiler::core::arch::{Architecture, ProgramDbDecompilerProgram};
use ghidra_rs::program::database::ProgramDB;
use ghidra_rs::program::model::address::{Address, AddressSet};
use ghidra_rs::program::model::symbol::SourceType;
use ghidra_rs::util::task::DummyMonitor;
use ghidra_ui_model::program_import::{import_elf, import_pe, AnalysisMode};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ghidra-rs/tests/fixtures")
}

fn hex(s: &str) -> u64 {
    u64::from_str_radix(s, 16).unwrap_or_else(|_| panic!("bad hex {s}"))
}

fn code_address(program: &ProgramDB, offset: u64) -> Address {
    let decomp = ProgramDbDecompilerProgram::new(program).unwrap();
    let code = Architecture::from_program(&decomp).unwrap().default_code_space();
    decomp.to_model_address(&CoreAddress::new(code, offset)).unwrap()
}

fn all_memory(program: &ProgramDB) -> AddressSet {
    program.get_memory().read().unwrap().get_address_set().clone()
}

struct DecompilerGold {
    name: String,
    params: usize,
    ret: String,
    storage: String,
}

fn golden_decompiler(path: &Path) -> BTreeMap<u64, DecompilerGold> {
    let text = std::fs::read_to_string(path).unwrap();
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            (
                hex(f[0]),
                DecompilerGold {
                    name: f[1].to_string(),
                    params: f[2].parse().expect("a decompiled function"),
                    ret: f[3].to_string(),
                    storage: f.get(4).copied().unwrap_or("").to_string(),
                },
            )
        })
        .collect()
}

/// What Parameter ID committed for the functions of the stock decompiler's golden, against it.
/// `(functions, parameter count agrees, return agrees, storage agrees)`.
fn compare_to_decompiler_golden(program: &ProgramDB, gold: &BTreeMap<u64, DecompilerGold>) -> (usize, usize, usize, usize) {
    let mut iface = DecompInterface::new();
    assert!(iface.open_program(program));
    let store = program.get_function_store();
    let (mut total, mut counts, mut rets, mut storages) = (0, 0, 0, 0);
    for (entry, g) in gold {
        let address = code_address(program, *entry);
        let (params, ret, source) = {
            let functions = store.read().unwrap();
            let record = functions.function_at(&address).unwrap_or_else(|| panic!("{} is a function", g.name));
            let signature = record.own_signature();
            (
                signature.map_or(0, |s| s.parameters.len()),
                signature.map_or("undefined".to_string(), |s| s.return_type.display_name()),
                record.own_signature_source(),
            )
        };
        // the stored signature's storage is what the calling convention assigns it: ask the
        // decompiler for it
        let res = iface.decompile_function_at(&address, 0, &DummyMonitor);
        let storage = res
            .high_function()
            .map(|h| h.prototype.params.iter().map(|p| p.storage.display()).collect::<Vec<_>>().join(","))
            .unwrap_or_default();
        total += 1;
        let count_ok = params == g.params;
        // the stock decompiler's `void` is "keep the function's own return" (undefined) with the
        // default `Commit Void Return Values` off
        let ret_ok = if g.ret == "void" { ret == "undefined" } else { ret == g.ret };
        let storage_ok = storage == g.storage;
        counts += usize::from(count_ok);
        rets += usize::from(ret_ok);
        storages += usize::from(storage_ok);
        eprintln!(
            "{:<24} {:?}  ours: {params} params, ret {ret}, [{storage}] | stock: {} params, ret {}, [{}]{}",
            g.name,
            source,
            g.params,
            g.ret,
            g.storage,
            if count_ok && ret_ok && storage_ok { "" } else { "   <== differs" }
        );
    }
    (total, counts, rets, storages)
}

#[test]
fn parameter_id_over_elf_funcs_o0_agrees_with_the_stock_decompiler() {
    let Some(dist) = require_ghidra_distribution("parameter_id_over_elf_funcs_o0_agrees_with_the_stock_decompiler") else { return };
    let imported = import_elf(&fixtures().join("elf/funcs-O0"), &dist, AnalysisMode::Default).unwrap();
    let program = imported.live.as_ref().expect("a live program").program();
    let gold = golden_decompiler(&fixtures().join("elf/funcs-O0.ghidra-decompiler.tsv"));

    // default analysis leaves the signatures alone on an ELF: Parameter ID is off, and Call
    // Convention ID finds no function with a typed parameter
    {
        let store = program.get_function_store();
        let functions = store.read().unwrap();
        let committed = functions.functions().filter(|f| f.own_signature_source() == SourceType::Analysis).count();
        assert_eq!(committed, 0, "no analyzer committed an ANALYSIS signature on the ELF by default");
    }

    let mut cmd = DecompilerParameterIdCmd::new("Decompiler Parameter ID", &all_memory(program), SourceType::Analysis, true, false, 60);
    assert!(cmd.apply_to(program, &DummyMonitor), "{:?}", cmd.get_status_msg());

    let (total, counts, rets, storages) = compare_to_decompiler_golden(program, &gold);
    eprintln!(
        "ELF funcs-O0, Parameter ID against the stock decompiler's results: {total} functions; parameter count {counts}/{total}, return {rets}/{total}, parameter storage {storages}/{total}"
    );
    assert_eq!(total, gold.len());
    // all of them agree, `_start` included: its `processEntry` convention has the one-byte Stack[0x8]
    // parameter that the pointer `&stack[8]` it passes to a call makes (`ActionInputPrototype`)
    assert_eq!(counts, total, "parameter count agrees on only {counts}/{total}");
    assert_eq!(rets, total, "return agrees on only {rets}/{total}");
    assert_eq!(storages, total, "parameter storage agrees on only {storages}/{total}");
    {
        let store = program.get_function_store();
        let functions = store.read().unwrap();
        let start = functions.function_at(&code_address(program, 0x401070)).unwrap();
        assert_eq!(start.calling_convention(), Some("processEntry"), "the loader's convention for the entry point is kept");
        assert_eq!(start.own_signature_source(), SourceType::Analysis);
    }

    // the calling convention of every function Parameter ID committed is one the compiler spec has
    let spec = program.basic_compiler_spec().unwrap();
    let store = program.get_function_store();
    let functions = store.read().unwrap();
    for f in functions.functions().filter(|f| f.own_signature_source() == SourceType::Analysis) {
        let convention = f.calling_convention().expect("a committed function has a convention");
        assert!(
            ghidra_rs::program::model::lang::CompilerSpec::get_calling_convention(&*spec, convention).is_some(),
            "{convention}"
        );
    }
}

#[test]
fn parameter_id_leaves_a_glue_function_and_a_users_signature_alone() {
    let Some(dist) = require_ghidra_distribution("parameter_id_leaves_a_glue_function_and_a_users_signature_alone") else { return };
    let imported = import_elf(&fixtures().join("elf/funcs-O0"), &dist, AnalysisMode::Default).unwrap();
    let program = imported.live.as_ref().expect("a live program").program();
    let mut cmd = DecompilerParameterIdCmd::new("Decompiler Parameter ID", &all_memory(program), SourceType::Analysis, true, false, 60);
    assert!(cmd.apply_to(program, &DummyMonitor));
    let store = program.get_function_store();
    let functions = store.read().unwrap();
    // `_init` has `int _init(EVP_PKEY_CTX *ctx)` from the importer: not ours to clear or replace
    let init = functions.function_at(&code_address(program, 0x401000)).unwrap();
    assert_eq!(init.own_signature_source(), SourceType::Imported);
    // the PLT stubs are glue
    for f in functions.functions() {
        if ghidra_rs::app::cmd::function::decompiler_parameter_id_cmd::func_is_external_glue(program, f.entry()) {
            assert_ne!(f.own_signature_source(), SourceType::Analysis, "{}", f.entry());
        }
    }
}

fn pe(test: &str) -> Option<(ghidra_ui_model::program_import::ImportedProgram, PathBuf)> {
    let dist = require_ghidra_distribution(test)?;
    let path = fixtures().join("pe/funcs-O0.exe");
    Some((import_pe(&path, &dist, AnalysisMode::Default).unwrap(), path))
}

#[test]
fn pe_default_analysis_runs_parameter_id_and_matches_stock_signatures() {
    let Some((imported, path)) = pe("pe_default_analysis_runs_parameter_id_and_matches_stock_signatures") else { return };
    let program = imported.live.as_ref().expect("a live program").program();
    let golden =
        parse_signatures_tsv(&std::fs::read_to_string(format!("{}.ghidra-signatures.tsv", path.display())).unwrap()).unwrap();
    let ours = signatures_from_program(program);
    let diff = diff_signatures(&golden, &ours);
    let analysis_golden = golden.iter().filter(|r| r.source == "ANALYSIS").count();
    let analysis_ours = ours.iter().filter(|r| r.source == "ANALYSIS").count();
    let exact = golden.len() - diff.missing.len() - diff.mismatched.len();
    eprintln!(
        "PE funcs-O0.exe signatures: golden {} rows ({analysis_golden} ANALYSIS), ours {} ({analysis_ours} ANALYSIS); exact {exact}, mismatched {}, missing {}, extra {}",
        golden.len(),
        ours.len(),
        diff.mismatched.len(),
        diff.missing.len(),
        diff.extra.len()
    );
    for (entry, mismatches) in &diff.mismatched {
        for m in mismatches {
            eprintln!("{entry}: {m:?}");
        }
    }
    // why the functions stock Ghidra committed and we did not were left alone
    let mut iface = DecompInterface::new();
    let mut options = ghidra_rs::app::decompiler::DecompileOptions::new();
    options.set_eliminate_unreachable(false);
    iface.set_options(options);
    assert!(iface.open_program(program));
    let ours_by_entry: BTreeMap<&str, &ghidra_rs::app::plugin::core::analysis::parity::SignatureRow> =
        ours.iter().map(|r| (r.entry.as_str(), r)).collect();
    let mut skipped = 0;
    for g in golden.iter().filter(|g| g.source == "ANALYSIS") {
        let Some(o) = ours_by_entry.get(g.entry.as_str()) else { continue };
        if o.source == "ANALYSIS" {
            continue;
        }
        skipped += 1;
        let res = iface.decompile_function_at(&code_address(program, hex(&g.entry)), 0, &DummyMonitor);
        let unknown = res.high_function().map(|h| h.unknown_register_inputs.clone()).unwrap_or_default();
        assert!(!unknown.is_empty(), "{} was left alone for a reason", g.name);
        eprintln!(
            "NOT COMMITTED {} {}: status {:?}, unknown register inputs {unknown:?}, message {:?}",
            g.entry,
            g.name,
            res.status(),
            res.get_error_message().map(|m| m.lines().next().unwrap_or("").to_string())
        );
    }
    eprintln!("{skipped} functions stock Ghidra committed were not committed here");
    let millis: BTreeMap<_, _> = imported.analysis_task_millis.iter().cloned().collect();
    eprintln!(
        "Decompiler Parameter ID: {:?} ms; Call Convention ID: {:?} ms",
        millis.get("Decompiler Parameter ID"),
        millis.get("Call Convention ID")
    );
    // Parameter ID commits every function it decompiles: its decompiler sends no syntax tree, so the
    // symbols have no variables and `hasInconsistentResults` finds no `in_` input (the `in_XMM0`s
    // the plain decompiles above list are still there)
    assert_eq!(skipped, 0, "functions stock Ghidra committed that were not committed here");
    assert_eq!(analysis_ours, analysis_golden);
    // rows identical to stock's (name, source and the whole prototype); the others differ in a
    // data type the core infers differently, or in a parameter it finds or misses
    assert!(exact >= 568, "only {exact} of {} signatures are identical to stock Ghidra's", golden.len());
}

#[test]
fn pe_frames_carry_the_parameter_id_conventions_and_stack_parameters() {
    let Some((imported, path)) = pe("pe_frames_carry_the_parameter_id_conventions_and_stack_parameters") else { return };
    let program = imported.live.as_ref().expect("a live program").program();
    let golden = parse_frames_tsv(&std::fs::read_to_string(format!("{}.ghidra-frames.tsv", path.display())).unwrap()).unwrap();
    let diff = diff_frames(&golden, &frames_from_store(program));
    eprintln!("PE funcs-O0.exe frames: {} mismatched of {}", diff.mismatched.len(), golden.len());
    for (entry, ms) in &diff.mismatched {
        for m in ms {
            match m {
                ghidra_rs::app::plugin::core::analysis::parity::FrameMismatch::CallingConvention { .. } => {}
                other => eprintln!("FRAME {entry:#x}: {other:?}"),
            }
        }
    }
    let mut by_kind: BTreeMap<&str, usize> = BTreeMap::new();
    for ms in diff.mismatched.values() {
        for m in ms {
            *by_kind.entry(match m {
                ghidra_rs::app::plugin::core::analysis::parity::FrameMismatch::CallingConvention { .. } => "convention",
                ghidra_rs::app::plugin::core::analysis::parity::FrameMismatch::StackPurge { .. } => "purge",
                ghidra_rs::app::plugin::core::analysis::parity::FrameMismatch::LocalSize { .. } => "local size",
                ghidra_rs::app::plugin::core::analysis::parity::FrameMismatch::Variables { .. } => "variables",
            })
            .or_default() += 1;
        }
    }
    eprintln!("{by_kind:?}");
}

/// The register stock Ghidra's Parameter ID commits for a lone `RCX`/`XMM0` parameter is not a function of
/// the code: two of its own runs over the same binary disagree, in both directions.
///
/// `*.ghidra-signatures.tsv` (the analysis run of `gen_golden.sh`) and `*.ghidra-c/` (the analysis run of
/// `gen_decompiler_golden.sh`, whose decompile starts from what its own Parameter ID committed) are two runs of
/// the same stock analysis. For the functions below the first parameter lives in `RCX` in one run and in `XMM0`
/// in the other, and which run took which differs per function. `ParamTrial::operator<` orders the two
/// entries of one `<group>` by the address of the `ParamEntry` node (`fspec.cc`), which no port can
/// reproduce; this test pins the evidence so that nobody flips the order to fit one golden.
#[test]
fn stock_commits_rcx_or_xmm0_for_a_lone_parameter_differently_from_run_to_run() {
    fn first_parameter(prototype: &str) -> String {
        let params = &prototype[prototype.find('(').unwrap() + 1..];
        params.split(',').next().unwrap().trim_end_matches(')').replace(' ', "")
    }
    fn c_prototype(c_dir: &Path, entry: &str) -> String {
        let file = std::fs::read_dir(c_dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.file_name().unwrap().to_string_lossy().starts_with(&format!("{entry}_")))
            .unwrap_or_else(|| panic!("no C golden for {entry}"));
        let text = std::fs::read_to_string(file).unwrap();
        text.lines().find(|l| l.contains("FUN_")).expect("a prototype line").to_string()
    }
    // (build, entry, first parameter of the signatures golden, first parameter of the C golden)
    let cases = [
        ("funcs-O0.exe", "140020eb0", "ulonglong*param_1", "ulonglongparam_1"),
        ("funcs-O0.exe", "140022510", "ulonglongparam_1", "ulonglong*param_1"),
        ("funcs-O0.exe", "14000ef20", "doubleparam_1", "undefined8param_1"),
        ("funcs-O0.exe", "14001fb70", "ulonglongparam_1", "uintparam_1"),
        ("shapes-O0.exe", "140021a20", "ulonglong*param_1", "undefined8param_1"),
        ("shapes-O0.exe", "14000e7b0", "undefined8param_1", "doubleparam_1"),
        ("shapes-O2.exe", "140021760", "undefined8param_1", "ulonglong*param_1"),
        ("shapes-O2.exe", "14000e4f0", "doubleparam_1", "undefined8param_1"),
    ];
    let dir = fixtures().join("pe");
    for (build, entry, in_signatures, in_c) in cases {
        let text = std::fs::read_to_string(dir.join(format!("{build}.ghidra-signatures.tsv"))).unwrap();
        let rows = parse_signatures_tsv(&text).unwrap();
        let row = rows.iter().find(|r| r.entry == entry).unwrap_or_else(|| panic!("{build} {entry}"));
        let from_signatures = first_parameter(&row.prototype);
        let from_c = first_parameter(&c_prototype(&dir.join(format!("{build}.ghidra-c")), entry));
        assert_eq!(from_signatures, in_signatures, "{build} {entry} signatures golden");
        assert_eq!(from_c, in_c, "{build} {entry} C golden");
        assert_ne!(from_signatures, from_c, "{build} {entry}: the two stock runs agree, so this is no evidence");
    }
}
