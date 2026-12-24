//! `DecompInterface`, the in-process driver of the Rust decompiler core over a `ProgramDB`, on the
//! real fixtures: the switch tables it recovers against stock Ghidra 12.2's, the prototypes it
//! recovers against stock Ghidra's decompiler signatures, and its failures.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use ghidra_rs::app::decompiler::{DecompInterface, DecompileOptions, DecompileResults};
use ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution;
use ghidra_rs::decompiler::core::address::Address as CoreAddress;
use ghidra_rs::decompiler::core::arch::{Architecture, ProgramDbDecompilerProgram};
use ghidra_rs::program::database::ProgramDB;
use ghidra_rs::program::model::address::Address;
use ghidra_rs::util::task::DummyMonitor;
use ghidra_ui_model::program_import::{import_elf, import_pe, AnalysisMode};

fn fixtures() -> PathBuf {
    ghidra_rs::app::decompiler::decomp_interface::deterministic_decompile_limits();
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ghidra-rs/tests/fixtures")
}

fn hex(s: &str) -> u64 {
    u64::from_str_radix(s, 16).unwrap_or_else(|_| panic!("bad hex {s}"))
}

/// The program model's address for an offset of the default code space.
fn code_address(program: &ProgramDB, offset: u64) -> Address {
    let decomp = ProgramDbDecompilerProgram::new(program).unwrap();
    let code = Architecture::from_program(&decomp).unwrap().default_code_space();
    decomp.to_model_address(&CoreAddress::new(code, offset)).unwrap()
}

// ---- switch tables ---------------------------------------------------------------------------

struct GoldFunction {
    entry: u64,
    is_thunk: bool,
    body: Vec<(u64, u64)>,
}

fn golden_functions(path: &Path) -> Vec<GoldFunction> {
    let text = std::fs::read_to_string(format!("{}.ghidra-functions.tsv", path.display())).unwrap();
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split('\t').collect();
            GoldFunction {
                entry: hex(f[0]),
                is_thunk: f[2] == "true",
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

/// The address of each `COMPUTED_JUMP` of the golden and its destinations (a jump that goes to
/// itself is a stub's, not a switch).
fn golden_switches(path: &Path) -> BTreeMap<u64, BTreeSet<u64>> {
    let text = std::fs::read_to_string(format!("{}.ghidra-calls.tsv", path.display())).unwrap();
    let mut res: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    for l in text.lines().filter(|l| !l.starts_with('#') && !l.is_empty()) {
        let f: Vec<&str> = l.split('\t').collect();
        if f.get(2) == Some(&"COMPUTED_JUMP") {
            let Ok(to) = u64::from_str_radix(f[1], 16) else { continue };
            let from = hex(f[0]);
            if from != to {
                res.entry(from).or_default().insert(to);
            }
        }
    }
    res
}

/// What the interface recovered for the switches of a program, against the golden:
/// `(switch jumps in the golden, jumps recovered with the golden's destinations)`.
fn switch_comparison(label: &str, program: &ProgramDB, path: &Path) -> (usize, usize) {
    let functions = golden_functions(path);
    let switches = golden_switches(path);
    let mut by_function: BTreeMap<u64, Vec<(u64, BTreeSet<u64>)>> = BTreeMap::new();
    for (jump, dests) in &switches {
        let Some(owner) = functions
            .iter()
            .filter(|f| !f.is_thunk)
            .find(|f| f.body.iter().any(|&(lo, hi)| *jump >= lo && *jump <= hi))
        else {
            continue;
        };
        by_function.entry(owner.entry).or_default().push((*jump, dests.clone()));
    }

    let mut iface = DecompInterface::new();
    assert!(iface.open_program(program), "{:?}", iface.get_last_message());
    assert!(iface.toggle_jump_loads(true));
    // `SwitchAnalysisDecompileConfigurer`: dead code is kept, a switch could be in it
    let mut options = DecompileOptions::new();
    options.eliminate_unreachable = false;
    assert!(iface.set_options(options));
    let (mut total, mut matched) = (0, 0);
    for (entry, jumps) in by_function {
        let res = iface.decompile_function_at(&code_address(program, entry), 0, &DummyMonitor);
        let tables: BTreeMap<u64, (BTreeSet<u64>, BTreeSet<u64>)> = match res.high_function() {
            Some(h) => h
                .jump_tables
                .iter()
                .map(|jt| {
                    let cases = jt.get_cases();
                    let labelled = jt.get_label_values().len();
                    let all: BTreeSet<u64> = cases.iter().map(|a| a.offset() as u64).collect();
                    let with_label: BTreeSet<u64> = cases.iter().take(labelled).map(|a| a.offset() as u64).collect();
                    (jt.get_switch_address().unwrap().offset() as u64, (with_label, all))
                })
                .collect(),
            None => BTreeMap::new(),
        };
        for (jump, gold) in jumps {
            total += 1;
            let verdict = match tables.get(&jump) {
                Some((labelled, all)) if labelled == &gold || all == &gold => {
                    matched += 1;
                    "MATCH".to_string()
                }
                Some((labelled, all)) => format!("DIFFERS: {} labelled / {} total vs golden {}", labelled.len(), all.len(), gold.len()),
                None => format!("NO TABLE ({})", res.get_error_message().unwrap_or("no message").lines().next().unwrap_or("")),
            };
            eprintln!("{label} fn {entry:#x} jump {jump:#x}: {verdict}");
        }
    }
    eprintln!("{label}: {matched} of {total} switch jumps recovered with the golden's destinations");
    (total, matched)
}

#[test]
fn pe_o0_switches_are_recovered_through_the_interface() {
    let Some(dist) = require_ghidra_distribution("pe_o0_switches_are_recovered_through_the_interface") else { return };
    let path = fixtures().join("pe/funcs-O0.exe");
    let imported = import_pe(&path, &dist, AnalysisMode::Default).unwrap();
    let program = imported.live.as_ref().expect("a live program").program();
    // the same 35 switch jumps `decompiler_switch.rs` recovers with a golden-backed callee table
    assert_eq!(switch_comparison("pe O0", program, &path), (35, 35));
}

#[test]
fn a_recovered_table_carries_labels_and_a_switch_address() {
    let Some(dist) = require_ghidra_distribution("a_recovered_table_carries_labels_and_a_switch_address") else { return };
    let path = fixtures().join("pe/funcs-O0.exe");
    let imported = import_pe(&path, &dist, AnalysisMode::Default).unwrap();
    let program = imported.live.as_ref().expect("a live program").program();
    let switches = golden_switches(&path);
    let functions = golden_functions(&path);
    let (jump, dests) = switches.iter().find(|(_, d)| d.len() >= 3).expect("a switch with cases");
    let owner = functions
        .iter()
        .filter(|f| !f.is_thunk)
        .find(|f| f.body.iter().any(|&(lo, hi)| *jump >= lo && *jump <= hi))
        .unwrap();
    let mut iface = DecompInterface::new();
    assert!(iface.open_program(program));
    let res = iface.decompile_function_at(&code_address(program, owner.entry), 0, &DummyMonitor);
    assert!(res.decompile_completed(), "{:?}", res.get_error_message());
    let jt = res
        .high_function()
        .unwrap()
        .jump_tables
        .iter()
        .find(|jt| jt.get_switch_address().map(|a| a.offset() as u64) == Some(*jump))
        .expect("the switch's table");
    assert!(!jt.is_empty());
    assert!(jt.get_cases().len() >= dests.len());
    assert!(!jt.get_label_values().is_empty(), "the cases have labels");
}

// ---- prototypes ------------------------------------------------------------------------------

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

fn param_storage(res: &DecompileResults) -> String {
    let proto = &res.high_function().unwrap().prototype;
    proto.params.iter().map(|p| p.storage.display()).collect::<Vec<_>>().join(",")
}

#[test]
fn elf_o0_prototypes_against_the_stock_decompiler() {
    let Some(dist) = require_ghidra_distribution("elf_o0_prototypes_against_the_stock_decompiler") else { return };
    let imported = import_elf(&fixtures().join("elf/funcs-O0"), &dist, AnalysisMode::Default).unwrap();
    let program = imported.live.as_ref().expect("a live program").program();
    let gold = golden_decompiler(&fixtures().join("elf/funcs-O0.ghidra-decompiler.tsv"));

    let mut iface = DecompInterface::new();
    assert!(iface.open_program(program));
    let (mut total, mut counts_ok, mut ret_ok, mut storage_ok) = (0, 0, 0, 0);
    let mut count_diffs = Vec::new();
    for (entry, g) in &gold {
        let res = iface.decompile_function_at(&code_address(program, *entry), 0, &DummyMonitor);
        assert!(res.decompile_completed(), "{} failed: {:?}", g.name, res.get_error_message());
        assert!(!res.is_undefined_function(), "{} is a function of the program", g.name);
        assert_eq!(res.function_name(), g.name);
        let proto = &res.high_function().unwrap().prototype;
        total += 1;
        let has_ret = g.ret != "void";
        let count_match = proto.params.len() == g.params;
        counts_ok += usize::from(count_match);
        ret_ok += usize::from(proto.return_value.is_some() == has_ret);
        let storage = param_storage(&res);
        storage_ok += usize::from(storage == g.storage);
        if !count_match {
            count_diffs.push(g.name.clone());
        }
        eprintln!(
            "{:<24} ours: {} [{}] ret {:<12} cc {:?} locked in/out {}/{} | Ghidra: {} [{}] ret {}{}",
            g.name,
            proto.params.len(),
            storage,
            proto.return_value.as_ref().map_or("void".to_string(), |r| format!("{}:{}", r.data_type_name, r.storage.display())),
            proto.calling_convention,
            proto.input_locked,
            proto.output_locked,
            g.params,
            g.storage,
            g.ret,
            if storage == g.storage { "" } else { "   <== storage differs" }
        );
    }
    eprintln!(
        "elf funcs-O0 through DecompInterface: {total} functions; parameter count agrees on {counts_ok}, return presence on {ret_ok}, parameter storage on {storage_ok}; count differs: {count_diffs:?}"
    );
    assert!(counts_ok >= 13, "parameter count agrees on only {counts_ok} of {total}");
    assert!(ret_ok >= 13, "return value agrees on only {ret_ok} of {total}");
}

#[test]
fn a_locked_signature_of_the_program_is_the_prototype() {
    let Some(dist) = require_ghidra_distribution("a_locked_signature_of_the_program_is_the_prototype") else { return };
    let imported = import_elf(&fixtures().join("elf/funcs-O0"), &dist, AnalysisMode::Default).unwrap();
    let program = imported.live.as_ref().expect("a live program").program();
    let mut iface = DecompInterface::new();
    assert!(iface.open_program(program));
    // `_init` has `int _init(EVP_PKEY_CTX *ctx)` applied by the analysis
    let res = iface.decompile_function_at(&code_address(program, 0x401000), 0, &DummyMonitor);
    assert!(res.decompile_completed(), "{:?}", res.get_error_message());
    let proto = &res.high_function().unwrap().prototype;
    eprintln!("_init: {proto:#?}");
    assert_eq!(proto.params.len(), 1);
    assert_eq!(param_storage(&res), "RDI:8");
    assert!(proto.input_locked);
    assert!(proto.return_value.is_some());
    // a function with no signature of the program's is not locked
    let res = iface.decompile_function_at(&code_address(program, 0x401156), 0, &DummyMonitor);
    let proto = &res.high_function().unwrap().prototype;
    assert!(!proto.input_locked);
    assert_eq!(proto.params.len(), 2);
}

// ---- failures --------------------------------------------------------------------------------

#[test]
fn an_address_with_nothing_to_decompile_is_an_error_not_a_panic() {
    let Some(dist) = require_ghidra_distribution("an_address_with_nothing_to_decompile_is_an_error_not_a_panic") else { return };
    let imported = import_elf(&fixtures().join("elf/funcs-O0"), &dist, AnalysisMode::Default).unwrap();
    let program = imported.live.as_ref().expect("a live program").program();
    let mut iface = DecompInterface::new();
    assert!(iface.open_program(program));
    // unmapped addresses read as bad instructions: the decompile ends with a warning or an error,
    // never a panic, and is an `UndefinedFunction` either way
    for offset in [0u64, 0xdead_beef_0000] {
        let res = iface.decompile_function_at(&code_address(program, offset), 0, &DummyMonitor);
        assert!(res.is_undefined_function(), "the program has no function at {offset:#x}");
        assert!(res.function_name().starts_with("UndefinedFunction_"));
        assert_eq!(res.decompile_completed(), res.high_function().is_some());
        if !res.decompile_completed() {
            assert!(!res.get_error_message().expect("an error message").is_empty());
        }
        eprintln!("{offset:#x}: completed {} {:?}", res.decompile_completed(), res.get_error_message());
    }
}

#[test]
fn a_function_whose_decompile_fails_reports_the_error() {
    let Some(dist) = require_ghidra_distribution("a_function_whose_decompile_fails_reports_the_error") else { return };
    let imported = import_elf(&fixtures().join("elf/funcs-O0"), &dist, AnalysisMode::Default).unwrap();
    let program = imported.live.as_ref().expect("a live program").program();
    let mut iface = DecompInterface::new();
    assert!(iface.open_program(program));
    let mut options = DecompileOptions::new();
    options.set_max_instructions(3);
    assert!(iface.set_options(options));
    // `main` has far more than three instructions
    let res = iface.decompile_function_at(&code_address(program, 0x401295), 0, &DummyMonitor);
    assert!(!res.decompile_completed());
    assert!(!res.failed_to_start());
    let msg = res.get_error_message().expect("an error message");
    eprintln!("main with a limit of 3 instructions: {msg}");
    assert!(msg.to_lowercase().contains("instruction"), "{msg}");
    assert_eq!(res.function_name(), "main");
    assert!(!res.is_undefined_function());
    // the interface still works with the default options
    assert!(iface.set_options(DecompileOptions::new()));
    assert!(iface.decompile_function_at(&code_address(program, 0x401295), 0, &DummyMonitor).decompile_completed());
}

#[test]
fn an_address_with_code_but_no_function_is_decompiled_as_an_undefined_function() {
    let Some(dist) = require_ghidra_distribution("an_address_with_code_but_no_function_is_decompiled_as_an_undefined_function") else {
        return;
    };
    // an address inside `main`, where the program has no function
    let imported = import_elf(&fixtures().join("elf/funcs-O0"), &dist, AnalysisMode::None).unwrap();
    let program = imported.live.as_ref().expect("a live program").program();
    let mut iface = DecompInterface::new();
    assert!(iface.open_program(program));
    let res = iface.decompile_function_at(&code_address(program, 0x401296), 0, &DummyMonitor);
    assert!(res.is_undefined_function());
    assert_eq!(res.function_name(), "UndefinedFunction_00401296");
    eprintln!("main+1 as an undefined function: completed {} {:?}", res.decompile_completed(), res.get_error_message());
    if let Some(h) = res.high_function() {
        assert!(!h.prototype.input_locked);
    }
}

#[test]
fn a_generous_timeout_is_not_reached() {
    let Some(dist) = require_ghidra_distribution("a_generous_timeout_is_not_reached") else { return };
    let imported = import_elf(&fixtures().join("elf/funcs-O0"), &dist, AnalysisMode::Default).unwrap();
    let program = imported.live.as_ref().expect("a live program").program();
    let mut iface = DecompInterface::new();
    assert!(iface.open_program(program));
    let main = code_address(program, 0x401295);
    let ok = iface.decompile_function_at(&main, 600, &DummyMonitor);
    assert!(ok.decompile_completed());
    assert!(!ok.is_timed_out() && !ok.is_cancelled());
}

/// Every function of a fixture through the interface: how many completed, and the global symbols
/// each one is bound to, as `(function entry, symbol name, symbol address)`.
fn global_symbols_of_all(program: &ProgramDB, path: &Path) -> (usize, usize, Vec<(u64, String, u64)>) {
    let mut iface = DecompInterface::new();
    assert!(iface.open_program(program), "{:?}", iface.get_last_message());
    let (mut total, mut done, mut found) = (0, 0, Vec::new());
    for f in golden_functions(path).iter().filter(|f| !f.is_thunk) {
        total += 1;
        let res = iface.decompile_function_at(&code_address(program, f.entry), 0, &DummyMonitor);
        if !res.decompile_completed() {
            eprintln!("{:#x}: {:?}", f.entry, res.get_error_message());
            continue;
        }
        done += 1;
        for g in &res.high_function().expect("completed").global_symbols {
            eprintln!("{:#x}: global {} at {}", f.entry, g.name, g.address);
            found.push((f.entry, g.name.clone(), g.address.offset() as u64));
        }
    }
    (total, done, found)
}

#[test]
fn a_global_data_symbol_of_the_program_is_found_in_a_decompile() {
    let Some(dist) = require_ghidra_distribution("a_global_data_symbol_of_the_program_is_found_in_a_decompile") else { return };
    let path = fixtures().join("elf/funcs-O0");
    let imported = import_elf(&path, &dist, AnalysisMode::Default).unwrap();
    let program = imported.live.as_ref().expect("a live program").program();
    let (total, done, found) = global_symbols_of_all(program, &path);
    assert_eq!((total, done), (14, 14));
    // `completed.0` (the .bss flag of `__do_global_dtors_aux`) is a symbol of the program: the
    // decompile names it through the program-backed global scope, not `DAT_`
    assert!(found.contains(&(0x401120, "completed.0".to_string(), 0x404020)), "{found:?}");
    // the GOT slots are in the `PT_GNU_RELRO` segment, which the loader makes read-only, so the decompiler
    // folds the load of `PTR___gmon_start___00403fe0` into the import and no function is bound to the slot
    // (stock prints `__gmon_start__()`); the slot's naming is covered by
    // `got_pointers_are_named_after_their_imports_and_sized_by_the_program`
    assert!(!found.iter().any(|(_, n, a)| n == "PTR___gmon_start___00403fe0" && *a == 0x403fe0), "{found:?}");

    let path = fixtures().join("pe/funcs-O0.exe");
    let imported = import_pe(&path, &dist, AnalysisMode::Default).unwrap();
    let program = imported.live.as_ref().expect("a live program").program();
    let mut iface = DecompInterface::new();
    assert!(iface.open_program(program));
    let res = iface.decompile_function_at(&code_address(program, 0x140001220), 0, &DummyMonitor);
    assert!(res.decompile_completed(), "{:?}", res.get_error_message());
    let globals = &res.high_function().unwrap().global_symbols;
    assert!(
        globals.iter().any(|g| g.name == "DAT_14003705c" && g.address.offset() as u64 == 0x14003705c),
        "{globals:?}"
    );
}

/// PE `funcs-O0` function `0x14000da20` (a function with a switch) once failed to structure with
/// "Could not finish collapsing block structure" whenever the global scope owned the default data
/// space, so the interface ran with no global range. It decompiles with the real global ranges.
#[test]
fn pe_o0_da20_decompiles_with_the_real_global_ranges() {
    let Some(dist) = require_ghidra_distribution("pe_o0_da20_decompiles_with_the_real_global_ranges") else { return };
    let path = fixtures().join("pe/funcs-O0.exe");
    let imported = import_pe(&path, &dist, AnalysisMode::Default).unwrap();
    let program = imported.live.as_ref().expect("a live program").program();
    let mut iface = DecompInterface::new();
    assert!(iface.open_program(program), "{:?}", iface.get_last_message());
    for jump_loads in [false, true] {
        assert!(iface.toggle_jump_loads(jump_loads));
        let res = iface.decompile_function_at(&code_address(program, 0x14000da20), 0, &DummyMonitor);
        assert!(res.decompile_completed(), "jump loads {jump_loads}: {:?}", res.get_error_message());
        assert!(res.high_function().is_some());
    }
}

// ---- C output --------------------------------------------------------------------------------

#[test]
fn main_of_the_elf_fixture_prints_as_c() {
    let Some(dist) = require_ghidra_distribution("main_of_the_elf_fixture_prints_as_c") else { return };
    let imported = import_elf(&fixtures().join("elf/funcs-O0"), &dist, AnalysisMode::Default).unwrap();
    let program = imported.live.as_ref().expect("a live program").program();
    let mut iface = DecompInterface::new();
    assert!(iface.open_program(program));
    // not printed unless asked for
    let res = iface.decompile_function_at(&code_address(program, 0x401295), 0, &DummyMonitor);
    assert!(res.decompile_completed(), "{:?}", res.get_error_message());
    assert!(res.get_c_code().is_none() && res.get_decompiled_function().is_none());
    // `toggleCCode` only prints with the decompile style
    assert!(iface.toggle_c_code(true));
    assert!(iface.set_simplification_style("normalize"));
    let res = iface.decompile_function_at(&code_address(program, 0x401295), 0, &DummyMonitor);
    assert!(res.decompile_completed(), "{:?}", res.get_error_message());
    assert!(res.get_c_code().is_none(), "only the decompile style prints C");
    assert!(iface.set_simplification_style("decompile"));
    let res = iface.decompile_function_at(&code_address(program, 0x401295), 0, &DummyMonitor);
    assert!(res.decompile_completed(), "{:?}", res.get_error_message());
    let c = res.get_c_code().expect("the C text of main");
    eprintln!("{c}");
    let f = res.get_decompiled_function().unwrap();
    assert!(f.signature().contains("main("), "{}", f.signature());
    assert!(c.starts_with(f.signature().split('(').next().unwrap()) || c.contains("main("), "{c}");
    assert!(c.contains("main(") && c.trim_end().ends_with('}'), "{c}");
    assert!(c.contains("{\n") && c.contains("return"), "{c}");
}
