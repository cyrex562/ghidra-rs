//! Jump-table recovery (D24b) on the functions of the PE, Mach-O and ARM fixtures that contain a
//! `switch`: run the `decompile` root (whose `ActionStart` recovers the tables during flow with the
//! `jumptable` root, and whose `ActionSwitchNorm` labels them and restarts a multistage switch) over
//! every function that holds a `COMPUTED_JUMP` of stock Ghidra 12.2 (`*.ghidra-calls.tsv`) and
//! compare the destinations of the recovered table with the golden's.
//!
//! A computed jump of the goldens whose source is also its destination is the jump of a PLT/import
//! stub, not a switch, and is left out.

use std::collections::{BTreeMap, BTreeSet};
use std::panic::{catch_unwind, AssertUnwindSafe};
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
use ghidra_rs::decompiler::core::jumptable::NO_LABEL;
use ghidra_rs::decompiler::core::types::{CoreTypeSet, TypeEnvironment, TypeFactory};
use ghidra_ui_model::program_import::{import_elf, import_macho, import_pe, AnalysisMode};

fn fixtures() -> PathBuf {
    ghidra_rs::app::decompiler::decomp_interface::deterministic_decompile_limits();
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ghidra-rs/tests/fixtures")
}

fn hex(s: &str) -> u64 {
    u64::from_str_radix(s, 16).unwrap_or_else(|_| panic!("bad hex {s}"))
}

/// A function of Ghidra's export.
struct GoldFunction {
    entry: u64,
    name: String,
    is_thunk: bool,
    no_return: bool,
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

/// The switch jumps of the goldens: the address of each `COMPUTED_JUMP` and its destinations.
fn golden_switches(path: &Path) -> BTreeMap<u64, BTreeSet<u64>> {
    let text = std::fs::read_to_string(format!("{}.ghidra-calls.tsv", path.display())).unwrap();
    let mut res: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    for l in text.lines().filter(|l| !l.starts_with('#') && !l.is_empty()) {
        let f: Vec<&str> = l.split('\t').collect();
        if f.get(2) == Some(&"COMPUTED_JUMP") {
            // an import thunk's jump goes to an `external:N` id: not a switch
            let Ok(to) = u64::from_str_radix(f[1], 16) else { continue };
            let from = hex(f[0]);
            if from != to {
                res.entry(from).or_default().insert(to);
            }
        }
    }
    res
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

/// What recovery found for one switch jump.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Recovered {
    /// The distinct destinations of the entries that have a case label.
    cases: BTreeSet<u64>,
    /// The number of table entries.
    entries: usize,
    /// Every destination of the table (the entry added for the default branch included).
    all: BTreeSet<u64>,
}

/// Run the `decompile` root over the function at `entry`; the recovered tables by `BRANCHIND` address.
fn recover(
    decomp: &ProgramDbDecompilerProgram<'_>,
    table: &Arc<GoldTable>,
    entry: u64,
) -> Result<BTreeMap<u64, Recovered>, String> {
    let mut arch = Architecture::from_program(decomp).map_err(|e| e.to_string())?;
    let mut types = TypeFactory::new(TypeEnvironment::from_spaces(arch.spaces()).map_err(|e| e.to_string())?);
    types.setup_sizes();
    types.setup_core_types(CoreTypeSet::Sleigh).map_err(|e| e.to_string())?;
    let mut db = Database::new(false);
    let glb = db.attach_scope(Scope::new_internal(0, ""), None).map_err(|e| e.to_string())?;
    let code = arch.default_code_space();
    let mut adb =
        standard_database(&arch, table.clone() as Arc<dyn FlowFunctions + Send + Sync>, FlowOptions::default())
            .map_err(|e| e.to_string())?;
    let mut env = ProtoEnvMut::new(&mut arch, &mut db, &mut types);
    let mut fd = Funcdata::new(FuncId::default(), "func", "func", glb, Address::new(code, entry), None, 0, &mut env)
        .map_err(|e| e.to_string())?;
    run_root(&mut adb, "decompile", &mut fd, &mut env).map_err(|e| e.to_string())?;
    let mut res = BTreeMap::new();
    for jt in fd.jump_tables() {
        let mut cases = BTreeSet::new();
        let mut all = BTreeSet::new();
        for i in 0..jt.num_entries() {
            let dest = jt.address_by_index(i).offset;
            all.insert(dest);
            if jt.is_labelled() && jt.label_by_index(i) != NO_LABEL {
                cases.insert(dest);
            }
        }
        res.insert(jt.op_address().offset, Recovered { cases, entries: jt.num_entries(), all });
    }
    Ok(res)
}

/// One fixture's comparison: for each golden switch jump, `Some(recovered)` or the failure.
struct Outcome {
    /// `(function entry, jump address, golden destinations, what we recovered)`.
    rows: Vec<(u64, u64, BTreeSet<u64>, Result<Option<Recovered>, String>)>,
}

fn compare(path: &Path, load: impl FnOnce(&Path, &Path) -> ghidra_ui_model::program_import::ImportedProgram, dist: &Path) -> Outcome {
    let imported = load(path, dist);
    let program = imported.live.as_ref().expect("a live program").program();
    let decomp = ProgramDbDecompilerProgram::new(program).unwrap();
    let code = Architecture::from_program(&decomp).unwrap().default_code_space();
    let functions = golden_functions(path);
    let switches = golden_switches(path);
    let table = Arc::new(GoldTable(functions.iter().map(|f| (Address::new(code, f.entry), f.name.clone(), f.no_return)).collect()));

    let mut by_function: BTreeMap<u64, Vec<(u64, BTreeSet<u64>)>> = BTreeMap::new();
    for (jump, dests) in &switches {
        // a jump outside every function (a stub section's `br`) is not a switch
        let Some(owner) = functions
            .iter()
            .filter(|f| !f.is_thunk)
            .find(|f| f.body.iter().any(|&(lo, hi)| *jump >= lo && *jump <= hi))
        else {
            continue;
        };
        by_function.entry(owner.entry).or_default().push((*jump, dests.clone()));
    }
    let mut rows = Vec::new();
    for (entry, jumps) in by_function {
        let got = catch_unwind(AssertUnwindSafe(|| recover(&decomp, &table, entry)))
            .unwrap_or_else(|p| Err(format!("panic: {}", p.downcast_ref::<String>().cloned().or_else(|| p.downcast_ref::<&str>().map(|s| (*s).to_string())).unwrap_or_default())));
        for (jump, dests) in jumps {
            let r = match &got {
                Ok(tables) => Ok(tables.get(&jump).cloned()),
                Err(e) => Err(e.clone()),
            };
            rows.push((entry, jump, dests, r));
        }
    }
    Outcome { rows }
}

/// Print the per-jump report and return `(jumps, jumps whose cases equal the golden's)`.
fn report(label: &str, out: &Outcome) -> (usize, usize) {
    let mut matched = Vec::new();
    for (entry, jump, gold, got) in &out.rows {
        let verdict = match got {
            Ok(Some(r)) if r.cases == *gold => {
                matched.push((*entry, *jump));
                "MATCH".to_string()
            }
            Ok(Some(r)) if r.all == *gold => {
                matched.push((*entry, *jump));
                "MATCH (with the default entry)".to_string()
            }
            Ok(Some(r)) => format!("DIFFERS: {} targets ({} entries) vs golden {}", r.cases.len(), r.entries, gold.len()),
            Ok(None) => "NO TABLE".to_string(),
            Err(e) => format!("FAILED: {}", e.chars().take(160).collect::<String>()),
        };
        eprintln!("{label} fn {entry:#x} jump {jump:#x}: golden {} targets: {verdict}", gold.len());
    }
    eprintln!("{label}: {} of {} switch jumps recovered with the golden's destinations", matched.len(), out.rows.len());
    (out.rows.len(), matched.len())
}

#[test]
fn macho_x86_64_o0_switch_is_recovered() {
    let Some(dist) = require_ghidra_distribution("macho_x86_64_o0_switch_is_recovered") else { return };
    let path = fixtures().join("macho/funcs-x86_64-O0");
    let out = compare(&path, |p, d| import_macho(p, d, AnalysisMode::None).unwrap(), &dist);
    // `_classify`, whose table has 7 destinations
    assert_eq!(report("macho x86_64 O0", &out), (1, 1));
    assert!(out.rows.iter().any(|r| r.1 == 0x1_0000_1676 && r.2.len() == 7));
}

#[test]
fn pe_o0_switches_are_recovered() {
    let Some(dist) = require_ghidra_distribution("pe_o0_switches_are_recovered") else { return };
    let path = fixtures().join("pe/funcs-O0.exe");
    let out = compare(&path, |p, d| import_pe(p, d, AnalysisMode::None).unwrap(), &dist);
    // stock Ghidra's decompiler-based switch analysis finds 35 switch jumps; every table is recovered
    // with the same destinations
    assert_eq!(report("pe O0", &out), (35, 35));
}

#[test]
fn pe_o2_switches_are_recovered() {
    let Some(dist) = require_ghidra_distribution("pe_o2_switches_are_recovered") else { return };
    let path = fixtures().join("pe/funcs-O2.exe");
    let out = compare(&path, |p, d| import_pe(p, d, AnalysisMode::None).unwrap(), &dist);
    assert_eq!(report("pe O2", &out), (34, 34));
}

#[test]
fn thumb_o0_switches_are_recovered() {
    let Some(dist) = require_ghidra_distribution("thumb_o0_switches_are_recovered") else { return };
    let path = fixtures().join("elf/funcs-thumb-O0");
    let out = compare(&path, |p, d| import_elf(p, d, AnalysisMode::None).unwrap(), &dist);
    assert_eq!(report("thumb O0", &out), (33, 33));
}

#[test]
fn the_macho_x86_64_o2_build_has_no_switch_jump_in_the_goldens() {
    // its `COMPUTED_JUMP` rows are stub jumps (source == destination)
    assert!(golden_switches(&fixtures().join("macho/funcs-x86_64-O2")).is_empty());
}

#[test]
fn the_macho_arm64_computed_jumps_are_stub_jumps_outside_every_function() {
    let Some(dist) = require_ghidra_distribution("the_macho_arm64_computed_jumps_are_stub_jumps_outside_every_function") else { return };
    for name in ["funcs-arm64-O0", "funcs-arm64-O2"] {
        let path = fixtures().join("macho").join(name);
        let out = compare(&path, |p, d| import_macho(p, d, AnalysisMode::None).unwrap(), &dist);
        assert_eq!(report(name, &out), (0, 0), "{name}");
    }
}

/// The Mach-O `shapes` and `classes` builds (slice 24 round 8, task X): every switch jump of the stock goldens, and what
/// the `jumptable` root recovers of it: `(jumps, recovered with the golden's destinations)`. `classes-arm64-O2` has five;
/// the fifth (`0x100009658`, golden destination 1) is in a function whose flow reaches bytes the decompiler cannot
/// read, which stock Ghidra's decompiler also reports ("Unable to read bytes", "Bad instruction count exceeded").
#[test]
fn macho_shapes_and_classes_switches_are_recovered() {
    let Some(dist) = require_ghidra_distribution("macho_shapes_and_classes_switches_are_recovered") else { return };
    for (name, expected) in [
        ("shapes-x86_64-O0", (1, 1)),
        ("shapes-x86_64-O2", (2, 2)),
        ("shapes-arm64-O0", (0, 0)),
        ("shapes-arm64-O2", (1, 1)),
        ("classes-arm64-O2", (5, 4)),
    ] {
        let path = fixtures().join("macho").join(name);
        let out = compare(&path, |p, d| import_macho(p, d, AnalysisMode::None).unwrap(), &dist);
        assert_eq!(report(name, &out), expected, "{name}");
    }
}
