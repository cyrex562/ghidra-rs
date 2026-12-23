//! The default analysis of `sqlite-aarch64-O2` (the SQLite amalgamation plus a small driver built for AArch64 Linux with
//! `zig cc -target aarch64-linux-gnu -O2 -g0`, dynamically linked against glibc, with zig's libc stubs and compiler runtime
//! statically linked: 1411 functions, 1334 decompiled; see `ghidra-rs/tests/fixtures/elf/build.sh`), against the stock Ghidra
//! 12.2 goldens. It is the AArch64 twin of `sqlite_fixture.rs` (x86-64). Every comparison pins the number of differences that
//! exist today: an improvement and a regression both fail. The differences are printed (run with `--nocapture`).
//!
//! Two tests share one import (the default analysis of the whole program, about 134 s in a release build; a debug build is
//! about nine times slower): `sqlite_aarch64_o2_analysis_against_stock_ghidra` (functions, calls, data, frames and signatures)
//! and `sqlite_aarch64_o2_c_against_the_stock_decompiler_window` (the C of the decompiler window). The C test compares every
//! one of the 1334 decompiled functions in a release build (about 120 s more). A debug build compares the fixed subset
//! [`DEBUG_C_SUBSET`] instead (40 functions), and raises the decompile timeouts to twelve times Java's, as the x86-64 test does.
//! `GHIDRA_RS_C_ONLY=<substr,..>` restricts the C comparison to the functions whose `<entry>_<name>` contains a substring and
//! prints our C of each difference (the pins are not checked then).

use std::path::{Path, PathBuf};

use ghidra_rs::app::plugin::core::analysis::parity::{
    calls_from_store, data_from_program, diff_calls, diff_data, diff_frames, diff_functions, diff_signatures, frames_from_store,
    parse_calls_tsv, parse_data_tsv, parse_frames_tsv, parse_functions_tsv, parse_signatures_tsv, rows_from_store,
    signatures_from_program,
};
use ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution;
use ghidra_rs::app::decompiler::decomp_interface::TIMEOUT_SCALE_ENV;
use ghidra_rs::app::decompiler::{DecompInterface, DecompileOptions};
use ghidra_rs::decompiler::core::address::Address as CoreAddress;
use ghidra_rs::decompiler::core::arch::{Architecture, ProgramDbDecompilerProgram};
use ghidra_rs::program::database::ProgramDB;
use ghidra_rs::program::model::address::Address;
use ghidra_rs::util::task::DummyMonitor;
use ghidra_ui_model::program_import::{import_elf, AnalysisMode, ImportedProgram};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ghidra-rs/tests/fixtures")
}

/// The sizes of the differences between our default analysis and stock Ghidra's, per analysis.
#[derive(Debug, PartialEq, Eq)]
struct Counts {
    /// Functions in the golden.
    functions: usize,
    /// Functions only one side has, functions on both sides whose entry, name, thunk, no-return flag or body differ.
    function_diff: (usize, usize, usize),
    /// Call/jump references in the golden.
    calls: usize,
    /// References only stock has, references only we have.
    call_diff: (usize, usize),
    /// Rows of the defined-data golden.
    data: usize,
    /// Data rows only stock has, only we have, and at one address with another length or type.
    data_diff: (usize, usize, usize),
    /// Functions of the frames golden.
    frames: usize,
    /// Frames only stock has, only we have, whose calling convention, purge, local size or variables differ.
    frame_diff: (usize, usize, usize),
    /// Rows of the signatures golden.
    signatures: usize,
    /// Signature rows only stock has, only we have, whose source or prototype differ.
    signature_diff: (usize, usize, usize),
}

fn measure(dir: &str, fixture: &str, program: &ImportedProgram) -> Counts {
    let live = program.live.as_ref().expect("a live program");
    let db = live.program();
    let golden = |ext: &str| std::fs::read_to_string(fixtures().join(dir).join(format!("{fixture}.ghidra-{ext}.tsv"))).unwrap();

    let functions = parse_functions_tsv(&golden("functions")).unwrap();
    let ours = {
        let store = db.get_function_store();
        let store = store.read().unwrap();
        let symbols = db.get_symbol_table();
        let symbols = symbols.read().unwrap();
        let externals = db.get_external_store();
        let externals = externals.read().unwrap();
        rows_from_store(&store, &symbols, &externals)
    };
    let fd = diff_functions(&functions, &ours);
    eprintln!("---- {fixture} functions\n{fd}");

    let calls = parse_calls_tsv(&golden("calls")).unwrap();
    let ours_calls = {
        let references = db.get_reference_store();
        let references = references.read().unwrap();
        calls_from_store(&references)
    };
    let (missing, extra) = diff_calls(&calls, &ours_calls);
    for r in &missing {
        eprintln!("{fixture} calls missing {:08x} -> {:08x} {}", r.from, r.to, r.ref_type);
    }
    for r in &extra {
        eprintln!("{fixture} calls extra   {:08x} -> {:08x} {}", r.from, r.to, r.ref_type);
    }

    let data = parse_data_tsv(&golden("data")).unwrap();
    let dd = diff_data(&data, &data_from_program(db));
    eprintln!("---- {fixture} data\n{dd}");

    let frames = parse_frames_tsv(&golden("frames")).unwrap();
    let frd = diff_frames(&frames, &frames_from_store(db));
    eprintln!("---- {fixture} frames\n{frd}");

    let signatures = parse_signatures_tsv(&golden("signatures")).unwrap();
    let sd = diff_signatures(&signatures, &signatures_from_program(db));
    for (entry, ms) in &sd.mismatched {
        for m in ms {
            eprintln!("{fixture} signature {entry}: {m:?}");
        }
    }
    eprintln!("{fixture} signatures missing {:?} extra {:?}", sd.missing, sd.extra);

    Counts {
        functions: functions.len(),
        function_diff: (fd.missing.len(), fd.extra.len(), fd.mismatched.len()),
        calls: calls.len(),
        call_diff: (missing.len(), extra.len()),
        data: data.len(),
        data_diff: (dd.missing.len(), dd.extra.len(), dd.mismatched.len()),
        frames: frames.len(),
        frame_diff: (frd.missing.len(), frd.extra.len(), frd.mismatched.len()),
        signatures: signatures.len(),
        signature_diff: (sd.missing.len(), sd.extra.len(), sd.mismatched.len()),
    }
}

/// The default analysis of `sqlite-aarch64-O2`, done once for both tests.
fn imported() -> Option<&'static ImportedProgram> {
    static IMPORTED: std::sync::OnceLock<Option<ImportedProgram>> = std::sync::OnceLock::new();
    IMPORTED
        .get_or_init(|| {
            let dist = require_ghidra_distribution("sqlite_aarch64_fixture")?;
            if cfg!(debug_assertions) && std::env::var_os(TIMEOUT_SCALE_ENV).is_none() {
                std::env::set_var(TIMEOUT_SCALE_ENV, "12");
            }
            let started = std::time::Instant::now();
            let imported = import_elf(&fixtures().join("elf/sqlite-aarch64-O2"), &dist, AnalysisMode::Default).unwrap();
            eprintln!("sqlite-aarch64-O2: import and default analysis took {:?}", started.elapsed());
            let mut times = imported.analysis_task_millis.clone();
            times.sort_by_key(|(_, ms)| std::cmp::Reverse(*ms));
            for (task, ms) in times.iter().take(10) {
                eprintln!("sqlite-aarch64-O2: analyzer {task}: {ms} ms");
            }
            Some(imported)
        })
        .as_ref()
}

#[test]
fn sqlite_aarch64_o2_analysis_against_stock_ghidra() {
    let Some(imported) = imported() else { return };
    let c = measure("elf", "sqlite-aarch64-O2", imported);
    eprintln!("sqlite-aarch64-O2: {c:#?}");
    assert_eq!(c, PIN_SQLITE_AARCH64_O2);
}

/// `sqlite-aarch64-O2`: every table is exact against the stock Ghidra 12.2 goldens (the 1411 functions, 44628 call/jump
/// references, 14184 data rows, 1334 frames, 1456 signatures) except one frame, that of `sqlite3_str_vappendf` (`01031fc4`):
/// stock has two 16-byte locals at -240 and -224 where ours has one 32-byte local at -240. Ours makes a stack reference from
/// `ldp q17,q16,[x11,#-16]` (`01033750`) at the unaligned stack offset -239 (`x11 = x25 + w8`, `x25 = x29 - 0x70`), the access
/// that fuses the two locals; stock makes no such reference there.
const PIN_SQLITE_AARCH64_O2: Counts = Counts {
    functions: 1411,
    function_diff: (0, 0, 0),
    calls: 44628,
    call_diff: (0, 0),
    data: 14184,
    data_diff: (0, 0, 0),
    frames: 1334,
    frame_diff: (0, 0, 1),
    signatures: 1456,
    signature_diff: (0, 0, 0),
};

fn code_address(program: &ProgramDB, offset: u64) -> Address {
    let decomp = ProgramDbDecompilerProgram::new(program).unwrap();
    let code = Architecture::from_program(&decomp).unwrap().default_code_space();
    decomp.to_model_address(&CoreAddress::new(code, offset)).unwrap()
}

/// `(entry, name, C text)` of every function of a golden directory, in entry order.
fn golden_c(dir: &Path) -> Vec<(u64, String, String)> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let path = e.unwrap().path();
        let file = path.file_name().unwrap().to_string_lossy().to_string();
        let Some(stem) = file.strip_suffix(".c") else { continue };
        let (entry, name) = stem.split_once('_').unwrap();
        let text = std::fs::read_to_string(&path).unwrap().replace("\r\n", "\n");
        out.push((u64::from_str_radix(entry, 16).unwrap(), name.to_string(), text));
    }
    out.sort();
    out
}

/// The text without the blank lines around it and the trailing blanks of each line.
fn trimmed(text: &str) -> String {
    text.trim_matches('\n').lines().map(str::trim_end).collect::<Vec<_>>().join("\n")
}

/// The functions of `sqlite-aarch64-O2` whose C a debug build compares (`<entry>_<name>`, the entry in lower-case hex without
/// leading zeros): every fortieth function (in entry order) whose golden C is at most 30 KB, plus `main`, `_start`, `caseD_0`,
/// `sqlite3_test_control`, `stat64` and the three functions that differ. A release build compares all 1334.
const DEBUG_C_SUBSET: [&str; 40] = [
    "103012c__start",
    "1030164_main",
    "10319f4_sqlite3_soft_heap_limit64",
    "1031ae0_sqlite3_hard_heap_limit64",
    "1034d48_sqlite3_str_value",
    "10355a8_sqlite3_os_init",
    "1039cc0_backupOnePage",
    "103beb0_setResultStrOrError",
    "103d230_sqlite3_column_value",
    "103ff54_sqlite3VdbeCreate",
    "1043bc0_sqlite3ExprListDelete",
    "104633c_sqlite3CreateFunc",
    "10491e0_sqlite3ColumnColl",
    "1049684_sqlite3_test_control",
    "104c8ec_unixShmMap",
    "104eafc_sqlite3ErrorFinish",
    "105491c_pcacheFetchFinishWithInit",
    "1059c88_freeTempSpace",
    "105f35c_sqlite3VdbeHalt",
    "106d310_sqlite3MulInt64",
    "10722c0_sqlite3RowSetTest",
    "1079400_rebuildPage",
    "107ea38_checkList",
    "1082c94_deleteTable",
    "108f17c_sqlite3ExprAlloc",
    "109be58_sqlite3AlterRenameTable",
    "10a281c_exprCodeInlineFunction",
    "10a8cc4_sqlite3SelectDup",
    "10af1b0_notValidImpl",
    "10b3d84_sqlite3SrcListLookup",
    "10c08d8_sqlite3WhereMinMaxOptEarlyOut",
    "10ca224_termIsEquivalence",
    "10d1fb0_windowAggFinal",
    "10de748_updateFromSelect",
    "10e7ee0_statInit",
    "10eb5a8_substrFunc",
    "10f0358_percent_rankValueFunc",
    "10f3cdc_memdbSleep",
    "10f4ee4_stat64",
    "10f52b4_memcpyFast",
];

/// The functions whose C still differs from stock's: the three that hold a global in a local of the function in stock
/// (`sqlite3_soft_heap_limit64`, `sqlite3_hard_heap_limit64` and `sqlite3_os_init`), the family of the x86-64 build's
/// `sqlite3_test_control`.
const SQLITE_AARCH64_C_DIFFERENT: [&str; 3] = ["10319f4_sqlite3_soft_heap_limit64", "1031ae0_sqlite3_hard_heap_limit64", "10355a8_sqlite3_os_init"];

/// The C of `sqlite-aarch64-O2` against stock's decompiler window: every function in a release build, the fixed subset
/// [`DEBUG_C_SUBSET`] in a debug build (see the module documentation).
///
/// In `sqlite3_hard_heap_limit64` stock keeps the global `mem0.hardLimit` in a local (`lVar1 = DAT_0111a788;` after the call,
/// `lVar1 = param_1;` in the branch, `DAT_0111a788 = lVar1;` at the common exit), where ours stores to the global in the
/// branches and nothing at the exit; the phi of the value was merged with the global's high variable in ours but not in stock
/// (the same form as `sqlite3_test_control` of the x86-64 build). A 20-line C program reproduces it (see
/// `docs/decompiler-shapes.md`, "A: SQLite on AArch64"). `sqlite3_soft_heap_limit64` has the same form and
/// `sqlite3_os_init` has it for the global `vfsList` (a loop variable that ours stores to the global).
#[test]
fn sqlite_aarch64_o2_c_against_the_stock_decompiler_window() {
    let Some(imported) = imported() else { return };
    let program = imported.live.as_ref().expect("a live program").program();
    let gold = golden_c(&fixtures().join("elf/sqlite-aarch64-O2.ghidra-c"));
    assert_eq!(gold.len(), 1334, "the golden C files are missing");
    let subset = cfg!(debug_assertions);
    // `GHIDRA_RS_C_ONLY=a,b` restricts the comparison to the functions whose `<entry>_<name>` contains one of the words
    // and prints our C text of each difference (the pins are not checked then).
    let only: Option<Vec<String>> = std::env::var("GHIDRA_RS_C_ONLY").ok().map(|v| v.split(',').map(str::to_string).collect());
    let mut iface = DecompInterface::new();
    // The goldens come from `new DecompileOptions()` without `grabFromProgram`: `protoEvalModel` is `default`.
    let mut options = DecompileOptions::new();
    options.set_proto_eval_model("default");
    assert!(iface.set_options(options));
    assert!(iface.open_program(program));
    assert!(iface.toggle_c_code(true));
    let (mut total, mut exact, mut different) = (0, 0, Vec::new());
    let started = std::time::Instant::now();
    for (entry, name, stock) in &gold {
        let label = format!("{entry:x}_{name}");
        if let Some(only) = &only {
            if !only.iter().any(|o| label.contains(o.as_str())) {
                continue;
            }
        } else if subset && !DEBUG_C_SUBSET.contains(&label.as_str()) {
            continue;
        }
        total += 1;
        let res = iface.decompile_function_at(&code_address(program, *entry), 0, &DummyMonitor);
        if !res.decompile_completed() {
            eprintln!("{label} failed: {:?}", res.get_error_message());
            different.push(label);
            continue;
        }
        let ours = trimmed(res.get_c_code().unwrap_or_default());
        if ours == trimmed(stock) {
            exact += 1;
        } else {
            let (a, b) = (ours.clone(), trimmed(stock));
            for (i, (x, y)) in a.lines().zip(b.lines()).enumerate() {
                if x != y {
                    eprintln!("{label} line {}\n  ours : {x}\n  stock: {y}", i + 1);
                    break;
                }
            }
            if only.is_some() {
                eprintln!("---- {label} ours\n{ours}\n---- {label} stock\n{}", trimmed(stock));
            }
            different.push(label);
        }
    }
    if only.is_some() {
        eprintln!("C-only run: {exact} of {total} exact; different: {different:?}");
        return;
    }
    eprintln!("sqlite-aarch64-O2 C output: {exact} of {total} exact, decompiling took {:?}; different: {different:?}", started.elapsed());
    assert_eq!(total, if subset { DEBUG_C_SUBSET.len() } else { 1334 }, "the subset names a function the golden lacks");
    assert_eq!(different, SQLITE_AARCH64_C_DIFFERENT, "the functions whose C differs from stock's changed");
    assert_eq!(exact, total - SQLITE_AARCH64_C_DIFFERENT.len());
}
