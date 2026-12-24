//! The default analysis of `sqlite-O2.exe`, the SQLite amalgamation plus a small driver as a Windows x86-64 PE (`zig cc
//! -target x86_64-windows-gnu -O2 -g0`, MinGW-w64 CRT statically linked, no PDB; see `ghidra-rs/tests/fixtures/pe/build.sh`),
//! against the stock Ghidra 12.2 goldens: the same program as `sqlite_fixture.rs` (ELF) and `sqlite_aarch64_fixture.rs`. Every
//! comparison pins the number of differences that exist today: an improvement and a regression both fail. The differences
//! are printed (run with `--nocapture`).
//!
//! Two tests share one import: `sqlite_pe_analysis_against_stock_ghidra` (functions, calls, data, frames and signatures) and
//! `sqlite_pe_c_against_the_stock_decompiler_window` (the C of the decompiler window). A release build compares every
//! decompiled function; a debug build, which is about nine times slower, compares the fixed subset [`DEBUG_C_SUBSET`] and
//! raises the decompile timeouts to twelve times Java's, as the ELF test does. The import takes about 8 minutes in a release
//! build on a loaded machine (the Decompiler Parameter ID analyzer, which stock runs on a PE and not on an ELF, is 45% of it),
//! so about 70 minutes in a debug one: run this file in release.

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
use ghidra_ui_model::program_import::{import_pe, AnalysisMode, ImportedProgram};

fn fixtures() -> PathBuf {
    ghidra_rs::app::decompiler::decomp_interface::deterministic_decompile_limits();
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

/// The default analysis of `sqlite-O2.exe`, done once for both tests.
fn imported() -> Option<&'static ImportedProgram> {
    static IMPORTED: std::sync::OnceLock<Option<ImportedProgram>> = std::sync::OnceLock::new();
    IMPORTED
        .get_or_init(|| {
            let dist = require_ghidra_distribution("sqlite_pe_fixture")?;
            if cfg!(debug_assertions) && std::env::var_os(TIMEOUT_SCALE_ENV).is_none() {
                std::env::set_var(TIMEOUT_SCALE_ENV, "12");
            }
            let started = std::time::Instant::now();
            let imported = import_pe(&fixtures().join("pe/sqlite-O2.exe"), &dist, AnalysisMode::Default).unwrap();
            eprintln!("sqlite-O2.exe: import and default analysis took {:?}", started.elapsed());
            let mut times = imported.analysis_task_millis.clone();
            times.sort_by_key(|(_, ms)| std::cmp::Reverse(*ms));
            for (task, ms) in times.iter().take(10) {
                eprintln!("sqlite-O2.exe: analyzer {task}: {ms} ms");
            }
            Some(imported)
        })
        .as_ref()
}

#[test]
fn sqlite_pe_analysis_against_stock_ghidra() {
    let Some(imported) = imported() else { return };
    let c = measure("pe", "sqlite-O2.exe", imported);
    eprintln!("sqlite-O2.exe: {c:#?}");
    assert_eq!(c, PIN_SQLITE_O2);
}

/// `sqlite-O2.exe` against the stock goldens (see the module documentation): the 1882 functions, 46864 call/jump
/// references, 9923 data rows, 1814 frames and 1981 signatures are exact (the frame of `FUN_140002f60` became exact
/// when the symbolic propagator took a jump's flows from its flow references, as `InstructionDB.getFlows` does).
///
/// Two causes made the first measurement (166 signature and 258 C differences) so much worse. (1) Stock's Decompiler
/// Parameter ID leaves a function alone when the decompiler returns its value in a `unique` temporary (the return
/// varnode is the output of a conditional-execution merge, as in `if (p) memset(p, 0, n); return p;`):
/// `HighFunctionDBUtil.commitParamsToDatabase` builds the `ReturnParameterImpl`, and `VariableUtilities.checkStorage`
/// throws `InvalidInputException` for unique storage, which `DecompilerParameterIdCmd.analyzeFunction` swallows (the
/// function keeps source `DEFAULT`). (2) The order of the start points of `AcyclicCallGraphBuilder` is the iteration
/// order of a Java `HashSet<Address>`, which decides where the call graph's cycles (the SQLite core is one big one)
/// are cut and so which callee prototypes a caller sees.
const PIN_SQLITE_O2: Counts = Counts {
    functions: 1882,
    function_diff: (0, 0, 0),
    calls: 46864,
    call_diff: (0, 0),
    data: 9923,
    data_diff: (0, 0, 0),
    frames: 1814,
    frame_diff: (0, 0, 0),
    signatures: 1981,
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

/// The functions of `sqlite-O2.exe` whose C a debug build compares (`<entry>_<name>`, the entry in lower-case hex): every
/// fourteenth function whose golden C is at most 30 KB. A release build compares all 1813.
const DEBUG_C_SUBSET: [&str; 128] = [
    "140001000_FUN_140001000",
    "140002a30_FUN_140002a30",
    "140005710_FUN_140005710",
    "140005e30_FUN_140005e30",
    "1400068b0_FUN_1400068b0",
    "140008310_FUN_140008310",
    "140009f90_FUN_140009f90",
    "14000bf00_FUN_14000bf00",
    "14000d110_FUN_14000d110",
    "14000d470_FUN_14000d470",
    "14000dd00_FUN_14000dd00",
    "14000e190_FUN_14000e190",
    "14000e5a0_FUN_14000e5a0",
    "14000efb0_FUN_14000efb0",
    "14000f810_FUN_14000f810",
    "140010420_FUN_140010420",
    "140012680_FUN_140012680",
    "140013e40_FUN_140013e40",
    "140014d20_FUN_140014d20",
    "140016ac0_FUN_140016ac0",
    "1400178f0_FUN_1400178f0",
    "1400181c0_FUN_1400181c0",
    "140018e60_FUN_140018e60",
    "140019ce0_FUN_140019ce0",
    "14001b460_FUN_14001b460",
    "14001c830_FUN_14001c830",
    "14001d2e0_FUN_14001d2e0",
    "14001f140_FUN_14001f140",
    "140020480_FUN_140020480",
    "140020a40_FUN_140020a40",
    "1400236b0_FUN_1400236b0",
    "140024db0_FUN_140024db0",
    "140026590_FUN_140026590",
    "140028a40_FUN_140028a40",
    "140029720_FUN_140029720",
    "14002bce0_FUN_14002bce0",
    "14002d6f0_FUN_14002d6f0",
    "14002fb40_FUN_14002fb40",
    "140031730_FUN_140031730",
    "140032b50_FUN_140032b50",
    "140034180_FUN_140034180",
    "14003ffb0_FUN_14003ffb0",
    "140041280_FUN_140041280",
    "1400444b0_FUN_1400444b0",
    "140045b60_FUN_140045b60",
    "1400473f0_FUN_1400473f0",
    "14004b6d0_FUN_14004b6d0",
    "14004d350_FUN_14004d350",
    "14004f2b0_FUN_14004f2b0",
    "1400511b0_FUN_1400511b0",
    "140052c50_FUN_140052c50",
    "140054340_FUN_140054340",
    "1400558d0_FUN_1400558d0",
    "14005bfa0_FUN_14005bfa0",
    "140061da0_FUN_140061da0",
    "140063ee0_FUN_140063ee0",
    "1400691f0_FUN_1400691f0",
    "140070930_FUN_140070930",
    "1400739d0_FUN_1400739d0",
    "140074710_FUN_140074710",
    "140078720_FUN_140078720",
    "14007b360_FUN_14007b360",
    "14007ce40_FUN_14007ce40",
    "14007f740_FUN_14007f740",
    "140080d00_FUN_140080d00",
    "140082a20_FUN_140082a20",
    "1400862e0_FUN_1400862e0",
    "140088f80_FUN_140088f80",
    "14008a300_FUN_14008a300",
    "14008c860_FUN_14008c860",
    "1400978a0_FUN_1400978a0",
    "140099970_FUN_140099970",
    "14009a8b0_FUN_14009a8b0",
    "14009ca90_FUN_14009ca90",
    "1400a44d0_FUN_1400a44d0",
    "1400a7690_FUN_1400a7690",
    "1400aade0_FUN_1400aade0",
    "1400aefb0_FUN_1400aefb0",
    "1400b2250_FUN_1400b2250",
    "1400b8610_FUN_1400b8610",
    "1400bf660_FUN_1400bf660",
    "1400c0450_FUN_1400c0450",
    "1400c4550_FUN_1400c4550",
    "1400c5320_FUN_1400c5320",
    "1400c6a00_FUN_1400c6a00",
    "1400c7d80_FUN_1400c7d80",
    "1400ca550_FUN_1400ca550",
    "1400cc050_FUN_1400cc050",
    "1400cc6c0_FUN_1400cc6c0",
    "1400cd5d0_FUN_1400cd5d0",
    "1400cfcf0_FUN_1400cfcf0",
    "1400cfe80_FUN_1400cfe80",
    "1400d06d0_FUN_1400d06d0",
    "1400d1390_tls_callback_0",
    "1400d1780_FUN_1400d1780",
    "1400d1f90_FUN_1400d1f90",
    "1400d2760_FUN_1400d2760",
    "1400d30d0_FUN_1400d30d0",
    "1400d3270_FUN_1400d3270",
    "1400d3530_FUN_1400d3530",
    "1400d3790_FUN_1400d3790",
    "1400d3980_FUN_1400d3980",
    "1400d79d0_FUN_1400d79d0",
    "1400d9d70_FUN_1400d9d70",
    "1400dcf30_FUN_1400dcf30",
    "1400defc0_FUN_1400defc0",
    "1400e1860_FUN_1400e1860",
    "1400e37a0_FUN_1400e37a0",
    "1400e3e00_FUN_1400e3e00",
    "1400e5680_FUN_1400e5680",
    "1400e63e0_FUN_1400e63e0",
    "1400e7750_FUN_1400e7750",
    "1400eb700_FUN_1400eb700",
    "1400edc40_FUN_1400edc40",
    "1400eefc0_FUN_1400eefc0",
    "1400ef710_FUN_1400ef710",
    "1400f0540_FUN_1400f0540",
    "1400f1290_FUN_1400f1290",
    "1400f2330_FUN_1400f2330",
    "1400f3360_FUN_1400f3360",
    "1400f47b0_FUN_1400f47b0",
    "1400f5730_FUN_1400f5730",
    "1400f6690_FUN_1400f6690",
    "1400f6c20_FUN_1400f6c20",
    "1400f74a0_FUN_1400f74a0",
    "1400f7e00_FUN_1400f7e00",
    "1400f8170_FUN_1400f8170",
    "1400f8630_FUN_1400f8630",
];

/// The functions whose C still differs from stock's.
const SQLITE_C_DIFFERENT: [&str; 1] = [
    // ours prints `/* WARNING: Removing unreachable block (ram,0x0001400b9e7e) */`, stock does not (the rest of the C is stock's).
    // Ours resolves three constant branches one after the other (`determinedbranch`, then `unreachable` warns of the dead block, at
    // 0x1400b9e46, 0x1400b9e60 and 0x1400b9e7e); stock warns of the first two, so its third dead block goes without the action
    // that warns
    //
    // Round 17 (task FR2), traced: the three dead blocks are the `OR reg,0x80; MOV [..],reg` stores of the `PEXTRW`/`TEST DL,1`
    // lane tests at 0x1400b9e3c..0x1400b9e78 of a vectorised loop. Ours resolves them one per `mainloop` iteration, `ActionDeterminedBranch`
    // on the (merged) block at 0x1400b9e3c each time and `ActionUnreachable` warning of the dead block after it. `removeUnreachableBlocks`,
    // `structureReset`, `ActionDeterminedBranch` and `ActionRedundBranch` match the 12.2 C++ line by line, so stock must reach the third
    // lane's dead block by another route that does not warn (the lane-7 store reads `[RBP-0x14]`, a stack slot, where lanes 5 and 6 store
    // registers; unverified lead: the stack heritage pass may be where its condition first becomes constant)
    "1400b9bf0_FUN_1400b9bf0",
];

/// The C of `sqlite-O2.exe` against stock's decompiler window: every function in a release build, the fixed subset
/// [`DEBUG_C_SUBSET`] in a debug build (see the module documentation for why).
///
/// 1812 of the 1813 are exact in a release build ([`SQLITE_C_DIFFERENT`] is the one that is not; it is not in the debug
/// subset). The goldens are decompiled with `DecompileOptions`' defaults, the prototypes being the committed ones: the C
/// of a function therefore also depends on the signatures of everything it calls.
#[test]
fn sqlite_pe_c_against_the_stock_decompiler_window() {
    let Some(imported) = imported() else { return };
    let program = imported.live.as_ref().expect("a live program").program();
    let gold = golden_c(&fixtures().join("pe/sqlite-O2.exe.ghidra-c"));
    assert_eq!(gold.len(), 1813, "the golden C files are missing");
    let subset = cfg!(debug_assertions);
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
        if subset && !DEBUG_C_SUBSET.contains(&label.as_str()) {
            continue;
        }
        // `GHIDRA_RS_C_ONLY=<substring>,<substring>` decompiles only the functions whose label contains one of them (triage).
        if let Ok(only) = std::env::var("GHIDRA_RS_C_ONLY") {
            if !only.split(',').any(|o| label.contains(o)) {
                continue;
            }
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
            if let Some(dir) = std::env::var_os("GHIDRA_RS_C_DIFF_OUT") {
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(Path::new(&dir).join(format!("{label}.c")), &ours).unwrap();
            }
            let (a, b) = (ours.clone(), trimmed(stock));
            for (i, (x, y)) in a.lines().zip(b.lines()).enumerate() {
                if x != y {
                    eprintln!("{label} line {}\n  ours : {x}\n  stock: {y}", i + 1);
                    break;
                }
            }
            different.push(label);
        }
    }
    eprintln!("sqlite-O2.exe C output: {exact} of {total} exact, decompiling took {:?}; different: {different:?}", started.elapsed());
    if std::env::var_os("GHIDRA_RS_C_ONLY").is_some() {
        return;
    }
    assert_eq!(total, if subset { DEBUG_C_SUBSET.len() } else { 1813 }, "the subset names a function the golden lacks");
    let expected: Vec<&str> =
        SQLITE_C_DIFFERENT.iter().copied().filter(|l| !subset || DEBUG_C_SUBSET.contains(l)).collect();
    assert_eq!(different, expected, "the functions whose C differs from stock's changed");
    assert_eq!(exact, total - expected.len());
}
