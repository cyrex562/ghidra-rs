//! The default analysis of the second end-to-end fixture, `shapes.c` (about thirty small user functions,
//! one C shape each; see `ghidra-rs/tests/fixtures/elf/README.md`), against the stock Ghidra 12.2 goldens:
//! the ELF builds `shapes-O0`, `shapes-O2` and the PE builds `shapes-O0.exe`, `shapes-O2.exe`.
//!
//! This is measurement (task G5 of slice 8): every comparison pins the *number of differences* that exist today,
//! so a fix shows up as a failing test that asks for the pin to be lowered, and a regression fails it too.
//! Nothing here is lenient: a count that is not exactly the pinned one fails. The differences themselves are
//! printed (run with `--nocapture`) and triaged in `docs/decompiler-shapes.md`, "G5".

use std::path::{Path, PathBuf};

use ghidra_rs::app::plugin::core::analysis::parity::{
    calls_from_store, data_from_program, diff_calls, diff_data, diff_frames, diff_functions, diff_signatures, frames_from_store,
    parse_calls_tsv, parse_data_tsv, parse_frames_tsv, parse_functions_tsv, parse_signatures_tsv, rows_from_store,
    signatures_from_program,
};
use ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution;
use ghidra_ui_model::program_import::{import_elf, import_pe, AnalysisMode, ImportedProgram};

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

fn elf_counts(test: &str, fixture: &str) -> Option<Counts> {
    let dist = require_ghidra_distribution(test)?;
    let imported = import_elf(&fixtures().join("elf").join(fixture), &dist, AnalysisMode::Default).unwrap();
    Some(measure("elf", fixture, &imported))
}

fn pe_counts(test: &str, fixture: &str) -> Option<Counts> {
    let dist = require_ghidra_distribution(test)?;
    let imported = import_pe(&fixtures().join("pe").join(fixture), &dist, AnalysisMode::Default).unwrap();
    Some(measure("pe", fixture, &imported))
}

#[test]
fn shapes_o0_analysis_against_stock_ghidra() {
    let Some(c) = elf_counts("shapes_o0_analysis_against_stock_ghidra", "shapes-O0") else { return };
    eprintln!("shapes-O0: {c:#?}");
    assert_eq!(c, PIN_ELF_O0);
}

#[test]
fn shapes_o2_analysis_against_stock_ghidra() {
    let Some(c) = elf_counts("shapes_o2_analysis_against_stock_ghidra", "shapes-O2") else { return };
    eprintln!("shapes-O2: {c:#?}");
    assert_eq!(c, PIN_ELF_O2);
}

#[test]
fn shapes_o0_exe_analysis_against_stock_ghidra() {
    let Some(c) = pe_counts("shapes_o0_exe_analysis_against_stock_ghidra", "shapes-O0.exe") else { return };
    eprintln!("shapes-O0.exe: {c:#?}");
    assert_eq!(c, PIN_PE_O0);
}

#[test]
fn shapes_o2_exe_analysis_against_stock_ghidra() {
    let Some(c) = pe_counts("shapes_o2_exe_analysis_against_stock_ghidra", "shapes-O2.exe") else { return };
    eprintln!("shapes-O2.exe: {c:#?}");
    assert_eq!(c, PIN_PE_O2);
}

/// `shapes-O0`: the defined data is exact, the 8-byte `undefined *` cells of `names[]` and `op_table[]` (the
/// `Create Address Tables` analyzer, `AddressTableAnalyzer`) included. Everything is exact.
const PIN_ELF_O0: Counts = Counts {
    functions: 60,
    function_diff: (0, 0, 0),
    calls: 158,
    call_diff: (0, 0),
    data: 485,
    data_diff: (0, 0, 0),
    frames: 43,
    frame_diff: (0, 0, 0),
    signatures: 69,
    signature_diff: (0, 0, 0),
};
/// `shapes-O2`: the defined data is exact (the `undefined *` cells of `names[]`, the `pointer` cells of `op_table[]`, and
/// the 9-byte string of the catalog's `?washer`, which needs the data reference the return-value pointer analysis puts on
/// the `ADD RAX,0x18` of `catalog_total`).
const PIN_ELF_O2: Counts = Counts {
    functions: 58,
    function_diff: (0, 0, 0),
    calls: 120,
    call_diff: (0, 0),
    data: 430,
    data_diff: (0, 0, 0),
    frames: 43,
    frame_diff: (0, 0, 0),
    signatures: 66,
    signature_diff: (0, 0, 0),
};
/// `shapes-O0.exe`: the defined data is exact (D3: the address tables are `undefined *`), and the Parameter ID prototypes are exact against the Linux goldens (round 5; ten differed in one
/// parameter type against the Windows ones; the external rows of the signatures golden are all listed since W1).
const PIN_PE_O0: Counts = Counts {
    functions: 562,
    function_diff: (0, 0, 0),
    calls: 5163,
    call_diff: (0, 0),
    data: 1915,
    data_diff: (0, 0, 0),
    frames: 532,
    frame_diff: (0, 0, 0),
    signatures: 602,
    signature_diff: (0, 0, 0),
};
/// `shapes-O2.exe`: the functions are exact (the switch case blocks are `switchD_1400017ac::caseD_<n>`, N2); the data rows
/// match since the constant propagator takes its starts in Java's `HashSet` order with two workers (slice 24 round 3 A/X;
/// `140033600` had depended on that order, D3); the prototypes are exact (five differed against the Windows goldens).
const PIN_PE_O2: Counts = Counts {
    functions: 562,
    function_diff: (0, 0, 0),
    calls: 5140,
    call_diff: (0, 0),
    data: 1892,
    data_diff: (0, 0, 0),
    frames: 532,
    frame_diff: (0, 0, 0),
    signatures: 602,
    signature_diff: (0, 0, 0),
};

// ---- AArch64 builds (slice 18, task A1): zig cc -target aarch64-linux-gnu, see `docs/decompiler-shapes.md`, "A1" ----

#[test]
fn shapes_aarch64_o0_analysis_against_stock_ghidra() {
    let Some(c) = elf_counts("shapes_aarch64_o0_analysis_against_stock_ghidra", "shapes-aarch64-O0") else { return };
    eprintln!("shapes-aarch64-O0: {c:#?}");
    assert_eq!(c, PIN_AARCH64_O0);
}

#[test]
fn shapes_aarch64_o2_analysis_against_stock_ghidra() {
    let Some(c) = elf_counts("shapes_aarch64_o2_analysis_against_stock_ghidra", "shapes-aarch64-O2") else { return };
    eprintln!("shapes-aarch64-O2: {c:#?}");
    assert_eq!(c, PIN_AARCH64_O2);
}

/// `shapes-aarch64-O0` (measured at the start of A1; slice 20 G1: DWARF globals imported, data diffs 2 -> 1, the row left was `010220a0`, `pointer` in stock and `undefined *` here; slice 20 D1: the ELF header `p_vaddr` operand references make it a `pointer`, data diffs 1 -> 0).
const PIN_AARCH64_O0: Counts = Counts {
    functions: 56,
    function_diff: (0,0,0),
    calls: 214,
    call_diff: (0,0),
    data: 503,
    data_diff: (0,0,0),
    frames: 40,
    frame_diff: (0,0,0),
    signatures: 64,
    signature_diff: (0,0,0),
};
/// `shapes-aarch64-O2` (measured at the start of A1).
const PIN_AARCH64_O2: Counts = Counts {
    functions: 54,
    function_diff: (0,0,0),
    calls: 115,
    call_diff: (0,0),
    data: 427,
    data_diff: (0,0,0),
    frames: 40,
    frame_diff: (0,0,0),
    signatures: 61,
    signature_diff: (0,0,0),
};

// ---- MinGW DLLs (slice 24 round 9, task D): zig cc -shared, see `ghidra-rs/tests/fixtures/pe/build.sh` ----

#[test]
fn shapes_o2_dll_analysis_against_stock_ghidra() {
    let Some(c) = pe_counts("shapes_o2_dll_analysis_against_stock_ghidra", "shapes-O2.dll") else { return };
    eprintln!("shapes-O2.dll: {c:#?}");
    assert_eq!(c, PIN_PE_DLL_O2);
}

#[test]
fn shapes_x86_o2_dll_analysis_against_stock_ghidra() {
    let Some(c) = pe_counts("shapes_x86_o2_dll_analysis_against_stock_ghidra", "shapes-x86-O2.dll") else { return };
    eprintln!("shapes-x86-O2.dll: {c:#?}");
    assert_eq!(c, PIN_PE_X86_DLL_O2);
}

/// `shapes-O2.dll` (x86-64 MinGW DLL with named exports, `DllMain` as `entry`, base relocations): every table is exact against
/// the Linux goldens (round 9 task D; the one difference at the start was the unnamed parameter of the archive's `atexit`
/// signature, which stock prints as `param_1`).
const PIN_PE_DLL_O2: Counts = Counts {
    functions: 537,
    function_diff: (0, 0, 0),
    calls: 5097,
    call_diff: (0, 0),
    data: 1898,
    data_diff: (0, 0, 0),
    frames: 522,
    frame_diff: (0, 0, 0),
    signatures: 561,
    signature_diff: (0, 0, 0),
};
/// `shapes-x86-O2.dll` (32-bit MinGW DLL): exact as well.
const PIN_PE_X86_DLL_O2: Counts = Counts {
    functions: 108,
    function_diff: (0, 0, 0),
    calls: 822,
    call_diff: (0, 0),
    data: 2224,
    data_diff: (0, 0, 0),
    frames: 95,
    frame_diff: (0, 0, 0),
    signatures: 132,
    signature_diff: (0, 0, 0),
};
