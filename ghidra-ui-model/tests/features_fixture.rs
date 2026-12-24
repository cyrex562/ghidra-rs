//! The default analysis of the fourth end-to-end fixture, `features.c` (an original C program: float and double
//! arithmetic and conversions, structures by value, dense and sparse switches, setjmp/longjmp, a `va_list` consumer,
//! function-pointer tables, 2-D arrays, static locals, const tables, string handling; see
//! `ghidra-rs/tests/fixtures/elf/README.md`), against the stock Ghidra 12.2 goldens: the ELF builds `features-O0`,
//! `features-O2` (gcc, dynamically linked against glibc) and the PE builds `features-O0.exe`, `features-O2.exe`
//! (`zig cc`, MinGW).
//!
//! This is measurement (task G7 of slice 12): every comparison pins the *number of differences* that exist today,
//! so a fix shows up as a failing test that asks for the pin to be lowered, and a regression fails it too.
//! Nothing here is lenient: a count that is not exactly the pinned one fails. The differences themselves are
//! printed (run with `--nocapture`) and triaged in `docs/decompiler-shapes.md`, "G7".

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
fn features_o0_analysis_against_stock_ghidra() {
    let Some(c) = elf_counts("features_o0_analysis_against_stock_ghidra", "features-O0") else { return };
    eprintln!("features-O0: {c:#?}");
    assert_eq!(c, PIN_ELF_O0);
}

#[test]
fn features_o2_analysis_against_stock_ghidra() {
    let Some(c) = elf_counts("features_o2_analysis_against_stock_ghidra", "features-O2") else { return };
    eprintln!("features-O2: {c:#?}");
    assert_eq!(c, PIN_ELF_O2);
}

#[test]
fn features_o0_exe_analysis_against_stock_ghidra() {
    let Some(c) = pe_counts("features_o0_exe_analysis_against_stock_ghidra", "features-O0.exe") else { return };
    eprintln!("features-O0.exe: {c:#?}");
    assert_eq!(c, PIN_PE_O0);
}

#[test]
fn features_o2_exe_analysis_against_stock_ghidra() {
    let Some(c) = pe_counts("features_o2_exe_analysis_against_stock_ghidra", "features-O2.exe") else { return };
    eprintln!("features-O2.exe: {c:#?}");
    assert_eq!(c, PIN_PE_O2);
}

/// `features-O0`: functions, calls, data, frames and signatures all exact.
const PIN_ELF_O0: Counts = Counts {
    functions: 80,
    function_diff: (0, 0, 0),
    calls: 288,
    call_diff: (0, 0),
    data: 636,
    data_diff: (0, 0, 0),
    frames: 59,
    frame_diff: (0, 0, 0),
    signatures: 91,
    signature_diff: (0, 0, 0),
};
/// `features-O2`: functions, calls, data, frames and signatures all exact (the 80-byte `grid` of `.bss` is the `undefined4` cells at the offsets the
/// code references, as in stock: F1).
const PIN_ELF_O2: Counts = Counts {
    functions: 78,
    function_diff: (0, 0, 0),
    calls: 190,
    call_diff: (0, 0),
    data: 575,
    data_diff: (0, 0, 0),
    frames: 59,
    frame_diff: (0, 0, 0),
    signatures: 88,
    signature_diff: (0, 0, 0),
};
/// `features-O0.exe`: functions, calls (the `longjmp` call through the IAT is `COMPUTED_CALL_TERMINATOR`, as stock's), frames and data exact; the signature rows are exact
/// against the Linux goldens (round 5; 6 differed against the Windows ones, Parameter ID run-to-run variation).
const PIN_PE_O0: Counts = Counts {
    functions: 581,
    function_diff: (0, 0, 0),
    calls: 5255,
    call_diff: (0, 0),
    data: 1998,
    data_diff: (0, 0, 0),
    frames: 550,
    frame_diff: (0, 0, 0),
    signatures: 624,
    signature_diff: (0, 0, 0),
};
/// `features-O2.exe`: functions and calls exact (the `longjmp` call at `1400017b1` and the body of `140001790` match stock); the signature rows are exact (14 differed against the Windows goldens);
/// the data rows match since the constant propagator takes its starts in Java's `HashSet` order with two workers (slice 24
/// round 3 A/X; `140034970`/`140034978` had depended on that order, see "F1" in `docs/decompiler-shapes.md`).
const PIN_PE_O2: Counts = Counts {
    functions: 581,
    function_diff: (0, 0, 0),
    calls: 5175,
    call_diff: (0, 0),
    data: 2096,
    data_diff: (0, 0, 0),
    frames: 550,
    frame_diff: (0, 0, 0),
    signatures: 624,
    signature_diff: (0, 0, 0),
};

// ---- the MSVC builds (slice 14, task G8): `features.c` and `funcs.c` built with `cl /Od|/O2 /MD` (see `ghidra-rs/tests/fixtures/pe/build_msvc.cmd`);
// measurement only, causes in `docs/decompiler-shapes.md`, "G8" ----

fn msvc_counts(test: &str, fixture: &str) -> Option<Counts> {
    pe_counts(test, fixture)
}

#[test]
fn features_msvc_o0_analysis_against_stock_ghidra() {
    let Some(c) = msvc_counts("features_msvc_o0_analysis_against_stock_ghidra", "features-msvc-O0.exe") else { return };
    eprintln!("features-msvc-O0.exe: {c:#?}");
    assert_eq!(c, PIN_MSVC_FEATURES_O0);
}

#[test]
fn features_msvc_o2_analysis_against_stock_ghidra() {
    let Some(c) = msvc_counts("features_msvc_o2_analysis_against_stock_ghidra", "features-msvc-O2.exe") else { return };
    eprintln!("features-msvc-O2.exe: {c:#?}");
    assert_eq!(c, PIN_MSVC_FEATURES_O2);
}

#[test]
fn funcs_msvc_o0_analysis_against_stock_ghidra() {
    let Some(c) = msvc_counts("funcs_msvc_o0_analysis_against_stock_ghidra", "funcs-msvc-O0.exe") else { return };
    eprintln!("funcs-msvc-O0.exe: {c:#?}");
    assert_eq!(c, PIN_MSVC_FUNCS_O0);
}

#[test]
fn funcs_msvc_o2_analysis_against_stock_ghidra() {
    let Some(c) = msvc_counts("funcs_msvc_o2_analysis_against_stock_ghidra", "funcs-msvc-O2.exe") else { return };
    eprintln!("funcs-msvc-O2.exe: {c:#?}");
    assert_eq!(c, PIN_MSVC_FUNCS_O2);
}

// Pins measured by task G9 (slice 14); task F2 (slice 15) ported the Function ID analyzer, which names
// and types the CRT library functions (`snprintf`, `_vfprintf_l`, `vsnprintf`) as stock does, and
// removed every function and signature difference (and the frames of the library functions); docs "F2".
const PIN_MSVC_FEATURES_O0: Counts = Counts {
    functions: 122,
    function_diff: (0, 0, 0),
    calls: 481,
    call_diff: (0, 0),
    data: 700,
    data_diff: (0, 0, 0),
    frames: 91,
    frame_diff: (0, 0, 0),
    signatures: 160,
    signature_diff: (0, 0, 0),
};
const PIN_MSVC_FEATURES_O2: Counts = Counts {
    functions: 117,
    function_diff: (0, 0, 0),
    calls: 388,
    call_diff: (0, 0),
    data: 626,
    data_diff: (0, 0, 0),
    frames: 87,
    // was (0, 0, 1) until slice 15's X1 injected the call fixups in the constant propagator (stock computes the stack offsets after a
    // `__security_check_cookie` call 8 below the real ones); see `docs/decompiler-shapes.md`, "X1"
    frame_diff: (0, 0, 0),
    signatures: 154,
    signature_diff: (0, 0, 0),
};
const PIN_MSVC_FUNCS_O0: Counts = Counts {
    functions: 70,
    function_diff: (0, 0, 0),
    calls: 230,
    call_diff: (0, 0),
    data: 390,
    data_diff: (0, 0, 0),
    frames: 44,
    frame_diff: (0, 0, 0),
    signatures: 102,
    signature_diff: (0, 0, 0),
};
const PIN_MSVC_FUNCS_O2: Counts = Counts {
    functions: 69,
    function_diff: (0, 0, 0),
    calls: 221,
    call_diff: (0, 0),
    data: 382,
    data_diff: (0, 0, 0),
    frames: 43,
    frame_diff: (0, 0, 0),
    signatures: 101,
    signature_diff: (0, 0, 0),
};

/// The stock goldens of the MSVC builds exist and have the sizes measured by task G8 (functions, call/jump references, defined data rows, frames,
/// signature rows): they are the targets once the builds import.
#[test]
fn msvc_goldens_have_the_measured_sizes() {
    let rows = |fixture: &str, ext: &str| {
        let text = std::fs::read_to_string(fixtures().join("pe").join(format!("{fixture}.ghidra-{ext}.tsv"))).unwrap();
        text.lines().filter(|l| !l.is_empty() && !l.starts_with('#')).count()
    };
    let counts = |fixture: &str| (rows(fixture, "functions"), rows(fixture, "calls"), rows(fixture, "data"), rows(fixture, "frames"), rows(fixture, "signatures"));
    assert_eq!(counts("features-msvc-O0.exe"), GOLDEN_FEATURES_O0);
    assert_eq!(counts("features-msvc-O2.exe"), GOLDEN_FEATURES_O2);
    assert_eq!(counts("funcs-msvc-O0.exe"), GOLDEN_FUNCS_O0);
    assert_eq!(counts("funcs-msvc-O2.exe"), GOLDEN_FUNCS_O2);
}
const GOLDEN_FEATURES_O0: (usize, usize, usize, usize, usize) = (122, 481, 700, 91, 160);
const GOLDEN_FEATURES_O2: (usize, usize, usize, usize, usize) = (117, 388, 626, 87, 154);
const GOLDEN_FUNCS_O0: (usize, usize, usize, usize, usize) = (70, 230, 390, 44, 102);
const GOLDEN_FUNCS_O2: (usize, usize, usize, usize, usize) = (69, 221, 382, 43, 101);

// ---- the 32-bit MSVC builds (slice 16, task W1): `features.c` and `funcs.c` built with the x86 `cl /Od|/O2 /MD` (`build_msvc.cmd`, `vcvars32.bat`);
// measurement, causes in `docs/decompiler-shapes.md`, "W1" ----

#[test]
fn features_msvc32_o0_analysis_against_stock_ghidra() {
    let Some(c) = msvc_counts("features_msvc32_o0_analysis_against_stock_ghidra", "features-msvc32-O0.exe") else { return };
    eprintln!("features-msvc32-O0.exe: {c:#?}");
    assert_eq!(c, PIN_MSVC32_FEATURES_O0);
}

#[test]
fn features_msvc32_o2_analysis_against_stock_ghidra() {
    let Some(c) = msvc_counts("features_msvc32_o2_analysis_against_stock_ghidra", "features-msvc32-O2.exe") else { return };
    eprintln!("features-msvc32-O2.exe: {c:#?}");
    assert_eq!(c, PIN_MSVC32_FEATURES_O2);
}

#[test]
fn funcs_msvc32_o0_analysis_against_stock_ghidra() {
    let Some(c) = msvc_counts("funcs_msvc32_o0_analysis_against_stock_ghidra", "funcs-msvc32-O0.exe") else { return };
    eprintln!("funcs-msvc32-O0.exe: {c:#?}");
    assert_eq!(c, PIN_MSVC32_FUNCS_O0);
}

#[test]
fn funcs_msvc32_o2_analysis_against_stock_ghidra() {
    let Some(c) = msvc_counts("funcs_msvc32_o2_analysis_against_stock_ghidra", "funcs-msvc32-O2.exe") else { return };
    eprintln!("funcs-msvc32-O2.exe: {c:#?}");
    assert_eq!(c, PIN_MSVC32_FUNCS_O2);
}

const PIN_MSVC32_FEATURES_O0: Counts = Counts {
    functions: 128,
    function_diff: (0, 0, 0),
    calls: 482,
    call_diff: (0, 0),
    data: 829,
    data_diff: (0, 0, 0),
    frames: 96,
    frame_diff: (0, 0, 0),
    signatures: 170,
    signature_diff: (0, 0, 0),
};
const PIN_MSVC32_FEATURES_O2: Counts = Counts {
    functions: 118,
    function_diff: (0, 0, 0),
    calls: 394,
    call_diff: (0, 0),
    data: 811,
    data_diff: (0, 0, 0),
    frames: 87,
    frame_diff: (0, 0, 0),
    signatures: 159,
    signature_diff: (0, 0, 0),
};
const PIN_MSVC32_FUNCS_O0: Counts = Counts {
    functions: 68,
    function_diff: (0, 0, 0),
    calls: 243,
    call_diff: (0, 0),
    data: 496,
    data_diff: (0, 0, 0),
    frames: 41,
    frame_diff: (0, 0, 0),
    signatures: 104,
    signature_diff: (0, 0, 0),
};
const PIN_MSVC32_FUNCS_O2: Counts = Counts {
    functions: 66,
    function_diff: (0, 0, 0),
    calls: 234,
    call_diff: (0, 0),
    data: 496,
    data_diff: (0, 0, 0),
    frames: 39,
    frame_diff: (0, 0, 0),
    signatures: 102,
    signature_diff: (0, 0, 0),
};

/// The stock goldens of the 32-bit MSVC builds exist and have the sizes measured by task W1 (functions, call/jump references, defined data rows,
/// frames, signature rows).
#[test]
fn msvc32_goldens_have_the_measured_sizes() {
    let rows = |fixture: &str, ext: &str| {
        let text = std::fs::read_to_string(fixtures().join("pe").join(format!("{fixture}.ghidra-{ext}.tsv"))).unwrap();
        text.lines().filter(|l| !l.is_empty() && !l.starts_with('#')).count()
    };
    let counts = |fixture: &str| (rows(fixture, "functions"), rows(fixture, "calls"), rows(fixture, "data"), rows(fixture, "frames"), rows(fixture, "signatures"));
    assert_eq!(counts("features-msvc32-O0.exe"), (128, 482, 829, 96, 170));
    assert_eq!(counts("features-msvc32-O2.exe"), (118, 394, 811, 87, 159));
    assert_eq!(counts("funcs-msvc32-O0.exe"), (68, 243, 496, 41, 104));
    assert_eq!(counts("funcs-msvc32-O2.exe"), (66, 234, 496, 39, 102));
}

// ---- AArch64 builds (slice 18, task A1): zig cc -target aarch64-linux-gnu, see `docs/decompiler-shapes.md`, "A1" ----

#[test]
fn features_aarch64_o0_analysis_against_stock_ghidra() {
    let Some(c) = elf_counts("features_aarch64_o0_analysis_against_stock_ghidra", "features-aarch64-O0") else { return };
    eprintln!("features-aarch64-O0: {c:#?}");
    assert_eq!(c, PIN_AARCH64_O0);
}

#[test]
fn features_aarch64_o2_analysis_against_stock_ghidra() {
    let Some(c) = elf_counts("features_aarch64_o2_analysis_against_stock_ghidra", "features-aarch64-O2") else { return };
    eprintln!("features-aarch64-O2: {c:#?}");
    assert_eq!(c, PIN_AARCH64_O2);
}

/// `features-aarch64-O0` (measured at the start of A1; slice 20 G1: DWARF globals imported, data diffs 2 -> 1, the row left was `01023330`, `pointer` in stock and `undefined *` here; slice 20 D1: the ELF header `p_vaddr` operand references make it a `pointer`, data diffs 1 -> 0).
const PIN_AARCH64_O0: Counts = Counts {
    functions: 80,
    function_diff: (0,0,0),
    calls: 357,
    call_diff: (0,0),
    data: 677,
    data_diff: (0,0,0),
    frames: 56,
    frame_diff: (0,0,0),
    signatures: 92,
    signature_diff: (0,0,0),
};
/// `features-aarch64-O2` (measured at the start of A1).
const PIN_AARCH64_O2: Counts = Counts {
    functions: 74,
    function_diff: (0,0,0),
    calls: 144,
    call_diff: (0,0),
    data: 570,
    data_diff: (0,0,0),
    frames: 56,
    frame_diff: (0,0,0),
    signatures: 83,
    signature_diff: (0,0,0),
};
