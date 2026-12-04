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

/// `shapes-O0`: stock's five 8-byte `undefined *` rows (`catalog`'s tail and `names`' pointers, in `.data` at
/// 0x404dc8..0x404df0) are missing, and two more rows differ (stock splits `undefined1[32]`/`undefined1[24]` into
/// `undefined *` rows). Everything else is exact.
const PIN_ELF_O0: Counts = Counts {
    functions: 60,
    function_diff: (0, 0, 0),
    calls: 158,
    call_diff: (0, 0),
    data: 485,
    data_diff: (5, 0, 2),
    frames: 43,
    frame_diff: (0, 0, 0),
    signatures: 69,
    signature_diff: (0, 0, 0),
};
/// `shapes-O2`: three missing `undefined *` rows, three `pointer` rows we type `pointer64`, two `string` rows of
/// another length, and the `undefined1[32]` as above.
const PIN_ELF_O2: Counts = Counts {
    functions: 58,
    function_diff: (0, 0, 0),
    calls: 120,
    call_diff: (0, 0),
    data: 430,
    data_diff: (3, 0, 6),
    frames: 43,
    frame_diff: (0, 0, 0),
    signatures: 66,
    signature_diff: (0, 0, 0),
};
/// `shapes-O0.exe`: two missing `undefined *` rows (the two of `funcs-O0.exe`'s at another address), seven `undefined *`
/// rows we type `pointer64`, and ten Parameter ID prototypes that differ in one parameter type (the external rows of the
/// signatures golden are all listed since W1: a signature applied to an external location makes it a function).
const PIN_PE_O0: Counts = Counts {
    functions: 562,
    function_diff: (0, 0, 0),
    calls: 5163,
    call_diff: (0, 0),
    data: 1915,
    data_diff: (2, 0, 7),
    frames: 532,
    frame_diff: (0, 0, 0),
    signatures: 602,
    signature_diff: (0, 0, 10),
};
/// `shapes-O2.exe`: the functions are exact (the three switch case blocks are `switchD_1400017ac::caseD_<n>`, as in stock, N2); two
/// missing and one extra data row, five data rows of another type, five prototypes (N2 and W1 together; W1 lists all the external signature rows).
const PIN_PE_O2: Counts = Counts {
    functions: 562,
    function_diff: (0, 0, 0),
    calls: 5140,
    call_diff: (0, 0),
    data: 1892,
    data_diff: (2, 1, 5),
    frames: 532,
    frame_diff: (0, 0, 0),
    signatures: 602,
    signature_diff: (0, 0, 5),
};
