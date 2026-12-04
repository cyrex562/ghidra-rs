//! The default analysis of the third end-to-end fixture, `classes.cpp` (an original C++ program: virtual dispatch,
//! multiple inheritance, templates, exceptions, RTTI, a little STL; see `ghidra-rs/tests/fixtures/elf/README.md`),
//! against the stock Ghidra 12.2 goldens: the ELF builds `classes-O0`, `classes-O2` (dynamically linked against
//! libstdc++) and the PE builds `classes-O0.exe`, `classes-O2.exe` (MinGW, libc++ statically).
//!
//! This is measurement (task G6 of slice 10): every comparison pins the *number of differences* that exist today,
//! so a fix shows up as a failing test that asks for the pin to be lowered, and a regression fails it too.
//! Nothing here is lenient: a count that is not exactly the pinned one fails. The differences themselves are
//! printed (run with `--nocapture`) and triaged in `docs/decompiler-shapes.md`, "G6".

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
fn classes_o0_analysis_against_stock_ghidra() {
    let Some(c) = elf_counts("classes_o0_analysis_against_stock_ghidra", "classes-O0") else { return };
    eprintln!("classes-O0: {c:#?}");
    assert_eq!(c, PIN_ELF_O0);
}

#[test]
fn classes_o2_analysis_against_stock_ghidra() {
    let Some(c) = elf_counts("classes_o2_analysis_against_stock_ghidra", "classes-O2") else { return };
    eprintln!("classes-O2: {c:#?}");
    assert_eq!(c, PIN_ELF_O2);
}

#[test]
fn classes_o0_exe_analysis_against_stock_ghidra() {
    let Some(c) = pe_counts("classes_o0_exe_analysis_against_stock_ghidra", "classes-O0.exe") else { return };
    eprintln!("classes-O0.exe: {c:#?}");
    assert_eq!(c, PIN_PE_O0);
}

#[test]
fn classes_o2_exe_analysis_against_stock_ghidra() {
    let Some(c) = pe_counts("classes_o2_exe_analysis_against_stock_ghidra", "classes-O2.exe") else { return };
    eprintln!("classes-O2.exe: {c:#?}");
    assert_eq!(c, PIN_PE_O2);
}

/// `classes-O0`: 193 of 230 functions differ in name (stock demangles the symbol and drops the namespace and the parameters,
/// `scale` for `_ZN3geo5scaleEi`; ours keeps the mangled name), and the frames and signatures of the same functions follow. Data: 10 rows
/// are missing (the typeinfo and pure-virtual cells of the vtables, which stock's GNU demangler types `pointer`), 27 differ (19 vtable cells we have as `undefined *`, 8 type-info
/// name strings the demangler types `TerminatedCString`), one is extra (the vtable `undefined1[56]` those 10 cells replace). Every one of
/// the 38 is the demangler's (task D1): with "Demangler GNU" off, stock's data equals ours. Calls are exact.
const PIN_ELF_O0: Counts = Counts {
    functions: 230,
    function_diff: (0, 0, 193),
    calls: 594,
    call_diff: (0, 0),
    data: 2052,
    data_diff: (10, 1, 27),
    frames: 183,
    frame_diff: (0, 0, 174),
    signatures: 255,
    signature_diff: (0, 0, 202),
};
/// `classes-O2`: as `-O0`. The two `.cold` parts (`guarded(int) [clone .cold]`, `main.cold`) are no functions of their own, as in stock.
/// Data: 4 missing and 17 differing rows, all the demangler's.
const PIN_ELF_O2: Counts = Counts {
    functions: 77,
    function_diff: (0, 0, 41),
    calls: 200,
    call_diff: (0, 0),
    data: 615,
    data_diff: (4, 0, 17),
    frames: 33,
    frame_diff: (0, 0, 25),
    signatures: 100,
    signature_diff: (0, 0, 49),
};
/// `classes-O0.exe`: the functions and frames are exact (the PE has no symbols to demangle); 19 call references are missing, the data has
/// 2 rows that differ (two `pointer` cells we make `undefined *`: `1400599d8`, `140063a88`), and 62 signature rows differ or are missing
/// (Parameter ID).
const PIN_PE_O0: Counts = Counts {
    functions: 1522,
    function_diff: (0, 0, 0),
    calls: 13493,
    call_diff: (19, 0),
    data: 8425,
    data_diff: (0, 0, 2),
    frames: 1468,
    frame_diff: (0, 0, 0),
    signatures: 1610,
    signature_diff: (8, 0, 54),
};
/// `classes-O2.exe`: as `-O0.exe`; the 5 data rows that differ are four `pointer` cells we make `undefined *` (`140055118`, `140055250`,
/// `140056978`, `140060a28`) and `140070600`, `undefined8` in stock and `undefined4` here.
const PIN_PE_O2: Counts = Counts {
    functions: 1377,
    function_diff: (0, 0, 0),
    calls: 13127,
    call_diff: (19, 0),
    data: 8115,
    data_diff: (0, 0, 5),
    frames: 1323,
    frame_diff: (0, 0, 0),
    signatures: 1465,
    signature_diff: (8, 0, 50),
};
