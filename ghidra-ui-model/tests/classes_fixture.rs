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

/// `classes-O0` (with the GNU demangler of task D1): functions, calls, frames and signatures exact (the five `std::` templates `min`, `max`,
/// `_Destroy<int*>`, `__relocate_a`, `__relocate_a_1` stay `unknown`, as `DecompilerParallelConventionAnalysisCmd.isInStdNamespace` leaves them,
/// task T1 of slice 11). Data exact: K2 cleared the missing and extra rows, Y3 the 18 that differed (10 vtable `pointer` cells, 8 typeinfo-name strings).
const PIN_ELF_O0: Counts = Counts {
    functions: 230,
    function_diff: (0, 0, 0),
    calls: 594,
    call_diff: (0, 0),
    data: 2052,
    data_diff: (0, 0, 0),
    frames: 183,
    frame_diff: (0, 0, 0),
    signatures: 255,
    signature_diff: (0, 0, 0),
};
/// `classes-O2`: functions, frames, signatures, calls and data all exact. The `pointer` of the `__cxa_rethrow` GOT slot at `405078` survives because GccExceptionAnalyzer protects the landing pads (`setProtectedLocation`), so ClearFlowAndRepair stops at them as stock does.
const PIN_ELF_O2: Counts = Counts {
    functions: 77,
    function_diff: (0, 0, 0),
    calls: 200,
    call_diff: (0, 0),
    data: 615,
    data_diff: (0, 0, 0),
    frames: 33,
    frame_diff: (0, 0, 0),
    signatures: 100,
    signature_diff: (0, 0, 0),
};
/// `classes-O0.exe`: the functions, frames and calls are exact (the PE has no symbols to demangle), the data is exact (Y3), and 28 signature rows differ (Y2: the typedef names are fixed; the rest is stock's run-to-run Parameter ID variation) (Parameter ID; none is missing: slice 11's X1
/// made the 8 external functions `CreateFunctionCmd` makes at the calls through the import address table).
const PIN_PE_O0: Counts = Counts {
    functions: 1522,
    function_diff: (0, 0, 0),
    calls: 13493,
    call_diff: (0, 0),
    data: 8425,
    data_diff: (0, 0, 0),
    frames: 1468,
    frame_diff: (0, 0, 0),
    signatures: 1610,
    signature_diff: (0, 0, 28),
};
/// `classes-O2.exe`: as `-O0.exe` (24 signature rows differ); the one data row that differs is `140070600`, `undefined8` in stock and `undefined4` here (which of two undefined cells
/// survives depends on the thread order of the constant propagator, as for `140033600` in shapes).
const PIN_PE_O2: Counts = Counts {
    functions: 1377,
    function_diff: (0, 0, 0),
    calls: 13127,
    call_diff: (0, 0),
    data: 8115,
    data_diff: (0, 0, 1),
    frames: 1323,
    frame_diff: (0, 0, 0),
    signatures: 1465,
    signature_diff: (0, 0, 24),
};

// ---- the MSVC C++ builds (slice 15, task X1): `classes.cpp` built with `cl /EHsc /GR /Od|/O2 /MD` (see `ghidra-rs/tests/fixtures/pe/build_msvc.cmd`);
// causes in `docs/decompiler-shapes.md`, "X1" ----

#[test]
fn classes_msvc_o0_analysis_against_stock_ghidra() {
    let Some(c) = pe_counts("classes_msvc_o0_analysis_against_stock_ghidra", "classes-msvc-O0.exe") else { return };
    eprintln!("classes-msvc-O0.exe: {c:#?}");
    assert_eq!(c, PIN_MSVC_O0);
}

#[test]
fn classes_msvc_o2_analysis_against_stock_ghidra() {
    let Some(c) = pe_counts("classes_msvc_o2_analysis_against_stock_ghidra", "classes-msvc-O2.exe") else { return };
    eprintln!("classes-msvc-O2.exe: {c:#?}");
    assert_eq!(c, PIN_MSVC_O2);
}

/// `classes-msvc-O0.exe` (`cl /Od /EHsc /GR /MD`, 298 functions). Every difference is the work of the two analyzers that are not ported,
/// found by running stock with each of them off (slice 15 X1, `docs/decompiler-shapes.md`): with Function ID and the RTTI analyzer both
/// off in stock, functions, calls, data, frames and signatures are exact. RTTI: 3 functions stock creates at vftable slots, 69 data rows
/// missing, 20 extra and 25 of another length or type (the RTTI complete-object-locator, class-hierarchy, base-class and type-descriptor
/// rows and the vftable pointer arrays), 2 frames and 4 signature rows of those functions. Function ID (slice 15 F2) removed the 17 functions
/// named by the FID database, the 11 frames and 20 of the 34 signature rows; 14 signature rows are left (`docs/decompiler-shapes.md`, "F2").
const PIN_MSVC_O0: Counts = Counts {
    functions: 298,
    function_diff: (3, 0, 0),
    calls: 778,
    call_diff: (0, 0),
    data: 854,
    data_diff: (69, 20, 25),
    frames: 254,
    frame_diff: (2, 0, 0),
    signatures: 345,
    signature_diff: (4, 0, 14),
};
/// `classes-msvc-O2.exe` (`cl /O2`, 136 functions): the same RTTI data differences, 8 functions at vftable slots, 7 frames and 9
/// signature rows; Function ID (slice 15 F2) names the 1 function (`exception`, `1400013e0`) as stock does. Stock without Function ID and RTTI is exact in every
/// analysis (the frames of `1400017a0` and `140002450` differed until slice 15 injected the call fixups in the constant propagator).
const PIN_MSVC_O2: Counts = Counts {
    functions: 136,
    function_diff: (8, 0, 0),
    calls: 539,
    call_diff: (0, 0),
    data: 670,
    data_diff: (69, 20, 25),
    frames: 92,
    frame_diff: (7, 0, 0),
    signatures: 183,
    signature_diff: (9, 0, 0),
};

/// The stock goldens of the MSVC C++ builds exist and have the sizes measured by slice 15's X1 (functions, call/jump references, defined
/// data rows, frames, signature rows).
#[test]
fn classes_msvc_goldens_have_the_measured_sizes() {
    let rows = |fixture: &str, ext: &str| {
        let text = std::fs::read_to_string(fixtures().join("pe").join(format!("{fixture}.ghidra-{ext}.tsv"))).unwrap();
        text.lines().filter(|l| !l.is_empty() && !l.starts_with('#')).count()
    };
    let counts = |fixture: &str| {
        (rows(fixture, "functions"), rows(fixture, "calls"), rows(fixture, "data"), rows(fixture, "frames"), rows(fixture, "signatures"))
    };
    assert_eq!(counts("classes-msvc-O0.exe"), (298, 778, 854, 254, 345));
    assert_eq!(counts("classes-msvc-O2.exe"), (136, 539, 670, 92, 183));
}
