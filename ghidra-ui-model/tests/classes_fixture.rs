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
/// `classes-O0.exe`: the functions, frames and calls are exact (the PE has no symbols to demangle), the data is exact (Y3), and the signature rows are exact against the Linux goldens (round 5; 28 differed against the Windows ones, stock's run-to-run Parameter ID variation; none is missing: slice 11's X1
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
    signature_diff: (0, 0, 0),
};
/// `classes-O2.exe`: as `-O0.exe` (the signature rows are exact; 24 differed against the Windows goldens); the data rows match since the constant propagator takes its
/// starts in Java's `HashSet` order with two workers (slice 24 round 3 A/X); `140070600` had depended on that order.
const PIN_PE_O2: Counts = Counts {
    functions: 1377,
    function_diff: (0, 0, 0),
    calls: 13127,
    call_diff: (0, 0),
    data: 8115,
    data_diff: (0, 0, 0),
    frames: 1323,
    frame_diff: (0, 0, 0),
    signatures: 1465,
    signature_diff: (0, 0, 0),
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

/// `classes-msvc-O0.exe` (`cl /Od /EHsc /GR /MD`, 298 functions). X1 found every difference to be the work of the two analyzers that were not
/// ported, Function ID and the RTTI analyzer (stock with both off is exact in functions, calls, data, frames and signatures). Slice 15 F2
/// ported Function ID and R1 the RTTI analyzer (`docs/decompiler-shapes.md`, "X1", "F2", "R1"). With both, 14 signature rows still
/// differed; slice 16 T1 traced them to one cause (the decompiler was given no signature that names the typedef `__uint64` or the
/// class `basic_string<...>`; `docs/decompiler-shapes.md`, "T1") and fixed it, so every row is exact.
const PIN_MSVC_O0: Counts = Counts {
    functions: 298,
    function_diff: (0, 0, 0),
    calls: 778,
    call_diff: (0, 0),
    data: 854,
    data_diff: (0, 0, 0),
    frames: 254,
    frame_diff: (0, 0, 0),
    signatures: 345,
    signature_diff: (0, 0, 0),
};
/// `classes-msvc-O2.exe` (`cl /O2`, 136 functions): the same two analyzers made every difference; with both ported (slice 15 F2, R1) and
/// the call fixups injected in the constant propagator (X1), it is measured against stock as `-O0` is.
const PIN_MSVC_O2: Counts = Counts {
    functions: 136,
    function_diff: (0, 0, 0),
    calls: 539,
    call_diff: (0, 0),
    data: 670,
    data_diff: (0, 0, 0),
    frames: 92,
    frame_diff: (0, 0, 0),
    signatures: 183,
    signature_diff: (0, 0, 0),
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

// ---- the 32-bit MSVC C++ builds (slice 16, task W1): `classes.cpp` built with the x86 `cl /EHsc /GR /Od|/O2 /MD` (`build_msvc.cmd`, `vcvars32.bat`);
// causes in `docs/decompiler-shapes.md`, "W1" ----

#[test]
fn classes_msvc32_o0_analysis_against_stock_ghidra() {
    let Some(c) = pe_counts("classes_msvc32_o0_analysis_against_stock_ghidra", "classes-msvc32-O0.exe") else { return };
    eprintln!("classes-msvc32-O0.exe: {c:#?}");
    assert_eq!(c, PIN_MSVC32_O0);
}

#[test]
fn classes_msvc32_o2_analysis_against_stock_ghidra() {
    let Some(c) = pe_counts("classes_msvc32_o2_analysis_against_stock_ghidra", "classes-msvc32-O2.exe") else { return };
    eprintln!("classes-msvc32-O2.exe: {c:#?}");
    assert_eq!(c, PIN_MSVC32_O2);
}

const PIN_MSVC32_O0: Counts = Counts {
    functions: 300,
    function_diff: (0, 0, 0),
    calls: 795,
    call_diff: (0, 0),
    data: 1035,
    data_diff: (0, 0, 0),
    frames: 257,
    frame_diff: (0, 0, 0),
    signatures: 351,
    signature_diff: (0, 0, 0),
};
const PIN_MSVC32_O2: Counts = Counts {
    functions: 142,
    function_diff: (0, 0, 0),
    calls: 502,
    call_diff: (0, 0),
    data: 967,
    data_diff: (0, 0, 0),
    frames: 100,
    frame_diff: (0, 0, 0),
    signatures: 192,
    signature_diff: (0, 0, 0),
};

/// The stock goldens of the 32-bit MSVC C++ builds exist and have the sizes measured by task W1.
#[test]
fn classes_msvc32_goldens_have_the_measured_sizes() {
    let rows = |fixture: &str, ext: &str| {
        let text = std::fs::read_to_string(fixtures().join("pe").join(format!("{fixture}.ghidra-{ext}.tsv"))).unwrap();
        text.lines().filter(|l| !l.is_empty() && !l.starts_with('#')).count()
    };
    let counts = |fixture: &str| {
        (rows(fixture, "functions"), rows(fixture, "calls"), rows(fixture, "data"), rows(fixture, "frames"), rows(fixture, "signatures"))
    };
    assert_eq!(counts("classes-msvc32-O0.exe"), (300, 795, 1035, 257, 351));
    assert_eq!(counts("classes-msvc32-O2.exe"), (142, 502, 967, 100, 192));
}

// ---- AArch64 builds (slice 18, task A1): zig cc -target aarch64-linux-gnu, see `docs/decompiler-shapes.md`, "A1" ----

#[test]
fn classes_aarch64_o0_analysis_against_stock_ghidra() {
    let Some(c) = elf_counts("classes_aarch64_o0_analysis_against_stock_ghidra", "classes-aarch64-O0") else { return };
    eprintln!("classes-aarch64-O0: {c:#?}");
    assert_eq!(c, PIN_AARCH64_O0);
}

#[test]
fn classes_aarch64_o2_analysis_against_stock_ghidra() {
    let Some(c) = elf_counts("classes_aarch64_o2_analysis_against_stock_ghidra", "classes-aarch64-O2") else { return };
    eprintln!("classes-aarch64-O2: {c:#?}");
    assert_eq!(c, PIN_AARCH64_O2);
}

/// `classes-aarch64-O0` (slice 20, task D1: the ELF header operand references (`p_vaddr`, `sh_addr`, `e_entry`, `e_phoff`, `e_shoff`) make stock's `string` at `.debug_str::00000000`: data 1/0/0 -> 0/0/0; slice 20, task G1: DWARF global variables are imported (`outputGlobal`): data 91/15/472 -> 1/0/0, the row left is stock's `string` at `.debug_str::00000000`; slice 20, task P1: no signature diffs left: the DWARF base type `long` is `intptr_t` once a typedef of that name is converted, the hidden return pointer is a prototype auto-parameter, and a custom-storage function with a hidden return has a `void` return; before: 25. Slice 19, task C2: every DWARF type is imported before the functions, in DIE order, and a same-named typedef that differs is `<name>.conflict`, `.conflict1`, ... as `DataTypeManagerDB.resolve` with the DWARF conflict handler names it: 62 -> 25 signature diffs; the 25 left are `intptr_t` vs `long`, the `__return_storage_ptr__` auto-parameter, and six `to_string(float|double|long double)` that stock gives a `void` return. Task N1: the DWARF functions are in their namespaces and a hidden return pointer is not taken for `this`; A1: 295 signature diffs, 22 frame diffs, 2 and 2 missing; the 62 signature diffs left: `.conflict1` type names, `intptr_t` vs `long`, and the `__return_storage_ptr__` auto-parameter the prototype string omits).
const PIN_AARCH64_O0: Counts = Counts {
    functions: 1015,
    function_diff: (0, 0, 0),
    calls: 8519,
    call_diff: (0, 0),
    data: 14690,
    data_diff: (0, 0, 0),
    frames: 913,
    frame_diff: (0, 0, 0),
    signatures: 1066,
    signature_diff: (0, 0, 0),
};
/// `classes-aarch64-O2` (slice 20, task D1: the ELF header operand references give the `string` at `.debug_str::00000000` and the `pointer` at `0105c230`: data 1/0/1 -> 0/0/0; slice 20, task G1: data 24/18/378 -> 1/0/1, the rows left are stock's `string` at `.debug_str::00000000` and `0105c230` (`pointer` in stock, `undefined *` here; an import with global variables off shows it too); slice 20, task P1: the `__return_storage_ptr__` auto-parameter is in the prototype string, no signature diffs left; slice 19, task N1; A1: 144 signature diffs, 8 frame diffs, 1 missing; the one signature diff left is the `__return_storage_ptr__` auto-parameter the prototype string omits).
const PIN_AARCH64_O2: Counts = Counts {
    functions: 564,
    function_diff: (0, 0, 0),
    calls: 6256,
    call_diff: (0, 0),
    data: 8685,
    data_diff: (0, 0, 0),
    frames: 504,
    frame_diff: (0, 0, 0),
    signatures: 594,
    signature_diff: (0, 0, 0),
};
