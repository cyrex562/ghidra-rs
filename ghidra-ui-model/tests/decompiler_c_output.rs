//! The C that `DecompInterface` prints for the ELF fixture `funcs-O0`, against the C that stock
//! Ghidra 12.2's decompiler prints for the same functions
//! (`ghidra-rs/tests/fixtures/elf/funcs-O0.ghidra-c/<entry>_<name>.c`, written by
//! `scripts/fixtures/gen_decompiler_golden.sh`, which runs `DecompInterface.decompileFunction` in
//! headless mode and keeps `getDecompiledFunction().getC()`). The PE fixtures (`pe/funcs-O0.exe`,
//! `pe/funcs-O2.exe`, about 500 functions each) are compared the same way, through the same helpers.

use std::path::{Path, PathBuf};

use ghidra_rs::app::decompiler::{DecompInterface, DecompileOptions};
use ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution;
use ghidra_rs::decompiler::core::address::Address as CoreAddress;
use ghidra_rs::decompiler::core::arch::{Architecture, ProgramDbDecompilerProgram};
use ghidra_rs::program::database::ProgramDB;
use ghidra_rs::program::model::address::Address;
use ghidra_rs::util::task::DummyMonitor;
use ghidra_ui_model::program_import::{import_coff, import_elf, import_macho, import_pe, AnalysisMode};

fn fixtures() -> PathBuf {
    ghidra_rs::app::decompiler::decomp_interface::deterministic_decompile_limits();
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ghidra-rs/tests/fixtures")
}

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

/// The text without the blank lines around it: stock's `getC()` starts with the line break of the
/// function header and ends with a blank line.
fn trimmed(text: &str) -> String {
    text.trim_matches('\n').lines().map(str::trim_end).collect::<Vec<_>>().join("\n")
}

/// The text with all whitespace removed.
fn squeezed(text: &str) -> String {
    text.chars().filter(|c| !c.is_whitespace()).collect()
}

fn diff(ours: &str, gold: &str) -> String {
    let (a, b): (Vec<&str>, Vec<&str>) = (ours.lines().collect(), gold.lines().collect());
    let mut out = String::new();
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (a.get(i).copied(), b.get(i).copied());
        if x != y {
            out.push_str(&format!(
                "  line {:>3}  ours : {}\n            stock: {}\n",
                i + 1,
                x.unwrap_or("<none>"),
                y.unwrap_or("<none>")
            ));
        }
    }
    out
}

/// Functions whose C is exactly stock's (a floor; raise it as the printer improves). Before the
/// program's core type names, the warning comments and the name cleaning it was 2 of 14; with the GOT
/// pointer names, the variadic overrides and the stack parameters of the released decompiler, 14.
const EXACT_FLOOR: usize = 14;
/// Functions whose C is stock's up to whitespace.
const NORMALISED_FLOOR: usize = 14;
/// Functions that must print exactly as stock's: all of them. `die` and `main` match since the "Variadic
/// Function Signature Override" analyzer writes the `printf` call-site prototype overrides (`param1` is the
/// name the override gives the argument, and `die`'s parameter is the `int` the override types); `_start`
/// since the parameter references into the stack (`ActionInputPrototype`, "P3").
const MUST_MATCH: [&str; 14] = [
    "_start",
    "_dl_relocate_static_pie",
    "deregister_tm_clones",
    "register_tm_clones",
    "__do_global_dtors_aux",
    "leaf_add",
    "fact",
    "triple",
    "apply",
    "classify",
    "die",
    "main",
    "_fini",
    "_init",
];

#[test]
fn elf_o0_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("elf_o0_c_against_the_stock_decompiler_window") else { return };
    let imported = import_elf(&fixtures().join("elf/funcs-O0"), &dist, AnalysisMode::Default).unwrap();
    let program = imported.live.as_ref().expect("a live program").program();
    let gold = golden_c(&fixtures().join("elf/funcs-O0.ghidra-c"));
    assert!(gold.len() >= 14, "the golden C files are missing");

    let mut iface = DecompInterface::new();
    assert!(iface.open_program(program));
    assert!(iface.toggle_c_code(true));
    let (mut exact, mut normalised) = (0, 0);
    let mut mismatches = Vec::new();
    let mut exact_names = Vec::new();
    for (entry, name, stock) in &gold {
        let res = iface.decompile_function_at(&code_address(program, *entry), 0, &DummyMonitor);
        assert!(res.decompile_completed(), "{name} failed: {:?}", res.get_error_message());
        let ours = trimmed(res.get_c_code().unwrap_or_default());
        let stock = trimmed(stock);
        if ours == stock {
            exact_names.push(name.clone());
            exact += 1;
            normalised += 1;
        } else if squeezed(&ours) == squeezed(&stock) {
            normalised += 1;
            mismatches.push(format!("{name} (whitespace only)\n{}", diff(&ours, &stock)));
        } else {
            mismatches.push(format!("{name}\n{}", diff(&ours, &stock)));
        }
    }
    for m in &mismatches {
        eprintln!("{m}");
    }
    eprintln!("funcs-O0 C output: {exact} of {} exact, {normalised} whitespace-insensitive", gold.len());
    for name in MUST_MATCH {
        assert!(exact_names.iter().any(|n| n == name), "{name} no longer prints exactly as stock Ghidra's");
    }
    assert!(exact >= EXACT_FLOOR, "only {exact} functions print exactly as stock Ghidra's");
    assert!(normalised >= NORMALISED_FLOOR, "only {normalised} functions print as stock Ghidra's up to whitespace");
}

/// How a fixture is imported: [`import_elf`] or [`import_pe`].
type Importer = fn(&Path, &Path, AnalysisMode) -> Result<ghidra_ui_model::program_import::ImportedProgram, String>;

/// Per-function outcome of [`compare_fixture`].
struct Comparison {
    /// Number of golden functions.
    total: usize,
    /// Names (with the entry, since a PE has several functions of one name) of the exact ones.
    exact: Vec<String>,
    /// Count of the ones equal up to whitespace.
    normalised: usize,
    /// `entry_name` of every function that differs by more than whitespace, or failed.
    different: Vec<String>,
}

/// Decompiles every function of `<dir>/<fixture>` and compares the C with `<dir>/<fixture>.ghidra-c`
/// (`dir` is `elf` or `pe`; `import` the matching importer). `min_functions` guards against missing
/// goldens. Prints each mismatch; with `GHIDRA_RS_C_DIFF_OUT` set to a directory, also writes our C
/// for every differing function under `<dir>/<fixture>/` as `<entry>_<name>.ours.c` next to a `.diff`, for triage.
/// A function the decompiler fails on counts as different (and prints its error).
fn compare_fixture(dir: &str, fixture: &str, import: Importer, min_functions: usize, dist: &Path) -> Comparison {
    let imported = import(&fixtures().join(dir).join(fixture), dist, AnalysisMode::Default).unwrap();
    let program = imported.live.as_ref().expect("a live program").program();
    let gold = golden_c(&fixtures().join(dir).join(format!("{fixture}.ghidra-c")));
    assert!(gold.len() >= min_functions, "the golden C files are missing");
    let out_dir = std::env::var_os("GHIDRA_RS_C_DIFF_OUT").map(|d| PathBuf::from(d).join(fixture));
    if let Some(d) = &out_dir {
        std::fs::create_dir_all(d).unwrap();
    }
    let mut iface = DecompInterface::new();
    // The goldens come from `new DecompileOptions()`, which `DecompileSignatures.java` does not fill by
    // `grabFromProgram`: its `protoEvalModel` is `default`, so a function whose convention the analysis
    // did not set is decompiled with the default model, not the specification's merge of models.
    let mut options = DecompileOptions::new();
    options.set_proto_eval_model("default");
    assert!(iface.set_options(options));
    assert!(iface.open_program(program));
    assert!(iface.toggle_c_code(true));
    // `GHIDRA_RS_C_ONLY=<substring>,<substring>` decompiles only the functions whose label contains one of them (triage).
    let only: Vec<String> = std::env::var("GHIDRA_RS_C_ONLY").map(|v| v.split(',').map(str::to_string).collect()).unwrap_or_default();
    let (mut normalised, mut exact_names, mut different) = (0, Vec::new(), Vec::new());
    for (entry, name, stock) in &gold {
        let label = format!("{entry:x}_{name}");
        if !only.is_empty() && !only.iter().any(|o| label.contains(o.as_str())) {
            continue;
        }
        let res = iface.decompile_function_at(&code_address(program, *entry), 0, &DummyMonitor);
        if !res.decompile_completed() {
            eprintln!("{label} failed: {:?}", res.get_error_message());
            different.push(label);
            continue;
        }
        let ours = trimmed(res.get_c_code().unwrap_or_default());
        let stock = trimmed(stock);
        if ours == stock {
            exact_names.push(label);
            normalised += 1;
        } else {
            let d = diff(&ours, &stock);
            if squeezed(&ours) == squeezed(&stock) {
                normalised += 1;
                eprintln!("{label} (whitespace only)
{d}");
            } else {
                eprintln!("{label}
{d}");
                different.push(label.clone());
            }
            if let Some(o) = &out_dir {
                std::fs::write(o.join(format!("{label}.ours.c")), &ours).unwrap();
                std::fs::write(o.join(format!("{label}.diff")), &d).unwrap();
            }
        }
    }
    eprintln!("{fixture} C output: {} of {} exact, {normalised} whitespace-insensitive", exact_names.len(), gold.len());
    Comparison { total: gold.len(), exact: exact_names, normalised, different }
}

/// [`compare_fixture`] over an ELF fixture, with the exact functions by name: `(total, exact names,
/// whitespace-insensitive count)`.
fn compare_elf(fixture: &str, min_functions: usize, dist: &Path) -> (usize, Vec<String>, usize) {
    let cmp = compare_fixture("elf", fixture, import_elf, min_functions, dist);
    let names = cmp.exact.iter().map(|l| l.split_once('_').map_or(l.clone(), |(_, f)| f.to_string())).collect();
    (cmp.total, names, cmp.normalised)
}

/// Functions of `funcs-O2` whose C is exactly stock's (a floor; raise it as the printer improves).
const O2_EXACT_FLOOR: usize = 14;
/// Functions of `funcs-O2` whose C is stock's up to whitespace.
const O2_NORMALISED_FLOOR: usize = 14;
/// Functions of `funcs-O2` that must print exactly as stock's: all of them. `_init` matches since the GOT
/// pointers are named after their imports ("C1"), `_start` since its stack parameter ("P3"), and `main` and
/// `fact`, whose two arms both leave the function, since the if-with-two-bodies-without-an-exit structure of
/// the released decompiler (`BlockIfNoExit`, "S3").
const O2_MUST_MATCH: [&str; 14] = [
    "_start",
    "_dl_relocate_static_pie",
    "deregister_tm_clones",
    "register_tm_clones",
    "__do_global_dtors_aux",
    "triple",
    "leaf_add",
    "apply",
    "classify",
    "die",
    "_fini",
    "main",
    "fact",
    "_init",
];

#[test]
fn elf_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("elf_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "funcs-O2", import_elf, 14, &dist);
    for name in O2_MUST_MATCH {
        assert!(cmp.exact.iter().any(|n| n.split_once('_').map(|(_, f)| f) == Some(name)), "{name} no longer prints exactly as stock Ghidra's");
    }
    assert!(cmp.exact.len() >= O2_EXACT_FLOOR, "only {} functions print exactly as stock Ghidra's", cmp.exact.len());
    assert!(cmp.normalised >= O2_NORMALISED_FLOOR, "only {} functions print as stock Ghidra's up to whitespace", cmp.normalised);
}

/// The GOT pointers `_init` and `_start` read are named after the import they point at (the
/// function's name, through the PLT thunk: `PointerDataType.getLabelString` takes
/// `Symbol.getName()`), and the decompiler is told they are program-sized pointers to `undefined`.
#[test]
fn got_pointers_are_named_after_their_imports_and_sized_by_the_program() {
    use ghidra_rs::decompiler::core::arch::DecompilerProgram;
    let Some(dist) = require_ghidra_distribution("got_pointers_are_named_after_their_imports_and_sized_by_the_program")
    else {
        return;
    };
    let imported = import_elf(&fixtures().join("elf/funcs-O0"), &dist, AnalysisMode::Default).unwrap();
    let program = imported.live.as_ref().expect("a live program").program();
    let decomp = ProgramDbDecompilerProgram::new(program).unwrap();
    let code = Architecture::from_program(&decomp).unwrap().default_code_space();
    for (offset, name) in [(0x403fd8u64, "PTR___libc_start_main_00403fd8"), (0x403fe0, "PTR___gmon_start___00403fe0")] {
        let query = decomp.mapped_symbols(&CoreAddress::new(code, offset)).unwrap();
        let text = format!("{query:?}");
        assert!(text.contains(&format!("name: \"{name}\"")), "{text}");
        assert!(text.contains("desc: Some(Pointer { size: 8"), "a generic pointer is 8 bytes on x86-64: {text}");
    }
    let labels: Vec<_> = imported.dynamic_labels.iter().filter(|l| l.address == 0x403fe0).collect();
    assert_eq!(labels.len(), 1);
    assert_eq!(labels[0].name, "PTR___gmon_start___00403fe0");
}

/// Functions of `funcs-aarch64-O0` (11) whose C is exactly stock's (a floor). `_start` matches since the stack
/// parameter references of `ActionInputPrototype` (12.2) were ported, `fact`/`classify`/`main` since the
/// function's stack-frame variables name the decompiler's locals, `__libc_csu_init` since the DWARF importer
/// leaves its "Unresolved local var" comments, `__libc_csu_fini` since a locked prototype of an unknown
/// calling convention is reported. See `docs/decompiler-shapes.md`, "G4".
const AARCH64_O0_EXACT_FLOOR: usize = 11;

#[test]
fn aarch64_o0_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("aarch64_o0_c_against_the_stock_decompiler_window") else { return };
    let (total, exact_names, normalised) = compare_elf("funcs-aarch64-O0", 11, &dist);
    assert_eq!(total, 11);
    for name in [
        "_start",
        "leaf_add",
        "fact",
        "apply",
        "classify",
        "die",
        "main",
        "triple",
        "__libc_csu_init",
        "__libc_csu_fini",
    ] {
        assert!(exact_names.iter().any(|n| n == name), "{name} no longer prints exactly as stock Ghidra's");
    }
    assert!(exact_names.len() >= AARCH64_O0_EXACT_FLOOR, "only {} functions print exactly", exact_names.len());
    assert!(normalised >= AARCH64_O0_EXACT_FLOOR, "only {normalised} functions print as stock's up to whitespace");
}

/// Functions of `funcs-aarch64-O2` (11) whose C is exactly stock's. `fact` differs: stock does not fold the
/// read-only vector constant at `0x01000440` that our flow does, and prints `_DAT_01000440` instead
/// (see "G4").
const AARCH64_O2_EXACT_FLOOR: usize = 11;

#[test]
fn aarch64_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("aarch64_o2_c_against_the_stock_decompiler_window") else { return };
    let (total, exact_names, normalised) = compare_elf("funcs-aarch64-O2", 11, &dist);
    assert_eq!(total, 11);
    for name in [
        "_start",
        "leaf_add",
        "apply",
        "classify",
        "die",
        "main",
        "triple",
        "__libc_csu_init",
        "__libc_csu_fini",
    ] {
        assert!(exact_names.iter().any(|n| n == name), "{name} no longer prints exactly as stock Ghidra's");
    }
    assert!(exact_names.len() >= AARCH64_O2_EXACT_FLOOR, "only {} functions print exactly", exact_names.len());
    assert!(normalised >= AARCH64_O2_EXACT_FLOOR, "only {normalised} functions print as stock's up to whitespace");
}

/// Functions of `funcs-O0-g` (x86-64 with DWARF) whose C is exactly stock's: all 14. `apply` joined since the
/// program's data type store keeps the function definition behind `_func_int_int *` (S7-E1).
const O0_G_EXACT_FLOOR: usize = 14;

#[test]
fn elf_o0_g_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("elf_o0_g_c_against_the_stock_decompiler_window") else { return };
    let (total, exact_names, normalised) = compare_elf("funcs-O0-g", 11, &dist);
    assert_eq!(total, 14);
    for name in ["_start", "leaf_add", "fact", "triple", "classify", "apply", "die", "main", "_init", "_fini"] {
        assert!(exact_names.iter().any(|n| n == name), "{name} no longer prints exactly as stock Ghidra's");
    }
    assert!(exact_names.len() >= O0_G_EXACT_FLOOR, "only {} functions print exactly", exact_names.len());
    assert!(normalised >= O0_G_EXACT_FLOOR, "only {normalised} functions print as stock's up to whitespace");
}

/// The functions of `funcs-thumb-O0` (440, most of them the statically linked C library) that the source file
/// defines, and the ones of them that print exactly as stock's: all seven (see "S7-E1": the goldens had been made by
/// a bare `DecompInterface`, which does not propagate read-only memory, so `die` and `main` seemed to differ).
/// The library functions are not compared, but `sincosl`, which once did not decompile ("Cannot create a join
/// without pieces": the DWARF reader lost the types of the compilation unit past a signed `i64::MIN` constant),
/// is below.
const THUMB_USER_FUNCTIONS: [&str; 7] = ["leaf_add", "fact", "apply", "classify", "die", "main", "triple"];
const THUMB_MUST_MATCH: [&str; 7] = ["leaf_add", "fact", "apply", "classify", "die", "main", "triple"];

#[test]
fn thumb_o0_user_functions_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("thumb_o0_user_functions_c_against_the_stock_decompiler_window")
    else {
        return;
    };
    let imported = import_elf(&fixtures().join("elf/funcs-thumb-O0"), &dist, AnalysisMode::Default).unwrap();
    let program = imported.live.as_ref().expect("a live program").program();
    let gold = golden_c(&fixtures().join("elf/funcs-thumb-O0.ghidra-c"));
    assert_eq!(gold.len(), 440, "the golden C files are missing");
    let mut iface = DecompInterface::new();
    assert!(iface.open_program(program));
    assert!(iface.toggle_c_code(true));
    let mut exact_names = Vec::new();
    for (entry, name, stock) in gold.iter().filter(|(_, n, _)| THUMB_USER_FUNCTIONS.contains(&n.as_str())) {
        let res = iface.decompile_function_at(&code_address(program, *entry), 0, &DummyMonitor);
        assert!(res.decompile_completed(), "{name} failed: {:?}", res.get_error_message());
        let (ours, stock) = (trimmed(res.get_c_code().unwrap_or_default()), trimmed(stock));
        if ours == stock {
            exact_names.push(name.clone());
        } else {
            eprintln!("{name}\n{}", diff(&ours, &stock));
        }
    }
    eprintln!("funcs-thumb-O0 user functions: {} of {} exact", exact_names.len(), THUMB_USER_FUNCTIONS.len());
    for name in THUMB_MUST_MATCH {
        assert!(exact_names.iter().any(|n| n == name), "{name} no longer prints exactly as stock Ghidra's");
    }
}

/// Library functions that print exactly as stock's: half-float ones (`f16` parameters and results, typedefs of float
/// types) and `f80` ones (a 10-byte float passed in `q0:10`, see "Q1" in `docs/decompiler-shapes.md`).
const THUMB_LIBRARY_MUST_MATCH: [&str; 13] = [
    "__neghf2",
    "__trunch",
    "__tanh",
    "__sqrth",
    "sincosh",
    "__addxf3",
    "__subxf3",
    "sinx",
    "__cosx",
    "__aeabi_fixunsdfti",
    "__aeabi_fixunssfti",
    "__aeabi_fixdfti",
    "__aeabi_fixsfti",
];

/// Functions of `funcs-thumb-O0` (all 440, the statically linked C library included) whose C is exactly stock's: all of them
/// since round 5 (goldens regenerated on Linux, and `Merge::mergeLinear` sorts in libstdc++'s `std::sort` order, which gives `__divtf3`'s
/// `iVar11`/`iVar14` stock's way round).
const THUMB_O0_EXACT_FLOOR: usize = 440;
/// Functions of `funcs-thumb-O0` whose C is stock's up to whitespace.
const THUMB_O0_NORMALISED_FLOOR: usize = 440;

#[test]
fn thumb_o0_all_functions_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("thumb_o0_all_functions_c_against_the_stock_decompiler_window") else {
        return;
    };
    let cmp = compare_fixture("elf", "funcs-thumb-O0", import_elf, 440, &dist);
    assert_eq!(cmp.total, 440);
    eprintln!("funcs-thumb-O0 all functions: {} of {} exact, {} normalised", cmp.exact.len(), cmp.total, cmp.normalised);
    for name in THUMB_MUST_MATCH.into_iter().chain(THUMB_LIBRARY_MUST_MATCH) {
        assert!(cmp.exact.iter().any(|n| n.split_once('_').map(|(_, f)| f) == Some(name)), "{name} no longer prints exactly as stock Ghidra's");
    }
    assert!(cmp.exact.len() >= THUMB_O0_EXACT_FLOOR, "only {} functions print exactly as stock Ghidra's", cmp.exact.len());
    assert!(cmp.normalised >= THUMB_O0_NORMALISED_FLOOR, "only {} functions print as stock's up to whitespace", cmp.normalised);
}

/// Functions of `funcs-thumb-O2` (9: the dynamically linked build has the seven user functions, `_start` and
/// `__aeabi_unwind_cpp_pr0`) whose C is exactly stock's.
const THUMB_O2_EXACT_FLOOR: usize = 9;

#[test]
fn thumb_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("thumb_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "funcs-thumb-O2", import_elf, 9, &dist);
    assert_eq!(cmp.total, 9);
    assert!(cmp.exact.len() >= THUMB_O2_EXACT_FLOOR, "only {} functions print exactly as stock Ghidra's", cmp.exact.len());
    assert!(cmp.normalised >= THUMB_O2_EXACT_FLOOR);
}

/// `sincosl` of `funcs-thumb-O0` (a library function over `long double`, a 64-bit float here) prints exactly as
/// stock's, including the cast in `sincos_f64((f64)x)`: the callee's parameter is the typedef `f64` (a Zig base type
/// with a bit size in its name, so a typedef of the fixed-size `float8`), the argument a `c_longdouble` (a typedef of
/// `double`), and the two are different types to the decompiler ("X3" in `docs/decompiler-shapes.md`).
#[test]
fn thumb_o0_sincosl_decompiles_exactly_as_stock_does() {
    let Some(dist) = require_ghidra_distribution("thumb_o0_sincosl_decompiles_as_stock_does_but_for_a_cast") else {
        return;
    };
    let imported = import_elf(&fixtures().join("elf/funcs-thumb-O0"), &dist, AnalysisMode::Default).unwrap();
    let program = imported.live.as_ref().expect("a live program").program();
    let gold = golden_c(&fixtures().join("elf/funcs-thumb-O0.ghidra-c"));
    let mut iface = DecompInterface::new();
    assert!(iface.open_program(program));
    assert!(iface.toggle_c_code(true));
    let (entry, _, stock) = gold.iter().find(|(_, n, _)| n == "sincosl").expect("the golden has sincosl");
    let res = iface.decompile_function_at(&code_address(program, *entry), 0, &DummyMonitor);
    assert!(res.decompile_completed(), "sincosl failed: {:?}", res.get_error_message());
    let ours = trimmed(res.get_c_code().unwrap_or_default());
    let stock = trimmed(stock);
    assert_eq!(ours, stock, "{}", diff(&ours, &stock));
}

/// Functions of `pe/funcs-O0.exe` whose C is exactly stock's (a floor; raise it as the printer improves).
/// Round 5: all 503 against the goldens regenerated on Linux (496 against the Windows ones; the rest were the `ParamTrial` pointer-order variation).
const PE_O0_EXACT_FLOOR: usize = 503;
/// Functions of `pe/funcs-O0.exe` whose C is stock's up to whitespace.
const PE_O0_NORMALISED_FLOOR: usize = 503;
/// Functions of `pe/funcs-O0.exe` that must print exactly as stock's, as `entry_name`: the seven functions of
/// `funcs.c` (`leaf_add`, `fact`, `triple`, `classify`, `apply`, `main`, `die`, at `140001000`..`140001200`, named
/// `FUN_<entry>` since the PE has no symbols for them) and the first CRT ones (the stock C of the rest is in the
/// golden directory; see `docs/decompiler-shapes.md`, "G3", for what differs). Of 503 functions the C is exactly
/// stock's for 494 (W1: the archives' named types and the prototypes of the external functions reach the call sites; was 489; R3: 489; T2: the order of the declarations of registers that share storage, 482 on X2 and V2 together; 465 each alone: anonymous base type names, undefined data as DEFAULT, UNK_ names, locked symbols isolated, switch labels refreshed; 443 on R2's main; floor below; 262 before R2's custom return/parameter storage, 219 when G3 landed). The last four are the
/// SSE functions R2 fixed: a `movq`/`xorps`/`andps` of a parameter the Parameter ID commit put in an XMM register.
const PE_O0_MUST_MATCH: [&str; 37] = [
    "140001000_FUN_140001000",
    "140001020_FUN_140001020",
    "140001070_FUN_140001070",
    "1400010a0_FUN_1400010a0",
    "140001120_FUN_140001120",
    "140001150_FUN_140001150",
    "140001200_FUN_140001200",
    "140001220_FUN_140001220",
    "1400015f0_entry",
    "140001610_FUN_140001610",
    "140001620_FUN_140001620",
    "140002200_FUN_140002200",
    "140002210_FUN_140002210",
    "140015d60_FUN_140015d60",
    "1400152b0_FUN_1400152b0",
    "14001c4e0_FUN_14001c4e0",
    "14001d930_FUN_14001d930",
    "140028f00_FUN_140028f00",
    "140008a80_FUN_140008a80",
    "140002a10_FUN_140002a10",
    "1400285f0_FUN_1400285f0",
    "140028b30_FUN_140028b30",
    "140017850_FUN_140017850",
    "14001a2f0_FUN_14001a2f0",
    "14001a7d0_FUN_14001a7d0",
    "140017db0_FUN_140017db0",
    "140022720_FUN_140022720",
    "140028d30_FUN_140028d30",
    "140028c10_FUN_140028c10",
    "140028cd0_FUN_140028cd0",
    "140028df0_FUN_140028df0",
    // W1: the archive's prototypes of the Windows API and the CRT reach the call sites
    "1400287f0_FUN_1400287f0",
    "140028870_FUN_140028870",
    "140028900_FUN_140028900",
    "140028b80_FUN_140028b80",
    // P5: the loader's header structures have bodies in the program's types; the TEB `Self` cell is constant
    "140001d60_FUN_140001d60",
    "140001240_FUN_140001240",
];

#[test]
fn pe_o0_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("pe_o0_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("pe", "funcs-O0.exe", import_pe, 500, &dist);
    assert_differences_are_stock_variation(&cmp, &P1_FUNCS_PE_O0, "funcs-O0.exe");
    eprintln!("different: {}", cmp.different.len());
    for label in PE_O0_MUST_MATCH {
        assert!(cmp.exact.iter().any(|n| n == label), "{label} no longer prints exactly as stock Ghidra's");
    }
    assert!(cmp.exact.len() >= PE_O0_EXACT_FLOOR, "only {} of {} functions print exactly as stock Ghidra's", cmp.exact.len(), cmp.total);
    assert!(cmp.normalised >= PE_O0_NORMALISED_FLOOR, "only {} functions print as stock Ghidra's up to whitespace", cmp.normalised);
}

/// Functions of `pe/funcs-O2.exe` whose C is exactly stock's (a floor; raise it as the printer improves).
/// Round 5: all 503 against the goldens regenerated on Linux (497 against the Windows ones).
const PE_O2_EXACT_FLOOR: usize = 503;
/// Functions of `pe/funcs-O2.exe` whose C is stock's up to whitespace.
const PE_O2_NORMALISED_FLOOR: usize = 503;
/// Functions of `pe/funcs-O2.exe` that must print exactly as stock's, as `entry_name`: the user functions of
/// `funcs.c` that match (`leaf_add`, `apply`, `triple`, `classify`, `die`; `fact` and `main` do not) and the first
/// CRT ones. Of 503 functions the C is exactly stock's for 495 (W1: the archives' named types and the prototypes of the external functions reach the call sites, was 490; R3: pointer-typedefs sent as typedefs of `undefined`, enum duplicate-name warnings; T2: record list order and a program type as a pointee, 482 on X2 and V2 together; 465 with X2 or V2 alone, 443 before them, 261 before R2, 218 when G3 landed); the last three are SSE functions R2 fixed (see the O0 list).
const PE_O2_MUST_MATCH: [&str; 30] = [
    "140001000_FUN_140001000",
    "140001130_FUN_140001130",
    "140001140_FUN_140001140",
    "140001160_FUN_140001160",
    "140001190_FUN_140001190",
    "140001210_FUN_140001210",
    "140001220_FUN_140001220",
    "1400015f0_entry",
    "140001610_FUN_140001610",
    "140001620_FUN_140001620",
    "140002200_FUN_140002200",
    "140002210_FUN_140002210",
    "140002230_FUN_140002230",
    "14000cf00_FUN_14000cf00",
    "14000d9a0_FUN_14000d9a0",
    "140002a10_FUN_140002a10",
    "1400285f0_FUN_1400285f0",
    "14001a2b0_FUN_14001a2b0",
    "14001a790_FUN_14001a790",
    "140017d70_FUN_140017d70",
    "1400226e0_FUN_1400226e0",
    "140028bd0_FUN_140028bd0",
    "140028c90_FUN_140028c90",
    "140028db0_FUN_140028db0",
    // W1: the archive's prototypes of the Windows API and the CRT reach the call sites
    "1400287b0_FUN_1400287b0",
    "140028830_FUN_140028830",
    "1400288c0_FUN_1400288c0",
    "140028b40_FUN_140028b40",
    // P5
    "140001d60_FUN_140001d60",
    "140001240_FUN_140001240",
];

#[test]
fn pe_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("pe_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("pe", "funcs-O2.exe", import_pe, 500, &dist);
    assert_differences_are_stock_variation(&cmp, &P1_FUNCS_PE_O2, "funcs-O2.exe");
    eprintln!("different: {}", cmp.different.len());
    for label in PE_O2_MUST_MATCH {
        assert!(cmp.exact.iter().any(|n| n == label), "{label} no longer prints exactly as stock Ghidra's");
    }
    assert!(cmp.exact.len() >= PE_O2_EXACT_FLOOR, "only {} of {} functions print exactly as stock Ghidra's", cmp.exact.len(), cmp.total);
    assert!(cmp.normalised >= PE_O2_NORMALISED_FLOOR, "only {} functions print as stock Ghidra's up to whitespace", cmp.normalised);
}

// ---- shapes.c (slice 8, task G5): a richer program than funcs.c; see `docs/decompiler-shapes.md`, "G5" ----

/// The user functions of `shapes-O0` / `shapes-O2`, which the ELF symbol table names.
const SHAPES_USER_FUNCTIONS: [&str; 36] = [
    "point_dist2",
    "rect_area",
    "rect_grow",
    "union_swap",
    "union_float_bits",
    "catalog_total",
    "catalog_find",
    "count_chars",
    "copy_upper",
    "str_hash",
    "lerp",
    "scale_f",
    "poly",
    "float_to_int_clamped",
    "flags_pack",
    "flags_bump",
    "sum_all",
    "log_value",
    "find_pair",
    "nested_switch",
    "goto_retry",
    "op_add",
    "op_sub",
    "op_mul",
    "dispatch",
    "list_push",
    "list_sum",
    "list_free",
    "fib",
    "mul64",
    "div64",
    "mod64",
    "shifts",
    "next_id",
    "table_lookup",
    "main",
];

/// `(total, exact, whitespace-insensitive, user functions exact)` of a comparison; `is_user` says which labels
/// (`entry_name`) are functions of `shapes.c`.
fn shapes_summary(cmp: &Comparison, is_user: impl Fn(&str) -> bool) -> (usize, usize, usize, usize) {
    let user_exact = cmp.exact.iter().filter(|l| is_user(l)).count();
    (cmp.total, cmp.exact.len(), cmp.normalised, user_exact)
}

fn elf_user(label: &str) -> bool {
    label.split_once('_').is_some_and(|(_, n)| SHAPES_USER_FUNCTIONS.contains(&n))
}

/// A PE's user functions are the ones laid out before `entry`, the first CRT function.
fn pe_user(label: &str, entry: u64) -> bool {
    label.split_once('_').and_then(|(e, _)| u64::from_str_radix(e, 16).ok()).is_some_and(|e| e < entry)
}

#[test]
fn shapes_o0_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_o0_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "shapes-O0", import_elf, 40, &dist);
    let summary = shapes_summary(&cmp, elf_user);
    eprintln!("shapes-O0 (total, exact, normalised, user exact): {summary:?}; different: {:?}", cmp.different);
    for label in SHAPES_O0_MUST_MATCH {
        assert!(cmp.exact.iter().any(|n| n.split_once('_').map(|(_, f)| f) == Some(label)), "{label} no longer prints exactly as stock Ghidra's");
    }
    assert_eq!(summary.0, SHAPES_O0.0);
    assert!(summary.1 >= SHAPES_O0.1, "only {} functions print exactly as stock Ghidra's", summary.1);
    assert!(summary.2 >= SHAPES_O0.2, "only {} functions print as stock Ghidra's up to whitespace", summary.2);
    assert!(summary.3 >= SHAPES_O0.3, "only {} user functions print exactly as stock Ghidra's", summary.3);
}

#[test]
fn shapes_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "shapes-O2", import_elf, 40, &dist);
    let summary = shapes_summary(&cmp, elf_user);
    eprintln!("shapes-O2 (total, exact, normalised, user exact): {summary:?}; different: {:?}", cmp.different);
    for label in SHAPES_O2_MUST_MATCH {
        assert!(cmp.exact.iter().any(|n| n.split_once('_').map(|(_, f)| f) == Some(label)), "{label} no longer prints exactly as stock Ghidra's");
    }
    assert_eq!(summary.0, SHAPES_O2.0);
    assert!(summary.1 >= SHAPES_O2.1, "only {} functions print exactly as stock Ghidra's", summary.1);
    assert!(summary.2 >= SHAPES_O2.2, "only {} functions print as stock Ghidra's up to whitespace", summary.2);
    assert!(summary.3 >= SHAPES_O2.3, "only {} user functions print exactly as stock Ghidra's", summary.3);
}

#[test]
fn shapes_o0_exe_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_o0_exe_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("pe", "shapes-O0.exe", import_pe, 500, &dist);
    assert_differences_are_stock_variation(&cmp, &P1_SHAPES_PE_O0, "shapes-O0.exe");
    let summary = shapes_summary(&cmp, |l| pe_user(l, SHAPES_PE_O0_ENTRY));
    eprintln!("shapes-O0.exe (total, exact, normalised, user exact): {summary:?}; different: {:?}", cmp.different);
    for label in SHAPES_PE_O0_MUST_MATCH {
        assert!(cmp.exact.iter().any(|n| n == label), "{label} no longer prints exactly as stock Ghidra's");
    }
    assert_eq!(summary.0, SHAPES_PE_O0.0);
    assert!(summary.1 >= SHAPES_PE_O0.1, "only {} functions print exactly as stock Ghidra's", summary.1);
    assert!(summary.2 >= SHAPES_PE_O0.2, "only {} functions print as stock Ghidra's up to whitespace", summary.2);
    assert!(summary.3 >= SHAPES_PE_O0.3, "only {} user functions print exactly as stock Ghidra's", summary.3);
}

#[test]
fn shapes_o2_exe_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_o2_exe_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("pe", "shapes-O2.exe", import_pe, 500, &dist);
    assert_differences_are_stock_variation(&cmp, &P1_SHAPES_PE_O2, "shapes-O2.exe");
    let summary = shapes_summary(&cmp, |l| pe_user(l, SHAPES_PE_O2_ENTRY));
    eprintln!("shapes-O2.exe (total, exact, normalised, user exact): {summary:?}; different: {:?}", cmp.different);
    for label in SHAPES_PE_O2_MUST_MATCH {
        assert!(cmp.exact.iter().any(|n| n == label), "{label} no longer prints exactly as stock Ghidra's");
    }
    assert_eq!(summary.0, SHAPES_PE_O2.0);
    assert!(summary.1 >= SHAPES_PE_O2.1, "only {} functions print exactly as stock Ghidra's", summary.1);
    assert!(summary.2 >= SHAPES_PE_O2.2, "only {} functions print as stock Ghidra's up to whitespace", summary.2);
    assert!(summary.3 >= SHAPES_PE_O2.3, "only {} user functions print exactly as stock Ghidra's", summary.3);
}

/// `(total, exact, whitespace-insensitive, user functions exact)` floors, measured by task G5 of slice 8 and raised by W1
/// of slice 9 (the archives' named types and the external functions' prototypes reach the call sites: PE exact 517/505 ->
/// 523/511, and 515 at -O2 with N2's `caseD_` functions and `catalog_find`), ELF 39 -> 41 / 42) (the user functions are 36 per build; the PE ones are the 38 functions laid out before
/// `entry`, `FUN_<entry>`). With D3's pointer tables as well, every function of both ELF builds prints exactly as stock's
/// (43 of 43); causes of the earlier differences in `docs/decompiler-shapes.md`, "G5", "W1" and "D3".
const SHAPES_O0: (usize, usize, usize, usize) = (43, 43, 43, 36);
const SHAPES_O2: (usize, usize, usize, usize) = (43, 43, 43, 36);
const SHAPES_PE_O0: (usize, usize, usize, usize) = (532, 532, 532, 38);
const SHAPES_PE_O2: (usize, usize, usize, usize) = (532, 532, 532, 38);
/// The `entry` function of each PE: the user functions come before it.
const SHAPES_PE_O0_ENTRY: u64 = 0x140002380;
const SHAPES_PE_O2_ENTRY: u64 = 0x140002100;

/// Functions that print exactly as stock's today: every one of the 39 exact functions of the ELF builds, and the user
/// functions of the PE builds that match, plus `entry`.
const SHAPES_O0_MUST_MATCH: [&str; 42] = [
    "_init",
    "_start",
    "_dl_relocate_static_pie",
    "deregister_tm_clones",
    "register_tm_clones",
    "__do_global_dtors_aux",
    "point_dist2",
    "rect_area",
    "rect_grow",
    "union_swap",
    "union_float_bits",
    "catalog_total",
    "catalog_find",
    "count_chars",
    "copy_upper",
    "str_hash",
    "lerp",
    "scale_f",
    "poly",
    "float_to_int_clamped",
    "flags_pack",
    "flags_bump",
    "sum_all",
    "log_value",
    "find_pair",
    "nested_switch",
    "goto_retry",
    "op_add",
    "op_sub",
    "op_mul",
    "list_push",
    "dispatch",
    "list_sum",
    "list_free",
    "fib",
    "mul64",
    "div64",
    "mod64",
    "shifts",
    "next_id",
    "main",
    "_fini",
];
const SHAPES_O2_MUST_MATCH: [&str; 42] = [
    "_init",
    "main",
    "_start",
    "_dl_relocate_static_pie",
    "deregister_tm_clones",
    "register_tm_clones",
    "__do_global_dtors_aux",
    "op_add",
    "op_sub",
    "op_mul",
    "point_dist2",
    "rect_area",
    "rect_grow",
    "union_swap",
    "union_float_bits",
    "catalog_total",
    "catalog_find",
    "count_chars",
    "copy_upper",
    "str_hash",
    "lerp",
    "scale_f",
    "poly",
    "float_to_int_clamped",
    "flags_pack",
    "flags_bump",
    "sum_all",
    "log_value",
    "find_pair",
    "nested_switch",
    "goto_retry",
    "dispatch",
    "list_push",
    "list_sum",
    "list_free",
    "fib",
    "mul64",
    "div64",
    "mod64",
    "shifts",
    "next_id",
    "_fini",
];
const SHAPES_PE_O0_MUST_MATCH: [&str; 38] = [
    "140001000_FUN_140001000",
    "140001040_FUN_140001040",
    "140001070_FUN_140001070",
    "1400010c0_FUN_1400010c0",
    "140001100_FUN_140001100",
    "140001130_FUN_140001130",
    "1400011b0_FUN_1400011b0",
    "140001210_FUN_140001210",
    "140001260_FUN_140001260",
    "140001300_FUN_140001300",
    "140001350_FUN_140001350",
    "140001390_FUN_140001390",
    "1400013c0_FUN_1400013c0",
    "140001420_FUN_140001420",
    "140001480_FUN_140001480",
    "140001540_FUN_140001540",
    "1400015b0_FUN_1400015b0",
    "140001650_FUN_140001650",
    "140001680_FUN_140001680",
    "140001750_FUN_140001750",
    "140001810_FUN_140001810",
    "1400018c0_FUN_1400018c0",
    "140001870_FUN_140001870",
    "140001900_FUN_140001900",
    "140001940_FUN_140001940",
    "140001980_FUN_140001980",
    "1400019d0_FUN_1400019d0",
    "140001a00_FUN_140001a00",
    "140001a40_FUN_140001a40",
    "140001a80_FUN_140001a80",
    "140001ad0_FUN_140001ad0",
    "140001af0_FUN_140001af0",
    "140001b40_FUN_140001b40",
    "140001f50_FUN_140001f50",
    "140001f70_FUN_140001f70",
    "140001f90_FUN_140001f90",
    "140001fb0_FUN_140001fb0",
    "140002380_entry",
];
const SHAPES_PE_O2_MUST_MATCH: [&str; 38] = [
    "140001000_FUN_140001000",
    "140001030_FUN_140001030",
    "140001050_FUN_140001050",
    "140001080_FUN_140001080",
    "140001090_FUN_140001090",
    "1400010a0_FUN_1400010a0",
    "1400010f0_FUN_1400010f0",
    "140001160_FUN_140001160",
    "1400011a0_FUN_1400011a0",
    "140001380_FUN_140001380",
    "1400013d0_FUN_1400013d0",
    "1400013f0_FUN_1400013f0",
    "140001410_FUN_140001410",
    "140001450_FUN_140001450",
    "140001480_FUN_140001480",
    "1400014a0_FUN_1400014a0",
    "1400014e0_FUN_1400014e0",
    "140001630_FUN_140001630",
    "140001660_FUN_140001660",
    "140001710_FUN_140001710",
    "140001760_FUN_140001760",
    "140001790_FUN_140001790",
    "1400017b0_FUN_1400017b0",
    "1400017e0_FUN_1400017e0",
    "140001800_FUN_140001800",
    "140001830_FUN_140001830",
    "140001870_FUN_140001870",
    "140001880_FUN_140001880",
    "1400018b0_FUN_1400018b0",
    "1400018e0_FUN_1400018e0",
    "140001910_FUN_140001910",
    "140001930_FUN_140001930",
    "140001970_FUN_140001970",
    "140001d00_caseD_0",
    "140001d10_caseD_1",
    "140001d20_caseD_2",
    "140001d30_FUN_140001d30",
    "140002100_entry",
];

// ---- classes.cpp (slice 10, task G6): the C++ fixture; see `docs/decompiler-shapes.md`, "G6" ----

/// `(total, exact, whitespace-insensitive)` of a comparison of one `classes` build; the floors are what the C is today
/// (stock names the C++ functions by their demangled names, ours still by the mangled symbol, so the user functions are
/// compared by address, not by name).
fn classes_check(cmp: &Comparison, expected: (usize, usize, usize), must_match: &[&str], fixture: &str) {
    eprintln!("{fixture} (total, exact, normalised): {:?}; different: {:?}", (cmp.total, cmp.exact.len(), cmp.normalised), cmp.different);
    eprintln!("{fixture} exact: {:?}", cmp.exact);
    for label in must_match {
        assert!(cmp.exact.iter().any(|n| n == label), "{label} no longer prints exactly as stock Ghidra's");
    }
    assert_eq!(cmp.total, expected.0);
    assert!(cmp.exact.len() >= expected.1, "only {} functions print exactly as stock Ghidra's", cmp.exact.len());
    assert!(cmp.normalised >= expected.2, "only {} functions print as stock Ghidra's up to whitespace", cmp.normalised);
}

#[test]
fn classes_o0_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("classes_o0_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "classes-O0", import_elf, 150, &dist);
    classes_check(&cmp, CLASSES_O0, &CLASSES_O0_MUST_MATCH, "classes-O0");
}

#[test]
fn classes_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("classes_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "classes-O2", import_elf, 30, &dist);
    classes_check(&cmp, CLASSES_O2, &CLASSES_O2_MUST_MATCH, "classes-O2");
}

#[test]
fn classes_o0_exe_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("classes_o0_exe_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("pe", "classes-O0.exe", import_pe, 1400, &dist);
    classes_check(&cmp, CLASSES_PE_O0, &CLASSES_PE_O0_MUST_MATCH, "classes-O0.exe");
}

#[test]
fn classes_o2_exe_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("classes_o2_exe_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("pe", "classes-O2.exe", import_pe, 1300, &dist);
    classes_check(&cmp, CLASSES_PE_O2, &CLASSES_PE_O2_MUST_MATCH, "classes-O2.exe");
}

/// `(total, exact, whitespace-insensitive)` floors: G6 of slice 10 measured 75 of 183 and 16 of 33 (stock prints the demangled name of a C++ function in its
/// header, ours printed the mangled symbol); K1 of slice 11 raised them to 167 and 33 (class scopes, `this` as a typed parameter, demangled types, external
/// namespaces). The PE builds have no symbols and print `FUN_<entry>` on both sides. Causes: `docs/decompiler-shapes.md`, "G6" and "K1".
const CLASSES_O0: (usize, usize, usize) = (183, 183, 183);
/// Round 5 (goldens regenerated on Linux): `classes-O2`'s and `classes-aarch64-O2`'s `main` differ in the operand order of one long
/// sum, so 32 of 33 and 52 of 53; the PE builds went from 1434/1292 to 1459/1313 exact with the new goldens and to 1466/1320 with
/// `mergeLinear` in libstdc++'s sort order. Round 6 (`TermOrder::sortTerms` in libstdc++'s sort order, `docs/decompiler-shapes.md`, "Round 6"): the
/// two `main`s are exact (33 of 33, 53 of 53). A recursive call copies the prototype of the function being decompiled, so its parameters
/// follow the types the symbols are given: `14003a260` and `140037810` print their self-call arguments with stock's casts.
/// Every function of both PE builds is now exact.
const CLASSES_O2: (usize, usize, usize) = (33, 33, 33);
const CLASSES_PE_O0: (usize, usize, usize) = (1467, 1467, 1467);
const CLASSES_PE_O2: (usize, usize, usize) = (1322, 1322, 1322);
/// Functions that print exactly as stock's today: every exact function of the ELF builds; of the PE builds the exact ones before `entry`, and `entry`.
const CLASSES_O0_MUST_MATCH: [&str; 183] = [
    "402000__init",
    "4022d0__start",
    "402300__dl_relocate_static_pie",
    "402310_deregister_tm_clones",
    "402340_register_tm_clones",
    "402380___do_global_dtors_aux",
    "4023b6_scale",
    "4023cc_scale",
    "4023e3_scale",
    "4023ff_risky",
    "40247e_guarded",
    "40250c_outer",
    "40256a_classify",
    "402643_type_name_len",
    "402673_heap_sum",
    "402729_swap_ref",
    "40275a_widget_total",
    "40285c_shape_total",
    "402a47_stack_total",
    "402bac_operator_total",
    "402c98_operator__",
    "402cb5_template_total",
    "402d1b_namespace_total",
    "402d5d_exception_total",
    "402de8_describe",
    "402efd_vector_total",
    "403004_main",
    "4031f2_apply_n_template_total_int____lambda_int__1__",
    "403239_assign",
    "403259_length",
    "40328f_copy",
    "4032d4_operator.new",
    "4032ea_operator.delete",
    "4032fe_operator__",
    "40334c_to_string",
    "4033e8___to_chars_len_unsigned_int_",
    "403474_name",
    "4034a8_Shape",
    "4034e2__Shape",
    "40350e__Shape",
    "40353e_kind",
    "403553_live",
    "403564_Rect",
    "4035b4_area",
    "4035d4_perimeter",
    "4035f4_kind",
    "40360a_grow",
    "403642__Rect",
    "403670__Rect",
    "4036a0_Square",
    "4036e6_kind",
    "4036fc_side",
    "403712_Circle",
    "403754_area",
    "40377a_perimeter",
    "403798_kind",
    "4037ae_Named",
    "4037dc__Named",
    "4037fa__Named",
    "40382a_name",
    "403840_Counted",
    "403868__Counted",
    "403886__Counted",
    "4038b6_bump",
    "4038e2_Widget",
    "40395a__Widget",
    "4039b1__Widget",
    "4039bc__Widget",
    "4039eb__Widget",
    "4039f6_name",
    "403a28_bump",
    "403a5b_bump",
    "403a66_tag",
    "403a7c__Circle",
    "403aaa__Circle",
    "403ada_Pair",
    "403b28_total",
    "403b60_Vec2",
    "403b88_operator_",
    "403bf2_operator__",
    "403c32_operator__",
    "403c58_Failure",
    "403c84_code",
    "403c98___Vector_impl",
    "403cc0__Vector_base",
    "403ce0_vector",
    "403d00__Pair",
    "403d30_length",
    "403d9e_c_str",
    "403dbc___Alloc_hider",
    "403de4_string",
    "403e76__string",
    "403ea1___to_chars_10_impl_unsigned_int_",
    "404190___Terminator",
    "4041be___resize_and_overwrite_std____cxx11__to_string_int____lambda_char__unsigned_long__1__",
    "404276_Stack",
    "4042d2__Stack",
    "404300_Stack",
    "40435c__Stack",
    "40438a_push",
    "4043e0_push",
    "404438_pop",
    "404482_sum",
    "4044cc_size",
    "4044e2_sum",
    "404530_size",
    "404545_clamp_to_int_",
    "404575_clamp_to_long_",
    "4045b0_string_std__allocator_char__",
    "404658_operator__",
    "404682__Vector_impl",
    "4046b4___Vector_base",
    "404706__vector",
    "404760_push_back",
    "404792_size",
    "4047c6_operator__",
    "404830_size",
    "404867_eq",
    "40488c__M_data",
    "4048a2__M_local_data",
    "4048c4__Alloc_hider",
    "404910__M_set_length",
    "404984__M_dispose",
    "4049c2_reserve",
    "404a7c__M_get_allocator",
    "404a8e__M_is_local",
    "404ae2_length",
    "404b00__M_data",
    "404b1e__M_capacity",
    "404b3e__M_length",
    "404b5e____new_allocator",
    "404b6e__Alloc_hider",
    "404bb2_string__",
    "404bd0___Guard",
    "404bfe__M_construct_char_const__",
    "404d18_append",
    "404d64__Vector_impl_data",
    "404d96____new_allocator",
    "404da6__M_deallocate",
    "404df8__M_get_Tp_allocator",
    "404e0a_emplace_back_int_",
    "404ef6_min_unsigned_long_",
    "404f26_max_size",
    "404fb3_pointer_to",
    "404fd6__M_destroy",
    "40503e_capacity",
    "4050a2__M_create",
    "40516e__S_copy",
    "4051bc__M_local_data",
    "4051de__S_copy_chars_char_const__",
    "405220_append",
    "40526d__Destroy_int__",
    "405280__M_realloc_append_int_",
    "40551c_back",
    "4055d0__M_get_allocator",
    "4055e2__S_allocate",
    "405629_pointer_to",
    "40564c__M_check_length",
    "4056ae__M_append",
    "40577c_deallocate",
    "4057b2__M_check_len",
    "4058b6_end",
    "405908_begin",
    "405956__M_allocate",
    "4059a4__Guard_alloc",
    "4059e2___Guard_alloc",
    "405a23__S_relocate",
    "405a5a_empty",
    "405ad4_deallocate",
    "405b02__M_mutate",
    "405c6e_max_size",
    "405c94_max_unsigned_long_",
    "405cc3___relocate_a_int__int__std__allocator_int__",
    "405d12_begin",
    "405d60_end",
    "405db2_allocate",
    "405e04__S_max_size",
    "405e86__M_get_Tp_allocator",
    "405e98_allocate",
    "405f03___relocate_a_1_int_int_",
    "405f70__Square",
    "405f9e__Square",
    "405fd0__fini",
];
const CLASSES_O2_MUST_MATCH: [&str; 33] = [
    "4014a0_main",
    "401000__init",
    "401ff0__start",
    "402020__dl_relocate_static_pie",
    "402030_deregister_tm_clones",
    "402060_register_tm_clones",
    "4020a0___do_global_dtors_aux",
    "4020e0_guarded",
    "402110_scale",
    "402120_scale",
    "402130_scale",
    "402140_area",
    "402150_perimeter",
    "402160_kind",
    "402170__Rect",
    "402180_kind",
    "402190_area",
    "4021a0_perimeter",
    "4021b0_kind",
    "4021c0__Widget",
    "4021d0__Widget",
    "4021e0_name",
    "402200_bump",
    "402210_bump",
    "402220__Circle",
    "402230__Square",
    "402240__Widget",
    "402250__Widget",
    "402270__Rect",
    "402290__Square",
    "4022b0__Circle",
    "4022d0___Vector_base",
    "4022f4__fini",
];
const CLASSES_PE_O0_MUST_MATCH: [&str; 189] = [
    "140001000_FUN_140001000",
    "140001020_FUN_140001020",
    "140001040_FUN_140001040",
    "140001060_FUN_140001060",
    "1400012b0_FUN_1400012b0",
    "1400012f0_FUN_1400012f0",
    "1400013d0_FUN_1400013d0",
    "140001610_FUN_140001610",
    "1400017c0_FUN_1400017c0",
    "1400018b0_FUN_1400018b0",
    "140001920_FUN_140001920",
    "140001970_FUN_140001970",
    "140001a50_FUN_140001a50",
    "140001b10_FUN_140001b10",
    "140001c30_FUN_140001c30",
    "140001d50_FUN_140001d50",
    "140001e60_FUN_140001e60",
    "140001e90_FUN_140001e90",
    "140001f10_FUN_140001f10",
    "140001f40_FUN_140001f40",
    "140001fe0_FUN_140001fe0",
    "1400020a0_FUN_1400020a0",
    "140002130_FUN_140002130",
    "1400021b0_FUN_1400021b0",
    "1400021f0_FUN_1400021f0",
    "140002240_FUN_140002240",
    "140002260_FUN_140002260",
    "140002270_FUN_140002270",
    "1400022a0_FUN_1400022a0",
    "1400022f0_FUN_1400022f0",
    "140002340_FUN_140002340",
    "140002360_FUN_140002360",
    "1400023a0_FUN_1400023a0",
    "1400023d0_FUN_1400023d0",
    "1400023f0_FUN_1400023f0",
    "140002410_FUN_140002410",
    "140002430_FUN_140002430",
    "140002460_FUN_140002460",
    "140002470_FUN_140002470",
    "140002490_FUN_140002490",
    "1400024b0_FUN_1400024b0",
    "1400024e0_FUN_1400024e0",
    "140002500_FUN_140002500",
    "140002520_FUN_140002520",
    "140002540_FUN_140002540",
    "140002590_FUN_140002590",
    "1400025c0_FUN_1400025c0",
    "1400025e0_FUN_1400025e0",
    "140002600_FUN_140002600",
    "140002650_FUN_140002650",
    "140002680_FUN_140002680",
    "1400026a0_FUN_1400026a0",
    "1400026f0_FUN_1400026f0",
    "140002710_FUN_140002710",
    "140002730_FUN_140002730",
    "140002760_FUN_140002760",
    "140002780_FUN_140002780",
    "1400027d0_FUN_1400027d0",
    "140002800_FUN_140002800",
    "140002820_FUN_140002820",
    "140002850_FUN_140002850",
    "140002870_FUN_140002870",
    "140002890_FUN_140002890",
    "1400028c0_FUN_1400028c0",
    "140002920_FUN_140002920",
    "140002980_FUN_140002980",
    "1400029e0_FUN_1400029e0",
    "140002a40_FUN_140002a40",
    "140002a90_FUN_140002a90",
    "140002af0_FUN_140002af0",
    "140002b10_FUN_140002b10",
    "140002b70_FUN_140002b70",
    "140002b90_FUN_140002b90",
    "140002bc0_FUN_140002bc0",
    "140002bf0_FUN_140002bf0",
    "140002c20_FUN_140002c20",
    "140002ca0_FUN_140002ca0",
    "140002ce0_FUN_140002ce0",
    "140002d30_FUN_140002d30",
    "140002d80_FUN_140002d80",
    "140002dd0_FUN_140002dd0",
    "140002df0_FUN_140002df0",
    "140002e10_FUN_140002e10",
    "140002e40_FUN_140002e40",
    "140002ed0_FUN_140002ed0",
    "140002ef0_FUN_140002ef0",
    "140002f30_FUN_140002f30",
    "140002f60_FUN_140002f60",
    "140002fc0_FUN_140002fc0",
    "140002ff0_FUN_140002ff0",
    "140003040_FUN_140003040",
    "140003070_FUN_140003070",
    "140003090_FUN_140003090",
    "1400030b0_FUN_1400030b0",
    "1400030e0_FUN_1400030e0",
    "1400030f0_FUN_1400030f0",
    "140003120_FUN_140003120",
    "140003140_FUN_140003140",
    "140003150_FUN_140003150",
    "140003180_FUN_140003180",
    "1400031b0_FUN_1400031b0",
    "1400031e0_FUN_1400031e0",
    "140003210_FUN_140003210",
    "140003240_FUN_140003240",
    "140003270_FUN_140003270",
    "1400032e0_FUN_1400032e0",
    "1400033a0_FUN_1400033a0",
    "1400033f0_FUN_1400033f0",
    "140003430_FUN_140003430",
    "140003470_FUN_140003470",
    "140003530_FUN_140003530",
    "140003590_FUN_140003590",
    "1400035c0_FUN_1400035c0",
    "1400035e0_FUN_1400035e0",
    "140003630_FUN_140003630",
    "1400036c0_FUN_1400036c0",
    "140003720_FUN_140003720",
    "140003750_FUN_140003750",
    "140003770_FUN_140003770",
    "1400037a0_FUN_1400037a0",
    "1400037d0_FUN_1400037d0",
    "140003840_FUN_140003840",
    "140003970_FUN_140003970",
    "140003a30_FUN_140003a30",
    "140003b00_FUN_140003b00",
    "140003b20_FUN_140003b20",
    "140003b50_FUN_140003b50",
    "140003c70_FUN_140003c70",
    "140003ce0_FUN_140003ce0",
    "140003d70_FUN_140003d70",
    "140003d90_FUN_140003d90",
    "140003dc0_FUN_140003dc0",
    "140003df0_FUN_140003df0",
    "140003e10_FUN_140003e10",
    "140003e30_FUN_140003e30",
    "140003eb0_FUN_140003eb0",
    "140003ee0_FUN_140003ee0",
    "140003f00_FUN_140003f00",
    "140003f10_FUN_140003f10",
    "140003f80_FUN_140003f80",
    "140003fc0_FUN_140003fc0",
    "140004040_FUN_140004040",
    "140004080_FUN_140004080",
    "1400040d0_FUN_1400040d0",
    "1400040f0_FUN_1400040f0",
    "140004120_FUN_140004120",
    "140004140_FUN_140004140",
    "140004170_FUN_140004170",
    "1400041a0_FUN_1400041a0",
    "1400041f0_FUN_1400041f0",
    "140004220_FUN_140004220",
    "140004260_FUN_140004260",
    "1400042c0_FUN_1400042c0",
    "1400042e0_FUN_1400042e0",
    "140004360_FUN_140004360",
    "140004380_FUN_140004380",
    "1400043e0_FUN_1400043e0",
    "140004480_FUN_140004480",
    "1400044f0_FUN_1400044f0",
    "140004510_FUN_140004510",
    "140004530_FUN_140004530",
    "140004560_FUN_140004560",
    "140004590_FUN_140004590",
    "1400045c0_FUN_1400045c0",
    "1400045f0_FUN_1400045f0",
    "140004620_FUN_140004620",
    "1400046a0_FUN_1400046a0",
    "1400046d0_FUN_1400046d0",
    "1400046f0_FUN_1400046f0",
    "140004770_FUN_140004770",
    "1400047a0_FUN_1400047a0",
    "140004810_FUN_140004810",
    "140004850_FUN_140004850",
    "1400048d0_FUN_1400048d0",
    "1400048f0_FUN_1400048f0",
    "140004910_FUN_140004910",
    "140004ce0_entry",
    "140052200_FUN_140052200",
    "14003ae30_FUN_14003ae30",
    "140041e40_FUN_140041e40",
    "14003c760_FUN_14003c760",
    "140052330_FUN_140052330",
    "140052340_FUN_140052340",
    "1400523d0_FUN_1400523d0",
    "140052460_FUN_140052460",
    "140011970_FUN_140011970",
    "140038e70_FUN_140038e70",
    "140039020_FUN_140039020",
    "14003a260_FUN_14003a260",
];
const CLASSES_PE_O2_MUST_MATCH: [&str; 53] = [
    "140001030_FUN_140001030",
    "140001000_FUN_140001000",
    "140001010_FUN_140001010",
    "140001020_FUN_140001020",
    "140001a20_FUN_140001a20",
    "140001ad0_FUN_140001ad0",
    "140001af0_FUN_140001af0",
    "140001b00_FUN_140001b00",
    "140001b10_FUN_140001b10",
    "140001b20_FUN_140001b20",
    "140001b30_FUN_140001b30",
    "140001b40_FUN_140001b40",
    "140001b60_FUN_140001b60",
    "140001b70_FUN_140001b70",
    "140001b80_FUN_140001b80",
    "140001b90_FUN_140001b90",
    "140001bf0_FUN_140001bf0",
    "140001c20_FUN_140001c20",
    "140001c40_FUN_140001c40",
    "140001c80_FUN_140001c80",
    "140001ca0_FUN_140001ca0",
    "140001cc0_FUN_140001cc0",
    "140001cd0_FUN_140001cd0",
    "140001d00_FUN_140001d00",
    "140001d30_FUN_140001d30",
    "140001d50_FUN_140001d50",
    "140001d70_FUN_140001d70",
    "140001da0_FUN_140001da0",
    "140001dd0_FUN_140001dd0",
    "140001df0_FUN_140001df0",
    "140001ee0_FUN_140001ee0",
    "140001f00_FUN_140001f00",
    "1400022d0_entry",
    "14004f7b0_FUN_14004f7b0",
    "140003bf0_FUN_140003bf0",
    "140004050_FUN_140004050",
    "140038290_FUN_140038290",
    "14003b0f0_FUN_14003b0f0",
    "14003f3f0_FUN_14003f3f0",
    "140040590_FUN_140040590",
    "140040d00_FUN_140040d00",
    "140043390_FUN_140043390",
    "140043fa0_FUN_140043fa0",
    "1400465d0_FUN_1400465d0",
    "140048000_FUN_140048000",
    "14004f8e0_FUN_14004f8e0",
    "14004f8f0_FUN_14004f8f0",
    "14004f980_FUN_14004f980",
    "14004fa10_FUN_14004fa10",
    "14000ef60_FUN_14000ef60",
    "140036420_FUN_140036420",
    "1400365d0_FUN_1400365d0",
    "140037810_FUN_140037810",
];

// ---- features.c (slice 12, task G7): the fourth fixture (floating point, structures by value, switches, setjmp, varargs); see
// `docs/decompiler-shapes.md`, "G7" ----

/// `(total, exact, whitespace-insensitive)` of a comparison of one `features` build; the floors are what the C is today.
fn features_check(cmp: &Comparison, expected: (usize, usize, usize), must_match: &[&str], fixture: &str) {
    eprintln!("{fixture} (total, exact, normalised): {:?}; different: {:?}", (cmp.total, cmp.exact.len(), cmp.normalised), cmp.different);
    eprintln!("{fixture} exact: {:?}", cmp.exact);
    for label in must_match {
        assert!(cmp.exact.iter().any(|n| n == label), "{label} no longer prints exactly as stock Ghidra's");
    }
    assert_eq!(cmp.total, expected.0);
    assert!(cmp.exact.len() >= expected.1, "only {} functions print exactly as stock Ghidra's", cmp.exact.len());
    assert!(cmp.normalised >= expected.2, "only {} functions print as stock Ghidra's up to whitespace", cmp.normalised);
}

#[test]
fn features_o0_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("features_o0_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "features-O0", import_elf, 50, &dist);
    features_check(&cmp, FEATURES_O0, &FEATURES_O0_MUST_MATCH, "features-O0");
}

#[test]
fn features_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("features_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "features-O2", import_elf, 50, &dist);
    features_check(&cmp, FEATURES_O2, &FEATURES_O2_MUST_MATCH, "features-O2");
}

#[test]
fn features_o0_exe_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("features_o0_exe_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("pe", "features-O0.exe", import_pe, 500, &dist);
    assert_differences_are_stock_variation(&cmp, &P1_FEATURES_PE_O0, "features-O0.exe");
    features_check(&cmp, FEATURES_PE_O0, &FEATURES_PE_O0_MUST_MATCH, "features-O0.exe");
}

#[test]
fn features_o2_exe_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("features_o2_exe_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("pe", "features-O2.exe", import_pe, 500, &dist);
    assert_differences_are_stock_variation(&cmp, &P1_FEATURES_PE_O2, "features-O2.exe");
    features_check(&cmp, FEATURES_PE_O2, &FEATURES_PE_O2_MUST_MATCH, "features-O2.exe");
}

/// Round 5: both MinGW PE builds are 550 of 550 against the goldens regenerated on Linux (541 and 538 against the Windows ones).
/// `(total, exact, whitespace-insensitive)` floors, measured by task G7 of slice 12 (every function of the golden is compared; the PE builds have no symbols
/// for the user functions, which come before `entry`). ELF `-O0`: every function; `-O2`: every function (slice 13 F1: the `grid` cells of `.bss`); `-O0.exe`: all but nine functions,
/// all MinGW libm/printf internals (Parameter ID; the user function `jump_out` is exact since slice 13 F2/F3); `-O2.exe`: all
/// but 12, none of them a user function (`jump_out` and `apply_small` are exact since slice 13 F2/F3/F4). Causes: `docs/decompiler-shapes.md`, "G7".
const FEATURES_O0: (usize, usize, usize) = (59, 59, 59);
const FEATURES_O2: (usize, usize, usize) = (59, 59, 59);
const FEATURES_PE_O0: (usize, usize, usize) = (550, 550, 550);
const FEATURES_PE_O2: (usize, usize, usize) = (550, 550, 550);
/// Functions that print exactly as stock's today: every exact function of the ELF builds; of the PE builds the exact ones before `entry`, and `entry`.
const FEATURES_O0_MUST_MATCH: [&str; 59] = [
    "401000__init",
    "401150__start",
    "401180__dl_relocate_static_pie",
    "401190_deregister_tm_clones",
    "4011c0_register_tm_clones",
    "401200___do_global_dtors_aux",
    "401236_vec2_dot",
    "40126a_vec2_add",
    "4012ad_vec2_scale",
    "4012e8_vec3d_len2",
    "401324_vec3d_cross",
    "4013c0_mix_conv",
    "401465_round_trip",
    "4014b7_weighted",
    "401553_dmax",
    "40157f_fclamp",
    "4015c1_float_cmp",
    "40161f_float_bits_sum",
    "40167c_newton_sqrt",
    "4016ff_small_sum",
    "40171a_small_swap",
    "40173a_pair_add",
    "40178b_mixed_make",
    "4017bf_big_make",
    "4018d7_big_total",
    "40193b_reg_pack",
    "40197f_reg_unpack",
    "4019e9_day_name",
    "401aa7_dense_switch",
    "401bee_sparse_switch",
    "401c91_char_class",
    "401d16_is_odd",
    "401d41_is_even",
    "401d6c_ackermann",
    "401dcd_gcd_tail",
    "401e13_jump_out",
    "401e57_try_jump",
    "401e98_vsum_doubles",
    "401f27_sum_doubles",
    "402006_format_into",
    "4020eb_small_first",
    "4020fd_small_second",
    "40210f_small_both",
    "40212b_apply_small",
    "402181_apply_unary",
    "4021ce_twice",
    "4021e6_negate",
    "402206_grid_fill",
    "402277_grid_trace",
    "4022fe_matmul2",
    "4023b4_counter_next",
    "4023f0_crc16",
    "4024b3_month_of",
    "4024f0_word_count",
    "402546_reverse_in_place",
    "4025d3_compare_ci",
    "4026a0_find_sub",
    "4026e3_main",
    "40324c__fini",
];
const FEATURES_O2_MUST_MATCH: [&str; 59] = [
    "401000__init",
    "401150_main",
    "401830__start",
    "401860__dl_relocate_static_pie",
    "401870_deregister_tm_clones",
    "4018a0_register_tm_clones",
    "4018e0___do_global_dtors_aux",
    "401940_small_first",
    "401950_small_second",
    "401960_small_both",
    "401970_twice",
    "401980_negate",
    "401990_vec2_dot",
    "4019b0_vec2_add",
    "4019c0_vec2_scale",
    "4019e0_vec3d_len2",
    "401a10_vec3d_cross",
    "401a80_mix_conv",
    "401ac0_round_trip",
    "401af0_weighted",
    "401b80_dmax",
    "401b90_fclamp",
    "401bb0_float_cmp",
    "401be0_float_bits_sum",
    "401c20_newton_sqrt",
    "401ca0_small_sum",
    "401cb0_small_swap",
    "401cc0_pair_add",
    "401ce0_mixed_make",
    "401d00_big_make",
    "401e00_big_total",
    "401e40_reg_pack",
    "401e60_reg_unpack",
    "401e80_day_name",
    "401f20_dense_switch",
    "401fc0_sparse_switch",
    "402030_char_class",
    "402090_is_even",
    "4020b0_is_odd",
    "4020d0_ackermann",
    "402130_gcd_tail",
    "402160_jump_out",
    "402190_try_jump",
    "4021c0_vsum_doubles",
    "402250_sum_doubles",
    "402310_format_into",
    "4023d0_apply_small",
    "402400_apply_unary",
    "402440_grid_fill",
    "402480_grid_trace",
    "4024d0_matmul2",
    "402510_counter_next",
    "402540_crc16",
    "4025d0_month_of",
    "402600_word_count",
    "402690_reverse_in_place",
    "4026e0_compare_ci",
    "402760_find_sub",
    "402780__fini",
];
const FEATURES_PE_O0_MUST_MATCH: [&str; 55] = [
    "140001000_FUN_140001000",
    "140001040_FUN_140001040",
    "140001080_FUN_140001080",
    "1400010c0_FUN_1400010c0",
    "140001100_FUN_140001100",
    "1400011d0_FUN_1400011d0",
    "140001250_FUN_140001250",
    "1400012a0_FUN_1400012a0",
    "140001320_FUN_140001320",
    "140001370_FUN_140001370",
    "1400013e0_FUN_1400013e0",
    "140001450_FUN_140001450",
    "140001490_FUN_140001490",
    "140001530_FUN_140001530",
    "140001550_FUN_140001550",
    "140001580_FUN_140001580",
    "1400015c0_FUN_1400015c0",
    "140001600_FUN_140001600",
    "1400016b0_FUN_1400016b0",
    "140001720_FUN_140001720",
    "140001760_FUN_140001760",
    "1400017d0_FUN_1400017d0",
    "140001880_FUN_140001880",
    "140001970_FUN_140001970",
    "140001a20_FUN_140001a20",
    "140001a80_FUN_140001a80",
    "140001ac0_FUN_140001ac0",
    "140001b00_FUN_140001b00",
    "140001b70_FUN_140001b70",
    "140001bc0_FUN_140001bc0",
    "140001c00_FUN_140001c00",
    "140001c50_FUN_140001c50",
    "140001cb0_FUN_140001cb0",
    "140001d30_FUN_140001d30",
    "140001db0_FUN_140001db0",
    "140001dd0_FUN_140001dd0",
    "140001df0_FUN_140001df0",
    "140001e10_FUN_140001e10",
    "140001e50_FUN_140001e50",
    "140001ea0_FUN_140001ea0",
    "140001ec0_FUN_140001ec0",
    "140001ef0_FUN_140001ef0",
    "140001f50_FUN_140001f50",
    "140001fe0_FUN_140001fe0",
    "140002080_FUN_140002080",
    "1400020c0_FUN_1400020c0",
    "140002180_FUN_140002180",
    "1400021d0_FUN_1400021d0",
    "140002240_FUN_140002240",
    "1400022d0_FUN_1400022d0",
    "1400023d0_FUN_1400023d0",
    "140002420_FUN_140002420",
    "140002e60_FUN_140002e60",
    "140002e80_FUN_140002e80",
    "140003230_entry",
];
const FEATURES_PE_O2_MUST_MATCH: [&str; 55] = [
    "140001000_FUN_140001000",
    "140001030_FUN_140001030",
    "140001070_FUN_140001070",
    "1400010a0_FUN_1400010a0",
    "1400010d0_FUN_1400010d0",
    "140001120_FUN_140001120",
    "140001160_FUN_140001160",
    "140001180_FUN_140001180",
    "140001280_FUN_140001280",
    "140001290_FUN_140001290",
    "1400012b0_FUN_1400012b0",
    "1400012e0_FUN_1400012e0",
    "140001300_FUN_140001300",
    "1400013f0_FUN_1400013f0",
    "140001400_FUN_140001400",
    "140001410_FUN_140001410",
    "140001430_FUN_140001430",
    "140001450_FUN_140001450",
    "1400014f0_FUN_1400014f0",
    "140001530_FUN_140001530",
    "140001550_FUN_140001550",
    "140001570_FUN_140001570",
    "1400015a0_FUN_1400015a0",
    "140001610_FUN_140001610",
    "140001690_FUN_140001690",
    "1400016d0_FUN_1400016d0",
    "1400016f0_FUN_1400016f0",
    "140001710_FUN_140001710",
    "140001760_FUN_140001760",
    "140001790_FUN_140001790",
    "1400017c0_FUN_1400017c0",
    "140001800_FUN_140001800",
    "140001870_FUN_140001870",
    "1400018a0_FUN_1400018a0",
    "1400018d0_FUN_1400018d0",
    "1400018e0_FUN_1400018e0",
    "1400018f0_FUN_1400018f0",
    "140001910_FUN_140001910",
    "140001950_FUN_140001950",
    "1400019a0_FUN_1400019a0",
    "1400019b0_FUN_1400019b0",
    "1400019c0_FUN_1400019c0",
    "140001a10_FUN_140001a10",
    "140001a60_FUN_140001a60",
    "140001ac0_FUN_140001ac0",
    "140001af0_FUN_140001af0",
    "140001b60_FUN_140001b60",
    "140001b90_FUN_140001b90",
    "140001bd0_FUN_140001bd0",
    "140001c70_FUN_140001c70",
    "140001cd0_FUN_140001cd0",
    "140001d00_FUN_140001d00",
    "1400024d0_FUN_1400024d0",
    "1400024f0_FUN_1400024f0",
    "1400028a0_entry",
];

// ---- the MSVC builds (slice 14, tasks G8 and G9): measured since `LoadConfigDirectory.toDataType` is ported; the floors and MUST_MATCH lists are what G9 measured; see `docs/decompiler-shapes.md`, "G9" ----

#[test]
fn features_msvc_o0_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("features_msvc_o0_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("pe", "features-msvc-O0.exe", import_pe, 91, &dist);
    features_check(&cmp, FEATURES_MSVC_O0, FEATURES_MSVC_O0_MUST_MATCH, "features-msvc-O0.exe");
}

#[test]
fn features_msvc_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("features_msvc_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("pe", "features-msvc-O2.exe", import_pe, 87, &dist);
    features_check(&cmp, FEATURES_MSVC_O2, FEATURES_MSVC_O2_MUST_MATCH, "features-msvc-O2.exe");
}

#[test]
fn funcs_msvc_o0_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("funcs_msvc_o0_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("pe", "funcs-msvc-O0.exe", import_pe, 44, &dist);
    features_check(&cmp, FUNCS_MSVC_O0, FUNCS_MSVC_O0_MUST_MATCH, "funcs-msvc-O0.exe");
}

#[test]
fn funcs_msvc_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("funcs_msvc_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("pe", "funcs-msvc-O2.exe", import_pe, 43, &dist);
    features_check(&cmp, FUNCS_MSVC_O2, FUNCS_MSVC_O2_MUST_MATCH, "funcs-msvc-O2.exe");
}

/// `(total, exact, whitespace-insensitive)` floors of the MSVC builds (every non-thunk function of the golden), measured by G9 and raised by F2: the Function ID analyzer names and types the CRT library functions
/// (`snprintf`, `vsnprintf`, `_vfprintf_l`) as stock does, so every function of every build prints as stock's; see `docs/decompiler-shapes.md`, "F2".
const FEATURES_MSVC_O0: (usize, usize, usize) = (91, 91, 91);
const FEATURES_MSVC_O2: (usize, usize, usize) = (87, 87, 87);
const FUNCS_MSVC_O0: (usize, usize, usize) = (44, 44, 44);
const FUNCS_MSVC_O2: (usize, usize, usize) = (43, 43, 43);
const FEATURES_MSVC_O0_MUST_MATCH: &[&str] = &[
    "140001000_FUN_140001000",
    "140001030_FUN_140001030",
    "140001070_FUN_140001070",
    "1400010c0_FUN_1400010c0",
    "140001110_FUN_140001110",
    "140001200_FUN_140001200",
    "140001280_FUN_140001280",
    "1400012e0_FUN_1400012e0",
    "140001370_FUN_140001370",
    "1400013c0_FUN_1400013c0",
    "140001440_FUN_140001440",
    "1400014b0_FUN_1400014b0",
    "140001520_FUN_140001520",
    "1400015d0_FUN_1400015d0",
    "1400015f0_FUN_1400015f0",
    "140001620_FUN_140001620",
    "1400016b0_FUN_1400016b0",
    "1400016f0_FUN_1400016f0",
    "1400017f0_FUN_1400017f0",
    "140001870_FUN_140001870",
    "1400018c0_FUN_1400018c0",
    "140001940_FUN_140001940",
    "1400019f0_FUN_1400019f0",
    "140001b20_FUN_140001b20",
    "140001bc0_FUN_140001bc0",
    "140001ce0_FUN_140001ce0",
    "140001d20_FUN_140001d20",
    "140001d60_FUN_140001d60",
    "140001dd0_FUN_140001dd0",
    "140001e40_FUN_140001e40",
    "140001e80_FUN_140001e80",
    "140001ed0_FUN_140001ed0",
    "140001f40_FUN_140001f40",
    "140001f90_snprintf",
    "140002030_FUN_140002030",
    "140002070_FUN_140002070",
    "140002100_FUN_140002100",
    "140002170_FUN_140002170",
    "140002200_FUN_140002200",
    "1400022f0_FUN_1400022f0",
    "140002330_FUN_140002330",
    "1400023f0_FUN_1400023f0",
    "140002440_FUN_140002440",
    "1400024c0_FUN_1400024c0",
    "140002570_FUN_140002570",
    "140002670_FUN_140002670",
    "1400026d0_FUN_1400026d0",
    "140003200_FUN_140003200",
    "140003210__vfprintf_l",
    "140003260_FUN_140003260",
    "1400032c0_snprintf",
    "140003320_vsnprintf",
    "1400033a0_FUN_1400033a0",
    "1400033b0_FUN_1400033b0",
    "1400033d0_FUN_1400033d0",
    "1400035c0___security_check_cookie",
    "1400035e0_FUN_1400035e0",
    "1400036a0_FUN_1400036a0",
    "1400036b0_FUN_1400036b0",
    "1400036d0_FUN_1400036d0",
    "140003850_entry",
    "140003870_FUN_140003870",
    "1400038c0_FUN_1400038c0",
    "140003900_FUN_140003900",
    "1400039a0_FUN_1400039a0",
    "140003a40_FUN_140003a40",
    "140003a70_FUN_140003a70",
    "140003aa0_FUN_140003aa0",
    "140003ae0_FUN_140003ae0",
    "140003ba0_FUN_140003ba0",
    "140003bb0_FUN_140003bb0",
    "140003bc0_FUN_140003bc0",
    "140003bd0_FUN_140003bd0",
    "140003be0_FUN_140003be0",
    "140003bf0__guard_check_icall",
    "140003c00_FUN_140003c00",
    "140003c10_FUN_140003c10",
    "140003c30_FUN_140003c30",
    "140003c40_FUN_140003c40",
    "140003c50_FUN_140003c50",
    "140003c60_FUN_140003c60",
    "140003c80_FUN_140003c80",
    "140003ce0_FUN_140003ce0",
    "140003cf0_FUN_140003cf0",
    "140003d50_FUN_140003d50",
    "140003da0_FUN_140003da0",
    "140003df0_FUN_140003df0",
    "1400040a0_FUN_1400040a0",
    "140004180__guard_dispatch_icall",
    "1400041b0_FUN_1400041b0",
    "1400041d0_FUN_1400041d0",
];
const FEATURES_MSVC_O2_MUST_MATCH: &[&str] = &[
    "140001030_FUN_140001030",
    "140001040_FUN_140001040",
    "140001080_FUN_140001080",
    "1400010b0_FUN_1400010b0",
    "1400010f0_FUN_1400010f0",
    "140001190_FUN_140001190",
    "1400011d0_FUN_1400011d0",
    "140001290_FUN_140001290",
    "1400012f0_FUN_1400012f0",
    "140001310_FUN_140001310",
    "140001380_FUN_140001380",
    "140001410_FUN_140001410",
    "1400014b0_FUN_1400014b0",
    "1400014c0_FUN_1400014c0",
    "1400014e0_FUN_1400014e0",
    "140001510_FUN_140001510",
    "140001560_FUN_140001560",
    "140001590_snprintf",
    "1400015f0_FUN_1400015f0",
    "140001610_FUN_140001610",
    "140001670_FUN_140001670",
    "1400016b0_FUN_1400016b0",
    "1400016e0_FUN_1400016e0",
    "140001710_FUN_140001710",
    "140001e00_FUN_140001e00",
    "140001e60_FUN_140001e60",
    "140001ea0_FUN_140001ea0",
    "140001ec0_FUN_140001ec0",
    "140001ef0_FUN_140001ef0",
    "140001f90_FUN_140001f90",
    "140001fb0_FUN_140001fb0",
    "140002010_FUN_140002010",
    "140002020_FUN_140002020",
    "140002040_FUN_140002040",
    "140002090_FUN_140002090",
    "1400020c0_FUN_1400020c0",
    "1400020d0_FUN_1400020d0",
    "1400020e0_FUN_1400020e0",
    "140002150_FUN_140002150",
    "140002180_FUN_140002180",
    "1400021c0_FUN_1400021c0",
    "1400021f0_FUN_1400021f0",
    "140002220_FUN_140002220",
    "140002250_FUN_140002250",
    "1400022b0_FUN_1400022b0",
    "1400022e0_FUN_1400022e0",
    "140002330_FUN_140002330",
    "140002460_FUN_140002460",
    "140002490_FUN_140002490",
    "1400024a0_FUN_1400024a0",
    "1400024c0_FUN_1400024c0",
    "1400026b0___security_check_cookie",
    "1400026d0_FUN_1400026d0",
    "140002790_FUN_140002790",
    "1400027a0_FUN_1400027a0",
    "1400027c0_FUN_1400027c0",
    "140002940_entry",
    "140002960_FUN_140002960",
    "1400029b0_FUN_1400029b0",
    "1400029f0_FUN_1400029f0",
    "140002a90_FUN_140002a90",
    "140002b30_FUN_140002b30",
    "140002b60_FUN_140002b60",
    "140002b90_FUN_140002b90",
    "140002bd0_FUN_140002bd0",
    "140002c90_FUN_140002c90",
    "140002ca0_FUN_140002ca0",
    "140002cb0_FUN_140002cb0",
    "140002cc0_FUN_140002cc0",
    "140002cd0_FUN_140002cd0",
    "140002ce0__guard_check_icall",
    "140002cf0_FUN_140002cf0",
    "140002d00_FUN_140002d00",
    "140002d20_FUN_140002d20",
    "140002d30_FUN_140002d30",
    "140002d40_FUN_140002d40",
    "140002d50_FUN_140002d50",
    "140002d70_FUN_140002d70",
    "140002dd0_FUN_140002dd0",
    "140002de0_FUN_140002de0",
    "140002e40_FUN_140002e40",
    "140002e90_FUN_140002e90",
    "140002ee0_FUN_140002ee0",
    "140003190_FUN_140003190",
    "140003270__guard_dispatch_icall",
    "1400032a0_FUN_1400032a0",
    "1400032c0_FUN_1400032c0",
];
const FUNCS_MSVC_O0_MUST_MATCH: &[&str] = &[
    "140001000_FUN_140001000",
    "140001020_FUN_140001020",
    "140001080_FUN_140001080",
    "1400010a0_FUN_1400010a0",
    "140001130_FUN_140001130",
    "140001160_FUN_140001160",
    "140001200_FUN_140001200",
    "140001210__vfprintf_l",
    "140001260_FUN_140001260",
    "1400012c0_FUN_1400012c0",
    "140001380_FUN_140001380",
    "140001390_FUN_140001390",
    "1400013b0_FUN_1400013b0",
    "140001530_entry",
    "140001550_FUN_140001550",
    "1400015a0_FUN_1400015a0",
    "1400015e0_FUN_1400015e0",
    "140001680_FUN_140001680",
    "140001720_FUN_140001720",
    "140001750_FUN_140001750",
    "140001780_FUN_140001780",
    "1400017c0_FUN_1400017c0",
    "140001880_FUN_140001880",
    "140001890_FUN_140001890",
    "1400018a0_FUN_1400018a0",
    "1400018b0_FUN_1400018b0",
    "1400018c0_FUN_1400018c0",
    "1400018d0__guard_check_icall",
    "1400018e0_FUN_1400018e0",
    "1400018f0_FUN_1400018f0",
    "140001910_FUN_140001910",
    "140001920_FUN_140001920",
    "140001930_FUN_140001930",
    "140001940_FUN_140001940",
    "140001960_FUN_140001960",
    "1400019c0_FUN_1400019c0",
    "1400019d0_FUN_1400019d0",
    "140001a30_FUN_140001a30",
    "140001a80_FUN_140001a80",
    "140001ad0_FUN_140001ad0",
    "140001d80_FUN_140001d80",
    "140001e50__guard_dispatch_icall",
    "140001e80_FUN_140001e80",
    "140001ea0_FUN_140001ea0",
];
const FUNCS_MSVC_O2_MUST_MATCH: &[&str] = &[
    "140001000_FUN_140001000",
    "140001010_FUN_140001010",
    "140001020_FUN_140001020",
    "140001090_FUN_140001090",
    "1400010b0_FUN_1400010b0",
    "1400010e0_FUN_1400010e0",
    "1400010f0_FUN_1400010f0",
    "140001160_FUN_140001160",
    "1400011d0_FUN_1400011d0",
    "140001290_FUN_140001290",
    "1400012a0_FUN_1400012a0",
    "1400012c0_FUN_1400012c0",
    "140001440_entry",
    "140001460_FUN_140001460",
    "1400014b0_FUN_1400014b0",
    "1400014f0_FUN_1400014f0",
    "140001590_FUN_140001590",
    "140001630_FUN_140001630",
    "140001660_FUN_140001660",
    "140001690_FUN_140001690",
    "1400016d0_FUN_1400016d0",
    "140001790_FUN_140001790",
    "1400017a0_FUN_1400017a0",
    "1400017b0_FUN_1400017b0",
    "1400017c0_FUN_1400017c0",
    "1400017d0_FUN_1400017d0",
    "1400017e0__guard_check_icall",
    "1400017f0_FUN_1400017f0",
    "140001800_FUN_140001800",
    "140001820_FUN_140001820",
    "140001830_FUN_140001830",
    "140001840_FUN_140001840",
    "140001850_FUN_140001850",
    "140001870_FUN_140001870",
    "1400018d0_FUN_1400018d0",
    "1400018e0_FUN_1400018e0",
    "140001940_FUN_140001940",
    "140001990_FUN_140001990",
    "1400019e0_FUN_1400019e0",
    "140001c90_FUN_140001c90",
    "140001d60__guard_dispatch_icall",
    "140001d90_FUN_140001d90",
    "140001db0_FUN_140001db0",
];

// ---- the MSVC builds (slice 14, task G8): `features.c` and `funcs.c` built with `cl /Od|/O2 /MD`; see `docs/decompiler-shapes.md`, "G8" ----

/// The C goldens of the MSVC builds (every non-thunk function, `FUN_<address>` for the stripped user functions) exist with the counts measured by G8.
#[test]
fn msvc_c_goldens_have_the_measured_counts() {
    for (fixture, count) in [("features-msvc-O0.exe", 91), ("features-msvc-O2.exe", 87), ("funcs-msvc-O0.exe", 44), ("funcs-msvc-O2.exe", 43)] {
        let gold = golden_c(&fixtures().join("pe").join(format!("{fixture}.ghidra-c")));
        assert_eq!(gold.len(), count, "{fixture}");
    }
}

// ---- the MSVC C++ builds (slice 15, task X1): `classes.cpp` built with `cl /EHsc /GR /Od|/O2 /MD`; see `docs/decompiler-shapes.md`, "X1" ----

#[test]
fn classes_msvc_o0_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("classes_msvc_o0_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("pe", "classes-msvc-O0.exe", import_pe, 254, &dist);
    features_check(&cmp, CLASSES_MSVC_O0, CLASSES_MSVC_O0_MUST_MATCH, "classes-msvc-O0.exe");
}

#[test]
fn classes_msvc_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("classes_msvc_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("pe", "classes-msvc-O2.exe", import_pe, 92, &dist);
    features_check(&cmp, CLASSES_MSVC_O2, CLASSES_MSVC_O2_MUST_MATCH, "classes-msvc-O2.exe");
}

/// `(total, exact, whitespace-insensitive)` floors of the MSVC C++ builds (every non-thunk function of the golden), measured by X1. The RTTI analyzer and Function ID (slice 15, R1, F2) and
/// the signature types the decompiler was not given (slice 16, T1) made every function print as stock's; see `docs/decompiler-shapes.md`, "X1", "F2", "R1" and "T1".
const CLASSES_MSVC_O0: (usize, usize, usize) = (254, 254, 254);
const CLASSES_MSVC_O2: (usize, usize, usize) = (92, 92, 92);
const CLASSES_MSVC_O0_MUST_MATCH: &[&str] = &[
    "140001000_FUN_140001000",
    "140001010_FUN_140001010",
    "140001030_FUN_140001030",
    "140001040_FUN_140001040",
    "1400010a0_FUN_1400010a0",
    "1400010d0_FUN_1400010d0",
    "140001100_FUN_140001100",
    "1400011b0_FUN_1400011b0",
    "1400011e0_FUN_1400011e0",
    "1400012c0_FUN_1400012c0",
    "140001300_FUN_140001300",
    "140001470_FUN_140001470",
    "140001780_FUN_140001780",
    "1400018c0_FUN_1400018c0",
    "140001990_FUN_140001990",
    "140001a10_FUN_140001a10",
    "140001a30_FUN_140001a30",
    "140001a60_FUN_140001a60",
    "140001ab0_FUN_140001ab0",
    "140001b30_FUN_140001b30",
    "140001bf0_FUN_140001bf0",
    "140001cb0_FUN_140001cb0",
    "140001eb0__Compressed_pair____",
    "140001ee0_FUN_140001ee0",
    "140001f10_FUN_140001f10",
    "140001f50_FUN_140001f50",
    "140002000_FUN_140002000",
    "140002010_FUN_140002010",
    "140002050_FUN_140002050",
    "140002080_FUN_140002080",
    "1400020b0_FUN_1400020b0",
    "140002110_FUN_140002110",
    "140002190_FUN_140002190",
    "1400022a0_FUN_1400022a0",
    "140002430_FUN_140002430",
    "140002480__Construct_in_place__",
    "1400024d0_FUN_1400024d0",
    "1400024e0_FUN_1400024e0",
    "140002510__Deallocate__",
    "140002550_FUN_140002550",
    "140002560_FUN_140002560",
    "140002570_FUN_140002570",
    "1400025d0_FUN_1400025d0",
    "140002660_FUN_140002660",
    "1400026e0_FUN_1400026e0",
    "140002960_FUN_140002960",
    "140002990__Get_size_of_n_1_",
    "1400029b0_FUN_1400029b0",
    "140002a00_FUN_140002a00",
    "140002a10_FUN_140002a10",
    "140002ad0_FUN_140002ad0",
    "140002b30_FUN_140002b30",
    "140002c00_FUN_140002c00",
    "140002c20_FUN_140002c20",
    "140002dd0_FUN_140002dd0",
    "140002e00_FUN_140002e00",
    "140002e30_FUN_140002e30",
    "140002f00_FUN_140002f00",
    "140002fe0_FUN_140002fe0",
    "140003040_FUN_140003040",
    "140003090_FUN_140003090",
    "1400030d0_FUN_1400030d0",
    "1400030e0__Max_value_unsigned___int64_",
    "140003130__Min_value_unsigned___int64_",
    "140003180_FUN_140003180",
    "1400031f0_FUN_1400031f0",
    "140003260__String_val__",
    "1400032e0_FUN_1400032e0",
    "140003320_FUN_140003320",
    "1400033a0_FUN_1400033a0",
    "1400033f0_FUN_1400033f0",
    "140003440_FUN_140003440",
    "140003490_FUN_140003490",
    "1400034c0_FUN_1400034c0",
    "1400034f0_FUN_1400034f0",
    "140003520_FUN_140003520",
    "140003580_FUN_140003580",
    "1400035e0_FUN_1400035e0",
    "140003620_FUN_140003620",
    "140003670_FUN_140003670",
    "1400036a0_FUN_1400036a0",
    "140003720_FUN_140003720",
    "140003740_FUN_140003740",
    "140003760_bad_alloc",
    "1400037a0_FUN_1400037a0",
    "1400037e0_FUN_1400037e0",
    "140003820_bad_array_new_length",
    "140003860_exception",
    "1400038c0_exception",
    "140003910_FUN_140003910",
    "140003940_FUN_140003940",
    "140003960_FUN_140003960",
    "140003980_FUN_140003980",
    "1400039b0__basic_string__",
    "1400039e0_FUN_1400039e0",
    "140003a00_FUN_140003a00",
    "140003a20_FUN_140003a20",
    "140003a40_FUN_140003a40",
    "140003a60_FUN_140003a60",
    "140003a90_FUN_140003a90",
    "140003ac0_FUN_140003ac0",
    "140003ae0_FUN_140003ae0",
    "140003b40_FUN_140003b40",
    "140003ba0_FUN_140003ba0",
    "140003bc0_FUN_140003bc0",
    "140003be0_FUN_140003be0",
    "140003c10_FUN_140003c10",
    "140003c20_FUN_140003c20",
    "140003c70_FUN_140003c70",
    "140003ca0_FUN_140003ca0",
    "140003ce0_FUN_140003ce0",
    "140003d30_FUN_140003d30",
    "140003dc0_FUN_140003dc0",
    "140003de4_FUN_140003de4",
    "140003df0_FUN_140003df0",
    "140003e30_FUN_140003e30",
    "140003e70_FUN_140003e70",
    "140003eb0_FUN_140003eb0",
    "140003ef0_FUN_140003ef0",
    "140003f30_FUN_140003f30",
    "140003f70_FUN_140003f70",
    "140003fb0_FUN_140003fb0",
    "140003ff0_FUN_140003ff0",
    "140004030_FUN_140004030",
    "1400040c0_FUN_1400040c0",
    "1400040e0_FUN_1400040e0",
    "140004120__Calculate_growth",
    "1400041c0_FUN_1400041c0",
    "140004250_FUN_140004250",
    "140004350_FUN_140004350",
    "1400043e0_FUN_1400043e0",
    "140004420_FUN_140004420",
    "140004440_FUN_140004440",
    "140004470_Myptr",
    "1400044d0_FUN_1400044d0",
    "140004500_FUN_140004500",
    "1400046a0_FUN_1400046a0",
    "1400046d0_FUN_1400046d0",
    "1400047a0_FUN_1400047a0",
    "140004850_FUN_140004850",
    "140004870_FUN_140004870",
    "140004890_allocate",
    "1400048c0_FUN_1400048c0",
    "1400048f0_FUN_1400048f0",
    "140004930_FUN_140004930",
    "140004950_FUN_140004950",
    "140004970_FUN_140004970",
    "140004990_FUN_140004990",
    "1400049c0_FUN_1400049c0",
    "1400049f0_FUN_1400049f0",
    "140004a10_FUN_140004a10",
    "140004a40_FUN_140004a40",
    "140004a50_FUN_140004a50",
    "140004a90_FUN_140004a90",
    "140004ac0_FUN_140004ac0",
    "140004af0_FUN_140004af0",
    "140004b30_FUN_140004b30",
    "140004b40_FUN_140004b40",
    "140004b50_FUN_140004b50",
    "140004b60_FUN_140004b60",
    "140004b70_FUN_140004b70",
    "140004b90_FUN_140004b90",
    "140004ba0_FUN_140004ba0",
    "140004bb0_FUN_140004bb0",
    "140004bc0_max_size",
    "140004c30_FUN_140004c30",
    "140004c80_FUN_140004c80",
    "140004cc0_FUN_140004cc0",
    "140004cd0_FUN_140004cd0",
    "140004d10_FUN_140004d10",
    "140004d40_FUN_140004d40",
    "140004d50_FUN_140004d50",
    "140004d70_FUN_140004d70",
    "140004dd0_FUN_140004dd0",
    "140004e20_FUN_140004e20",
    "140004e70_FUN_140004e70",
    "140004ea0_FUN_140004ea0",
    "140004eb0_FUN_140004eb0",
    "140004ec0_FUN_140004ec0",
    "140004ed0_FUN_140004ed0",
    "140004f00_FUN_140004f00",
    "140004f60_FUN_140004f60",
    "140004fc0_FUN_140004fc0",
    "140004fd0_FUN_140004fd0",
    "140005010_FUN_140005010",
    "140005060_FUN_140005060",
    "1400050a0_FUN_1400050a0",
    "1400050b0__vfprintf_l",
    "140005100_FUN_140005100",
    "140005160_FUN_140005160",
    "1400051d0_FUN_1400051d0",
    "1400051e0_FUN_1400051e0",
    "140005200_FUN_140005200",
    "1400053e0_FUN_1400053e0",
    "140005460___security_check_cookie",
    "140005480_FUN_140005480",
    "1400054b0_FUN_1400054b0",
    "1400054c0_FUN_1400054c0",
    "140005580_FUN_140005580",
    "140005590_FUN_140005590",
    "1400055b0_FUN_1400055b0",
    "140005730_entry",
    "140005750_FUN_140005750",
    "140005780_FUN_140005780",
    "1400057a0_FUN_1400057a0",
    "1400057d0_FUN_1400057d0",
    "140005820_FUN_140005820",
    "140005860_FUN_140005860",
    "140005900_FUN_140005900",
    "1400059a0_FUN_1400059a0",
    "1400059d0_FUN_1400059d0",
    "140005a00_FUN_140005a00",
    "140005a40_FUN_140005a40",
    "140005b00_FUN_140005b00",
    "140005b10_FUN_140005b10",
    "140005b20_FUN_140005b20",
    "140005b30_FUN_140005b30",
    "140005b40__guard_check_icall",
    "140005b50_FUN_140005b50",
    "140005b60_FUN_140005b60",
    "140005b80_FUN_140005b80",
    "140005b90_FUN_140005b90",
    "140005ba0_FUN_140005ba0",
    "140005bb0_FUN_140005bb0",
    "140005bd0_FUN_140005bd0",
    "140005c30_FUN_140005c30",
    "140005c40_FUN_140005c40",
    "140005ca0_FUN_140005ca0",
    "140005cf0_FUN_140005cf0",
    "140005d40_FUN_140005d40",
    "140005ff0_FUN_140005ff0",
    "140006100__guard_dispatch_icall",
    "140006130_FUN_140006130",
    "14000617a_FUN_14000617a",
    "1400061af_FUN_1400061af",
    "1400061cc_FUN_1400061cc",
    "1400061e9_FUN_1400061e9",
    "140006206_FUN_140006206",
    "140006223_FUN_140006223",
    "14000623b_FUN_14000623b",
    "140006253_FUN_140006253",
    "140006281_FUN_140006281",
    "140006299_FUN_140006299",
    "1400062b1_FUN_1400062b1",
    "1400062c9_FUN_1400062c9",
    "1400062e1_FUN_1400062e1",
    "140006300_FUN_140006300",
    "140006320_FUN_140006320",
    "140006340_FUN_140006340",
    "140006360_FUN_140006360",
    "140006380_FUN_140006380",
    "1400063a0_FUN_1400063a0",
    "1400063c0_FUN_1400063c0",
    "1400063e0_FUN_1400063e0",
];
const CLASSES_MSVC_O2_MUST_MATCH: &[&str] = &[
    "140001000_FUN_140001000",
    "140001130_FUN_140001130",
    "140001320_FUN_140001320",
    "140001430_FUN_140001430",
    "1400014a0_FUN_1400014a0",
    "140001544_FUN_140001544",
    "140001700_FUN_140001700",
    "140001720_FUN_140001720",
    "140001740_FUN_140001740",
    "140001760_FUN_140001760",
    "140001770_FUN_140001770",
    "140001790_FUN_140001790",
    "1400017a0_FUN_1400017a0",
    "140001920_FUN_140001920",
    "140001990_FUN_140001990",
    "1400019f0_FUN_1400019f0",
    "140001c70_FUN_140001c70",
    "140001c90_FUN_140001c90",
    "140001cb0_FUN_140001cb0",
    "140001cc0_FUN_140001cc0",
    "140002020_FUN_140002020",
    "1400021c0_FUN_1400021c0",
    "140002440_FUN_140002440",
    "1400028a0_FUN_1400028a0",
    "140002900_FUN_140002900",
    "140002970_FUN_140002970",
    "140002980_FUN_140002980",
    "140002b60_FUN_140002b60",
    "140002be0___security_check_cookie",
    "140002c30_FUN_140002c30",
    "140002c40_FUN_140002c40",
    "140002ef0_FUN_140002ef0",
    "140002fb0_FUN_140002fb0",
    "140002fc0_FUN_140002fc0",
    "140002fe0_FUN_140002fe0",
    "140003160_entry",
    "1400031b0_FUN_1400031b0",
    "1400031e0_FUN_1400031e0",
    "140003230_FUN_140003230",
    "140003270_FUN_140003270",
    "140003310_FUN_140003310",
    "1400033b0_FUN_1400033b0",
    "1400033e0_FUN_1400033e0",
    "140003410_FUN_140003410",
    "140003450_FUN_140003450",
    "140003510_FUN_140003510",
    "140003520_FUN_140003520",
    "140003530_FUN_140003530",
    "140003540_FUN_140003540",
    "140003550__guard_check_icall",
    "140003560_FUN_140003560",
    "140003570_FUN_140003570",
    "140003590_FUN_140003590",
    "1400035a0_FUN_1400035a0",
    "1400035b0_FUN_1400035b0",
    "1400035c0_FUN_1400035c0",
    "1400035e0_FUN_1400035e0",
    "140003640_FUN_140003640",
    "140003650_FUN_140003650",
    "1400036b0_FUN_1400036b0",
    "140003700_FUN_140003700",
    "140003750_FUN_140003750",
    "140003860__guard_dispatch_icall",
    "140003890_FUN_140003890",
    "1400038d0_FUN_1400038d0",
    "140003900_FUN_140003900",
    "140003940_FUN_140003940",
    "1400039b0_FUN_1400039b0",
    "1400039d0_FUN_1400039d0",
];

/// The C goldens of the MSVC C++ builds (every non-thunk function) exist with the counts measured by X1.
#[test]
fn classes_msvc_c_goldens_have_the_measured_counts() {
    for (fixture, count) in [("classes-msvc-O0.exe", 254), ("classes-msvc-O2.exe", 92)] {
        let gold = golden_c(&fixtures().join("pe").join(format!("{fixture}.ghidra-c")));
        assert_eq!(gold.len(), count, "{fixture}");
    }
}

// ---- G1 (slice 16): the MinGW PE residue was the stock goldens' own run-to-run variation (gone with the Linux goldens) ----

/// The functions of the six MinGW PE builds (`funcs`, `shapes`, `features`, `-O0` and `-O2`) whose C may differ from the
/// golden. The goldens first came from Windows runs, where stock Ghidra 12.2 printed a set of 17 or 18 functions per build
/// differently from one run to the next: a function reading both `XMM0` and `RCX` (one slot of the Windows x64 convention,
/// two entries of one exclusion group) keeps the entry that `ParamTrial::operator<` sorts first, and that operator compares
/// the `ParamEntry` *pointers* (the heap addresses of the model's entry list), with the MSVC STL's `std::sort` tie order on
/// top (G1 of `docs/decompiler-shapes.md`). The goldens were regenerated with stock Ghidra 12.2 on Linux (slice 24 round 5,
/// two runs of every fixture agreed for the PE ones), and ours matches all of them exactly, so the set is empty and any
/// difference is a regression. The labels would be `entry_name`, as in [`Comparison::different`].
const P1_FUNCS_PE_O0: [&str; 0] = [];
const P1_FUNCS_PE_O2: [&str; 0] = [];
const P1_SHAPES_PE_O0: [&str; 0] = [];
const P1_SHAPES_PE_O2: [&str; 0] = [];
const P1_FEATURES_PE_O0: [&str; 0] = [];
const P1_FEATURES_PE_O2: [&str; 0] = [];


/// Every function of `cmp` that differs from the golden must be one of the functions stock itself varies on.
fn assert_differences_are_stock_variation(cmp: &Comparison, p1: &[&str], fixture: &str) {
    let unexplained: Vec<&String> = cmp.different.iter().filter(|label| !p1.contains(&label.as_str())).collect();
    assert!(unexplained.is_empty(), "{fixture}: differences that are not stock's run-to-run variation: {unexplained:?}");
}
// ---- the 32-bit MSVC builds (slice 16, task W1): the x86 `cl` builds of `features.c`, `funcs.c` and `classes.cpp`; see `docs/decompiler-shapes.md`, "W1" ----

#[test]
fn features_msvc32_o0_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("features_msvc32_o0_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("pe", "features-msvc32-O0.exe", import_pe, 96, &dist);
    features_check(&cmp, FEATURES_MSVC32_O0, FEATURES_MSVC32_O0_MUST_MATCH, "features-msvc32-O0.exe");
}

#[test]
fn features_msvc32_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("features_msvc32_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("pe", "features-msvc32-O2.exe", import_pe, 87, &dist);
    features_check(&cmp, FEATURES_MSVC32_O2, FEATURES_MSVC32_O2_MUST_MATCH, "features-msvc32-O2.exe");
}

#[test]
fn funcs_msvc32_o0_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("funcs_msvc32_o0_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("pe", "funcs-msvc32-O0.exe", import_pe, 41, &dist);
    features_check(&cmp, FUNCS_MSVC32_O0, FUNCS_MSVC32_O0_MUST_MATCH, "funcs-msvc32-O0.exe");
}

#[test]
fn funcs_msvc32_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("funcs_msvc32_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("pe", "funcs-msvc32-O2.exe", import_pe, 39, &dist);
    features_check(&cmp, FUNCS_MSVC32_O2, FUNCS_MSVC32_O2_MUST_MATCH, "funcs-msvc32-O2.exe");
}

#[test]
fn classes_msvc32_o0_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("classes_msvc32_o0_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("pe", "classes-msvc32-O0.exe", import_pe, 257, &dist);
    features_check(&cmp, CLASSES_MSVC32_O0, CLASSES_MSVC32_O0_MUST_MATCH, "classes-msvc32-O0.exe");
}

#[test]
fn classes_msvc32_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("classes_msvc32_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("pe", "classes-msvc32-O2.exe", import_pe, 100, &dist);
    features_check(&cmp, CLASSES_MSVC32_O2, CLASSES_MSVC32_O2_MUST_MATCH, "classes-msvc32-O2.exe");
}

/// The C goldens of the 32-bit MSVC builds (every non-thunk function, `FUN_<address>` for the stripped user functions) exist with the counts measured by W1.
#[test]
fn msvc32_c_goldens_have_the_measured_counts() {
    for (fixture, count) in [
        ("features-msvc32-O0.exe", 96),
        ("features-msvc32-O2.exe", 87),
        ("funcs-msvc32-O0.exe", 41),
        ("funcs-msvc32-O2.exe", 39),
        ("classes-msvc32-O0.exe", 257),
        ("classes-msvc32-O2.exe", 100),
    ] {
        let gold = golden_c(&fixtures().join("pe").join(format!("{fixture}.ghidra-c")));
        assert_eq!(gold.len(), count, "{fixture}");
    }
}

/// `(total, exact, whitespace-insensitive)` floors of the 32-bit MSVC builds, measured by W1.
const FEATURES_MSVC32_O0: (usize, usize, usize) = (96, 96, 96);
const FEATURES_MSVC32_O2: (usize, usize, usize) = (87, 87, 87);
const FUNCS_MSVC32_O0: (usize, usize, usize) = (41, 41, 41);
const FUNCS_MSVC32_O2: (usize, usize, usize) = (39, 39, 39);
const CLASSES_MSVC32_O0: (usize, usize, usize) = (257, 257, 257);
const CLASSES_MSVC32_O2: (usize, usize, usize) = (100, 100, 100);
const FEATURES_MSVC32_O0_MUST_MATCH: &[&str] = &[
    "401000_FUN_00401000",
    "401030_FUN_00401030",
    "401060_FUN_00401060",
    "401090_FUN_00401090",
    "4010d0_FUN_004010d0",
    "401170_FUN_00401170",
    "4011f0_FUN_004011f0",
    "401240_FUN_00401240",
    "4012a0_FUN_004012a0",
    "4012d0_FUN_004012d0",
    "401320_FUN_00401320",
    "401370_FUN_00401370",
    "4013b0_FUN_004013b0",
    "401430_FUN_00401430",
    "401440_FUN_00401440",
    "401460_FUN_00401460",
    "4014c0_FUN_004014c0",
    "4014f0_FUN_004014f0",
    "4015a0_FUN_004015a0",
    "401600_FUN_00401600",
    "401640_FUN_00401640",
    "4016a0_FUN_004016a0",
    "401720_FUN_00401720",
    "4017f0_FUN_004017f0",
    "401880_FUN_00401880",
    "401950_FUN_00401950",
    "401980_FUN_00401980",
    "4019b0_FUN_004019b0",
    "401a00_FUN_00401a00",
    "401a40_FUN_00401a40",
    "401a70_FUN_00401a70",
    "401ab0_FUN_00401ab0",
    "401b00_FUN_00401b00",
    "401b30_FUN_00401b30",
    "401b70_FUN_00401b70",
    "401b80_FUN_00401b80",
    "401b90_FUN_00401b90",
    "401bb0_FUN_00401bb0",
    "401bd0_FUN_00401bd0",
    "401c30_FUN_00401c30",
    "401c50_FUN_00401c50",
    "401c70_FUN_00401c70",
    "401cd0_FUN_00401cd0",
    "401d30_FUN_00401d30",
    "401de0_FUN_00401de0",
    "401e10_FUN_00401e10",
    "401ea0_FUN_00401ea0",
    "401ed0_FUN_00401ed0",
    "401f30_FUN_00401f30",
    "401fa0_FUN_00401fa0",
    "402070_FUN_00402070",
    "4020b0_FUN_004020b0",
    "402c30_FUN_00402c30",
    "402c40_FUN_00402c40",
    "402c70_FUN_00402c70",
    "402cb0_FUN_00402cb0",
    "402cf0_FUN_00402cf0",
    "402d40___security_check_cookie",
    "402d50_FUN_00402d50",
    "402dc0_FUN_00402dc0",
    "402e08_dtol3_getbits",
    "402e70_FUN_00402e70",
    "402ec0_FUN_00402ec0",
    "402f10_FUN_00402f10",
    "403040_FUN_00403040",
    "403230_entry",
    "403240_FUN_00403240",
    "403250_FUN_00403250",
    "403580_FUN_00403580",
    "4035d0_FUN_004035d0",
    "403610_FUN_00403610",
    "403650_FUN_00403650",
    "403700_FUN_00403700",
    "4037e0____scrt_release_startup_lock",
    "403800_FUN_00403800",
    "403830_FUN_00403830",
    "403880_FUN_00403880",
    "403930_FUN_00403930",
    "403940_FUN_00403940",
    "403950_FUN_00403950",
    "403960_FUN_00403960",
    "403970_FUN_00403970",
    "403980_FUN_00403980",
    "4039b0_guard_check_icall",
    "4039c0_FUN_004039c0",
    "4039d0_FUN_004039d0",
    "4039f0_FUN_004039f0",
    "403a00_FUN_00403a00",
    "403a10_FUN_00403a10",
    "403a20_FUN_00403a20",
    "403a40_FUN_00403a40",
    "403aa0_FUN_00403aa0",
    "403b00_FUN_00403b00",
    "403b60___except_handler4",
    "403b90____scrt_is_ucrt_dll_in_use",
    "403c60_FUN_00403c60",
];
const FEATURES_MSVC32_O2_MUST_MATCH: &[&str] = &[
    "401040_FUN_00401040",
    "401050_FUN_00401050",
    "401090_FUN_00401090",
    "4010c0_FUN_004010c0",
    "401100_FUN_00401100",
    "401170_FUN_00401170",
    "4011d0_FUN_004011d0",
    "401280_FUN_00401280",
    "4012e0_FUN_004012e0",
    "401300_FUN_00401300",
    "401360_FUN_00401360",
    "4013d0_FUN_004013d0",
    "401480_FUN_00401480",
    "4014a0_FUN_004014a0",
    "4014d0_FUN_004014d0",
    "401500_FUN_00401500",
    "401540_FUN_00401540",
    "401580_FUN_00401580",
    "4015c0_FUN_004015c0",
    "4015f0_FUN_004015f0",
    "401640_FUN_00401640",
    "401680_FUN_00401680",
    "4016c0_FUN_004016c0",
    "4016f0_FUN_004016f0",
    "401f80_FUN_00401f80",
    "401fe0_FUN_00401fe0",
    "402050_FUN_00402050",
    "402080_FUN_00402080",
    "4020c0_FUN_004020c0",
    "402160_FUN_00402160",
    "402190_FUN_00402190",
    "4021c0_FUN_004021c0",
    "4021e0_FUN_004021e0",
    "402200_FUN_00402200",
    "402250_FUN_00402250",
    "402290_FUN_00402290",
    "4022a0_FUN_004022a0",
    "4022c0_FUN_004022c0",
    "402330_FUN_00402330",
    "402350_FUN_00402350",
    "402390_FUN_00402390",
    "4023d0_FUN_004023d0",
    "402400_FUN_00402400",
    "402440_FUN_00402440",
    "4024b0_FUN_004024b0",
    "4024f0_FUN_004024f0",
    "402560_FUN_00402560",
    "402680_FUN_00402680",
    "4026b0___security_check_cookie",
    "4026c0_FUN_004026c0",
    "402730_FUN_00402730",
    "402778_dtol3_getbits",
    "4027e0_FUN_004027e0",
    "402830_FUN_00402830",
    "402880_FUN_00402880",
    "4029b0_FUN_004029b0",
    "402ba0_entry",
    "402bb0_FUN_00402bb0",
    "402bc0_FUN_00402bc0",
    "402ef0_FUN_00402ef0",
    "402f40_FUN_00402f40",
    "402f80_FUN_00402f80",
    "402fc0_FUN_00402fc0",
    "403070_FUN_00403070",
    "403150____scrt_release_startup_lock",
    "403170_FUN_00403170",
    "4031a0_FUN_004031a0",
    "4031f0_FUN_004031f0",
    "4032a0_FUN_004032a0",
    "4032b0_FUN_004032b0",
    "4032c0_FUN_004032c0",
    "4032d0_FUN_004032d0",
    "4032e0_FUN_004032e0",
    "4032f0_FUN_004032f0",
    "403320_guard_check_icall",
    "403330_FUN_00403330",
    "403340_FUN_00403340",
    "403360_FUN_00403360",
    "403370_FUN_00403370",
    "403380_FUN_00403380",
    "403390_FUN_00403390",
    "4033b0_FUN_004033b0",
    "403410_FUN_00403410",
    "403470_FUN_00403470",
    "4034d0___except_handler4",
    "403500____scrt_is_ucrt_dll_in_use",
    "4035d0_FUN_004035d0",
];
const FUNCS_MSVC32_O0_MUST_MATCH: &[&str] = &[
    "401000_FUN_00401000",
    "401010_FUN_00401010",
    "401040_FUN_00401040",
    "401050_FUN_00401050",
    "401060_FUN_00401060",
    "4010d0_FUN_004010d0",
    "401100_FUN_00401100",
    "401180_FUN_00401180",
    "401190_FUN_00401190",
    "4011c0_FUN_004011c0",
    "4012e0_FUN_004012e0",
    "4014d0_entry",
    "4014e0_FUN_004014e0",
    "401530_FUN_00401530",
    "401570_FUN_00401570",
    "4015b0_FUN_004015b0",
    "401660_FUN_00401660",
    "401740____scrt_release_startup_lock",
    "401760_FUN_00401760",
    "401790_FUN_00401790",
    "4017e0_FUN_004017e0",
    "401890_FUN_00401890",
    "4018a0_FUN_004018a0",
    "4018b0_FUN_004018b0",
    "4018c0_FUN_004018c0",
    "4018d0_FUN_004018d0",
    "4018e0_FUN_004018e0",
    "401910_guard_check_icall",
    "401920_FUN_00401920",
    "401930_FUN_00401930",
    "401950_FUN_00401950",
    "401960_FUN_00401960",
    "401970_FUN_00401970",
    "401980_FUN_00401980",
    "4019a0_FUN_004019a0",
    "401a00_FUN_00401a00",
    "401a60_FUN_00401a60",
    "401ac0___except_handler4",
    "401af0_FUN_00401af0",
    "401e20____scrt_is_ucrt_dll_in_use",
    "401ef0_FUN_00401ef0",
];
const FUNCS_MSVC32_O2_MUST_MATCH: &[&str] = &[
    "401000_FUN_00401000",
    "401010_FUN_00401010",
    "401020_FUN_00401020",
    "401080_FUN_00401080",
    "4010a0_FUN_004010a0",
    "4010d0_FUN_004010d0",
    "4010e0_FUN_004010e0",
    "401140_FUN_00401140",
    "401260_FUN_00401260",
    "401450_entry",
    "401460_FUN_00401460",
    "4014b0_FUN_004014b0",
    "4014f0_FUN_004014f0",
    "401530_FUN_00401530",
    "4015e0_FUN_004015e0",
    "4016c0____scrt_release_startup_lock",
    "4016e0_FUN_004016e0",
    "401710_FUN_00401710",
    "401760_FUN_00401760",
    "401810_FUN_00401810",
    "401820_FUN_00401820",
    "401830_FUN_00401830",
    "401840_FUN_00401840",
    "401850_FUN_00401850",
    "401860_FUN_00401860",
    "401890_guard_check_icall",
    "4018a0_FUN_004018a0",
    "4018b0_FUN_004018b0",
    "4018d0_FUN_004018d0",
    "4018e0_FUN_004018e0",
    "4018f0_FUN_004018f0",
    "401900_FUN_00401900",
    "401920_FUN_00401920",
    "401980_FUN_00401980",
    "4019e0_FUN_004019e0",
    "401a40___except_handler4",
    "401a70_FUN_00401a70",
    "401da0____scrt_is_ucrt_dll_in_use",
    "401e70_FUN_00401e70",
];
const CLASSES_MSVC32_O0_MUST_MATCH: &[&str] = &[
    "401000_FUN_00401000",
    "401010_FUN_00401010",
    "401020_FUN_00401020",
    "401030_FUN_00401030",
    "401070_FUN_00401070",
    "4010b7_Catch_004010b7",
    "4010fa_FUN_004010fa",
    "401120_FUN_00401120",
    "401167_Catch_00401167",
    "401196_FUN_00401196",
    "4011b0_FUN_004011b0",
    "401240_FUN_00401240",
    "401270_FUN_00401270",
    "401320_FUN_00401320",
    "401350_FUN_00401350",
    "401470_FUN_00401470",
    "4016c0_FUN_004016c0",
    "4017e0_FUN_004017e0",
    "401870_FUN_00401870",
    "4018d0_FUN_004018d0",
    "4018f0_FUN_004018f0",
    "401910_FUN_00401910",
    "401950_FUN_00401950",
    "4019db_Catch_004019db",
    "4019ef_FUN_004019ef",
    "401a20_FUN_00401a20",
    "401ae0_FUN_00401ae0",
    "401bb0_FUN_00401bb0",
    "401d30__Compressed_pair____",
    "401d60__Compressed_pair____",
    "401d90_FID_conflict__Compressed_pair_std__allocator_char__std___String_val_std___Simple_types_char____1__std__allocator_char___",
    "401dc0_FUN_00401dc0",
    "401e80_FUN_00401e80",
    "401e90_FUN_00401e90",
    "401ed0_FUN_00401ed0",
    "401ef0_FUN_00401ef0",
    "401f10_FUN_00401f10",
    "401f50_FUN_00401f50",
    "401fb0_FUN_00401fb0",
    "402050_FUN_00402050",
    "402190__Construct_in_place__",
    "4021d0_FUN_004021d0",
    "4021e0_FUN_004021e0",
    "402200__Deallocate__",
    "402260_FUN_00402260",
    "4022b0_FUN_004022b0",
    "402320_FUN_00402320",
    "402380_FUN_00402380",
    "402550_FUN_00402550",
    "402570__Get_size_of_n_1_",
    "402580__Get_size_of_n_8_",
    "4025b0_FUN_004025b0",
    "4025c0_FUN_004025c0",
    "402650_FUN_00402650",
    "402690_FUN_00402690",
    "402740_FUN_00402740",
    "402760_FUN_00402760",
    "402880_FUN_00402880",
    "4028a0_FUN_004028a0",
    "4028c0_FUN_004028c0",
    "402960_FUN_00402960",
    "402a40_FUN_00402a40",
    "402a90_FUN_00402a90",
    "402ad0_construct__",
    "402b00_FUN_00402b00",
    "402b10__Max_value_unsigned_int_",
    "402b40__Max_value_unsigned_int_",
    "402b70_FUN_00402b70",
    "402bc0_FUN_00402bc0",
    "402c10__String_val__",
    "402c40_FUN_00402c40",
    "402c70_FUN_00402c70",
    "402ca0_allocator__",
    "402cb0_FUN_00402cb0",
    "402d10_FUN_00402d10",
    "402d90_FUN_00402d90",
    "402dd0_scheduler_resource_allocation_error",
    "402e00_FUN_00402e00",
    "402e30_FUN_00402e30",
    "402e60_FUN_00402e60",
    "402e90_FUN_00402e90",
    "402f00_CancellationTokenRegistration_TaskProc",
    "402f40_FUN_00402f40",
    "402f70_FUN_00402f70",
    "402fb0_FUN_00402fb0",
    "403040_FUN_00403040",
    "403060_FUN_00403060",
    "403070_bad_alloc",
    "4030a0_FUN_004030a0",
    "4030d0_FID_conflict_evaluation_error",
    "403100_bad_array_new_length",
    "403130_exception",
    "403170_exception",
    "4031a0_FUN_004031a0",
    "4031d0_FUN_004031d0",
    "4031f0_FUN_004031f0",
    "403210_FUN_00403210",
    "403240_FUN_00403240",
    "403260_FUN_00403260",
    "403280_FUN_00403280",
    "4032a0_FUN_004032a0",
    "4032c0_FUN_004032c0",
    "4032e0__CTraceSnapshot",
    "403300_FUN_00403300",
    "403330_FUN_00403330",
    "403350_FUN_00403350",
    "403390_FUN_00403390",
    "4033a0_FUN_004033a0",
    "4033f0_FUN_004033f0",
    "403410_FUN_00403410",
    "403430__exception",
    "403460_FUN_00403460",
    "403470_FUN_00403470",
    "4034b0_FUN_004034b0",
    "4034d0_FUN_004034d0",
    "403500_FUN_00403500",
    "403530_FUN_00403530",
    "403580_FUN_00403580",
    "403599_FUN_00403599",
    "4035b0_FID_conflict__scalar_deleting_destructor_",
    "4035e0_FID_conflict__scalar_deleting_destructor_",
    "403610_FID_conflict__scalar_deleting_destructor_",
    "403640_FID_conflict__scalar_deleting_destructor_",
    "403670_FUN_00403670",
    "4036a0_FID_conflict__scalar_deleting_destructor_",
    "4036d0_FUN_004036d0",
    "403700_FID_conflict__scalar_deleting_destructor_",
    "403730_FID_conflict__scalar_deleting_destructor_",
    "403760_FUN_00403760",
    "403790_FUN_00403790",
    "4037f0_FUN_004037f0",
    "403800_FUN_00403800",
    "403820_FUN_00403820",
    "403850__Calculate_growth",
    "4038b0_FUN_004038b0",
    "403910_FUN_00403910",
    "4039c0_FUN_004039c0",
    "403a30_FUN_00403a30",
    "403a50_FUN_00403a50",
    "403a70_FUN_00403a70",
    "403aa0_Myptr",
    "403ae0_FUN_00403ae0",
    "403af0_FUN_00403af0",
    "403b10_DoDataExchange",
    "403b30_FUN_00403b30",
    "403b50_FUN_00403b50",
    "403c90_FUN_00403c90",
    "403cc0_FUN_00403cc0",
    "403d60_FUN_00403d60",
    "403df0_FUN_00403df0",
    "403e00_FUN_00403e00",
    "403e10_allocate",
    "403e40_allocate",
    "403e70_FUN_00403e70",
    "403ea0_FUN_00403ea0",
    "403ec0_FUN_00403ec0",
    "403ee0_FUN_00403ee0",
    "403ef0_FUN_00403ef0",
    "403f20_FUN_00403f20",
    "403f40_FUN_00403f40",
    "403f60_FUN_00403f60",
    "403f90_FUN_00403f90",
    "403fa0__Unchecked_idl0__",
    "403fc0_FUN_00403fc0",
    "403fe0_FUN_00403fe0",
    "404000_FUN_00404000",
    "404030_FUN_00404030",
    "404040_FUN_00404040",
    "404050_FUN_00404050",
    "404060_FUN_00404060",
    "404070_FUN_00404070",
    "404090_FUN_00404090",
    "4040a0_max_size",
    "4040b0_FUN_004040b0",
    "4040c0_max_size",
    "404120_FUN_00404120",
    "404160__Unchecked_idl0__",
    "404180_FUN_00404180",
    "4041a0_FUN_004041a0",
    "4041d0_FUN_004041d0",
    "4041f0_FUN_004041f0",
    "404210_FUN_00404210",
    "404230_FUN_00404230",
    "404280_FUN_00404280",
    "4042d0_FUN_004042d0",
    "404320_FUN_00404320",
    "404350_FUN_00404350",
    "404370_FUN_00404370",
    "404390_FUN_00404390",
    "4043c0_FUN_004043c0",
    "404410_FUN_00404410",
    "404470_FUN_00404470",
    "404490_FUN_00404490",
    "4044c0_FUN_004044c0",
    "4044f0_what",
    "404520_FUN_00404520",
    "404530_FUN_00404530",
    "404560_FUN_00404560",
    "4045b0_FUN_004045b0",
    "404600_FUN_00404600",
    "404610_FUN_00404610",
    "404630___security_check_cookie",
    "404640___allshl",
    "404660___allshr",
    "404690__scalar_deleting_destructor_",
    "4046c0_FUN_004046c0",
    "4047b0_FUN_004047b0",
    "4049a0_entry",
    "4049b0_FUN_004049b0",
    "4049d0_FUN_004049d0",
    "4049f0_FUN_004049f0",
    "404a20_FUN_00404a20",
    "404a30_FUN_00404a30",
    "404a80_FUN_00404a80",
    "404ac0_FUN_00404ac0",
    "404b00_FUN_00404b00",
    "404bb0_FUN_00404bb0",
    "404c90____scrt_release_startup_lock",
    "404cb0_FUN_00404cb0",
    "404ce0_FUN_00404ce0",
    "404d30_FUN_00404d30",
    "404de0_FUN_00404de0",
    "404df0_FUN_00404df0",
    "404e00_FUN_00404e00",
    "404e10_FUN_00404e10",
    "404e20_FUN_00404e20",
    "404e50_guard_check_icall",
    "404e60_FUN_00404e60",
    "404e70_FUN_00404e70",
    "404e90_FUN_00404e90",
    "404ea0_FUN_00404ea0",
    "404eb0_FUN_00404eb0",
    "404ec0_FUN_00404ec0",
    "404ee0_FUN_00404ee0",
    "404f40_FUN_00404f40",
    "404fa0_FUN_00404fa0",
    "405000___except_handler4",
    "405030_FUN_00405030",
    "405360____scrt_is_ucrt_dll_in_use",
    "405470_FUN_00405470",
    "40553a_Unwind_0040553a",
    "40556b_Unwind_0040556b",
    "40557a_Unwind_0040557a",
    "405589_Unwind_00405589",
    "4055c4_Unwind_004055c4",
    "4055cc_Unwind_004055cc",
    "405613_Unwind_00405613",
    "40561b_Unwind_0040561b",
    "40564f_Unwind_0040564f",
    "405679_Unwind_00405679",
    "405681_Unwind_00405681",
    "4056c0_Unwind_004056c0",
    "405710_Unwind_00405710",
    "405740_Unwind_00405740",
    "405770_Unwind_00405770",
    "4057a0_Unwind_004057a0",
    "4057d0_Unwind_004057d0",
];
const CLASSES_MSVC32_O2_MUST_MATCH: &[&str] = &[
    "401000_FUN_00401000",
    "4010c0_FUN_004010c0",
    "401120_FUN_00401120",
    "401280_FUN_00401280",
    "4013e0_FUN_004013e0",
    "401440_FUN_00401440",
    "401460_FUN_00401460",
    "401490_FUN_00401490",
    "4014c0_FUN_004014c0",
    "4014e0_FUN_004014e0",
    "401510_FUN_00401510",
    "401520_FUN_00401520",
    "401570_FUN_00401570",
    "4015d0_FUN_004015d0",
    "401601_FUN_00401601",
    "401610_FUN_00401610",
    "401640_FUN_00401640",
    "401670_FUN_00401670",
    "4016a0_FUN_004016a0",
    "4016d0_FUN_004016d0",
    "401700_FUN_00401700",
    "401730_FUN_00401730",
    "401760_FUN_00401760",
    "401790_FUN_00401790",
    "4017b0_FUN_004017b0",
    "4017c0_FUN_004017c0",
    "4017d0_FUN_004017d0",
    "4017e0_FUN_004017e0",
    "4017f0_FUN_004017f0",
    "401800_FUN_00401800",
    "401820_FUN_00401820",
    "401940_FUN_00401940",
    "4019c5_Catch_004019c5",
    "4019f0_FUN_004019f0",
    "401a43_Catch_00401a43",
    "401a6d_FUN_00401a6d",
    "401ab0_FUN_00401ab0",
    "401c30_FUN_00401c30",
    "401c40_FUN_00401c40",
    "401c50_FUN_00401c50",
    "401c60_FUN_00401c60",
    "401c70_FUN_00401c70",
    "401c80_FUN_00401c80",
    "401c90_FUN_00401c90",
    "401cdf_Catch_00401cdf",
    "401d10_FUN_00401d10",
    "401d20_FUN_00401d20",
    "401d30_FUN_00401d30",
    "401f40_FUN_00401f40",
    "4020f0_FUN_004020f0",
    "402100_FUN_00402100",
    "4021f0_FUN_004021f0",
    "402200_FUN_00402200",
    "4025a0_FUN_004025a0",
    "4025e0_FUN_004025e0",
    "402630_FUN_00402630",
    "402640_FUN_00402640",
    "402660___security_check_cookie",
    "402670__scalar_deleting_destructor_",
    "4026a0_FUN_004026a0",
    "4026b0_FUN_004026b0",
    "402ac0_FUN_00402ac0",
    "402cb0_entry",
    "402cc0_FUN_00402cc0",
    "402ce0_FUN_00402ce0",
    "402d00_FUN_00402d00",
    "402d30_FUN_00402d30",
    "402d40_FUN_00402d40",
    "402d90_FUN_00402d90",
    "402dd0_FUN_00402dd0",
    "402e10_FUN_00402e10",
    "402ec0_FUN_00402ec0",
    "402fa0____scrt_release_startup_lock",
    "402fc0_FUN_00402fc0",
    "402ff0_FUN_00402ff0",
    "403040_FUN_00403040",
    "4030f0_FUN_004030f0",
    "403100_FUN_00403100",
    "403110_FUN_00403110",
    "403120_FUN_00403120",
    "403130_FUN_00403130",
    "403160_guard_check_icall",
    "403170_FUN_00403170",
    "403180_FUN_00403180",
    "4031a0_FUN_004031a0",
    "4031b0_FUN_004031b0",
    "4031c0_FUN_004031c0",
    "4031d0_FUN_004031d0",
    "4031f0_FUN_004031f0",
    "403250_FUN_00403250",
    "4032b0_FUN_004032b0",
    "403310___except_handler4",
    "403340____scrt_is_ucrt_dll_in_use",
    "403440_FUN_00403440",
    "4034d0_Unwind_004034d0",
    "4034e9_Unwind_004034e9",
    "403580_Unwind_00403580",
    "4035b0_Unwind_004035b0",
    "4035b8_Unwind_004035b8",
    "4035c0_Unwind_004035c0",
];

/// A Mach-O fixture (`macho/funcs-<arch>-<opt>`, built from `elf/funcs.c`) against the stock C golden.
fn compare_macho(fixture: &str, dist: &Path) -> Comparison {
    compare_fixture("macho", fixture, import_macho, 6, dist)
}

/// Asserts a Mach-O comparison: the golden function count, the must-match functions (names as the
/// symbol table has them, with the leading underscore) and the floors.
fn macho_check(cmp: &Comparison, total: usize, exact_floor: usize, normalised_floor: usize, must_match: &[&str]) {
    assert_eq!(cmp.total, total);
    for name in must_match {
        assert!(
            cmp.exact.iter().any(|l| l.split_once('_').map(|(_, f)| f) == Some(*name)),
            "{name} no longer prints exactly as stock Ghidra's"
        );
    }
    assert!(cmp.exact.len() >= exact_floor, "only {} functions print exactly (differing: {:?})", cmp.exact.len(), cmp.different);
    assert!(cmp.normalised >= normalised_floor, "only {} functions print as stock's up to whitespace", cmp.normalised);
}

#[test]
fn macho_x86_64_o0_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("macho_x86_64_o0_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_macho("funcs-x86_64-O0", &dist);
    macho_check(&cmp, 7, 7, 7, &["_leaf_add", "_fact", "_apply", "_classify", "_die", "entry", "_triple"]);
}

#[test]
fn macho_x86_64_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("macho_x86_64_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_macho("funcs-x86_64-O2", &dist);
    macho_check(&cmp, 6, 6, 6, &["_leaf_add", "_fact", "_apply", "_classify", "_die", "entry"]);
}

#[test]
fn macho_arm64_o0_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("macho_arm64_o0_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_macho("funcs-arm64-O0", &dist);
    macho_check(&cmp, 7, 7, 7, &["_leaf_add", "_fact", "_apply", "_classify", "_die", "entry", "_triple"]);
}

#[test]
fn macho_arm64_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("macho_arm64_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_macho("funcs-arm64-O2", &dist);
    macho_check(&cmp, 6, 6, 6, &["_leaf_add", "_fact", "_apply", "_classify", "_die", "entry"]);
}

// ---- Mach-O builds of shapes.c and classes.cpp (slice 24 round 8, task X): `zig cc -target {x86_64,aarch64}-macos -g0` ----

/// `(total, exact, whitespace-insensitive)` of one Mach-O `shapes`/`classes` build against its stock C golden.
/// A floor: every function of these goldens prints exactly as stock's, so any drop fails.
fn macho_build_check(fixture: &str, expected: (usize, usize, usize), must_match: &[&str], dist: &Path) {
    let cmp = compare_macho_n(fixture, 30, dist);
    eprintln!("{fixture} (total, exact, normalised): {:?}; different: {:?}", (cmp.total, cmp.exact.len(), cmp.normalised), cmp.different);
    for label in must_match {
        assert!(cmp.exact.iter().any(|n| n.ends_with(label)), "{label} no longer prints exactly as stock Ghidra's");
    }
    assert_eq!(cmp.total, expected.0);
    assert!(cmp.exact.len() >= expected.1, "only {} functions print exactly as stock Ghidra's", cmp.exact.len());
    assert!(cmp.normalised >= expected.2, "only {} functions print as stock Ghidra's up to whitespace", cmp.normalised);
}

fn compare_macho_n(fixture: &str, min_functions: usize, dist: &Path) -> Comparison {
    compare_fixture("macho", fixture, import_macho, min_functions, dist)
}

const SHAPES_MACHO_MUST_MATCH: [&str; 5] = ["_union_swap", "_nested_switch", "_dispatch", "_mul64", "entry"];

#[test]
fn shapes_macho_x86_64_o0_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_macho_x86_64_o0_c_against_the_stock_decompiler_window") else { return };
    macho_build_check("shapes-x86_64-O0", (36, 36, 36), &SHAPES_MACHO_MUST_MATCH, &dist);
}

#[test]
fn shapes_macho_x86_64_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_macho_x86_64_o2_c_against_the_stock_decompiler_window") else { return };
    macho_build_check("shapes-x86_64-O2", (34, 34, 34), &SHAPES_MACHO_MUST_MATCH, &dist);
}

#[test]
fn shapes_macho_arm64_o0_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_macho_arm64_o0_c_against_the_stock_decompiler_window") else { return };
    macho_build_check("shapes-arm64-O0", (36, 36, 36), &SHAPES_MACHO_MUST_MATCH, &dist);
}

#[test]
fn shapes_macho_arm64_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_macho_arm64_o2_c_against_the_stock_decompiler_window") else { return };
    macho_build_check("shapes-arm64-O2", (34, 34, 34), &SHAPES_MACHO_MUST_MATCH, &dist);
}

#[test]
fn classes_macho_arm64_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("classes_macho_arm64_o2_c_against_the_stock_decompiler_window") else { return };
    // the three `__stubs` whose `br x16` stock Ghidra turns into a call-return (`operator.delete`, `operator.delete[]`,
    // `operator.new[]`), and the demangler's switch functions
    macho_build_check("classes-arm64-O2", (57, 57, 57), &["operator.delete", "operator.delete__", "operator.new__", "parseType", "___cxa_demangle", "entry"], &dist);
}

// ---- AArch64 builds of shapes.c, features.c and classes.cpp (slice 18, task A1); see `docs/decompiler-shapes.md`, "A1" ----

/// `(total, exact, whitespace-insensitive)` of one `<source>-aarch64-<O>` build, which every function of the
/// golden counts toward; `must_match` are the `entry_name` labels that print exactly as stock's.
fn aarch64_check(cmp: &Comparison, expected: (usize, usize, usize), must_match: &[&str], fixture: &str) {
    eprintln!("{fixture} (total, exact, normalised): {:?}; different: {:?}", (cmp.total, cmp.exact.len(), cmp.normalised), cmp.different);
    eprintln!("{fixture} exact: {:?}", cmp.exact);
    for label in must_match {
        assert!(cmp.exact.iter().any(|n| n == label), "{label} no longer prints exactly as stock Ghidra's");
    }
    assert_eq!(cmp.total, expected.0);
    assert!(cmp.exact.len() >= expected.1, "only {} functions print exactly as stock Ghidra's", cmp.exact.len());
    assert!(cmp.normalised >= expected.2, "only {} functions print as stock Ghidra's up to whitespace", cmp.normalised);
}

#[test]
fn shapes_aarch64_o0_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_aarch64_o0_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "shapes-aarch64-O0", import_elf, 30, &dist);
    aarch64_check(&cmp, SHAPES_AARCH64_O0, &SHAPES_AARCH64_O0_MUST_MATCH, "shapes-aarch64-O0");
}

#[test]
fn shapes_aarch64_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_aarch64_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "shapes-aarch64-O2", import_elf, 30, &dist);
    aarch64_check(&cmp, SHAPES_AARCH64_O2, &SHAPES_AARCH64_O2_MUST_MATCH, "shapes-aarch64-O2");
}

#[test]
fn features_aarch64_o0_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("features_aarch64_o0_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "features-aarch64-O0", import_elf, 30, &dist);
    aarch64_check(&cmp, FEATURES_AARCH64_O0, &FEATURES_AARCH64_O0_MUST_MATCH, "features-aarch64-O0");
}

#[test]
fn features_aarch64_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("features_aarch64_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "features-aarch64-O2", import_elf, 30, &dist);
    aarch64_check(&cmp, FEATURES_AARCH64_O2, &FEATURES_AARCH64_O2_MUST_MATCH, "features-aarch64-O2");
}

#[test]
fn classes_aarch64_o0_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("classes_aarch64_o0_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "classes-aarch64-O0", import_elf, 150, &dist);
    aarch64_check(&cmp, CLASSES_AARCH64_O0, &CLASSES_AARCH64_O0_MUST_MATCH, "classes-aarch64-O0");
}

#[test]
fn classes_aarch64_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("classes_aarch64_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "classes-aarch64-O2", import_elf, 30, &dist);
    aarch64_check(&cmp, CLASSES_AARCH64_O2, &CLASSES_AARCH64_O2_MUST_MATCH, "classes-aarch64-O2");
}

/// `(total, exact, whitespace-insensitive)` floors of the AArch64 builds (slice 21 D2: two typedefs of one name in two categories are two types of the decompiler (`/DWARF/size_t`, `/stddef.h/size_t`), classes 204 -> 209 and 48 -> 52; slice 20 G1: DWARF global variables are imported, so a global has its DWARF type: classes 194 -> 202 and 41 -> 46; measured at the end of A1; the classes floors at the end of S2: 192 -> 194 and 39 -> 41 (volatile registers: `tpidr_el0` is read as `lVar1 = tpidr_el0`), before that N1: 173 -> 192 and 24 -> 39: the DWARF functions are in their namespaces, a hidden return pointer is not `this`, and the "DWARF original prototype" plate comment is written).
const SHAPES_AARCH64_O0: (usize, usize, usize) = (40, 40, 40);
const SHAPES_AARCH64_O2: (usize, usize, usize) = (40, 40, 40);
const FEATURES_AARCH64_O0: (usize, usize, usize) = (56, 56, 56);
const FEATURES_AARCH64_O2: (usize, usize, usize) = (56, 56, 56);
const CLASSES_AARCH64_O0: (usize, usize, usize) = (210, 210, 210);
const CLASSES_AARCH64_O2: (usize, usize, usize) = (53, 53, 53);
const SHAPES_AARCH64_O0_MUST_MATCH: [&str; 6] = ["1010c48__start", "1010d70_union_swap", "10115a4_nested_switch", "1011754_dispatch", "1011a7c_main", "1011910_mul64"];
const SHAPES_AARCH64_O2_MUST_MATCH: [&str; 6] = ["1010b18__start", "1010b9c_union_swap", "1011010_nested_switch", "10110ac_dispatch", "1011244_main", "10111a0_mul64"];
const FEATURES_AARCH64_O0_MUST_MATCH: [&str; 6] = ["1011090__start", "1011980_dense_switch", "1011adc_sparse_switch", "10114f4_newton_sqrt", "1011e90_try_jump", "1012980_main"];
const FEATURES_AARCH64_O2_MUST_MATCH: [&str; 6] = ["1010ec0__start", "10112ac_dense_switch", "101133c_sparse_switch", "10110d8_newton_sqrt", "1011500_try_jump", "10119e0_main"];
const CLASSES_AARCH64_O0_MUST_MATCH: [&str; 28] =["1023744_length_error_abi_nie220108_", "1021d20__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEC2B9nie220108ILi0EEEPKc", "102418c_get_new_handler", "102419c_demangling_terminate_handler", "10242a8_demangling_unexpected_handler", "1024314_set_new_handler", "1024330___cxa_get_globals", "1024358___cxa_get_globals_fast", "102051c__start", "10205ac_main", "1027738_push_back", "1022114_push", "1022214_pop", "10222f4_sum", "1022420_operator_", "1022880_bump", "1020988_shape_total", "1020ff8_exception_total", "1021340_vector_total", "1021478_classify", "10218e8_Pair", "1021f2c_Square", "1020880_describe", "1024380___cxa_demangle", "1025538_parseType", "1026d38_parseName", "1027430_parseTemplateArg", "1024a80_parseEncoding"];
const CLASSES_AARCH64_O2_MUST_MATCH: [&str; 18] = ["101a618_main", "101b0b4_length_error_abi_nie220108_", "101b2fc_demangling_terminate_handler", "101b408_demangling_unexpected_handler", "101b424___cxa_get_globals", "101b44c___cxa_get_globals_fast", "101a5c8__start", "101afe4_area", "101b150__Square", "101af14_guarded", "101afc8__Rect", "101b178_operator__", "101b2ec_get_new_handler", "101b474___cxa_demangle", "101c62c_parseType", "101de2c_parseName", "101e524_parseTemplateArg", "101bb74_parseEncoding"];

// ---- MIPS32 builds of funcs.c and shapes.c (slice 22, task M); see `docs/decompiler-shapes.md`, "M: MIPS32" ----

/// `(total, exact, whitespace-insensitive)` of one MIPS32 build; `must_match` are the `entry_name` labels that
/// print exactly as stock's.
fn mips_check(cmp: &Comparison, expected: (usize, usize, usize), must_match: &[&str], fixture: &str) {
    eprintln!("{fixture} (total, exact, normalised): {:?}; different: {:?}", (cmp.total, cmp.exact.len(), cmp.normalised), cmp.different);
    eprintln!("{fixture} exact: {:?}", cmp.exact);
    for label in must_match {
        assert!(cmp.exact.iter().any(|n| n == label), "{label} no longer prints exactly as stock Ghidra's");
    }
    assert_eq!(cmp.total, expected.0);
    assert!(cmp.exact.len() >= expected.1, "only {} functions print exactly as stock Ghidra's", cmp.exact.len());
    assert!(cmp.normalised >= expected.2, "only {} functions print as stock Ghidra's up to whitespace", cmp.normalised);
}

/// `(total, exact, whitespace-insensitive)` floors of the MIPS32 builds, as measured (slice 22 M: the MIPS GOT slots are
/// filled and `gp`/`t9` are tracked, so the PIC calls and the jump tables resolve; slice 22 J: `funcs-mips-O0`'s `main`
/// gets its `jalr t9` call references and string, so every function prints as stock's; slice 23 S: `shapes-mips-O0`'s analysis
/// finishes now that the decompile of `__udivei4`, which never settles in stock either, stops at its timeout, and it is gated
/// at its measured 429 of 501, 464 in slice 24, 477 once the constant-propagation flows took
/// Java's skip of covered starts in `HashSet` order (round 3 A: no bogus `DAT_0009b9a8`), and 496 with F's completed
/// typedefs and C's `MipsPreAnalyzer` on top, and 497 with the Linux goldens and `mergeLinear` in libstdc++'s sort order (round 5: `__divtf3`
/// and `__divxf3` match; `__divxc3` and `log_f128`/`log2_f128`/`log10_f128` differ; the libgcc functions whose stock analysis varies from
/// run to run keep their committed C), and all 501 once `sortCallSpecs` sorts in libstdc++'s order (round 7 M: calls whose ops tie on block
/// index and order fixed the order of the INDIRECTs that heritage's `guardCalls` creates, and so `mergeMarker`'s walk); see `docs/decompiler-shapes.md`, "S: the shapes-mips-O0 decompile loop").
const FUNCS_MIPS_O0: (usize, usize, usize) = (8, 8, 8);
const FUNCS_MIPS_O2: (usize, usize, usize) = (8, 8, 8);
const SHAPES_MIPS_O2: (usize, usize, usize) = (41, 41, 41);
const SHAPES_MIPS_O0: (usize, usize, usize) = (501, 501, 501);
const FUNCS_MIPS_O0_MUST_MATCH: [&str; 8] = [
    "204e0___start",
    "20540_leaf_add",
    "20584_fact",
    "20624_apply",
    "20664_classify",
    "20758_die",
    "207a8_main",
    "208dc_triple",
];
const FUNCS_MIPS_O2_MUST_MATCH: [&str; 8] =
    ["204d0___start", "20530_leaf_add", "2055c_fact", "205a4_apply", "205d4_classify", "20618_die", "20668_main", "20758_triple"];
const SHAPES_MIPS_O0_MUST_MATCH: [&str; 12] = [
    "47a90_log2_f128",
    "4b344_log10_f128",
    "4ec6c_log_f128",
    "5e2b4___divxc3",
    "2c5f0___start",
    "2d410_nested_switch",
    "2d660_dispatch",
    "2d718_list_push",
    "2dbfc_table_lookup",
    "2dc8c_main",
    "31a50___udivei4",
    "2d948_mul64",
];
const SHAPES_MIPS_O2_MUST_MATCH: [&str; 8] = [
    "20b00___start",
    "20c84_catalog_total",
    "2125c_nested_switch",
    "21344_dispatch",
    "213a4_list_push",
    "2168c_table_lookup",
    "21704_main",
    "21e18___udivmoddi4",
];

#[test]
fn funcs_mips_o0_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("funcs_mips_o0_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "funcs-mips-O0", import_elf, 8, &dist);
    mips_check(&cmp, FUNCS_MIPS_O0, &FUNCS_MIPS_O0_MUST_MATCH, "funcs-mips-O0");
}

#[test]
fn funcs_mips_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("funcs_mips_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "funcs-mips-O2", import_elf, 8, &dist);
    mips_check(&cmp, FUNCS_MIPS_O2, &FUNCS_MIPS_O2_MUST_MATCH, "funcs-mips-O2");
}

#[test]
fn shapes_mips_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_mips_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "shapes-mips-O2", import_elf, 41, &dist);
    mips_check(&cmp, SHAPES_MIPS_O2, &SHAPES_MIPS_O2_MUST_MATCH, "shapes-mips-O2");
}

#[test]
fn shapes_mips_o0_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_mips_o0_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "shapes-mips-O0", import_elf, 501, &dist);
    mips_check(&cmp, SHAPES_MIPS_O0, &SHAPES_MIPS_O0_MUST_MATCH, "shapes-mips-O0");
}

// ---- RISC-V 64 (slice 22, task R): see `docs/decompiler-shapes.md`, "R: RISC-V 64" ----

/// `(total, exact, whitespace-insensitive)` of the RISC-V 64 builds (`zig cc -target riscv64-linux-gnu`).
const FUNCS_RISCV64_O0: (usize, usize, usize) = (14, 14, 14);
const FUNCS_RISCV64_O2: (usize, usize, usize) = (14, 14, 14);
const SHAPES_RISCV64_O0: (usize, usize, usize) = (47, 47, 47);
const SHAPES_RISCV64_O2: (usize, usize, usize) = (45, 45, 45);

#[test]
fn funcs_riscv64_o0_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("funcs_riscv64_o0_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "funcs-riscv64-O0", import_elf, 14, &dist);
    aarch64_check(&cmp, FUNCS_RISCV64_O0, &[], "funcs-riscv64-O0");
}

#[test]
fn funcs_riscv64_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("funcs_riscv64_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "funcs-riscv64-O2", import_elf, 14, &dist);
    aarch64_check(&cmp, FUNCS_RISCV64_O2, &[], "funcs-riscv64-O2");
}

#[test]
fn shapes_riscv64_o0_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_riscv64_o0_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "shapes-riscv64-O0", import_elf, 40, &dist);
    aarch64_check(&cmp, SHAPES_RISCV64_O0, &[], "shapes-riscv64-O0");
}

#[test]
fn shapes_riscv64_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_riscv64_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "shapes-riscv64-O2", import_elf, 40, &dist);
    aarch64_check(&cmp, SHAPES_RISCV64_O2, &[], "shapes-riscv64-O2");
}

// ---- PowerPC 32 big-endian builds of funcs.c and shapes.c (slice 23, task W); see `docs/decompiler-shapes.md`, "W: PowerPC 32" ----

/// `(total, exact, whitespace-insensitive)` of the PowerPC 32 builds (`zig cc -target powerpc-linux-musleabihf`, static,
/// so every function of zig's bundled musl and compiler-rt is in the golden).
const FUNCS_PPC_O0: (usize, usize, usize) = (780, 780, 780);
const FUNCS_PPC_O2: (usize, usize, usize) = (56, 56, 56);
const SHAPES_PPC_O0: (usize, usize, usize) = (811, 811, 811);
const SHAPES_PPC_O2: (usize, usize, usize) = (104, 104, 104);

#[test]
fn funcs_ppc_o0_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("funcs_ppc_o0_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "funcs-ppc-O0", import_elf, 780, &dist);
    aarch64_check(&cmp, FUNCS_PPC_O0, &[], "funcs-ppc-O0");
}

#[test]
fn funcs_ppc_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("funcs_ppc_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "funcs-ppc-O2", import_elf, 56, &dist);
    aarch64_check(&cmp, FUNCS_PPC_O2, &["214f0_leaf_add", "21510_fact", "215c0_apply", "215f4_classify", "21624_die", "21660_main", "2252c_printf_core"], "funcs-ppc-O2");
}

#[test]
fn shapes_ppc_o0_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_ppc_o0_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "shapes-ppc-O0", import_elf, 811, &dist);
    aarch64_check(&cmp, SHAPES_PPC_O0, &[], "shapes-ppc-O0");
}

#[test]
fn shapes_ppc_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_ppc_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "shapes-ppc-O2", import_elf, 104, &dist);
    aarch64_check(&cmp, SHAPES_PPC_O2, &["21ee0_point_dist2", "21f1c_rect_area", "2279c_fib", "22818_mul64", "23c7c_printf_core"], "shapes-ppc-O2");
}

// ---- 32-bit x86 builds of funcs.c and shapes.c (slice 24, task I); see `docs/decompiler-shapes.md`, "I: i386" ----

/// `(total, exact, whitespace-insensitive)` of the 32-bit x86 builds (`zig cc -target x86-linux-gnu`, dynamically
/// linked against glibc, `x86:LE:32:default:gcc`).
const FUNCS_I386_O0: (usize, usize, usize) = (12, 12, 12);
const FUNCS_I386_O2: (usize, usize, usize) = (12, 12, 12);
const SHAPES_I386_O0: (usize, usize, usize) = (41, 41, 41);
const SHAPES_I386_O2: (usize, usize, usize) = (41, 41, 41);

#[test]
fn funcs_i386_o0_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("funcs_i386_o0_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "funcs-i386-O0", import_elf, 12, &dist);
    aarch64_check(&cmp, FUNCS_I386_O0, &[], "funcs-i386-O0");
}

#[test]
fn funcs_i386_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("funcs_i386_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "funcs-i386-O2", import_elf, 12, &dist);
    aarch64_check(&cmp, FUNCS_I386_O2, &[], "funcs-i386-O2");
}

#[test]
fn shapes_i386_o0_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_i386_o0_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "shapes-i386-O0", import_elf, 41, &dist);
    aarch64_check(&cmp, SHAPES_I386_O0, &[], "shapes-i386-O0");
}

#[test]
fn shapes_i386_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_i386_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "shapes-i386-O2", import_elf, 41, &dist);
    aarch64_check(&cmp, SHAPES_I386_O2, &[], "shapes-i386-O2");
}

// ---- ELF shared libraries (slice 24 round 8, task L): `shapes.c` built `-shared -fPIC` ----

/// `(total, exact, whitespace-insensitive)` floors of the shared libraries (ET_DYN, loaded at 0x100000, no entry point:
/// the exported dynamic symbols are the functions and every global call goes through the PLT).
const LIBSHAPES_O0: (usize, usize, usize) = (41, 41, 41);
const LIBSHAPES_O2: (usize, usize, usize) = (41, 41, 41);
const LIBSHAPES_AARCH64_O2: (usize, usize, usize) = (37, 37, 37);
const LIBSHAPES_O0_MUST_MATCH: [&str; 6] = ["101000__init", "101f00_dispatch", "10174b_catalog_total", "101cc3_find_pair", "10216c_main", "102644__fini"];
const LIBSHAPES_O2_MUST_MATCH: [&str; 5] = ["101000__init", "101e20_dispatch", "101500_main", "101d90_nested_switch", "101fdc__fini"];
const LIBSHAPES_AARCH64_O2_MUST_MATCH: [&str; 4] = ["111938_dispatch", "111ad0_main", "11189c_nested_switch", "111ea0_FUN_00111ea0"];

#[test]
fn libshapes_o0_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("libshapes_o0_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "libshapes-O0.so", import_elf, 30, &dist);
    aarch64_check(&cmp, LIBSHAPES_O0, &LIBSHAPES_O0_MUST_MATCH, "libshapes-O0.so");
}

#[test]
fn libshapes_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("libshapes_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "libshapes-O2.so", import_elf, 30, &dist);
    aarch64_check(&cmp, LIBSHAPES_O2, &LIBSHAPES_O2_MUST_MATCH, "libshapes-O2.so");
}

#[test]
fn libshapes_aarch64_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("libshapes_aarch64_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "libshapes-aarch64-O2.so", import_elf, 30, &dist);
    aarch64_check(&cmp, LIBSHAPES_AARCH64_O2, &LIBSHAPES_AARCH64_O2_MUST_MATCH, "libshapes-aarch64-O2.so");
}

// ---- ELF relocatable objects (`gcc -c` / `zig cc -c`) of funcs.c and shapes.c (slice 24 round 8, task O) ----

/// `(total, exact, whitespace-insensitive)` of the ET_REL objects: the sections are placed one after another from
/// 0x100000 as stock's loader does, the relocations are applied at import, and undefined symbols are
/// thunks in the EXTERNAL block.
const FUNCS_REL_O0: (usize, usize, usize) = (7, 7, 7);
const FUNCS_REL_O2: (usize, usize, usize) = (7, 7, 7);
const SHAPES_REL_O0: (usize, usize, usize) = (36, 36, 36);
const SHAPES_REL_O2: (usize, usize, usize) = (36, 36, 36);
const SHAPES_REL_AARCH64_O2: (usize, usize, usize) = (36, 36, 36);
const SHAPES_REL_PIC_O2: (usize, usize, usize) = (36, 36, 36);
const SHAPES_REL_I386_O2: (usize, usize, usize) = (36, 36, 36);

#[test]
fn funcs_relocatable_o0_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("funcs_relocatable_o0_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "funcs-O0.o", import_elf, 7, &dist);
    aarch64_check(&cmp, FUNCS_REL_O0, &[], "funcs-O0.o");
}

#[test]
fn funcs_relocatable_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("funcs_relocatable_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "funcs-O2.o", import_elf, 7, &dist);
    aarch64_check(&cmp, FUNCS_REL_O2, &[], "funcs-O2.o");
}

#[test]
fn shapes_relocatable_o0_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_relocatable_o0_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "shapes-O0.o", import_elf, 36, &dist);
    aarch64_check(&cmp, SHAPES_REL_O0, &[], "shapes-O0.o");
}

#[test]
fn shapes_relocatable_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_relocatable_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "shapes-O2.o", import_elf, 36, &dist);
    aarch64_check(&cmp, SHAPES_REL_O2, &[], "shapes-O2.o");
}

#[test]
fn shapes_relocatable_aarch64_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_relocatable_aarch64_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "shapes-aarch64-O2.o", import_elf, 36, &dist);
    aarch64_check(&cmp, SHAPES_REL_AARCH64_O2, &[], "shapes-aarch64-O2.o");
}

#[test]
fn shapes_relocatable_pic_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_relocatable_pic_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "shapes-pic-O2.o", import_elf, 36, &dist);
    aarch64_check(&cmp, SHAPES_REL_PIC_O2, &[], "shapes-pic-O2.o");
}

#[test]
fn shapes_relocatable_i386_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_relocatable_i386_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "shapes-i386-O2.o", import_elf, 36, &dist);
    aarch64_check(&cmp, SHAPES_REL_I386_O2, &[], "shapes-i386-O2.o");
}

// ---- MinGW DLLs (slice 24 round 9, task D): `shapes.c` built with `zig cc -shared`, x86-64 and 32-bit ----

#[test]
fn shapes_o2_dll_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_o2_dll_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("pe", "shapes-O2.dll", import_pe, 500, &dist);
    let summary = shapes_summary(&cmp, |l| pe_user(l, SHAPES_PE_DLL_O2_ENTRY));
    eprintln!("shapes-O2.dll (total, exact, normalised, user exact): {summary:?}; different: {:?}", cmp.different);
    assert!(cmp.different.is_empty(), "shapes-O2.dll: differences from stock: {:?}", cmp.different);
    assert_eq!(summary, SHAPES_PE_DLL_O2);
}

#[test]
fn shapes_x86_o2_dll_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_x86_o2_dll_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("pe", "shapes-x86-O2.dll", import_pe, 90, &dist);
    let summary = shapes_summary(&cmp, |l| pe_user(l, SHAPES_PE_X86_DLL_O2_ENTRY));
    eprintln!("shapes-x86-O2.dll (total, exact, normalised, user exact): {summary:?}; different: {:?}", cmp.different);
    assert!(cmp.different.is_empty(), "shapes-x86-O2.dll: differences from stock: {:?}", cmp.different);
    assert_eq!(summary, SHAPES_PE_X86_DLL_O2);
}

/// `(total, exact, whitespace-insensitive, user functions exact)` of the DLL builds, pinned exactly: a function that stops
/// printing as stock's and an improvement both fail. The user functions are the ones laid out before `entry`.
const SHAPES_PE_DLL_O2: (usize, usize, usize, usize) = (522, 522, 522, 37);
const SHAPES_PE_DLL_O2_ENTRY: u64 = 0x180001f20;
const SHAPES_PE_X86_DLL_O2: (usize, usize, usize, usize) = (95, 95, 95, 34);
const SHAPES_PE_X86_DLL_O2_ENTRY: u64 = 0x10001ed0;

// ---- RISC-V 64 and PowerPC 32 relocatable objects of shapes.c (slice 24 round 9, task V) ----

/// `(total, exact, whitespace-insensitive)` of `shapes.c -O2 -c` for RISC-V 64 (`R_RISCV_CALL_PLT`,
/// `PCREL_HI20`/`LO12`) and big-endian PowerPC 32 (`R_PPC_REL24`, `ADDR16_HA`/`LO`).
const SHAPES_REL_RISCV64_O2: (usize, usize, usize) = (36, 36, 36);
const SHAPES_REL_PPC_O2: (usize, usize, usize) = (36, 36, 36);

#[test]
fn shapes_relocatable_riscv64_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_relocatable_riscv64_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "shapes-riscv64-O2.o", import_elf, 36, &dist);
    aarch64_check(&cmp, SHAPES_REL_RISCV64_O2, &[], "shapes-riscv64-O2.o");
}

#[test]
fn shapes_relocatable_ppc_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_relocatable_ppc_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "shapes-ppc-O2.o", import_elf, 36, &dist);
    aarch64_check(&cmp, SHAPES_REL_PPC_O2, &[], "shapes-ppc-O2.o");
}

/// `sda-ppc-O2.o` (slice 24 round 10, task Q): small-data accesses through `R_PPC_EMB_SDA21`; stock's `bump` reads
/// `g_count`, `g_zero` and the constant `g_limit` off `r13`/`r2`, which needs the relocation applied and the
/// `_SDA_BASE_`/`_SDA2_BASE_` register context established.
const SDA_REL_PPC_O2: (usize, usize, usize) = (1, 1, 1);

#[test]
fn sda_relocatable_ppc_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("sda_relocatable_ppc_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "sda-ppc-O2.o", import_elf, 1, &dist);
    aarch64_check(&cmp, SDA_REL_PPC_O2, &[], "sda-ppc-O2.o");
}

// ---- ARM, Thumb and MIPS32 relocatable objects of shapes.c (slice 24 round 9, task A) ----

const SHAPES_REL_ARM_O2: (usize, usize, usize) = (36, 36, 36);
const SHAPES_REL_THUMB_O2: (usize, usize, usize) = (36, 36, 36);
const SHAPES_REL_MIPS_O2: (usize, usize, usize) = (36, 36, 36);

#[test]
fn shapes_relocatable_arm_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_relocatable_arm_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "shapes-arm-O2.o", import_elf, 36, &dist);
    aarch64_check(&cmp, SHAPES_REL_ARM_O2, &[], "shapes-arm-O2.o");
}

#[test]
fn shapes_relocatable_thumb_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_relocatable_thumb_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "shapes-thumb-O2.o", import_elf, 36, &dist);
    aarch64_check(&cmp, SHAPES_REL_THUMB_O2, &[], "shapes-thumb-O2.o");
}

#[test]
fn shapes_relocatable_mips_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_relocatable_mips_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "shapes-mips-O2.o", import_elf, 36, &dist);
    aarch64_check(&cmp, SHAPES_REL_MIPS_O2, &[], "shapes-mips-O2.o");
}

// ---- PowerPC 64 little-endian, ELFv2 (slice 24 round 10, task P): `funcs.c`/`shapes.c` built by `zig cc -target powerpc64le-linux-musl` ----

/// `(total, exact, whitespace-insensitive)` of the executables and the `-c` object.
const FUNCS_PPC64LE_O2: (usize, usize, usize) = (53, 53, 53);
const SHAPES_PPC64LE_O2: (usize, usize, usize) = (99, 99, 99);
const SHAPES_REL_PPC64LE_O2: (usize, usize, usize) = (36, 36, 36);

#[test]
fn funcs_ppc64le_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("funcs_ppc64le_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "funcs-ppc64le-O2", import_elf, 53, &dist);
    aarch64_check(&cmp, FUNCS_PPC64LE_O2, &[], "funcs-ppc64le-O2");
}

#[test]
fn shapes_ppc64le_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_ppc64le_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "shapes-ppc64le-O2", import_elf, 99, &dist);
    aarch64_check(&cmp, SHAPES_PPC64LE_O2, &[], "shapes-ppc64le-O2");
}

#[test]
fn shapes_relocatable_ppc64le_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_relocatable_ppc64le_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "shapes-ppc64le-O2.o", import_elf, 36, &dist);
    aarch64_check(&cmp, SHAPES_REL_PPC64LE_O2, &[], "shapes-ppc64le-O2.o");
}

// ---- COFF relocatable objects (slice 24 round 10, task C): `shapes.c` built with `zig cc -c`, x86-64 and 32-bit ----

/// `(total, exact, whitespace-insensitive)` of the COFF objects (`MSCoffLoader`: the sections are placed one after another
/// from `0x2000`, the relocations are applied by `X86_64_CoffRelocationHandler`/`X86_32_CoffRelocationHandler`).
const SHAPES_COFF_O2: (usize, usize, usize) = (34, 34, 34);
const SHAPES_COFF_X86_O2: (usize, usize, usize) = (33, 33, 33);

#[test]
fn shapes_coff_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_coff_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("pe", "shapes-O2.obj", import_coff, 34, &dist);
    assert!(cmp.different.is_empty(), "shapes-O2.obj: differences from stock: {:?}", cmp.different);
    aarch64_check(&cmp, SHAPES_COFF_O2, &[], "shapes-O2.obj");
}

#[test]
fn shapes_coff_x86_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_coff_x86_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("pe", "shapes-x86-O2.obj", import_coff, 33, &dist);
    assert!(cmp.different.is_empty(), "shapes-x86-O2.obj: differences from stock: {:?}", cmp.different);
    aarch64_check(&cmp, SHAPES_COFF_X86_O2, &[], "shapes-x86-O2.obj");
}

// ---- MIPS64 (n64 ABI) builds of funcs.c and shapes.c, and the MIPS64 object (slice 24 round 10, task M) ----

/// Every function of the three MIPS64 fixtures prints exactly as stock's: with the `<aggressivetrim signext="true"/>`
/// element of `mips64le.cspec` decoded (`Architecture::decode_aggressive_trim`), the sign extensions of the 32-bit
/// `v0` results are trimmed and the functions return `int`, not `long`.
const FUNCS_MIPS64_O2: (usize, usize, usize) = (10, 10, 10);
const SHAPES_MIPS64_O2: (usize, usize, usize) = (39, 39, 39);
const SHAPES_REL_MIPS64_O2: (usize, usize, usize) = (35, 35, 35);

#[test]
fn funcs_mips64_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("funcs_mips64_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "funcs-mips64-O2", import_elf, 10, &dist);
    mips_check(&cmp, FUNCS_MIPS64_O2, &[], "funcs-mips64-O2");
}

#[test]
fn shapes_mips64_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_mips64_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "shapes-mips64-O2", import_elf, 39, &dist);
    mips_check(&cmp, SHAPES_MIPS64_O2, &[], "shapes-mips64-O2");
}

#[test]
fn shapes_relocatable_mips64_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_relocatable_mips64_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "shapes-mips64-O2.o", import_elf, 35, &dist);
    aarch64_check(&cmp, SHAPES_REL_MIPS64_O2, &[], "shapes-mips64-O2.o");
}

// ---- LoongArch64 (slice 24 round 11, task L): `zig cc -target loongarch64-linux-gnu` builds of funcs.c and shapes.c ----

/// `(total, exact, whitespace-insensitive)` of the LoongArch64 builds, executables and the relocatable object.
const FUNCS_LOONGARCH64_O2: (usize, usize, usize) = (12, 12, 12);
const SHAPES_LOONGARCH64_O2: (usize, usize, usize) = (44, 44, 44);
const SHAPES_REL_LOONGARCH64_O2: (usize, usize, usize) = (78, 78, 78);

#[test]
fn funcs_loongarch64_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("funcs_loongarch64_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "funcs-loongarch64-O2", import_elf, 10, &dist);
    aarch64_check(&cmp, FUNCS_LOONGARCH64_O2, &[], "funcs-loongarch64-O2");
}

#[test]
fn shapes_loongarch64_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_loongarch64_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "shapes-loongarch64-O2", import_elf, 35, &dist);
    aarch64_check(&cmp, SHAPES_LOONGARCH64_O2, &[], "shapes-loongarch64-O2");
}

#[test]
fn shapes_relocatable_loongarch64_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_relocatable_loongarch64_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "shapes-loongarch64-O2.o", import_elf, 35, &dist);
    aarch64_check(&cmp, SHAPES_REL_LOONGARCH64_O2, &[], "shapes-loongarch64-O2.o");
}

// ---- Big-endian 64-bit: MIPS64 n64 and PowerPC 64 ELFv1 (slice 24 round 11, task B) ----

/// `(total, exact, whitespace-insensitive)` of the MIPS64 big-endian builds of `funcs.c`/`shapes.c` (`zig cc -target
/// mips64-linux-gnuabi64`) and the `-c` object.
const FUNCS_MIPS64BE_O2: (usize, usize, usize) = (10, 10, 10);
const SHAPES_MIPS64BE_O2: (usize, usize, usize) = (39, 39, 39);
const SHAPES_REL_MIPS64BE_O2: (usize, usize, usize) = (35, 35, 35);

#[test]
fn funcs_mips64be_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("funcs_mips64be_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "funcs-mips64be-O2", import_elf, 10, &dist);
    mips_check(&cmp, FUNCS_MIPS64BE_O2, &[], "funcs-mips64be-O2");
}

#[test]
fn shapes_mips64be_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_mips64be_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "shapes-mips64be-O2", import_elf, 39, &dist);
    mips_check(&cmp, SHAPES_MIPS64BE_O2, &[], "shapes-mips64be-O2");
}

#[test]
fn shapes_relocatable_mips64be_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_relocatable_mips64be_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "shapes-mips64be-O2.o", import_elf, 35, &dist);
    aarch64_check(&cmp, SHAPES_REL_MIPS64BE_O2, &[], "shapes-mips64be-O2.o");
}

/// The PowerPC 64 big-endian ELFv1 builds (`zig cc -target powerpc64-linux-musl -mabi=elfv1`): function descriptors in
/// `.opd`, `r2` set from each descriptor.
const FUNCS_PPC64_O2: (usize, usize, usize) = (78, 78, 78);
const SHAPES_PPC64_O2: (usize, usize, usize) = (137, 137, 137);
const SHAPES_REL_PPC64_O2: (usize, usize, usize) = (36, 36, 36);

#[test]
fn funcs_ppc64_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("funcs_ppc64_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "funcs-ppc64-O2", import_elf, 78, &dist);
    aarch64_check(&cmp, FUNCS_PPC64_O2, &[], "funcs-ppc64-O2");
}

#[test]
fn shapes_ppc64_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_ppc64_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "shapes-ppc64-O2", import_elf, 137, &dist);
    aarch64_check(&cmp, SHAPES_PPC64_O2, &[], "shapes-ppc64-O2");
}

#[test]
fn shapes_relocatable_ppc64_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_relocatable_ppc64_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "shapes-ppc64-O2.o", import_elf, 36, &dist);
    aarch64_check(&cmp, SHAPES_REL_PPC64_O2, &[], "shapes-ppc64-O2.o");
}

// ---- SPARC V9 64-bit, big-endian (slice 24 round 11, task K): `funcs.c`/`shapes.c` built by `zig cc -target sparc64-linux-gnu` ----

/// `(total, exact, whitespace-insensitive)` of the executables and the `-c` object. The executables carry zig's
/// static libc and compiler_rt parts (about 500 real functions), so most of the rows are library code.
const FUNCS_SPARC64_O2: (usize, usize, usize) = (478, 478, 478);
const SHAPES_SPARC64_O2: (usize, usize, usize) = (506, 506, 506);
const SHAPES_REL_SPARC64_O2: (usize, usize, usize) = (79, 79, 79);

#[test]
fn funcs_sparc64_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("funcs_sparc64_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "funcs-sparc64-O2", import_elf, 478, &dist);
    aarch64_check(&cmp, FUNCS_SPARC64_O2, &[], "funcs-sparc64-O2");
}

#[test]
fn shapes_sparc64_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_sparc64_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "shapes-sparc64-O2", import_elf, 506, &dist);
    aarch64_check(&cmp, SHAPES_SPARC64_O2, &[], "shapes-sparc64-O2");
}

#[test]
fn shapes_relocatable_sparc64_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_relocatable_sparc64_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "shapes-sparc64-O2.o", import_elf, 79, &dist);
    aarch64_check(&cmp, SHAPES_REL_SPARC64_O2, &[], "shapes-sparc64-O2.o");
}

const SHAPES_REL_SPARC_O2: (usize, usize, usize) = (81, 81, 81);

#[test]
fn shapes_relocatable_sparc_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_relocatable_sparc_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "shapes-sparc-O2.o", import_elf, 81, &dist);
    aarch64_check(&cmp, SHAPES_REL_SPARC_O2, &[], "shapes-sparc-O2.o");
}

// ---- PowerPC jump-table switches (slice 24 round 12, task R): `switches.c` built for PowerPC 32 and 64 ----

/// `(total, exact, whitespace-insensitive)` of the executables; the switches compile to `lwzx`/`mtctr`/`bctr` tables.
/// Stock's decompiler fails on `dispatch8` and `dispatch_fall` of the big-endian 64-bit build (no golden C for them:
/// `No pcode could be generated` at the table address), so the golden has C for the other functions only.
const SWITCHES_PPC_O0: (usize, usize, usize) = (788, 788, 788);
const SWITCHES_PPC_O2: (usize, usize, usize) = (64, 64, 64);
const SWITCHES_PPC64LE_O2: (usize, usize, usize) = (61, 61, 61);
const SWITCHES_PPC64_O2: (usize, usize, usize) = (84, 84, 84);

#[test]
fn switches_ppc_o0_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("switches_ppc_o0_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "switches-ppc-O0", import_elf, 788, &dist);
    aarch64_check(&cmp, SWITCHES_PPC_O0, &["2fc3c_dispatch8", "2fd28_dispatch_offset", "2fe54_dispatch_fall", "2ff4c_classify_char"], "switches-ppc-O0");
}

#[test]
fn switches_ppc_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("switches_ppc_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "switches-ppc-O2", import_elf, 64, &dist);
    aarch64_check(&cmp, SWITCHES_PPC_O2, &["217d8_dispatch8", "21884_dispatch_offset", "21978_dispatch_fall", "219fc_classify_char"], "switches-ppc-O2");
}

#[test]
fn switches_ppc64le_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("switches_ppc64le_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "switches-ppc64le-O2", import_elf, 61, &dist);
    aarch64_check(&cmp, SWITCHES_PPC64LE_O2, &["1011848_.dispatch8", "10118e8_.dispatch_offset", "1011aa8_.dispatch_fall", "1011bb8_.classify_char"], "switches-ppc64le-O2");
}

#[test]
fn switches_ppc64_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("switches_ppc64_o2_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("elf", "switches-ppc64-O2", import_elf, 84, &dist);
    aarch64_check(&cmp, SWITCHES_PPC64_O2, &["10118e0_dispatch_offset", "1011b90_classify_char"], "switches-ppc64-O2");
}

// ---- Mach-O breadth (slice 24 round 13, task MO): MH_OBJECT, MH_DYLIB, universal and classes-x86_64 ----

/// The objects and dylibs have no `entry`, `main` is an ordinary symbol.
const SHAPES_MACHO_LIB_MUST_MATCH: [&str; 5] = ["_union_swap", "_nested_switch", "_dispatch", "_mul64", "_main"];

#[test]
fn shapes_macho_x86_64_o2_object_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_macho_x86_64_o2_object_c_against_the_stock_decompiler_window") else { return };
    macho_build_check("shapes-x86_64-O2.o", (34, 34, 34), &SHAPES_MACHO_LIB_MUST_MATCH, &dist);
}

#[test]
fn shapes_macho_arm64_o2_object_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_macho_arm64_o2_object_c_against_the_stock_decompiler_window") else { return };
    macho_build_check("shapes-arm64-O2.o", (34, 34, 34), &SHAPES_MACHO_LIB_MUST_MATCH, &dist);
}

#[test]
fn shapes_macho_x86_64_o2_dylib_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_macho_x86_64_o2_dylib_c_against_the_stock_decompiler_window") else { return };
    macho_build_check("libshapes-x86_64-O2.dylib", (34, 34, 34), &SHAPES_MACHO_LIB_MUST_MATCH, &dist);
}

#[test]
fn shapes_macho_arm64_o2_dylib_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_macho_arm64_o2_dylib_c_against_the_stock_decompiler_window") else { return };
    macho_build_check("libshapes-arm64-O2.dylib", (34, 34, 34), &SHAPES_MACHO_LIB_MUST_MATCH, &dist);
}

/// Stock Ghidra imports a universal file as its first slice (x86-64 here), so the golden is that slice's.
#[test]
fn shapes_macho_universal_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_macho_universal_o2_c_against_the_stock_decompiler_window") else { return };
    macho_build_check("shapes-universal-O2", (34, 34, 34), &SHAPES_MACHO_MUST_MATCH, &dist);
}

#[test]
fn classes_macho_x86_64_o2_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("classes_macho_x86_64_o2_c_against_the_stock_decompiler_window") else { return };
    macho_build_check("classes-x86_64-O2", (57, 57, 57), &["parseType", "___cxa_demangle", "entry"], &dist);
}

// ---- DWARF builds (slice 24 round 13, task DW): `shapes.c` and `classes.cpp` built with `-g` ----

/// [`compare_fixture`] over the golden functions `keep(entry, name)` accepts (the `-g` builds of `classes.cpp` for AArch64
/// and i386 hold the debug information of zig's libc++abi and libunwind too, which are compared only up to the first
/// function of `libc++abi`).
fn compare_fixture_where(fixture: &str, min_functions: usize, dist: &Path, keep: &dyn Fn(u64, &str) -> bool) -> Comparison {
    let imported = import_elf(&fixtures().join("elf").join(fixture), dist, AnalysisMode::Default).unwrap();
    let program = imported.live.as_ref().expect("a live program").program();
    // `GHIDRA_RS_C_ONLY=<substring>,<substring>` decompiles only the functions whose label contains one of them (triage).
    let only: Vec<String> = std::env::var("GHIDRA_RS_C_ONLY").map(|v| v.split(',').map(str::to_string).collect()).unwrap_or_default();
    let gold: Vec<_> = golden_c(&fixtures().join("elf").join(format!("{fixture}.ghidra-c")))
        .into_iter()
        .filter(|(e, n, _)| keep(*e, n) && (only.is_empty() || only.iter().any(|o| format!("{e:x}_{n}").contains(o.as_str()))))
        .collect();
    assert!(gold.len() >= min_functions || !only.is_empty(), "the golden C files are missing");
    let mut iface = DecompInterface::new();
    let mut options = DecompileOptions::new();
    options.set_proto_eval_model("default");
    assert!(iface.set_options(options));
    assert!(iface.open_program(program));
    assert!(iface.toggle_c_code(true));
    let (mut normalised, mut exact_names, mut different) = (0, Vec::new(), Vec::new());
    for (entry, name, stock) in &gold {
        let label = format!("{entry:x}_{name}");
        let res = iface.decompile_function_at(&code_address(program, *entry), 0, &DummyMonitor);
        if !res.decompile_completed() {
            eprintln!("{label} failed: {:?}", res.get_error_message());
            different.push(label);
            continue;
        }
        let ours = trimmed(res.get_c_code().unwrap_or_default());
        let stock = trimmed(stock);
        if ours == stock {
            exact_names.push(label);
            normalised += 1;
        } else {
            let d = diff(&ours, &stock);
            if squeezed(&ours) == squeezed(&stock) {
                normalised += 1;
                eprintln!("{label} (whitespace only)\n{d}");
            } else {
                eprintln!("{label}\n{d}");
                different.push(label);
            }
        }
    }
    eprintln!("{fixture} C output: {} of {} exact, {normalised} whitespace-insensitive", exact_names.len(), gold.len());
    Comparison { total: gold.len(), exact: exact_names, normalised, different }
}

/// The first function of zig's libc++abi in the `-g` builds of `classes.cpp`: what is below it is `classes.cpp` itself.
const DW_CLASSES_AARCH64_LIBRARY_START: u64 = 0x101b250;
const DW_CLASSES_I386_LIBRARY_START: u64 = 0x1c080;

/// The C of the `-g` builds of `shapes.c` and `classes.cpp` (the part of the zig `classes` builds that is `classes.cpp`
/// itself, below the first function of libc++abi) against stock Ghidra's, with the DWARF types, parameter and
/// variable names the analyzer gives. `(fixture, functions, the functions that still differ)`: an improvement
/// and a regression both fail. Every function of every `-g` build is exact. Two things made the last ones differ: the
/// `char[N]` format string DWARF gives a `printf` call (the variadic-signature analyzer did not see an array as a string, so a
/// `uint32_t` argument kept the zero extension to the argument register: `(ulong)(uint)v` where stock prints `v`), and the
/// float/double variable names of the i386 `shapes` `main` (stock numbers the variables by the order the `join` storage of
/// `ST0` was created in its session, which decompiled the earlier float function first; `DecompInterface` now keeps the join
/// records across the functions of a program).
#[test]
fn dw_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("dw_c_against_the_stock_decompiler_window") else { return };
    let pins: [(&str, usize, &[&str]); 10] = DW_C_PINS;
    for (fixture, total, different) in pins {
        let cmp = compare_fixture_where(fixture, 1, &dist, &|entry, _| match fixture {
            "classes-aarch64-O2-g" => entry < DW_CLASSES_AARCH64_LIBRARY_START,
            "classes-i386-O2-g" => entry < DW_CLASSES_I386_LIBRARY_START,
            _ => true,
        });
        if std::env::var_os("GHIDRA_RS_C_ONLY").is_some() {
            continue; // a triage run decompiles a subset: the pins do not apply
        }
        assert_eq!(cmp.total, total, "{fixture}");
        assert_eq!(cmp.different, different, "{fixture}: the functions that differ from stock Ghidra's C changed");
        assert_eq!(cmp.normalised, total - different.len(), "{fixture}: some functions differ only in whitespace");
    }
}

/// The functions of each `-g` build that print differently from stock (see `dw_c_against_the_stock_decompiler_window`).
const DW_C_PINS: [(&str, usize, &[&str]); 10] = [
    ("shapes-O0-g", 43, &[]),
    ("shapes-O2-g", 43, &[]),
    ("classes-O0-g", 183, &[]),
    ("classes-O2-g", 33, &[]),
    ("shapes-aarch64-O0-g", 40, &[]),
    ("shapes-aarch64-O2-g", 40, &[]),
    ("classes-aarch64-O2-g", 24, &[]),
    ("shapes-i386-O0-g", 39, &[]),
    ("shapes-i386-O2-g", 39, &[]),
    ("classes-i386-O2-g", 25, &[]),
];

// ---- Windows on ARM (slice 24 round 13, task WA): `zig cc -target {aarch64,thumb}-windows-gnu -O2` builds of funcs.c and shapes.c ----

/// `(total, exact, whitespace-insensitive)` floors of the Windows-on-ARM builds, as measured: the AArch64 and Thumb-2 (ARMNT) executables, DLLs and
/// COFF objects, decompiled after the default analysis and compared with the stock decompiler window's C. The objects print exactly as stock's; the
/// 17 to 21 differing functions of each image are the ones whose analysis differs (see `program_import::tests::WINDOWS_ARM_FIXTURES`).
const FUNCS_ARM64_O2_EXE: (usize, usize, usize) = (471, 450, 450);
const SHAPES_ARM64_O2_EXE: (usize, usize, usize) = (499, 478, 478);
const SHAPES_ARM64_O2_DLL: (usize, usize, usize) = (495, 474, 474);
const SHAPES_ARM64_O2_OBJ: (usize, usize, usize) = (34, 34, 34);
const FUNCS_ARMT_O2_EXE: (usize, usize, usize) = (359, 339, 339);
const SHAPES_ARMT_O2_EXE: (usize, usize, usize) = (396, 379, 379);
const SHAPES_ARMT_O2_DLL: (usize, usize, usize) = (389, 369, 369);
const SHAPES_ARMT_O2_OBJ: (usize, usize, usize) = (33, 33, 33);

#[test]
fn funcs_arm64_o2_exe_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("funcs_arm64_o2_exe_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("pe", "funcs-arm64-O2.exe", import_pe, 471, &dist);
    mips_check(&cmp, FUNCS_ARM64_O2_EXE, &[], "funcs-arm64-O2.exe");
}

#[test]
fn shapes_arm64_o2_exe_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_arm64_o2_exe_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("pe", "shapes-arm64-O2.exe", import_pe, 499, &dist);
    mips_check(&cmp, SHAPES_ARM64_O2_EXE, &[], "shapes-arm64-O2.exe");
}

#[test]
fn shapes_arm64_o2_dll_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_arm64_o2_dll_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("pe", "shapes-arm64-O2.dll", import_pe, 495, &dist);
    mips_check(&cmp, SHAPES_ARM64_O2_DLL, &[], "shapes-arm64-O2.dll");
}

#[test]
fn shapes_arm64_o2_obj_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_arm64_o2_obj_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("pe", "shapes-arm64-O2.obj", import_coff, 34, &dist);
    mips_check(&cmp, SHAPES_ARM64_O2_OBJ, &[], "shapes-arm64-O2.obj");
}

#[test]
fn funcs_armt_o2_exe_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("funcs_armt_o2_exe_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("pe", "funcs-armt-O2.exe", import_pe, 359, &dist);
    mips_check(&cmp, FUNCS_ARMT_O2_EXE, &[], "funcs-armt-O2.exe");
}

#[test]
fn shapes_armt_o2_exe_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_armt_o2_exe_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("pe", "shapes-armt-O2.exe", import_pe, 396, &dist);
    mips_check(&cmp, SHAPES_ARMT_O2_EXE, &[], "shapes-armt-O2.exe");
}

#[test]
fn shapes_armt_o2_dll_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_armt_o2_dll_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("pe", "shapes-armt-O2.dll", import_pe, 389, &dist);
    mips_check(&cmp, SHAPES_ARMT_O2_DLL, &[], "shapes-armt-O2.dll");
}

#[test]
fn shapes_armt_o2_obj_c_against_the_stock_decompiler_window() {
    let Some(dist) = require_ghidra_distribution("shapes_armt_o2_obj_c_against_the_stock_decompiler_window") else { return };
    let cmp = compare_fixture("pe", "shapes-armt-O2.obj", import_coff, 33, &dist);
    mips_check(&cmp, SHAPES_ARMT_O2_OBJ, &[], "shapes-armt-O2.obj");
}

// ---- 32-bit ARM and i386 breadth (slice 24 round 14, task A32): A32 and Thumb-2 executables, shared libraries, features.c and
// classes.cpp; `(total, exact, whitespace-insensitive)` floors per fixture, see `build.sh` ----

macro_rules! a32_c_test {
    ($name:ident, $fixture:expr, $min:expr, $pin:expr, $must_match:expr) => {
        #[test]
        fn $name() {
            let Some(dist) = require_ghidra_distribution(stringify!($name)) else { return };
            let cmp = compare_fixture("elf", $fixture, import_elf, $min, &dist);
            aarch64_check(&cmp, $pin, &$must_match, $fixture);
        }
    };
}

a32_c_test!(funcs_arm_o0_c_against_the_stock_decompiler_window, "funcs-arm-O0", 9, (9, 9, 9), []);
a32_c_test!(funcs_arm_o2_c_against_the_stock_decompiler_window, "funcs-arm-O2", 9, (9, 9, 9), []);
a32_c_test!(shapes_arm_o0_c_against_the_stock_decompiler_window, "shapes-arm-O0", 45, (45, 45, 45), []);
a32_c_test!(shapes_arm_o2_c_against_the_stock_decompiler_window, "shapes-arm-O2", 44, (44, 44, 44), []);
a32_c_test!(funcs_thumb2_o2_c_against_the_stock_decompiler_window, "funcs-thumb2-O2", 9, (9, 9, 9), []);
a32_c_test!(shapes_thumb2_o2_c_against_the_stock_decompiler_window, "shapes-thumb2-O2", 44, (44, 44, 44), []);
a32_c_test!(libshapes_arm_o2_so_c_against_the_stock_decompiler_window, "libshapes-arm-O2.so", 43, (43, 43, 43), []);
a32_c_test!(libshapes_thumb2_o2_so_c_against_the_stock_decompiler_window, "libshapes-thumb2-O2.so", 43, (43, 43, 43), []);
a32_c_test!(libshapes_i386_o2_so_c_against_the_stock_decompiler_window, "libshapes-i386-O2.so", 37, (37, 37, 37), []);
a32_c_test!(features_arm_o2_c_against_the_stock_decompiler_window, "features-arm-O2", 64, (64, 62, 62), []);
a32_c_test!(features_i386_o2_c_against_the_stock_decompiler_window, "features-i386-O2", 55, (55, 54, 54), []);
a32_c_test!(classes_arm_o2_c_against_the_stock_decompiler_window, "classes-arm-O2", 53, (53, 53, 53), []);
a32_c_test!(classes_i386_o2_c_against_the_stock_decompiler_window, "classes-i386-O2", 54, (54, 50, 50), []);

// ---- PDB debug info for PE (slice 24 round 15, task PX): shapes.c and classes.cpp linked with -g -gcodeview, the PDB beside the
// image, applied by the PDB Universal analyzer; `(total, exact, whitespace-insensitive)` floors, see `build.sh` ----

macro_rules! pdb_c_test {
    ($name:ident, $fixture:expr, $min:expr, $pin:expr, $must_match:expr) => {
        #[test]
        fn $name() {
            let Some(dist) = require_ghidra_distribution(stringify!($name)) else { return };
            let cmp = compare_fixture("pe", $fixture, import_pe, $min, &dist);
            aarch64_check(&cmp, $pin, &$must_match, $fixture);
        }
    };
}

// Round 17 (task FR2): a function pointer's `FunctionDefinition` reaches the decompiler with its prototype from the data symbols
// (`__do_global_dtors`' `_func___cdecl_void *`, `__mingw_raise_matherr`'s `_exception` out of the `stUserMathErr` call), and the
// data organization's `<size_alignment_map>` gives `ulong128` the alignment 16 (the AArch64 `__atomic_*_16` parameters take the
// even register pair x2:x3): every function of the three shapes builds is exact; classes.cpp's 34 others are C++ class naming
// (`this->field_0x8`, `__1::` and `::` scope prefixes, an enum warning) and not in this task's scope.
// With CM2 (DEFAULT conflict handler, member pointers, the enum warning) classes-pdb is measured together below.
pdb_c_test!(
    shapes_pdb_o2_c_against_the_stock_decompiler_window,
    "shapes-pdb-O2.exe",
    534,
    (534, 534, 534),
    ["1400022a0___do_global_dtors", "140002440___mingw_raise_matherr"]
);
pdb_c_test!(
    shapes_pdb_x86_o2_c_against_the_stock_decompiler_window,
    "shapes-pdb-x86-O2.exe",
    545,
    (545, 545, 545),
    ["402260___do_global_dtors", "402390___mingw_raise_matherr"]
);
pdb_c_test!(
    shapes_pdb_arm64_o2_c_against_the_stock_decompiler_window,
    "shapes-pdb-arm64-O2.exe",
    640,
    (640, 640, 640),
    ["1400020c0___do_global_dtors", "140004bdc___atomic_exchange_16", "140004ca8___atomic_store_16", "140005464___atomic_fetch_add_16"]
);
pdb_c_test!(
    classes_pdb_o2_c_against_the_stock_decompiler_window,
    "classes-pdb-O2.exe",
    915,
    (915, 909, 909),
    ["140002470___do_global_dtors", "140002610___mingw_raise_matherr"]
);

// ---- the markup path (U4a, task 1): `getCCodeMarkup` printed by `PrettyPrinter` is the C of `getDecompiledFunction` ----

/// Decompiles every golden function of `<dir>/<fixture>` and compares the C that `PrettyPrinter` prints from the
/// markup tree with `get_c_code()`, byte for byte. Returns `(functions compared, differing labels)`.
fn markup_against_text(dir: &str, fixture: &str, import: Importer, min_functions: usize, dist: &Path) -> (usize, Vec<String>) {
    use ghidra_rs::app::decompiler::PrettyPrinter;
    use ghidra_rs::program::model::symbol::IllegalCharCppTransformer;

    let imported = import(&fixtures().join(dir).join(fixture), dist, AnalysisMode::Default).unwrap();
    let program = imported.live.as_ref().expect("a live program").program();
    let gold = golden_c(&fixtures().join(dir).join(format!("{fixture}.ghidra-c")));
    assert!(gold.len() >= min_functions, "the golden C files are missing");
    let mut iface = DecompInterface::new();
    let mut options = DecompileOptions::new();
    options.set_proto_eval_model("default");
    assert!(iface.set_options(options));
    assert!(iface.open_program(program));
    assert!(iface.toggle_c_code(true));
    let (mut compared, mut different) = (0, Vec::new());
    for (entry, name, _) in &gold {
        let label = format!("{entry:x}_{name}");
        let res = iface.decompile_function_at(&code_address(program, *entry), 0, &DummyMonitor);
        let (Some(text), Some(markup)) = (res.get_c_code(), res.get_c_code_markup()) else {
            assert!(!res.decompile_completed(), "{label} completed without C or without markup");
            continue;
        };
        let printed = PrettyPrinter::without_function(markup, Some(Box::new(IllegalCharCppTransformer))).print();
        compared += 1;
        // `PrettyPrinter` starts with the line break of the function header and ends with a blank line; `get_c_code` has
        // never had the first and ends with one line break
        let printed = format!("{}\n", printed.c().replace("\r\n", "\n").trim_matches('\n'));
        if printed != text {
            eprintln!("{fixture} {label}\n{}", diff(&printed, text));
            different.push(label);
        }
    }
    eprintln!("{fixture}: {compared} functions compared, {} differ", different.len());
    (compared, different)
}

#[test]
fn the_markup_prints_the_same_c_as_the_text_path() {
    let Some(dist) = require_ghidra_distribution("the_markup_prints_the_same_c_as_the_text_path") else { return };
    let mut all_different = Vec::new();
    for (dir, fixture, import, min) in [
        ("elf", "funcs-O2", import_elf as Importer, 14),
        ("pe", "shapes-O2.exe", import_pe as Importer, 500),
        ("macho", "classes-arm64-O2", import_macho as Importer, 50),
        ("pe", "shapes-armt-O2.exe", import_pe as Importer, 396),
    ] {
        let (compared, different) = markup_against_text(dir, fixture, import, min, &dist);
        assert!(compared >= min, "{fixture}: only {compared} functions compared");
        all_different.extend(different.into_iter().map(|l| format!("{fixture}:{l}")));
    }
    assert!(all_different.is_empty(), "the markup prints different C for: {all_different:?}");
}
