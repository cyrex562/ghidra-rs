//! The C that `DecompInterface` prints for the ELF fixture `funcs-O0`, against the C that stock
//! Ghidra 12.2's decompiler prints for the same functions
//! (`ghidra-rs/tests/fixtures/elf/funcs-O0.ghidra-c/<entry>_<name>.c`, written by
//! `scripts/fixtures/gen_decompiler_golden.sh`, which runs `DecompInterface.decompileFunction` in
//! headless mode and keeps `getDecompiledFunction().getC()`). The PE fixtures (`pe/funcs-O0.exe`,
//! `pe/funcs-O2.exe`, about 500 functions each) are compared the same way, through the same helpers.

use std::path::{Path, PathBuf};

use ghidra_rs::app::decompiler::DecompInterface;
use ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution;
use ghidra_rs::decompiler::core::address::Address as CoreAddress;
use ghidra_rs::decompiler::core::arch::{Architecture, ProgramDbDecompilerProgram};
use ghidra_rs::program::database::ProgramDB;
use ghidra_rs::program::model::address::Address;
use ghidra_rs::util::task::DummyMonitor;
use ghidra_ui_model::program_import::{import_elf, import_pe, AnalysisMode};

fn fixtures() -> PathBuf {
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
const PE_O0_EXACT_FLOOR: usize = 496;
/// Functions of `pe/funcs-O0.exe` whose C is stock's up to whitespace.
const PE_O0_NORMALISED_FLOOR: usize = 496;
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
    eprintln!("different: {}", cmp.different.len());
    for label in PE_O0_MUST_MATCH {
        assert!(cmp.exact.iter().any(|n| n == label), "{label} no longer prints exactly as stock Ghidra's");
    }
    assert!(cmp.exact.len() >= PE_O0_EXACT_FLOOR, "only {} of {} functions print exactly as stock Ghidra's", cmp.exact.len(), cmp.total);
    assert!(cmp.normalised >= PE_O0_NORMALISED_FLOOR, "only {} functions print as stock Ghidra's up to whitespace", cmp.normalised);
}

/// Functions of `pe/funcs-O2.exe` whose C is exactly stock's (a floor; raise it as the printer improves).
const PE_O2_EXACT_FLOOR: usize = 497;
/// Functions of `pe/funcs-O2.exe` whose C is stock's up to whitespace.
const PE_O2_NORMALISED_FLOOR: usize = 497;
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
const SHAPES_PE_O0: (usize, usize, usize, usize) = (532, 525, 525, 38);
const SHAPES_PE_O2: (usize, usize, usize, usize) = (532, 517, 517, 38);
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
