//! The C that `DecompInterface` prints for the ELF fixture `funcs-O0`, against the C that stock
//! Ghidra 12.2's decompiler prints for the same functions
//! (`ghidra-rs/tests/fixtures/elf/funcs-O0.ghidra-c/<entry>_<name>.c`, written by
//! `scripts/fixtures/gen_decompiler_golden.sh`, which runs `DecompInterface.decompileFunction` in
//! headless mode and keeps `getDecompiledFunction().getC()`).

use std::path::{Path, PathBuf};

use ghidra_rs::app::decompiler::DecompInterface;
use ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution;
use ghidra_rs::decompiler::core::address::Address as CoreAddress;
use ghidra_rs::decompiler::core::arch::{Architecture, ProgramDbDecompilerProgram};
use ghidra_rs::program::database::ProgramDB;
use ghidra_rs::program::model::address::Address;
use ghidra_rs::util::task::DummyMonitor;
use ghidra_ui_model::program_import::{import_elf, AnalysisMode};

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

/// Decompiles every function of `elf/<fixture>` and compares the C with `elf/<fixture>.ghidra-c`.
/// Returns `(total, exact names, whitespace-insensitive count)` and prints each mismatch.
fn compare_fixture(fixture: &str, dist: &Path) -> (usize, Vec<String>, usize) {
    let imported = import_elf(&fixtures().join("elf").join(fixture), dist, AnalysisMode::Default).unwrap();
    let program = imported.live.as_ref().expect("a live program").program();
    let gold = golden_c(&fixtures().join("elf").join(format!("{fixture}.ghidra-c")));
    assert!(gold.len() >= 14, "the golden C files are missing");
    let mut iface = DecompInterface::new();
    assert!(iface.open_program(program));
    assert!(iface.toggle_c_code(true));
    let (mut normalised, mut exact_names) = (0, Vec::new());
    for (entry, name, stock) in &gold {
        let res = iface.decompile_function_at(&code_address(program, *entry), 0, &DummyMonitor);
        assert!(res.decompile_completed(), "{name} failed: {:?}", res.get_error_message());
        let ours = trimmed(res.get_c_code().unwrap_or_default());
        let stock = trimmed(stock);
        if ours == stock {
            exact_names.push(name.clone());
            normalised += 1;
        } else if squeezed(&ours) == squeezed(&stock) {
            normalised += 1;
            eprintln!("{name} (whitespace only)\n{}", diff(&ours, &stock));
        } else {
            eprintln!("{name}\n{}", diff(&ours, &stock));
        }
    }
    eprintln!("{fixture} C output: {} of {} exact, {normalised} whitespace-insensitive", exact_names.len(), gold.len());
    (gold.len(), exact_names, normalised)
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
    let (_, exact_names, normalised) = compare_fixture("funcs-O2", &dist);
    for name in O2_MUST_MATCH {
        assert!(exact_names.iter().any(|n| n == name), "{name} no longer prints exactly as stock Ghidra's");
    }
    assert!(exact_names.len() >= O2_EXACT_FLOOR, "only {} functions print exactly as stock Ghidra's", exact_names.len());
    assert!(normalised >= O2_NORMALISED_FLOOR, "only {normalised} functions print as stock Ghidra's up to whitespace");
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
