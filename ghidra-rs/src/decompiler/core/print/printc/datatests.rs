//! The C++ data tests as an oracle for the C printer: every x86-64 data-test function is
//! decompiled through the `decompile` root, printed as C by `docFunction` (declarations, blocks,
//! labels) and the `<stringmatch>` requirements of the test file are evaluated on that text, as
//! the C++ `FunctionTestCollection` does on the output of `print C`. The number that holds is
//! reported and pinned from below; what does not hold is classified in the test's report.
//!
//! The script's setup commands (`parse line`, `map addr`, `map fun`, `option`, `override`, ...) are
//! run by `core/testing/script.rs`; this file only decompiles the function a `decompile` names and
//! prints it.

use std::path::PathBuf;

use crate::app::plugin::processors::sleigh::sleigh_language_provider::{
    require_ghidra_distribution, SleighLanguageProvider,
};
use crate::decompiler::core::actions::{run_root, standard_database};
use crate::decompiler::core::arch::{Architecture, XmlTestProgram};
use crate::decompiler::core::comment::{comment_type, CommentDatabase};
use crate::decompiler::core::flow::FlowOptions;
use crate::decompiler::core::fspec::ProtoEnvMut;
use crate::decompiler::core::load_image::LoadImage;
use crate::decompiler::core::testing::world::ScriptWorld;
use crate::decompiler::core::testing::{
    apply_program_commands, decompile_points, decompile_steps, DecompilePoint, FunctionTestCollection,
};
use crate::program::util::default_language_service::DefaultLanguageService;

use super::PrintC;

/// The data tests of the released decompiler that `orig_src` does not have, and that pin ported behavior.
const RELEASE_ONLY_TESTS: [&str; 1] = ["ifnoexit.xml"];

/// The data test files: those of `orig_src`, each replaced by the same file of the Ghidra release at `dist` when
/// the release has one (the release's decompiler made the goldens and its string matches follow its behavior,
/// e.g. `BlockIfNoExit` reorders the bodies of an if whose two arms both exit), and the release-only tests of
/// [`RELEASE_ONLY_TESTS`].
fn datatest_files(dist: &std::path::Path) -> Vec<PathBuf> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("orig_src/Ghidra/Features/Decompiler/src/decompile/datatests");
    let release = dist.join("Ghidra/Features/Decompiler/src/decompile/datatests");
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("orig_src datatests directory")
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "xml"))
        .map(|p| {
            let newer = release.join(p.file_name().unwrap());
            if newer.is_file() {
                newer
            } else {
                p
            }
        })
        .collect();
    for name in RELEASE_ONLY_TESTS {
        let extra = release.join(name);
        if extra.is_file() {
            files.push(extra);
        }
    }
    files.sort();
    files
}

/// Does the script print raw p-code (`print raw`), and does it print C (`print C`)?
fn print_kinds(commands: &[String]) -> (bool, bool) {
    let (mut raw, mut c) = (false, false);
    for command in commands {
        let words: Vec<&str> = command.split_whitespace().collect();
        match words.as_slice() {
            ["print", "raw" | "R", ..] => raw = true,
            ["print", "C", ..] => c = true,
            _ => {}
        }
    }
    (raw, c)
}

/// Decompile the function of the `decompile` at `point` and print it as C (`print C` after `decompile`).
///
/// A `decompile` that follows an earlier one of the same function decompiles again after the edits
/// to the first result's symbols (`rename`, `retype`), as `IfcDecompile` does on the same function
/// (it clears the old analysis, which keeps the locked symbols); `force varnode` that follows the
/// `decompile` is carried out on its result before it is printed.
fn function_text(program: &XmlTestProgram, commands: &[String], point: &DecompilePoint) -> Result<String, String> {
    let steps = decompile_steps(program, commands, point);
    let mut world = ScriptWorld::build(program, commands, point)?;
    let mut fd = world.create_function()?;
    let mut adb = standard_database(&world.arch, world.setup.flow_functions(), FlowOptions::default()).map_err(|e| e.to_string())?;
    let mut pr = PrintC::new(&world.arch, &world.types);
    for option in world.setup.print_options() {
        if option.name == "integerformat" {
            pr.lang.set_integer_format(option.params.first().map_or("", String::as_str)).map_err(|e| e.to_string())?;
        }
    }
    let mut env = ProtoEnvMut::new(&mut world.arch, &mut world.db, &mut world.types);
    for edits in &steps.history {
        run_root(&mut adb, "decompile", &mut fd, &mut env).map_err(|e| e.to_string())?;
        for edit in edits {
            world.setup.apply_edit(edit, &mut fd, &mut env).map_err(|e| format!("{edit}: {e}"))?;
        }
        fd.clear(&mut env).map_err(|e| e.to_string())?; // `Architecture::clearAnalysis`
        fd.clear_warnings();
    }
    run_root(&mut adb, "decompile", &mut fd, &mut env).map_err(|e| e.to_string())?;
    for edit in &steps.after {
        world.setup.apply_edit(edit, &mut fd, &mut env).map_err(|e| format!("{edit}: {e}"))?;
    }
    let mut comments = CommentDatabase::new_internal();
    for c in world.setup.instruction_comments() {
        comments.add_comment(comment_type::USER2, c.function, c.address, c.text.as_str());
    }
    // the function's own warnings (`Funcdata::warning` / `warningHeader`) are comments of the
    // architecture's comment database in C++, printed with the function
    for w in fd.warnings() {
        let tp = if w.header { comment_type::WARNINGHEADER } else { comment_type::WARNING };
        comments.add_comment_no_duplicate(tp, point.entry, w.addr, &w.text);
    }
    pr.set_comments(comments);
    // only what a `print` after this `decompile` asks for is printed (a script with no `print`
    // at all is taken to want the C)
    let (script_raw, script_c) = print_kinds(commands);
    let (print_raw, print_c) = if script_raw || script_c { (steps.print_raw, steps.print_c) } else { (false, true) };
    // GHIDRA_RS_DATATEST_RAW adds the p-code to the text, to see why a requirement is not met
    let print_raw = print_raw || std::env::var_os("GHIDRA_RS_DATATEST_RAW").is_some();
    let mut text = String::new();
    if print_c {
        let mut cx = fd.op_context(&mut env);
        text.push_str(&pr.doc_function(&mut cx).map_err(|e| format!("{e} printing the function"))?);
    }
    if print_raw {
        fd.print_raw(&mut env, &pr.ops, &mut text).map_err(|e| format!("{e} printing the raw p-code"))?;
    }
    Ok(text)
}

#[test]
fn the_printed_data_test_functions_meet_the_string_matches() {
    let Some(dist) = require_ghidra_distribution("the_printed_data_test_functions_meet_the_string_matches") else {
        return;
    };
    let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
    let (mut functions, mut printed, mut failures) = (0usize, 0usize, Vec::new());
    let (mut checked, mut passed) = (0usize, 0usize);
    let mut not_met = Vec::new();
    let mut by_file: std::collections::BTreeMap<String, (usize, usize)> = std::collections::BTreeMap::new();
    let dump = std::env::var("GHIDRA_RS_DATATEST_DUMP").ok();
    for file in datatest_files(&dist) {
        let name = file.file_name().unwrap().to_string_lossy().to_string();
        let mut collection = FunctionTestCollection::load_test(&file).unwrap();
        if !collection.image().arch_type().starts_with("x86:LE:64") {
            continue;
        }
        let image = FunctionTestCollection::load_test(&file).unwrap().into_image();
        let Ok(mut program) = XmlTestProgram::from_image(&service, image) else { continue };
        apply_program_commands(&mut program, collection.commands()).unwrap();
        if Architecture::from_program(&program).is_err() {
            continue;
        }
        let mut output = String::new();
        for point in decompile_points(&program, collection.commands()) {
            functions += 1;
            match function_text(&program, collection.commands(), &point) {
                Ok(text) => {
                    printed += 1;
                    output.push_str(&text);
                }
                Err(e) => failures.push(format!("{name} at {:#x}: {e}", point.entry.offset)),
            }
        }
        if dump.as_deref().is_some_and(|d| d.split(',').any(|d| name.contains(d))) {
            eprintln!("---- {name} ----");
            eprintln!("{output}");
        }
        for r in collection.evaluate_output(&output) {
            checked += 1;
            let entry = by_file.entry(name.clone()).or_default();
            entry.0 += 1;
            if r.passed {
                passed += 1;
                entry.1 += 1;
            } else {
                not_met.push(format!("{name}: {}", r.name));
            }
        }
    }
    eprintln!("C printer oracle: {printed}/{functions} functions printed; {passed}/{checked} string matches hold");
    for (file, (total, ok)) in &by_file {
        if ok != total {
            eprintln!("  file [{file}]: {ok}/{total} hold");
        }
    }
    for f in failures.iter().take(30) {
        eprintln!("  FAIL print {f}");
    }
    for f in not_met.iter().take(500) {
        eprintln!("  not met: {f}");
    }
    assert!(functions > 30, "only {functions} x86-64 functions found");
    // every function prints (ptrtoarray.xml at 0x10129d once failed: `checkArrayDeref` asked the
    // factory, not the symbol table, for the sub-type of a spacebase pointer)
    assert!(failures.is_empty(), "functions that could not be printed: {failures:?}");
    // every file but the three that still miss holds in full (inlining, `rename`/`retype`, `force varnode`,
    // relative pointers, unions, stack/heap strings: see docs/decompiler-shapes.md, I1)
    let still_short = ["heapstring.xml", "revisit.xml", "stackstring.xml"];
    let broken: Vec<_> = by_file
        .iter()
        .filter(|(file, (total, ok))| ok != total && !still_short.contains(&file.as_str()))
        .collect();
    assert!(broken.is_empty(), "files that held in full no longer do: {broken:?}");
    // the floor: what holds today; the classification of the rest is in docs/decompiler-shapes.md
    assert!(passed >= 558, "only {passed} of {checked} string matches hold");
}
