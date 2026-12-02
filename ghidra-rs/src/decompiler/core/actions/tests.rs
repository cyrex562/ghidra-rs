//! Tests of the base actions: the whole pipeline over the x86-64 data-test functions.

use std::path::PathBuf;
use std::sync::Arc;

use slotmap::SlotMap;

use crate::app::plugin::processors::sleigh::sleigh_language_provider::{
    require_ghidra_distribution, SleighLanguageProvider,
};
use crate::decompiler::core::address::Address;
use crate::decompiler::core::arch::{Architecture, DecompilerProgram, XmlTestProgram};
use crate::decompiler::core::database::{Database, FuncId, Scope};
use crate::decompiler::core::flow::{FlowOptions, NoFunctions};
use crate::decompiler::core::fspec::tests::factory_with_data_organization;
use crate::decompiler::core::fspec::ProtoEnvMut;
use crate::decompiler::core::funcdata::Funcdata;
use crate::decompiler::core::load_image::LoadImage;
use crate::decompiler::core::testing::{FunctionTestCollection, ScriptFunction};
use crate::decompiler::opcodes::op_code::OpCode;
use crate::program::util::default_language_service::DefaultLanguageService;

use super::{run_root, standard_database};

fn funcid() -> FuncId {
    let mut m: SlotMap<FuncId, ()> = SlotMap::with_key();
    m.insert(())
}

fn datatest_files() -> Vec<PathBuf> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("orig_src/Ghidra/Features/Decompiler/src/decompile/datatests");
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("orig_src datatests directory")
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "xml"))
        .collect();
    files.sort();
    files
}

/// The entry points a test's script names that its image knows.
fn entry_points(c: &FunctionTestCollection, program: &XmlTestProgram) -> Vec<Address> {
    let mapped = |address: &str| {
        let offset = address.strip_prefix("r0x").and_then(|h| u64::from_str_radix(h, 16).ok())?;
        Some(Address::new(program.space_by_name("ram")?, offset))
    };
    let functions = c.script_functions();
    let mut found = Vec::new();
    let mut loaded = false;
    for f in &functions {
        if let ScriptFunction::Load(name) = f {
            loaded = true;
            let symbol = program.image().symbols().find(|s| &s.name == name).map(|s| s.address);
            let declared = functions.iter().find_map(|g| match g {
                ScriptFunction::Map { address, name: n, .. } if n == name => mapped(address),
                _ => None,
            });
            found.extend(symbol.or(declared));
        }
    }
    if !loaded {
        for f in &functions {
            if let ScriptFunction::Map { address, no_code: false, .. } = f {
                found.extend(mapped(address));
            }
        }
    }
    found
}

/// The outcome of running a root over one function: the number of live ops left, or the failure.
struct Outcome {
    ops: usize,
    skipped: Vec<String>,
    /// How many times each of the double-precision rules applied.
    double_rules: [u32; 4],
}

/// The names of the rules of `double.cc`, in the order of [`Outcome::double_rules`].
const DOUBLE_RULES: [&str; 4] = ["doublein", "doubleout", "doubleload", "doublestore"];

/// Run `root` over the function at `entry` of `program`; `after` inspects the result.
fn decompile<R>(
    program: &dyn DecompilerProgram,
    entry: u64,
    root: &str,
    after: impl FnOnce(&mut Funcdata, &ProtoEnvMut<'_, '_>) -> R,
) -> Result<(Outcome, R), String> {
    let mut arch = Architecture::from_program(program).map_err(|e| e.to_string())?;
    let mut types = factory_with_data_organization(&arch, program);
    let mut db = Database::new(false);
    let glb = db.attach_scope(Scope::new_internal(0, ""), None).map_err(|e| e.to_string())?;
    let code = arch.default_code_space();
    let addr = Address::new(code, entry);
    let mut adb = standard_database(&arch, Arc::new(NoFunctions), FlowOptions::default()).map_err(|e| e.to_string())?;
    let mut env = ProtoEnvMut::new(&mut arch, &mut db, &mut types);
    let mut fd = Funcdata::new(funcid(), "func", "func", glb, addr, None, 0, &mut env).map_err(|e| e.to_string())?;
    let report = run_root(&mut adb, root, &mut fd, &mut env).map_err(|e| e.to_string())?;
    let ops = fd.ops_alive().count();
    let mut double_rules = [0u32; 4];
    if let Some(root_action) = adb.get_current() {
        for (slot, name) in double_rules.iter_mut().zip(DOUBLE_RULES) {
            *slot = root_action.get_sub_rule(name).map_or(0, |r| r.base().num_apply());
        }
    }
    let r = after(&mut fd, &env);
    Ok((Outcome { ops, skipped: report.skipped, double_rules }, r))
}

/// What parameter recovery found for a function: the number of input parameters and whether it has a
/// return value.
#[derive(Clone, Copy, Debug, Default)]
struct Recovered {
    params: usize,
    has_output: bool,
    calls: usize,
    calls_still_active: usize,
}

fn recovered(fd: &Funcdata, env: &ProtoEnvMut<'_, '_>) -> Recovered {
    let view = env.view();
    let pe = view.params();
    let proto = fd.func_proto();
    let has_output = proto
        .output()
        .is_some_and(|o| view.types.get(o.ty(pe)).metatype() != crate::decompiler::core::types::Metatype::Void);
    let calls = fd.call_spec_ids().len();
    let calls_still_active = fd
        .call_spec_ids()
        .iter()
        .filter(|&&c| fd.call_spec(c).is_some_and(|s| s.is_input_active() || s.is_output_active()))
        .count();
    Recovered { params: proto.num_params(view.db), has_output, calls, calls_still_active }
}

/// Check the SSA properties of a finished function: the graph is consistent, every op is in a block,
/// and every read of a heritaged space is defined or an input.
fn check_ssa(fd: &Funcdata, env: &ProtoEnvMut<'_, '_>) -> Result<Recovered, String> {
    fd.graph.ir.verify_integrity().map_err(|e| e.to_string())?;
    let spaces = env.arch.spaces();
    let (obank, vbank) = (&fd.graph.ir.obank, &fd.graph.ir.vbank);
    for op in fd.ops_alive() {
        let o = &obank[op];
        if o.parent().is_none() {
            return Err("live op without a block".into());
        }
        for inp in o.inputs().iter().flatten() {
            let v = &vbank[*inp];
            if !spaces.space(v.space()).is_heritaged() || v.is_annotation() || v.is_constant() {
                continue;
            }
            if !(v.is_written() || v.is_input()) {
                return Err(format!("free read of {:?} in {:?}", v.addr(), o.code()));
            }
        }
    }
    Ok(recovered(fd, env))
}

#[test]
fn the_roots_run_over_the_x86_64_functions_of_the_data_tests() {
    let Some(dist) = require_ghidra_distribution("the_roots_run_over_the_x86_64_functions_of_the_data_tests") else {
        return;
    };
    let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
    for root in ["jumptable", "decompile"] {
        let (mut functions, mut completed, mut ops_total, mut fully_structured) = (0usize, 0usize, 0usize, 0usize);
        let mut totals = Recovered::default();
        let (mut with_params, mut with_output) = (0usize, 0usize);
        let mut failures: Vec<String> = Vec::new();
        let mut skipped: Vec<String> = Vec::new();
        for file in datatest_files() {
            let name = file.file_name().unwrap().to_string_lossy().to_string();
            let collection = FunctionTestCollection::load_test(&file).unwrap();
            if !collection.image().arch_type().starts_with("x86:LE:64") {
                continue;
            }
            let image = FunctionTestCollection::load_test(&file).unwrap().into_image();
            let Ok(mut program) = XmlTestProgram::from_image(&service, image) else { continue };
            for c in collection.script_contexts() {
                program.set_context(&c.name, c.value, &c.space, c.first, c.last).unwrap();
            }
            if Architecture::from_program(&program).is_err() {
                continue;
            }
            for addr in entry_points(&collection, &program) {
                functions += 1;
                let check = |fd: &mut Funcdata, env: &ProtoEnvMut<'_, '_>| -> Result<(Recovered, usize), String> {
                    let r = check_ssa(fd, env)?;
                    if root != "decompile" {
                        return Ok((r, 0));
                    }
                    // the whole decompile root: the variables are consistent and the control flow is structured
                    fd.verify_high_covers().map_err(|e| format!("verify_high_covers: {e}"))?;
                    let top = fd.graph.blocks.graph_size(fd.structure());
                    if top == 0 {
                        return Err("no structured block tree".into());
                    }
                    Ok((r, top))
                };
                match decompile(&program, addr.offset, root, check) {
                    Ok((out, Ok((r, top)))) => {
                        completed += 1;
                        ops_total += out.ops;
                        skipped = out.skipped;
                        totals.params += r.params;
                        totals.calls += r.calls;
                        totals.calls_still_active += r.calls_still_active;
                        with_params += usize::from(r.params > 0);
                        with_output += usize::from(r.has_output);
                        if top == 1 {
                            fully_structured += 1;
                        }
                    }
                    Ok((_, Err(e))) => failures.push(format!("{name} at {:#x}: SSA check: {e}", addr.offset)),
                    Err(e) => failures.push(format!("{name} at {:#x}: {e}", addr.offset)),
                }
            }
        }
        eprintln!(
            "root {root}: {completed}/{functions} x86-64 data-test functions completed, {ops_total} ops left, {fully_structured} collapsed to one block; skipped classes: {skipped:?}"
        );
        if root == "decompile" {
            eprintln!(
                "  parameter recovery: {with_params}/{completed} functions with parameters ({} in all), {with_output} with a                  return value; {} calls, {} still gathering parameters or a return value",
                totals.params, totals.calls, totals.calls_still_active
            );
        }
        for f in failures.iter().take(40) {
            eprintln!("  FAIL {f}");
        }
        assert!(functions > 30, "only {functions} x86-64 functions found");
        assert!(failures.is_empty(), "{} failures for root {root}", failures.len());
    }
}

/// The string data-tests (`stackstring`, `heapstring`) decompile completely with the string rules
/// (`RuleStringCopy`, `RuleStringStore`) registered; reports how many string-copy user-ops they
/// built. The script's `parse line` and `map addr` commands (the structure and array symbols the
/// rules need) are not applied by this harness, so the count is what the data-flow alone gives.
#[test]
fn the_string_data_tests_run_with_the_constant_sequence_rules() {
    use crate::decompiler::core::userop::{BUILTIN_MEMCPY, BUILTIN_STRNCPY, BUILTIN_WCSNCPY};
    let Some(dist) = require_ghidra_distribution("the_string_data_tests_run_with_the_constant_sequence_rules") else {
        return;
    };
    let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
    let (mut functions, mut copies) = (0usize, 0usize);
    let mut failures: Vec<String> = Vec::new();
    for file in datatest_files() {
        let name = file.file_name().unwrap().to_string_lossy().to_string();
        if name != "stackstring.xml" && name != "heapstring.xml" {
            continue;
        }
        let collection = FunctionTestCollection::load_test(&file).unwrap();
        let image = FunctionTestCollection::load_test(&file).unwrap().into_image();
        let Ok(mut program) = XmlTestProgram::from_image(&service, image) else { continue };
        for c in collection.script_contexts() {
            program.set_context(&c.name, c.value, &c.space, c.first, c.last).unwrap();
        }
        for addr in entry_points(&collection, &program) {
            functions += 1;
            let count = |fd: &mut Funcdata, _env: &ProtoEnvMut<'_, '_>| -> usize {
                fd.ops_alive()
                    .filter(|&op| {
                        let o = &fd.graph.ir.obank[op];
                        o.code() == OpCode::CpuiCallother
                            && o.input(0).is_some_and(|v| {
                                let v = &fd.graph.ir.vbank[v];
                                v.is_constant()
                                    && [BUILTIN_MEMCPY, BUILTIN_STRNCPY, BUILTIN_WCSNCPY].contains(&(v.offset() as u32))
                            })
                    })
                    .count()
            };
            match decompile(&program, addr.offset, "decompile", count) {
                Ok((_, n)) => copies += n,
                Err(e) => failures.push(format!("{name} at {:#x}: {e}", addr.offset)),
            }
        }
    }
    eprintln!("string data tests: {functions} functions decompiled, {copies} string-copy user-ops built");
    for f in &failures {
        eprintln!("  FAIL {f}");
    }
    assert!(functions > 0, "no string data-test functions found");
    assert!(failures.is_empty(), "{} failures", failures.len());
}

/// Expected failures of the all-architecture sweep: `(data test file, entry offset)` and the reason.
/// The test asserts this list is exact, so a fix or a new failure shows up.
const SWEEP_EXPECTED_FAILURES: &[(&str, u64, &str)] = &[];

/// Languages of the data tests that the sweep could not load (not provided by the distribution).
const SWEEP_UNAVAILABLE_ARCHS: &[&str] = &[
    // a language of the test suite itself (skipnext2.xml's Toy language), not provided by Ghidra
    "Toy:BE:32:builder.align2:default",
    // retstruct.xml: the compiler spec of x86:LE:32:default is called `windows`; `win` names none
    "x86:LE:32:default:win",
];

#[test]
fn the_decompile_root_runs_over_every_architecture_of_the_data_tests() {
    let Some(dist) = require_ghidra_distribution("the_decompile_root_runs_over_every_architecture_of_the_data_tests") else {
        return;
    };
    let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
    // per architecture: (functions, completed, collapsed to one block)
    let mut per_arch: std::collections::BTreeMap<String, (usize, usize, usize)> = Default::default();
    let mut failures: Vec<(String, u64, String)> = Vec::new();
    // per data test file: the applications of the double-precision rules
    let mut double_fired: Vec<(String, [u32; 4])> = Vec::new();
    let mut unavailable: std::collections::BTreeSet<String> = Default::default();
    for file in datatest_files() {
        let name = file.file_name().unwrap().to_string_lossy().to_string();
        let collection = FunctionTestCollection::load_test(&file).unwrap();
        let arch_name = collection.image().arch_type().to_string();
        let image = FunctionTestCollection::load_test(&file).unwrap().into_image();
        let Ok(mut program) = XmlTestProgram::from_image(&service, image) else {
            unavailable.insert(arch_name);
            continue;
        };
        for c in collection.script_contexts() {
            program.set_context(&c.name, c.value, &c.space, c.first, c.last).unwrap();
        }
        if Architecture::from_program(&program).is_err() {
            unavailable.insert(arch_name);
            continue;
        }
        for addr in entry_points(&collection, &program) {
            let entry = per_arch.entry(arch_name.clone()).or_default();
            entry.0 += 1;
            let check = |fd: &mut Funcdata, env: &ProtoEnvMut<'_, '_>| -> Result<usize, String> {
                check_ssa(fd, env)?;
                fd.verify_high_covers().map_err(|e| format!("verify_high_covers: {e}"))?;
                let top = fd.graph.blocks.graph_size(fd.structure());
                if top == 0 {
                    return Err("no structured block tree".into());
                }
                Ok(top)
            };
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| decompile(&program, addr.offset, "decompile", check)));
            match result {
                Ok(Ok((out, Ok(top)))) => {
                    entry.1 += 1;
                    entry.2 += usize::from(top == 1);
                    if out.double_rules.iter().any(|&n| n > 0) {
                        double_fired.push((name.clone(), out.double_rules));
                    }
                }
                Ok(Ok((_, Err(e)))) => failures.push((name.clone(), addr.offset, format!("check: {e}"))),
                Ok(Err(e)) => failures.push((name.clone(), addr.offset, e)),
                Err(_) => failures.push((name.clone(), addr.offset, "panic".into())),
            }
        }
    }
    for (arch, (n, ok, one)) in &per_arch {
        eprintln!("sweep {arch}: {ok}/{n} completed, {one} collapsed to one block");
    }
    eprintln!("sweep unavailable languages: {unavailable:?}");
    for (f, n) in &double_fired {
        eprintln!("  double rules applied in {f}: doublein={} doubleout={} doubleload={} doublestore={}", n[0], n[1], n[2], n[3]);
    }
    for (f, a, e) in &failures {
        eprintln!("  FAIL {f} at {a:#x}: {e}");
    }
    let actual: Vec<(String, u64)> = failures.iter().map(|(f, a, _)| (f.clone(), *a)).collect();
    let expected: Vec<(String, u64)> = SWEEP_EXPECTED_FAILURES.iter().map(|(f, a, _)| (f.to_string(), *a)).collect();
    assert_eq!(actual, expected, "the failure list of the sweep changed");
    // the double-precision rules (`double.cc`) do their work on the 64-bit-on-32-bit-registers tests
    for file in ["doublemove.xml", "modulo.xml", "divopt.xml"] {
        assert!(double_fired.iter().any(|(f, n)| f == file && n[0] > 0), "RuleDoubleIn never applied in {file}");
    }
    let unavailable: Vec<String> = unavailable.into_iter().collect();
    assert_eq!(unavailable, SWEEP_UNAVAILABLE_ARCHS.iter().map(|s| s.to_string()).collect::<Vec<_>>());
}

#[test]
fn opcode_import_is_used() {
    // keeps the OpCode import honest for the next tests
    assert_ne!(OpCode::CpuiCopy, OpCode::CpuiReturn);
}
