//! The C++ data tests as an oracle for the expression printer: every x86-64 data-test function is
//! decompiled through the `decompile` root, its statements are printed one per line (the order
//! `emitBlockBasic` visits them, without the block structure, an `if` in front of each condition)
//! and the `<stringmatch>` requirements of the test file are evaluated on that text. Only the
//! requirements that need nothing but single statements can hold (declarations, block nesting and
//! `else` are the statement printer's), so the number that holds is reported and pinned from below.

use std::path::PathBuf;
use std::sync::Arc;

use slotmap::SlotMap;

use crate::app::plugin::processors::sleigh::sleigh_language_provider::{
    require_ghidra_distribution, SleighLanguageProvider,
};
use crate::decompiler::core::actions::{run_root, standard_database};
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

use super::PrintC;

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

/// Decompile the function at `entry` and print its statements, one per line.
fn statements(program: &dyn DecompilerProgram, entry: u64) -> Result<Vec<String>, String> {
    let mut arch = Architecture::from_program(program).map_err(|e| e.to_string())?;
    let mut types = factory_with_data_organization(&arch, program);
    let mut db = Database::new(false);
    let glb = db.attach_scope(Scope::new_internal(0, ""), None).map_err(|e| e.to_string())?;
    let code = arch.default_code_space();
    let addr = Address::new(code, entry);
    let mut adb = standard_database(&arch, Arc::new(NoFunctions), FlowOptions::default()).map_err(|e| e.to_string())?;
    let mut pr = PrintC::new(&arch, &types);
    let mut env = ProtoEnvMut::new(&mut arch, &mut db, &mut types);
    let mut fd = Funcdata::new(funcid(), "func", "func", glb, addr, None, 0, &mut env).map_err(|e| e.to_string())?;
    run_root(&mut adb, "decompile", &mut fd, &mut env).map_err(|e| e.to_string())?;
    let mut lines = Vec::new();
    let bblocks = fd.graph.bblocks();
    let blocks: Vec<_> = fd.graph.blocks.components(bblocks).to_vec();
    for bl in blocks {
        let ops: Vec<_> = fd.graph.blocks.iter_ops(bl, &fd.graph.ir.obank).collect();
        for op in ops {
            let o = &fd.graph.ir.obank[op];
            if o.not_printed() || o.code() == OpCode::CpuiBranch {
                continue;
            }
            if let Some(out) = o.output() {
                if fd.graph.ir.vbank[out].is_implied() {
                    continue;
                }
            }
            let is_cbranch = o.code() == OpCode::CpuiCbranch;
            let mut cx = fd.op_context(&mut env);
            let text = pr.print_expression(&mut cx, op).map_err(|e| format!("{e} printing {op:?}"))?;
            lines.push(if is_cbranch { format!("if {text}") } else { format!("{text};") });
        }
    }
    Ok(lines)
}

#[test]
fn the_statements_of_the_data_tests_meet_the_string_matches_that_need_only_expressions() {
    let Some(dist) = require_ghidra_distribution("the_statements_of_the_data_tests_meet_the_string_matches") else {
        return;
    };
    let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
    let (mut functions, mut printed, mut failures) = (0usize, 0usize, Vec::new());
    let (mut checked, mut passed) = (0usize, 0usize);
    let mut not_met = Vec::new();
    for file in datatest_files() {
        let name = file.file_name().unwrap().to_string_lossy().to_string();
        let mut collection = FunctionTestCollection::load_test(&file).unwrap();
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
        let mut output = String::new();
        for addr in entry_points(&collection, &program) {
            functions += 1;
            match statements(&program, addr.offset) {
                Ok(lines) => {
                    printed += 1;
                    for l in lines {
                        output.push_str(&l);
                        output.push('\n');
                    }
                }
                Err(e) => failures.push(format!("{name} at {:#x}: {e}", addr.offset)),
            }
        }
        for r in collection.evaluate_output(&output) {
            checked += 1;
            if r.passed {
                passed += 1;
            } else {
                not_met.push(format!("{name}: {}", r.name));
            }
        }
    }
    eprintln!("expression oracle: {printed}/{functions} functions printed; {passed}/{checked} string matches hold");
    for f in failures.iter().take(30) {
        eprintln!("  FAIL print {f}");
    }
    for f in not_met.iter().take(500) {
        eprintln!("  not met: {f}");
    }
    assert!(functions > 30, "only {functions} x86-64 functions found");
    assert!(failures.is_empty(), "{} functions could not be printed", failures.len());
    // what holds today is single statements over untyped storage; the rest needs P2's blocks,
    // declarations and the data-type information the XML images do not carry
    assert!(passed >= 35, "only {passed} of {checked} string matches hold");
}
