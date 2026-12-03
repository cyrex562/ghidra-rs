//! Tests of the `parse line` grammar and the console commands that set up a data test.
//!
//! The tests that need a compiled language use the installed Ghidra distribution and skip (with a
//! message) without one.

use std::path::PathBuf;

use crate::app::plugin::processors::sleigh::sleigh_language_provider::{
    require_ghidra_distribution, SleighLanguageProvider,
};
use crate::decompiler::core::address::Address;
use crate::decompiler::core::arch::{Architecture, XmlTestProgram};
use crate::decompiler::core::database::{Database, Scope, SymbolKind};
use crate::decompiler::core::flow::FlowFunctions;
use crate::decompiler::core::fspec::tests::factory_with_data_organization;
use crate::decompiler::core::fspec::{PrototypePieces, ProtoEnvMut};
use crate::decompiler::core::load_image_xml::LoadImageXml;
use crate::decompiler::core::testing::c_parse::{parse_c, parse_protopieces, parse_type, ParsedLine};
use crate::decompiler::core::testing::world::ScriptWorld;
use crate::decompiler::core::testing::{
    apply_program_commands, decompile_points, decompile_steps, DecompilePoint, FunctionTestCollection, ScriptError,
    ScriptSetup,
};
use crate::decompiler::core::types::{DatatypeKind, Metatype, TypeFactory};
use crate::program::util::default_language_service::DefaultLanguageService;

fn service(test: &str) -> Option<DefaultLanguageService> {
    let dist = require_ghidra_distribution(test)?;
    Some(DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist)))
}

const IMAGE: &str = r#"<binaryimage arch="x86:LE:64:default:gcc">
    <bytechunk space="ram" offset="0x100" readonly="true">31c0c3</bytechunk>
    <symbol space="ram" offset="0x100" name="alpha"/>
    <symbol space="ram" offset="0x200" name="a::b::beta"/>
    <symbol space="ram" offset="0x300" name="gamma"/>
    </binaryimage>"#;

fn program(service: &DefaultLanguageService) -> XmlTestProgram {
    XmlTestProgram::from_image(service, LoadImageXml::new("t.xml", IMAGE).unwrap()).unwrap()
}

/// An architecture, the data-types of a program and an empty parse-function table.
struct Fixture<'a> {
    arch: Architecture<'a>,
    types: TypeFactory,
    protos: Vec<PrototypePieces>,
}

fn fixture(program: &XmlTestProgram) -> Fixture<'_> {
    let arch = Architecture::from_program(program).unwrap();
    let types = factory_with_data_organization(&arch, program);
    Fixture { arch, types, protos: Vec::new() }
}

impl Fixture<'_> {
    fn line(&mut self, text: &str) -> Result<ParsedLine, String> {
        parse_c(&self.arch, &mut self.types, &mut self.protos, text).map_err(|e| e.to_string())
    }

    fn ty(&mut self, text: &str) -> Result<(crate::decompiler::core::types::TypeId, String), String> {
        parse_type(&self.arch, &mut self.types, &mut self.protos, text).map_err(|e| e.to_string())
    }
}

#[test]
fn a_structure_is_laid_out_with_its_bit_fields_and_named() {
    let Some(service) = service("a_structure_is_laid_out_with_its_bit_fields_and_named") else { return };
    let program = program(&service);
    let mut f = fixture(&program);
    f.line("struct myfoo { uint4 field3:3; int4 sfield4:4; bool fieldb:1; char a; char b; char c; int4 d; uint4 field5:5; };").unwrap();
    let id = f.types.find_by_name("myfoo").expect("the structure is defined");
    let dt = f.types.get(id);
    assert_eq!(dt.metatype(), Metatype::Struct);
    let DatatypeKind::Struct(s) = dt.kind() else { panic!("not a structure") };
    // the plain fields are laid out in order; the bit fields are recorded apart
    let names: Vec<&str> = s.fields.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["a", "b", "c", "d"]);
    assert_eq!(s.bitfields.len(), 4);
    assert_eq!(s.bitfields[0].bits.num_bits, 3);
}

#[test]
fn an_enumeration_gets_explicit_values_and_fills_gaps() {
    let Some(service) = service("an_enumeration_gets_explicit_values_and_fills_gaps") else { return };
    let program = program(&service);
    let mut f = fixture(&program);
    f.line("enum flags { FLAG_1=1, FLAG_2 = 2, BIG = 0x10, NEXT, };").unwrap();
    let id = f.types.find_by_name("flags").unwrap();
    let DatatypeKind::Enum(e) = f.types.get(id).kind() else { panic!("not an enumeration") };
    let values: Vec<(u64, &str)> = e.namemap.iter().map(|(v, n)| (*v, n.as_str())).collect();
    assert_eq!(values, [(1, "FLAG_1"), (2, "FLAG_2"), (0x10, "BIG"), (0x11, "NEXT")]);
    // as in grammar.y, a tag that already names a data-type is a TYPE_NAME token, not an IDENTIFIER:
    // `enum flags x` is a syntax error, and the enumeration is used by its name
    assert!(f.ty("enum flags x").is_err());
    assert_eq!(f.ty("flags x").unwrap().1, "x");
}

#[test]
fn a_union_and_a_typedef_are_defined() {
    let Some(service) = service("a_union_and_a_typedef_are_defined") else { return };
    let program = program(&service);
    let mut f = fixture(&program);
    f.line("union u { int4 i; float4 f; };").unwrap();
    let u = f.types.find_by_name("u").unwrap();
    assert_eq!(f.types.get(u).metatype(), Metatype::Union);
    assert_eq!(f.types.get(u).size(), 4);
    f.line("typedef char uint8_t;").unwrap();
    let t = f.types.find_by_name("uint8_t").unwrap();
    assert_eq!(f.types.get(t).size(), 1);
    // a struct typedef renames the struct
    f.line("typedef struct { int4 x; int4 y; } point;").unwrap();
    assert_eq!(f.types.get(f.types.find_by_name("point").unwrap()).metatype(), Metatype::Struct);
}

#[test]
fn a_prototype_has_pointers_arrays_varargs_and_a_void_list() {
    let Some(service) = service("a_prototype_has_pointers_arrays_varargs_and_a_void_list") else { return };
    let program = program(&service);
    let mut f = fixture(&program);
    f.line("struct foo { int4 a; };").unwrap();
    let ParsedLine::Prototype(p) = f.line("extern foo *get(foo *ptr,int4 (*arr)[16],char *,...);").unwrap() else {
        panic!("not a prototype")
    };
    assert_eq!(p.name, "get");
    assert_eq!(p.intypes.len(), 3);
    assert_eq!(p.innames, ["ptr", "arr", ""]);
    assert_eq!(p.first_var_arg_slot, 3);
    assert_eq!(f.types.get(p.outtype).metatype(), Metatype::Ptr);
    // a pointer to an array of 16 ints
    let arr = f.types.get(p.intypes[1]);
    assert_eq!(arr.metatype(), Metatype::Ptr);
    let ParsedLine::Prototype(v) = f.line("extern void none(void);").unwrap() else { panic!("not a prototype") };
    assert!(v.intypes.is_empty());
    assert_eq!(v.first_var_arg_slot, -1);
    assert_eq!(f.types.get(v.outtype).metatype(), Metatype::Void);
    // the pieces are also what parse_protopieces reads
    let q = parse_protopieces(&f.arch, &mut f.types, &mut f.protos, "int4 three(int4 a, int4 b, int4 c);").unwrap();
    assert_eq!((q.name.as_str(), q.intypes.len()), ("three", 3));
}

#[test]
fn a_function_pointer_field_keeps_its_prototype() {
    let Some(service) = service("a_function_pointer_field_keeps_its_prototype") else { return };
    let program = program(&service);
    let mut f = fixture(&program);
    f.line("struct methods { void (*peek)(int4 a); int4 (*get)(int4 b,int4 c); };").unwrap();
    assert_eq!(f.protos.len(), 2);
    assert_eq!(f.protos[0].intypes.len(), 1);
    assert_eq!(f.protos[1].intypes.len(), 2);
    let id = f.types.find_by_name("methods").unwrap();
    let DatatypeKind::Struct(s) = f.types.get(id).kind() else { panic!("not a structure") };
    assert_eq!(s.fields.len(), 2);
    assert_eq!(f.types.get(s.fields[0].ty).metatype(), Metatype::Ptr);
}

#[test]
fn types_with_names_and_namespaces_parse() {
    let Some(service) = service("types_with_names_and_namespaces_parse") else { return };
    let program = program(&service);
    let mut f = fixture(&program);
    let (ty, name) = f.ty("int4 a::spam").unwrap();
    assert_eq!((name.as_str(), f.types.get(ty).size()), ("a::spam", 4));
    let (ty, name) = f.ty("int4 myarray[100][200][10]").unwrap();
    assert_eq!((name.as_str(), f.types.get(ty).size()), ("myarray", 4 * 100 * 200 * 10));
    let (ty, name) = f.ty("int8").unwrap();
    assert_eq!((name.as_str(), f.types.get(ty).size()), ("", 8));
    let (ty, _) = f.ty("char **").unwrap();
    assert_eq!(f.types.get(ty).metatype(), Metatype::Ptr);
    // an array of pointers binds the pointer tighter than the array
    let (ty, _) = f.ty("int4 *p[3]").unwrap();
    assert_eq!(f.types.get(ty).metatype(), Metatype::Array);
    let (ty, _) = f.ty("int4 (*q)[3]").unwrap();
    assert_eq!(f.types.get(ty).metatype(), Metatype::Ptr);
}

#[test]
fn bad_declarations_are_errors() {
    let Some(service) = service("bad_declarations_are_errors") else { return };
    let program = program(&service);
    let mut f = fixture(&program);
    for bad in [
        "struct { int4 a; }",          // no ';'
        "int4 a b;",                   // two names
        "struct nothere x;",           // no such struct
        "extern int4 f(int4 a",        // unclosed
        "int4 int4 a;",                // two type specifiers
        "typedef extern int4 a;",      // two storage classes
        "const volatile int4 a;",      // two qualifiers
        "extern int4 a;",              // not a function
        "int4 a;",                     // a variable, not a type
        "int4 s = \"x\";",             // a string constant
        "struct s2 { int4 a:b; };",    // a bit count that is not a number
        "enum e { A=1, B=1 };",        // duplicate value
    ] {
        assert!(f.line(bad).is_err(), "{bad} was accepted");
    }
    assert!(f.ty("").is_err());
    assert!(f.ty("int4 a, b").is_err());
}

fn commands(lines: &[&str]) -> Vec<String> {
    lines.iter().map(|s| s.to_string()).collect()
}

/// Run `lines` over the test image: the world and its setup.
fn world<'a>(program: &'a XmlTestProgram, lines: &[&str]) -> Result<ScriptWorld<'a>, String> {
    let point = DecompilePoint { commands_before: lines.len(), entry: Address::invalid(), name: String::new() };
    ScriptWorld::build(program, &commands(lines), &point)
}

#[test]
fn loader_symbols_become_function_symbols_with_namespaces() {
    let Some(service) = service("loader_symbols_become_function_symbols_with_namespaces") else { return };
    let program = program(&service);
    let w = world(&program, &[]).unwrap();
    let ram = w.arch.spaces().space_by_name("ram").unwrap();
    let at = |o| Address::new(ram, o);
    let alpha = w.db.query_function(w.glb, &at(0x100)).expect("alpha");
    assert_eq!(w.db.symbol(alpha).name(), "alpha");
    // beta lives in the scope a::b
    let beta = w.db.find_function(w.glb, &at(0x200));
    assert!(beta.is_none(), "a namespace symbol is not in the global scope");
    let (scope, base) = w.db.resolve_scope_from_symbol_name("a::b::beta", Some(w.glb));
    let scope = scope.expect("the scope a::b exists");
    assert_eq!(base, "beta");
    assert_eq!(w.db.full_name(scope), "a::b");
    assert!(matches!(w.db.symbol(w.db.find_by_name(scope, "beta")[0]).kind(), SymbolKind::Function { .. }));
    assert_eq!(w.setup.flow_functions().len(), 3);
}

#[test]
fn parse_line_gives_a_function_its_prototype_and_calls_see_it() {
    let Some(service) = service("parse_line_gives_a_function_its_prototype_and_calls_see_it") else { return };
    let program = program(&service);
    let mut w = world(
        &program,
        &["parse line struct foo { int4 a; int4 b; };", "parse line extern int4 gamma(foo *p,int4 n);", "option noreturn alpha"],
    )
    .unwrap();
    let ram = w.arch.spaces().space_by_name("ram").unwrap();
    let funcs = w.setup.flow_functions();
    let mut env = ProtoEnvMut::new(&mut w.arch, &mut w.db, &mut w.types);
    let gamma = funcs.query_function(&mut env, &Address::new(ram, 0x300)).unwrap().expect("gamma is a callee");
    assert_eq!(gamma.display_name, "gamma");
    assert_eq!(gamma.proto.num_params(env.db), 2);
    assert!(gamma.proto.has_model());
    assert!(!gamma.proto.is_no_return());
    let alpha = funcs.query_function(&mut env, &Address::new(ram, 0x100)).unwrap().unwrap();
    assert!(alpha.proto.is_no_return());
    assert!(!alpha.proto.has_model(), "no prototype was declared for alpha");
    // an unknown function is an error, as is an unknown option
    let p = DecompilePoint { commands_before: 1, entry: Address::invalid(), name: String::new() };
    for bad in ["parse line extern void nothere(void);", "option noreturn nothere", "option nosuchoption on"] {
        let r = ScriptWorld::build(&program, &commands(&[bad]), &p);
        assert!(r.is_err(), "{bad} was accepted");
    }
}

#[test]
fn options_reach_the_architecture() {
    let Some(service) = service("options_reach_the_architecture") else { return };
    let program = program(&service);
    let w = world(&program, &["option readonly on", "option integerformat dec"]).unwrap();
    assert!(w.arch.readonly_propagate());
    assert_eq!(w.setup.print_options().len(), 1);
    assert_eq!(w.setup.print_options()[0].name, "integerformat");
    assert_eq!(w.setup.print_options()[0].params, ["dec"]);
}

#[test]
fn map_addr_is_global_without_a_function_and_local_with_one() {
    let Some(service) = service("map_addr_is_global_without_a_function_and_local_with_one") else { return };
    let program = program(&service);
    let mut w = world(
        &program,
        &["map addr r0x5000 int4 glob", "map addr r0x5100 int4 a::spam", "lo fu alpha", "map addr s0xfffffffffffffff0 int8 loc"],
    )
    .unwrap();
    let ram = w.arch.spaces().space_by_name("ram").unwrap();
    let glob = w.db.query_by_addr(w.glb, &Address::new(ram, 0x5000), &Address::invalid()).expect("the global symbol");
    assert_eq!(w.db.symbol(w.db.entry(glob).symbol()).name(), "glob");
    let (scope, _) = w.db.resolve_scope_from_symbol_name("a::spam", Some(w.glb));
    assert!(w.db.find_by_name(scope.unwrap(), "spam").len() == 1, "the namespace symbol is in the scope a");
    // the local symbol only exists once the function does
    let mut fd = w.create_function().unwrap();
    let local = fd.scope_local().unwrap();
    let stack = w.arch.stack_space().unwrap();
    assert!(
        w.db.query_by_addr(local, &Address::new(stack, 0xffff_ffff_ffff_fff0), &Address::invalid()).is_some(),
        "the stack symbol is in the function's scope"
    );
    assert_eq!(fd.name(), "alpha");
    let _ = &mut fd;
}

#[test]
fn flow_overrides_and_no_code_functions_are_recorded() {
    let Some(service) = service("flow_overrides_and_no_code_functions_are_recorded") else { return };
    let program = program(&service);
    let mut w = world(
        &program,
        &[
            "map fun r0x400 extra",
            "override flow r0x404 callreturn",
            "override destination r0x408 callother_branch r0x500",
            "map fun r0x500 hollow nocode",
            "lo fu extra",
        ],
    )
    .unwrap();
    let fd = w.create_function().unwrap();
    assert_eq!(fd.name(), "extra");
    let ram = w.arch.spaces().space_by_name("ram").unwrap();
    assert_eq!(fd.override_().pcode_override(&Address::new(ram, 0x404)).map(|o| o.name()), Some("callreturn"));
    assert_eq!(
        fd.override_().pcode_override(&Address::new(ram, 0x408)),
        Some(crate::decompiler::core::database::PcodeOverride::CallotherBranch(Address::new(ram, 0x500)))
    );
    assert_eq!(w.setup.current_entry(), Some(Address::new(ram, 0x400)));
    let w = world(&program, &["map fun r0x500 hollow nocode"]).unwrap();
    assert_eq!(w.setup.current_entry(), None);
}

#[test]
fn commands_abbreviate_and_unknown_ones_are_reported() {
    let Some(service) = service("commands_abbreviate_and_unknown_ones_are_reported") else { return };
    let program = program(&service);
    let w = world(&program, &["map fun r0x400 extra", "lo fu alpha", "dec", "print C", "frobnicate now", "quit"]).unwrap();
    assert_eq!(w.setup.current_name(), Some("alpha"));
    assert_eq!(w.setup.skipped(), ["frobnicate now"]);
    // a map command with no address is a parse error
    let r = world(&program, &["map addr"]);
    assert!(r.is_err());
}

#[test]
fn decompile_points_name_the_function_each_decompile_works_on() {
    let Some(service) = service("decompile_points_name_the_function_each_decompile_works_on") else { return };
    let program = program(&service);
    let cmds = commands(&[
        "lo fu alpha",
        "decompile",
        "print C",
        "map fun r0x600 hollow nocode",
        "decompile",
        "lo fu gamma",
        "dec",
        "dec",
        "quit",
    ]);
    let points = decompile_points(&program, &cmds);
    let names: Vec<(&str, usize)> = points.iter().map(|p| (p.name.as_str(), p.commands_before)).collect();
    assert_eq!(names, [("alpha", 1), ("gamma", 6), ("gamma", 7)]);
}

#[test]
fn decompile_steps_replay_the_edits_between_two_decompiles_and_find_the_prints() {
    let Some(service) = service("decompile_steps_replay_the_edits_between_two_decompiles_and_find_the_prints") else { return };
    let program = program(&service);
    let cmds = commands(&[
        "lo fu gamma",
        "dec",
        "retype a int4 b",
        "rename b c",
        "dec",
        "force varnode #0x1(0x600:3) bin",
        "print C",
        "print raw",
        "lo fu alpha",
        "decompile",
        "quit",
    ]);
    let points = decompile_points(&program, &cmds);
    assert_eq!(points.len(), 3);
    // the first decompile: no history, the two edits follow it, nothing is printed
    let first = decompile_steps(&program, &cmds, &points[0]);
    assert!(first.history.is_empty());
    assert_eq!(first.after, ["retype a int4 b", "rename b c"]);
    assert!(!first.print_c && !first.print_raw);
    // the second: the first decompile and its edits are history, `force varnode` follows, both prints
    let second = decompile_steps(&program, &cmds, &points[1]);
    assert_eq!(second.history, [vec!["retype a int4 b".to_string(), "rename b c".to_string()]]);
    assert_eq!(second.after, ["force varnode #0x1(0x600:3) bin"]);
    assert!(second.print_c && second.print_raw);
    // another function's decompile has no history of gamma's, and no prints
    let third = decompile_steps(&program, &cmds, &points[2]);
    assert!(third.history.is_empty() && third.after.is_empty());
    assert!(!third.print_c && !third.print_raw);
}

#[test]
fn set_track_gives_the_register_a_value_in_its_range() {
    let Some(service) = service("set_track_gives_the_register_a_value_in_its_range") else { return };
    let mut program = program(&service);
    apply_program_commands(&mut program, &commands(&["set track RAX 0x5 r0x100 r0x110"])).unwrap();
    use crate::decompiler::core::arch::DecompilerProgram;
    let ram = program.space_by_name("ram").unwrap();
    assert_eq!(program.tracked_registers(&Address::new(ram, 0x100)).len(), 1);
    assert_eq!(program.tracked_registers(&Address::new(ram, 0x110)).len(), 0);
    assert_eq!(program.tracked_registers(&Address::new(ram, 0x100))[0].val, 5);
    assert!(apply_program_commands(&mut program, &commands(&["set track NOSUCHREG 1"])).is_err());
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

/// The commands no datatest setup carries out: the report names every one, so that a new command shows up.
const NOT_CARRIED_OUT: &[&str] = &["force", "rename", "retype", "type"];

/// Every datatest's whole script applies: each `decompile` of every file gets its world built, and the
/// only commands left over are the ones that edit the decompiled function after it exists.
#[test]
fn every_datatest_script_applies() {
    let Some(service) = service("every_datatest_script_applies") else { return };
    let (mut built, mut failures, mut left) = (0usize, Vec::new(), std::collections::BTreeMap::<String, usize>::new());
    for file in datatest_files() {
        let name = file.file_name().unwrap().to_string_lossy().to_string();
        let collection = FunctionTestCollection::load_test(&file).unwrap();
        let image = FunctionTestCollection::load_test(&file).unwrap().into_image();
        let Ok(mut program) = XmlTestProgram::from_image(&service, image) else { continue };
        if apply_program_commands(&mut program, collection.commands()).is_err() {
            failures.push(format!("{name}: program commands"));
            continue;
        }
        if Architecture::from_program(&program).is_err() {
            continue;
        }
        // the whole script, to see every command once
        let all = DecompilePoint { commands_before: collection.commands().len(), entry: Address::invalid(), name: String::new() };
        match ScriptWorld::build(&program, collection.commands(), &all) {
            Ok(w) => {
                for s in w.setup.skipped() {
                    *left.entry(s.split_whitespace().next().unwrap_or("").to_string()).or_default() += 1;
                }
            }
            Err(e) => failures.push(format!("{name}: {e}")),
        }
        let decompiles = collection.commands().iter().filter(|c| matches!(c.trim(), "dec" | "decompile")).count();
        let points = decompile_points(&program, collection.commands());
        if points.len() != decompiles {
            failures.push(format!("{name}: {decompiles} decompile commands but {} points", points.len()));
        }
        for point in points {
            match ScriptWorld::build(&program, collection.commands(), &point) {
                Ok(mut w) => match w.create_function() {
                    Ok(_) => built += 1,
                    Err(e) => failures.push(format!("{name} at {:#x}: {e}", point.entry.offset)),
                },
                Err(e) => failures.push(format!("{name} at {:#x}: {e}", point.entry.offset)),
            }
        }
    }
    eprintln!("{built} datatest functions built; commands not carried out: {left:?}");
    for f in &failures {
        eprintln!("  FAIL {f}");
    }
    assert!(failures.is_empty(), "{} scripts failed", failures.len());
    for cmd in left.keys() {
        assert!(NOT_CARRIED_OUT.contains(&cmd.as_str()), "the command `{cmd}` is not carried out");
    }
    assert!(built >= 150);
}

#[test]
fn script_errors_say_which_kind() {
    let Some(service) = service("script_errors_say_which_kind") else { return };
    let program = program(&service);
    let mut arch = Architecture::from_program(&program).unwrap();
    let mut types = factory_with_data_organization(&arch, &program);
    let mut db = Database::new(true);
    let glb = db.attach_scope(Scope::new_internal(0, ""), None).unwrap();
    let run = |cmds: &[&str], arch: &mut Architecture<'_>, types: &mut TypeFactory, db: &mut Database| {
        ScriptSetup::run(&program, arch, types, db, glb, &commands(cmds)).err()
    };
    assert!(matches!(run(&["lo fu nothere"], &mut arch, &mut types, &mut db), Some(ScriptError::Execution(_))));
    assert!(matches!(run(&["parse line int4 ;;"], &mut arch, &mut types, &mut db), Some(ScriptError::Parse(_))));
    assert!(matches!(run(&["map hash r0x100 1 int4 x"], &mut arch, &mut types, &mut db), Some(ScriptError::Execution(_))));
    assert!(matches!(run(&["override flow r0x100 bogus"], &mut arch, &mut types, &mut db), Some(ScriptError::Execution(_))));
}
