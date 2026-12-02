//! The C++ data tests as an oracle for the C printer: every x86-64 data-test function is
//! decompiled through the `decompile` root, printed as C by `docFunction` (declarations, blocks,
//! labels) and the `<stringmatch>` requirements of the test file are evaluated on that text, as
//! the C++ `FunctionTestCollection` does on the output of `print C`. The number that holds is
//! reported and pinned from below; what does not hold is classified in the test's report.

use std::path::PathBuf;
use std::sync::Arc;

use slotmap::SlotMap;

use crate::app::plugin::processors::sleigh::sleigh_language_provider::{
    require_ghidra_distribution, SleighLanguageProvider,
};
use crate::decompiler::core::actions::{run_root, standard_database};
use crate::decompiler::core::address::Address;
use crate::decompiler::core::arch::{Architecture, DecompilerProgram, XmlTestProgram};
use crate::decompiler::core::comment::{comment_type, CommentDatabase};
use crate::decompiler::core::database::{Database, FuncId, Scope};
use crate::decompiler::core::error::CoreResult;
use crate::decompiler::core::flow::{FlowCallee, FlowFunctions, FlowOptions};
use crate::decompiler::core::fspec::tests::factory_with_data_organization;
use crate::decompiler::core::fspec::{FuncProto, PrototypePieces, ProtoEnvMut};
use crate::decompiler::core::funcdata::{FuncEnvMut, Funcdata};
use crate::decompiler::core::ir::varnode_flags as vf;
use crate::decompiler::core::types::{Metatype, TypeId};
use crate::decompiler::core::load_image::LoadImage;
use crate::decompiler::core::testing::{FunctionTestCollection, ScriptFunction};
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
fn entry_points(c: &FunctionTestCollection, program: &XmlTestProgram) -> Vec<(Address, String)> {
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
            found.extend(symbol.or(declared).map(|a| (a, name.clone())));
        }
    }
    if !loaded {
        for f in &functions {
            if let ScriptFunction::Map { address, name, no_code: false } = f {
                found.extend(mapped(address).map(|a| (a, name.clone())));
            }
        }
    }
    found
}

/// A function declared by `parse line extern RET NAME(PARAMS);`: type names as written.
#[derive(Clone, Debug, Default)]
struct ExternProto {
    name: String,
    ret: String,
    /// (data-type, name) of each parameter; the name may be empty.
    params: Vec<(String, String)>,
    varargs: bool,
}

/// Split the last identifier off a declaration: `(type, name)`, the name empty when the text is
/// only a type (`int4`, `char *`).
fn split_declarator(text: &str) -> (String, String) {
    let text = text.trim();
    let end = text.len();
    let start = text.rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).map_or(0, |i| i + 1);
    let ident = &text[start..end];
    let rest = text[..start].trim_end();
    if ident.is_empty() || rest.is_empty() {
        return (text.to_string(), String::new());
    }
    (rest.to_string(), ident.to_string())
}

fn parse_extern(line: &str) -> Option<ExternProto> {
    let rest = line.trim().strip_prefix("extern ")?;
    let open = rest.find('(')?;
    let close = rest.rfind(')')?;
    let (ret, name) = split_declarator(&rest[..open]);
    if name.is_empty() {
        return None;
    }
    let mut proto = ExternProto { name, ret, ..ExternProto::default() };
    for part in rest[open + 1..close].split(',') {
        let part = part.trim();
        if part.is_empty() || part == "void" {
            continue;
        }
        if part == "..." {
            proto.varargs = true;
            continue;
        }
        proto.params.push(split_declarator(part));
    }
    Some(proto)
}

/// What a data test's script says that the harness runs: declared function prototypes, function
/// names, `option readonly`; and whether it has `parse line` commands that are not prototypes
/// (structures, typedefs, which need the C parser).
#[derive(Default)]
struct Script {
    protos: std::collections::HashMap<String, ExternProto>,
    function_names: std::collections::HashMap<u64, String>,
    readonly: bool,
    /// The script prints raw p-code (`print raw`).
    print_raw: bool,
    /// The script prints C (`print C`).
    print_c: bool,
    /// `option integerformat`.
    integer_format: Option<String>,
    /// `comment instr ADDRESS TEXT`: instruction comments (user2) by address.
    comments: Vec<(u64, String)>,
    /// `map addr`: the function whose scope gets the symbol (`None`: the global scope) and the symbol.
    maps: Vec<(Option<String>, MapAddr)>,
}

/// `map addr ADDRESS TYPE NAME`: a named, typed variable at an address.
#[derive(Clone, Debug)]
struct MapAddr {
    /// The shortcut of the address space (`r` for ram, `s` for the stack).
    space: char,
    offset: u64,
    ty: String,
    name: String,
    /// The element count if the name has an array declarator (`name[20]`).
    array: Option<i32>,
}

fn parse_map_addr(args: &str) -> Option<MapAddr> {
    let args = args.trim();
    let (address, decl) = args.split_once(char::is_whitespace)?;
    let mut chars = address.chars();
    let space = chars.next()?;
    let offset = u64::from_str_radix(chars.as_str().strip_prefix("0x")?, 16).ok()?;
    let decl = decl.trim();
    let (decl, array) = match decl.strip_suffix(']') {
        Some(head) => {
            let (head, count) = head.rsplit_once('[')?;
            (head, Some(count.trim().parse::<i32>().ok()?))
        }
        None => (decl, None),
    };
    let (ty, name) = split_declarator(decl);
    if name.is_empty() {
        return None;
    }
    Some(MapAddr { space, offset, ty, name, array })
}

impl Script {
    fn read(c: &FunctionTestCollection, image_symbols: Vec<(u64, String)>) -> Script {
        let mut s = Script { readonly: c.script_option_on("readonly"), ..Script::default() };
        let mut current: Option<String> = None;
        for command in c.commands() {
            let words: Vec<&str> = command.split_whitespace().collect();
            if let ["lo" | "load", "fu" | "function", name, ..] = words.as_slice() {
                current = Some((*name).to_string());
            } else if let ["print", "raw" | "R", ..] = words.as_slice() {
                s.print_raw = true;
            } else if let ["print", "C", ..] = words.as_slice() {
                s.print_c = true;
            } else if let ["option", "integerformat", format, ..] = words.as_slice() {
                s.integer_format = Some((*format).to_string());
            } else if let ["comment", "instr", address, ..] = words.as_slice() {
                let offset = address.strip_prefix("r0x").and_then(|h| u64::from_str_radix(h, 16).ok());
                let text = command.trim().splitn(4, char::is_whitespace).nth(3).unwrap_or("").trim();
                if let Some(offset) = offset {
                    s.comments.push((offset, text.to_string()));
                }
            } else if let ["map", "addr", ..] = words.as_slice() {
                if let Some(m) = command.trim().strip_prefix("map addr ").and_then(parse_map_addr) {
                    s.maps.push((current.clone(), m));
                }
            } else if let ["map", "fun", address, name, ..] = words.as_slice() {
                if let Some(offset) = address.strip_prefix("r0x").and_then(|h| u64::from_str_radix(h, 16).ok()) {
                    s.function_names.insert(offset, (*name).to_string());
                }
            } else if let Some(decl) = command.trim().strip_prefix("parse line ") {
                if let Some(p) = parse_extern(decl) {
                    s.protos.insert(p.name.clone(), p);
                }
            }
        }
        // the image's own symbols name the functions the script does not
        for (offset, name) in image_symbols {
            s.function_names.entry(offset).or_insert(name);
        }
        s
    }
}

/// The data-type for a type written as a name followed by any number of `*`.
fn resolve_c_type(text: &str, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<Option<TypeId>> {
    let text = text.trim();
    let stars = text.chars().filter(|&c| c == '*').count();
    let base = text.trim_end_matches(|c| c == '*' || c == ' ');
    let mut ty = match base {
        "void" => env.types.get_type_void()?,
        name => match env.types.find_by_name(name) {
            Some(t) => t,
            None => {
                let sized = |prefix: &str| name.strip_prefix(prefix).and_then(|n| n.parse::<i32>().ok());
                if let Some(n) = sized("int") {
                    env.types.get_base(n, Metatype::Int)?
                } else if let Some(n) = sized("uint") {
                    env.types.get_base(n, Metatype::Uint)?
                } else if let Some(n) = sized("undefined") {
                    env.types.get_base(n, Metatype::Unknown)?
                } else if let Some(n) = sized("float") {
                    env.types.get_base(n, Metatype::Float)?
                } else {
                    return Ok(None);
                }
            }
        },
    };
    for _ in 0..stars {
        let size = env.arch.pointer_size() as i32;
        let ws = env.arch.spaces().space(env.arch.default_code_space()).word_size();
        ty = env.types.get_type_pointer(size, ty, ws)?;
    }
    Ok(Some(ty))
}

/// The pieces of the prototype a `parse line extern` declares; `None` if one of its types is not a
/// plain type name.
fn build_pieces(decl: &ExternProto, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<Option<PrototypePieces>> {
    let Some(model) = env.arch.default_model() else { return Ok(None) };
    let Some(outtype) = resolve_c_type(&decl.ret, env)? else { return Ok(None) };
    let mut intypes = Vec::new();
    for (ty, _) in &decl.params {
        match resolve_c_type(ty, env)? {
            Some(t) => intypes.push(t),
            None => return Ok(None),
        }
    }
    Ok(Some(PrototypePieces {
        model: Some(model),
        name: decl.name.clone(),
        outtype,
        intypes,
        innames: decl.params.iter().map(|(_, n)| n.clone()).collect(),
        first_var_arg_slot: if decl.varargs { decl.params.len() as i32 } else { -1 },
    }))
}

/// A stand-alone prototype for a callee, locked as `setPieces` does.
fn build_proto(decl: &ExternProto, env: &mut FuncEnvMut<'_, '_>) -> CoreResult<Option<FuncProto>> {
    let Some(pieces) = build_pieces(decl, env)? else { return Ok(None) };
    let Some(model) = pieces.model else { return Ok(None) };
    let mut proto = FuncProto::new();
    let void = env.types.get_type_void()?;
    proto.set_internal(model, void, env.arch);
    proto.set_pieces(&pieces, env)?;
    Ok(Some(proto))
}

/// Put the `map addr` variables of `scope_of` (`None`: the global ones) into `scope`, named and typed
/// with locks as `IfcMapaddress` does. Variables whose type is not a plain type name are left out.
fn apply_maps(
    script: &Script,
    scope_of: Option<&str>,
    scope: crate::decompiler::core::database::ScopeId,
    env: &mut FuncEnvMut<'_, '_>,
) -> CoreResult<()> {
    for (owner, m) in &script.maps {
        if owner.as_deref() != scope_of {
            continue;
        }
        let Some(mut ty) = resolve_c_type(&m.ty, env)? else { continue };
        if let Some(n) = m.array {
            ty = env.types.get_type_array(n, ty)?;
        }
        let Some(space) = env.arch.spaces().space_by_shortcut(m.space) else { continue };
        let addr = Address::new(space, m.offset);
        let entry = env.db.add_symbol_at(scope, &m.name, ty, &addr, &Address::invalid(), env.arch.spaces(), env.types)?;
        let sym = env.db.entry(entry).symbol();
        env.db.set_attribute(sym, vf::NAMELOCK | vf::TYPELOCK, env.types);
    }
    Ok(())
}

/// The functions the script names (`map fun`) and declares (`parse line extern`), as flow sees
/// the other functions of the program.
struct ScriptFunctions {
    protos: std::collections::HashMap<u64, ExternProto>,
    names: std::collections::HashMap<u64, String>,
    space: crate::decompiler::core::space::SpaceId,
}

impl FlowFunctions for ScriptFunctions {
    fn query_function(&self, env: &mut FuncEnvMut<'_, '_>, addr: &Address) -> CoreResult<Option<FlowCallee>> {
        if addr.space != self.space {
            return Ok(None);
        }
        let Some(name) = self.names.get(&addr.offset) else { return Ok(None) };
        let proto = match self.protos.get(&addr.offset) {
            Some(decl) => build_proto(decl, env)?.unwrap_or_else(FuncProto::new),
            None => FuncProto::new(),
        };
        Ok(Some(FlowCallee { id: FuncId::default(), address: *addr, display_name: name.clone(), proto }))
    }
}

/// Decompile the function at `entry` and print it as C (`print C` after `decompile`).
fn function_text(program: &dyn DecompilerProgram, entry: u64, name: &str, script: &Script) -> Result<String, String> {
    let mut arch = Architecture::from_program(program).map_err(|e| e.to_string())?;
    arch.set_readonly_propagate(script.readonly);
    let mut types = factory_with_data_organization(&arch, program);
    let mut db = Database::new(false);
    arch.fill_in_read_only_from_loader(&mut db);
    let glb = db.attach_scope(Scope::new_internal(0, ""), None).map_err(|e| e.to_string())?;
    let code = arch.default_code_space();
    let addr = Address::new(code, entry);
    let funcs = ScriptFunctions {
        protos: script
            .function_names
            .iter()
            .filter_map(|(a, n)| script.protos.get(n).map(|p| (*a, p.clone())))
            .collect(),
        names: script.function_names.clone(),
        space: code,
    };
    let mut adb = standard_database(&arch, Arc::new(funcs), FlowOptions::default()).map_err(|e| e.to_string())?;
    let mut pr = PrintC::new(&arch, &types);
    if let Some(format) = &script.integer_format {
        pr.lang.set_integer_format(format).map_err(|e| e.to_string())?;
    }
    let mut env = ProtoEnvMut::new(&mut arch, &mut db, &mut types);
    apply_maps(script, None, glb, &mut env).map_err(|e| e.to_string())?;
    let mut fd = Funcdata::new(funcid(), name, name, glb, addr, None, 0, &mut env).map_err(|e| e.to_string())?;
    let local = fd.local_scope_id().map_err(|e| e.to_string())?;
    apply_maps(script, Some(name), local, &mut env).map_err(|e| e.to_string())?;
    if let Some(decl) = script.protos.get(name) {
        if let Some(pieces) = build_pieces(decl, &mut env).map_err(|e| e.to_string())? {
            // the function's own prototype is backed by its local scope: the parameters become symbols
            fd.func_proto_mut().set_pieces(&pieces, &mut env).map_err(|e| e.to_string())?;
        }
    }
    run_root(&mut adb, "decompile", &mut fd, &mut env).map_err(|e| e.to_string())?;
    let mut comments = CommentDatabase::new_internal();
    for (offset, text) in &script.comments {
        comments.add_comment(comment_type::USER2, addr, Address::new(code, *offset), text.as_str());
    }
    pr.set_comments(comments);
    let mut text = String::new();
    if script.print_c || !script.print_raw {
        let mut cx = fd.op_context(&mut env);
        text.push_str(&pr.doc_function(&mut cx).map_err(|e| format!("{e} printing the function"))?);
    }
    if script.print_raw {
        fd.print_raw(&mut env, &pr.ops, &mut text).map_err(|e| format!("{e} printing the raw p-code"))?;
    }
    Ok(text)
}

/// The script commands of a data test that this harness does not run (`parse line` declares
/// types and prototypes with the C parser, `map addr` names storage, the options change how the
/// decompiler or printer behaves), as the class its unmet requirements are reported under.
fn unrun_commands(c: &FunctionTestCollection) -> String {
    let mut kinds: Vec<String> = Vec::new();
    for command in c.commands() {
        let words: Vec<&str> = command.split_whitespace().collect();
        let kind = match words.as_slice() {
            ["parse", "line", "extern", ..] => continue, // run: the prototypes
            ["parse", ..] => "parse line (types)",
            ["map", "addr", ..] => continue, // run: the variables
            ["map", "fun", ..] => continue, // run: names the function
            ["map", "convert", ..] => "map convert",
            ["map", ..] => "map other",
            ["option", opt, ..] => match *opt {
                "readonly" | "integerformat" => continue, // run
                "inline" => "option inline",
                _ => "option other",
            },
            ["override", ..] => "override",
            ["comment", "instr", ..] => continue, // run
            ["comment", ..] => "comment",
            ["print", "raw", ..] | ["print", "R", ..] => continue, // run
            ["rename", ..] | ["retype", ..] | ["force", ..] | ["type", ..] | ["volatile", ..] | ["pointer", ..] | ["set", "track", ..] => {
                "symbol commands"
            }
            _ => continue,
        };
        if !kinds.iter().any(|k| k == kind) {
            kinds.push(kind.to_string());
        }
    }
    kinds.sort();
    if kinds.is_empty() {
        "nothing the harness skips".to_string()
    } else {
        kinds.join(" + ")
    }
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
    let mut by_class: std::collections::BTreeMap<String, (usize, usize)> = std::collections::BTreeMap::new();
    let dump = std::env::var("GHIDRA_RS_DATATEST_DUMP").ok();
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
        let symbols = program.image().symbols().map(|s| (s.address.offset, s.name.clone())).collect();
        let script = Script::read(&collection, symbols);
        let mut output = String::new();
        for (addr, function) in entry_points(&collection, &program) {
            functions += 1;
            match function_text(&program, addr.offset, &function, &script) {
                Ok(text) => {
                    printed += 1;
                    output.push_str(&text);
                }
                Err(e) => failures.push(format!("{name} at {:#x}: {e}", addr.offset)),
            }
        }
        if dump.as_deref().is_some_and(|d| name.contains(d)) {
            eprintln!("---- {name} ----"); eprintln!("{output}");
        }
        let class = unrun_commands(&collection);
        for r in collection.evaluate_output(&output) {
            checked += 1;
            let entry = by_class.entry(class.clone()).or_default();
            entry.0 += 1;
            if r.passed {
                passed += 1;
                entry.1 += 1;
            } else {
                not_met.push(format!("{name}: {} [{class}]", r.name));
            }
        }
    }
    eprintln!("C printer oracle: {printed}/{functions} functions printed; {passed}/{checked} string matches hold");
    for (class, (total, ok)) in &by_class {
        eprintln!("  class [{class}]: {ok}/{total} hold");
    }
    for f in failures.iter().take(30) {
        eprintln!("  FAIL print {f}");
    }
    for f in not_met.iter().take(500) {
        eprintln!("  not met: {f}");
    }
    assert!(functions > 30, "only {functions} x86-64 functions found");
    assert!(failures.is_empty(), "{} functions could not be printed", failures.len());
    // the floor: what holds today (296 of 571); the classification of the rest is in docs/decompiler-shapes.md
    assert!(passed >= 296, "only {passed} of {checked} string matches hold");
}
