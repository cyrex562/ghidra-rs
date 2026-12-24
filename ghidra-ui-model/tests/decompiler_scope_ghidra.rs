//! The decompiler's program scope (`ScopeGhidra`) over a real imported and analyzed program: the
//! x86-64 ELF `funcs-O0`. Symbols come from the program through `DecompilerProgram` (functions,
//! data, external references, labels, namespaces), and are cached in the scope.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use ghidra_rs::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution;
use ghidra_rs::decompiler::core::address::Address;
use ghidra_rs::decompiler::core::arch::{DecompilerProgram, ProgramDbDecompilerProgram, SymbolBody, SymbolQuery};
use ghidra_rs::decompiler::core::database::{Database, GhidraEnv, ScopeBacking, ScopeId, SymbolKind};
use ghidra_rs::decompiler::core::ir::varnode_flags as vf;
use ghidra_rs::decompiler::core::space::SpaceId;
use ghidra_rs::decompiler::core::space_manager::AddrSpaceManager;
use ghidra_rs::decompiler::core::types::{CoreTypeSet, TypeEnvironment, TypeFactory};
use ghidra_rs::program::database::program_db::ProgramDB;
use ghidra_rs::program::model::pcode::decoder::Decoder;
use ghidra_rs::program::model::pcode::ids::{ATTRIB_BIGENDIAN, ATTRIB_UNIQBASE, ELEM_SLEIGH};
use ghidra_rs::program::model::pcode::packed::PackedDecode;
use ghidra_rs::program::model::symbol::{Namespace, SourceType, SymbolTable, GLOBAL_NAMESPACE_ID};
use ghidra_ui_model::program_import::{import_elf, AnalysisMode};

fn fixture(name: &str) -> PathBuf {
    ghidra_rs::app::decompiler::decomp_interface::deterministic_decompile_limits();
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ghidra-rs/tests/fixtures/elf").join(name)
}

fn none() -> Address {
    Address::invalid()
}

/// Imports `funcs-O0` with the default analysis; `None` without a Ghidra distribution.
fn funcs_o0(test: &str) -> Option<Arc<ProgramDB>> {
    let dist = require_ghidra_distribution(test)?;
    let imported = import_elf(&fixture("funcs-O0"), &dist, AnalysisMode::Default).unwrap();
    Some(Arc::clone(imported.live.as_ref().expect("a live program").program()))
}

/// The address spaces of the program, from its `<sleigh>` document: what `Architecture` decodes,
/// without the compiler specification (whose x86-64 `gcc` form `Architecture` does not read yet).
fn decode_spaces(prog: &ProgramDbDecompilerProgram<'_>) -> AddrSpaceManager {
    let empty = AddrSpaceManager::new();
    let decoder = PackedDecode::new(empty.marshal_factory(), prog.translator_spec().unwrap());
    let mut spaces = AddrSpaceManager::new();
    let elem = decoder.open_element_with_id(ELEM_SLEIGH).unwrap();
    decoder.read_bool_with_id(ATTRIB_BIGENDIAN).unwrap();
    decoder.read_unsigned_integer_with_id(ATTRIB_UNIQBASE).unwrap();
    spaces.decode_spaces(&decoder).unwrap();
    decoder.close_element(elem).unwrap();
    spaces.set_default_data_space(prog.default_data_space().unwrap()).unwrap();
    spaces
}

struct World<'a> {
    prog: &'a ProgramDbDecompilerProgram<'a>,
    spaces: AddrSpaceManager,
    code: SpaceId,
    types: TypeFactory,
    db: Database,
    glb: ScopeId,
}

impl<'a> World<'a> {
    fn new(prog: &'a ProgramDbDecompilerProgram<'a>) -> World<'a> {
        let spaces = decode_spaces(prog);
        let code = prog.default_data_space().unwrap();
        let mut types = TypeFactory::new(TypeEnvironment::from_spaces(&spaces).unwrap());
        types.setup_sizes();
        types.setup_core_types(CoreTypeSet::Sleigh).unwrap();
        let mut db = Database::new(false);
        let glb = db.new_program_scope().unwrap();
        // the whole of the default data space is in the global range
        db.add_range(glb, code, 0, u64::MAX);
        World { prog, spaces, code, types, db, glb }
    }

    fn ram(&self, off: u64) -> Address {
        Address::new(self.code, off)
    }
}

macro_rules! scope_call {
    ($w:ident . $method:ident ( $($arg:expr),* )) => {{
        let g = $w.glb;
        let mut env = GhidraEnv { program: $w.prog, spaces: &$w.spaces, types: &mut $w.types };
        $w.db.$method(&mut env, g, $($arg),*).unwrap()
    }};
}

#[test]
fn a_function_is_fetched_from_the_program_and_cached() {
    let Some(program) = funcs_o0("a_function_is_fetched_from_the_program_and_cached") else { return };
    let prog = ProgramDbDecompilerProgram::new(&program).unwrap();
    let mut w = World::new(&prog);
    let main = w.ram(0x401295);
    let sym = scope_call!(w.ghidra_find_function(&main)).expect("main is a function");
    assert_eq!(w.db.symbol(sym).name(), "main");
    assert!(w.db.symbol(sym).is_name_locked());
    let SymbolKind::Function { consume_size, .. } = *w.db.symbol(sym).kind() else { panic!("not a function symbol") };
    assert_eq!(consume_size, 8, "main is longer than MAX_FUNCTION_OFFCUT");
    let entry = w.db.first_whole_map(sym).unwrap();
    assert_eq!(w.db.entry(entry).addr(), &main);
    assert_eq!(w.db.entry(entry).size(), 8);
    assert_eq!(w.db.program_scope(w.glb).unwrap().query_count(), 1);

    // a second query, by either way, is served by the cache
    assert_eq!(scope_call!(w.ghidra_find_function(&main)), Some(sym));
    assert_eq!(w.db.query_function(w.glb, &main), Some(sym));
    assert_eq!(scope_call!(w.ghidra_query_function(&main)), Some(sym));
    assert_eq!(w.db.program_scope(w.glb).unwrap().query_count(), 1);

    // every function of the stock Ghidra listing can be found by its entry point
    let golden = std::fs::read_to_string(fixture("funcs-O0.ghidra-functions.tsv")).unwrap();
    let mut checked = 0;
    for line in golden.lines().filter(|l| !l.starts_with('#')) {
        let cols: Vec<&str> = line.split('\t').collect();
        let (entry, name) = (u64::from_str_radix(cols[0], 16).unwrap(), cols[1]);
        if entry >= 0x405000 {
            continue; // the GOT slots: the program describes them as external references
        }
        let a = w.ram(entry);
        let f = scope_call!(w.ghidra_find_function(&a)).unwrap_or_else(|| panic!("no function at {entry:x} ({name})"));
        assert_eq!(w.db.symbol(f).name(), name, "function at {entry:x}");
        checked += 1;
    }
    assert!(checked >= 15, "{checked}");
}

#[test]
fn an_address_inside_a_function_is_a_hole_and_is_asked_once() {
    let Some(program) = funcs_o0("an_address_inside_a_function_is_a_hole_and_is_asked_once") else { return };
    let prog = ProgramDbDecompilerProgram::new(&program).unwrap();
    let mut w = World::new(&prog);
    // main is 0x401295-0x401327; an address well inside it is described as a hole to the end of the body
    let inside = w.ram(0x4012a0);
    let Some(SymbolQuery::Hole(hole)) = prog.mapped_symbols(&inside).unwrap() else { panic!("expected a hole") };
    assert_eq!((hole.first, hole.last), (inside, 0x401327));
    assert!(hole.read_only, "code is read-only");

    assert_eq!(scope_call!(w.ghidra_find_addr(&inside, &none())), None);
    assert_eq!(w.db.program_scope(w.glb).unwrap().query_count(), 1);
    // the whole hole is now known, and carries the read-only property
    let mid = w.ram(0x401310);
    assert_eq!(scope_call!(w.ghidra_find_addr(&mid, &none())), None);
    assert_eq!(scope_call!(w.ghidra_find_container(&mid, 4, &none())), None);
    assert_eq!(w.db.program_scope(w.glb).unwrap().query_count(), 1);
    assert_ne!(w.db.get_property(&mid) & vf::READONLY, 0);
    // an address just inside the entry (within MAX_FUNCTION_OFFCUT) is the function itself
    let near = w.ram(0x401299);
    let Some(SymbolQuery::Symbol(ms)) = prog.mapped_symbols(&near).unwrap() else { panic!("expected the function") };
    assert!(matches!(ms.body, SymbolBody::Function { ref name, size: 8, .. } if name == "main"));
}

#[test]
fn clearing_the_scope_restores_the_properties_and_asks_again() {
    let Some(program) = funcs_o0("clearing_the_scope_restores_the_properties_and_asks_again") else { return };
    let prog = ProgramDbDecompilerProgram::new(&program).unwrap();
    let mut w = World::new(&prog);
    let g = w.glb;
    w.db.lock_default_properties(g).unwrap();
    let inside = w.ram(0x4012a0);
    scope_call!(w.ghidra_find_addr(&inside, &none()));
    assert_ne!(w.db.get_property(&inside) & vf::READONLY, 0);
    w.db.clear_program_scope(g).unwrap();
    assert_eq!(w.db.get_property(&inside), 0);
    scope_call!(w.ghidra_find_addr(&inside, &none()));
    assert_eq!(w.db.program_scope(g).unwrap().query_count(), 2);
}

#[test]
fn global_data_comes_with_its_type_size_and_mutability() {
    let Some(program) = funcs_o0("global_data_comes_with_its_type_size_and_mutability") else { return };
    let prog = ProgramDbDecompilerProgram::new(&program).unwrap();
    let mut w = World::new(&prog);
    // 0x404000 is an 8-byte pointer in `.got.plt`: ElfDefaultGotPltMarkup.processGOTSections makes the block read-only
    let addr = w.ram(0x404000);
    let Some(SymbolQuery::Symbol(ms)) = prog.mapped_symbols(&addr).unwrap() else { panic!("expected data") };
    let SymbolBody::Data { name, addr: at, data_type, read_only, .. } = ms.body else { panic!("expected data") };
    assert_eq!(at, addr);
    assert_eq!(data_type.size, 8);
    assert!(!data_type.name.is_empty());
    assert!(read_only, "`.got.plt` is read-only");
    assert!(!name.is_empty());
    // `data_start` at the start of `.data` stays writable
    let data_start = w.ram(0x404010);
    let Some(SymbolQuery::Symbol(ds)) = prog.mapped_symbols(&data_start).unwrap() else { panic!("expected data") };
    let SymbolBody::Data { read_only: data_read_only, .. } = ds.body else { panic!("expected data") };
    assert!(!data_read_only, "`.data` is writable");

    let entry = scope_call!(w.ghidra_find_addr(&addr, &none())).expect("an entry at the data");
    let sym = w.db.entry(entry).symbol();
    assert_eq!(w.db.symbol(sym).name(), name);
    assert_eq!(w.types.get(w.db.symbol(sym).type_id()).size(), 8);
    assert!(w.db.symbol(sym).is_type_locked());
    assert_ne!(w.db.symbol(sym).flags() & vf::PERSIST, 0, "a global symbol is persistent");
    assert_ne!(w.db.symbol(sym).flags() & vf::READONLY, 0);
    // the second query is from the cache
    let q = w.db.program_scope(w.glb).unwrap().query_count();
    assert_eq!(scope_call!(w.ghidra_find_addr(&addr, &none())), Some(entry));
    assert_eq!(scope_call!(w.ghidra_find_container(&addr, 4, &none())), Some(entry));
    assert_eq!(w.db.program_scope(w.glb).unwrap().query_count(), q);
}

#[test]
fn read_only_data_makes_the_memory_read_only() {
    let Some(program) = funcs_o0("read_only_data_makes_the_memory_read_only") else { return };
    let prog = ProgramDbDecompilerProgram::new(&program).unwrap();
    let mut w = World::new(&prog);
    // the format strings of `main` and `die` are in `.rodata`
    let listing = program.get_listing_store();
    let rodata_strings: Vec<u64> = {
        let listing = listing.read().unwrap();
        listing
            .defined_data()
            .filter(|d| d.data_type().get_name().to_lowercase().contains("string") && d.address().offset() >= 0x402000)
            .map(|d| d.address().offset() as u64)
            .collect()
    };
    assert!(!rodata_strings.is_empty(), "no string data in .rodata");
    let addr = w.ram(rodata_strings[0]);
    let Some(SymbolQuery::Symbol(ms)) = prog.mapped_symbols(&addr).unwrap() else { panic!("expected data") };
    let SymbolBody::Data { read_only, .. } = ms.body else { panic!("expected data") };
    assert!(read_only, "`.rodata` has no writer");
    let entry = scope_call!(w.ghidra_find_addr(&addr, &none())).unwrap();
    let sym = w.db.entry(entry).symbol();
    assert_ne!(w.db.symbol(sym).flags() & vf::READONLY, 0);
    assert_ne!(w.db.get_property(&addr) & vf::READONLY, 0, "the property is cached for the memory");
    assert!(w.db.is_read_only(w.glb, &addr, 1, &none()));
}

#[test]
fn imports_are_functions_in_the_got_and_in_the_plt() {
    let Some(program) = funcs_o0("imports_are_functions_in_the_got_and_in_the_plt") else { return };
    let prog = ProgramDbDecompilerProgram::new(&program).unwrap();
    let mut w = World::new(&prog);
    // the PLT stub of printf is a function named printf (a thunk to the GOT slot)
    let plt = w.ram(0x401050);
    let f = scope_call!(w.ghidra_find_function(&plt)).expect("the printf thunk");
    assert_eq!(w.db.symbol(f).name(), "printf");
    let pf = prog.function_at(&plt).expect("function_at the thunk");
    assert_eq!(pf.name, "printf");
    assert!(pf.is_thunk);
    assert_eq!(pf.entry, plt);
    assert_eq!(pf.body, vec![(plt, 0x401059)]);
    assert!(!pf.is_external);
    assert!(prog.function_at(&w.ram(0x401060)).unwrap().is_no_return, "exit does not return");
    // the GOT slot of printf holds the thunk to the external function: a function symbol of its
    // own body (one byte), and for the external-reference query the function symbol of size 2
    // that `getExternalRef` makes at the queried address
    let got = w.ram(0x405008);
    let Some(SymbolQuery::Symbol(ms)) = prog.mapped_symbols(&got).unwrap() else { panic!("expected the thunk") };
    assert!(matches!(&ms.body, SymbolBody::Function { name, entry, size: 1, .. } if name == "printf" && *entry == got));
    let ext = prog.external_ref(&got).unwrap().expect("the function behind the slot");
    assert!(matches!(&ext.body, SymbolBody::Function { name, entry, size: 2, .. } if name == "printf" && *entry == got));
    let thunk = prog.function_at(&got).expect("the thunk at the slot");
    assert!(thunk.is_thunk && thunk.name == "printf" && thunk.body == vec![(got, 0x405008)]);
    assert_eq!(prog.code_label(&got, None).as_deref(), Some("printf"));
    assert_eq!(prog.code_label(&plt, None).as_deref(), Some("printf"));
    // and through the scope
    let sym = scope_call!(w.ghidra_find_function(&got)).expect("the slot's function");
    assert_eq!(w.db.symbol(sym).name(), "printf");
}

#[test]
fn code_labels_are_names_of_the_primary_symbols() {
    let Some(program) = funcs_o0("code_labels_are_names_of_the_primary_symbols") else { return };
    let prog = ProgramDbDecompilerProgram::new(&program).unwrap();
    let mut w = World::new(&prog);
    let main = w.ram(0x401295);
    assert_eq!(prog.code_label(&main, None).as_deref(), Some("main"));
    // an address with no symbol has no label
    assert_eq!(prog.code_label(&w.ram(0x401296), None), None);
    // through the scope: cached as a code label
    let lab = scope_call!(w.ghidra_find_code_label(&main)).expect("a label");
    assert_eq!(w.db.symbol(lab).name(), "main");
    assert!(matches!(w.db.symbol(lab).kind(), SymbolKind::Label));
    let q = w.db.program_scope(w.glb).unwrap().query_count();
    assert_eq!(scope_call!(w.ghidra_find_code_label(&main)), Some(lab));
    assert_eq!(w.db.program_scope(w.glb).unwrap().query_count(), q);
}

#[test]
fn namespaces_paths_prefixes_and_name_collisions() {
    let Some(program) = funcs_o0("namespaces_paths_prefixes_and_name_collisions") else { return };
    // put a label in a namespace of the program: ns1::ns2::tagged at the first byte of `.bss`
    let (outer_id, inner_id) = {
        let table = program.get_symbol_table();
        let mut table = table.write().unwrap();
        let global = table.get_namespace_by_id(GLOBAL_NAMESPACE_ID).unwrap().expect("global namespace");
        let outer = table.get_or_create_name_space(global, "ns1", SourceType::UserDefined).unwrap();
        let inner = table.get_or_create_name_space(outer.clone(), "ns2", SourceType::UserDefined).unwrap();
        let addr = program_address(&program, 0x404020);
        let label = table.create_label_in_namespace(&addr, "tagged", inner.clone(), SourceType::UserDefined).unwrap();
        table.set_primary_symbol(label.get_id()).unwrap();
        (outer.get_id() as u64, inner.get_id() as u64)
    };
    let prog = ProgramDbDecompilerProgram::new(&program).unwrap();
    let mut w = World::new(&prog);

    let path = prog.namespace_path(inner_id).expect("a namespace path");
    assert_eq!(path.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(), ["ns1", "ns2"]);
    assert_eq!((path[0].id, path[1].id), (outer_id, inner_id));
    assert_eq!(prog.namespace_path(0).unwrap(), vec![], "the global namespace has an empty path");
    assert_eq!(prog.namespace_path(0x7fff_ffff), None);

    let addr = w.ram(0x404020);
    assert_eq!(prog.code_label(&addr, None).as_deref(), Some("ns1_ns2_tagged"));

    // the label is a data symbol (undefined data with a symbol), in the namespace
    let Some(SymbolQuery::Symbol(ms)) = prog.mapped_symbols(&addr).unwrap() else { panic!("expected a symbol") };
    assert_eq!(ms.namespace, inner_id);
    let entry = scope_call!(w.ghidra_find_addr(&addr, &none())).expect("an entry");
    let sym = w.db.entry(entry).symbol();
    assert_eq!(w.db.symbol(sym).name(), "tagged");
    let ns = w.db.resolve_scope_id(inner_id).expect("the namespace scope was built");
    assert_eq!(w.db.full_name(ns), "ns1::ns2");
    assert!(matches!(w.db.scope(ns).backing(), ScopeBacking::ProgramNamespace));
    assert_eq!(w.db.symbol(sym).scope(), ns);
    assert!(w.db.resolve_scope_id(outer_id).is_some());

    // names: `tagged` is used in the namespace, `main` is not (it is global)
    assert!(w.db.ghidra_is_name_used(&prog, ns, "tagged", None));
    assert!(!w.db.ghidra_is_name_used(&prog, ns, "main", None));
    assert!(!w.db.ghidra_is_name_used(&prog, ns, "FUN_00401000", None));
    assert!(prog.is_name_used("tagged", inner_id, 0));
    assert!(!prog.is_name_used("tagged", inner_id, inner_id), "the stop namespace ends the path");

    // walking from a function scope finds it without asking again
    let q = w.db.program_scope(w.glb).unwrap().query_count();
    assert_eq!(scope_call!(w.ghidra_query_by_addr(&addr, &none())), Some(entry));
    assert_eq!(w.db.program_scope(w.glb).unwrap().query_count(), q);
}

fn program_address(program: &ProgramDB, off: i64) -> ghidra_rs::program::model::address::Address {
    use ghidra_rs::program::model::lang::Language;
    let space = Language::get_default_space(&**program.get_language());
    ghidra_rs::program::model::address::Address::new(space, off)
}
