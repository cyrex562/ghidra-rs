//! Tests of the program scope (`ScopeGhidra`) over a scripted program: what is asked, what is
//! cached, what is a hole, namespaces, external references, memory properties. The same scope
//! over an imported ELF is tested in `ghidra-ui-model/tests/decompiler_scope_ghidra.rs`.

use std::collections::HashMap;
use std::sync::Mutex;

use crate::decompiler::core::address::{Address, VarnodeData};
use crate::decompiler::core::arch::{
    DataTypeRef, DecompilerProgram, Hole, InstrPcode, InstrPcodeError, MappedSymbol, NamespaceNode,
    ProgramFunction, SymbolBody, SymbolQuery,
};
use crate::decompiler::core::error::{CoreError, CoreResult};
use crate::decompiler::core::global_context::TrackedSet;
use crate::decompiler::core::ir::varnode_flags as vf;
use crate::decompiler::core::load_image::DataUnavailError;
use crate::decompiler::core::space::{space_flags as sfl, AddrSpace, SpaceId};
use crate::decompiler::core::space_manager::{AddrSpaceManager, RegisterLookup};
use crate::decompiler::core::types::{CoreTypeSet, TypeEnvironment, TypeFactory};

use super::program_scope::{is_dynamic_symbol_name, GhidraEnv};
use super::{Database, ScopeBacking, ScopeId, SymbolKind};

const RAM: SpaceId = SpaceId(2);
const REG: SpaceId = SpaceId(3);

fn ram(off: u64) -> Address {
    Address::new(RAM, off)
}

fn none() -> Address {
    Address::invalid()
}

fn spaces() -> AddrSpaceManager {
    let mut m = AddrSpaceManager::new();
    m.insert_space(AddrSpace::constant()).unwrap();
    m.insert_space(AddrSpace::other()).unwrap();
    m.insert_space(AddrSpace::processor("ram", false, 8, 1, RAM, sfl::HAS_PHYSICAL, 1, 1)).unwrap();
    m.insert_space(AddrSpace::processor("register", false, 4, 1, REG, sfl::HAS_PHYSICAL, 0, 0)).unwrap();
    m.set_default_code_space(RAM).unwrap();
    m.set_default_data_space(RAM).unwrap();
    m
}

fn types() -> TypeFactory {
    let mut f = TypeFactory::new(TypeEnvironment {
        big_endian: false,
        default_size: 8,
        default_data_addr_size: 8,
        stack_pointer_size: Some(8),
        far_pointer: None,
        max_basetype_size: 10,
    });
    f.setup_sizes();
    f.setup_core_types(CoreTypeSet::Sleigh).unwrap();
    f
}

/// A program that answers from a script and remembers what it was asked.
#[derive(Default)]
struct Script {
    mapped: HashMap<u64, SymbolQuery>,
    externals: HashMap<u64, MappedSymbol>,
    labels: HashMap<u64, String>,
    paths: HashMap<u64, Vec<NamespaceNode>>,
    names_used: Vec<String>,
    asked: Mutex<Vec<u64>>,
    asked_external: Mutex<Vec<u64>>,
    asked_label: Mutex<Vec<u64>>,
    asked_name: Mutex<Vec<(String, u64, u64)>>,
}

impl RegisterLookup for Script {
    fn get_register(&self, _name: &str) -> Option<VarnodeData> {
        None
    }
    fn get_register_name(&self, _space: SpaceId, _offset: u64, _size: i32) -> Option<String> {
        None
    }
    fn get_exact_register_name(&self, _space: SpaceId, _offset: u64, _size: i32) -> Option<String> {
        None
    }
}

impl DecompilerProgram for Script {
    fn translator_spec(&self) -> CoreResult<Vec<u8>> {
        Err(CoreError::low("scripted program has no translator"))
    }
    fn compiler_spec(&self) -> CoreResult<Vec<u8>> {
        Err(CoreError::low("scripted program has no compiler spec"))
    }
    fn default_data_space(&self) -> CoreResult<SpaceId> {
        Ok(RAM)
    }
    fn load_fill(&self, _buf: &mut [u8], _addr: &Address) -> Result<(), DataUnavailError> {
        Err(DataUnavailError("no image".into()))
    }
    fn instruction_pcode(&self, addr: &Address) -> Result<InstrPcode, InstrPcodeError> {
        Err(InstrPcodeError::BadData(format!("{addr:?}")))
    }
    fn tracked_registers(&self, _addr: &Address) -> TrackedSet {
        TrackedSet::new()
    }
    fn context_value(&self, _name: &str, _addr: &Address) -> Option<u64> {
        None
    }
    fn user_op_name(&self, _index: i32) -> Option<String> {
        None
    }
    fn mapped_symbols(&self, addr: &Address) -> CoreResult<Option<SymbolQuery>> {
        self.asked.lock().unwrap().push(addr.offset);
        Ok(Some(self.mapped.get(&addr.offset).cloned().unwrap_or(SymbolQuery::Hole(Hole {
            first: *addr,
            last: addr.offset,
            read_only: false,
            volatile: false,
        }))))
    }
    fn external_ref(&self, addr: &Address) -> CoreResult<Option<MappedSymbol>> {
        self.asked_external.lock().unwrap().push(addr.offset);
        Ok(self.externals.get(&addr.offset).cloned())
    }
    fn code_label(&self, addr: &Address, _current: Option<&Address>) -> Option<String> {
        self.asked_label.lock().unwrap().push(addr.offset);
        self.labels.get(&addr.offset).cloned()
    }
    fn namespace_path(&self, id: u64) -> Option<Vec<NamespaceNode>> {
        self.paths.get(&id).cloned()
    }
    fn is_name_used(&self, name: &str, start_id: u64, stop_id: u64) -> bool {
        self.asked_name.lock().unwrap().push((name.to_string(), start_id, stop_id));
        self.names_used.iter().any(|n| n == name)
    }
    fn function_at(&self, _addr: &Address) -> Option<ProgramFunction> {
        None
    }
}

struct Fx {
    spaces: AddrSpaceManager,
    types: TypeFactory,
    db: Database,
    glb: ScopeId,
    prog: Script,
}

fn fx(prog: Script) -> Fx {
    let mut db = Database::new(false);
    let glb = db.new_program_scope().unwrap();
    db.add_range(glb, RAM, 0, u64::MAX);
    Fx { spaces: spaces(), types: types(), db, glb, prog }
}

impl Fx {
    fn glb(&self) -> ScopeId {
        self.glb
    }
}

macro_rules! env {
    ($f:expr) => {
        GhidraEnv { program: &$f.prog, spaces: &$f.spaces, types: &mut $f.types }
    };
}

fn function(name: &str, id: u64, entry: u64, size: i32) -> SymbolQuery {
    SymbolQuery::Symbol(MappedSymbol {
        namespace: 0,
        body: SymbolBody::Function { name: name.into(), id, entry: ram(entry), size },
    })
}

fn data(name: &str, addr: u64, ty: &str, size: i32, read_only: bool, namespace: u64) -> SymbolQuery {
    SymbolQuery::Symbol(MappedSymbol {
        namespace,
        body: SymbolBody::Data {
            name: name.into(),
            id: 0x77,
            addr: ram(addr),
            data_type: DataTypeRef { name: ty.into(), size, desc: None },
            read_only,
            volatile: false,
        },
    })
}

#[test]
fn a_program_scope_is_the_global_scope_with_a_hidden_cache() {
    let f = fx(Script::default());
    assert!(f.db.is_program_scope(f.glb));
    let ps = f.db.program_scope(f.glb).unwrap();
    assert_ne!(ps.cache(), f.glb);
    assert_eq!(f.db.owner_of(ps.cache()), f.glb);
    assert_eq!(f.db.global_scope(), Some(f.glb));
    assert!(matches!(f.db.scope(f.glb).backing(), ScopeBacking::Program(_)));
    // a second global scope is refused, as for any database
    assert!(f.db.clone().new_program_scope().is_err());
}

#[test]
fn a_function_is_fetched_once_and_then_found_in_the_cache() {
    let mut f = fx(Script::default());
    f.prog.mapped.insert(0x1000, function("main", 0x55, 0x1000, 8));
    let g = f.glb();
    let sym = f.db.ghidra_find_function(&mut env!(f), g, &ram(0x1000)).unwrap().unwrap();
    assert_eq!(f.db.symbol(sym).name(), "main");
    assert!(matches!(f.db.symbol(sym).kind(), SymbolKind::Function { consume_size: 8, .. }));
    assert_eq!(f.db.symbol(sym).id(), 0x55);
    assert_eq!(f.db.symbol(sym).scope(), g, "global symbols report the program scope as their owner");
    assert_eq!(*f.prog.asked.lock().unwrap(), vec![0x1000]);

    // the plain `&self` query now finds it, and a second fetch does not ask again
    assert_eq!(f.db.query_function(g, &ram(0x1000)), Some(sym));
    assert_eq!(f.db.find_function(g, &ram(0x1000)), Some(sym));
    let again = f.db.ghidra_find_function(&mut env!(f), g, &ram(0x1000)).unwrap();
    assert_eq!(again, Some(sym));
    assert_eq!(f.prog.asked.lock().unwrap().len(), 1);
    assert_eq!(f.db.program_scope(g).unwrap().query_count(), 1);
}

#[test]
fn a_query_inside_a_function_returns_the_function_but_not_an_entry_at_that_address() {
    let mut f = fx(Script::default());
    f.prog.mapped.insert(0x1004, function("main", 1, 0x1000, 8));
    let g = f.glb();
    // findAddr: the symbol is fetched but it does not start at the address
    assert_eq!(f.db.ghidra_find_addr(&mut env!(f), g, &ram(0x1004), &none()).unwrap(), None);
    // ... and the container is the function's entry
    let e = f.db.ghidra_find_container(&mut env!(f), g, &ram(0x1004), 2, &none()).unwrap().unwrap();
    assert_eq!(f.db.entry(e).addr(), &ram(0x1000));
    assert_eq!(f.prog.asked.lock().unwrap().len(), 1, "second query is served by the cache");
    // the function itself is cached at its entry
    let sym = f.db.ghidra_find_function(&mut env!(f), g, &ram(0x1000)).unwrap().unwrap();
    assert_eq!(f.db.symbol(sym).name(), "main");
    assert_eq!(f.prog.asked.lock().unwrap().len(), 1);
}

#[test]
fn a_hole_is_remembered_and_not_asked_again() {
    let mut f = fx(Script::default());
    f.prog.mapped.insert(
        0x2000,
        SymbolQuery::Hole(Hole { first: ram(0x2000), last: 0x20ff, read_only: true, volatile: false }),
    );
    let g = f.glb();
    assert_eq!(f.db.ghidra_find_addr(&mut env!(f), g, &ram(0x2000), &none()).unwrap(), None);
    assert!(f.db.program_scope(g).unwrap().holes().in_range(&ram(0x2080), 1));
    // any address of the hole is answered without asking
    assert_eq!(f.db.ghidra_find_addr(&mut env!(f), g, &ram(0x2080), &none()).unwrap(), None);
    assert_eq!(f.db.ghidra_find_container(&mut env!(f), g, &ram(0x20ff), 1, &none()).unwrap(), None);
    assert_eq!(*f.prog.asked.lock().unwrap(), vec![0x2000]);
    // the hole carried a property
    assert_ne!(f.db.get_property(&ram(0x2050)) & vf::READONLY, 0);
    assert_eq!(f.db.get_property(&ram(0x2100)) & vf::READONLY, 0);
    // the address after the hole is a new question
    assert_eq!(f.db.ghidra_find_addr(&mut env!(f), g, &ram(0x2100), &none()).unwrap(), None);
    assert_eq!(*f.prog.asked.lock().unwrap(), vec![0x2000, 0x2100]);
}

#[test]
fn clearing_forgets_the_cache_the_holes_and_the_fetched_properties() {
    let mut f = fx(Script::default());
    f.prog.mapped.insert(0x3000, data("ro", 0x3000, "int", 4, true, 0));
    f.prog.mapped.insert(
        0x4000,
        SymbolQuery::Hole(Hole { first: ram(0x4000), last: 0x4000, read_only: false, volatile: true }),
    );
    let g = f.glb();
    f.db.lock_default_properties(g).unwrap();
    f.db.ghidra_find_addr(&mut env!(f), g, &ram(0x3000), &none()).unwrap().unwrap();
    f.db.ghidra_find_addr(&mut env!(f), g, &ram(0x4000), &none()).unwrap();
    assert_ne!(f.db.get_property(&ram(0x3001)) & vf::READONLY, 0);
    assert_ne!(f.db.get_property(&ram(0x4000)) & vf::VOLATIL, 0);

    f.db.clear_program_scope(g).unwrap();
    assert_eq!(f.db.get_property(&ram(0x3001)), 0);
    assert_eq!(f.db.get_property(&ram(0x4000)), 0);
    assert!(!f.db.program_scope(g).unwrap().holes().in_range(&ram(0x4000), 1));
    let cache = f.db.program_scope(g).unwrap().cache();
    assert_eq!(f.db.scope(cache).symbols().count(), 0);
    // asking again goes to the program
    f.db.ghidra_find_addr(&mut env!(f), g, &ram(0x3000), &none()).unwrap().unwrap();
    assert_eq!(f.prog.asked.lock().unwrap().len(), 3);
}

#[test]
fn a_data_symbol_takes_its_type_from_the_name_or_else_the_size() {
    let mut f = fx(Script::default());
    f.prog.mapped.insert(0x5000, data("counter", 0x5000, "int", 4, false, 0));
    f.prog.mapped.insert(0x5010, data("blob", 0x5010, "no_such_type", 6, false, 0));
    let g = f.glb();
    let e1 = f.db.ghidra_find_addr(&mut env!(f), g, &ram(0x5000), &none()).unwrap().unwrap();
    let e2 = f.db.ghidra_find_addr(&mut env!(f), g, &ram(0x5010), &none()).unwrap().unwrap();
    let s1 = f.db.symbol(f.db.entry(e1).symbol());
    let s2 = f.db.symbol(f.db.entry(e2).symbol());
    assert_eq!(f.types.get(s1.type_id()).size(), 4);
    assert_eq!(f.types.get(s2.type_id()).size(), 6);
    assert!(s1.is_type_locked() && s1.is_name_locked());
    assert_eq!(f.db.entry(e2).size(), 6);
    // not read-only
    assert_eq!(s1.flags() & vf::READONLY, 0);
}

/// A data symbol of an `undefined` data type (`DAT_140072450`, an `undefined8` cell) is
/// type-locked with an unknown type, so its size is locked and its type floats
/// (`Symbol::checkSizeTypeLock`, run by `Symbol::decodeBody`); a symbol of a real type is not.
#[test]
fn a_data_symbol_of_an_undefined_type_is_size_type_locked() {
    let mut f = fx(Script::default());
    f.prog.mapped.insert(0x5000, data("cell", 0x5000, "undefined8", 8, false, 0));
    f.prog.mapped.insert(0x5010, data("counter", 0x5010, "int4", 4, false, 0));
    let g = f.glb();
    let e1 = f.db.ghidra_find_addr(&mut env!(f), g, &ram(0x5000), &none()).unwrap().unwrap();
    let e2 = f.db.ghidra_find_addr(&mut env!(f), g, &ram(0x5010), &none()).unwrap().unwrap();
    let cell = f.db.symbol(f.db.entry(e1).symbol());
    let counter = f.db.symbol(f.db.entry(e2).symbol());
    assert!(cell.is_type_locked() && cell.is_size_type_locked());
    assert!(counter.is_type_locked() && !counter.is_size_type_locked());
}

#[test]
fn a_symbol_in_a_namespace_builds_the_namespace_and_marks_its_range_a_hole() {
    let mut f = fx(Script::default());
    f.prog.paths.insert(7, vec![NamespaceNode { id: 7, name: "ns".into() }]);
    f.prog.mapped.insert(0x6000, data("inner", 0x6000, "int", 4, false, 7));
    let g = f.glb();
    let e = f.db.ghidra_find_addr(&mut env!(f), g, &ram(0x6000), &none()).unwrap().unwrap();
    let sym = f.db.entry(e).symbol();
    let ns = f.db.resolve_scope_id(7).expect("namespace scope was built");
    assert_eq!(f.db.scope(ns).name(), "ns");
    assert!(matches!(f.db.scope(ns).backing(), ScopeBacking::ProgramNamespace));
    assert_eq!(f.db.scope(ns).parent(), Some(g));
    assert_eq!(f.db.symbol(sym).scope(), ns);
    assert_eq!(f.db.full_name(ns), "ns");
    // the namespace owns the range, and the address now maps to it
    assert!(f.db.scope(ns).range_tree().in_range(&ram(0x6000), 4));
    assert_eq!(f.db.map_scope(Some(g), &ram(0x6002), &none()), Some(ns));
    // the program scope's own query for that address is a hole now
    assert_eq!(f.db.ghidra_find_addr(&mut env!(f), g, &ram(0x6000), &none()).unwrap(), None);
    // the walking query finds it in the namespace scope without asking again
    let q = f.db.ghidra_query_by_addr(&mut env!(f), g, &ram(0x6000), &none()).unwrap();
    assert_eq!(q, Some(e));
    assert_eq!(f.prog.asked.lock().unwrap().len(), 1);
}

#[test]
fn an_unknown_namespace_is_an_error() {
    let mut f = fx(Script::default());
    f.prog.mapped.insert(0x6000, data("inner", 0x6000, "int", 4, false, 99));
    let g = f.glb();
    let err = f.db.ghidra_find_addr(&mut env!(f), g, &ram(0x6000), &none()).unwrap_err();
    assert!(err.to_string().contains("namespace"), "{err}");
}

#[test]
fn nested_namespaces_are_built_along_the_path() {
    let mut f = fx(Script::default());
    f.prog.paths.insert(
        9,
        vec![NamespaceNode { id: 8, name: "outer".into() }, NamespaceNode { id: 9, name: "inner".into() }],
    );
    f.prog.mapped.insert(0x6100, data("v", 0x6100, "int", 4, false, 9));
    let g = f.glb();
    f.db.ghidra_find_addr(&mut env!(f), g, &ram(0x6100), &none()).unwrap().unwrap();
    let inner = f.db.resolve_scope_id(9).unwrap();
    assert_eq!(f.db.full_name(inner), "outer::inner");
    assert!(f.db.resolve_scope_id(8).is_some());
}

#[test]
fn a_space_outside_the_global_range_is_never_asked() {
    let mut f = fx(Script::default());
    let g = f.glb();
    let reg = Address::new(REG, 0x10);
    assert_eq!(f.db.ghidra_find_addr(&mut env!(f), g, &reg, &none()).unwrap(), None);
    assert!(f.prog.asked.lock().unwrap().is_empty());
    // once the register space is in the global range it is
    f.db.add_range(g, REG, 0, 0xff);
    f.db.ghidra_find_addr(&mut env!(f), g, &reg, &none()).unwrap();
    assert_eq!(f.prog.asked.lock().unwrap().len(), 1);
}

#[test]
fn an_external_reference_resolves_to_the_function_through_the_program() {
    let mut f = fx(Script::default());
    f.prog.mapped.insert(
        0x7000,
        SymbolQuery::Symbol(MappedSymbol {
            namespace: 0,
            body: SymbolBody::ExternRef { name: "printf".into(), addr: ram(0x7000), ref_addr: ram(0x7000) },
        }),
    );
    f.prog.externals.insert(
        0x7000,
        MappedSymbol {
            namespace: 0,
            body: SymbolBody::Function { name: "printf".into(), id: 0x99, entry: ram(0x7000), size: 2 },
        },
    );
    let g = f.glb();
    let ext = f.db.ghidra_find_external_ref(&mut env!(f), g, &ram(0x7000)).unwrap().unwrap();
    assert_eq!(f.db.symbol(ext).name(), "printf_exref");
    assert!(matches!(f.db.symbol(ext).kind(), SymbolKind::ExternRef { ref_addr } if *ref_addr == ram(0x7000)));
    assert_eq!(f.db.symbol(ext).flags() & vf::READONLY, 0);

    let func = f.db.ghidra_resolve_external_ref_function(&mut env!(f), g, ext).unwrap().unwrap();
    assert_eq!(f.db.symbol(func).name(), "printf");
    assert_eq!(*f.prog.asked_external.lock().unwrap(), vec![0x7000]);
    // resolved again from the cache
    let again = f.db.ghidra_resolve_external_ref_function(&mut env!(f), g, ext).unwrap();
    assert_eq!(again, Some(func));
    assert_eq!(f.prog.asked_external.lock().unwrap().len(), 1);
    // the function is mapped at the address of the reference (as `getExternalRef` does), so the
    // plain function query finds it now
    assert_eq!(f.db.ghidra_query_function(&mut env!(f), g, &ram(0x7000)).unwrap(), Some(func));
    assert_eq!(f.prog.asked.lock().unwrap().len(), 1);
}

#[test]
fn the_walking_query_resolves_an_external_reference_to_its_function() {
    let mut f = fx(Script::default());
    f.prog.mapped.insert(
        0x7000,
        SymbolQuery::Symbol(MappedSymbol {
            namespace: 0,
            body: SymbolBody::ExternRef { name: "printf".into(), addr: ram(0x7000), ref_addr: ram(0x7000) },
        }),
    );
    f.prog.externals.insert(
        0x7000,
        MappedSymbol {
            namespace: 0,
            body: SymbolBody::Function { name: "printf".into(), id: 0x99, entry: ram(0x7000), size: 2 },
        },
    );
    let g = f.glb();
    let via = f.db.ghidra_query_external_ref_function(&mut env!(f), g, &ram(0x7000)).unwrap().unwrap();
    assert_eq!(f.db.symbol(via).name(), "printf");
    assert!(matches!(f.db.symbol(via).kind(), SymbolKind::Function { .. }));
    assert_eq!(*f.prog.asked.lock().unwrap(), vec![0x7000]);
    assert_eq!(*f.prog.asked_external.lock().unwrap(), vec![0x7000]);
}

#[test]
fn an_external_reference_to_an_unknown_function_resolves_to_nothing() {
    let mut f = fx(Script::default());
    f.prog.mapped.insert(
        0x7100,
        SymbolQuery::Symbol(MappedSymbol {
            namespace: 0,
            body: SymbolBody::ExternRef { name: "gone".into(), addr: ram(0x7100), ref_addr: ram(0x7100) },
        }),
    );
    let g = f.glb();
    let ext = f.db.ghidra_find_external_ref(&mut env!(f), g, &ram(0x7100)).unwrap().unwrap();
    assert_eq!(f.db.ghidra_resolve_external_ref_function(&mut env!(f), g, ext).unwrap(), None);
    // a function symbol is not an external reference
    f.prog.mapped.insert(0x1000, function("main", 1, 0x1000, 4));
    let fsym = f.db.ghidra_find_function(&mut env!(f), g, &ram(0x1000)).unwrap().unwrap();
    assert!(f.db.ghidra_resolve_external_ref_function(&mut env!(f), g, fsym).is_err());
    assert_eq!(f.db.ghidra_find_external_ref(&mut env!(f), g, &ram(0x1000)).unwrap(), None);
}

#[test]
fn a_code_label_is_asked_for_by_name_and_cached() {
    let mut f = fx(Script::default());
    f.prog.labels.insert(0x8000, "LAB_8000".into());
    let g = f.glb();
    let lab = f.db.ghidra_find_code_label(&mut env!(f), g, &ram(0x8000)).unwrap().unwrap();
    assert_eq!(f.db.symbol(lab).name(), "LAB_8000");
    assert!(matches!(f.db.symbol(lab).kind(), SymbolKind::Label));
    let again = f.db.ghidra_find_code_label(&mut env!(f), g, &ram(0x8000)).unwrap();
    assert_eq!(again, Some(lab));
    assert_eq!(f.prog.asked_label.lock().unwrap().len(), 1);
    // no label: nothing, and asking again asks again (as in C++)
    assert_eq!(f.db.ghidra_find_code_label(&mut env!(f), g, &ram(0x8010)).unwrap(), None);
    assert_eq!(f.db.ghidra_find_code_label(&mut env!(f), g, &ram(0x8010)).unwrap(), None);
    assert_eq!(f.prog.asked_label.lock().unwrap().len(), 3);
    // the walking form
    assert_eq!(f.db.ghidra_query_code_label(&mut env!(f), g, &ram(0x8000)).unwrap(), Some(lab));
}

#[test]
fn a_label_at_a_data_symbol_is_not_asked_for() {
    let mut f = fx(Script::default());
    f.prog.mapped.insert(0x5000, data("counter", 0x5000, "int", 4, false, 0));
    f.prog.labels.insert(0x5000, "counter".into());
    let g = f.glb();
    f.db.ghidra_find_addr(&mut env!(f), g, &ram(0x5000), &none()).unwrap().unwrap();
    // an entry (not a label) is there: findCodeLabel does not ask the program
    assert_eq!(f.db.ghidra_find_code_label(&mut env!(f), g, &ram(0x5000)).unwrap(), None);
    assert!(f.prog.asked_label.lock().unwrap().is_empty());
}

#[test]
fn walking_queries_start_at_a_function_scope_and_reach_the_program_scope() {
    let mut f = fx(Script::default());
    f.prog.mapped.insert(0x5000, data("counter", 0x5000, "int", 4, false, 0));
    let g = f.glb();
    let fscope = f.db.attach_scope(super::Scope::new_internal(0x100, "fn"), Some(g)).unwrap();
    f.db.restrict_scope(fscope, super::FuncId::default());
    let e = f.db.ghidra_query_by_addr(&mut env!(f), fscope, &ram(0x5000), &none()).unwrap().unwrap();
    assert_eq!(f.db.symbol(f.db.entry(e).symbol()).name(), "counter");
    let c = f.db.ghidra_query_container(&mut env!(f), fscope, &ram(0x5001), 2, &none()).unwrap();
    assert_eq!(c, Some(e));
    assert_eq!(f.prog.asked.lock().unwrap().len(), 1);
    // the plain `&self` form agrees now
    assert_eq!(f.db.query_by_addr(fscope, &ram(0x5000), &none()), Some(e));
}

#[test]
fn symbols_added_to_the_program_scope_go_to_the_cache() {
    let mut f = fx(Script::default());
    let g = f.glb();
    let int4 = f.types.get_base(4, crate::decompiler::core::types::Metatype::Int).unwrap();
    let e = f.db.add_symbol_at(g, "made_up", int4, &ram(0x9000), &none(), &f.spaces, &f.types).unwrap();
    assert_eq!(f.db.query_by_addr(g, &ram(0x9000), &none()), Some(e));
    let cache = f.db.program_scope(g).unwrap().cache();
    assert_eq!(f.db.scope(cache).symbols().count(), 1);
    assert_eq!(f.db.scope(g).symbols().count(), 0);
    // a new symbol never reaches the program
    assert!(f.prog.asked.lock().unwrap().is_empty());
}

#[test]
fn default_names_are_recognised_as_dynamic() {
    assert!(is_dynamic_symbol_name("FUN_00401000"));
    assert!(is_dynamic_symbol_name("DAT_0040abcd"));
    assert!(!is_dynamic_symbol_name("FUN_1"));
    assert!(!is_dynamic_symbol_name("LAB_00401000"));
    assert!(!is_dynamic_symbol_name("FUNC00401000"));
    assert!(!is_dynamic_symbol_name("FUN_0040100G"));
    assert!(!is_dynamic_symbol_name("FUN_0040ABCD"));
}

#[test]
fn name_collisions_in_a_namespace_are_decided_by_the_program() {
    let mut f = fx(Script::default());
    f.prog.paths.insert(7, vec![NamespaceNode { id: 7, name: "ns".into() }]);
    f.prog.mapped.insert(0x6000, data("inner", 0x6000, "int", 4, false, 7));
    f.prog.names_used.push("taken".into());
    let g = f.glb();
    f.db.ghidra_find_addr(&mut env!(f), g, &ram(0x6000), &none()).unwrap().unwrap();
    let ns = f.db.resolve_scope_id(7).unwrap();
    assert!(f.db.ghidra_is_name_used(&f.prog, ns, "taken", None));
    assert!(!f.db.ghidra_is_name_used(&f.prog, ns, "free", None));
    assert_eq!(*f.prog.asked_name.lock().unwrap(), vec![("taken".to_string(), 7, 0), ("free".to_string(), 7, 0)]);
    // default names are assumed not to collide, without asking
    assert!(!f.db.ghidra_is_name_used(&f.prog, ns, "FUN_00401000", None));
    assert_eq!(f.prog.asked_name.lock().unwrap().len(), 2);
    // another namespace as the stop point is passed on by its id
    f.prog.paths.insert(8, vec![NamespaceNode { id: 8, name: "other".into() }]);
    f.prog.mapped.insert(0x6200, data("v", 0x6200, "int", 4, false, 8));
    f.db.ghidra_find_addr(&mut env!(f), g, &ram(0x6200), &none()).unwrap().unwrap();
    let other = f.db.resolve_scope_id(8).unwrap();
    f.db.ghidra_is_name_used(&f.prog, ns, "x", Some(other));
    assert_eq!(f.prog.asked_name.lock().unwrap().last().unwrap(), &("x".to_string(), 7, 8));
}

#[test]
fn deleting_a_program_scope_deletes_its_cache() {
    let mut f = fx(Script::default());
    let g = f.glb();
    let cache = f.db.program_scope(g).unwrap().cache();
    f.db.delete_scope(g).unwrap();
    assert!(f.db.get_scope(cache).is_none());
    assert!(f.db.get_scope(g).is_none());
}

#[test]
fn a_wrong_scope_kind_is_an_error_not_a_panic() {
    let mut f = fx(Script::default());
    let g = f.glb();
    let ns = f.db.find_create_scope(5, "ns", Some(g)).unwrap();
    assert!(f.db.ghidra_find_addr(&mut env!(f), ns, &ram(0), &none()).is_err());
    assert!(f.db.lock_default_properties(ns).is_err());
}
