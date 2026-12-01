//! Tests for the Mach-O loader and builder over the zig-built fixtures in
//! `tests/fixtures/macho`. Tests that need a Ghidra distribution (for the compiled languages) skip
//! themselves without one.

use super::*;
use crate::program::model::address::factory::AddressFactory;
use crate::program::model::mem::Memory;
use crate::program::model::symbol::SymbolTable;
use crate::app::util::opinion::macho_program_builder::HEADER_SYMBOL;
use crate::app::plugin::processors::sleigh::sleigh_language_provider::{require_ghidra_distribution, SleighLanguageProvider};
use crate::app::util::bin::byte_array_provider::ByteArrayProvider;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::lang::LanguageID;
use crate::program::model::mem::memory_block::EXTERNAL_BLOCK_NAME;
use crate::program::model::symbol::SymbolType;
use crate::program::util::default_language_service::DefaultLanguageService;
use crate::app::util::opinion::macho_program_builder::UNDEFINED_SYMBOL_SPACING;
use crate::util::task::DummyMonitor;

fn fixture(name: &str) -> Vec<u8> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/macho/");
    std::fs::read(format!("{path}{name}")).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn provider(bytes: Vec<u8>) -> Rc<dyn ByteProvider> {
    Rc::new(ByteArrayProvider::new(bytes))
}

/// Loads a fixture into a new program of `language`; `None` without a Ghidra distribution.
fn load(test: &str, name: &str, language: &str, cspec: &str) -> Option<(Arc<ProgramDB>, Arc<MessageLog>)> {
    let dist = require_ghidra_distribution(test)?;
    let service = DefaultLanguageService::from_sleigh_provider(SleighLanguageProvider::from_ghidra_installation(&dist));
    let language = service.get_sleigh_language(&LanguageID::new(language).unwrap()).unwrap();
    let db = Arc::new(ProgramDB::new(name.into(), language).unwrap());
    let id = db.compatible_compiler_spec_ids().into_iter().find(|id| id.get_id_as_string() == cspec).unwrap();
    db.set_compiler_spec_id(id);
    let program: Arc<dyn Program> = db.clone();
    let log = Arc::new(MessageLog::new());
    MachoLoader::new().load(provider(fixture(name)), &program, &[], &log, &DummyMonitor).unwrap();
    Some((db, log))
}

fn blocks(db: &ProgramDB) -> Vec<(String, i64, i64, bool, String)> {
    let mut v: Vec<_> = db
        .get_memory()
        .read()
        .unwrap()
        .get_block_handles()
        .into_iter()
        .map(|h| {
            let b = h.read().unwrap();
            (b.get_name().to_owned(), b.get_start().offset(), b.get_size() as i64, b.is_initialized(), b.get_comment().unwrap_or("").to_owned())
        })
        .collect();
    v.sort_by_key(|b| b.1);
    v
}

fn symbols_named(db: &ProgramDB, name: &str) -> Vec<(i64, SymbolType)> {
    let table = db.get_symbol_table();
    let table = table.read().unwrap();
    let mut it = table.get_all_symbols(false);
    let mut found = Vec::new();
    while let Some(s) = it.next_symbol() {
        if s.get_name() == name {
            found.push((s.get_address().offset(), s.get_symbol_type()));
        }
    }
    found
}

#[test]
fn the_loader_is_named_as_the_opinions_name_it() {
    assert_eq!(MachoLoader::new().get_name(), "Mac OS X Mach-O");
}

#[test]
fn load_specs_follow_the_cpu_type_opinions() {
    let loader = MachoLoader::new();
    let x86 = loader.find_supported_load_specs(provider(fixture("funcs-x86_64-O0"))).unwrap();
    assert_eq!(
        x86,
        vec![MachoLoadSpec { image_base: 0, language: "x86:LE:64:default", compiler_spec: "gcc" }]
    );
    let arm = loader.find_supported_load_specs(provider(fixture("funcs-arm64-O2"))).unwrap();
    assert_eq!(
        arm,
        vec![MachoLoadSpec { image_base: 0, language: "AARCH64:LE:64:AppleSilicon", compiler_spec: "default" }]
    );
}

#[test]
fn files_that_are_not_mach_o_get_no_load_spec() {
    let loader = MachoLoader::new();
    assert!(loader.find_supported_load_specs(provider(vec![1, 2, 3])).unwrap().is_empty());
    assert!(loader.find_supported_load_specs(provider(b"\x7fELF\x02\x01\x01\0".to_vec())).unwrap().is_empty());
    // a magic with a truncated header does not parse
    assert!(loader.find_supported_load_specs(provider(vec![0xcf, 0xfa, 0xed, 0xfe, 0, 0])).unwrap().is_empty());
}

#[test]
fn x86_64_segments_split_into_the_blocks_of_their_sections() {
    let Some((db, log)) = load("x86_64_segments_split_into_the_blocks_of_their_sections", "funcs-x86_64-O0", "x86:LE:64:default", "gcc")
    else {
        return;
    };
    let got: Vec<(String, i64, i64)> = blocks(&db).into_iter().map(|b| (b.0, b.1, b.2)).collect();
    let expected = [
        ("__TEXT", 0x1_0000_0000, 0x15d0),
        ("__text", 0x1_0000_15d0, 0x1f0),
        ("__stubs", 0x1_0000_17c0, 0xc),
        ("__stub_helper", 0x1_0000_17cc, 0x24),
        ("__cstring", 0x1_0000_17f0, 0x17),
        ("__TEXT", 0x1_0000_1807, 1),
        ("__unwind_info", 0x1_0000_1808, 0x48),
        ("__TEXT", 0x1_0000_1850 - 8, 8),
        ("__eh_frame", 0x1_0000_1850, 0x18),
        ("__got", 0x1_0000_2000, 8),
        ("__la_symbol_ptr", 0x1_0000_3000, 0x10),
        ("__data", 0x1_0000_3010, 8),
        ("__LINKEDIT", 0x1_0000_4000, 0x564),
        ("__LINKEDIT", 0x1_0000_4564, 0x1000 - 0x564),
    ];
    // the gaps between sections keep the segment's name; compare the named sections exactly
    for (name, start, size) in expected.iter().filter(|b| b.0 != "__TEXT") {
        assert!(got.contains(&(name.to_string(), *start, *size)), "no block {name} at {start:#x}: {got:x?}\n{log}");
    }
    let text = got.iter().find(|b| b.1 == 0x1_0000_0000).unwrap();
    assert_eq!(text, &("__TEXT".to_owned(), 0x1_0000_0000, 0x15d0));
    // the section blocks carry the section's permissions and the segment name as comment
    let all = blocks(&db);
    let text_section = all.iter().find(|b| b.0 == "__text").unwrap();
    assert_eq!(text_section.4, "__TEXT");
    // the __LINKEDIT tail past the file bytes is uninitialized
    assert!(all.iter().any(|b| b.0 == "__LINKEDIT" && !b.3), "{all:x?}");
    assert_eq!(db.get_program_info("Mach-O File Type").as_deref(), Some("EXECUTE"));
    assert_eq!(db.get_program_info("Relocatable").as_deref(), Some("false"));
}

#[test]
fn the_entry_point_symbols_and_stubs_are_created() {
    let Some((db, log)) = load("the_entry_point_symbols_and_stubs_are_created", "funcs-x86_64-O0", "x86:LE:64:default", "gcc") else {
        return;
    };
    // LC_MAIN: entry offset from the __TEXT segment, labelled `entry` and made an entry point
    assert_eq!(symbols_named(&db, "entry"), vec![(0x1_0000_1710, SymbolType::Function)]);
    assert!(db.get_symbol_table().read().unwrap().is_external_entry_point(&db.get_language().get_address_factory().get_default_address_space().unwrap().address(0x1_0000_1710)).unwrap());
    // the symbol table's defined symbols
    assert_eq!(symbols_named(&db, "_leaf_add").len(), 1);
    // the header is labelled
    assert_eq!(symbols_named(&db, HEADER_SYMBOL), vec![(0x1_0000_0000, SymbolType::Label)]);
    // the stubs are one-byte functions thunked to the external functions of the imports
    let functions = db.get_function_store();
    let functions = functions.read().unwrap();
    let externals = db.get_external_store();
    let externals = externals.read().unwrap();
    let symbols = db.get_symbol_table();
    let symbols = symbols.read().unwrap();
    let space = db.get_language().get_address_factory().get_default_address_space().unwrap();
    for (addr, name) in [(0x1_0000_17c0, "_exit"), (0x1_0000_17c6, "_printf")] {
        let f = functions.function_at(&space.address(addr)).unwrap_or_else(|| panic!("no stub function at {addr:#x}\n{log}"));
        assert!(f.is_thunk(), "{name}");
        assert_eq!(functions.function_name(f.id(), &symbols, &externals).as_deref(), Some(name));
    }
    // `_exit` and `_printf` already have a symbol (their stub functions), so processUndefinedSymbols
    // finds nothing to put in the EXTERNAL block for them; `dyld_stub_binder` is only in the
    // __got, so it gets a label there
    let external = blocks(&db).into_iter().find(|b| b.0 == EXTERNAL_BLOCK_NAME).expect("an EXTERNAL block");
    assert_eq!(external.2, UNDEFINED_SYMBOL_SPACING);
    let in_external = |a: &i64| (external.1..external.1 + external.2).contains(a);
    assert!(symbols_named_in(&symbols, "dyld_stub_binder").iter().any(in_external), "dyld_stub_binder has no label in EXTERNAL");
    assert!(!symbols_named_in(&symbols, "_exit").iter().any(in_external));
}

fn symbols_named_in(table: &crate::program::database::symbol::symbol_manager::SymbolManagerDB, name: &str) -> Vec<i64> {
    let mut it = table.get_all_symbols(false);
    let mut found = Vec::new();
    while let Some(s) = it.next_symbol() {
        if s.get_name() == name {
            found.push(s.get_address().offset());
        }
    }
    found
}

#[test]
fn bound_pointers_hold_the_addresses_of_the_symbols_they_bind_and_are_marked_up_as_pointers() {
    let Some((db, _)) = load("bound_pointers_hold_the_addresses_of_the_symbols_they_bind", "funcs-x86_64-O0", "x86:LE:64:default", "gcc")
    else {
        return;
    };
    let external = blocks(&db).into_iter().find(|b| b.0 == EXTERNAL_BLOCK_NAME).unwrap();
    let space = db.get_language().get_address_factory().get_default_address_space().unwrap();
    let memory = db.get_memory();
    let memory = memory.read().unwrap();
    let read = |slot: i64| {
        let mut bytes = [0u8; 8];
        assert_eq!(memory.get_bytes(&space.address(slot), &mut bytes), 8);
        i64::from_le_bytes(bytes)
    };
    // the lazy pointers are bound to the global symbols of their names: the stub functions
    assert_eq!(read(0x1_0000_3000), 0x1_0000_17c0, "_exit");
    assert_eq!(read(0x1_0000_3008), 0x1_0000_17c6, "_printf");
    // the __got slot of dyld_stub_binder points into the EXTERNAL block
    assert!((external.1..external.1 + external.2).contains(&read(0x1_0000_2000)));
    for slot in [0x1_0000_2000_i64, 0x1_0000_3000, 0x1_0000_3008] {
        let data = db.defined_data_at(&space.address(slot)).expect("pointer data in the pointer sections");
        assert!(data.is_pointer(), "{slot:#x}");
    }
}

#[test]
fn the_libraries_are_recorded() {
    let Some((db, _)) = load("the_libraries_are_recorded", "funcs-x86_64-O0", "x86:LE:64:default", "gcc") else { return };
    assert_eq!(db.get_program_info("Required Library [   0]").as_deref(), Some("/usr/lib/libSystem.B.dylib"));
    let externals = db.get_external_store();
    let externals = externals.read().unwrap();
    assert!(externals.library_named("/usr/lib/libSystem.B.dylib").is_some());
    // the bound symbols moved into the dylib they come from
    let loc = externals.unique_location(Some("/usr/lib/libSystem.B.dylib"), "_exit");
    assert!(loc.is_some(), "_exit is bound to libSystem");
}

#[test]
fn arm64_loads_with_the_apple_silicon_language() {
    let Some((db, log)) = load("arm64_loads_with_the_apple_silicon_language", "funcs-arm64-O0", "AARCH64:LE:64:AppleSilicon", "default")
    else {
        return;
    };
    let space = db.get_language().get_address_factory().get_default_address_space().unwrap();
    assert_eq!(symbols_named(&db, "entry").len(), 1, "{log}");
    let functions = db.get_function_store();
    let functions = functions.read().unwrap();
    for addr in [0x1_0000_188c_i64, 0x1_0000_1898] {
        let f = functions.function_at(&space.address(addr)).unwrap_or_else(|| panic!("no stub at {addr:#x}"));
        assert!(f.is_thunk());
    }
}
