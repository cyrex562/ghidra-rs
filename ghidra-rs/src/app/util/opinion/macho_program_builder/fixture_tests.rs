//! Tests of the builder's relocation records, relocation-error bookmarks and lazy-pointer labels
//! over the loaded `funcs-x86_64-O0` fixture. They skip without a Ghidra distribution (the
//! fixture needs the compiled languages).

use super::*;
use crate::app::util::bin::byte_array_provider::ByteArrayProvider;
use crate::format::macho::relocation::test_support::{data_address, external, info, loaded, peek, poke, symbol_index};
use crate::format::macho::relocation::x86_64_macho_relocation_constants::{X86_64_RELOC_TLV, X86_64_RELOC_UNSIGNED};
use crate::program::model::address::factory::AddressFactory;
use crate::program::model::listing::bookmark_type;
use crate::program::model::reloc::RelocationStatus;
use crate::program::model::symbol::{Reference, SymbolTable, SymbolType};
use crate::util::task::DummyMonitor;

const NAME: &str = "funcs-x86_64-O0";
const LANG: &str = "x86:LE:64:default";

fn fixture_bytes() -> Vec<u8> {
    std::fs::read(format!("{}/tests/fixtures/macho/{NAME}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

/// A builder over the already loaded fixture, with its header parsed.
fn builder<'a>(db: &'a ProgramDB, log: &'a MessageLog, monitor: &'a DummyMonitor) -> MachoProgramBuilder<'a> {
    let provider: Rc<dyn ByteProvider> = Rc::new(ByteArrayProvider::new(fixture_bytes()));
    let file_bytes = db.get_memory().read().unwrap().get_all_file_bytes().remove(0);
    let mut builder = MachoProgramBuilder::new(db, provider, file_bytes, log, monitor).unwrap();
    builder.header.parse().unwrap();
    builder
}

/// The error bookmarks: address, type, category, comment.
fn error_bookmarks(db: &ProgramDB) -> Vec<(i64, String, String, String)> {
    let store = db.get_bookmark_store();
    let store = store.read().unwrap();
    let mut marks: Vec<_> = store
        .bookmarks_of_type(bookmark_type::ERROR)
        .map(|b| (b.address().offset(), b.type_name().to_string(), b.category().to_string(), b.comment().to_string()))
        .collect();
    marks.sort();
    marks
}

fn symbol_count(db: &ProgramDB) -> usize {
    let table = db.get_symbol_table();
    let table = table.read().unwrap();
    let mut it = table.get_all_symbols(false);
    let mut count = 0;
    while it.next_symbol().is_some() {
        count += 1;
    }
    count
}

#[test]
fn an_applied_relocation_is_recorded_with_its_values_original_bytes_and_target() {
    let Some((db, header)) = loaded("an_applied_relocation_is_recorded", NAME, LANG, "gcc") else { return };
    let (log, monitor) = (MessageLog::new(), DummyMonitor);
    let builder = builder(&db, &log, &monitor);
    let at = data_address(&db, &header, 0);
    let original = peek(&db, &at, 8);
    poke(&db, &at, &0x10_i64.to_le_bytes());
    let symbol = symbol_index(&header, "_fact");

    let before = db.get_relocation_table().unwrap().get_size();
    builder.perform_relocations(vec![(external(symbol, X86_64_RELOC_UNSIGNED, 3, false), at.clone())]);

    let table = db.get_relocation_table().unwrap();
    assert_eq!(table.get_size(), before + 1);
    let recorded = table.get_relocations(&at);
    assert_eq!(recorded.len(), 1);
    let relocation = &recorded[0];
    assert_eq!(relocation.status(), RelocationStatus::Applied);
    assert_eq!(relocation.type_(), X86_64_RELOC_UNSIGNED);
    // value, length, pc-relative, external, scattered
    assert_eq!(relocation.values(), &[i64::from(symbol), 3, 0, 1, 0]);
    assert_eq!(relocation.symbol_name(), Some("_fact"));
    assert_eq!(relocation.bytes(), Some(&original[..]), "the bytes of the file, not what the relocation wrote");
    assert_eq!(peek(&db, &at, 8), (0x1_0000_15f0_i64 + 0x10).to_le_bytes());
    assert!(error_bookmarks(&db).is_empty());
    assert!(log.to_string().is_empty(), "{log}");
}

#[test]
fn skipped_and_failed_relocations_are_recorded_and_a_failure_is_bookmarked() {
    let Some((db, header)) = loaded("skipped_and_failed_relocations_are_recorded", NAME, LANG, "gcc") else { return };
    let (log, monitor) = (MessageLog::new(), DummyMonitor);
    let builder = builder(&db, &log, &monitor);
    let skipped_at = data_address(&db, &header, 0);
    let failed_at = data_address(&db, &header, 1);
    let unsupported_at = data_address(&db, &header, 2);
    let symbol = symbol_index(&header, "_fact");

    builder.perform_relocations(vec![
        // a local (non-external) relocation needs no work
        (info(1, X86_64_RELOC_UNSIGNED, 3, false, false), skipped_at.clone()),
        // a symbol the symbol table does not have
        (external(9999, X86_64_RELOC_UNSIGNED, 3, false), failed_at.clone()),
        // a type the handler does not do
        (external(symbol, X86_64_RELOC_TLV, 2, true), unsupported_at.clone()),
    ]);

    let table = db.get_relocation_table().unwrap();
    let status_at = |a: &Address| table.get_relocations(a).iter().map(|r| r.status()).collect::<Vec<_>>();
    assert_eq!(status_at(&skipped_at), [RelocationStatus::Skipped]);
    assert_eq!(status_at(&failed_at), [RelocationStatus::Failure]);
    assert_eq!(status_at(&unsupported_at), [RelocationStatus::Unsupported]);
    assert_eq!(table.get_relocations(&failed_at)[0].bytes(), None, "a failure changed no bytes");

    // error bookmarks, in the `Relocations` category, only for the two that went wrong
    let expected_unsupported = format!("Relocation type 0x9 at address {unsupported_at} is not supported");
    let expected_failure = format!("Relocation failure at address {failed_at}: Relocation target not found");
    assert_eq!(
        error_bookmarks(&db),
        vec![
            (failed_at.offset(), "Error".to_string(), "Relocations".to_string(), expected_failure.clone()),
            (unsupported_at.offset(), "Error".to_string(), "Relocations".to_string(), expected_unsupported.clone()),
        ]
    );
    let log = log.to_string();
    assert!(log.contains(&expected_failure) && log.contains(&expected_unsupported), "{log}");
}

#[test]
fn a_relocation_of_an_unhandled_machine_is_logged_and_still_recorded_as_a_failure() {
    let Some((db, header)) = loaded("an_unhandled_machine_relocation", NAME, LANG, "gcc") else { return };
    let (log, monitor) = (MessageLog::new(), DummyMonitor);
    let mut builder = builder(&db, &log, &monitor);
    // pretend the image is for a machine without a handler (Java records the relocation anyway)
    let mut bytes = fixture_bytes();
    bytes[4..8].copy_from_slice(&0x7f_i32.to_le_bytes());
    let mut other = MachHeader::new(Rc::new(ByteArrayProvider::new(bytes))).unwrap();
    other.parse().unwrap();
    builder.header = other;

    let at = data_address(&db, &header, 0);
    builder.perform_relocations(vec![(external(1, X86_64_RELOC_UNSIGNED, 3, false), at.clone())]);
    assert!(log.to_string().contains("No relocation handler for machine type 0x7f"), "{log}");
    let table = db.get_relocation_table().unwrap();
    assert_eq!(table.get_relocations(&at).iter().map(|r| r.status()).collect::<Vec<_>>(), [RelocationStatus::Failure]);
    assert_eq!(table.get_relocations(&at)[0].symbol_name(), None);
    assert!(error_bookmarks(&db).is_empty(), "no handler, no error to bookmark");
}

#[test]
fn lazy_pointer_targets_get_a_label_in_a_namespace_named_for_their_block() {
    let Some((db, _)) = loaded("lazy_pointer_targets_get_a_label", NAME, LANG, "gcc") else { return };
    let (log, monitor) = (MessageLog::new(), DummyMonitor);
    let builder = builder(&db, &log, &monitor);
    let space = db.get_language().get_address_factory().get_default_address_space().unwrap();
    let (slot, stub) = (space.address(0x1_0000_3000), space.address(0x1_0000_17c0));
    // the lazy pointer has a symbol of its own...
    db.get_symbol_table()
        .write()
        .unwrap()
        .create_label(&slot, "_exit_lazy", crate::program::model::symbol::SourceType::Imported)
        .unwrap();
    // ...and points at the `_exit` stub, in `__stubs`
    assert_eq!(db.references_from(&slot).iter().map(|r| r.to_address()).collect::<Vec<_>>(), [stub.clone()]);

    builder.process_lazy_pointer_section(&slot, &space.address(0x1_0000_300f));

    let table = db.get_symbol_table();
    let table = table.read().unwrap();
    let labels: Vec<_> = table
        .get_symbols(&stub)
        .unwrap()
        .into_iter()
        .filter(|s| s.get_symbol_type() == SymbolType::Label)
        .collect();
    assert_eq!(labels.len(), 1);
    assert_eq!(labels[0].get_name(), "_exit_lazy");
    let namespace = table.get_namespace_by_id(labels[0].get_parent_id()).unwrap().unwrap();
    assert_eq!(namespace.get_name(), "__stubs");
    assert_eq!(namespace.get_parent_namespace().unwrap().get_id(), crate::program::model::symbol::GLOBAL_NAMESPACE_ID);
    drop(table);

    // a second pass makes nothing new, and the second pointer (no symbol) gets nothing
    let count = symbol_count(&db);
    builder.process_lazy_pointer_section(&slot, &space.address(0x1_0000_300f));
    assert_eq!(symbol_count(&db), count);
    assert!(log.to_string().is_empty(), "{log}");
}
