use std::sync::Arc;

use super::*;
use crate::program::model::address::DefaultAddressFactory;

struct Fixture {
    space: Arc<AddressSpace>,
    factory: DefaultAddressFactory,
    store: ExternalStore,
}

impl Fixture {
    fn new() -> Self {
        let space = AddressSpace::new("RAM", 32, 1, AddressSpaceType::Ram, 1);
        Fixture { factory: DefaultAddressFactory::new(vec![space.clone()]), space, store: ExternalStore::new() }
    }

    fn at(&self, offset: i64) -> Address {
        Address::new(self.space.clone(), offset)
    }

    fn add(&mut self, library: Option<&str>, label: &str) -> (ExtLocId, bool) {
        self.store.add_location(library, Some(label), None, SourceType::Imported, &self.factory).unwrap()
    }

    fn add_at(&mut self, library: Option<&str>, label: Option<&str>, offset: i64, source: SourceType) -> (ExtLocId, bool) {
        let addr = self.at(offset);
        self.store.add_location(library, label, Some(&addr), source, &self.factory).unwrap()
    }
}

#[test]
fn unknown_library_is_created_lazily_and_first() {
    let mut f = Fixture::new();
    assert!(f.store.libraries().next().is_none());
    assert!(!f.store.contains(UNKNOWN_LIBRARY));
    f.add(Some("libm.so.6"), "sin");
    f.add(None, "puts");
    assert_eq!(f.store.library_names(), vec!["<EXTERNAL>", "libm.so.6"]);
    assert_eq!(f.store.library_ordinal("<EXTERNAL>"), 0);
    assert_eq!(f.store.library_ordinal("libm.so.6"), 1);
    assert_eq!(f.store.library_ordinal("nope"), -1);
}

#[test]
fn ext_addrs_count_up_from_one_in_creation_order_across_libraries() {
    let mut f = Fixture::new();
    let (a, _) = f.add(None, "puts");
    let (b, _) = f.add(Some("libm.so.6"), "sin");
    let (c, _) = f.add(None, "exit");
    let (d, _) = f.add(Some("libm.so.6"), "cos");
    let ids: Vec<u32> = [a, b, c, d].iter().map(|id| f.store.location(*id).unwrap().ext_addr()).collect();
    assert_eq!(ids, vec![1, 2, 3, 4]);
    let order: Vec<ExtLocId> = f.store.locations().map(ExternalLocation::id).collect();
    assert_eq!(order, vec![a, b, c, d]);
    let entry = ExternalStore::external_address(3);
    assert!(entry.is_external_address() && !entry.is_memory_address());
    assert_eq!(entry.to_string(), "EXTERNAL:0x3");
    assert_eq!(f.store.location_at(&entry).unwrap().map(ExternalLocation::id), Some(c));
}

#[test]
fn same_label_in_the_same_library_reuses_the_location() {
    let mut f = Fixture::new();
    let (first, new) = f.add(None, "puts");
    assert!(new);
    let (again, new) = f.add(None, "puts");
    assert!(!new);
    assert_eq!(first, again);
    // another library is another location, and the reuse did not take an ext address
    let (other, new) = f.add(Some("libc.so.6"), "puts");
    assert!(new && other != first);
    assert_eq!(f.store.location(other).unwrap().ext_addr(), 2);
    assert_eq!(f.store.find_locations(None, "puts").len(), 2);
    assert_eq!(f.store.find_locations(Some("libc.so.6"), "puts").len(), 1);
    assert!(f.store.unique_location(None, "puts").is_none());
    assert_eq!(f.store.unique_location(Some("libc.so.6"), "puts").map(ExternalLocation::id), Some(other));
    assert!(f.store.find_locations(Some("missing"), "puts").is_empty());
}

#[test]
fn address_decides_between_locations_of_one_name() {
    let mut f = Fixture::new();
    let (a, _) = f.add_at(None, Some("f"), 0x10, SourceType::Imported);
    // a different address is a different location
    let (b, new) = f.add_at(None, Some("f"), 0x20, SourceType::Imported);
    assert!(new && a != b);
    // the exact address matches
    let (c, new) = f.add_at(None, Some("f"), 0x20, SourceType::Imported);
    assert!(!new && c == b);
    // no address: none lacks one, so the last is reused
    let (d, new) = f.add(None, "f");
    assert!(!new && d == b);
    // a location without an address is reused by a request with one
    let (e, _) = f.add(None, "g");
    let (g, new) = f.add_at(None, Some("g"), 0x30, SourceType::Imported);
    assert!(!new && g == e);
}

#[test]
fn label_less_requests_find_the_location_by_address() {
    let mut f = Fixture::new();
    let (a, new) = f.add_at(None, None, 0x40, SourceType::UserDefined);
    assert!(new);
    let loc = f.store.location(a).unwrap();
    assert_eq!((loc.label(), loc.source()), (None, SourceType::Default));
    // a blank label and a reserved default name both mean "no label"
    let (b, new) = f.add_at(None, Some("  "), 0x40, SourceType::Imported);
    assert!(!new && b == a);
    let (c, new) = f.add_at(None, Some("EXT_RAM_0x40"), 0x40, SourceType::Imported);
    assert!(!new && c == a);
    assert_eq!(f.store.display_name(a).as_deref(), Some("EXT_RAM_0x40"));
    let addr = f.at(0x40);
    assert_eq!(f.store.locations_at_memory_address(&addr).count(), 1);
}

#[test]
fn a_reused_location_is_relabelled_and_remembers_an_imported_name() {
    let mut f = Fixture::new();
    let (c, _) = f.add(None, "_ZN3fooEv");
    f.store.set_label(c, "foo", SourceType::UserDefined).unwrap();
    let loc = f.store.location(c).unwrap();
    assert_eq!(
        (loc.label(), loc.original_imported_name(), loc.source()),
        (Some("foo"), Some("_ZN3fooEv"), SourceType::UserDefined)
    );
    // either name finds it
    assert_eq!(f.store.find_locations(None, "foo").len(), 1);
    assert_eq!(f.store.find_locations(None, "_ZN3fooEv").len(), 1);
    // a request by the original name reuses it and, as Java's `setLabel` does, relabels it:
    // the label equals the original name again, so it is IMPORTED and the original name is dropped
    let (again, new) = f.add(None, "_ZN3fooEv");
    assert!(!new && again == c);
    let loc = f.store.location(c).unwrap();
    assert_eq!(
        (loc.label(), loc.original_imported_name(), loc.source()),
        (Some("_ZN3fooEv"), None, SourceType::Imported)
    );
}

#[test]
fn invalid_input_messages() {
    let mut f = Fixture::new();
    let err = |f: &mut Fixture, label: Option<&str>, addr: Option<Address>| {
        f.store.add_location(None, label, addr.as_ref(), SourceType::Imported, &f.factory).unwrap_err().to_string()
    };
    assert_eq!(err(&mut f, None, None), "Either an external label or address is required");
    assert_eq!(err(&mut f, Some(" "), None), "Either an external label or address is required");
    assert_eq!(err(&mut f, Some("has space"), None), "Symbol name contains invalid characters: has space");
    let ext = ExternalStore::external_address(1);
    assert_eq!(err(&mut f, Some("x"), Some(ext)), "Invalid memory address: EXTERNAL:0x1");
    let other = AddressSpace::new("OTHER", 32, 1, AddressSpaceType::Ram, 2);
    assert_eq!(
        err(&mut f, Some("x"), Some(Address::new(other, 4))),
        "Memory address not defined for program: OTHER:0x4"
    );
    // nothing was created, and no ext address was handed out
    assert_eq!(f.store.locations().count(), 0);
    f.add(None, "ok");
    assert_eq!(f.store.locations().next().unwrap().ext_addr(), 1);
}

#[test]
fn external_path_validation_and_creation() {
    let mut f = Fixture::new();
    assert_eq!(
        f.store.set_external_path("libc.so.6", Some("lib/libc"), false).unwrap_err().to_string(),
        "Absolute path must begin with '/'"
    );
    assert!(!f.store.contains("libc.so.6"));
    f.store.set_external_path("libc.so.6", Some("/libs/libc"), false).unwrap();
    let lib = f.store.library_named("libc.so.6").unwrap();
    assert_eq!((lib.path(), lib.source()), (Some("/libs/libc"), SourceType::Imported));
    f.store.set_external_path("libc.so.6", None, true).unwrap();
    assert_eq!(f.store.library_path("libc.so.6"), None);
    // an existing library keeps its source
    assert_eq!(f.store.library_named("libc.so.6").unwrap().source(), SourceType::Imported);
    f.store.set_external_path("other", Some("/o"), true).unwrap();
    assert_eq!(f.store.library_named("other").unwrap().source(), SourceType::UserDefined);
    // the unknown library takes no path and is not created by the attempt
    f.store.set_external_path(UNKNOWN_LIBRARY, Some("/x"), true).unwrap();
    assert!(!f.store.contains(UNKNOWN_LIBRARY));
}

#[test]
fn location_at_wants_an_external_address() {
    let f = Fixture::new();
    assert_eq!(f.store.location_at(&f.at(1)).unwrap_err().to_string(), "Expected external address");
    assert!(f.store.location_at(&ExternalStore::external_address(9)).unwrap().is_none());
}
