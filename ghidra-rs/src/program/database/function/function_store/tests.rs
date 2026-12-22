use std::sync::{Arc, RwLock};

use super::*;
use crate::program::database::function::function_frame::FrameDataType;
use crate::program::database::external::ExternalStore;
use crate::framework::db::DBHandle;
use crate::program::database::map::AddressMapDB;
use crate::program::database::symbol::namespace_manager::NamespaceManagerDB;
use crate::program::model::address::{AddressSpace, AddressSpaceType, DefaultAddressFactory};
use crate::program::model::symbol::{Symbol, SymbolType};

struct Fixture {
    space: Arc<AddressSpace>,
    symbols: SymbolManagerDB,
    store: FunctionStore,
    externals: ExternalStore,
}

impl Fixture {
    fn new() -> Self {
        let handle = Arc::new(RwLock::new(DBHandle::new().unwrap()));
        let space = AddressSpace::new("RAM", 32, 1, AddressSpaceType::Ram, 1);
        let factory = Arc::new(DefaultAddressFactory::new(vec![space.clone()]));
        let addr_map = Arc::new(RwLock::new(AddressMapDB::new(handle.clone(), factory).unwrap()));
        let ns = Arc::new(RwLock::new(NamespaceManagerDB::new(handle.clone(), addr_map.clone()).unwrap()));
        Fixture {
            space,
            symbols: SymbolManagerDB::new(handle, addr_map, ns, true).unwrap(),
            store: FunctionStore::new(),
            externals: ExternalStore::new(),
        }
    }

    fn at(&self, offset: i64) -> Address {
        Address::new(self.space.clone(), offset)
    }

    fn body(&self, start: i64, end: i64) -> AddressSet {
        AddressSet::from_start_end(self.at(start), self.at(end))
    }

    fn create(&mut self, name: &str, start: i64, end: i64, source: SourceType) -> Result<FunctionId, FunctionError> {
        let (entry, body) = (self.at(start), self.body(start, end));
        self.store.create_function(name, &entry, &body, source, &mut self.symbols)
    }

    fn thunk(&mut self, name: &str, start: i64, target: FunctionId, source: SourceType) -> FunctionId {
        let (entry, body) = (self.at(start), self.body(start, start + 3));
        self.store.create_thunk_function(name, &entry, &body, target, source, &mut self.symbols, &self.externals).unwrap()
    }

    fn remove(&mut self, offset: i64) -> bool {
        let entry = self.at(offset);
        self.store.remove_function(&entry, &mut self.symbols)
    }

    fn name(&self, id: FunctionId) -> String {
        self.store.function_name(id, &self.symbols, &self.externals).unwrap()
    }

    fn symbol_names_at(&self, offset: i64) -> Vec<(String, SymbolType, bool)> {
        self.symbols
            .get_symbols(&self.at(offset))
            .unwrap()
            .iter()
            .map(|s| (s.get_name().to_string(), s.get_symbol_type(), s.is_primary()))
            .collect()
    }

    fn symbol_of(&self, id: FunctionId) -> Arc<dyn Symbol> {
        self.symbols.get_symbol(self.store.function(id).unwrap().symbol_id().unwrap()).unwrap().unwrap()
    }
}

#[test]
fn create_stores_a_function_with_a_default_named_symbol() {
    let mut f = Fixture::new();
    let id = f.create("", 0x1000, 0x100f, SourceType::Default).unwrap();
    let rec = f.store.function(id).unwrap();
    assert_eq!(rec.entry(), &f.at(0x1000));
    assert!(rec.body().contains(&f.at(0x100f)));
    assert!(!rec.is_thunk() && !rec.is_no_return() && !rec.is_inline());
    assert_eq!(f.store.function_count(), 1);
    assert_eq!(f.name(id), "FUN_00001000");
    assert_eq!(f.symbol_names_at(0x1000), vec![("FUN_00001000".to_string(), SymbolType::Function, true)]);
}

#[test]
fn a_blank_or_default_name_is_default_whatever_the_source() {
    let mut f = Fixture::new();
    let a = f.create("   ", 0x1000, 0x1003, SourceType::UserDefined).unwrap();
    let b = f.create("FUN_00002000", 0x2000, 0x2003, SourceType::UserDefined).unwrap();
    assert_eq!(f.name(a), "FUN_00001000");
    assert_eq!(f.name(b), "FUN_00002000");
    assert_eq!(f.symbol_of(b).get_source(), SourceType::Default);
}

#[test]
fn a_named_function_keeps_its_name_and_source() {
    let mut f = Fixture::new();
    let id = f.create("main", 0x1000, 0x1003, SourceType::UserDefined).unwrap();
    assert_eq!(f.name(id), "main");
    assert_eq!(f.symbol_of(id).get_source(), SourceType::UserDefined);
}

#[test]
fn a_default_function_adopts_the_label_at_its_entry() {
    let mut f = Fixture::new();
    let first = f.at(0x1000);
    f.symbols.create_label(&first, "entry_lbl", SourceType::Imported).unwrap();
    f.symbols.create_label(&first, "other", SourceType::Imported).unwrap();
    let id = f.create("", 0x1000, 0x1003, SourceType::Default).unwrap();
    assert_eq!(f.name(id), "entry_lbl");
    // the promoted label is gone, the other stays, and the function is the only primary symbol
    assert_eq!(
        f.symbol_names_at(0x1000),
        vec![("other".to_string(), SymbolType::Label, false), ("entry_lbl".to_string(), SymbolType::Function, true)]
    );
}

#[test]
fn entry_must_be_in_body_and_a_memory_address() {
    let mut f = Fixture::new();
    let (entry, body) = (f.at(0x1000), f.body(0x1004, 0x100f));
    let err = f.store.create_function("x", &entry, &body, SourceType::UserDefined, &mut f.symbols).unwrap_err();
    assert_eq!(err.to_string(), "Function body must contain the entrypoint");
    assert!(matches!(err, FunctionError::IllegalArgument(_)));
    assert_eq!(f.store.function_count(), 0);

    let stack = AddressSpace::new("stack", 32, 1, AddressSpaceType::Stack, 2);
    let stack_entry = Address::new(stack, 4);
    let body = AddressSet::from_address(stack_entry.clone());
    let err = f.store.create_function("x", &stack_entry, &body, SourceType::UserDefined, &mut f.symbols).unwrap_err();
    assert_eq!(err.to_string(), "Function entryPoint must be a memory address");
}

#[test]
fn a_body_across_address_spaces_is_rejected() {
    let mut f = Fixture::new();
    let other = AddressSpace::new("OTHER", 32, 1, AddressSpaceType::Ram, 3);
    let mut body = f.body(0x1000, 0x1003);
    body.add_address(&Address::new(other, 0x10));
    let entry = f.at(0x1000);
    let err = f.store.create_function("x", &entry, &body, SourceType::UserDefined, &mut f.symbols).unwrap_err();
    assert_eq!(err.to_string(), "Function body must contain single address space only");
}

#[test]
fn an_overlapping_body_is_rejected_with_javas_message() {
    let mut f = Fixture::new();
    f.create("a", 0x1000, 0x101f, SourceType::UserDefined).unwrap();
    let err = f.create("b", 0x1010, 0x102f, SourceType::UserDefined).unwrap_err();
    assert!(matches!(err, FunctionError::Overlap(_)));
    assert_eq!(err.to_string(), OverlappingFunctionException::from_entry_point(f.at(0x1010)).to_string());
    assert!(err.to_string().contains("due to overlap with another namespace"));
    assert_eq!(f.store.function_count(), 1);
    assert!(f.symbol_names_at(0x1010).is_empty(), "no symbol is left behind");
}

#[test]
fn a_second_function_at_an_entry_overlaps_the_first() {
    let mut f = Fixture::new();
    f.create("a", 0x1000, 0x100f, SourceType::UserDefined).unwrap();
    let err = f.create("b", 0x1000, 0x1003, SourceType::UserDefined).unwrap_err();
    assert!(matches!(err, FunctionError::Overlap(_)));
}

#[test]
fn a_function_symbol_already_at_the_entry_is_refused_by_the_symbol_layer() {
    let mut f = Fixture::new();
    let entry = f.at(0x1000);
    f.symbols.create_memory_function_symbol(&entry, "orphan", SourceType::UserDefined).unwrap();
    let err = f.create("b", 0x1000, 0x1003, SourceType::UserDefined).unwrap_err();
    assert!(matches!(err, FunctionError::InvalidInput(_)));
    assert!(err.to_string().starts_with("Function already exists at"));
}

#[test]
fn invalid_names_are_rejected() {
    let mut f = Fixture::new();
    let err = f.create("has space", 0x1000, 0x1003, SourceType::UserDefined).unwrap_err();
    assert!(matches!(err, FunctionError::InvalidInput(_)));
    assert_eq!(f.store.function_count(), 0);
}

#[test]
fn thunk_names_follow_their_target() {
    let mut f = Fixture::new();
    let target = f.create("", 0x1000, 0x100f, SourceType::Default).unwrap();
    let thunk = f.thunk("", 0x2000, target, SourceType::Default);
    assert_eq!(f.store.function(thunk).unwrap().thunk_target(), Some(target));
    assert!(f.store.function(thunk).unwrap().is_thunk());
    assert_eq!(f.name(thunk), "thunk_FUN_00001000");

    // a thunk of a thunk takes the first thunk's name as is
    let thunk2 = f.thunk("", 0x3000, thunk, SourceType::Default);
    assert_eq!(f.name(thunk2), "thunk_FUN_00001000");

    // a named target: the default thunk reads as its name
    let named = f.create("puts", 0x4000, 0x400f, SourceType::Imported).unwrap();
    let t = f.thunk("", 0x5000, named, SourceType::Default);
    assert_eq!(f.name(t), "puts");
}

#[test]
fn a_thunk_named_as_its_target_becomes_default_named() {
    let mut f = Fixture::new();
    let target = f.create("puts", 0x1000, 0x100f, SourceType::Imported).unwrap();
    let thunk = f.thunk("puts", 0x2000, target, SourceType::Imported);
    assert_eq!(f.symbol_of(thunk).get_source(), SourceType::Default);
    assert_eq!(f.name(thunk), "puts");
}

#[test]
fn a_thunk_of_a_missing_function_is_rejected() {
    let mut f = Fixture::new();
    let target = f.create("a", 0x1000, 0x100f, SourceType::UserDefined).unwrap();
    f.remove(0x1000);
    let (entry, body) = (f.at(0x2000), f.body(0x2000, 0x2003));
    let err = f
        .store
        .create_thunk_function("t", &entry, &body, target, SourceType::UserDefined, &mut f.symbols, &f.externals)
        .unwrap_err();
    assert_eq!(err.to_string(), "thunkedFunction not found within program");
}

#[test]
fn set_thunked_function_refuses_loops() {
    let mut f = Fixture::new();
    let a = f.create("a", 0x1000, 0x100f, SourceType::UserDefined).unwrap();
    let b = f.thunk("b", 0x2000, a, SourceType::UserDefined);
    let err = f.store.set_thunked_function(a, Some(b)).unwrap_err();
    assert_eq!(err.to_string(), "Cannot create a thunk function which results in loop to itself");
    f.store.set_thunked_function(b, None).unwrap();
    assert!(!f.store.function(b).unwrap().is_thunk());
    f.store.set_thunked_function(a, Some(b)).unwrap();
}

#[test]
fn removing_a_default_function_removes_its_symbol() {
    let mut f = Fixture::new();
    f.create("", 0x1000, 0x100f, SourceType::Default).unwrap();
    assert!(f.remove(0x1000));
    assert_eq!(f.store.function_count(), 0);
    assert!(f.store.function_at(&f.at(0x1000)).is_none());
    assert!(f.store.function_containing(&f.at(0x1004)).is_none());
    assert!(f.symbol_names_at(0x1000).is_empty());
    assert!(!f.remove(0x1000));
}

#[test]
fn removing_a_named_function_leaves_its_name_as_a_primary_label() {
    let mut f = Fixture::new();
    f.create("main", 0x1000, 0x100f, SourceType::UserDefined).unwrap();
    assert!(f.remove(0x1000));
    assert_eq!(f.symbol_names_at(0x1000), vec![("main".to_string(), SymbolType::Label, true)]);
    let sym = f.symbols.get_symbols(&f.at(0x1000)).unwrap().remove(0);
    assert_eq!(sym.get_source(), SourceType::UserDefined);
    // the body is free again
    f.create("again", 0x1000, 0x100f, SourceType::UserDefined).unwrap();
}

#[test]
fn removing_a_function_removes_its_thunks() {
    let mut f = Fixture::new();
    let a = f.create("a", 0x1000, 0x100f, SourceType::UserDefined).unwrap();
    let t1 = f.thunk("", 0x2000, a, SourceType::Default);
    f.thunk("", 0x3000, t1, SourceType::Default);
    f.thunk("", 0x4000, a, SourceType::Default);
    f.create("other", 0x5000, 0x5003, SourceType::UserDefined).unwrap();
    assert!(f.remove(0x1000));
    assert_eq!(f.store.function_count(), 1);
    assert!(f.symbol_names_at(0x2000).is_empty() && f.symbol_names_at(0x3000).is_empty());
}

#[test]
fn lookup_at_and_containing() {
    let mut f = Fixture::new();
    let mut body = f.body(0x1000, 0x100f);
    body.add_range(&f.at(0x1100), &f.at(0x110f));
    let entry = f.at(0x1000);
    let id = f.store.create_function("a", &entry, &body, SourceType::UserDefined, &mut f.symbols).unwrap();
    let b = f.create("b", 0x1010, 0x101f, SourceType::UserDefined).unwrap();
    assert_eq!(f.store.function_at(&f.at(0x1000)).map(|r| r.id()), Some(id));
    assert!(f.store.function_at(&f.at(0x1004)).is_none());
    for (addr, want) in [
        (0x1000, Some(id)),
        (0x100f, Some(id)),
        (0x1105, Some(id)),
        (0x1010, Some(b)),
        (0x101f, Some(b)),
        (0x1020, None),
        (0xfff, None),
        (0x1110, None),
    ] {
        assert_eq!(f.store.function_containing(&f.at(addr)).map(|r| r.id()), want, "{addr:#x}");
    }
}

#[test]
fn iteration_is_in_entry_order_both_ways() {
    let mut f = Fixture::new();
    for start in [0x3000, 0x1000, 0x2000, 0x4000] {
        f.create("", start, start + 3, SourceType::Default).unwrap();
    }
    let fwd: Vec<i64> = f.store.functions().map(|r| r.entry().offset()).collect();
    assert_eq!(fwd, vec![0x1000, 0x2000, 0x3000, 0x4000]);
    let back: Vec<i64> = f.store.functions().rev().map(|r| r.entry().offset()).collect();
    assert_eq!(back, vec![0x4000, 0x3000, 0x2000, 0x1000]);
    let from: Vec<i64> = f.store.functions_at_or_after(&f.at(0x2000)).map(|r| r.entry().offset()).collect();
    assert_eq!(from, vec![0x2000, 0x3000, 0x4000]);
    let before: Vec<i64> = f.store.functions_at_or_before(&f.at(0x2fff)).map(|r| r.entry().offset()).collect();
    assert_eq!(before, vec![0x2000, 0x1000]);
}

#[test]
fn set_body_replaces_the_body_and_its_index() {
    let mut f = Fixture::new();
    let a = f.create("a", 0x1000, 0x100f, SourceType::UserDefined).unwrap();
    f.store.set_body(a, &f.body(0x1000, 0x101f)).unwrap();
    assert_eq!(f.store.function_containing(&f.at(0x101f)).map(|r| r.id()), Some(a));
    f.store.set_body(a, &f.body(0x1000, 0x1003)).unwrap();
    assert!(f.store.function_containing(&f.at(0x1010)).is_none());
    assert_eq!(f.store.function(a).unwrap().body().num_addresses(), 4);
    // the freed range can be used by another function
    f.create("b", 0x1004, 0x1010, SourceType::UserDefined).unwrap();
}

#[test]
fn set_body_rejects_overlap_and_a_body_without_the_entry() {
    let mut f = Fixture::new();
    let a = f.create("a", 0x1000, 0x100f, SourceType::UserDefined).unwrap();
    f.create("b", 0x1010, 0x101f, SourceType::UserDefined).unwrap();
    let err = f.store.set_body(a, &f.body(0x1000, 0x1017)).unwrap_err();
    assert!(matches!(err, FunctionError::Overlap(_)));
    let e = OverlappingNamespaceException::new(f.at(0x1010), f.at(0x1017));
    assert_eq!(err.to_string(), OverlappingFunctionException::from_namespace_exception(f.at(0x1000), &e).to_string());
    assert_eq!(f.store.function(a).unwrap().body().num_addresses(), 16, "body unchanged on error");
    assert_eq!(f.store.function_containing(&f.at(0x1008)).map(|r| r.id()), Some(a));

    let err = f.store.set_body(a, &f.body(0x1004, 0x100f)).unwrap_err();
    assert_eq!(err.to_string(), "body must contain the entry point");
}

#[test]
fn rename_goes_through_the_symbol() {
    let mut f = Fixture::new();
    let a = f.create("", 0x1000, 0x100f, SourceType::Default).unwrap();
    f.store.rename_function(a, "init", SourceType::UserDefined, &mut f.symbols).unwrap();
    assert_eq!(f.name(a), "init");
    assert_eq!(f.symbol_names_at(0x1000), vec![("init".to_string(), SymbolType::Function, true)]);
    // back to the default name
    f.store.rename_function(a, "", SourceType::Default, &mut f.symbols).unwrap();
    assert_eq!(f.name(a), "FUN_00001000");
    f.store.rename_function(a, "x y", SourceType::UserDefined, &mut f.symbols).unwrap_err();
}

/// `FunctionDB.hasNoReturn` / `setNoReturn` act on the function a thunk ultimately thunks.
#[test]
fn a_thunks_no_return_flag_is_its_targets() {
    let mut f = Fixture::new();
    let target = f.create("exit", 0x1000, 0x100f, SourceType::UserDefined).unwrap();
    let mid = f.thunk("mid", 0x2000, target, SourceType::UserDefined);
    let outer = f.thunk("outer", 0x3000, mid, SourceType::UserDefined);
    assert!(![target, mid, outer].iter().any(|&id| f.store.has_no_return(id)));

    // setting it on a thunk sets it on the end of the chain
    assert!(f.store.set_no_return(outer, true));
    assert!([target, mid, outer].iter().all(|&id| f.store.has_no_return(id)));
    assert!(f.store.function(target).unwrap().is_no_return());
    assert!(!f.store.function(outer).unwrap().is_no_return(), "the thunk's own flag is untouched");

    assert!(f.store.set_no_return(mid, false));
    assert!(![target, mid, outer].iter().any(|&id| f.store.has_no_return(id)));

    // a function that is not in the store has none, and cannot be set
    assert!(f.remove(0x3000));
    assert!(!f.store.has_no_return(outer));
    assert!(!f.store.set_no_return(outer, true));
}

/// `FunctionDB.getCallFixup` / `setCallFixup` act on the function a thunk ultimately thunks, and a
/// change is a modifier change (`CALL_FIXUP_CHANGED`).
#[test]
fn a_thunks_call_fixup_is_its_targets() {
    let mut f = Fixture::new();
    let target = f.create("__security_check_cookie", 0x1000, 0x100f, SourceType::UserDefined).unwrap();
    let thunk = f.thunk("t", 0x2000, target, SourceType::UserDefined);
    assert_eq!(f.store.call_fixup(target), None);

    assert!(f.store.set_call_fixup(thunk, Some("security_check_cookie")));
    assert_eq!(f.store.call_fixup(target), Some("security_check_cookie"));
    assert_eq!(f.store.call_fixup(thunk), Some("security_check_cookie"));

    assert!(f.store.set_call_fixup(target, None));
    assert_eq!(f.store.call_fixup(thunk), None);

    // a function that is not in the store has none, and cannot be set
    assert!(f.remove(0x2000));
    assert_eq!(f.store.call_fixup(thunk), None);
    assert!(!f.store.set_call_fixup(thunk, Some("x")));
}

#[test]
fn flags_and_calling_convention() {
    let mut f = Fixture::new();
    let a = f.create("a", 0x1000, 0x100f, SourceType::UserDefined).unwrap();
    assert!(f.store.set_no_return(a, true) && f.store.set_inline(a, true));
    assert!(f.store.set_calling_convention(a, Some("__stdcall")));
    let rec = f.store.function(a).unwrap();
    assert!(rec.is_no_return() && rec.is_inline());
    assert_eq!(rec.calling_convention(), Some("__stdcall"));
    f.store.set_calling_convention(a, None);
    assert_eq!(f.store.function(a).unwrap().calling_convention(), None);
}

#[test]
fn ids_are_not_reused() {
    let mut f = Fixture::new();
    let a = f.create("a", 0x1000, 0x100f, SourceType::UserDefined).unwrap();
    f.remove(0x1000);
    let b = f.create("a", 0x1000, 0x100f, SourceType::UserDefined).unwrap();
    assert_ne!(a, b);
    assert!(f.store.function(a).is_none());
}

#[test]
fn creating_and_changing_functions_records_what_analysis_reacts_to() {
    let mut f = Fixture::new();
    assert!(f.store.take_changes().is_empty());
    let a = f.create("a", 0x100, 0x10f, SourceType::UserDefined).unwrap();
    let changes = f.store.take_changes();
    assert!(changes.functions_added.contains(&f.at(0x100)));
    assert_eq!(changes.functions_added.num_addresses(), 1);
    assert!(f.store.take_changes().is_empty(), "taking drains");

    let wider = f.body(0x100, 0x11f);
    f.store.set_body(a, &wider).unwrap();
    assert!(f.store.take_changes().functions_added.contains(&f.at(0x100)));

    // setting a modifier to its current value is no change
    f.store.set_no_return(a, false);
    f.store.set_inline(a, false);
    assert!(f.store.take_changes().is_empty());
    f.store.set_no_return(a, true);
    f.store.set_inline(a, true);
    let changes = f.store.take_changes();
    assert_eq!(changes.function_modifiers_changed.num_addresses(), 1);
    assert!(changes.function_modifiers_changed.contains(&f.at(0x100)));
    assert!(changes.functions_added.is_empty() && changes.function_signatures_changed.is_empty());

    let t = f.thunk("t", 0x200, a, SourceType::UserDefined);
    f.store.take_changes();
    f.store.set_thunked_function(t, None).unwrap();
    assert!(f.store.take_changes().function_modifiers_changed.contains(&f.at(0x200)));
    f.store.set_thunked_function(t, None).unwrap();
    assert!(f.store.take_changes().is_empty());
}

#[test]
fn a_changed_stack_purge_is_a_modifier_change() {
    let mut f = Fixture::new();
    let a = f.create("a", 0x100, 0x10f, SourceType::UserDefined).unwrap();
    f.store.take_changes();
    // `FunctionDB.setStackPurgeSize` fires `PURGE_CHANGED` only when the purge changes
    let current = f.store.stack_purge_size(a).unwrap();
    f.store.set_stack_purge_size(a, current);
    assert!(f.store.take_changes().is_empty());
    f.store.set_stack_purge_size(a, 8);
    let changes = f.store.take_changes();
    assert!(changes.function_modifiers_changed.contains(&f.at(0x100)));
    assert!(changes.functions_added.is_empty() && changes.function_signatures_changed.is_empty());
}

// ---- external functions ----------------------------------------------------------------------

impl Fixture {
    /// An external function `name` in `<EXTERNAL>`, made as `ProgramDB::add_ext_function` does.
    fn external(&mut self, name: &str) -> FunctionId {
        let factory = DefaultAddressFactory::new(vec![self.space.clone()]);
        let (loc, _) = self.externals.add_location(None, Some(name), None, SourceType::Imported, &factory).unwrap();
        let id = self.store.create_external_function(loc, &self.externals).unwrap();
        self.externals.set_function(loc, id);
        id
    }
}

#[test]
fn an_external_function_is_named_by_its_location_and_kept_out_of_memory_indexes() {
    let mut f = Fixture::new();
    let main = f.create("main", 0x100, 0x10f, SourceType::UserDefined).unwrap();
    let puts = f.external("puts");
    let exit = f.external("exit");

    let record = f.store.function(puts).unwrap();
    assert!(record.is_external() && f.store.is_external(puts) && !f.store.is_external(main));
    assert_eq!(record.symbol_id(), None);
    assert_eq!(record.entry().to_string(), "EXTERNAL:0x1");
    assert_eq!(record.body().num_addresses(), 1);
    assert_eq!(f.name(puts), "puts");
    assert_eq!(f.name(exit), "exit");
    assert_eq!(f.store.function(exit).unwrap().entry().to_string(), "EXTERNAL:0x2");

    // found by its external entry, not by memory queries
    assert_eq!(f.store.function_at(&ExternalStore::external_address(2)).map(FunctionRecord::id), Some(exit));
    assert!(f.store.function_containing(&ExternalStore::external_address(1)).is_none());
    assert_eq!(f.store.function_count(), 3);
    let memory: Vec<FunctionId> = f.store.functions().map(FunctionRecord::id).collect();
    assert_eq!(memory, vec![main]);
    assert_eq!(f.store.functions().rev().count(), 1);
    assert_eq!(f.store.functions_at_or_after(&f.at(0)).count(), 1);
    assert_eq!(f.store.functions_at_or_before(&f.at(0x1000)).count(), 1);
    let externals: Vec<FunctionId> = f.store.external_functions().map(FunctionRecord::id).collect();
    assert_eq!(externals, vec![puts, exit]);
    // no function symbol was made
    assert_eq!(f.symbols.get_symbols(&f.at(0x100)).unwrap().len(), 1);
}

#[test]
fn an_external_location_gets_one_function() {
    let mut f = Fixture::new();
    let puts = f.external("puts");
    let loc = f.store.function(puts).unwrap().external().unwrap();
    let err = f.store.create_external_function(loc, &f.externals).unwrap_err();
    assert_eq!(err.to_string(), "external location already has a function");
    let missing = ExternalStore::new();
    let err = f.store.create_external_function(loc, &missing).unwrap_err();
    assert_eq!(err.to_string(), "external location not found");
    assert_eq!(f.store.external_functions().count(), 1);
}

#[test]
fn an_external_function_may_not_be_a_thunk_but_a_thunk_may_target_one() {
    let mut f = Fixture::new();
    let a = f.create("a", 0x100, 0x10f, SourceType::UserDefined).unwrap();
    let puts = f.external("puts");
    let err = f.store.set_thunked_function(puts, Some(a)).unwrap_err();
    assert_eq!(err.to_string(), "External functions may not be a thunk");
    assert!(!f.store.function(puts).unwrap().is_thunk());
    f.store.set_thunked_function(a, Some(puts)).unwrap();
    assert_eq!(f.store.function(a).unwrap().thunk_target(), Some(puts));
}

#[test]
fn no_return_propagates_through_a_thunk_chain_into_an_external_function() {
    let mut f = Fixture::new();
    let exit = f.external("exit");
    let slot = f.thunk("", 0x200, exit, SourceType::Default);
    let plt = f.thunk("", 0x100, slot, SourceType::Default);
    assert!(!f.store.has_no_return(plt) && !f.store.has_no_return(exit));

    // setting it on the outer thunk reaches the external function, as Java's does
    assert!(f.store.set_no_return(plt, true));
    assert!(f.store.has_no_return(exit) && f.store.has_no_return(slot) && f.store.has_no_return(plt));
    assert!(f.store.function(exit).unwrap().is_no_return());
    assert!(!f.store.function(plt).unwrap().is_no_return());
    assert!(f.store.set_no_return(exit, false));
    assert!(!f.store.has_no_return(plt));
    // an external function takes no inline flag
    f.store.set_inline(exit, true);
    assert!(!f.store.function(exit).unwrap().is_inline());
}

#[test]
fn default_thunks_to_an_external_function_read_its_name() {
    let mut f = Fixture::new();
    let puts = f.external("puts");
    let slot = f.thunk("", 0x200, puts, SourceType::Default);
    let plt = f.thunk("", 0x100, slot, SourceType::Default);
    // the target's source is IMPORTED, so a DEFAULT thunk takes its name as is, through the chain
    assert_eq!(f.name(slot), "puts");
    assert_eq!(f.name(plt), "puts");
    // a thunk given its target's name becomes DEFAULT, so it follows a later rename of the target
    let named = f.thunk("puts", 0x300, puts, SourceType::UserDefined);
    assert_eq!(f.name(named), "puts");
    let loc = f.store.function(puts).unwrap().external().unwrap();
    f.externals.set_label(loc, "puts2", SourceType::UserDefined).unwrap();
    assert_eq!(f.name(named), "puts2");
    assert_eq!(f.name(plt), "puts2");
}

#[test]
fn removing_an_external_function_removes_its_thunks() {
    let mut f = Fixture::new();
    let puts = f.external("puts");
    f.thunk("t", 0x100, puts, SourceType::UserDefined);
    assert_eq!(f.store.function_count(), 2);
    assert!(f.store.remove_function(&ExternalStore::external_address(1), &mut f.symbols));
    assert_eq!(f.store.function_count(), 0);
    assert!(f.store.function_at(&f.at(0x100)).is_none());
}

#[test]
fn committed_storage_follows_the_signature_it_was_committed_with() {
    let mut f = Fixture::new();
    let id = f.create("f", 0x100, 0x10f, SourceType::UserDefined).unwrap();
    let thunk = f.thunk("t", 0x200, id, SourceType::UserDefined);
    assert!(f.store.committed_storage(id).is_none());
    let xmm0 = StorageVarnode { space: "register".into(), offset: 0x1200, size: 8 };
    let rax = StorageVarnode { space: "register".into(), offset: 0, size: 8 };
    let storage = CommittedStorage { output: Some(rax), inputs: vec![xmm0], custom: false };
    let signature = StoredSignature { return_type: SignatureDataType::Default, parameters: Vec::new(), has_var_args: false };
    assert!(f.store.set_signature(id, signature.clone(), SourceType::Analysis));
    assert!(f.store.set_committed_storage(id, Some(storage.clone())));
    assert_eq!(f.store.committed_storage(id), Some(&storage));
    // a thunk reads its target's, and a change made through it lands on its target (`FunctionDB` delegates)
    assert_eq!(f.store.committed_storage(thunk), Some(&storage));
    assert!(f.store.set_committed_storage(thunk, None));
    assert!(f.store.committed_storage(id).is_none());
    assert!(f.store.set_committed_storage(id, Some(storage.clone())));
    // another signature's parameters are not stored at this storage
    assert!(f.store.set_signature(id, signature, SourceType::UserDefined));
    assert!(f.store.committed_storage(id).is_none());
}

#[test]
fn a_function_has_custom_variable_storage_when_its_committed_storage_says_so() {
    let mut f = Fixture::new();
    let id = f.create("f", 0x100, 0x10f, SourceType::UserDefined).unwrap();
    let thunk = f.thunk("t", 0x200, id, SourceType::UserDefined);
    assert!(!f.store.has_custom_variable_storage(id));
    let d0 = StorageVarnode { space: "register".into(), offset: 0x40, size: 8 };
    assert!(f.store.set_committed_storage(id, Some(CommittedStorage { output: None, inputs: vec![d0.clone()], custom: false })));
    assert!(!f.store.has_custom_variable_storage(id));
    assert!(f.store.set_committed_storage(id, Some(CommittedStorage { output: None, inputs: vec![d0], custom: true })));
    assert!(f.store.has_custom_variable_storage(id));
    // a thunk answers with its target's
    assert!(f.store.has_custom_variable_storage(thunk));
}

#[test]
fn a_label_in_a_namespace_renames_and_moves_the_default_function_at_its_address() {
    // SymbolManager.tryUpdatingDefaultFunction: a switch's `caseD_1` label in its `switchD_`
    // namespace names the default function at that address, which moves into the namespace.
    let mut f = Fixture::new();
    let id = f.create("", 0x1000, 0x1003, SourceType::Default).unwrap();
    assert_eq!(f.name(id), "FUN_00001000");
    let global = f.symbols.get_namespace_by_id(0).unwrap().unwrap();
    let switch = f.symbols.get_or_create_name_space(global, "switchD_00001800", SourceType::Analysis).unwrap();
    let entry = f.at(0x1000);
    f.symbols.create_label_in_namespace(&entry, "caseD_1", switch.clone(), SourceType::Analysis).unwrap();
    assert_eq!(f.name(id), "caseD_1");
    let symbol = f.symbol_of(id);
    assert_eq!(symbol.get_parent_id(), switch.get_id());
    assert_eq!(symbol.get_symbol_type(), SymbolType::Function);
    assert_eq!(symbol.get_source(), SourceType::Analysis);
    // no label was left beside the function
    assert_eq!(f.symbol_names_at(0x1000), vec![("caseD_1".to_string(), SymbolType::Function, true)]);
}

#[test]
fn a_function_created_in_a_namespace_promotes_the_label_there() {
    // CreateFunctionCmd keeps the namespace of the label it replaces: the switch's `caseD_1` label becomes the function
    // symbol `switchD_00001800::caseD_1`, and no label is left beside it (SymbolManager.createMemoryFunctionSymbol).
    let mut f = Fixture::new();
    let global = f.symbols.get_namespace_by_id(0).unwrap().unwrap();
    let switch = f.symbols.get_or_create_name_space(global, "switchD_00001800", SourceType::Analysis).unwrap();
    let entry = f.at(0x1000);
    f.symbols.create_label_in_namespace(&entry, "caseD_1", switch.clone(), SourceType::Analysis).unwrap();
    let body = f.body(0x1000, 0x1003);
    let id = f
        .store
        .create_function_in("caseD_1", switch.get_id(), &entry, &body, SourceType::Analysis, &mut f.symbols)
        .unwrap();
    assert_eq!(f.name(id), "caseD_1");
    let symbol = f.symbol_of(id);
    assert_eq!(symbol.get_parent_id(), switch.get_id());
    assert_eq!(symbol.get_symbol_type(), SymbolType::Function);
    assert_eq!(f.symbol_names_at(0x1000), vec![("caseD_1".to_string(), SymbolType::Function, true)]);
}

fn string_signature() -> StoredSignature {
    let string = SignatureDataType::Named { kind: NamedTypeKind::Typedef, category: "/DWARF".into(), name: "string".into() };
    let val = ParameterValue { name: "val".into(), data_type: SignatureDataType::BuiltIn("int".into()), comment: None };
    StoredSignature { return_type: string, parameters: vec![val], has_var_args: false }
}

#[test]
fn a_hidden_return_pointer_is_the_first_auto_parameter_of_the_prototype() {
    let mut f = Fixture::new();
    let id = f.create("to_string", 0x100, 0x10f, SourceType::Imported).unwrap();
    f.store.set_calling_convention(id, Some("__cdecl"));
    f.store.set_signature(id, string_signature(), SourceType::Imported);
    let proto = |f: &Fixture| f.store.prototype_string(id, &f.symbols, &f.externals, true).unwrap();
    assert_eq!(proto(&f), "string __cdecl to_string(int val)");
    assert!(f.store.set_hidden_return_pointer(id, true));
    assert!(f.store.has_hidden_return_pointer(id));
    assert_eq!(proto(&f), "string __cdecl to_string(string * __return_storage_ptr__, int val)");
    // another signature, or another convention, may not need it: the store forgets
    f.store.set_signature(id, string_signature(), SourceType::Imported);
    assert_eq!(proto(&f), "string __cdecl to_string(int val)");
    f.store.set_hidden_return_pointer(id, true);
    f.store.set_calling_convention(id, Some("__cdecl"));
    assert!(f.store.has_hidden_return_pointer(id), "the same convention is no change");
    let other = f.create("other", 0x200, 0x20f, SourceType::Imported).unwrap();
    f.store.set_signature(other, string_signature(), SourceType::Imported);
    f.store.set_hidden_return_pointer(other, true);
    f.store.set_calling_convention(other, Some("__cdecl"));
    assert!(f.store.has_hidden_return_pointer(other), "naming the default convention is no change");
    f.store.set_calling_convention(id, Some("__stdcall"));
    assert!(!f.store.has_hidden_return_pointer(id));
}

#[test]
fn a_parameter_the_model_passes_by_pointer_prints_as_a_pointer_to_its_type() {
    let mut f = Fixture::new();
    let id = f.create("to_string", 0x100, 0x10f, SourceType::Imported).unwrap();
    f.store.set_calling_convention(id, Some("__cdecl"));
    f.store.set_signature(id, string_signature(), SourceType::Imported);
    let proto = |f: &Fixture| f.store.prototype_string(id, &f.symbols, &f.externals, true).unwrap();
    assert_eq!(proto(&f), "string __cdecl to_string(int val)");
    assert!(f.store.set_indirect_parameters(id, vec![true]));
    assert_eq!(proto(&f), "string __cdecl to_string(int * val)");
    // another signature forgets the flags: the new formal parameters are not known to be indirect
    f.store.set_signature(id, string_signature(), SourceType::Imported);
    assert_eq!(proto(&f), "string __cdecl to_string(int val)");
    assert!(!f.store.set_indirect_parameters(FunctionId(0xdead), vec![true]));
}

#[test]
fn a_function_with_custom_storage_has_no_hidden_return_pointer_auto_parameter() {
    let mut f = Fixture::new();
    let id = f.create("to_string", 0x100, 0x10f, SourceType::Imported).unwrap();
    f.store.set_signature(id, string_signature(), SourceType::Imported);
    f.store.set_hidden_return_pointer(id, true);
    let storage = CommittedStorage { output: None, inputs: Vec::new(), custom: true };
    f.store.set_committed_storage(id, Some(storage));
    assert!(!f.store.has_hidden_return_pointer(id));
    let proto = f.store.prototype_string(id, &f.symbols, &f.externals, false).unwrap();
    assert_eq!(proto, "string to_string(int val)");
}

fn storage_local(name: &str, register: u64, size: u32, first_use_offset: i32, defined: bool) -> StorageLocal {
    StorageLocal {
        name: name.to_string(),
        data_type: if defined { FrameDataType::Defined("long".to_string()) } else { FrameDataType::Undefined },
        storage: StorageVarnode { space: "register".to_string(), offset: register, size },
        first_use_offset,
        source: SourceType::Imported,
    }
}

#[test]
fn a_register_local_is_kept_with_its_first_use_offset() {
    let mut f = Fixture::new();
    let id = f.create("", 0x1000, 0x100f, SourceType::Default).unwrap();
    assert!(f.store.storage_locals(id).is_empty());
    assert!(f.store.add_storage_local(id, storage_local("__u", 0x108, 8, 0, true)));
    assert!(f.store.add_storage_local(id, storage_local("i", 0x20, 4, 6, true)));
    let locals = f.store.storage_locals(id);
    assert_eq!(locals.iter().map(|l| l.name.as_str()).collect::<Vec<_>>(), ["__u", "i"]);
    assert_eq!(locals[0].storage, StorageVarnode { space: "register".to_string(), offset: 0x108, size: 8 });
    assert_eq!(locals[1].first_use_offset, 6);
}

#[test]
fn a_register_local_replaces_one_it_shares_storage_and_first_use_with() {
    // `VariableUtilities.checkVariableConflict(.., true)`: same first-use offset and intersecting storage
    let mut f = Fixture::new();
    let id = f.create("", 0x1000, 0x100f, SourceType::Default).unwrap();
    f.store.add_storage_local(id, storage_local("a", 0x20, 8, 0, false));
    f.store.add_storage_local(id, storage_local("b", 0x28, 4, 0, true));
    // overlaps `a` (0x20..0x27) at the same first use: `a` goes; a different first-use offset or a disjoint register stays
    f.store.add_storage_local(id, storage_local("c", 0x24, 4, 0, true));
    f.store.add_storage_local(id, storage_local("d", 0x20, 4, 8, true));
    let names: Vec<_> = f.store.storage_locals(id).iter().map(|l| l.name.clone()).collect();
    assert_eq!(names, ["b", "c", "d"]);
}

#[test]
fn storage_locals_of_a_missing_function_are_empty() {
    let mut f = Fixture::new();
    let id = f.create("", 0x1000, 0x100f, SourceType::Default).unwrap();
    f.remove(0x1000);
    assert!(f.store.storage_locals(id).is_empty());
    assert!(!f.store.add_storage_local(id, storage_local("x", 0, 4, 0, true)));
}

#[test]
fn a_thunk_hands_signature_calling_convention_and_locals_to_its_target() {
    let mut f = Fixture::new();
    let id = f.create("f", 0x100, 0x10f, SourceType::UserDefined).unwrap();
    let thunk = f.thunk("t", 0x200, id, SourceType::UserDefined);
    let signature = StoredSignature { return_type: SignatureDataType::Default, parameters: Vec::new(), has_var_args: false };
    assert!(f.store.set_signature(thunk, signature, SourceType::Imported));
    assert_eq!(f.store.signature_source(id), SourceType::Imported);
    assert!(f.store.set_calling_convention(thunk, Some("__stdcall")));
    assert_eq!(f.store.calling_convention_of(id), Some("__stdcall"));
    let local = StorageLocal {
        name: "u".into(),
        data_type: FrameDataType::Undefined,
        storage: StorageVarnode { space: "register".into(), offset: 0x40, size: 8 },
        first_use_offset: 0,
        source: SourceType::Imported,
    };
    assert!(f.store.add_storage_local(thunk, local));
    assert_eq!(f.store.storage_locals(id).len(), 1);
    assert_eq!(f.store.storage_locals(thunk).len(), 1);
}
