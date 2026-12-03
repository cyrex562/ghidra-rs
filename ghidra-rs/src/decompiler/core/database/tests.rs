//! Tests of the symbol table: the interval container, scope queries with use limits, closest-fit
//! and container search, the namespace tree, memory properties, symbol maintenance, name
//! generation and marshalling.

use slotmap::SlotMap;

use crate::decompiler::core::address::{Address, Range, RangeList, VarnodeData};
use crate::decompiler::core::ir::varnode_flags as vf;
use crate::decompiler::core::space::{space_flags as sfl, AddrSpace, SpaceId};
use crate::decompiler::core::space_manager::{AddrSpaceManager, NoRegisters, RegisterLookup};
use crate::decompiler::core::types::datatype::TypeField;
use crate::decompiler::core::types::{
    CoreTypeSet, Metatype, NoPrototypes, TypeEnvironment, TypeFactory, TypeId,
};
use crate::program::model::pcode::decoder::Decoder;
use crate::program::model::pcode::encoder::Encoder;
use crate::program::model::pcode::ids::{
    ATTRIB_FIRST, ATTRIB_ID, ATTRIB_LAST, ATTRIB_NAME, ATTRIB_READONLY, ATTRIB_SPACE, ATTRIB_VAL,
    ATTRIB_VOLATILE, ELEM_COLLISION, ELEM_DB, ELEM_HOLE, ELEM_MAPSYM, ELEM_PROPERTY_CHANGEPOINT,
    ELEM_RANGELIST, ELEM_SCOPE, ELEM_SYMBOLLIST,
};
use crate::program::model::pcode::packed::{PackedDecode, PackedEncode};

use super::codec::{DbDecodeContext, DbEncodeContext, NoFunctions};
use super::ids::{EntryId, FuncId, ScopeId, SymbolId};
use super::names::{NameEnv, VarnodeNameInfo};
use super::range_map::{RangeMap, Subsort};
use super::scope::Scope;
use super::symbol::{category, dispflags, SymbolKind, SYMBOL_ID_BASE};
use super::symbol_entry::SymbolEntry;
use super::Database;

const RAM: SpaceId = SpaceId(2);
const REG: SpaceId = SpaceId(3);
const UNIQ: SpaceId = SpaceId(4);
const STACK: SpaceId = SpaceId(5);
const JOIN: SpaceId = SpaceId(6);

fn spaces() -> AddrSpaceManager {
    let mut m = AddrSpaceManager::new();
    m.insert_space(AddrSpace::constant()).unwrap();
    m.insert_space(AddrSpace::other()).unwrap();
    m.insert_space(AddrSpace::processor("ram", false, 8, 1, RAM, sfl::HAS_PHYSICAL, 1, 1)).unwrap();
    m.insert_space(AddrSpace::processor("register", false, 4, 1, REG, sfl::HAS_PHYSICAL, 0, 0))
        .unwrap();
    m.insert_space(AddrSpace::unique(UNIQ, false, 0)).unwrap();
    let ram = m.space(RAM).clone();
    m.insert_space(AddrSpace::space_base("stack", STACK, 8, &ram, 0, true, false)).unwrap();
    m.insert_space(AddrSpace::join(JOIN, false)).unwrap();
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

fn ram(off: u64) -> Address {
    Address::new(RAM, off)
}

fn reg(off: u64) -> Address {
    Address::new(REG, off)
}

fn none() -> Address {
    Address::invalid()
}

/// A little machine: spaces, types, a database with the global scope owning all of ram.
struct Fx {
    spaces: AddrSpaceManager,
    types: TypeFactory,
    db: Database,
    glb: ScopeId,
    int1: TypeId,
    int2: TypeId,
    int4: TypeId,
    int8: TypeId,
    funcs: SlotMap<FuncId, ()>,
}

fn fx() -> Fx {
    let spaces = spaces();
    let mut types = types();
    let mut db = Database::new(false);
    let glb = db.attach_scope(Scope::new_internal(0, ""), None).unwrap();
    db.add_range(glb, RAM, 0, u64::MAX);
    let int1 = types.get_base(1, Metatype::Int).unwrap();
    let int2 = types.get_base(2, Metatype::Int).unwrap();
    let int4 = types.get_base(4, Metatype::Int).unwrap();
    let int8 = types.get_base(8, Metatype::Int).unwrap();
    Fx { spaces, types, db, glb, int1, int2, int4, int8, funcs: SlotMap::with_key() }
}

impl Fx {
    /// A global symbol at a ram address with no use limit.
    fn global(&mut self, name: &str, ct: TypeId, off: u64) -> EntryId {
        self.db
            .add_symbol_at(self.glb, name, ct, &ram(off), &none(), &self.spaces, &self.types)
            .unwrap()
    }

    /// A function-local scope under `parent`.
    fn function_scope(&mut self, name: &str, uid: u64, parent: ScopeId) -> ScopeId {
        let s = self.db.attach_scope(Scope::new_internal(uid, name), Some(parent)).unwrap();
        let fid = self.funcs.insert(());
        self.db.restrict_scope(s, fid);
        s
    }

    /// A namespace scope owning ram `[first, last]`.
    fn namespace(&mut self, name: &str, uid: u64, parent: ScopeId, first: u64, last: u64) -> ScopeId {
        let s = self.db.attach_scope(Scope::new_internal(uid, name), Some(parent)).unwrap();
        self.db.add_range(s, RAM, first, last);
        s
    }

    /// Like `global`, giving the symbol.
    fn gsym(&mut self, name: &str, ct: TypeId, off: u64) -> SymbolId {
        let e = self.global(name, ct, off);
        self.sym_of(e)
    }

    fn sym_of(&self, e: EntryId) -> SymbolId {
        self.db.entry(e).symbol()
    }

    fn name_of(&self, e: Option<EntryId>) -> Option<String> {
        e.map(|e| self.db.symbol(self.sym_of(e)).name().to_string())
    }
}

// ---------------------------------------------------------------------------------------------
// RangeMap
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct S(u8);

impl Subsort for S {
    const MIN: Self = S(0);
    const MAX: Self = S(255);
}

struct Lcg(u64);

impl Lcg {
    fn next(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) % n
    }
}

#[derive(Clone, Copy)]
struct Rec {
    id: u32,
    a: u64,
    b: u64,
    sub: S,
    serial: u32,
}

/// The records covering `p`, ordered by sub-sort and then id. The order of equal sub-sorts is
/// decided by `std::multiset` insertion (see `range_map_equal_keys_follow_multiset_insertion`),
/// so the brute-force comparison is on the sub-sort order and the set of each sub-sort group.
fn expected_find(model: &[Rec], p: u64, max_sub: S) -> Vec<(S, u32)> {
    let mut v: Vec<(S, u32)> =
        model.iter().filter(|r| r.a <= p && p <= r.b && r.sub <= max_sub).map(|r| (r.sub, r.id)).collect();
    v.sort();
    v
}

/// `got` keyed by sub-sort and sorted, checking that the sub-sorts were already in order.
fn normalized(model: &[Rec], got: Vec<u32>) -> Vec<(S, u32)> {
    let keyed: Vec<(S, u32)> = got
        .iter()
        .map(|id| (model.iter().find(|r| r.id == *id).unwrap().sub, *id))
        .collect();
    assert!(keyed.windows(2).all(|w| w[0].0 <= w[1].0), "sub-sorts out of order");
    let mut sorted = keyed;
    sorted.sort();
    sorted
}

#[test]
fn range_map_matches_a_brute_force_model_under_random_edits() {
    for seed in 0..8u64 {
        let mut rng = Lcg(seed * 7919 + 1);
        let mut map: RangeMap<u64, S, u32> = RangeMap::new();
        let mut model: Vec<Rec> = Vec::new();
        let mut next_id = 0u32;
        let mut serial = 0u32;
        for _step in 0..250 {
            if model.is_empty() || rng.next(3) != 0 {
                let a = rng.next(40);
                let b = a + rng.next(12);
                let sub = S(rng.next(4) as u8);
                serial += 1;
                model.push(Rec { id: next_id, a, b, sub, serial });
                map.insert(next_id, a, b, sub);
                next_id += 1;
            } else {
                let i = rng.next(model.len() as u64) as usize;
                let r = model.remove(i);
                assert!(map.erase(r.id));
            }
            map.check_invariants();
            assert_eq!(map.len(), model.len());
            for p in 0..55 {
                let got = normalized(&model, map.find(p).collect());
                assert_eq!(got, expected_find(&model, p, S::MAX), "seed {seed} point {p}");
                let got = normalized(&model, map.find_between(p, S::MIN, S(1)).collect());
                assert_eq!(got, expected_find(&model, p, S(1)), "seed {seed} bounded point {p}");
            }
            // the record list holds every record once (its order is the splice order, see
            // `range_map_record_list_is_the_splice_order`)
            let mut listed: Vec<u32> = map.records().collect();
            listed.sort();
            let mut want: Vec<u32> = model.iter().map(|r| r.id).collect();
            want.sort();
            assert_eq!(listed, want);
        }
    }
}

/// Order of records sharing a key, from `rangemap<_recordtype>::insert` and libstdc++'s
/// `multiset::insert`: a piece that coincides with an existing partition is inserted with a hint
/// (before the equal elements: newest first); the trailing piece that lies in no existing
/// partition, or that ends inside one, is inserted without a hint (after the equal elements:
/// oldest first).
#[test]
fn range_map_equal_keys_follow_multiset_insertion() {
    // identical ranges: the second piece coincides with the first partition -> newest first
    let mut m: RangeMap<u64, S, u32> = RangeMap::new();
    m.insert(1, 10, 10, S(0));
    m.insert(2, 10, 10, S(0));
    m.insert(3, 10, 10, S(0));
    assert_eq!(m.find(10).collect::<Vec<_>>(), vec![3, 2, 1]);
    m.check_invariants();

    // a new record ending inside an existing partition: the partition is split at the end and
    // the new piece is inserted without a hint -> after the old one
    let mut m: RangeMap<u64, S, u32> = RangeMap::new();
    m.insert(1, 10, 20, S(0));
    m.insert(2, 10, 10, S(0));
    assert_eq!(m.find(10).collect::<Vec<_>>(), vec![1, 2]);
    assert_eq!(m.find(11).collect::<Vec<_>>(), vec![1]);
    m.check_invariants();

    // a new record in a gap, ending where an old one ends
    let mut m: RangeMap<u64, S, u32> = RangeMap::new();
    m.insert(1, 20, 20, S(0));
    m.insert(2, 15, 20, S(0));
    assert_eq!(m.find(20).collect::<Vec<_>>(), vec![2, 1]);
    assert_eq!(m.find(17).collect::<Vec<_>>(), vec![2]);

    // a hint that is smaller than the new key and not adjacent (the element after it is also
    // smaller): the stock goldens show the lower bound, newest first among the equals
    // (libstdc++ would use the upper bound and give [2, 1, 3, 4])
    let mut m: RangeMap<u64, S, u32> = RangeMap::new();
    m.insert(1, 5, 5, S(0));
    m.insert(2, 5, 5, S(0));
    m.insert(3, 5, 5, S(1));
    m.insert(4, 5, 5, S(1));
    assert_eq!(m.find(5).collect::<Vec<_>>(), vec![2, 1, 4, 3]);
    // a hint whose next element is not smaller sits adjacent: before the equal elements
    let mut m: RangeMap<u64, S, u32> = RangeMap::new();
    m.insert(1, 5, 5, S(0));
    m.insert(2, 5, 5, S(1));
    m.insert(3, 5, 5, S(1));
    assert_eq!(m.find(5).collect::<Vec<_>>(), vec![1, 3, 2]);
    m.check_invariants();
}

/// `begin_list` order is the order of `rangemap`'s record list, into which `insert` splices a new
/// record before the record of the first sub-range not less than `(end, sub-sort)`; the list is not
/// sorted by the records' own keys. Eight bytes at 0, then sixteen bytes at 0 (a later sub-sort),
/// then the upper four bytes (an earlier sub-sort): the sub-range found for the last is a piece of
/// the sixteen-byte record, so the four bytes land after the eight, not before as a sort by
/// `(end, sub-sort)` would put them.
#[test]
fn range_map_record_list_is_the_splice_order() {
    let mut m: RangeMap<u64, S, u32> = RangeMap::new();
    m.insert(1, 0, 7, S(3)); // 8 bytes
    m.insert(2, 0, 15, S(2)); // 16 bytes: pieces [0,7] and [8,15]
    m.insert(3, 4, 7, S(1)); // upper half of the 8 bytes
    m.check_invariants();
    // 3 is spliced before the record of the first sub-range with key >= (7, S(1)): the piece
    // (7, S(2)) of record 2, which sits after record 1
    assert_eq!(m.records().collect::<Vec<_>>(), vec![1, 3, 2]);

    // erasing a record unlinks it; clearing empties the list
    assert!(m.erase(3));
    assert_eq!(m.records().collect::<Vec<_>>(), vec![1, 2]);
    assert!(m.erase(1));
    assert_eq!(m.records().collect::<Vec<_>>(), vec![2]);
    m.clear();
    assert_eq!(m.records().count(), 0);
}

#[test]
fn range_map_partitions_stay_minimal_after_erasing_everything() {
    let mut map: RangeMap<u64, S, u32> = RangeMap::new();
    map.insert(1, 0, 9, S(0));
    map.insert(2, 5, 14, S(0));
    map.insert(3, 7, 7, S(0));
    map.check_invariants();
    // record 3 ends inside the partition of 1 and 2, which is split: it is inserted without a
    // hint, after the equal sub-ranges of 2 and 1 (2 sorts before 1: it coincided with 1's)
    assert_eq!(map.find(7).collect::<Vec<_>>(), vec![2, 1, 3]);
    map.erase(3);
    map.check_invariants();
    assert_eq!(map.find(7).collect::<Vec<_>>(), vec![2, 1]);
    // after removing 2 the partition boundary at 5 is gone: record 1 is one sub-range again
    map.erase(2);
    map.check_invariants();
    assert_eq!(map.num_parts(), 1);
    map.erase(1);
    assert!(map.is_empty());
    assert_eq!(map.num_parts(), 0);
    assert!(!map.erase(1));
}

#[test]
fn range_map_find_overlap_returns_the_first_overlapping_record() {
    let mut map: RangeMap<u64, S, u32> = RangeMap::new();
    map.insert(1, 10, 20, S(0));
    map.insert(2, 30, 40, S(0));
    assert_eq!(map.find_overlap(0, 9), None);
    assert_eq!(map.find_overlap(0, 10), Some(1));
    assert_eq!(map.find_overlap(21, 29), None);
    assert_eq!(map.find_overlap(21, 30), Some(2));
    assert_eq!(map.find_overlap(15, 100), Some(1));
    assert_eq!(map.find_overlap(41, 100), None);
}

#[test]
fn range_map_first_after_and_last_before_skip_the_records_that_contain_the_point() {
    // partitions: [10,14] 1; [15,20] 1 3; [21,29] 3; [30,35] 2 3; [36,40] 2; [50,60] 4
    let mut map: RangeMap<u64, S, u32> = RangeMap::new();
    map.insert(1, 10, 20, S(0));
    map.insert(2, 30, 40, S(0));
    map.insert(3, 15, 35, S(1));
    map.insert(4, 50, 60, S(0));
    map.check_invariants();
    // record 1 holds 12, so the walk starts at record 3, which begins after it, and then goes on
    // through every later sub-range
    assert_eq!(map.find_first_after(12).collect::<Vec<_>>(), vec![3, 3, 2, 3, 2, 4]);
    assert_eq!(map.find_first_after(45).collect::<Vec<_>>(), vec![4]);
    assert_eq!(map.find_first_after(60).count(), 0);
    assert_eq!(map.find_first_after(5).next(), Some(1));
    // record 3 holds 25 and record 2 holds 36: the first record ending before 45 is record 2
    assert_eq!(map.find_last_before(45).collect::<Vec<_>>(), vec![2, 3, 2, 3, 3, 1, 1]);
    assert_eq!(map.find_last_before(25).collect::<Vec<_>>(), vec![1, 1]);
    assert_eq!(map.find_last_before(12).count(), 0);
    assert_eq!(map.find_last_before(1000).next(), Some(4));
}

#[test]
fn range_map_survives_the_ends_of_its_domain() {
    let mut map: RangeMap<u64, S, u32> = RangeMap::new();
    map.insert(1, 0, 5, S(0));
    map.insert(2, 3, u64::MAX, S(0));
    map.insert(3, 0, u64::MAX, S(1));
    map.check_invariants();
    assert_eq!(map.find(4).collect::<Vec<_>>(), vec![2, 1, 3]);
    assert_eq!(map.find(u64::MAX).collect::<Vec<_>>(), vec![2, 3]);
    map.erase(2);
    map.check_invariants();
    assert_eq!(map.find(u64::MAX).collect::<Vec<_>>(), vec![3]);
    map.erase(1);
    map.erase(3);
    assert!(map.is_empty());
}

// ---------------------------------------------------------------------------------------------
// Queries: address, use limits, container, closest fit
// ---------------------------------------------------------------------------------------------

#[test]
fn global_symbol_is_persistent_and_address_tied() {
    let mut f = fx();
    let e = f.global("g1", f.int4, 0x1000);
    let sym = f.sym_of(e);
    let s = f.db.symbol(sym);
    assert_eq!(s.flags() & (vf::PERSIST | vf::ADDRTIED), vf::PERSIST | vf::ADDRTIED);
    assert_eq!(f.db.entry(e).extra_flags(), vf::MAPPED);
    assert_eq!(f.db.entry(e).size(), 4);
    assert_eq!((f.db.entry(e).first(), f.db.entry(e).last()), (0x1000, 0x1003));
    // an address-tied entry is valid at any use point, or none
    for up in [none(), ram(0x40), ram(0x99999)] {
        assert_eq!(f.db.query_by_addr(f.glb, &ram(0x1000), &up), Some(e));
        assert_eq!(f.db.find_addr(f.glb, &ram(0x1000), &up), Some(e));
    }
    assert_eq!(f.db.query_by_addr(f.glb, &ram(0x1001), &none()), None);
    assert_eq!(f.db.query_by_addr(f.glb, &ram(0x0fff), &none()), None);
    assert!(f.db.symbol(sym).id() >= SYMBOL_ID_BASE);
}

#[test]
fn constants_are_never_symbols() {
    let mut f = fx();
    f.global("g", f.int4, 0);
    let c = Address::new(SpaceId::CONSTANT, 0);
    assert_eq!(f.db.query_by_addr(f.glb, &c, &none()), None);
    assert_eq!(f.db.query_container(f.glb, &c, 4, &none()), None);
    assert_eq!(f.db.discover_scope(f.glb, &c, 4, &none()), None);
    assert_eq!(f.db.stack_addr(Some(f.glb), None, &c, &none()).scope, None);
}

#[test]
fn use_limits_decide_which_symbol_is_visible() {
    let mut f = fx();
    let local = f.function_scope("fn", 10, f.glb);
    // two uses of the same storage by different variables, at different code addresses
    let a = f.db.add_symbol_at(local, "a", f.int4, &reg(0x10), &ram(0x401000), &f.spaces, &f.types).unwrap();
    let b = f.db.add_symbol_at(local, "b", f.int4, &reg(0x10), &ram(0x401010), &f.spaces, &f.types).unwrap();
    // not global, so neither persistent nor address-tied
    assert_eq!(f.db.symbol(f.sym_of(a)).flags() & (vf::PERSIST | vf::ADDRTIED), 0);
    let q = |f: &Fx, up: Address| f.name_of(f.db.query_by_addr(local, &reg(0x10), &up));
    assert_eq!(q(&f, ram(0x401000)), Some("a".into()));
    assert_eq!(q(&f, ram(0x401010)), Some("b".into()));
    assert_eq!(q(&f, ram(0x401008)), None); // between the two use limits
    assert_eq!(q(&f, ram(0x401020)), None);
    assert_eq!(q(&f, none()), None); // a limited entry is never valid without a use point
    // the entries sort by the first use address
    let mut en = f.db.scope(local).entries();
    assert_eq!((en.next(), en.next(), en.next()), (Some(a), Some(b), None));
    assert_eq!(f.db.entry(a).first_use_address(), ram(0x401000));
    // in_use reflects the use limit
    assert!(f.db.entry_in_use(a, &ram(0x401000)));
    assert!(!f.db.entry_in_use(a, &ram(0x401001)));
    assert!(!f.db.entry_in_use(a, &none()));
}

#[test]
fn an_empty_use_limit_in_a_local_scope_in_global_memory_is_persistent() {
    let mut f = fx();
    let local = f.function_scope("fn", 10, f.glb);
    // the local scope maps a ram address that the global scope owns: persist, use limit dropped
    let e = f.db.add_symbol_at(local, "lg", f.int4, &ram(0x7000), &ram(0x401000), &f.spaces, &f.types).unwrap();
    let s = f.db.symbol(f.sym_of(e));
    assert_ne!(s.flags() & vf::PERSIST, 0);
    assert!(f.db.entry(e).use_limit().is_empty());
    assert_ne!(s.flags() & vf::ADDRTIED, 0);
    assert_eq!(f.db.query_by_addr(local, &ram(0x7000), &none()), Some(e));
}

#[test]
fn container_search_picks_the_smallest_containing_entry() {
    let mut f = fx();
    let big = f.global("big", f.int8, 0x2000);
    let small = f.global("small", f.int4, 0x2000);
    let q = |f: &Fx, a: u64, sz: i32| f.db.query_container(f.glb, &ram(a), sz, &none());
    assert_eq!(q(&f, 0x2000, 4), Some(small));
    assert_eq!(q(&f, 0x2002, 2), Some(small));
    assert_eq!(q(&f, 0x2000, 8), Some(big));
    assert_eq!(q(&f, 0x2004, 4), Some(big));
    assert_eq!(q(&f, 0x2004, 5), None); // runs off the end of both
    // nothing contains it, but the global scope owns it: no entry, scope found
    let r = f.db.stack_container(Some(f.glb), None, &ram(0x9000), 4, &none());
    assert_eq!((r.scope, r.found), (Some(f.glb), None));
    // a size-exact match short-circuits
    assert_eq!(f.db.find_container(f.glb, &ram(0x2000), 4, &none()), Some(small));
}

#[test]
fn closest_fit_prefers_the_smallest_big_enough_entry_else_the_biggest_small_one() {
    let mut f = fx();
    let big = f.global("big", f.int8, 0x2000);
    let small = f.global("small", f.int4, 0x2000);
    let fit = |f: &Fx, sz: i32| f.db.find_closest_fit(f.glb, &ram(0x2000), sz, &none());
    assert_eq!(fit(&f, 4), Some(small)); // exact
    assert_eq!(fit(&f, 3), Some(small)); // smallest that is big enough
    assert_eq!(fit(&f, 6), Some(big)); // only the 8 is big enough
    assert_eq!(fit(&f, 8), Some(big));
    assert_eq!(fit(&f, 20), Some(big)); // none big enough: the biggest of those that are not
    assert_eq!(f.db.find_closest_fit(f.glb, &ram(0x2100), 4, &none()), None);
    // an entry that starts earlier still counts if it reaches the address, here the smallest
    // one that is big enough for 2 bytes is the 4 byte entry again
    let early = f.global("early", f.int8, 0x1ffe);
    assert_eq!(fit(&f, 2), Some(small));
    // both `big` and `early` fit 8 bytes exactly at 0x2001; the oldest entry is visited first
    assert_eq!(f.db.find_closest_fit(f.glb, &ram(0x2001), 8, &none()), Some(big));
    assert_eq!(f.db.find_container(f.glb, &ram(0x2000), 6, &none()), Some(big));
    let _ = early;
}

#[test]
fn function_external_ref_and_label_lookups() {
    let mut f = fx();
    let func = f.db.add_function(f.glb, &ram(0x401000), "main", &f.spaces, &mut f.types).unwrap();
    let fs = f.db.symbol(func);
    assert!(matches!(fs.kind(), SymbolKind::Function { consume_size: 1, function: None }));
    assert_eq!(fs.flags() & (vf::NAMELOCK | vf::TYPELOCK), vf::NAMELOCK | vf::TYPELOCK);
    assert_eq!(f.db.find_function(f.glb, &ram(0x401000)), Some(func));
    assert_eq!(f.db.find_function(f.glb, &ram(0x401001)), None);
    assert_eq!(f.db.query_function(f.glb, &ram(0x401000)), Some(func));
    assert_eq!(f.db.query_function_by_name(f.glb, "main"), Some(func));
    assert_eq!(f.db.query_function_by_name(f.glb, "nope"), None);
    let fid = f.funcs.insert(());
    f.db.set_symbol_function(func, fid).unwrap();
    assert_eq!(f.db.function_of(func), Some(fid));
    let v = f.gsym("v", f.int4, 0x10);
    assert!(f.db.set_symbol_function(v, fid).is_err());

    let ext = f.db.add_external_ref(f.glb, &ram(0x5000), &ram(0x401000), "puts", &f.spaces, &mut f.types).unwrap();
    assert_eq!(f.db.find_external_ref(f.glb, &ram(0x5000)), Some(ext));
    assert_eq!(f.db.find_function(f.glb, &ram(0x5000)), None);
    assert_eq!(f.db.query_external_ref_function(f.glb, &ram(0x5000)), Some(func));
    // an external reference is never read-only
    assert_eq!(f.db.symbol(ext).flags() & vf::READONLY, 0);
    assert_ne!(f.db.symbol(ext).flags() & vf::EXTERNREF, 0);

    let lab = f.db.add_code_label(f.glb, &ram(0x401008), "loop", &f.spaces, &mut f.types).unwrap();
    assert_eq!(f.db.find_code_label(f.glb, &ram(0x401008)), Some(lab));
    assert_eq!(f.db.query_code_label(f.glb, &ram(0x401008)), Some(lab));
    assert_eq!(f.db.find_code_label(f.glb, &ram(0x401009)), None);
    // a label inside a function body does not warn; one over a variable does
    assert!(f.db.warnings().is_empty());
    f.global("var", f.int4, 0x6000);
    f.db.add_code_label(f.glb, &ram(0x6001), "oops", &f.spaces, &mut f.types).unwrap();
    assert_eq!(f.db.warnings().len(), 1);
    assert!(f.db.warnings()[0].contains("overlaps object: var"));
    f.db.add_function(f.glb, &ram(0x6002), "overlap", &f.spaces, &mut f.types).unwrap();
    assert!(f.db.take_warnings()[1].starts_with("Function overlap overlaps object: var"));
    assert!(f.db.warnings().is_empty());
}

/// `ScopeInternal::findExternalRef` looks only at the first entry at the address. An external
/// reference's entry is as big as an address (it is a pointer to code), a function symbol's is
/// `min_funcsymbol_size`, so the two do not have equal ranges and the first entry is the
/// external reference whichever was added first: added second, its piece over the function's
/// partition is hinted (before); added first, the function's one-byte piece ends inside the
/// reference's partition and is inserted without a hint (after).
#[test]
fn external_ref_sharing_an_address_with_a_function_comes_first_in_either_order() {
    // function first, external reference second
    let mut f = fx();
    let func = f.db.add_function(f.glb, &ram(0x5000), "fn_a", &f.spaces, &mut f.types).unwrap();
    let ext = f.db.add_external_ref(f.glb, &ram(0x5000), &ram(0x401000), "puts", &f.spaces, &mut f.types).unwrap();
    assert_eq!(f.db.find_external_ref(f.glb, &ram(0x5000)), Some(ext));
    assert_eq!(f.db.find_function(f.glb, &ram(0x5000)), Some(func));

    // external reference first, function second: the function does not mask the reference
    let mut f = fx();
    let ext = f.db.add_external_ref(f.glb, &ram(0x5000), &ram(0x401000), "puts", &f.spaces, &mut f.types).unwrap();
    let func = f.db.add_function(f.glb, &ram(0x5000), "fn_b", &f.spaces, &mut f.types).unwrap();
    assert_eq!(f.db.find_external_ref(f.glb, &ram(0x5000)), Some(ext));
    assert_eq!(f.db.find_function(f.glb, &ram(0x5000)), Some(func));
}

/// With equal ranges the entry added last is first, so it masks an external reference (the
/// second piece coincides with the first partition and is inserted with a hint).
#[test]
fn a_function_over_an_equal_range_added_last_masks_the_external_reference() {
    let mut f = fx();
    f.db.set_min_funcsymbol_size(8);
    let ext = f.db.add_external_ref(f.glb, &ram(0x5000), &ram(0x401000), "puts", &f.spaces, &mut f.types).unwrap();
    let func = f.db.add_function(f.glb, &ram(0x5000), "fn_c", &f.spaces, &mut f.types).unwrap();
    assert_eq!(f.db.find_external_ref(f.glb, &ram(0x5000)), None);
    assert_eq!(f.db.find_function(f.glb, &ram(0x5000)), Some(func));
    let _ = ext;
}

#[test]
fn find_overlap_and_find_by_name() {
    let mut f = fx();
    let e = f.global("x", f.int4, 0x100);
    assert_eq!(f.db.find_overlap(f.glb, &ram(0xfe), 3), Some(e));
    assert_eq!(f.db.find_overlap(f.glb, &ram(0xfe), 2), None);
    assert_eq!(f.db.find_overlap(f.glb, &ram(0x103), 100), Some(e));
    assert_eq!(f.db.find_overlap(f.glb, &ram(0x104), 100), None);
    let a = f.sym_of(e);
    let dup = f.gsym("x", f.int2, 0x200);
    assert_eq!(f.db.find_by_name(f.glb, "x"), vec![a, dup]); // dedup ids keep creation order
    assert_eq!(f.db.find_by_name(f.glb, "y"), vec![]);
}

// ---------------------------------------------------------------------------------------------
// Scope tree
// ---------------------------------------------------------------------------------------------

#[test]
fn namespaces_own_ranges_and_redirect_queries() {
    let mut f = fx();
    let ns = f.namespace("ns", 5, f.glb, 0x5000, 0x5fff);
    let in_global = f.global("shadowed", f.int4, 0x5100);
    f.global("plain", f.int4, 0x6100);
    let in_ns = f.db.add_symbol_at(ns, "nsvar", f.int4, &ram(0x5200), &none(), &f.spaces, &f.types).unwrap();
    // address mapping
    assert_eq!(f.db.map_scope(Some(f.glb), &ram(0x5100), &none()), Some(ns));
    assert_eq!(f.db.map_scope(Some(f.glb), &ram(0x6100), &none()), Some(f.glb));
    assert_eq!(f.db.map_scope(Some(f.glb), &reg(0x5100), &none()), Some(f.glb));
    // discovery
    assert_eq!(f.db.discover_scope(f.glb, &ram(0x5100), 4, &none()), Some(ns));
    assert_eq!(f.db.discover_scope(f.glb, &ram(0x6100), 4, &none()), Some(f.glb));
    assert_eq!(f.db.discover_scope(f.glb, &reg(0), 4, &none()), None);
    // a range straddling the namespace end belongs to the global scope
    assert_eq!(f.db.discover_scope(f.glb, &ram(0x5ffe), 4, &none()), Some(f.glb));
    // the namespace owns its addresses: the global symbol under it is not found from there
    assert_eq!(f.db.query_by_addr(f.glb, &ram(0x5100), &none()), None);
    assert_eq!(f.db.query_by_addr(f.glb, &ram(0x5200), &none()), Some(in_ns));
    assert_eq!(f.db.find_addr(f.glb, &ram(0x5100), &none()), Some(in_global));
    assert_eq!(f.db.query_by_addr(f.glb, &ram(0x6100), &none()).map(|e| f.db.symbol(f.sym_of(e)).name().to_string()), Some("plain".into()));
    // a namespace symbol is persistent (non-function scopes are "global")
    assert_ne!(f.db.symbol(f.sym_of(in_ns)).flags() & vf::PERSIST, 0);
    // changing the ownership updates the map
    f.db.remove_range(ns, RAM, 0x5000, 0x50ff);
    assert_eq!(f.db.map_scope(Some(f.glb), &ram(0x5000), &none()), Some(f.glb));
    assert_eq!(f.db.map_scope(Some(f.glb), &ram(0x5100), &none()), Some(ns));
    f.db.add_range(ns, RAM, 0x9000, 0x90ff);
    assert_eq!(f.db.map_scope(Some(f.glb), &ram(0x9010), &none()), Some(ns));
    let mut rl = RangeList::new();
    rl.insert_range(RAM, 0xa000, 0xafff);
    f.db.set_range(ns, &rl);
    assert_eq!(f.db.map_scope(Some(f.glb), &ram(0x9010), &none()), Some(f.glb));
    assert_eq!(f.db.map_scope(Some(f.glb), &ram(0xa010), &none()), Some(ns));
    assert_eq!(f.db.map_scope(Some(f.glb), &ram(0x5100), &none()), Some(f.glb));
    assert_eq!(f.db.scope(ns).range_tree().num_ranges(), 1);
}

#[test]
fn function_scope_inside_a_namespace_resolves_through_it() {
    let mut f = fx();
    let ns = f.namespace("ns", 5, f.glb, 0x5000, 0x5fff);
    let func = f.function_scope("f", 6, ns);
    let g = f.global("under_ns", f.int4, 0x7000);
    // from the function scope a global address resolves up through the namespace to global
    assert_eq!(f.db.query_by_addr(func, &ram(0x7000), &none()), Some(g));
    // an address the namespace owns belongs to it, not to the function scope
    assert_eq!(f.db.map_scope(Some(func), &ram(0x5010), &none()), Some(ns));
    assert!(f.db.is_sub_scope(func, ns));
    assert!(f.db.is_sub_scope(func, f.glb));
    assert!(!f.db.is_sub_scope(ns, func));
    assert!(f.db.is_sub_scope(ns, ns));
    assert_eq!(f.db.full_name(func), "ns::f");
    assert_eq!(f.db.full_name(ns), "ns");
    assert_eq!(f.db.full_name(f.glb), "");
    assert_eq!(f.db.scope_path(func), vec![f.glb, ns, func]);
    assert_eq!(f.db.scope(func).parent(), Some(ns));
    assert_eq!(f.db.scope(ns).children().collect::<Vec<_>>(), vec![func]);
    assert!(!f.db.scope(func).is_global());
    assert!(f.db.scope(ns).is_global());
    assert!(f.db.scope(func).function().is_some());
}

#[test]
fn resolve_scope_by_name_and_by_numeric_id() {
    let mut f = fx();
    let a = f.namespace("alpha", 11, f.glb, 0x100, 0x1ff);
    let b = f.namespace("beta", 0x20, f.glb, 0x200, 0x2ff);
    assert_eq!(f.db.resolve_scope(f.glb, "alpha"), Some(a));
    assert_eq!(f.db.resolve_scope(f.glb, "beta"), Some(b));
    assert_eq!(f.db.resolve_scope(f.glb, "gamma"), None);
    assert_eq!(f.db.resolve_scope(f.glb, "11"), Some(a)); // a digit names the id (decimal)
    assert_eq!(f.db.resolve_scope(f.glb, "0x20"), Some(b)); // 0x: hex
    assert_eq!(f.db.resolve_scope(f.glb, "040"), Some(b)); // leading 0: octal
    assert_eq!(f.db.resolve_scope(f.glb, "12"), None);
    assert_eq!(f.db.resolve_scope_id(11), Some(a));
    assert_eq!(f.db.resolve_scope_id(0), Some(f.glb));
    assert_eq!(f.db.resolve_scope_id(99), None);
    // symbol names: qualified, absolute, and unknown paths
    assert_eq!(f.db.resolve_scope_from_symbol_name("alpha::x", None), (Some(a), "x".into()));
    assert_eq!(f.db.resolve_scope_from_symbol_name("x", None), (Some(f.glb), "x".into()));
    assert_eq!(f.db.resolve_scope_from_symbol_name("::beta::x", Some(a)), (Some(b), "x".into()));
    assert_eq!(f.db.resolve_scope_from_symbol_name("nope::x", None), (None, "".into()));
    // a delimiter inside template arguments is not a scope separator
    assert_eq!(
        f.db.resolve_scope_from_symbol_name("alpha::foo<a::b>", None),
        (Some(a), "foo<a::b>".into())
    );
}

#[test]
fn scope_ids_hash_names_and_scopes_are_created_on_demand() {
    let mut f = fx();
    // without name hashing, creating a path is refused
    assert!(f.db.find_create_scope_from_symbol_name("a::b::c", None).is_err());
    let mut db = Database::new(true);
    let g = db.attach_scope(Scope::new_internal(0, ""), None).unwrap();
    let (leaf, base) = db.find_create_scope_from_symbol_name("a::b::c", None).unwrap();
    assert_eq!(base, "c");
    assert_eq!(db.full_name(leaf), "a::b");
    assert_eq!(db.scope_path(leaf).len(), 3);
    let a = db.resolve_scope(g, "a").unwrap();
    assert_eq!(db.scope(a).id(), Database::hash_scope_name(0, "a"));
    // asking again finds the same scope
    let (again, _) = db.find_create_scope_from_symbol_name("a::b::d", None).unwrap();
    assert_eq!(again, leaf);
    assert_eq!(db.resolve_scope_from_symbol_name("a::b::q", None).0, Some(leaf));
    assert_ne!(Database::hash_scope_name(0, "a"), Database::hash_scope_name(0, "b"));
    assert_ne!(Database::hash_scope_name(1, "a"), Database::hash_scope_name(0, "a"));
    // a hashed scope is looked up by hash, and the name must match
    assert_eq!(db.resolve_scope(g, "a"), Some(a));
    assert_eq!(db.resolve_scope(g, "zzz"), None);
}

#[test]
fn scope_attachment_errors() {
    let mut f = fx();
    assert!(f.db.attach_scope(Scope::new_internal(1, ""), None).is_err()); // second global
    assert!(f.db.attach_scope(Scope::new_internal(1, ""), Some(f.glb)).is_err()); // no name
    f.namespace("a", 7, f.glb, 0, 0xff);
    assert!(f.db.attach_scope(Scope::new_internal(7, "b"), Some(f.glb)).is_err()); // duplicate id
    let mut db = Database::new(false);
    assert!(db.attach_scope(Scope::new_internal(0, "named"), None).is_err()); // global has a name
    assert!(db.find_create_scope(3, "x", None).is_err()); // nothing to build from
}

#[test]
fn deleting_scopes_frees_their_symbols_and_map_entries() {
    let mut f = fx();
    let ns = f.namespace("ns", 5, f.glb, 0x5000, 0x5fff);
    let inner = f.function_scope("inner", 6, ns);
    let e = f.db.add_symbol_at(inner, "v", f.int4, &reg(0), &ram(0x401000), &f.spaces, &f.types).unwrap();
    let ens = f.db.add_symbol_at(ns, "n", f.int4, &ram(0x5000), &none(), &f.spaces, &f.types).unwrap();
    f.db.delete_sub_scopes(ns);
    assert!(f.db.get_scope(inner).is_none());
    assert!(f.db.get_entry(e).is_none());
    assert!(f.db.resolve_scope_id(6).is_none());
    assert!(f.db.scope(ns).children().next().is_none());
    assert!(f.db.get_entry(ens).is_some());
    let inner2 = f.function_scope("inner2", 8, ns);
    let _ = inner2;
    f.db.delete_scope(ns).unwrap();
    assert!(f.db.get_scope(ns).is_none());
    assert!(f.db.get_entry(ens).is_none());
    assert!(f.db.resolve_scope_id(5).is_none() && f.db.resolve_scope_id(8).is_none());
    // its ownership range no longer redirects queries
    assert_eq!(f.db.map_scope(Some(f.glb), &ram(0x5000), &none()), Some(f.glb));
    f.db.delete_scope(f.glb).unwrap();
    assert!(f.db.global_scope().is_none());
    assert!(f.db.get_scope(f.glb).is_none());
}

// ---------------------------------------------------------------------------------------------
// Memory properties
// ---------------------------------------------------------------------------------------------

#[test]
fn property_ranges_split_and_combine() {
    let mut f = fx();
    let ro = vf::READONLY;
    let vol = vf::VOLATIL;
    f.db.set_property_range(ro, &Range::new(RAM, 0x100, 0x1ff), &f.spaces);
    f.db.set_property_range(vol, &Range::new(RAM, 0x180, 0x27f), &f.spaces);
    let p = |f: &Fx, a: u64| f.db.get_property(&ram(a));
    assert_eq!(p(&f, 0x80), 0);
    assert_eq!(p(&f, 0x100), ro);
    assert_eq!(p(&f, 0x17f), ro);
    assert_eq!(p(&f, 0x180), ro | vol);
    assert_eq!(p(&f, 0x1ff), ro | vol);
    assert_eq!(p(&f, 0x200), vol);
    assert_eq!(p(&f, 0x27f), vol);
    assert_eq!(p(&f, 0x280), 0);
    assert_eq!(p(&f, 0x10000), 0);
    assert_eq!(f.db.get_property(&reg(0x100)), 0); // another space
    // split points: 100, 180, 200, 280
    let pts: Vec<(u64, u32)> = f.db.properties().iter().map(|(a, v)| (a.offset, *v)).collect();
    assert_eq!(pts, vec![(0x100, ro), (0x180, ro | vol), (0x200, vol), (0x280, 0)]);
    // clearing removes only the given bits, over the given range
    f.db.clear_property_range(ro, &Range::new(RAM, 0x120, 0x23f), &f.spaces);
    assert_eq!(p(&f, 0x100), ro);
    assert_eq!(p(&f, 0x120), 0);
    assert_eq!(p(&f, 0x180), vol);
    assert_eq!(p(&f, 0x1ff), vol);
    assert_eq!(p(&f, 0x23f), vol);
    assert_eq!(p(&f, 0x240), vol);
    assert_eq!(p(&f, 0x27f), vol);
    // a range ending at the end of its space reaches into the next space's start
    f.db.set_property_range(ro, &Range::new(RAM, 0xffff_ffff_ffff_ff00, u64::MAX), &f.spaces);
    assert_eq!(p(&f, u64::MAX), ro);
    // the range ends with its space: the next space starts a new, unmarked, region
    assert_eq!(f.db.get_property(&reg(0)), 0);
    assert!(f.db.properties().iter().any(|(a, _)| *a == reg(0)));
    let newmap = f.db.properties().clone();
    let mut other = fx();
    other.db.set_properties(newmap);
    assert_eq!(other.db.get_property(&ram(0x180)), vol);
}

#[test]
fn queries_report_the_properties_of_memory() {
    let mut f = fx();
    f.db.set_property_range(vf::READONLY, &Range::new(RAM, 0x1000, 0x1fff), &f.spaces);
    f.db.set_property_range(vf::VOLATIL, &Range::new(RAM, 0x3000, 0x30ff), &f.spaces);
    // no symbol, but the global scope owns the memory
    let (e, fl) = f.db.query_properties(f.glb, &ram(0x1100), 4, &none());
    assert_eq!(e, None);
    assert_eq!(fl, vf::MAPPED | vf::ADDRTIED | vf::PERSIST | vf::READONLY);
    assert!(f.db.is_read_only(f.glb, &ram(0x1100), 4, &none()));
    assert!(!f.db.is_read_only(f.glb, &ram(0x3000), 4, &none()));
    // a symbol brings its own flags
    let sym = f.global("ro_sym", f.int4, 0x1200);
    assert_ne!(f.db.entry_all_flags(sym) & vf::READONLY, 0, "symbol picked up the global property");
    let (e, fl) = f.db.query_properties(f.glb, &ram(0x1200), 4, &none());
    assert_eq!(e, Some(sym));
    assert_eq!(fl, f.db.entry_all_flags(sym));
    assert_ne!(fl & vf::READONLY, 0);
    assert_eq!(f.db.entry_all_flags(sym) & vf::MAPPED, vf::MAPPED);
    // memory nobody owns: only the global properties
    let (e, fl) = f.db.query_properties(f.glb, &reg(0x10), 4, &none());
    assert_eq!((e, fl), (None, 0));
    f.db.set_property_range(vf::VOLATIL, &Range::new(REG, 0x10, 0x13), &f.spaces);
    assert_eq!(f.db.query_properties(f.glb, &reg(0x10), 4, &none()), (None, vf::VOLATIL));
}

#[test]
fn use_limited_symbols_do_not_pick_up_memory_properties() {
    let mut f = fx();
    f.db.set_property_range(vf::READONLY, &Range::new(REG, 0, 0xff), &f.spaces);
    let local = f.function_scope("fn", 3, f.glb);
    let e = f.db.add_symbol_at(local, "loc", f.int4, &reg(0x10), &ram(0x400000), &f.spaces, &f.types).unwrap();
    assert_eq!(f.db.entry_all_flags(e) & vf::READONLY, 0);
}

// ---------------------------------------------------------------------------------------------
// Maintenance: rename, retype, attributes, categories, removal
// ---------------------------------------------------------------------------------------------

#[test]
fn removing_a_symbol_removes_every_trace() {
    let mut f = fx();
    let e = f.global("gone", f.int4, 0x3000);
    let keep = f.global("keep", f.int4, 0x3000);
    let sym = f.sym_of(e);
    f.db.remove_symbol(f.glb, sym);
    assert!(f.db.get_symbol(sym).is_none());
    assert!(f.db.get_entry(e).is_none());
    assert_eq!(f.db.find_by_name(f.glb, "gone"), vec![]);
    assert_eq!(f.db.find_addr(f.glb, &ram(0x3000), &none()), Some(keep));
    assert_eq!(f.db.find_container(f.glb, &ram(0x3000), 4, &none()), Some(keep));
    assert_eq!(f.db.scope(f.glb).symbols().count(), 1);
    // the rangemap partitions are intact
    f.db.remove_symbol(f.glb, f.sym_of(keep));
    assert_eq!(f.db.find_addr(f.glb, &ram(0x3000), &none()), None);
    assert!(f.db.scope(f.glb).entries().next().is_none());
}

#[test]
fn duplicate_names_get_dedup_ids_and_rename_keeps_the_tree_consistent() {
    let mut f = fx();
    let a = f.gsym("dup", f.int4, 0x10);
    let b = f.gsym("dup", f.int4, 0x20);
    let c = f.gsym("dup", f.int4, 0x30);
    assert_eq!(f.db.find_by_name(f.glb, "dup"), vec![a, b, c]);
    f.db.rename_symbol(f.glb, b, "other").unwrap();
    assert_eq!(f.db.find_by_name(f.glb, "dup"), vec![a, c]);
    assert_eq!(f.db.find_by_name(f.glb, "other"), vec![b]);
    assert_eq!(f.db.symbol(b).name(), "other");
    assert_eq!(f.db.symbol(b).display_name(), "other");
    // renaming to an existing name appends after its duplicates
    f.db.rename_symbol(f.glb, b, "dup").unwrap();
    assert_eq!(f.db.find_by_name(f.glb, "dup"), vec![a, c, b]);
    f.db.remove_symbol(f.glb, c);
    assert_eq!(f.db.find_by_name(f.glb, "dup"), vec![a, b]);
    // all names resolve to live symbols
    for s in f.db.scope(f.glb).symbols() {
        assert!(f.db.get_symbol(s).is_some());
    }
}

#[test]
fn retyping_to_another_size_remaps_a_single_address_tied_entry() {
    let mut f = fx();
    let e = f.global("v", f.int4, 0x4000);
    let sym = f.sym_of(e);
    let other = f.global("neighbor", f.int4, 0x4004);
    assert_eq!(f.db.find_container(f.glb, &ram(0x4000), 8, &none()), None);
    f.db.retype_symbol(f.glb, sym, f.int8, &f.spaces, &f.types).unwrap();
    assert!(f.db.get_entry(e).is_none(), "the old entry was replaced");
    let ne = f.db.symbol(sym).entries()[0];
    assert_eq!(f.db.entry(ne).size(), 8);
    assert_eq!(f.db.find_container(f.glb, &ram(0x4000), 8, &none()), Some(ne));
    assert_eq!(f.db.find_addr(f.glb, &ram(0x4004), &none()), Some(other));
    assert_eq!(f.db.symbol(sym).type_id(), f.int8);
    // the same size is a plain type change
    f.db.retype_symbol(f.glb, sym, f.int8, &f.spaces, &f.types).unwrap();
    assert_eq!(f.db.symbol(sym).entries(), &[ne]);
    // an unmapped symbol can change to any size
    let free = f.db.add_symbol(f.glb, "free", f.int4, &f.types).unwrap();
    f.db.retype_symbol(f.glb, free, f.int2, &f.spaces, &f.types).unwrap();
    assert_eq!(f.db.symbol(free).type_id(), f.int2);
    // a use-limited mapping cannot change size
    let local = f.function_scope("fn", 3, f.glb);
    let le = f.db.add_symbol_at(local, "l", f.int4, &reg(0), &ram(0x400000), &f.spaces, &f.types).unwrap();
    let err = f.db.retype_symbol(local, f.sym_of(le), f.int8, &f.spaces, &f.types).unwrap_err();
    assert_eq!(err.to_string(), "Unable to retype symbol: l");
    assert_eq!(f.db.symbol(f.sym_of(le)).type_id(), f.int4);
    assert!(f.db.get_entry(le).is_some());
}

#[test]
fn symbols_with_two_whole_entries_are_tracked_as_multi_entry() {
    let mut f = fx();
    let local = f.function_scope("fn", 3, f.glb);
    let e1 = f.db.add_symbol_at(local, "m", f.int4, &reg(0), &ram(0x400000), &f.spaces, &f.types).unwrap();
    let sym = f.sym_of(e1);
    assert!(!f.db.symbol(sym).is_multi_entry());
    let e2 = f.db.add_map_point(local, sym, &reg(8), &ram(0x400010), &f.spaces, &f.types).unwrap();
    assert!(f.db.symbol(sym).is_multi_entry());
    assert_eq!(f.db.scope(local).multi_entry_symbols().collect::<Vec<_>>(), vec![sym]);
    // renaming re-sorts the multi-entry set
    f.db.rename_symbol(local, sym, "zz").unwrap();
    assert_eq!(f.db.scope(local).multi_entry_symbols().collect::<Vec<_>>(), vec![sym]);
    assert_eq!(f.db.first_whole_map(sym).unwrap(), e1);
    assert_eq!(f.db.map_entry_at(sym, &reg(9)), Some(e2));
    assert_eq!(f.db.map_entry_at(sym, &reg(4)), None);
    assert_eq!(f.db.map_entry_position(sym, e2, &f.types), 1);
    f.db.remove_symbol_mappings(local, sym);
    assert!(!f.db.symbol(sym).is_multi_entry());
    assert_eq!(f.db.scope(local).multi_entry_symbols().count(), 0);
    assert_eq!(f.db.symbol(sym).num_entries(), 0);
    assert!(f.db.first_whole_map(sym).is_err());
    assert!(f.db.scope(local).entries().next().is_none());
}

#[test]
fn attributes_and_size_locks() {
    let mut f = fx();
    let unk4 = f.types.get_base(4, Metatype::Unknown).unwrap();
    let sym = f.db.add_symbol(f.glb, "p", unk4, &f.types).unwrap();
    // only the symbol-level attributes are accepted
    f.db.set_attribute(sym, vf::TYPELOCK | vf::MARK | vf::ADDRTIED | vf::READONLY, &f.types);
    assert_eq!(f.db.symbol(sym).flags(), vf::TYPELOCK | vf::READONLY);
    assert!(f.db.symbol(sym).is_size_type_locked()); // type-locked with an `unknown` type
    f.db.clear_attribute(sym, vf::TYPELOCK, &f.types);
    assert!(!f.db.symbol(sym).is_size_type_locked());
    assert!(!f.db.symbol(sym).is_type_locked());
    f.db.set_attribute(sym, vf::TYPELOCK, &f.types);
    // overriding keeps the lock but needs the same size
    f.db.override_size_lock_type(sym, f.int4, &f.types).unwrap();
    assert_eq!(f.db.symbol(sym).type_id(), f.int4);
    assert!(f.db.override_size_lock_type(sym, f.int8, &f.types).is_err());
    f.db.reset_size_lock_type(sym, &mut f.types).unwrap();
    assert_eq!(f.db.symbol(sym).type_id(), unk4);
    // not size locked: refuse
    let plain = f.db.add_symbol(f.glb, "q", f.int4, &f.types).unwrap();
    assert!(f.db.override_size_lock_type(plain, f.int4, &f.types).is_err());
    f.db.set_display_format(plain, dispflags::FORCE_HEX);
    assert_eq!(f.db.symbol(plain).display_format(), dispflags::FORCE_HEX);
    f.db.set_display_format(plain, dispflags::FORCE_CHAR);
    assert_eq!(f.db.symbol(plain).display_format(), dispflags::FORCE_CHAR);
    f.db.set_this_pointer(plain, true);
    assert!(f.db.symbol(plain).is_this_pointer());
    f.db.set_this_pointer(plain, false);
    assert!(!f.db.symbol(plain).is_this_pointer());
}

#[test]
fn categories_index_function_parameters() {
    let mut f = fx();
    let local = f.function_scope("fn", 3, f.glb);
    let p0 = f.db.add_symbol(local, "a", f.int4, &f.types).unwrap();
    let p1 = f.db.add_symbol(local, "b", f.int4, &f.types).unwrap();
    f.db.set_category(local, p1, category::FUNCTION_PARAMETER, 1);
    f.db.set_category(local, p0, category::FUNCTION_PARAMETER, 0);
    assert_eq!(f.db.scope(local).category_size(0), 2);
    assert_eq!(f.db.scope(local).category_symbol(0, 0), Some(p0));
    assert_eq!(f.db.scope(local).category_symbol(0, 1), Some(p1));
    assert_eq!(f.db.scope(local).category_symbol(0, 2), None);
    assert_eq!(f.db.scope(local).category_symbol(5, 0), None);
    assert_eq!(f.db.scope(local).category_size(-1), 0);
    // other categories append
    let q = f.db.add_symbol(local, "c", f.int4, &f.types).unwrap();
    f.db.set_category(local, q, category::EQUATE, 9);
    assert_eq!(f.db.symbol(q).category_index(), 0);
    let q2 = f.db.add_symbol(local, "d", f.int4, &f.types).unwrap();
    f.db.set_category(local, q2, category::EQUATE, 9);
    assert_eq!(f.db.symbol(q2).category_index(), 1);
    // moving a symbol out of a category leaves a hole, trailing holes are trimmed
    f.db.set_category(local, p1, category::NO_CATEGORY, 0);
    assert_eq!(f.db.scope(local).category_size(0), 1);
    // a hole in the middle makes the category insane: it is cleared
    f.db.set_category(local, q, category::NO_CATEGORY, 0);
    assert_eq!(f.db.scope(local).category_size(1), 2);
    f.db.category_sanity(local);
    assert_eq!(f.db.symbol(q2).category(), category::NO_CATEGORY);
    assert_eq!(f.db.scope(local).category_size(1), 0);
    // clearing a category removes its symbols
    f.db.clear_category(local, 0);
    assert!(f.db.get_symbol(p0).is_none());
    assert!(f.db.get_symbol(q2).is_some());
    // category -1 clears the uncategorised
    f.db.clear_category(local, -1);
    assert_eq!(f.db.scope(local).symbols().count(), 0);
}

#[test]
fn clearing_unlocked_symbols_keeps_locked_ones_and_equates() {
    let mut f = fx();
    let local = f.function_scope("fn", 3, f.glb);
    let unk4 = f.types.get_base(4, Metatype::Unknown).unwrap();
    let junk = f.db.add_symbol(local, "junk", f.int4, &f.types).unwrap();
    let tl = f.db.add_symbol(local, "tl", f.int4, &f.types).unwrap();
    f.db.set_attribute(tl, vf::TYPELOCK, &f.types);
    let nl = f.db.add_symbol(local, "nl", f.int4, &f.types).unwrap();
    f.db.set_attribute(nl, vf::TYPELOCK | vf::NAMELOCK | vf::NOLOCALALIAS, &f.types);
    let sz = f.db.add_symbol(local, "sz", unk4, &f.types).unwrap();
    f.db.set_attribute(sz, vf::TYPELOCK, &f.types);
    f.db.override_size_lock_type(sz, f.int4, &f.types).unwrap();
    let eq = f.db.add_equate_symbol(local, "EQ", 0, 5, &ram(0x401000), 0x1234, &mut f.types).unwrap();
    f.db.clear_unlocked_scope(local, &mut f.types).unwrap();
    assert!(f.db.get_symbol(junk).is_none());
    assert!(f.db.get_symbol(eq).is_some());
    // symbols are visited in name order: `sz` before `tl`
    assert_eq!(f.db.symbol(sz).name(), "$$undef00000000", "unlocked name of a locked symbol is cleared");
    assert_eq!(f.db.symbol(tl).name(), "$$undef00000001");
    assert_eq!(f.db.symbol(nl).name(), "nl");
    assert_eq!(f.db.symbol(nl).flags() & vf::NOLOCALALIAS, 0, "calculated attributes are cleared");
    // `clearAttribute` re-derives the size lock from the (overridden) type, so, as in C++,
    // this path does not reset it
    assert_eq!(f.db.symbol(sz).type_id(), f.int4);
    // the database version recurses into sub-scopes
    let junk2 = f.db.add_symbol(local, "junk2", f.int4, &f.types).unwrap();
    f.db.clear_unlocked(f.glb, &mut f.types).unwrap();
    assert!(f.db.get_symbol(junk2).is_none());
    // by category
    let p = f.db.add_symbol(local, "p", f.int4, &f.types).unwrap();
    f.db.set_category(local, p, category::FUNCTION_PARAMETER, 0);
    let q = f.db.add_symbol(local, "q", f.int4, &f.types).unwrap();
    f.db.set_attribute(q, vf::TYPELOCK, &f.types);
    f.db.set_category(local, q, category::FUNCTION_PARAMETER, 1);
    let sz2 = f.db.add_symbol(local, "sz2", unk4, &f.types).unwrap();
    f.db.set_attribute(sz2, vf::TYPELOCK | vf::NAMELOCK, &f.types);
    f.db.override_size_lock_type(sz2, f.int4, &f.types).unwrap();
    f.db.set_category(local, sz2, category::FUNCTION_PARAMETER, 2);
    f.db.clear_unlocked_category(local, 0, &mut f.types).unwrap();
    assert!(f.db.get_symbol(p).is_none());
    assert_eq!(f.db.symbol(q).name(), "$$undef00000002");
    assert_eq!(f.db.symbol(sz2).type_id(), unk4, "size-locked type reset to unknown");
    assert_eq!(f.db.symbol(sz2).name(), "sz2");
}

#[test]
fn clearing_a_scope_resets_symbol_numbering() {
    let mut f = fx();
    let a = f.gsym("a", f.int4, 0x10);
    let id0 = f.db.symbol(a).id();
    f.db.clear_scope(f.glb);
    assert_eq!(f.db.scope(f.glb).symbols().count(), 0);
    assert!(f.db.scope(f.glb).entries().next().is_none());
    let b = f.gsym("b", f.int4, 0x10);
    assert_eq!(f.db.symbol(b).id(), id0);
    assert_eq!(id0, SYMBOL_ID_BASE); // global scope id 0
}

#[test]
fn symbol_ids_mix_in_the_scope_id() {
    let mut f = fx();
    let ns = f.namespace("ns", 0x1_0002, f.glb, 0x100, 0x1ff);
    let s = f.db.add_symbol(ns, "x", f.int4, &f.types).unwrap();
    let t = f.db.add_symbol(ns, "y", f.int4, &f.types).unwrap();
    assert_eq!(f.db.symbol(s).id(), SYMBOL_ID_BASE + (2u64 << 40));
    assert_eq!(f.db.symbol(t).id(), SYMBOL_ID_BASE + (2u64 << 40) + 1);
}

#[test]
fn zero_size_types_are_refused() {
    let mut f = fx();
    let void = f.types.get_type_void().unwrap();
    assert!(f.db.add_symbol(f.glb, "v", void, &f.types).is_err());
    assert_eq!(f.db.scope(f.glb).symbols().count(), 0);
}

#[test]
fn symbols_extending_past_the_end_of_their_space_are_refused() {
    let mut f = fx();
    let r = f.db.add_symbol_at(f.glb, "edge", f.int8, &ram(u64::MAX - 3), &none(), &f.spaces, &f.types);
    assert!(r.unwrap_err().to_string().contains("extends beyond the end of the address space"));
    // the register space is 4 bytes wide
    let r = f.db.add_symbol_at(f.glb, "edge2", f.int8, &reg(0xffff_fffc), &none(), &f.spaces, &f.types);
    assert!(r.is_err());
}

// ---------------------------------------------------------------------------------------------
// Dynamic symbols
// ---------------------------------------------------------------------------------------------

#[test]
fn dynamic_symbols_equates_and_union_facets() {
    let mut f = fx();
    let local = f.function_scope("fn", 3, f.glb);
    let dynsym = f.db.add_dynamic_symbol(local, "tmp", f.int4, &ram(0x401000), 0xabcdef, &f.types).unwrap();
    let eq = f.db.add_equate_symbol(local, "MAGIC", 0, 0x40, &ram(0x401004), 0x77, &mut f.types).unwrap();
    let u = f.types.get_type_union("u").unwrap();
    f.types.set_fields_union(vec![TypeField::new(0, 0, "a", f.int4)], u, 4, 4, 0).unwrap();
    let facet = f.db.add_union_facet_symbol(local, "fld", u, 0, &ram(0x401008), 0x99, &f.types).unwrap();

    let ents = f.db.scope(local).dynamic_entries().to_vec();
    assert_eq!(ents.len(), 3);
    assert!(f.db.scope(local).entries().next().is_none(), "no address-mapped entries");
    let e0 = f.db.entry(ents[0]);
    assert!(e0.is_dynamic() && !e0.is_conflict());
    assert_eq!((e0.hash(), e0.size(), e0.extra_flags()), (0xabcdef, 4, vf::MAPPED));
    assert_eq!(e0.use_limit().first_range(), Some(Range::new(RAM, 0x401000, 0x401000)));
    assert_eq!(f.db.entry(ents[1]).size(), 1);
    assert_eq!(f.db.symbol(eq).category(), category::EQUATE);
    assert_eq!(f.db.symbol(facet).category(), category::UNION_FACET);
    assert_eq!(f.db.scope(local).category_size(category::EQUATE as i32), 1);
    assert!(matches!(f.db.symbol(eq).kind(), SymbolKind::Equate { value: 0x40 }));
    assert!(f.db.symbol(eq).is_value_close(0x40, 4));
    assert!(f.db.symbol(eq).is_value_close(0xffff_ffc0, 4)); // negation
    assert!(f.db.symbol(eq).is_value_close(0x41, 4));
    assert!(f.db.symbol(eq).is_value_close(0x3f, 4));
    assert!(f.db.symbol(eq).is_value_close(!0x40u64 & 0xffff_ffff, 4));
    assert!(!f.db.symbol(eq).is_value_close(0x80, 4));
    assert!(!f.db.symbol(dynsym).is_value_close(0x40, 4)); // not an equate
    // removing a dynamic symbol drops its dynamic entry
    f.db.remove_symbol(local, dynsym);
    assert_eq!(f.db.scope(local).dynamic_entries(), &[ents[1], ents[2]]);
    assert!(f.db.get_entry(ents[0]).is_none());
}

#[test]
fn equate_value_closeness_handles_sign_extension() {
    let mut f = fx();
    let local = f.function_scope("fn", 3, f.glb);
    // a negative constant equated at full width
    let eq = f.db.add_equate_symbol(local, "NEG", 0, 0xffff_ffff_ffff_fff0, &ram(0x1), 1, &mut f.types).unwrap();
    assert!(f.db.symbol(eq).is_value_close(0xfffffff0, 4)); // sign extension is the only thing masked off
    assert!(f.db.symbol(eq).is_value_close(0x10, 4)); // negation
    let eq2 = f.db.add_equate_symbol(local, "BAD", 0, 0x1_0000_0010, &ram(0x2), 2, &mut f.types).unwrap();
    assert!(!f.db.symbol(eq2).is_value_close(0x10, 4)); // masked-off bits are not a sign extension
    assert!(f.db.symbol(eq2).is_value_close(0x1_0000_0010, 8));
}

// ---------------------------------------------------------------------------------------------
// Joins
// ---------------------------------------------------------------------------------------------

#[test]
fn a_symbol_in_a_join_gets_an_entry_per_piece() {
    let mut f = fx();
    let hi = VarnodeData::new(REG, 0x10, 4);
    let lo = VarnodeData::new(REG, 0x20, 4);
    let join = f.spaces.find_add_join(&[hi, lo], 0).unwrap().unified().addr();
    let e = f.db.add_symbol_at(f.glb, "wide", f.int8, &join, &none(), &f.spaces, &f.types).unwrap();
    let sym = f.sym_of(e);
    assert_eq!(f.db.symbol(sym).num_entries(), 3);
    assert_eq!(f.db.entry(e).size(), 8);
    // little endian: the low piece (second in the join) comes first
    let pieces: Vec<_> = f.db.symbol(sym).entries()[1..].iter().map(|&p| f.db.entry(p).clone()).collect();
    assert_eq!((pieces[0].addr(), pieces[0].offset(), pieces[0].extra_flags()), (&reg(0x20), 0, vf::PRECISLO));
    assert_eq!((pieces[1].addr(), pieces[1].offset(), pieces[1].extra_flags()), (&reg(0x10), 4, vf::PRECISHI));
    assert!(pieces[0].is_piece() && pieces[1].is_piece() && !f.db.entry(e).is_piece());
    // the pieces are found at their own addresses
    assert_eq!(f.db.find_addr(f.glb, &reg(0x20), &none()), Some(f.db.symbol(sym).entries()[1]));
    // only the whole counts towards multi-entry
    assert!(!f.db.symbol(sym).is_multi_entry());
    // a piece is not saved
    let mut enc = PackedEncode::new(Vec::<u8>::new());
    f.db.encode_entry(&pieces[0], &mut enc, &f.spaces).unwrap();
    assert!(enc.into_inner().is_empty());
}

// ---------------------------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------------------------

struct Regs;

impl RegisterLookup for Regs {
    fn get_register(&self, _: &str) -> Option<VarnodeData> {
        None
    }
    fn get_register_name(&self, space: SpaceId, offset: u64, size: i32) -> Option<String> {
        (space == REG && offset == 0 && size <= 8).then(|| "RAX".to_string())
    }
    fn get_exact_register_name(&self, _: SpaceId, _: u64, _: i32) -> Option<String> {
        None
    }
}

#[test]
fn undefined_names_count_up_and_empty_names_get_one() {
    let mut f = fx();
    assert_eq!(f.db.build_undefined_name(f.glb).unwrap(), "$$undef00000000");
    let a = f.db.add_symbol(f.glb, "", f.int4, &f.types).unwrap();
    assert_eq!(f.db.symbol(a).name(), "$$undef00000000");
    assert_eq!(f.db.symbol(a).display_name(), "$$undef00000000");
    assert!(f.db.symbol(a).is_name_undefined());
    let b = f.db.add_symbol(f.glb, "", f.int4, &f.types).unwrap();
    assert_eq!(f.db.symbol(b).name(), "$$undef00000001");
    f.db.rename_symbol(f.glb, b, "$$undef000000ff").unwrap();
    assert_eq!(f.db.build_undefined_name(f.glb).unwrap(), "$$undef00000100");
    f.global("zzz", f.int4, 0);
    assert_eq!(f.db.build_undefined_name(f.glb).unwrap(), "$$undef00000100");
}

#[test]
fn unique_names_follow_the_numbering_convention() {
    let mut f = fx();
    assert_eq!(f.db.make_name_unique(f.glb, "x").unwrap(), "x");
    f.global("x", f.int4, 0x10);
    assert_eq!(f.db.make_name_unique(f.glb, "x").unwrap(), "x_00");
    f.global("x_00", f.int4, 0x20);
    assert_eq!(f.db.make_name_unique(f.glb, "x").unwrap(), "x_01");
    // names not in the convention are ignored
    f.global("x_7", f.int4, 0x30);
    f.global("x_abc", f.int4, 0x40);
    f.global("xylophone", f.int4, 0x50);
    assert_eq!(f.db.make_name_unique(f.glb, "x").unwrap(), "x_01");
    f.global("x_05", f.int4, 0x60);
    assert_eq!(f.db.make_name_unique(f.glb, "x").unwrap(), "x_06");
    f.global("x_99", f.int4, 0x70);
    assert_eq!(f.db.make_name_unique(f.glb, "x").unwrap(), "x_x00100");
    f.global("x_x00100", f.int4, 0x80);
    assert_eq!(f.db.make_name_unique(f.glb, "x").unwrap(), "x_x00101");
    // the global scope ignores other scopes' names
    let local = f.function_scope("fn", 3, f.glb);
    assert_eq!(f.db.make_name_unique(local, "x").unwrap(), "x");
}

#[test]
fn variable_names_by_kind() {
    let mut f = fx();
    let local = f.function_scope("fn", 3, f.glb);
    let env = NameEnv { spaces: &f.spaces, regs: &Regs, types: &f.types };
    let mut idx = 0;
    let name = |f: &Fx, addr: Address, ct: TypeId, idx: &mut i32, flags: u32| {
        f.db.build_variable_name(local, &addr, &none(), Some(ct), idx, flags, &env).unwrap()
    };
    // parameters
    let mut p = 2;
    assert_eq!(name(&f, reg(0x40), f.int4, &mut p, vf::INPUT), "param_2");
    // irregular inputs: by register name, or by space and offset
    let mut m1 = -1;
    assert_eq!(name(&f, reg(0), f.int4, &mut m1, vf::INPUT), "in_RAX");
    assert_eq!(name(&f, reg(0x44), f.int4, &mut m1, vf::INPUT), "in_register_00000044");
    // unaffected
    assert_eq!(name(&f, reg(0), f.int4, &mut idx, vf::UNAFFECTED), "unaff_RAX");
    assert_eq!(name(&f, reg(0x44), f.int4, &mut idx, vf::UNAFFECTED), "unaff_00000044");
    assert_eq!(name(&f, reg(0x44), f.int4, &mut idx, vf::UNAFFECTED | vf::RETURN_ADDRESS), "unaff_retaddr");
    // persistent and address tied: type letter, capitalised space, padded address
    assert_eq!(name(&f, ram(0x1000), f.int4, &mut idx, vf::PERSIST), "iRam0000000000001000");
    assert_eq!(name(&f, reg(0), f.int4, &mut idx, vf::PERSIST), "RAX");
    assert_eq!(name(&f, ram(0x2000), f.int8, &mut idx, vf::ADDRTIED), "iRam0000000000002000");
    assert_eq!(name(&f, reg(0), f.int8, &mut idx, vf::INDIRECT_CREATION), "extraout_RAX");
    assert_eq!(name(&f, reg(8), f.int8, &mut idx, vf::INDIRECT_CREATION), "extraout_var");
    // locals count up, skipping names that are taken
    assert_eq!(idx, 0);
    assert_eq!(name(&f, reg(8), f.int4, &mut idx, 0), "iVar0");
    assert_eq!(idx, 1);
    assert_eq!(name(&f, reg(8), f.int4, &mut idx, 0), "iVar1");
    f.db.add_symbol(local, "iVar2", f.int4, &f.types).unwrap();
    f.db.add_symbol(local, "iVar3", f.int4, &f.types).unwrap();
    assert_eq!(name(&f, reg(8), f.int4, &mut idx, 0), "iVar4");
    assert_eq!(idx, 5);
    // pointers and arrays prefix the type letter
    let ptr = f.types.get_type_pointer(8, f.int4, 1).unwrap();
    let env = NameEnv { spaces: &f.spaces, regs: &Regs, types: &f.types };
    let mut i2 = 0;
    assert_eq!(
        f.db.build_variable_name(local, &reg(8), &none(), Some(ptr), &mut i2, 0, &env).unwrap(),
        "piVar0"
    );
    // no type: no prefix
    assert_eq!(f.db.build_variable_name(local, &reg(8), &none(), None, &mut i2, 0, &env).unwrap(), "Var1");
}

#[test]
fn default_names_for_unnamed_symbols() {
    let mut f = fx();
    let local = f.function_scope("fn", 3, f.glb);
    let param = f.db.add_symbol_at(local, "", f.int4, &reg(0x40), &ram(0x401000), &f.spaces, &f.types).unwrap();
    let param_sym = f.sym_of(param);
    f.db.set_category(local, param_sym, category::FUNCTION_PARAMETER, 1);
    let tied = f.db.add_symbol_at(local, "", f.int4, &ram(0x3000), &none(), &f.spaces, &f.types).unwrap();
    let plain_local = f.db.add_symbol_at(local, "", f.int4, &reg(0x48), &ram(0x401010), &f.spaces, &f.types).unwrap();
    let other_local = f.db.add_symbol_at(local, "", f.int4, &reg(0x4c), &ram(0x401020), &f.spaces, &f.types).unwrap();
    assert_eq!(f.db.symbol(f.sym_of(tied)).name(), "$$undef00000001");
    let env = NameEnv { spaces: &f.spaces, regs: &NoRegisters, types: &f.types };
    let mut base = 1;
    f.db.assign_default_names(local, &mut base, &env).unwrap();
    // the parameter index is the category index + 1, and the category index is the one given
    assert_eq!(f.db.symbol(param_sym).name(), "param_2");
    assert_eq!(f.db.symbol(f.sym_of(tied)).name(), "iRam0000000000003000");
    let names: Vec<_> = [plain_local, other_local].iter().map(|e| f.db.symbol(f.sym_of(*e)).name().to_string()).collect();
    assert_eq!(names, vec!["iVar1", "iVar2"]);
    assert_eq!(base, 3);
    assert_eq!(f.db.scope(local).symbols().filter(|s| f.db.symbol(*s).is_name_undefined()).count(), 0);
    // a representative varnode decides when there is one
    let sym = f.db.add_symbol(local, "", f.int4, &f.types).unwrap();
    let vn = VarnodeNameInfo { addr: reg(0x50), flags: 0, use_point: none(), is_input: true };
    let mut b = 9;
    assert_eq!(f.db.build_default_name(local, sym, &mut b, Some(&vn), &env).unwrap(), "in_register_00000050");
    let vn2 = VarnodeNameInfo { is_input: false, ..vn };
    assert_eq!(f.db.build_default_name(local, sym, &mut b, Some(&vn2), &env).unwrap(), "iVar9");
    assert_eq!(b, 10);
    // no entries and no varnode: still a name
    assert_eq!(f.db.build_default_name(local, sym, &mut b, None, &env).unwrap(), "iVar10");
}

#[test]
fn resolution_depth_counts_the_scope_names_needed() {
    let mut f = fx();
    let ns1 = f.namespace("ns1", 11, f.glb, 0x1000, 0x1fff);
    let ns2 = f.namespace("ns2", 12, ns1, 0x1100, 0x11ff);
    let other = f.namespace("other", 13, f.glb, 0x2000, 0x2fff);
    let s = f.db.add_symbol(ns2, "sym", f.int4, &f.types).unwrap();
    let t = f.db.add_symbol(ns1, "tt", f.int4, &f.types).unwrap();
    let g = f.db.add_symbol(f.glb, "gg", f.int4, &f.types).unwrap();
    let d = |f: &Fx, sym: SymbolId, from: Option<ScopeId>| f.db.get_resolution_depth(sym, from);
    assert_eq!(d(&f, s, Some(ns2)), 0);
    assert_eq!(d(&f, s, None), 2); // full path ns1::ns2::sym
    assert_eq!(d(&f, s, Some(f.glb)), 2);
    assert_eq!(d(&f, s, Some(ns1)), 1); // ns2::sym
    assert_eq!(d(&f, s, Some(other)), 2);
    // a symbol of an enclosing scope is visible by its plain name
    assert_eq!(d(&f, t, Some(ns2)), 0);
    assert_eq!(d(&f, g, Some(ns2)), 0);
    // ... unless the name is hidden by another symbol closer to the use
    f.db.add_symbol(ns2, "tt", f.int4, &f.types).unwrap();
    assert_eq!(d(&f, t, Some(ns2)), 1);
    // distinguishing scopes
    assert_eq!(f.db.find_distinguishing_scope(ns2, other), Some(ns1));
    assert_eq!(f.db.find_distinguishing_scope(ns2, ns1), Some(ns2));
    assert_eq!(f.db.find_distinguishing_scope(ns1, ns2), None);
    assert_eq!(f.db.find_distinguishing_scope(ns1, ns1), None);
    assert_eq!(f.db.find_distinguishing_scope(ns1, other), Some(ns1));
    assert_eq!(f.db.find_distinguishing_scope(f.glb, ns2), None);
}

#[test]
fn name_use_stops_at_the_terminating_scope_and_never_enters_global() {
    let mut f = fx();
    let ns1 = f.namespace("ns1", 11, f.glb, 0x1000, 0x1fff);
    let ns2 = f.namespace("ns2", 12, ns1, 0x1100, 0x11ff);
    f.db.add_symbol(f.glb, "inglobal", f.int4, &f.types).unwrap();
    f.db.add_symbol(ns1, "inns1", f.int4, &f.types).unwrap();
    assert!(f.db.is_name_used(ns2, "inns1", None));
    assert!(!f.db.is_name_used(ns2, "inns1", Some(ns1)));
    assert!(!f.db.is_name_used(ns2, "inglobal", None));
    assert!(f.db.is_name_used(f.glb, "inglobal", None));
    assert!(!f.db.is_name_used(ns2, "missing", None));
}

// ---------------------------------------------------------------------------------------------
// Marshalling
// ---------------------------------------------------------------------------------------------

fn encode_db(f: &Fx) -> Vec<u8> {
    let mut enc = PackedEncode::new(Vec::<u8>::new());
    let ctx = DbEncodeContext { spaces: &f.spaces, types: &f.types, protos: &NoPrototypes, functions: &NoFunctions };
    f.db.encode(&mut enc, &ctx).unwrap();
    enc.into_inner()
}

/// A fresh machine with just the global scope.
fn blank() -> Fx {
    let mut f = fx();
    f.db = Database::new(false);
    f.glb = f.db.attach_scope(Scope::new_internal(0, ""), None).unwrap();
    f.db.add_range(f.glb, RAM, 0, u64::MAX);
    f
}

fn decode_db(f: &mut Fx, bytes: Vec<u8>) -> crate::decompiler::core::error::CoreResult<()> {
    let dec = PackedDecode::new(f.spaces.marshal_factory(), bytes);
    let mut ctx = DbDecodeContext {
        spaces: &mut f.spaces,
        regs: &NoRegisters,
        types: &mut f.types,
        protos: &mut NoPrototypes,
    };
    f.db.decode(&dec, &mut ctx)
}

/// Everything about a database that marshalling preserves, in a comparable form. Symbol ids are
/// not included: internal ids are reassigned on decode.
fn dump_scope(f: &Fx, sid: ScopeId) -> Vec<String> {
    let db = &f.db;
    let mut out = Vec::new();
    let sc = db.scope(sid);
    let ranges: Vec<String> =
        sc.range_tree().iter().map(|r| format!("{}:{:x}-{:x}", r.space.0, r.first, r.last)).collect();
    out.push(format!(
        "scope {:?} id={:x} parent={:?} ranges={:?}",
        sc.name(),
        sc.id(),
        sc.parent().map(|p| db.scope(p).id()),
        ranges
    ));
    for sym in sc.symbols() {
        let s = db.symbol(sym);
        let ents: Vec<String> = s
            .entries()
            .iter()
            .map(|&e| {
                let e = db.entry(e);
                let ul: Vec<String> = e
                    .use_limit()
                    .iter()
                    .map(|r| format!("{}:{:x}-{:x}", r.space.0, r.first, r.last))
                    .collect();
                format!(
                    "{}:{:x}+{} off={} hash={:x} xf={:x} ul={:?}",
                    e.addr().space.0,
                    e.addr().offset,
                    e.size(),
                    e.offset(),
                    e.hash(),
                    e.extra_flags(),
                    ul
                )
            })
            .collect();
        out.push(format!(
            "  sym {:?}/{:?} type={} flags={:x} disp={:x} cat={} idx={} kind={:?} ents={:?}",
            s.name(),
            s.display_name(),
            f.types.get(s.type_id()).name(),
            s.flags(),
            s.disp_flags(),
            s.category(),
            // only the parameter index is meaningful: other categories number in creation order
            if s.category() <= 0 { s.category_index() as i32 } else { -1 },
            s.kind(),
            ents
        ));
    }
    out
}

fn dump(f: &Fx) -> Vec<String> {
    let mut out = Vec::new();
    for (_, &sid) in f.db.idmap_for_tests() {
        out.extend(dump_scope(f, sid));
    }
    // the property map as its changes of value: decoding may add redundant split points
    let mut prev = 0;
    for (a, v) in f.db.properties().iter() {
        if *v != prev {
            out.push(format!("prop {}:{:x} = {:x}", a.space.0, a.offset, v));
            prev = *v;
        }
    }
    out
}

/// Compare two dumps, naming the first difference.
fn assert_same(got: &[String], want: &[&String]) {
    for i in 0..got.len().max(want.len()) {
        assert_eq!(got.get(i), want.get(i).copied(), "dumps differ at line {i}");
    }
}

impl Database {
    /// Scopes in id order, for comparisons.
    fn idmap_for_tests(&self) -> impl Iterator<Item = (&u64, &ScopeId)> {
        self.idmap.iter()
    }
}

#[test]
fn a_database_round_trips_through_its_packed_encoding() {
    let mut f = fx();
    // properties first, so symbols pick them up exactly as a decode will re-derive them
    f.db.set_property_range(vf::READONLY, &Range::new(RAM, 0x1000, 0x10ff), &f.spaces);
    f.db.set_property_range(vf::VOLATIL, &Range::new(RAM, 0x2000, 0x2003), &f.spaces);
    let ro = f.global("ro_global", f.int4, 0x1000);
    let vol = f.global("vol_global", f.int4, 0x2000);
    assert_ne!(f.db.entry_all_flags(ro) & vf::READONLY, 0);
    assert_ne!(f.db.entry_all_flags(vol) & vf::VOLATIL, 0);
    let tl = f.global("locked", f.int8, 0x3000);
    f.db.set_attribute(f.sym_of(tl), vf::TYPELOCK | vf::NAMELOCK, &f.types);
    f.db.set_display_format(f.sym_of(tl), dispflags::FORCE_HEX);
    f.db.set_this_pointer(f.sym_of(tl), true);
    f.global("dup", f.int2, 0x4000);
    f.global("dup", f.int1, 0x4010);
    // functions, references, labels
    f.db.add_function(f.glb, &ram(0x401000), "main", &f.spaces, &mut f.types).unwrap();
    f.db.add_external_ref(f.glb, &ram(0x5000), &ram(0x402000), "puts", &f.spaces, &mut f.types).unwrap();
    f.db.add_external_ref(f.glb, &ram(0x5008), &ram(0x402008), "", &f.spaces, &mut f.types).unwrap();
    f.db.add_code_label(f.glb, &ram(0x401010), "again", &f.spaces, &mut f.types).unwrap();
    // an unmapped symbol
    f.db.add_symbol(f.glb, "floating", f.int4, &f.types).unwrap();
    // a namespace with a symbol, and a function scope with locals of every flavour
    let ns = f.namespace("ns", 0x77, f.glb, 0x8000, 0x8fff);
    f.db.set_scope_display_name(ns, "NS");
    f.db.add_symbol_at(ns, "inns", f.int4, &ram(0x8010), &none(), &f.spaces, &f.types).unwrap();
    let ptr = f.types.get_type_pointer(8, f.int4, 1).unwrap();
    f.db.add_symbol_at(f.glb, "ptrvar", ptr, &ram(0x9000), &none(), &f.spaces, &f.types).unwrap();
    let local = f.function_scope("main", 0x99, f.glb);
    f.db.add_symbol_at(local, "u", f.int4, &reg(0x10), &ram(0x401000), &f.spaces, &f.types).unwrap();
    let p = f.db.add_symbol_at(local, "p", f.int4, &reg(0x20), &ram(0x401004), &f.spaces, &f.types).unwrap();
    f.db.set_category(local, f.sym_of(p), category::FUNCTION_PARAMETER, 0);
    f.db.add_equate_symbol(local, "MAGIC", 0, 0x40, &ram(0x401008), 0x1234, &mut f.types).unwrap();
    f.db.add_equate_symbol(local, "", dispflags::FORCE_HEX, 7, &ram(0x40100c), 0x5678, &mut f.types).unwrap();
    f.db.add_dynamic_symbol(local, "dyn", f.int4, &ram(0x401010), 0x9abc, &f.types).unwrap();
    let un = f.types.get_type_union("un").unwrap();
    f.types.set_fields_union(vec![TypeField::new(0, 0, "a", f.int4)], un, 4, 4, 0).unwrap();
    f.db.add_union_facet_symbol(local, "facet", un, 0, &ram(0x401014), 0xdef, &f.types).unwrap();

    // function scopes are not saved, only the global ones: stash the expected dump
    let before = dump(&f);
    let bytes = encode_db(&f);
    assert!(!bytes.is_empty());

    let mut g = blank();
    // the second machine needs the union type the symbols... only local ones use it
    decode_db(&mut g, bytes).unwrap();
    let after = dump(&g);
    let want: Vec<&String> = {
        // expected: everything of `before` that is not in the function scope or the facet
        let mut keep = Vec::new();
        let mut in_local = false;
        for l in &before {
            if l.starts_with("scope ") {
                in_local = l.contains("\"main\"");
            } else if l.starts_with("prop ") {
                in_local = false;
            }
            if !in_local {
                keep.push(l);
            }
        }
        keep
    };
    assert_same(&after, &want);
    assert!(g.db.warnings().is_empty());
    // the namespace's display name and id survived
    let gns = g.db.resolve_scope_id(0x77).unwrap();
    assert_eq!(g.db.scope(gns).name(), "ns");
    assert_eq!(g.db.map_scope(Some(g.glb), &ram(0x8010), &none()), Some(gns));
    // lookups work on the decoded database
    let e = g.db.query_by_addr(g.glb, &ram(0x1000), &none()).unwrap();
    assert_eq!(g.db.symbol(g.sym_of(e)).name(), "ro_global");
    assert_ne!(g.db.entry_all_flags(e) & vf::READONLY, 0);
    assert!(g.db.find_function(g.glb, &ram(0x401000)).is_some());
    assert!(g.db.find_external_ref(g.glb, &ram(0x5000)).is_some());
    assert!(g.db.find_code_label(g.glb, &ram(0x401010)).is_some());
    assert!(g.db.symbol(g.sym_of(e)).id() >= SYMBOL_ID_BASE);
}

#[test]
fn equates_and_dynamic_symbols_of_a_function_scope_round_trip() {
    let mut f = fx();
    let local = f.function_scope("fn", 0x99, f.glb);
    f.db.add_symbol_at(local, "plain", f.int4, &reg(0x10), &ram(0x401000), &f.spaces, &f.types).unwrap();
    f.db.add_equate_symbol(local, "EQ", 0, 0x40, &ram(0x401008), 0x1234, &mut f.types).unwrap();
    f.db.add_equate_symbol(local, "", dispflags::FORCE_HEX, 7, &ram(0x40100c), 0x5678, &mut f.types).unwrap();
    f.db.add_dynamic_symbol(local, "dyn", f.int4, &ram(0x401010), 0x9abc, &f.types).unwrap();
    f.db.add_dynamic_symbol(local, "nolimit", f.int4, &none(), 0x9abd, &f.types).unwrap();
    let u = f.types.get_type_union("un").unwrap();
    f.types.set_fields_union(vec![TypeField::new(0, 0, "a", f.int4)], u, 4, 4, 0).unwrap();
    f.db.add_union_facet_symbol(local, "facet", u, 0, &ram(0x401014), 0xdef, &f.types).unwrap();
    let before = dump_scope(&f, local);
    assert!(before.iter().any(|l| l.contains("\"facet\"")));
    let mut enc = PackedEncode::new(Vec::<u8>::new());
    {
        let ctx = DbEncodeContext { spaces: &f.spaces, types: &f.types, protos: &NoPrototypes, functions: &NoFunctions };
        f.db.encode_scope(local, &mut enc, &ctx).unwrap();
    }
    let bytes = enc.into_inner();

    // a function scope is decoded into the scope its function made: open the element, read
    // the attributes, and hand over the content
    let mut g = blank();
    let glocal = g.function_scope("fn", 0x99, g.glb);
    let dec = PackedDecode::new(g.spaces.marshal_factory(), bytes);
    let elem = dec.open_element().unwrap();
    while dec.get_next_attribute_id().unwrap() != 0 {}
    let mut ctx = DbDecodeContext { spaces: &mut g.spaces, regs: &NoRegisters, types: &mut g.types, protos: &mut NoPrototypes };
    g.db.decode_scope_contents(glocal, &dec, &mut ctx).unwrap();
    dec.close_element(elem).unwrap();

    let after = dump_scope(&g, glocal);
    // the facet override is not saved
    let want: Vec<&String> = before.iter().filter(|l| !l.contains("\"facet\"")).collect();
    assert_same(&after, &want);
    // dynamic entry details survived; they come back in the order of the symbol names
    let dyns = g.db.scope(glocal).dynamic_entries().to_vec();
    assert_eq!(dyns.len(), 4);
    let hashes: Vec<u64> = dyns.iter().map(|e| g.db.entry(*e).hash()).collect();
    assert_eq!(hashes, vec![0x5678, 0x1234, 0x9abc, 0x9abd]);
    assert_eq!(g.db.entry(dyns[0]).size(), 1);
    assert!(g.db.entry(dyns[3]).use_limit().is_empty());
}

fn manual_db(build: impl FnOnce(&mut PackedEncode<Vec<u8>>)) -> Vec<u8> {
    let mut e = PackedEncode::new(Vec::<u8>::new());
    build(&mut e);
    e.into_inner()
}

fn write_global_scope_open(e: &mut PackedEncode<Vec<u8>>) {
    e.open_element(ELEM_SCOPE).unwrap();
    e.write_string(ATTRIB_NAME, "").unwrap();
    e.write_unsigned_integer(ATTRIB_ID, 0).unwrap();
}

#[test]
fn holes_and_collisions_in_a_scope_element() {
    let bytes = manual_db(|e| {
        e.open_element(ELEM_DB).unwrap();
        e.open_element(ELEM_PROPERTY_CHANGEPOINT).unwrap();
        e.write_space_indexed(ATTRIB_SPACE, RAM.0 as i32, "ram").unwrap();
        e.write_unsigned_integer(crate::program::model::pcode::ids::ATTRIB_OFFSET, 0x10).unwrap();
        e.write_unsigned_integer(ATTRIB_VAL, vf::VOLATIL as u64).unwrap();
        e.close_element(ELEM_PROPERTY_CHANGEPOINT).unwrap();
        write_global_scope_open(e);
        e.open_element(ELEM_SYMBOLLIST).unwrap();
        e.open_element(ELEM_HOLE).unwrap();
        e.write_space_indexed(ATTRIB_SPACE, RAM.0 as i32, "ram").unwrap();
        e.write_unsigned_integer(ATTRIB_FIRST, 0x100).unwrap();
        e.write_unsigned_integer(ATTRIB_LAST, 0x1ff).unwrap();
        e.write_bool(ATTRIB_READONLY, true).unwrap();
        e.close_element(ELEM_HOLE).unwrap();
        e.open_element(ELEM_HOLE).unwrap();
        e.write_space_indexed(ATTRIB_SPACE, RAM.0 as i32, "ram").unwrap();
        e.write_unsigned_integer(ATTRIB_FIRST, 0x150).unwrap();
        e.write_unsigned_integer(ATTRIB_LAST, 0x15f).unwrap();
        e.write_bool(ATTRIB_VOLATILE, true).unwrap();
        e.write_bool(ATTRIB_READONLY, false).unwrap();
        e.close_element(ELEM_HOLE).unwrap();
        e.open_element(ELEM_COLLISION).unwrap();
        e.write_string(ATTRIB_NAME, "taken").unwrap();
        e.close_element(ELEM_COLLISION).unwrap();
        e.open_element(ELEM_COLLISION).unwrap();
        e.write_string(ATTRIB_NAME, "taken").unwrap(); // a second collision is ignored
        e.close_element(ELEM_COLLISION).unwrap();
        e.close_element(ELEM_SYMBOLLIST).unwrap();
        e.close_element(ELEM_SCOPE).unwrap();
        e.close_element(ELEM_DB).unwrap();
    });
    let mut f = blank();
    decode_db(&mut f, bytes).unwrap();
    let p = |a: u64| f.db.get_property(&ram(a));
    assert_eq!(p(0x10), vf::VOLATIL);
    assert_eq!(p(0xff), vf::VOLATIL); // the change point has no end: it holds up to the next one
    assert_eq!(p(0x100), vf::VOLATIL | vf::READONLY);
    assert_eq!(p(0x150), vf::VOLATIL | vf::READONLY);
    assert_eq!(p(0x1ff), vf::VOLATIL | vf::READONLY);
    assert_eq!(p(0x200), vf::VOLATIL); // the hole ends at 0x1ff
    assert_eq!(p(0x15f), vf::VOLATIL | vf::READONLY);
    assert_eq!(p(0x160), vf::VOLATIL | vf::READONLY);
    let taken = f.db.find_by_name(f.glb, "taken");
    assert_eq!(taken.len(), 1);
    assert_eq!(f.db.symbol(taken[0]).type_id(), f.int1);
    assert!(f.db.symbol(taken[0]).entries().is_empty());
}

#[test]
fn an_invalid_mapping_throws_the_symbol_out() {
    use crate::program::model::pcode::ids::{ATTRIB_CAT, ELEM_ADDR, ELEM_SYMBOL, ELEM_TYPEREF};
    let f0 = fx();
    let int4 = f0.types.get(f0.int4).clone();
    let bytes = manual_db(|e| {
        e.open_element(ELEM_DB).unwrap();
        write_global_scope_open(e);
        e.open_element(ELEM_SYMBOLLIST).unwrap();
        e.open_element(ELEM_MAPSYM).unwrap();
        e.open_element(ELEM_SYMBOL).unwrap();
        e.write_string(ATTRIB_NAME, "bad").unwrap();
        e.write_unsigned_integer(ATTRIB_ID, 5).unwrap();
        e.write_signed_integer(ATTRIB_CAT, -1).unwrap();
        e.open_element(ELEM_TYPEREF).unwrap();
        e.write_string(ATTRIB_NAME, int4.name()).unwrap();
        e.write_unsigned_integer(ATTRIB_ID, int4.id()).unwrap();
        e.close_element(ELEM_TYPEREF).unwrap();
        e.close_element(ELEM_SYMBOL).unwrap();
        e.open_element(ELEM_ADDR).unwrap(); // an address with nothing in it: invalid
        e.close_element(ELEM_ADDR).unwrap();
        e.open_element(ELEM_RANGELIST).unwrap();
        e.close_element(ELEM_RANGELIST).unwrap();
        e.close_element(ELEM_MAPSYM).unwrap();
        e.close_element(ELEM_SYMBOLLIST).unwrap();
        e.close_element(ELEM_SCOPE).unwrap();
        e.close_element(ELEM_DB).unwrap();
    });
    let mut f = blank();
    decode_db(&mut f, bytes).unwrap();
    assert_eq!(f.db.scope(f.glb).symbols().count(), 0);
    assert_eq!(f.db.warnings(), &["Throwing out symbol with invalid mapping: bad".to_string()]);
}

#[test]
fn old_internal_symbol_ids_are_not_kept_but_others_are() {
    use crate::program::model::pcode::ids::{ATTRIB_CAT, ELEM_ADDR, ELEM_SYMBOL, ELEM_TYPEREF};
    let f0 = fx();
    let int4 = f0.types.get(f0.int4).clone();
    let sym = |e: &mut PackedEncode<Vec<u8>>, name: &str, id: u64, off: u64| {
        e.open_element(ELEM_MAPSYM).unwrap();
        e.open_element(ELEM_SYMBOL).unwrap();
        e.write_string(ATTRIB_NAME, name).unwrap();
        e.write_unsigned_integer(ATTRIB_ID, id).unwrap();
        e.write_signed_integer(ATTRIB_CAT, -1).unwrap();
        e.open_element(ELEM_TYPEREF).unwrap();
        e.write_string(ATTRIB_NAME, int4.name()).unwrap();
        e.write_unsigned_integer(ATTRIB_ID, int4.id()).unwrap();
        e.close_element(ELEM_TYPEREF).unwrap();
        e.close_element(ELEM_SYMBOL).unwrap();
        e.open_element(ELEM_ADDR).unwrap();
        e.write_space_indexed(ATTRIB_SPACE, RAM.0 as i32, "ram").unwrap();
        e.write_unsigned_integer(crate::program::model::pcode::ids::ATTRIB_OFFSET, off).unwrap();
        e.close_element(ELEM_ADDR).unwrap();
        e.open_element(ELEM_RANGELIST).unwrap();
        e.close_element(ELEM_RANGELIST).unwrap();
        e.close_element(ELEM_MAPSYM).unwrap();
    };
    let bytes = manual_db(|e| {
        e.open_element(ELEM_DB).unwrap();
        write_global_scope_open(e);
        e.open_element(ELEM_SYMBOLLIST).unwrap();
        sym(e, "ghidra_id", 0x0123_4567_89ab_cdef, 0x100);
        sym(e, "old_internal", SYMBOL_ID_BASE + 5, 0x200);
        e.close_element(ELEM_SYMBOLLIST).unwrap();
        e.close_element(ELEM_SCOPE).unwrap();
        e.close_element(ELEM_DB).unwrap();
    });
    let mut f = blank();
    decode_db(&mut f, bytes).unwrap();
    let a = f.db.find_by_name(f.glb, "ghidra_id")[0];
    let b = f.db.find_by_name(f.glb, "old_internal")[0];
    assert_eq!(f.db.symbol(a).id(), 0x0123_4567_89ab_cdef);
    assert_eq!(f.db.symbol(b).id(), SYMBOL_ID_BASE); // reassigned: first internal id of the scope
    // decoded symbols in a global scope are persistent and (no use limit) address tied
    assert_ne!(f.db.symbol(a).flags() & vf::PERSIST, 0);
    assert_ne!(f.db.symbol(a).flags() & vf::ADDRTIED, 0);
}

#[test]
fn a_function_element_is_not_decoded_here() {
    use crate::program::model::pcode::ids::ELEM_FUNCTION;
    let bytes = manual_db(|e| {
        e.open_element(ELEM_DB).unwrap();
        write_global_scope_open(e);
        e.open_element(ELEM_SYMBOLLIST).unwrap();
        e.open_element(ELEM_MAPSYM).unwrap();
        e.open_element(ELEM_FUNCTION).unwrap();
        e.close_element(ELEM_FUNCTION).unwrap();
        e.close_element(ELEM_MAPSYM).unwrap();
        e.close_element(ELEM_SYMBOLLIST).unwrap();
        e.close_element(ELEM_SCOPE).unwrap();
        e.close_element(ELEM_DB).unwrap();
    });
    let mut f = blank();
    let err = decode_db(&mut f, bytes).unwrap_err();
    assert!(err.to_string().contains("<function>"));
}

#[test]
fn encoding_a_function_with_a_body_needs_a_function_encoder() {
    let mut f = fx();
    let func = f.db.add_function(f.glb, &ram(0x401000), "main", &f.spaces, &mut f.types).unwrap();
    let fid = f.funcs.insert(());
    f.db.set_symbol_function(func, fid).unwrap();
    let mut enc = PackedEncode::new(Vec::<u8>::new());
    let ctx = DbEncodeContext { spaces: &f.spaces, types: &f.types, protos: &NoPrototypes, functions: &NoFunctions };
    assert!(f.db.encode(&mut enc, &ctx).is_err());
}

#[test]
fn a_scope_can_be_decoded_into_an_existing_database() {
    use crate::program::model::pcode::ids::{ATTRIB_CONTENT, ELEM_PARENT, ELEM_VAL};
    let mut f = fx();
    let ns = f.namespace("ns", 0x77, f.glb, 0x8000, 0x8fff);
    f.db.add_symbol_at(ns, "inns", f.int4, &ram(0x8010), &none(), &f.spaces, &f.types).unwrap();
    // encode the child scope alone
    let mut enc = PackedEncode::new(Vec::<u8>::new());
    {
        let ctx = DbEncodeContext { spaces: &f.spaces, types: &f.types, protos: &NoPrototypes, functions: &NoFunctions };
        f.db.encode_scope(ns, &mut enc, &ctx).unwrap();
    }
    let bytes = enc.into_inner();
    let mut g = blank();
    let dec = PackedDecode::new(g.spaces.marshal_factory(), bytes);
    let mut ctx = DbDecodeContext { spaces: &mut g.spaces, regs: &NoRegisters, types: &mut g.types, protos: &mut NoPrototypes };
    let new_id = g.db.decode_scope(&dec, Scope::new_internal(0x77, "ns"), &mut ctx).unwrap();
    assert_eq!(g.db.scope(new_id).parent(), Some(g.glb));
    assert_eq!(g.db.find_by_name(new_id, "inns").len(), 1);
    assert_eq!(g.db.map_scope(Some(g.glb), &ram(0x8100), &none()), Some(new_id));

    // a path of namespaces, some of which exist
    let bytes = manual_db(|e| {
        e.open_element(ELEM_PARENT).unwrap();
        e.open_element(ELEM_VAL).unwrap(); // the root scope
        e.close_element(ELEM_VAL).unwrap();
        e.open_element(ELEM_VAL).unwrap();
        e.write_unsigned_integer(ATTRIB_ID, 0x77).unwrap();
        e.write_string(ATTRIB_CONTENT, "ns").unwrap();
        e.close_element(ELEM_VAL).unwrap();
        e.open_element(ELEM_VAL).unwrap();
        e.write_unsigned_integer(ATTRIB_ID, 0x78).unwrap();
        e.write_string(crate::program::model::pcode::ids::ATTRIB_LABEL, "Sub").unwrap();
        e.write_string(ATTRIB_CONTENT, "sub").unwrap();
        e.close_element(ELEM_VAL).unwrap();
        e.close_element(ELEM_PARENT).unwrap();
    });
    let dec = PackedDecode::new(g.spaces.marshal_factory(), bytes);
    let leaf = g.db.decode_scope_path(&dec).unwrap();
    assert_eq!(g.db.scope(leaf).name(), "sub");
    assert_eq!(g.db.scope(leaf).display_name(), "Sub");
    assert_eq!(g.db.scope(leaf).parent(), Some(new_id));
    assert_eq!(g.db.full_name(leaf), "ns::sub");
}

#[test]
fn id_by_name_hash_survives_the_round_trip() {
    let mut f = fx();
    f.db = Database::new(true);
    f.glb = f.db.attach_scope(Scope::new_internal(0, ""), None).unwrap();
    f.db.find_create_scope_from_symbol_name("a::b::c", None).unwrap();
    let bytes = encode_db(&f);
    let mut g = blank();
    decode_db(&mut g, bytes).unwrap();
    assert!(g.db.id_by_name_hash());
    let (leaf, _) = g.db.resolve_scope_from_symbol_name("a::b::c", None);
    assert_eq!(g.db.full_name(leaf.unwrap()), "a::b");
}

// ---------------------------------------------------------------------------------------------
// 12.2: the kinds of entry, symbols before and after an address
// ---------------------------------------------------------------------------------------------

#[test]
fn the_pieces_of_a_join_carry_precision_flags_only_for_a_primitive_symbol() {
    let mut f = fx();
    let hi = VarnodeData::new(REG, 0x10, 4);
    let lo = VarnodeData::new(REG, 0x20, 4);
    let join = f.spaces.find_add_join(&[hi, lo], 0).unwrap().unified().addr();
    // a structure is not a single primitive: its pieces are pieces all the same, with no flags
    let pair = f.types.get_type_struct("pair").unwrap();
    let mut fields = vec![TypeField::new(-1, -1, "a", f.int4), TypeField::new(-1, -1, "b", f.int4)];
    f.types.assign_raw_struct_fields(pair, &mut fields, &mut Vec::new()).unwrap();
    let e = f.db.add_symbol_at(f.glb, "p", pair, &join, &none(), &f.spaces, &f.types).unwrap();
    let sym = f.sym_of(e);
    assert_eq!(f.db.symbol(sym).num_entries(), 3);
    for &piece in &f.db.symbol(sym).entries()[1..] {
        let p = f.db.entry(piece);
        assert!(p.is_piece());
        assert_eq!(p.extra_flags(), 0);
    }
    assert!(!f.db.entry(e).is_piece());
    assert_eq!(f.db.entry(e).extra_flags(), vf::MAPPED);
}

#[test]
fn an_entry_for_a_conflicting_varnode_is_a_map_entry_that_saves_as_an_incomplete_dynamic_one() {
    use super::symbol_entry::EntryKind;
    use crate::decompiler::core::address::SeqNum;
    let mut f = fx();
    let local = f.function_scope("fn", 3, f.glb);
    let def = SeqNum::new(ram(0x401020), 7);
    let e = f.db.add_symbol_with_conflict(local, "tmp", f.int4, &reg(0x40), 4, &def, &f.spaces, &f.types).unwrap();
    let entry = f.db.entry(e).clone();
    assert_eq!(entry.kind(), EntryKind::Conflict);
    assert!(entry.is_conflict() && !entry.is_dynamic() && !entry.is_piece());
    assert_eq!(entry.unique(), 7);
    assert_eq!((entry.addr(), entry.size(), entry.extra_flags()), (&reg(0x40), 4, vf::MAPPED));
    // valid at the one code address of the op that writes the varnode, so not address tied
    assert_eq!(entry.use_limit().first_range(), Some(Range::new(RAM, 0x401020, 0x401020)));
    assert_eq!(f.db.symbol(f.sym_of(e)).flags() & vf::ADDRTIED, 0);
    // it is found as any storage address is
    assert_eq!(f.db.find_addr(local, &reg(0x40), &ram(0x401020)), Some(e));
    // saved with a hash of zero, then the use limit
    let dec = PackedDecode::new(f.spaces.marshal_factory(), {
        let mut wrapped = PackedEncode::new(Vec::<u8>::new());
        wrapped.open_element(ELEM_MAPSYM).unwrap();
        f.db.encode_entry(&entry, &mut wrapped, &f.spaces).unwrap();
        wrapped.close_element(ELEM_MAPSYM).unwrap();
        wrapped.into_inner()
    });
    let elem = dec.open_element_with_id(ELEM_MAPSYM).unwrap();
    assert_eq!(dec.peek_element().unwrap(), crate::program::model::pcode::ids::ELEM_HASH.id);
    let h = dec.open_element().unwrap();
    assert_eq!(dec.read_unsigned_integer_with_id(ATTRIB_VAL).unwrap(), 0);
    dec.close_element(h).unwrap();
    assert_eq!(dec.peek_element().unwrap(), ELEM_RANGELIST.id);
    dec.close_element_skipping(elem).unwrap();
    // a map entry may not be added as a dynamic one, nor the reverse
    let mut plain = SymbolEntry::unplaced(f.sym_of(e));
    plain.addr = reg(0x50);
    assert!(f.db.add_dynamic(local, plain, &f.types).is_err());
    assert!(f.db.add_map(local, SymbolEntry::unplaced_dynamic(f.sym_of(e)), &f.spaces, &f.types).is_err());
}

#[test]
fn symbols_before_and_after_an_address_skip_the_entries_that_contain_it() {
    let mut f = fx();
    let a = f.global("a", f.int4, 0x100); // 0x100-0x103
    let b = f.global("b", f.int8, 0x200); // 0x200-0x207
    let c = f.global("c", f.int4, 0x300); // 0x300-0x303
    let (glb, nopoint) = (f.glb, none());
    assert_eq!(f.db.find_symbol_before(glb, &ram(0x200), &nopoint), Some(a));
    assert_eq!(f.db.find_symbol_before(glb, &ram(0x204), &nopoint), Some(a)); // inside b: b is skipped
    assert_eq!(f.db.find_symbol_before(glb, &ram(0x208), &nopoint), Some(b));
    assert_eq!(f.db.find_symbol_before(glb, &ram(0x100), &nopoint), None);
    assert_eq!(f.db.find_symbol_before(glb, &ram(0x1000), &nopoint), Some(c));
    assert_eq!(f.db.find_symbol_after(glb, &ram(0x100), &nopoint), Some(b)); // inside a: a is skipped
    assert_eq!(f.db.find_symbol_after(glb, &ram(0x0), &nopoint), Some(a));
    assert_eq!(f.db.find_symbol_after(glb, &ram(0x207), &nopoint), Some(c));
    assert_eq!(f.db.find_symbol_after(glb, &ram(0x300), &nopoint), None);
    assert_eq!(f.db.find_symbol_after(glb, &reg(0), &nopoint), None); // nothing in that space
    // an entry that is not valid at the use point is passed over
    let local = f.function_scope("fn", 3, f.glb);
    let limited = f.db.add_symbol_at(local, "t", f.int4, &reg(0x10), &ram(0x401000), &f.spaces, &f.types).unwrap();
    let always = f.db.add_symbol_at(local, "u", f.int4, &reg(0x20), &none(), &f.spaces, &f.types).unwrap();
    assert_eq!(f.db.find_symbol_before(local, &reg(0x30), &ram(0x401000)), Some(always));
    assert_eq!(f.db.find_symbol_before(local, &reg(0x20), &ram(0x401000)), Some(limited));
    assert_eq!(f.db.find_symbol_before(local, &reg(0x20), &ram(0x402000)), None);
}

#[test]
fn a_dynamic_entry_is_not_a_mapping_at_an_address_and_an_equate_scope_saves_no_type_attribute() {
    let mut f = fx();
    let local = f.function_scope("fn", 3, f.glb);
    let dynsym = f.db.add_dynamic_symbol(local, "tmp", f.int4, &ram(0x401000), 0xabcdef, &f.types).unwrap();
    assert!(f.db.map_entry_at(dynsym, &ram(0x401000)).is_none());
    assert!(f.db.map_entry_at(dynsym, &Address::invalid()).is_none());
    // the `<mapsym>` of a dynamic or equate symbol has no `type` attribute any more
    let mut enc = PackedEncode::new(Vec::<u8>::new());
    let ctx = DbEncodeContext { spaces: &f.spaces, types: &f.types, protos: &NoPrototypes, functions: &NoFunctions };
    f.db.encode_scope(local, &mut enc, &ctx).unwrap();
    let dec = PackedDecode::new(f.spaces.marshal_factory(), enc.into_inner());
    let scope = dec.open_element_with_id(ELEM_SCOPE).unwrap();
    loop {
        let a = dec.get_next_attribute_id().unwrap();
        if a == 0 {
            break;
        }
    }
    loop {
        match dec.peek_element().unwrap() {
            id if id == ELEM_SYMBOLLIST.id => break,
            _ => {
                let e = dec.open_element().unwrap();
                dec.close_element_skipping(e).unwrap();
            }
        }
    }
    let list = dec.open_element().unwrap();
    let mapsym = dec.open_element_with_id(ELEM_MAPSYM).unwrap();
    assert_eq!(dec.get_next_attribute_id().unwrap(), 0, "no attributes on <mapsym>");
    dec.close_element_skipping(mapsym).unwrap();
    dec.close_element_skipping(list).unwrap();
    dec.close_element_skipping(scope).unwrap();
}
