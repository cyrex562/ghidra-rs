//! Tests of the containers of heritage and of the per-space bookkeeping. The algorithm itself is
//! tested on functions built by hand in `funcdata/tests/d16.rs`.

use slotmap::SlotMap;

use crate::decompiler::core::address::Address;
use crate::decompiler::core::fspec::tests::funcproto::{toy, World};
use crate::decompiler::core::fspec::tests::toy::{a, REG, STACK};
use crate::decompiler::core::ir::{BlockId, OpId};
use crate::decompiler::core::space::SpaceId;

use super::*;

fn reg_at(off: u64) -> Address {
    a(REG, off)
}

#[test]
fn location_map_keeps_disjoint_ranges_apart_and_finds_them() {
    let toy = toy();
    let w = World::new(&toy);
    let spaces = w.arch.spaces();
    let mut map = LocationMap::default();
    let first = map.add(spaces, reg_at(0x10), 4, 0);
    assert_eq!((first.addr, first.extent, first.intersect), (reg_at(0x10), SizePass { size: 4, pass: 0 }, Intersect::SamePass));
    let second = map.add(spaces, reg_at(0x20), 8, 1);
    assert_eq!(second.extent, SizePass { size: 8, pass: 1 });
    assert_eq!(map.iter().count(), 2);
    assert_eq!(map.find_pass(&reg_at(0x10)), 0);
    assert_eq!(map.find_pass(&reg_at(0x13)), 0);
    assert_eq!(map.find_pass(&reg_at(0x14)), -1, "one past the end of the first range");
    assert_eq!(map.find_pass(&reg_at(0x0f)), -1, "before every range");
    assert_eq!(map.find_pass(&reg_at(0x27)), 1);
    assert_eq!(map.find_pass(&a(STACK, 0x10)), -1, "the same offset in another space");
    assert_eq!(map.find(&reg_at(0x22)), Some(reg_at(0x20)));
    assert_eq!(map.find(&reg_at(0x18)), None);
    map.clear();
    assert!(map.is_empty());
    assert_eq!(map.find_pass(&reg_at(0x10)), -1);
}

#[test]
fn location_map_reports_how_a_new_range_meets_an_old_one() {
    let toy = toy();
    let w = World::new(&toy);
    let spaces = w.arch.spaces();
    let mut map = LocationMap::default();
    map.add(spaces, reg_at(0x10), 8, 0);

    // contained in an older range: the old element is returned untouched
    let inside = map.add(spaces, reg_at(0x12), 2, 1);
    assert_eq!((inside.addr, inside.extent, inside.intersect), (reg_at(0x10), SizePass { size: 8, pass: 0 }, Intersect::Contained));
    // contained in a range from the same pass is not "old"
    let same = map.add(spaces, reg_at(0x14), 2, 0);
    assert_eq!(same.intersect, Intersect::SamePass);

    // extending an old range to the right takes the older pass and says so
    let ext = map.add(spaces, reg_at(0x14), 8, 2);
    assert_eq!((ext.addr, ext.extent, ext.intersect), (reg_at(0x10), SizePass { size: 12, pass: 0 }, Intersect::Partial));
    assert_eq!(map.iter().count(), 1);
}

#[test]
fn location_map_merges_everything_a_new_range_touches() {
    let toy = toy();
    let w = World::new(&toy);
    let spaces = w.arch.spaces();
    let mut map = LocationMap::default();
    map.add(spaces, reg_at(0x10), 4, 0);
    map.add(spaces, reg_at(0x20), 4, 1);
    map.add(spaces, reg_at(0x30), 4, 1);
    // [0x12, 0x22) overlaps the first range (from inside it) and the second (from its start)
    let merged = map.add(spaces, reg_at(0x12), 0x10, 2);
    assert_eq!(merged.addr, reg_at(0x10));
    assert_eq!(merged.extent, SizePass { size: 0x14, pass: 0 }, "[0x10, 0x24) with the oldest pass");
    assert_eq!(merged.intersect, Intersect::Partial);
    assert_eq!(map.iter().count(), 2, "the range at 0x30 is untouched");
    // a range between two others joins neither
    let between = map.add(spaces, reg_at(0x28), 2, 3);
    assert_eq!((between.addr, between.intersect), (reg_at(0x28), Intersect::SamePass));
    assert_eq!(map.iter().count(), 3);
}

#[test]
fn location_map_does_not_merge_a_range_that_meets_only_the_first_element_from_the_left() {
    // `lower_bound` then `--iter`: with no key below the new address the first element is stepped
    // over when the address does not start inside it. The C++ has the same hole.
    let toy = toy();
    let w = World::new(&toy);
    let spaces = w.arch.spaces();
    let mut map = LocationMap::default();
    map.add(spaces, reg_at(0x10), 4, 0);
    let left = map.add(spaces, reg_at(0x0e), 4, 1);
    assert_eq!((left.addr, left.extent), (reg_at(0x0e), SizePass { size: 4, pass: 1 }));
    assert_eq!(map.iter().count(), 2);
    // with a key below, the same overlap is merged
    let mut map = LocationMap::default();
    map.add(spaces, reg_at(0x00), 2, 0);
    map.add(spaces, reg_at(0x10), 4, 0);
    let left = map.add(spaces, reg_at(0x0e), 4, 1);
    assert_eq!((left.addr, left.extent), (reg_at(0x0e), SizePass { size: 6, pass: 0 }));
    assert_eq!(map.iter().count(), 2);
}

#[test]
fn location_map_erase_and_get() {
    let toy = toy();
    let w = World::new(&toy);
    let mut map = LocationMap::default();
    map.add(w.arch.spaces(), reg_at(0x10), 4, 3);
    assert_eq!(map.get(&reg_at(0x10)), Some(SizePass { size: 4, pass: 3 }));
    assert_eq!(map.erase(&reg_at(0x10)), Some(SizePass { size: 4, pass: 3 }));
    assert_eq!(map.get(&reg_at(0x10)), None);
}

#[test]
fn task_list_extends_the_last_range_and_adds_properties() {
    let toy = toy();
    let w = World::new(&toy);
    let spaces = w.arch.spaces();
    let mut list = TaskList::default();
    list.add(spaces, reg_at(0x10), 4, mem_range_flags::NEW_ADDRESSES);
    list.add(spaces, reg_at(0x12), 6, mem_range_flags::OLD_ADDRESSES); // overlaps, extends to 0x18
    list.add(spaces, reg_at(0x18), 4, mem_range_flags::NEW_ADDRESSES); // adjacent, not overlapping
    assert_eq!(list.len(), 2);
    let r0 = list.get(0);
    assert_eq!((r0.addr, r0.size), (reg_at(0x10), 8));
    assert!(r0.new_addresses() && r0.old_addresses());
    let r1 = list.get(1);
    assert_eq!((r1.addr, r1.size), (reg_at(0x18), 4));
    assert!(r1.new_addresses() && !r1.old_addresses());
    // a range inside the last one does not shrink it
    list.add(spaces, reg_at(0x18), 1, 0);
    assert_eq!(list.get(1).size, 4);

    let mut r = list.get(0);
    r.clear_property(mem_range_flags::NEW_ADDRESSES);
    assert!(!r.new_addresses() && r.old_addresses());
    list.set(0, r);
    assert!(!list.get(0).new_addresses());
}

#[test]
fn task_list_inserts_and_erases_by_position() {
    let toy = toy();
    let w = World::new(&toy);
    let mut list = TaskList::default();
    list.add(w.arch.spaces(), reg_at(0x10), 8, 1);
    let removed = list.erase(0);
    assert_eq!(removed.size, 8);
    assert!(list.is_empty());
    assert_eq!(list.insert(0, reg_at(0x10), 4, 1), 0);
    assert_eq!(list.insert(1, reg_at(0x14), 4, 1), 1);
    assert_eq!(list.insert(1, reg_at(0x30), 2, 2), 1);
    let order: Vec<Address> = list.iter().map(|r| r.addr).collect();
    assert_eq!(order, [reg_at(0x10), reg_at(0x30), reg_at(0x14)]);
    list.clear();
    assert_eq!(list.len(), 0);
}

#[test]
fn priority_queue_extracts_the_deepest_block_first_and_last_in_first_out() {
    let mut ids: SlotMap<BlockId, ()> = SlotMap::with_key();
    let (b0, b1, b2, b3) = (ids.insert(()), ids.insert(()), ids.insert(()), ids.insert(()));
    let mut pq = PriorityQueue::default();
    assert!(!pq.is_empty(), "a queue that was never reset is not 'empty' (curdepth -2)");
    assert_eq!(pq.extract(), None);
    pq.reset(4);
    assert!(pq.is_empty());
    pq.insert(b0, 1);
    pq.insert(b1, 3);
    pq.insert(b2, 3);
    pq.insert(b3, 2);
    assert!(!pq.is_empty());
    assert_eq!(pq.extract(), Some(b2));
    assert_eq!(pq.extract(), Some(b1));
    assert_eq!(pq.extract(), Some(b3));
    assert_eq!(pq.extract(), Some(b0));
    assert!(pq.is_empty());
    assert_eq!(pq.extract(), None);
    // inserting at a lower depth than the last extraction works again
    pq.insert(b1, 0);
    assert_eq!(pq.extract(), Some(b1));
    // a reset to the same depth of an empty queue keeps the stacks
    pq.reset(4);
    assert!(pq.is_empty());
}

#[test]
fn load_guard_covers_the_addresses_between_its_bounds() {
    let mut ops: SlotMap<OpId, ()> = SlotMap::with_key();
    let op = ops.insert(());
    let mut g = LoadGuard::new(op, STACK, 0xffff, 0x20);
    assert_eq!((g.minimum(), g.maximum(), g.step(), g.analysis_state()), (0, 0xffff, 0, 0), "a new guard guards everything");
    assert!(g.is_guarded(&a(STACK, 0)) && g.is_guarded(&a(STACK, 0xffff)));
    assert!(!g.is_guarded(&a(REG, 0x10)), "another space");
    g.minimum_offset = 0x10;
    g.maximum_offset = 0x20;
    assert!(g.is_guarded(&a(STACK, 0x10)) && g.is_guarded(&a(STACK, 0x20)));
    assert!(!g.is_guarded(&a(STACK, 0x0f)) && !g.is_guarded(&a(STACK, 0x21)));
    assert!(!g.is_range_locked());
    g.analysis_state = 2;
    assert!(g.is_range_locked());
    assert_eq!((g.op(), g.space()), (op, STACK));
}

#[test]
fn heritage_info_records_the_delays_of_each_space() {
    let toy = toy();
    let w = World::new(&toy);
    let spaces = w.arch.spaces();
    let mut h = Heritage::new();
    assert_eq!(h.dead_code_delay(REG), 0, "nothing known before the info list is built");
    assert!(!h.dead_removal_allowed(REG));
    h.build_info_list(spaces);
    let constant = h.info(SpaceId::CONSTANT).unwrap();
    assert!(!constant.is_heritaged(), "constants are never heritaged");
    let reg = h.info(REG).unwrap();
    assert!(reg.is_heritaged());
    assert_eq!((reg.delay(), reg.dead_code_delay()), (0, 0));
    assert!(!reg.has_call_placeholders);
    let stack = h.info(STACK).unwrap();
    assert!(stack.is_heritaged());
    assert_eq!((stack.delay(), stack.dead_code_delay()), (1, 1), "the stack is heritaged one pass after the registers");
    assert!(stack.has_call_placeholders, "the stack keeps placeholder LOADs on calls until it is heritaged");
    // building the list twice is harmless
    h.build_info_list(spaces);
    assert_eq!(h.infolist.len(), spaces.num_spaces());
}

#[test]
fn dead_code_delay_bookkeeping() {
    let toy = toy();
    let w = World::new(&toy);
    let mut h = Heritage::new();
    h.build_info_list(w.arch.spaces());
    assert_eq!(h.pass(), 0);
    assert!(!h.dead_removal_allowed(REG), "pass 0 is not after delay 0");
    h.pass = 1;
    assert!(h.dead_removal_allowed(REG));
    assert!(!h.dead_removal_allowed(STACK), "the stack's delay is 1");
    assert_eq!(h.info(REG).unwrap().deadremoved, 0);
    assert!(h.dead_removal_allowed_seen(REG));
    assert_eq!(h.info(REG).unwrap().deadremoved, 1, "allowed removal records that it will happen");
    assert!(!h.dead_removal_allowed_seen(STACK));
    assert_eq!(h.info(STACK).unwrap().deadremoved, 0);
    h.seen_dead_code(STACK);
    assert_eq!(h.info(STACK).unwrap().deadremoved, 1);

    h.set_dead_code_delay(STACK, 3).unwrap();
    assert_eq!(h.dead_code_delay(STACK), 3);
    assert_eq!(h.set_dead_code_delay(STACK, 0).unwrap_err().to_string(), "Illegal deadcode delay setting");
    assert_eq!(h.num_heritage_passes(STACK).unwrap(), 0, "pass 1 minus the delay 1");
    assert!(h.num_heritage_passes(SpaceId::CONSTANT).is_err());
    h.pass = 0;
    assert_eq!(h.num_heritage_passes(STACK).unwrap(), -1, "one pass to wait");

    // `clear` resets everything but keeps the (overridable) delays
    h.pass = 5;
    h.clear();
    assert_eq!(h.pass(), 0);
    assert_eq!(h.maxdepth, -1);
    assert_eq!(h.info(STACK).unwrap().deadremoved, 0);
    assert!(h.info(STACK).unwrap().has_call_placeholders);
    assert_eq!(h.dead_code_delay(STACK), 3);
}
