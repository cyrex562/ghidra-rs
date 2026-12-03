//! Tests of the parts of jump-table recovery that need no function: the value iterators, the
//! index pairs and the `<loadtable>` element. The models and the table are tested on functions
//! built by hand in `funcdata/tests/d24.rs`, and on the data tests in `flow/jump_tests.rs`.

use crate::decompiler::core::address::{Address, SeqNum};
use crate::decompiler::core::emulate::LoadTable;
use crate::decompiler::core::fspec::tests::toy::RAM;
use crate::decompiler::core::ir::{IrGraph, OpId, VarnodeId};
use crate::decompiler::core::range::CircleRange;
use crate::decompiler::core::space::SpaceId;

use super::*;

fn ids() -> (VarnodeId, VarnodeId, OpId, OpId) {
    // distinct ids: made by allocating in the real banks
    use crate::decompiler::core::fspec::tests::funcproto::{toy, World};
    let toy = toy();
    let mut w = World::new(&toy);
    let mut ir = IrGraph::new(SpaceId(2), 0x1000_0000);
    let mgr = w.arch.spaces();
    let ty = w.types.get_base(4, crate::decompiler::core::types::Metatype::Unknown).unwrap();
    let v1 = ir.vbank.create(4, Address::new(SpaceId::CONSTANT, 1), ty, mgr);
    let v2 = ir.vbank.create(4, Address::new(SpaceId::CONSTANT, 2), ty, mgr);
    let o1 = ir.new_op_seq(0, SeqNum::new(Address::new(RAM, 0x10), 1)).unwrap();
    let o2 = ir.new_op_seq(0, SeqNum::new(Address::new(RAM, 0x14), 2)).unwrap();
    let _ = &mut w;
    (v1, v2, o1, o2)
}

fn collect(v: &mut JumpValues) -> Vec<u64> {
    let mut out = Vec::new();
    let mut more = v.initialize_for_reading();
    while more {
        out.push(v.value());
        more = v.next();
    }
    out
}

#[test]
fn a_range_iterates_every_value_once_and_knows_its_size() {
    let mut v = JumpValues::Range(JumpValuesRange::new());
    let (vn, _, op, _) = ids();
    v.set_range(CircleRange::new(0, 5, 4, 1), vn, op);
    assert_eq!(v.size(), 5);
    assert_eq!(collect(&mut v), vec![0, 1, 2, 3, 4]);
    assert!(v.contains(4) && !v.contains(5));
    assert!(v.is_reversible());
    // the iterator can be run again
    assert_eq!(collect(&mut v), vec![0, 1, 2, 3, 4]);
}

#[test]
fn a_range_with_a_stride_steps_by_it() {
    let mut v = JumpValues::Range(JumpValuesRange::new());
    let (vn, _, op, _) = ids();
    v.set_range(CircleRange::new(8, 24, 4, 4), vn, op);
    assert_eq!(v.size(), 4);
    assert_eq!(collect(&mut v), vec![8, 12, 16, 20]);
}

#[test]
fn a_range_that_wraps_iterates_through_the_wrap() {
    let mut v = JumpValues::Range(JumpValuesRange::new());
    let (vn, _, op, _) = ids();
    v.set_range(CircleRange::new(0xfffffffe, 2, 4, 1), vn, op);
    assert_eq!(collect(&mut v), vec![0xfffffffe, 0xffffffff, 0, 1]);
}

#[test]
fn truncating_a_range_keeps_the_start_and_the_step() {
    let mut v = JumpValues::Range(JumpValuesRange::new());
    let (vn, _, op, _) = ids();
    v.set_range(CircleRange::new(4, 36, 4, 4), vn, op);
    assert_eq!(v.size(), 8);
    v.truncate(3);
    assert_eq!(v.size(), 3);
    assert_eq!(collect(&mut v), vec![4, 8, 12]);
    v.truncate(1);
    assert_eq!(collect(&mut v), vec![4]);
}

#[test]
fn an_empty_range_has_nothing_to_read() {
    let mut v = JumpValues::Range(JumpValuesRange::new());
    assert!(!v.initialize_for_reading());
}

#[test]
fn a_default_range_adds_the_extra_value_last_and_it_is_not_reversible() {
    let (vn, extravn, op, extraop) = ids();
    let mut d = JumpValuesRangeDefault::new();
    d.set_extra_value(77);
    d.set_default_vn(extravn);
    d.set_default_op(extraop);
    let mut v = JumpValues::Default(d);
    let (vn, _, op, _) = ids();
    v.set_range(CircleRange::new(0, 3, 4, 1), vn, op);
    assert_eq!(v.size(), 4);
    assert!(v.contains(77) && v.contains(2) && !v.contains(3));

    let mut seen = Vec::new();
    let mut more = v.initialize_for_reading();
    while more {
        let reversible = v.is_reversible();
        seen.push((v.value(), reversible, v.start_varnode(), v.start_op()));
        more = v.next();
    }
    assert_eq!(
        seen,
        vec![
            (0, true, Some(vn), Some(op)),
            (1, true, Some(vn), Some(op)),
            (2, true, Some(vn), Some(op)),
            (77, false, Some(extravn), Some(extraop)),
        ]
    );
    // once the extra value is read, nothing follows it
    assert!(!v.next());
}

#[test]
fn a_default_range_with_no_values_still_reads_the_extra_one() {
    let mut d = JumpValuesRangeDefault::new();
    d.set_extra_value(9);
    let mut v = JumpValues::Default(d);
    assert_eq!(collect(&mut v), vec![9]);
    assert!(!v.is_reversible());
}

#[test]
fn index_pairs_order_by_position_then_index() {
    let mut pairs = vec![IndexPair::new(2, 0), IndexPair::new(0, 5), IndexPair::new(0, 1), IndexPair::new(1, 3)];
    pairs.sort();
    assert_eq!(
        pairs,
        vec![IndexPair::new(0, 1), IndexPair::new(0, 5), IndexPair::new(1, 3), IndexPair::new(2, 0)]
    );
}

#[test]
fn the_label_reserved_for_no_label_is_the_c_plus_plus_constant() {
    assert_eq!(NO_LABEL, 0xBAD1ABE1BAD1ABE1);
}

#[test]
fn a_load_table_round_trips_through_its_element() {
    use crate::decompiler::core::fspec::tests::funcproto::{toy, World};
    use crate::program::model::pcode::packed::{PackedDecode, PackedEncode};
    let toy = toy();
    let mut w = World::new(&toy);
    let lt = LoadTable::with_num(Address::new(RAM, 0x2000), 4, 7);
    let mut enc = PackedEncode::new(Vec::new());
    encode_load_table(&lt, &mut enc, w.arch.spaces()).unwrap();
    let bytes = enc.into_inner();
    let dec = PackedDecode::new(w.arch.spaces().marshal_factory(), bytes);
    let regs = w.arch.program();
    let back = decode_load_table(&dec, w.arch.spaces_mut(), regs).unwrap();
    assert_eq!(back, lt);
}
