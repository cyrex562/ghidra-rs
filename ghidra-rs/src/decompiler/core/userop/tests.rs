//! Tests of the user-op descriptions and the manager (no program needed; the decoding of the
//! specification elements and the segment/jump-assist/injected ops from real specifications are
//! tested with the architecture, in `arch/inject_tests.rs`).

use crate::decompiler::core::address::Address;
use crate::decompiler::core::database::{Database, Scope};
use crate::decompiler::core::space::{space_flags as sfl, AddrSpace, SpaceId};
use crate::decompiler::core::space_manager::AddrSpaceManager;
use crate::decompiler::core::types::{CoreTypeSet, Metatype, TypeEnvironment, TypeFactory, TypeId};

use super::*;

const RAM: SpaceId = SpaceId(2);

fn spaces() -> AddrSpaceManager {
    let mut m = AddrSpaceManager::new();
    m.insert_space(AddrSpace::constant()).unwrap();
    m.insert_space(AddrSpace::other()).unwrap();
    m.insert_space(AddrSpace::processor("ram", false, 8, 1, RAM, sfl::HAS_PHYSICAL, 1, 1)).unwrap();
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

fn site(num_input: usize, out: Option<(u32, TypeId)>, in1: Option<u64>, in2_size: Option<u32>, special: bool) -> UserOpSite {
    UserOpSite {
        op_addr: Address::new(RAM, 0x1000),
        num_input,
        output: out.map(|(size, ty)| SiteOutput { size, ty }),
        input1_addr: in1.map(|o| Address::new(RAM, o)),
        input2_size: in2_size,
        special_propagation: special,
    }
}

#[test]
fn builtin_ids_and_op_types_are_the_c_plus_plus_values() {
    assert_eq!(
        [BUILTIN_STRINGDATA, BUILTIN_VOLATILE_READ, BUILTIN_VOLATILE_WRITE, BUILTIN_MEMCPY, BUILTIN_STRNCPY, BUILTIN_WCSNCPY],
        [0x1000_0000, 0x1000_0001, 0x1000_0002, 0x1000_0003, 0x1000_0004, 0x1000_0005]
    );
    assert_eq!(UserOpType::Unspecialized as u32, 1);
    assert_eq!(UserOpType::Datatype as u32, 8);
    assert_eq!(UserPcodeOp::unspecialized("x", 3).op_type(), UserOpType::Unspecialized);
    assert_eq!(UserPcodeOp::injected("x", 3, 9).op_type(), UserOpType::Injected);
    assert_eq!(UserPcodeOp::volatile_read("r", true).op_type(), UserOpType::VolatileRead);
    assert_eq!(UserPcodeOp::volatile_write("w", true).op_type(), UserOpType::VolatileWrite);
    assert_eq!(UserPcodeOp::internal_string().op_type(), UserOpType::StringData);
    assert_eq!(UserPcodeOp::datatype("d", 4, None, &[]).op_type(), UserOpType::Datatype);
}

#[test]
fn display_flags_follow_the_class_and_the_functional_format() {
    assert_eq!(UserPcodeOp::unspecialized("x", 0).display(), 0);
    assert_eq!(UserPcodeOp::volatile_read("r", true).display(), 0);
    assert_eq!(UserPcodeOp::volatile_read("r", false).display(), userop_flags::NO_OPERATOR);
    assert_eq!(UserPcodeOp::volatile_write("w", true).display(), 0);
    assert_eq!(UserPcodeOp::volatile_write("w", false).display(), userop_flags::ANNOTATION_ASSIGNMENT);
    let s = UserPcodeOp::internal_string();
    assert_eq!((s.name(), s.index(), s.display()), ("stringdata", BUILTIN_STRINGDATA as i32, userop_flags::DISPLAY_STRING));
    assert_eq!(UserPcodeOp::injected("i", 5, 11).inject_id(), Some(11));
    assert_eq!(UserPcodeOp::unspecialized("i", 5).inject_id(), None);
}

#[test]
fn a_volatile_op_names_itself_by_the_size_it_accesses() {
    let int4 = types().get_base(4, Metatype::Int).unwrap();
    let read = UserPcodeOp::volatile_read("read_volatile", false);
    assert_eq!(read.operator_name(&site(2, Some((4, int4)), Some(0x400), None, true)), "read_volatile_4");
    assert_eq!(read.operator_name(&site(2, Some((3, int4)), Some(0x400), None, true)), "read_volatile_3");
    assert_eq!(read.operator_name(&site(2, None, Some(0x400), None, true)), "read_volatile");
    let write = UserPcodeOp::volatile_write("write_volatile", false);
    assert_eq!(write.operator_name(&site(3, None, Some(0x400), Some(2), true)), "write_volatile_2");
    assert_eq!(write.operator_name(&site(2, None, Some(0x400), None, true)), "write_volatile");
    assert_eq!(UserPcodeOp::unspecialized("plain", 1).operator_name(&site(1, None, None, None, false)), "plain");
}

#[test]
fn annotation_sizes_come_from_the_value_accessed() {
    let int4 = types().get_base(4, Metatype::Int).unwrap();
    let read = UserPcodeOp::volatile_read("r", false);
    assert_eq!(read.extract_annotation_size(&site(2, Some((8, int4)), Some(0x400), None, true)).unwrap(), 8);
    assert_eq!(read.extract_annotation_size(&site(2, None, Some(0x400), None, true)).unwrap(), 1);
    let write = UserPcodeOp::volatile_write("w", false);
    assert_eq!(write.extract_annotation_size(&site(3, None, Some(0x400), Some(2), true)).unwrap(), 2);
    assert!(write.extract_annotation_size(&site(2, None, Some(0x400), None, true)).is_err());
    let err = UserPcodeOp::unspecialized("other", 1).extract_annotation_size(&site(1, None, None, None, false)).unwrap_err();
    assert!(err.to_string().contains("Unexpected annotation input for CALLOTHER other"), "{err}");
}

#[test]
fn volatile_accesses_take_their_type_from_the_symbol_at_the_address() {
    let mut types = types();
    let spaces = spaces();
    let int4 = types.get_base(4, Metatype::Int).unwrap();
    let int2 = types.get_base(2, Metatype::Int).unwrap();
    let mut db = Database::new(false);
    let glb = db.attach_scope(Scope::new_internal(0, ""), None).unwrap();
    db.add_range(glb, RAM, 0, u64::MAX);
    db.add_symbol_at(glb, "device_reg", int4, &Address::new(RAM, 0x400), &Address::invalid(), &spaces, &types).unwrap();

    let read = UserPcodeOp::volatile_read("read_volatile", false);
    let write = UserPcodeOp::volatile_write("write_volatile", false);
    let mut env = UserOpEnv { db: &db, types: &mut types };

    // the symbol's own type, when the access is the whole symbol
    let hit = site(2, Some((4, int2)), Some(0x400), None, true);
    assert_eq!(read.output_local(&hit, &mut env).unwrap(), Some(int4));
    let hit = site(3, None, Some(0x400), Some(4), true);
    assert_eq!(write.input_local(&hit, 2, &mut env).unwrap(), Some(int4));
    // only the value slot of a write is typed, and only with special propagation
    assert_eq!(write.input_local(&hit, 1, &mut env).unwrap(), None);
    let plain = site(3, None, Some(0x400), Some(4), false);
    assert_eq!(write.input_local(&plain, 2, &mut env).unwrap(), None);
    let plain = site(2, Some((4, int2)), Some(0x400), None, false);
    assert_eq!(read.output_local(&plain, &mut env).unwrap(), None);
    // no entry maps to the address: the data-type stays unspecified
    let elsewhere = site(2, Some((4, int2)), Some(0x900), None, true);
    assert_eq!(read.output_local(&elsewhere, &mut env).unwrap(), None);
    // the other classes have no say about inputs, and no output type of their own
    let other = UserPcodeOp::unspecialized("x", 1);
    assert_eq!(other.output_local(&hit, &mut env).unwrap(), None);
    assert_eq!(other.input_local(&hit, 2, &mut env).unwrap(), None);
}

#[test]
fn a_datatype_op_types_its_output_and_the_first_four_inputs_after_the_id() {
    let mut types = types();
    let (i1, i2, i4, i8) = (
        types.get_base(1, Metatype::Int).unwrap(),
        types.get_base(2, Metatype::Int).unwrap(),
        types.get_base(4, Metatype::Int).unwrap(),
        types.get_base(8, Metatype::Int).unwrap(),
    );
    let db = Database::new(false);
    let op = UserPcodeOp::datatype("typed", 7, Some(i8), &[i1, i2, i4, i8, i1]);
    let mut env = UserOpEnv { db: &db, types: &mut types };
    let s = site(6, Some((8, i8)), None, None, false);
    assert_eq!(op.output_local(&s, &mut env).unwrap(), Some(i8));
    assert_eq!(op.input_local(&s, 0, &mut env).unwrap(), None); // slot 0 is the user-op id
    assert_eq!(op.input_local(&s, 1, &mut env).unwrap(), Some(i1));
    assert_eq!(op.input_local(&s, 4, &mut env).unwrap(), Some(i8));
    assert_eq!(op.input_local(&s, 5, &mut env).unwrap(), None); // the fifth type was never kept
    assert_eq!(op.input_local(&s, 6, &mut env).unwrap(), None);
    let untyped = UserPcodeOp::datatype("untyped", 8, None, &[]);
    assert_eq!(untyped.output_local(&s, &mut env).unwrap(), None);
}

#[test]
fn the_internal_string_op_keeps_the_type_of_its_output() {
    let mut types = types();
    let i4 = types.get_base(4, Metatype::Int).unwrap();
    let db = Database::new(false);
    let op = UserPcodeOp::internal_string();
    let mut env = UserOpEnv { db: &db, types: &mut types };
    assert_eq!(op.output_local(&site(1, Some((4, i4)), None, None, false), &mut env).unwrap(), Some(i4));
    assert_eq!(op.output_local(&site(1, None, None, None, false), &mut env).unwrap(), None);
}

#[test]
fn registering_ops_checks_names_and_indices() {
    let mut m = UserOpManage::new();
    m.register_op(UserPcodeOp::unspecialized("a", 0), None).unwrap();
    m.register_op(UserPcodeOp::unspecialized("b", 2), None).unwrap();
    assert_eq!(m.op(0).unwrap().name(), "a");
    assert!(m.op(1).is_none()); // a gap
    assert_eq!(m.op(2).unwrap().name(), "b");
    assert_eq!(m.op_by_name("b").unwrap().index(), 2);
    assert!(m.op_by_name("c").is_none());
    assert!(m.op(3).is_none());

    // a name seen again under another index
    let err = m.register_op(UserPcodeOp::unspecialized("a", 1), None).unwrap_err();
    assert!(err.to_string().contains("Conflicting indices for userop name a"), "{err}");
    // an index taken by another name
    let err = m.register_op(UserPcodeOp::unspecialized("z", 2), None).unwrap_err();
    assert!(err.to_string().contains("User op z has same index as b"), "{err}");
    let err = m.register_op(UserPcodeOp::unspecialized("neg", -1), None).unwrap_err();
    assert!(err.to_string().contains("UserOp not assigned an index"), "{err}");

    // the same name and index customizes (replaces) the description
    m.register_op(UserPcodeOp::injected("b", 2, 6), None).unwrap();
    assert_eq!(m.op(2).unwrap().inject_id(), Some(6));
    assert_eq!(m.op_by_name("b").unwrap().inject_id(), Some(6));

    // one segment op per space
    m.register_op(UserPcodeOp::unspecialized("c", 3), None).unwrap();
    let seg = |name: &str| {
        UserPcodeOp::new(
            name,
            3,
            UserOpKind::Segment(SegmentOp { space: RAM, inject_id: 0, baseinsize: 2, innerinsize: 2, supports_far_pointer: true, constresolve: None }),
        )
    };
    m.register_op(seg("c"), Some(RAM.index())).unwrap();
    assert_eq!(m.num_segment_ops(), RAM.index() + 1);
    assert!(m.segment_op(RAM.index()).is_some());
    assert!(m.segment_op(0).is_none() && m.segment_op(40).is_none());
    let err = m.register_op(seg("c"), Some(RAM.index())).unwrap_err();
    assert!(err.to_string().contains("Multiple segmentops defined for same space"), "{err}");
}

#[test]
fn built_in_ops_are_created_once_on_demand() {
    let mut m = UserOpManage::new();
    let mut types = types();
    assert!(m.op(BUILTIN_VOLATILE_READ).is_none());
    let read = m.register_builtin(BUILTIN_VOLATILE_READ, &mut types, 1).unwrap();
    assert_eq!((read.name(), read.display()), ("read_volatile", userop_flags::NO_OPERATOR));
    m.register_builtin(BUILTIN_VOLATILE_WRITE, &mut types, 1).unwrap();
    assert_eq!(m.op(BUILTIN_VOLATILE_WRITE).unwrap().name(), "write_volatile");
    assert_eq!(m.register_builtin(BUILTIN_STRINGDATA, &mut types, 1).unwrap().name(), "stringdata");

    // a repeated request answers the existing record
    let again = m.register_builtin(BUILTIN_VOLATILE_READ, &mut types, 1).unwrap();
    assert_eq!(again.name(), "read_volatile");

    // data-type built-ins: a pointer result and arguments, and a 4 byte int count
    let int4 = types.get_base(4, Metatype::Int).unwrap();
    for (id, name) in [(BUILTIN_MEMCPY, "builtin_memcpy"), (BUILTIN_STRNCPY, "builtin_strncpy")] {
        let op = m.register_builtin(id, &mut types, 1).unwrap().clone();
        assert_eq!((op.name(), op.index()), (name, id as i32));
        let db = Database::new(false);
        let mut env = UserOpEnv { db: &db, types: &mut types };
        let s = site(4, None, None, None, false);
        let out = op.output_local(&s, &mut env).unwrap().expect("pointer result");
        assert_eq!(op.input_local(&s, 1, &mut env).unwrap(), Some(out));
        assert_eq!(op.input_local(&s, 2, &mut env).unwrap(), Some(out));
        assert_eq!(op.input_local(&s, 3, &mut env).unwrap(), Some(int4));
        assert_eq!(env.types.get(out).size(), 8);
    }

    let err = m.register_builtin(0x1000_0042, &mut types, 1).unwrap_err();
    assert!(err.to_string().contains("Bad built-in userop id"), "{err}");
}

#[test]
fn segment_unification_picks_the_input_slots() {
    let with_base = SegmentOp { space: RAM, inject_id: 0, baseinsize: 2, innerinsize: 4, supports_far_pointer: false, constresolve: None };
    let without = SegmentOp { baseinsize: 0, ..with_base.clone() };
    assert_eq!(with_base.num_variable_terms(), 2);
    assert_eq!(without.num_variable_terms(), 1);
    assert_eq!(with_base.unify_slots(true, 5, 5, 3), Some((Some(1), 2)));
    assert_eq!(without.unify_slots(true, 5, 5, 3), Some((None, 1)));
    // not a CALLOTHER, another user-op, or the wrong number of inputs
    assert_eq!(with_base.unify_slots(false, 5, 5, 3), None);
    assert_eq!(with_base.unify_slots(true, 5, 6, 3), None);
    assert_eq!(with_base.unify_slots(true, 5, 5, 2), None);
    assert_eq!((with_base.base_size(), with_base.inner_size()), (2, 4));
    assert!(with_base.resolve().is_none() && !with_base.has_far_pointer_support());
}
