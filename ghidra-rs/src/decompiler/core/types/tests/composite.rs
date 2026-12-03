//! Tests of the composite data-types (structures, unions, the partial data-types, relative
//! pointers), `getExactPiece`, the pointer helpers and the cast strategy.
//!
//! The structure assertions of `unittests/testtypes.cc` `type_ordering` are `type_ordering_structs`;
//! the remaining cases are tests of the new behaviour: layout and `setFields` validation, component
//! lookup through nested structures, arrays and unions, partial data-types, relative pointers, and
//! marshalling of every new kind.

use crate::decompiler::core::address::BitRange;
use crate::program::model::pcode::ids::{
    ATTRIB_ID, ATTRIB_METATYPE, ATTRIB_NAME, ATTRIB_OFFSET, ELEM_FIELD, ELEM_TYPE, ELEM_VAL,
};

use super::super::cast::{CastLanguage, CastStrategy, IntPromotionCode};
use super::super::composite::BitFieldTriple;
use super::super::datatype::{Nearest, PartialUnionData, TypeBitField, TypeField};
use super::*;

// ---------------------------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------------------------

/// Build and complete a structure whose fields are laid out by `assignRawFields`.
fn struct_of(f: &mut TypeFactory, name: &str, list: &[(&str, TypeId)]) -> TypeId {
    let id = f.get_type_struct(name).unwrap();
    let mut fd: Vec<TypeField> = list.iter().map(|&(n, t)| TypeField::new(-1, -1, n, t)).collect();
    f.assign_raw_struct_fields(id, &mut fd, &mut Vec::new()).unwrap();
    id
}

/// Build and complete a union whose fields are laid out by `assignRawFields`.
fn union_of(f: &mut TypeFactory, name: &str, list: &[(&str, TypeId)]) -> TypeId {
    let id = f.get_type_union(name).unwrap();
    let mut fd: Vec<TypeField> =
        list.iter().enumerate().map(|(i, &(n, t))| TypeField::new(i as i32, -1, n, t)).collect();
    f.assign_raw_union_fields(id, &mut fd).unwrap();
    id
}

/// `struct inner { int4 x; int2 y; }`: size 8 with a 2 byte hole at the end.
fn inner_struct(f: &mut TypeFactory) -> TypeId {
    let (int4, int2) = (ty(f, "int4"), ty(f, "int2"));
    struct_of(f, "inner", &[("x", int4), ("y", int2)])
}

/// `struct outer { int8 head; inner in; int4 arr[4]; }`: size 32, `in` at 8, `arr` at 16.
fn outer_struct(f: &mut TypeFactory) -> (TypeId, TypeId, TypeId) {
    let inner = inner_struct(f);
    let (int8, int4) = (ty(f, "int8"), ty(f, "int4"));
    let arr = f.get_type_array(4, int4).unwrap();
    let outer = struct_of(f, "outer", &[("head", int8), ("in", inner), ("arr", arr)]);
    (outer, inner, arr)
}

fn encode_one(f: &TypeFactory, id: TypeId) -> Vec<u8> {
    let m = arch64();
    encode_with(|e| f.encode_type(id, e, &EncodeContext { spaces: &m, protos: &NoPrototypes }).unwrap())
}

fn try_decode(g: &mut TypeFactory, bytes: Vec<u8>) -> CoreResult<TypeId> {
    let mut m2 = arch64();
    let dec = PackedDecode::new(m2.marshal_factory(), bytes);
    g.decode_type(
        &dec,
        &mut DecodeContext { spaces: &mut m2, regs: &NoRegisters, protos: &mut NoPrototypes },
    )
}

fn decode_one(g: &mut TypeFactory, bytes: Vec<u8>) -> TypeId {
    try_decode(g, bytes).unwrap()
}

/// A full description of a composite data-type, with component ids replaced by printed names.
fn describe_composite(f: &TypeFactory, id: TypeId) -> String {
    let m = arch64();
    let dt = f.get(id);
    let detail = match dt.kind() {
        DatatypeKind::Struct(s) => format!(
            "fields={:?} bitfields={:?}",
            s.fields
                .iter()
                .map(|x| (x.name.clone(), x.offset, x.ident, f.raw_string(x.ty, &m)))
                .collect::<Vec<_>>(),
            s.bitfields
                .iter()
                .map(|b| (b.name.clone(), b.bits, b.ident, f.raw_string(b.ty, &m)))
                .collect::<Vec<_>>()
        ),
        DatatypeKind::Union(u) => format!(
            "fields={:?}",
            u.fields
                .iter()
                .map(|x| (x.name.clone(), x.offset, x.ident, f.raw_string(x.ty, &m)))
                .collect::<Vec<_>>()
        ),
        DatatypeKind::PointerRel(r) => format!(
            "ptrto={} parent={} off={} stripped={:?}",
            f.raw_string(r.ptr.ptrto, &m),
            f.raw_string(r.parent, &m),
            r.offset,
            r.stripped.map(|s| f.raw_string(s, &m))
        ),
        _ => String::new(),
    };
    format!(
        "{} id={:x} size={} meta={:?}/{:?} flags={:x} align={}/{} {}",
        f.raw_string(id, &m),
        dt.id(),
        dt.size(),
        dt.metatype(),
        dt.submeta(),
        dt.flags(),
        dt.alignment(),
        dt.align_size(),
        detail
    )
}

// ---------------------------------------------------------------------------------------------
// testtypes.cc: type_ordering
// ---------------------------------------------------------------------------------------------

#[test]
fn type_ordering_structs() {
    let mut f = factory();
    let int4 = ty(&f, "int4");
    let struct1 = struct_of(&mut f, "struct1", &[("a", int4), ("b", int4)]);
    let struct2 = struct_of(&mut f, "struct2", &[("a", int4), ("b", int4)]);
    assert_ne!(struct1, struct2);
    assert_eq!(f.compare_dependency(struct1, struct2), 0);
    assert_eq!(compare_dependency(f.get(struct1), f.get(struct2)), 0);
    // the propagation order cannot tell them apart either
    assert_eq!(f.compare(struct1, struct2, 10), 0);
    // both were found by name, and look up their own definition
    assert_eq!(f.find_by_name("struct1"), Some(struct1));
    assert_eq!(f.find_by_name("struct2"), Some(struct2));
    // a different field count or field name does separate them
    let struct3 = struct_of(&mut f, "struct3", &[("a", int4)]);
    assert!(f.compare_dependency(struct1, struct3) > 0 || f.compare_dependency(struct1, struct3) < 0);
    let struct4 = struct_of(&mut f, "struct4", &[("a", int4), ("c", int4)]);
    assert!(f.compare_dependency(struct1, struct4) < 0); // "b" < "c"
    assert!(f.compare(struct1, struct4, 10) < 0);
    assert!(f.compare(struct4, struct1, 10) > 0);
    // a structure sorts before an array, which sorts before a pointer into it
    let arr = f.get_type_array(2, int4).unwrap();
    assert!(f.compare(struct1, arr, 10) < 0);
}

#[test]
fn struct_compare_descends_into_field_types() {
    let mut f = factory();
    let (int4, uint4) = (ty(&f, "int4"), ty(&f, "uint4"));
    // the first-level comparison sees only the metatype of each field; Int != Uint is that
    let p_int = f.get_type_pointer(8, int4, 1).unwrap();
    let p_uint = f.get_type_pointer(8, uint4, 1).unwrap();
    let s1 = struct_of(&mut f, "sp1", &[("p", p_int)]);
    let s2 = struct_of(&mut f, "sp2", &[("p", p_uint)]);
    // equal at the surface (both pointers), so the field types decide
    assert!(f.compare(s2, s1, 10) < 0, "pointer to uint4 comes before pointer to int4");
    // but not once the levels run out: the (hashed) ids decide
    let by_id = f.get(s1).id().cmp(&f.get(s2).id());
    assert_eq!(f.compare(s1, s2, 0).signum(), by_id as i32);
    // the structural order sees component identities
    assert_ne!(f.compare_dependency(s1, s2), 0);
}

// ---------------------------------------------------------------------------------------------
// layout and setFields
// ---------------------------------------------------------------------------------------------

#[test]
fn struct_layout_assigns_offsets_and_alignment() {
    let mut f = factory();
    let (int1, int2, int4, int8) = (ty(&f, "int1"), ty(&f, "int2"), ty(&f, "int4"), ty(&f, "int8"));
    let s = struct_of(&mut f, "mixed", &[("a", int1), ("b", int4), ("c", int2), ("d", int8)]);
    let dt = f.get(s);
    assert_eq!((dt.size(), dt.alignment(), dt.align_size()), (24, 8, 24));
    assert!(!dt.is_incomplete());
    let offs: Vec<(i32, i32)> = dt.as_struct().unwrap().fields.iter().map(|x| (x.offset, x.ident)).collect();
    assert_eq!(offs, vec![(0, 0), (4, 4), (8, 8), (16, 16)]);
    assert_eq!(dt.submeta(), SubMetatype::Struct);
    assert_eq!(dt.metatype(), Metatype::Struct);
    // padding at the end rounds the size up to the alignment
    let t = struct_of(&mut f, "tail", &[("a", int8), ("b", int1)]);
    assert_eq!((f.get(t).size(), f.get(t).alignment()), (16, 8));
    // asking for a structure by the name of a completed one is an attempt to redefine it
    let err = f.get_type_struct("tail").unwrap_err();
    assert_eq!(err.to_string(), "Trying to alter definition of type: tail");
    assert_eq!(f.find_by_name("tail"), Some(t));
}

#[test]
fn struct_with_preassigned_offsets_keeps_them() {
    let mut f = factory();
    let int4 = ty(&f, "int4");
    let id = f.get_type_struct("fixed").unwrap();
    let mut fd = vec![
        TypeField::new(0, 0, "a", int4),
        TypeField::new(-1, -1, "b", int4),
        TypeField::new(40, 40, "far", int4),
    ];
    // `b` is placed after the first field's end (offset accumulates only over unassigned fields)
    f.assign_raw_struct_fields(id, &mut fd, &mut Vec::new()).unwrap();
    assert_eq!(fd[0].offset, 0);
    assert_eq!(fd[1].offset, 0);
    assert_eq!(fd[2].offset, 40);
    // size is calculated from the running offset, not from the pre-assigned field
    assert_eq!(f.get(id).size(), 4);
}

#[test]
fn set_fields_validation_errors() {
    let mut f = factory();
    let (int4, void) = (ty(&f, "int4"), ty(&f, "void"));
    let s = struct_of(&mut f, "done", &[("a", int4), ("b", int4)]);
    // fields can only be set once
    let err = f.set_fields_struct(vec![], vec![], s, 8, 4, 0).unwrap_err();
    assert_eq!(err.to_string(), "Can only set fields on an incomplete structure");
    // not a structure
    let err = f.set_fields_struct(vec![], vec![], int4, 8, 4, 0).unwrap_err();
    assert_eq!(err.to_string(), "Not a structure data-type");
    let err = f.set_fields_union(vec![], int4, 8, 4, 0).unwrap_err();
    assert_eq!(err.to_string(), "Not a union data-type");
    // void fields
    let v = f.get_type_struct("hasvoid").unwrap();
    let err = f
        .assign_raw_struct_fields(v, &mut vec![TypeField::new(-1, -1, "x", void)], &mut Vec::new())
        .unwrap_err();
    assert_eq!(err.to_string(), "Illegal field void in structure: hasvoid");
    assert!(f.get(v).is_incomplete(), "a failed assignment leaves the structure incomplete");
    // bad alignment
    let err = f.set_fields_struct(vec![], vec![], v, 4, 0, 0).unwrap_err();
    assert_eq!(err.to_string(), "Bad structure alignment");
    // unions
    let u = f.get_type_union("u").unwrap();
    let err = f
        .assign_raw_union_fields(u, &mut vec![TypeField::new(-1, -1, "x", void)])
        .unwrap_err();
    assert_eq!(err.to_string(), "Bad field data-type for union: u");
    let err = f
        .assign_raw_union_fields(u, &mut vec![TypeField::new(-1, -1, "", int4)])
        .unwrap_err();
    assert_eq!(err.to_string(), "Bad field name for union: u");
    assert!(f.get(u).is_incomplete());
    let u2 = union_of(&mut f, "u2", &[("a", int4)]);
    let err = f.set_fields_union(vec![], u2, 4, 4, 0).unwrap_err();
    assert_eq!(err.to_string(), "Can only set fields on an incomplete union");
}

#[test]
fn only_selected_flags_are_transferred_by_set_fields() {
    let mut f = factory();
    let int4 = ty(&f, "int4");
    let s = f.get_type_struct("flags").unwrap();
    let fd = vec![TypeField::new(0, 0, "a", int4), TypeField::new(4, 4, "b", int4)];
    let flags = fl::OPAQUE_STRING | fl::VARIABLE_LENGTH | fl::HAS_BITFIELDS | fl::CORETYPE | fl::ENUMTYPE;
    f.set_fields_struct(fd, vec![], s, 8, 4, flags).unwrap();
    let got = f.get(s).flags();
    assert_eq!(got & (fl::OPAQUE_STRING | fl::VARIABLE_LENGTH | fl::HAS_BITFIELDS), fl::OPAQUE_STRING | fl::VARIABLE_LENGTH | fl::HAS_BITFIELDS);
    assert_eq!(got & (fl::CORETYPE | fl::ENUMTYPE), 0);
    // a union takes only variable_length
    let u = f.get_type_union("uf").unwrap();
    f.set_fields_union(vec![TypeField::new(0, 0, "a", int4)], u, 4, 4, flags).unwrap();
    let got = f.get(u).flags();
    assert_eq!(got & (fl::OPAQUE_STRING | fl::VARIABLE_LENGTH | fl::HAS_BITFIELDS), fl::VARIABLE_LENGTH);
    // a union starts out needing resolution; a struct only if one field fills it
    assert!(f.get(u).needs_resolution());
    assert!(!f.get(s).needs_resolution());
}

#[test]
fn single_field_struct_needs_resolution() {
    let mut f = factory();
    let int4 = ty(&f, "int4");
    let one = struct_of(&mut f, "one", &[("x", int4)]);
    assert!(f.get(one).needs_resolution());
    let two = struct_of(&mut f, "two", &[("x", int4), ("y", int4)]);
    assert!(!f.get(two).needs_resolution());
    // an array of one element is the analogous case
    let a1 = f.get_type_array(1, int4).unwrap();
    assert!(f.get(a1).needs_resolution());
    // a single-component struct is "primitive whole", a two-field one is not
    assert!(f.is_primitive_whole(one));
    assert!(!f.is_primitive_whole(two));
}

#[test]
fn setting_fields_recalculates_pointer_submeta() {
    let mut f = factory();
    let int4 = ty(&f, "int4");
    let t = f.get_type_struct("later").unwrap();
    // pointers to a structure that is not (yet) known to need resolution are `ptrstruct`
    let p = f.get_type_pointer(8, t, 1).unwrap();
    assert_eq!(f.get(p).submeta(), SubMetatype::PtrStruct);
    // defining the single field makes the structure need resolution, which makes pointers to it
    // generic pointers; the pointer was reinserted in the tree under its new sub-metatype
    f.assign_raw_struct_fields(t, &mut vec![TypeField::new(-1, -1, "x", int4)], &mut Vec::new())
        .unwrap();
    assert!(f.get(t).needs_resolution());
    assert_eq!(f.get(p).submeta(), SubMetatype::Ptr);
    assert_eq!(f.get_type_pointer(8, t, 1).unwrap(), p, "the pointer is still found in the tree");
    // an ordinary structure leaves pointers to it as ptrstruct
    let t2 = f.get_type_struct("later2").unwrap();
    let p2 = f.get_type_pointer(8, t2, 1).unwrap();
    f.assign_raw_struct_fields(
        t2,
        &mut vec![TypeField::new(-1, -1, "x", int4), TypeField::new(-1, -1, "y", int4)],
        &mut Vec::new(),
    )
    .unwrap();
    assert_eq!(f.get(p2).submeta(), SubMetatype::PtrStruct);
    assert_eq!(f.get_type_pointer(8, t2, 1).unwrap(), p2);
}

// ---------------------------------------------------------------------------------------------
// component lookup
// ---------------------------------------------------------------------------------------------

#[test]
fn get_sub_type_through_nested_struct_array_and_union() {
    let mut f = factory();
    let (outer, inner, arr) = outer_struct(&mut f);
    let (int4, int2, int8) = (ty(&f, "int4"), ty(&f, "int2"), ty(&f, "int8"));
    assert_eq!(f.get(outer).size(), 32);
    // an exact hit and a hit inside a field renormalise the offset
    assert_eq!(f.get_sub_type(outer, 0).unwrap(), Some((int8, 0)));
    assert_eq!(f.get_sub_type(outer, 3).unwrap(), Some((int8, 3)));
    assert_eq!(f.get_sub_type(outer, 8).unwrap(), Some((inner, 0)));
    assert_eq!(f.get_sub_type(outer, 12).unwrap(), Some((inner, 4)));
    assert_eq!(f.get_sub_type(outer, 16).unwrap(), Some((arr, 0)));
    // one level at a time
    assert_eq!(f.get_sub_type(inner, 4).unwrap(), Some((int2, 0)));
    assert_eq!(f.get_sub_type(inner, 0).unwrap(), Some((int4, 0)));
    // the array element and its renormalised offset
    assert_eq!(f.get_sub_type(arr, 6).unwrap(), Some((int4, 2)));
    assert_eq!(f.get_sub_type(arr, 16).unwrap(), None);
    // holes and offsets outside the structure have no component
    assert_eq!(f.get_sub_type(inner, 6).unwrap(), None);
    assert_eq!(f.get_sub_type(outer, 32).unwrap(), None);
    assert_eq!(f.get_sub_type(outer, -1).unwrap(), None);
    // a union has no `getSubType`
    let u = union_of(&mut f, "u", &[("a", int4), ("b", int8)]);
    assert_eq!(f.get_sub_type(u, 0).unwrap(), None);
    // a plain integer has none either
    assert_eq!(f.get_sub_type(int4, 0).unwrap(), None);
}

#[test]
fn struct_hole_sizes() {
    let mut f = factory();
    let (outer, inner, arr) = outer_struct(&mut f);
    let (int4, int8) = (ty(&f, "int4"), ty(&f, "int8"));
    // the two bytes at the end of `inner`
    assert_eq!(f.get_hole_size(inner, 6), 2);
    assert_eq!(f.get_hole_size(inner, 7), 1);
    assert_eq!(f.get_hole_size(inner, 0), 0);
    // reached through the nested structure
    assert_eq!(f.get_hole_size(outer, 14), 2);
    assert_eq!(f.get_hole_size(outer, 8), 0);
    // inside an array of integers there are no holes
    assert_eq!(f.get_hole_size(arr, 5), 0);
    // a gap between fields is the distance to the next field; at the end, to the end of the struct
    // (pre-assigned offsets don't advance the layout, so build the shape explicitly)
    let g2 = f.get_type_struct("gap2").unwrap();
    f.set_fields_struct(
        vec![TypeField::new(0, 0, "a", int4), TypeField::new(8, 8, "b", int8)],
        vec![],
        g2,
        16,
        8,
        0,
    )
    .unwrap();
    assert_eq!(f.get_hole_size(g2, 4), 4);
    let g3 = f.get_type_struct("gap3").unwrap();
    f.set_fields_struct(
        vec![TypeField::new(0, 0, "a", int8), TypeField::new(8, 8, "b", int4)],
        vec![],
        g3,
        16,
        8,
        0,
    )
    .unwrap();
    assert_eq!(f.get_hole_size(g3, 12), 4);
    // before the first field
    let g4 = f.get_type_struct("gap4").unwrap();
    f.set_fields_struct(vec![TypeField::new(4, 4, "a", int4)], vec![], g4, 8, 4, 0).unwrap();
    assert_eq!(f.get_hole_size(g4, 0), 4);
}

#[test]
fn struct_field_lookup_and_truncation() {
    let mut f = factory();
    let (outer, _inner, _arr) = outer_struct(&mut f);
    assert_eq!(f.struct_field_at(outer, 0), Some(0));
    assert_eq!(f.struct_field_at(outer, 7), Some(0));
    assert_eq!(f.struct_field_at(outer, 8), Some(1));
    assert_eq!(f.struct_field_at(outer, 31), Some(2));
    assert_eq!(f.struct_field_at(outer, 32), None);
    assert_eq!(f.struct_lower_bound_field_at(outer, 17), Some(2));
    assert_eq!(f.struct_lower_bound_field_at(outer, 0), Some(0));
    let (int4, _) = (ty(&f, "int4"), ());
    let sparse = f.get_type_struct("sparse").unwrap();
    f.set_fields_struct(vec![TypeField::new(4, 4, "a", int4)], vec![], sparse, 8, 4, 0).unwrap();
    assert_eq!(f.struct_lower_bound_field_at(sparse, 3), None);
    assert_eq!(f.struct_field_at(sparse, 3), None);
    // a range that is inside one field is found with the renormalised offset
    assert_eq!(f.find_truncation(outer, 8, 4).unwrap(), Some((1, 0)));
    assert_eq!(f.find_truncation(outer, 12, 4).unwrap(), Some((1, 4)));
    assert_eq!(f.find_truncation(outer, 0, 8).unwrap(), Some((0, 0)));
    // spanning two fields, or outside any field
    assert_eq!(f.find_truncation(outer, 4, 8).unwrap(), None);
    assert_eq!(f.find_truncation(outer, 8, 12).unwrap(), None);
    assert_eq!(f.find_truncation(outer, 40, 1).unwrap(), None);
    // types without fields
    assert_eq!(f.find_truncation(int4, 0, 4).unwrap(), None);
    // a union's answer depends on the function being analysed
    let u = union_of(&mut f, "tu", &[("a", int4)]);
    assert!(f.find_truncation(u, 0, 4).is_err());
    // the cached-resolution half of `TypeUnion::findTruncation`
    let int8 = ty(&f, "int8");
    let u2 = union_of(&mut f, "tu2", &[("a", int8), ("b", int4)]);
    assert_eq!(f.union_truncation_in_field(u2, 0, 4, 4), Some(4));
    assert_eq!(f.union_truncation_in_field(u2, 0, 4, 8), None);
    assert_eq!(f.union_truncation_in_field(u2, 1, 0, 4), Some(0));
    assert_eq!(f.union_truncation_in_field(u2, 5, 0, 4), None);
}

#[test]
fn nearest_arrayed_component_in_struct() {
    let mut f = factory();
    let int4 = ty(&f, "int4");
    let arr = f.get_type_array(4, int4).unwrap();
    let s = struct_of(&mut f, "arrs", &[("a", int4), ("b", arr), ("c", int4)]);
    assert_eq!(f.get(s).as_struct().unwrap().fields[1].offset, 4);
    // forward from the start: the array begins 4 bytes in, 4 bytes per element
    assert_eq!(f.nearest_arrayed_component_forward(s, 0, 128), Some((4, -4, 4)));
    // not within the search distance
    assert_eq!(f.nearest_arrayed_component_forward(s, 0, 3), None);
    // forward from inside the array itself
    assert_eq!(f.nearest_arrayed_component_forward(s, 4, 128), Some((0, 0, 4)));
    assert_eq!(f.nearest_arrayed_component_forward(s, 8, 128), None);
    // backward from just after the end of the structure: the array ended 4 bytes earlier
    assert_eq!(f.nearest_arrayed_component_backward(s, 24, 128), Some((4, 20, 4)));
    assert_eq!(f.nearest_arrayed_component_backward(s, 24, 2), None);
    // nothing arrayed before the first field
    assert_eq!(f.nearest_arrayed_component_backward(s, 0, 128), None);
    // plain data and a struct without arrays have none
    let plain = struct_of(&mut f, "noarr", &[("a", int4), ("b", int4)]);
    assert_eq!(f.nearest_arrayed_component_forward(plain, 0, 128), None);
    assert_eq!(f.nearest_arrayed_component_backward(plain, 8, 128), None);
    assert_eq!(f.nearest_arrayed_component_forward(int4, 0, 128), None);
    // array slack
    assert!(f.test_for_array_slack(arr, 100));
    assert!(f.test_for_array_slack(s, 24));
    assert!(f.test_for_array_slack(s, -4));
    assert!(!f.test_for_array_slack(plain, 8));
    assert!(!f.test_for_array_slack(int4, 4));
}

// ---------------------------------------------------------------------------------------------
// partial data-types
// ---------------------------------------------------------------------------------------------

#[test]
fn partial_struct_creation_sub_type_and_ordering() {
    let mut f = factory();
    let (outer, _inner, arr) = outer_struct(&mut f);
    let (int4, int8) = (ty(&f, "int4"), ty(&f, "int8"));
    let p = f.get_type_partial_struct(outer, 8, 4).unwrap();
    let dt = f.get(p);
    assert_eq!((dt.size(), dt.metatype(), dt.submeta()), (4, Metatype::PartialStruct, SubMetatype::PartialStruct));
    assert!(dt.has_stripped());
    assert!(dt.name().is_empty() && dt.id() == 0);
    assert_eq!(dt.partial_base(), Some(outer));
    assert_eq!(f.stripped(p), Some(ty(&f, "xunknown4")));
    let ps = dt.as_partial_struct().unwrap();
    assert_eq!((ps.container, ps.offset), (outer, 8));
    // interned
    assert_eq!(f.get_type_partial_struct(outer, 8, 4).unwrap(), p);
    assert_ne!(f.get_type_partial_struct(outer, 8, 2).unwrap(), p);
    assert_ne!(f.get_type_partial_struct(outer, 12, 4).unwrap(), p);
    // the component is found through the container, descending while it is bigger than the part
    assert_eq!(f.get_sub_type(p, 0).unwrap(), Some((int4, 0)));
    assert_eq!(f.get(p).alignment(), 1);
    // a partial of a partial is rebased onto the original container
    let pp = f.get_type_partial_struct(p, 0, 2).unwrap();
    let pps = f.get(pp).as_partial_struct().unwrap();
    assert_eq!((pps.container, pps.offset), (outer, 8));
    let pp2 = f.get_type_partial_struct(p, 2, 2).unwrap();
    assert_eq!(f.get(pp2).as_partial_struct().unwrap().offset, 10);
    // partial of an array
    let pa = f.get_type_partial_struct(arr, 4, 8).unwrap();
    assert_eq!(f.get(pa).partial_base(), Some(arr));
    assert_eq!(f.get_sub_type(pa, 0).unwrap(), Some((int4, 0)));
    // holes are bounded by the size of the partial
    let gap = f.get_type_struct("pgap").unwrap();
    f.set_fields_struct(
        vec![TypeField::new(0, 0, "a", int4), TypeField::new(12, 12, "b", int8)],
        vec![],
        gap,
        24,
        8,
        0,
    )
    .unwrap();
    let pg = f.get_type_partial_struct(gap, 0, 8).unwrap();
    assert_eq!(f.get_hole_size(pg, 4), 4); // min(8 - 4 remaining in the partial, 8 in the gap)
    let pg2 = f.get_type_partial_struct(gap, 0, 6).unwrap();
    assert_eq!(f.get_hole_size(pg2, 4), 2);
    // ordering: by offset, then by container; the partial sorts as `partstruct`
    let (a, b) = (f.get_type_partial_struct(outer, 0, 4).unwrap(), f.get_type_partial_struct(outer, 4, 4).unwrap());
    assert!(f.compare(a, b, 10) < 0);
    assert!(f.compare(b, a, 10) > 0);
    assert_eq!(f.compare(a, a, 10), 0);
    assert!(f.compare_dependency(a, b) < 0);
    let unknown4 = ty(&f, "xunknown4");
    assert!(f.compare(a, unknown4, 10) < 0, "SUB_PARTIALSTRUCT sorts before SUB_UNKNOWN");
    // the offset is compared before the levels run out
    assert!(f.compare(a, b, 0) < 0);
    // the formal type of a partial is its stripped form
    assert_eq!(f.type_order_formal(a, a), 0);
}

#[test]
fn partial_union_and_partial_enum() {
    let mut f = factory();
    let (int4, float4, int8) = (ty(&f, "int4"), ty(&f, "float4"), ty(&f, "int8"));
    let u = union_of(&mut f, "pu", &[("a", int4), ("b", float4), ("c", int8)]);
    assert_eq!(f.get(u).size(), 8);
    let p = f.get_type_partial_union(u, 0, 4).unwrap();
    let dt = f.get(p);
    assert_eq!((dt.metatype(), dt.submeta(), dt.size()), (Metatype::PartialUnion, SubMetatype::PartialUnion, 4));
    assert!(dt.needs_resolution() && dt.has_stripped());
    assert_eq!(dt.partial_base(), Some(u));
    // its components are those of the union, except where the size doesn't match
    assert_eq!(f.num_depend(p), 3);
    assert_eq!(f.depend(p, 0), Some(int4));
    assert_eq!(f.depend(p, 1), Some(float4));
    assert_eq!(f.depend(p, 2), f.stripped(p));
    assert_eq!(f.depend(p, 3), None);
    assert_eq!(f.get_type_partial_union(u, 0, 4).unwrap(), p);
    // a partial union sorts first of all and is never preferred as a formal type
    let q = f.get_type_partial_union(u, 4, 4).unwrap();
    assert!(f.compare(p, q, 10) < 0);
    assert!(f.compare(p, int4, 10) < 0);
    assert_eq!(f.type_order_formal(p, int4), 1);
    assert_eq!(f.type_order_formal(int4, p), -1);
    // a union is required
    assert!(f.get_type_partial_union(int4, 0, 2).is_err());
    // find_compatible_resolve passes through to the union
    assert_eq!(f.find_compatible_resolve(p, float4), 1);

    // partial enumeration
    let mut e = Datatype::new_enum(4, Metatype::EnumUint, "e4").unwrap();
    e.id = hash_name("e4");
    let e = f.find_add(e).unwrap();
    f.set_enum_values(e, BTreeMap::from([(0x100, "BIG".to_string()), (1, "ONE".to_string())])).unwrap();
    let pe = f.get_type_partial_enum(e, 1, 1).unwrap();
    let dt = f.get(pe);
    assert_eq!((dt.metatype(), dt.submeta(), dt.size()), (Metatype::Uint, SubMetatype::UintPartialEnum, 1));
    assert!(dt.is_enum_type() && dt.has_stripped());
    assert_eq!(dt.partial_base(), Some(e));
    assert_eq!(dt.as_enum(), None);
    assert_eq!(f.stripped(pe), Some(ty(&f, "xunknown1")));
    // values are looked up shifted into the parent
    assert!(f.enum_has_named_value(pe, 1));
    assert!(!f.enum_has_named_value(pe, 2));
    let mut rep = Representation::default();
    f.enum_get_matches(pe, 1, &mut rep);
    assert_eq!(rep.matchname, vec!["BIG".to_string()]);
    assert_eq!(rep.shift_amount, 8);
    // the whole enumeration answers directly
    assert!(f.enum_has_named_value(e, 1));
    assert!(!f.enum_has_named_value(e, 0x200));
    // a partial of a non-enumeration is refused
    assert!(f.get_type_partial_enum(int4, 0, 1).is_err());
    assert_eq!(f.get_type_partial_enum(e, 1, 1).unwrap(), pe);
    let pe2 = f.get_type_partial_enum(e, 2, 1).unwrap();
    assert!(f.compare(pe, pe2, 10) < 0);
    // warnings are found through partial types
    f.insert_warning(e, "careful".into()).unwrap();
    assert_eq!(f.find_warning(pe), "careful");
    // a pointer to a partial is a pointer to its stripped form, which carries no warning
    let pp = f.get_type_pointer(8, pe, 1).unwrap();
    assert_eq!(f.get(pp).as_pointer().unwrap().ptrto, f.stripped(pe).unwrap());
    assert_eq!(f.find_warning(pp), "");
}

#[test]
fn partial_struct_inherits_warning_and_bitfield_flags() {
    let mut f = factory();
    let (outer, _, _) = outer_struct(&mut f);
    f.insert_warning(outer, "w".into()).unwrap();
    let p = f.get_type_partial_struct(outer, 0, 8).unwrap();
    assert!(f.get(p).has_warning());
    assert_eq!(f.find_warning(p), "w");
    assert!(!f.get(p).has_bitfields());
}

#[test]
fn get_exact_piece_drills_down() {
    let mut f = factory();
    let (outer, inner, arr) = outer_struct(&mut f);
    let (int4, int8) = (ty(&f, "int4"), ty(&f, "int8"));
    // exact matches at any depth
    assert_eq!(f.get_exact_piece(outer, 0, 8).unwrap(), Some(int8));
    assert_eq!(f.get_exact_piece(outer, 8, 8).unwrap(), Some(inner));
    assert_eq!(f.get_exact_piece(outer, 8, 4).unwrap(), Some(int4));
    assert_eq!(f.get_exact_piece(outer, 16, 16).unwrap(), Some(arr));
    assert_eq!(f.get_exact_piece(outer, 20, 4).unwrap(), Some(int4));
    assert_eq!(f.get_exact_piece(outer, 0, 32).unwrap(), Some(outer));
    // part of a primitive that is not a structure
    assert_eq!(f.get_exact_piece(outer, 4, 4).unwrap(), None);
    assert_eq!(f.get_exact_piece(outer, 0, 3).unwrap(), None);
    // crossing field boundaries gives a partial of the smallest container
    let p = f.get_exact_piece(outer, 8, 6).unwrap().unwrap();
    assert_eq!(f.get(p).metatype(), Metatype::PartialStruct);
    assert_eq!((f.get(p).partial_base(), f.get(p).size()), (Some(inner), 6));
    let p = f.get_exact_piece(outer, 4, 12).unwrap().unwrap();
    assert_eq!(f.get(p).partial_base(), Some(outer));
    assert_eq!(f.get(f.get(p).as_partial_struct().unwrap().container).name(), "outer");
    assert_eq!(f.get(p).as_partial_struct().unwrap().offset, 4);
    // part of an array
    let p = f.get_exact_piece(arr, 4, 8).unwrap().unwrap();
    assert_eq!((f.get(p).metatype(), f.get(p).partial_base()), (Metatype::PartialStruct, Some(arr)));
    // beyond the end of the data-type
    assert_eq!(f.get_exact_piece(outer, 30, 8).unwrap(), None);
    // a union terminates the descent with a partial union
    let float4 = ty(&f, "float4");
    let u = union_of(&mut f, "eu", &[("a", int8), ("b", float4)]);
    let wrapper = struct_of(&mut f, "wrap", &[("pad", int4), ("u", u)]);
    let wu = f.get(wrapper).as_struct().unwrap().fields[1].offset;
    let p = f.get_exact_piece(wrapper, wu, 4).unwrap().unwrap();
    assert_eq!(f.get(p).metatype(), Metatype::PartialUnion);
    assert_eq!(f.get(p).as_partial_union().unwrap(), &PartialUnionData {
        stripped: ty(&f, "xunknown4"),
        container: u,
        offset: 0,
    });
    // truncating a partial union again produces a smaller partial of the same union
    let q = f.get_exact_piece(p, 0, 2).unwrap().unwrap();
    assert_eq!((f.get(q).metatype(), f.get(q).partial_base(), f.get(q).size()), (Metatype::PartialUnion, Some(u), 2));
    let q = f.get_exact_piece(p, 2, 2).unwrap().unwrap();
    assert_eq!(f.get(q).as_partial_union().unwrap().offset, 2);
    // enumerations give partial enumerations (once)
    let mut e = Datatype::new_enum(4, Metatype::EnumUint, "pe4").unwrap();
    e.id = hash_name("pe4");
    let e = f.find_add(e).unwrap();
    let pe = f.get_exact_piece(e, 1, 2).unwrap().unwrap();
    assert_eq!(f.get(pe).partial_base(), Some(e));
    assert_eq!(f.get_exact_piece(pe, 0, 1).unwrap(), None);
    // plain integers have no pieces
    assert_eq!(f.get_exact_piece(int8, 0, 4).unwrap(), None);
    assert_eq!(f.get_exact_piece(int8, 0, 8).unwrap(), Some(int8));
}

// ---------------------------------------------------------------------------------------------
// relative pointers
// ---------------------------------------------------------------------------------------------

/// `struct S { int4 a; int4 b; }` and a pointer to it.
fn rel_setup(f: &mut TypeFactory) -> (TypeId, TypeId) {
    let int4 = ty(f, "int4");
    let s = struct_of(f, "S", &[("a", int4), ("b", int4)]);
    let ps = f.get_type_pointer(8, s, 1).unwrap();
    (s, ps)
}

#[test]
fn pointer_rel_creation_and_submeta() {
    let mut f = factory();
    let int4 = ty(&f, "int4");
    let (s, ps) = rel_setup(&mut f);
    // ephemeral: an unnamed relative pointer carries its stripped plain pointer
    let r = f.get_type_pointer_rel(ps, int4, 4).unwrap();
    let stripped = f.get_type_pointer(8, int4, 1).unwrap();
    let dt = f.get(r);
    assert_eq!((dt.size(), dt.metatype(), dt.submeta()), (8, Metatype::Ptr, SubMetatype::PtrRel));
    assert!(dt.is_pointer_rel() && dt.has_stripped() && !dt.is_formal_pointer_rel());
    assert_eq!(f.stripped(r), Some(stripped));
    let rel = dt.as_pointer_rel().unwrap();
    assert_eq!((rel.parent, rel.offset, rel.ptr.ptrto, rel.ptr.wordsize), (s, 4, int4, 1));
    assert_eq!(dt.as_pointer().unwrap().ptrto, int4);
    // interned
    assert_eq!(f.get_type_pointer_rel(ps, int4, 4).unwrap(), r);
    assert_ne!(f.get_type_pointer_rel(ps, int4, 0).unwrap(), r);
    // a formal, named relative pointer is not ephemeral
    let named = f.get_type_pointer_rel_named(8, s, int4, 1, 4, "myrel").unwrap();
    let ndt = f.get(named);
    assert!(ndt.is_formal_pointer_rel() && !ndt.has_stripped());
    assert_eq!(ndt.id(), hash_name("myrel"));
    assert_eq!(f.stripped(named), None);
    assert_eq!(f.get_type_pointer_rel_named(8, s, int4, 1, 4, "myrel").unwrap(), named);
    // the formal version is preferred over the ephemeral one
    assert!(f.compare(named, r, 10) < 0);
    assert!(f.compare(r, named, 10) > 0);
    assert_eq!(f.compare(r, r, 10), 0);
    // pointers to unknown data are a different kind of relative pointer
    let unk = f.get_base(4, Metatype::Unknown).unwrap();
    let ru = f.get_type_pointer_rel(ps, unk, 4).unwrap();
    assert_eq!(f.get(ru).submeta(), SubMetatype::PtrRelUnknown);
    // it's a distinct propagation order from an ordinary pointer
    assert!(f.compare(r, stripped, 10) < 0);
    assert_eq!(f.compare_dependency(r, r), 0);
    assert_ne!(f.compare_dependency(r, stripped), 0);
    // `findWarning` walks relative pointers like plain ones
    f.insert_warning(s, "rel".into()).unwrap();
    let to_s = f.get_type_pointer_rel_named(8, s, s, 1, 4, "relS").unwrap();
    assert_eq!(f.find_warning(to_s), "rel");
    // the parent must be a pointer
    assert!(f.get_type_pointer_rel(int4, int4, 4).is_err());
    // names
    let mut out = String::new();
    f.print_name_base(r, &mut out).unwrap();
    assert_eq!(out, "pi");
    assert_eq!(f.raw_string(r, &arch64()), "int4 *+4[S]");
    // the number of components is that of a pointer
    assert_eq!(f.num_depend(r), 1);
    assert_eq!(f.depend(r, 0), Some(int4));
}

#[test]
fn pointer_rel_ptr_into_and_offsets() {
    let mut f = factory();
    let int4 = ty(&f, "int4");
    let (s, ps) = rel_setup(&mut f);
    let r = f.get_type_pointer_rel(ps, int4, 4).unwrap();
    assert_eq!(f.get_ptr_into(ps), Some((s, 0)));
    assert_eq!(f.get_ptr_into(r), Some((s, 4)));
    assert_eq!(f.get_ptr_into(int4), None);
    // a relative pointer to a struct points into that struct
    let (_outer, inner, _) = outer_struct(&mut f);
    let pp = f.get_type_pointer(8, inner, 1).unwrap();
    let rs = f.get_type_pointer_rel(pp, s, 8).unwrap();
    assert_eq!(f.get_ptr_into(rs), Some((s, 0)));
    assert_eq!(f.pointer_rel_address_offset(r), Some(4));
    let wide = f.get_type_pointer_rel_named(8, s, int4, 4, 8, "wide").unwrap();
    assert_eq!(f.pointer_rel_address_offset(wide), Some(2));
    assert_eq!(f.pointer_rel_address_offset(ps), None);
    // evaluateThruParent
    assert!(f.evaluate_thru_parent(r, 0)); // 0 + 4 is inside the 8-byte parent
    assert!(f.evaluate_thru_parent(r, 3));
    assert!(!f.evaluate_thru_parent(r, 4));
    assert!(!f.evaluate_thru_parent(ps, 0));
    // when the pointed-to is a structure and the offset is inside it, display through it
    let rs_named = f.get_type_pointer_rel_named(8, inner, s, 1, 8, "rsn").unwrap();
    assert!(!f.evaluate_thru_parent(rs_named, 4));
    // `getPtrToFromParent`
    let t = f.get_ptr_to_from_parent(s, 4).unwrap();
    assert_eq!(t, int4);
    let t = f.get_ptr_to_from_parent(s, 2).unwrap(); // not on a field boundary
    assert_eq!(f.get(t).name(), "xunknown1");
    let t = f.get_ptr_to_from_parent(s, 0).unwrap();
    assert_eq!(f.get(t).name(), "xunknown1");
    let t = f.get_ptr_to_from_parent(s, -4).unwrap();
    assert_eq!(f.get(t).name(), "xunknown1");
}

#[test]
fn down_chain_through_pointers() {
    let mut f = factory();
    let int4 = ty(&f, "int4");
    let (s, ps) = rel_setup(&mut f);
    let p_int = f.get_type_pointer(8, int4, 1).unwrap();
    // into a field of a structure
    let (mut off, mut par, mut par_off) = (4i64, None, 0i64);
    let r = f.down_chain(ps, &mut off, &mut par, &mut par_off, false).unwrap();
    assert_eq!(r, Some(p_int));
    assert_eq!((off, par, par_off), (0, Some(ps), 4));
    // out of bounds without array wrap
    let (mut off, mut par, mut par_off) = (8i64, None, 0i64);
    assert_eq!(f.down_chain(ps, &mut off, &mut par, &mut par_off, false).unwrap(), None);
    assert_eq!(par, None);
    // with wrapping, the offset is taken modulo the size of the pointed-to type
    let (mut off, mut par, mut par_off) = (12i64, None, 0i64);
    assert_eq!(f.down_chain(ps, &mut off, &mut par, &mut par_off, true).unwrap(), Some(p_int));
    assert_eq!(off, 0);
    let (mut off, mut par, mut par_off) = (-8i64, None, 0i64);
    assert_eq!(f.down_chain(ps, &mut off, &mut par, &mut par_off, true).unwrap(), Some(ps));
    assert_eq!(off, 0, "wrapping to zero counts as one level down");
    let (mut off, mut par, mut par_off) = (-4i64, None, 0i64);
    assert_eq!(f.down_chain(ps, &mut off, &mut par, &mut par_off, true).unwrap(), Some(p_int));
    assert_eq!(par_off, 4);
    // inside the middle of a field there's nothing to go to except by renormalised offset
    let (mut off, mut par, mut par_off) = (6i64, None, 0i64);
    let r = f.down_chain(ps, &mut off, &mut par, &mut par_off, false).unwrap();
    assert_eq!((r, off), (Some(p_int), 2));
    // a pointer to an array goes to a pointer to the element and keeps the container
    let arr = f.get_type_array(4, int4).unwrap();
    let pa = f.get_type_pointer(8, arr, 1).unwrap();
    let (mut off, mut par, mut par_off) = (6i64, None, 0i64);
    let r = f.down_chain(pa, &mut off, &mut par, &mut par_off, false).unwrap();
    assert_eq!((r, off, par, par_off), (Some(p_int), 2, Some(pa), 6));
    // a pointer to an enumeration goes into an unsigned byte
    let e = f.get_type_enum("de").unwrap();
    let pe = f.get_type_pointer(8, e, 1).unwrap();
    let u1 = f.get_base(1, Metatype::Uint).unwrap();
    let pu1 = f.get_type_pointer(8, u1, 1).unwrap();
    let (mut off, mut par, mut par_off) = (0i64, None, 0i64);
    let r = f.down_chain(pe, &mut off, &mut par, &mut par_off, false).unwrap();
    assert_eq!((r, off), (Some(pu1), 0));
    // a pointer to a plain integer has nothing below
    let (mut off, mut par, mut par_off) = (0i64, None, 0i64);
    assert_eq!(f.down_chain(p_int, &mut off, &mut par, &mut par_off, false).unwrap(), None);
    // not a pointer
    assert!(f.down_chain(int4, &mut off, &mut par, &mut par_off, false).is_err());
    let _ = s;
}

#[test]
fn down_chain_through_relative_pointers() {
    let mut f = factory();
    let int4 = ty(&f, "int4");
    let (s, ps) = rel_setup(&mut f);
    let p_int = f.get_type_pointer(8, int4, 1).unwrap();
    let r = f.get_type_pointer_rel(ps, int4, 4).unwrap();
    // a pointer 4 bytes into S pointing at `b`: offset 0 from it is `b` itself, which is
    // reached by going back to the start of S
    let (mut off, mut par, mut par_off) = (0i64, None, 0i64);
    let res = f.down_chain(r, &mut off, &mut par, &mut par_off, false).unwrap();
    assert_eq!(res, Some(p_int));
    assert_eq!((off, par, par_off), (0, Some(ps), 4));
    // offset 4 is beyond the parent
    let (mut off, mut par, mut par_off) = (4i64, None, 0i64);
    assert_eq!(f.down_chain(r, &mut off, &mut par, &mut par_off, false).unwrap(), None);
    // stepping back to the start of the parent returns the pointer to the parent
    let (mut off, mut par, mut par_off) = (-4i64, None, 0i64);
    assert_eq!(f.down_chain(r, &mut off, &mut par, &mut par_off, false).unwrap(), Some(ps));
    assert_eq!(off, 0);
    // before the parent
    let (mut off, mut par, mut par_off) = (-8i64, None, 0i64);
    assert_eq!(f.down_chain(r, &mut off, &mut par, &mut par_off, false).unwrap(), None);
    // a relative pointer whose target is itself a structure drills down normally
    let (_o, inner, _) = outer_struct(&mut f);
    let pinner = f.get_type_pointer(8, inner, 1).unwrap();
    let rs = f.get_type_pointer_rel(pinner, s, 8).unwrap();
    let (mut off, mut par, mut par_off) = (4i64, None, 0i64);
    let res = f.down_chain(rs, &mut off, &mut par, &mut par_off, false).unwrap();
    assert_eq!(res, Some(p_int));
    assert_eq!(par, Some(rs));
    assert_eq!((off, par_off), (0, 4));
}

#[test]
fn is_ptrsub_matching_cases() {
    let mut f = factory();
    let int4 = ty(&f, "int4");
    let (s, ps) = rel_setup(&mut f);
    // pointer into a structure: the offset must hit the start of a field
    assert!(f.is_ptrsub_matching(ps, 0, 0, 0).unwrap());
    assert!(f.is_ptrsub_matching(ps, 4, 0, 0).unwrap());
    assert!(!f.is_ptrsub_matching(ps, 2, 0, 0).unwrap());
    // the extra constant must stay inside that field...
    assert!(f.is_ptrsub_matching(ps, 0, 3, 0).unwrap());
    assert!(!f.is_ptrsub_matching(ps, 0, 4, 0).unwrap());
    assert!(!f.is_ptrsub_matching(ps, 0, -1, 0).unwrap());
    // ...unless the field is arrayed, which gives slack
    let arr = f.get_type_array(2, int4).unwrap();
    let hasarr = struct_of(&mut f, "hasarr", &[("pad", int4), ("a", arr)]);
    let ph = f.get_type_pointer(8, hasarr, 1).unwrap();
    assert!(f.is_ptrsub_matching(ph, 4, 12, 0).unwrap());
    assert!(!f.is_ptrsub_matching(ph, 0, 12, 0).unwrap());
    // an index multiplier must be smaller than the structure
    assert!(!f.is_ptrsub_matching(ps, 0, 0, 8).unwrap());
    assert!(f.is_ptrsub_matching(ps, 0, 0, 4).unwrap());
    assert!(f.is_ptrsub_matching(ps, 0, 0, 3).unwrap());
    // pointer to an offset in a hole: the extra must lie within the whole structure
    let inner = inner_struct(&mut f);
    let pi = f.get_type_pointer(8, inner, 1).unwrap();
    assert!(f.is_ptrsub_matching(pi, 6, 1, 0).unwrap());
    assert!(!f.is_ptrsub_matching(pi, 6, 2, 0).unwrap());
    // arrays: only offset zero, multiplier smaller than the array
    let parr = f.get_type_pointer(8, arr, 1).unwrap();
    assert!(f.is_ptrsub_matching(parr, 0, 0, 0).unwrap());
    assert!(!f.is_ptrsub_matching(parr, 4, 0, 0).unwrap());
    assert!(!f.is_ptrsub_matching(parr, 0, 0, 8).unwrap());
    // unions are never matched, nor are pointers to atomic data, nor non-pointers
    let u = union_of(&mut f, "pu2", &[("a", int4)]);
    let pu = f.get_type_pointer(8, u, 1).unwrap();
    assert!(!f.is_ptrsub_matching(pu, 0, 0, 0).unwrap());
    let pint = f.get_type_pointer(8, int4, 1).unwrap();
    assert!(!f.is_ptrsub_matching(pint, 0, 0, 0).unwrap());
    assert!(!f.is_ptrsub_matching(s, 0, 0, 0).unwrap());
    assert!(!f.is_ptrsub_matching(int4, 0, 0, 0).unwrap());
    // pointer to code
    let code = f.get_type_code().unwrap();
    let pc = f.get_type_pointer(8, code, 1).unwrap();
    assert!(f.is_ptrsub_matching(pc, 0, 4, 0).unwrap());
    assert!(!f.is_ptrsub_matching(pc, 0, -4, 0).unwrap());
    // a formal relative pointer: the sum of the offsets must remain in the parent
    let named = f.get_type_pointer_rel_named(8, s, int4, 1, 4, "fr").unwrap();
    assert!(f.is_ptrsub_matching(named, 0, 0, 0).unwrap());
    assert!(f.is_ptrsub_matching(named, 0, 4, 0).unwrap());
    assert!(!f.is_ptrsub_matching(named, 0, 5, 0).unwrap());
    assert!(f.is_ptrsub_matching(named, -4, 0, 0).unwrap());
    assert!(!f.is_ptrsub_matching(named, -8, 0, 0).unwrap());
    // an ephemeral one behaves as the plain pointer it strips to (pointer to int4: no)
    let eph = f.get_type_pointer_rel(ps, int4, 4).unwrap();
    assert!(!f.is_ptrsub_matching(eph, 0, 0, 0).unwrap());
    // a pointer into a spacebase needs the symbol table
    let sb = f.get_type_spacebase(STACK, crate::decompiler::core::address::Address::invalid()).unwrap();
    let psb = f.get_type_pointer(8, sb, 1).unwrap();
    assert!(f.is_ptrsub_matching(psb, 0, 0, 0).is_err());
}

#[test]
fn pointer_to_struct_submeta_and_wordsize() {
    let mut f = factory();
    let (s, ps) = rel_setup(&mut f);
    assert_eq!(f.get(ps).submeta(), SubMetatype::PtrStruct);
    let int4 = ty(&f, "int4");
    let u = union_of(&mut f, "pw", &[("a", int4)]);
    let pu = f.get_type_pointer(8, u, 1).unwrap();
    assert_eq!(f.get(pu).submeta(), SubMetatype::PtrStruct);
    assert!(f.get(pu).needs_resolution());
    let _ = s;
}

// ---------------------------------------------------------------------------------------------
// find_compatible_resolve
// ---------------------------------------------------------------------------------------------

#[test]
fn find_compatible_resolve_cases() {
    let mut f = factory();
    let (int4, float4) = (ty(&f, "int4"), ty(&f, "float4"));
    let one = struct_of(&mut f, "wrapped", &[("x", int4)]);
    assert_eq!(f.find_compatible_resolve(one, int4), 0);
    assert_eq!(f.find_compatible_resolve(one, float4), -1);
    let a1 = f.get_type_array(1, int4).unwrap();
    assert_eq!(f.find_compatible_resolve(a1, int4), 0);
    assert_eq!(f.find_compatible_resolve(a1, float4), -1);
    let u = union_of(&mut f, "fr", &[("i", int4), ("f", float4)]);
    assert_eq!(f.find_compatible_resolve(u, int4), 0);
    assert_eq!(f.find_compatible_resolve(u, float4), 1);
    assert_eq!(f.find_compatible_resolve(u, ty(&f, "int8")), -1);
    // the union's field of the same size as a data-type needing resolution that has it as a part
    assert_eq!(f.find_compatible_resolve(u, one), 0);
    // pointers compare what they point to
    let pu = f.get_type_pointer(8, u, 1).unwrap();
    let pf = f.get_type_pointer(8, float4, 1).unwrap();
    assert_eq!(f.find_compatible_resolve(pu, pf), 1);
    assert_eq!(f.find_compatible_resolve(pu, float4), -1);
    // data-types with nothing to resolve
    assert_eq!(f.find_compatible_resolve(int4, int4), -1);
    let two = struct_of(&mut f, "twof", &[("x", int4), ("y", int4)]);
    assert_eq!(f.find_compatible_resolve(two, int4), 0, "the first field decides, as in C++");
    // a union of a union-wrapped field
    let ou = union_of(&mut f, "ou", &[("w", one)]);
    assert_eq!(f.find_compatible_resolve(ou, int4), -1);
    assert_eq!(f.find_compatible_resolve(ou, one), -1, "a field needing resolution is skipped");
}

// ---------------------------------------------------------------------------------------------
// incomplete typedefs
// ---------------------------------------------------------------------------------------------

#[test]
fn incomplete_typedef_of_struct_and_union_is_resolved() {
    let mut f = factory();
    let int4 = ty(&f, "int4");
    let s = f.get_type_struct("later_s").unwrap();
    let td = f.get_typedef(s, "later_s_t", 0, 0).unwrap();
    assert!(f.get(td).is_incomplete());
    assert_eq!(f.incomplete_typedefs(), &[td]);
    // still incomplete: nothing happens
    f.resolve_incomplete_typedefs().unwrap();
    assert_eq!(f.incomplete_typedefs(), &[td]);
    let mut fd = vec![TypeField::new(-1, -1, "a", int4), TypeField::new(-1, -1, "b", int4)];
    f.assign_raw_struct_fields(s, &mut fd, &mut Vec::new()).unwrap();
    f.resolve_incomplete_typedefs().unwrap();
    assert!(f.incomplete_typedefs().is_empty());
    let dt = f.get(td);
    assert!(!dt.is_incomplete());
    assert_eq!((dt.size(), dt.metatype(), dt.typedef()), (8, Metatype::Struct, Some(s)));
    assert_eq!(dt.as_struct().unwrap().fields.len(), 2);
    assert_eq!(f.compare_dependency(td, s), 0, "the typedef is structurally the structure");
    // a union
    let u = f.get_type_union("later_u").unwrap();
    let tdu = f.get_typedef(u, "later_u_t", 0, 0).unwrap();
    assert_eq!(f.incomplete_typedefs(), &[tdu]);
    f.assign_raw_union_fields(u, &mut vec![TypeField::new(-1, -1, "a", int4)]).unwrap();
    f.resolve_incomplete_typedefs().unwrap();
    assert!(f.incomplete_typedefs().is_empty());
    assert_eq!(f.get(tdu).as_union().unwrap().fields.len(), 1);
    assert!(!f.get(tdu).is_incomplete());
    // a typedef of a complete structure is made complete at once, with its fields
    let td2 = f.get_typedef(s, "again_t", 0, 0).unwrap();
    assert!(!f.get(td2).is_incomplete());
    assert!(f.incomplete_typedefs().is_empty());
    assert_eq!(f.get(td2).as_struct().unwrap().fields.len(), 2);
}

#[test]
fn typedef_decoded_before_its_structure_is_completed_with_it() {
    // A typedef of a structure that is still a stub (a recursive definition) is created
    // incomplete; defining the structure completes it, and the `<def>` seen again later is the
    // same data-type.
    let mut f = factory();
    let int4 = ty(&f, "int4");
    let s = struct_of(&mut f, "recur", &[("a", int4), ("b", int4)]);
    let td = f.get_typedef(s, "recur_t", 0, 0).unwrap();
    let def_bytes = encode_one(&f, td);
    let full_bytes = encode_one(&f, s);
    let stub_bytes = struct_stream(&f, "recur", 8, &[]);

    let mut g = factory();
    let stub = decode_one(&mut g, stub_bytes);
    assert!(g.get(stub).is_incomplete());
    let t = decode_one(&mut g, def_bytes.clone());
    assert_eq!(g.get(t).typedef(), Some(stub));
    assert!(g.get(t).is_incomplete());
    assert_eq!(g.incomplete_typedefs(), &[t]);
    // the structure is now defined, which resolves the typedef
    let full = decode_one(&mut g, full_bytes);
    assert_eq!(full, stub);
    assert!(g.incomplete_typedefs().is_empty());
    assert!(!g.get(t).is_incomplete());
    assert_eq!(g.get(t).as_struct().unwrap().fields.len(), 2);
    assert_eq!(decode_one(&mut g, def_bytes), t);

    // a typedef that was found with fewer fields than its structure is filled in
    let mut h = factory();
    let stub = decode_one(&mut h, struct_stream(&f, "recur", 8, &[]));
    let t = h.get_typedef(stub, "recur_t", 0, 0).unwrap();
    assert!(h.get(t).is_incomplete());
    h.assign_raw_struct_fields(
        stub,
        &mut vec![TypeField::new(-1, -1, "a", ty(&h, "int4")), TypeField::new(-1, -1, "b", ty(&h, "int4"))],
        &mut Vec::new(),
    )
    .unwrap();
    // the incomplete-typedef list is only walked when something is decoded; the decode of the
    // definition completes the typedef through `resolveIncompleteTypedefs`
    h.resolve_incomplete_typedefs().unwrap();
    assert!(!h.get(t).is_incomplete());
}

// ---------------------------------------------------------------------------------------------
// bitfields
// ---------------------------------------------------------------------------------------------

/// `struct bf { int4 a; uint4 b:3; uint4 c:5; int4 d; }`
fn bitfield_struct(f: &mut TypeFactory) -> TypeId {
    let (int4, uint4) = (ty(f, "int4"), ty(f, "uint4"));
    let id = f.get_type_struct("bf").unwrap();
    let mut fd = vec![TypeField::new(-1, -1, "a", int4), TypeField::new(-1, -1, "d", int4)];
    // both bitfields sit before field 1 (position within the declaration)
    let mut bits = vec![
        TypeBitField::new(1, 3, false, "b", uint4),
        TypeBitField::new(1, 5, false, "c", uint4),
    ];
    f.assign_raw_struct_fields(id, &mut fd, &mut bits).unwrap();
    id
}

#[test]
fn bitfield_layout() {
    let mut f = factory();
    let id = bitfield_struct(&mut f);
    let dt = f.get(id);
    assert_eq!((dt.size(), dt.alignment()), (12, 4));
    assert!(dt.has_bitfields());
    let s = dt.as_struct().unwrap();
    assert_eq!(s.fields.iter().map(|x| (x.name.as_str(), x.offset)).collect::<Vec<_>>(), vec![("a", 0), ("d", 8)]);
    assert_eq!(s.bitfields[0].bits, BitRange::new(4, 1, 0, 3, false));
    assert_eq!(s.bitfields[1].bits, BitRange::new(4, 1, 3, 5, false));
    // the identifier becomes the position in the bitfield list
    assert_eq!((s.bitfields[0].ident, s.bitfields[1].ident), (0, 1));
    // a structure containing it is flagged too
    let int8 = ty(&f, "int8");
    let outer = struct_of(&mut f, "bfouter", &[("pad", int8), ("in", id)]);
    assert!(f.get(outer).has_bitfields());
    // a bitfield group that isn't followed by anything
    let tail = {
        let uint4 = ty(&f, "uint4");
        let int4 = ty(&f, "int4");
        let t = f.get_type_struct("bftail").unwrap();
        let mut fd = vec![TypeField::new(-1, -1, "a", int4)];
        let mut bits = vec![TypeBitField::new(1, 9, false, "z", uint4)];
        f.assign_raw_struct_fields(t, &mut fd, &mut bits).unwrap();
        t
    };
    let tb = f.get(tail).as_struct().unwrap().bitfields[0].bits;
    assert_eq!((tb.byte_offset, tb.byte_size, tb.num_bits), (4, 2, 9));
    assert_eq!(f.get(tail).size(), 8);
    // a big endian group reverses its order after assignment
    let be = {
        let uint4 = ty(&f, "uint4");
        let t = f.get_type_struct("bfbe").unwrap();
        let mut bits = vec![
            TypeBitField::new(0, 3, true, "p", uint4),
            TypeBitField::new(0, 5, true, "q", uint4),
        ];
        f.assign_raw_struct_fields(t, &mut Vec::new(), &mut bits).unwrap();
        t
    };
    let names: Vec<&str> = f.get(be).as_struct().unwrap().bitfields.iter().map(|b| b.name.as_str()).collect();
    assert_eq!(names, vec!["q", "p"]);
    // malformed: a bitfield positioned after the last field
    let bad = f.get_type_struct("bfbad").unwrap();
    let uint4 = ty(&f, "uint4");
    let err = f
        .assign_raw_struct_fields(bad, &mut Vec::new(), &mut vec![TypeBitField::new(5, 3, false, "x", uint4)])
        .unwrap_err();
    assert_eq!(err.to_string(), "Malformed bitfield description in structure: bfbad");
}

#[test]
fn bitfield_queries() {
    let mut f = factory();
    let id = bitfield_struct(&mut f);
    let b = BitRange::new(4, 1, 0, 3, false);
    assert_eq!(f.find_matching_bit_field(id, &b).map(|x| x.name.as_str()), Some("b"));
    let c = BitRange::new(4, 1, 3, 5, false);
    assert_eq!(f.find_matching_bit_field(id, &c).map(|x| x.name.as_str()), Some("c"));
    // a partial overlap or a different range matches none
    assert!(f.find_matching_bit_field(id, &BitRange::new(4, 1, 1, 3, false)).is_none());
    assert!(f.find_matching_bit_field(id, &BitRange::new(4, 1, 0, 8, false)).is_none());
    assert!(f.find_matching_bit_field(id, &BitRange::new(0, 4, 0, 32, false)).is_none());
    // collection by byte range
    let mut res = Vec::new();
    f.collect_bit_fields(id, 0, &mut res, 4, 1);
    assert_eq!(res.iter().map(|t| f.bit_field(t).name.as_str()).collect::<Vec<_>>(), vec!["b", "c"]);
    let mut res = Vec::new();
    f.collect_bit_fields(id, 0, &mut res, 0, 4);
    assert!(res.is_empty());
    assert!(f.has_bit_fields_in_range(id, 4, 1));
    assert!(f.has_bit_fields_in_range(id, 0, 8));
    assert!(!f.has_bit_fields_in_range(id, 0, 4));
    assert!(!f.has_bit_fields_in_range(id, 8, 4));
    // through nested structures, with the offset of the container within the root
    let int8 = ty(&f, "int8");
    let outer = struct_of(&mut f, "bfwrap", &[("pad", int8), ("in", id)]);
    let at = f.get(outer).as_struct().unwrap().fields[1].offset;
    assert_eq!(at, 8);
    let mut res = Vec::new();
    f.collect_bit_fields(outer, 0, &mut res, 12, 1);
    assert_eq!(res.len(), 2);
    assert!(res.iter().all(|t| t.container == id && t.offset == 8));
    assert!(f.has_bit_fields_in_range(outer, 12, 1));
    assert!(!f.has_bit_fields_in_range(outer, 0, 8));
    // a partial structure covering the bitfields is flagged as having them
    let p = f.get_type_partial_struct(outer, 8, 8).unwrap();
    assert!(f.get(p).has_bitfields());
    let p2 = f.get_type_partial_struct(outer, 0, 8).unwrap();
    assert!(!f.get(p2).has_bitfields());
    // ordering of triples: little endian, smaller byte offset and then lsb first
    let mut res = Vec::new();
    f.collect_bit_fields(id, 0, &mut res, 4, 1);
    assert!(BitFieldTriple::less(&f, &res[0], &res[1]));
    assert!(!BitFieldTriple::less(&f, &res[1], &res[0]));
    assert!(!BitFieldTriple::less(&f, &res[0], &res[0]));
}

#[test]
fn bitfield_struct_comparison_and_marshalling() {
    let mut f = factory();
    let id = bitfield_struct(&mut f);
    let int4 = ty(&f, "int4");
    // a structure without the bitfields is different
    let plain = struct_of(&mut f, "plain2", &[("a", int4), ("d", int4)]);
    assert_ne!(f.compare_dependency(id, plain), 0);
    assert_ne!(f.compare(id, plain, 10), 0);
    // marshals and decodes into a fresh factory
    let bytes = encode_one(&f, id);
    let mut g = factory();
    let back = decode_one(&mut g, bytes);
    assert_eq!(describe_composite(&f, id), describe_composite(&g, back));
    assert_eq!(compare_dependency(f.get(id), g.get(back)), 0);
}

#[test]
fn byte_aligned_bitfield_decodes_as_a_field() {
    use crate::program::model::pcode::ids::{ATTRIB_FIRST, ATTRIB_SIZE, ELEM_BITFIELD};
    let m = arch64();
    let f = factory();
    let uint4 = ty(&f, "uint4");
    let ctx = EncodeContext { spaces: &m, protos: &NoPrototypes };
    let bytes = encode_with(|e| {
        e.open_element(ELEM_TYPE).unwrap();
        e.write_string(ATTRIB_NAME, "bytebf").unwrap();
        e.write_signed_integer(ATTRIB_SIZE, 4).unwrap();
        e.write_string(ATTRIB_METATYPE, "struct").unwrap();
        e.open_element(ELEM_BITFIELD).unwrap();
        e.write_string(ATTRIB_NAME, "h").unwrap();
        e.write_signed_integer(ATTRIB_OFFSET, 0).unwrap();
        e.write_signed_integer(ATTRIB_SIZE, 16).unwrap();
        e.write_signed_integer(ATTRIB_FIRST, 0).unwrap();
        e.write_signed_integer(ATTRIB_ID, 0).unwrap();
        f.encode_ref(uint4, e, &ctx).unwrap();
        e.close_element(ELEM_BITFIELD).unwrap();
        e.close_element(ELEM_TYPE).unwrap();
    });
    let mut g = factory();
    let id = decode_one(&mut g, bytes);
    let s = g.get(id).as_struct().unwrap();
    assert!(s.bitfields.is_empty());
    assert_eq!(s.fields.len(), 1);
    assert_eq!((s.fields[0].name.as_str(), s.fields[0].offset), ("h", 0));
    assert_eq!(g.get(s.fields[0].ty).name(), "uint2", "container minimised to the 2 bytes");
    assert_eq!(g.get(id).size(), 4);
    assert!(!g.get(id).is_incomplete());
}

// ---------------------------------------------------------------------------------------------
// marshalling
// ---------------------------------------------------------------------------------------------

#[test]
fn struct_marshals_and_round_trips() {
    let mut f = factory();
    let (outer, _inner, _arr) = outer_struct(&mut f);
    let bytes = encode_one(&f, outer);
    // into the same factory: the very same data-type
    assert_eq!(decode_one(&mut f, bytes.clone()), outer);
    // into a fresh one: the dependencies are not there
    let mut g = factory();
    assert!(try_decode(&mut g, bytes.clone()).is_err());
    // decode in dependency order into a fresh one
    let mut g = factory();
    let inner_bytes = encode_one(&f, f.find_by_name("inner").unwrap());
    let inner = decode_one(&mut g, inner_bytes);
    let o = decode_one(&mut g, bytes);
    assert_eq!(describe_composite(&f, outer), describe_composite(&g, o));
    assert_eq!(describe_composite(&f, f.find_by_name("inner").unwrap()), describe_composite(&g, inner));
    assert_eq!(g.get(o).as_struct().unwrap().fields.len(), 3);
    assert_eq!(g.get(o).alignment(), 8);
    assert_eq!(g.find_by_name("outer"), Some(o));
}

#[test]
fn recursive_struct_marshals_through_a_stub() {
    let mut f = factory();
    let (int4, int8) = (ty(&f, "int4"), ty(&f, "int8"));
    let node = f.get_type_struct("node").unwrap();
    let pn = f.get_type_pointer(8, node, 1).unwrap();
    let _ = int8;
    f.assign_raw_struct_fields(
        node,
        &mut vec![TypeField::new(-1, -1, "next", pn), TypeField::new(-1, -1, "v", int4)],
        &mut Vec::new(),
    )
    .unwrap();
    assert_eq!(f.get(node).size(), 16);
    let bytes = encode_one(&f, node);
    let mut g = factory();
    let n = decode_one(&mut g, bytes);
    let fields = &g.get(n).as_struct().unwrap().fields;
    assert_eq!(fields[0].name, "next");
    let pty = g.get(fields[0].ty);
    assert_eq!(pty.as_pointer().unwrap().ptrto, n, "the field points back at the structure itself");
    assert_eq!(describe_composite(&f, node), describe_composite(&g, n));
    // the whole group, in dependency order
    let m = arch64();
    let group = encode_with(|e| {
        f.encode(e, &EncodeContext { spaces: &m, protos: &NoPrototypes }).unwrap();
    });
    let mut h = factory();
    let mut m2 = arch64();
    let dec = PackedDecode::new(m2.marshal_factory(), group);
    h.decode(&dec, &mut DecodeContext { spaces: &mut m2, regs: &NoRegisters, protos: &mut NoPrototypes })
        .unwrap();
    assert_eq!(describe_composite(&f, node), describe_composite(&h, h.find_by_name("node").unwrap()));
    // the dependent order puts what a struct needs first
    let order = f.dependent_order();
    let pos = |t: TypeId| order.iter().position(|&x| x == t).unwrap();
    assert!(pos(pn) < pos(node) || pos(node) < pos(pn));
    assert!(pos(int4) < pos(node));
}

#[test]
fn union_marshals_and_round_trips() {
    let mut f = factory();
    let (int4, float4, int8) = (ty(&f, "int4"), ty(&f, "float4"), ty(&f, "int8"));
    let u = union_of(&mut f, "munion", &[("i", int4), ("f", float4), ("l", int8)]);
    assert_eq!(f.get(u).size(), 8);
    assert!(f.get(u).needs_resolution());
    let bytes = encode_one(&f, u);
    assert_eq!(decode_one(&mut f, bytes.clone()), u);
    let mut g = factory();
    let back = decode_one(&mut g, bytes);
    assert_eq!(describe_composite(&f, u), describe_composite(&g, back));
    assert_eq!(compare_dependency(f.get(u), g.get(back)), 0);
    assert!(g.get(back).needs_resolution());
    assert!(!g.get(back).is_incomplete());
}

#[test]
fn struct_encoding_has_fields_and_alignment() {
    let mut f = factory();
    let (outer, _, _) = outer_struct(&mut f);
    // an anonymous partial struct is written as a plain `<type>`, whose id is absent
    let p = f.get_type_partial_struct(outer, 0, 4).unwrap();
    let plain = encode_one(&f, p);
    let named = encode_one(&f, outer);
    assert!(named.len() > plain.len());
    // a typedef of a structure is a `<def>`
    let td = f.get_typedef(outer, "outer_t", 0, 0).unwrap();
    let def = encode_one(&f, td);
    assert!(def.len() < named.len());
    let mut g = factory();
    let inner = f.find_by_name("inner").unwrap();
    let ib = encode_one(&f, inner);
    decode_one(&mut g, ib);
    let ob = encode_one(&f, outer);
    let o = decode_one(&mut g, ob);
    let t = decode_one(&mut g, def.clone());
    assert_eq!(g.get(t).typedef(), Some(o));
    assert_eq!(g.get(t).name(), "outer_t");
    assert_eq!(g.get(t).as_struct().unwrap().fields.len(), 3);
    // decoding the typedef again finds the same one
    assert_eq!(decode_one(&mut g, def), t);
}

#[test]
fn partial_types_are_written_but_decode_as_atomic() {
    let mut f = factory();
    let (outer, _, _) = outer_struct(&mut f);
    let int4 = ty(&f, "int4");
    let float4 = ty(&f, "float4");
    let u = union_of(&mut f, "partu", &[("a", int4), ("b", float4)]);
    let pu = f.get_type_partial_union(u, 0, 4).unwrap();
    let ps = f.get_type_partial_struct(outer, 0, 4).unwrap();
    let m = arch64();
    let ctx = EncodeContext { spaces: &m, protos: &NoPrototypes };
    // a partial union records its offset and container; a partial struct has no override
    let bu = encode_with(|e| f.encode_type(pu, e, &ctx).unwrap());
    let bs = encode_with(|e| f.encode_type(ps, e, &ctx).unwrap());
    assert!(bu.len() > bs.len());
    // as in C++, `decodeTypeNoRef` reads the metatype attribute and hands the rest to `TypeBase`
    let mut g = factory();
    let back = decode_one(&mut g, bs);
    assert_eq!((g.get(back).metatype(), g.get(back).size()), (Metatype::PartialStruct, 4));
    assert!(matches!(g.get(back).kind(), DatatypeKind::Base));
    // an enumeration piece can't even be named in the stream
    let mut e = Datatype::new_enum(4, Metatype::EnumUint, "e4m").unwrap();
    e.id = hash_name("e4m");
    let e = f.find_add(e).unwrap();
    let pe = f.get_type_partial_enum(e, 1, 1).unwrap();
    let be = encode_with(|enc| f.encode_type(pe, enc, &ctx).unwrap());
    assert!(!be.is_empty());
    let mut g2 = factory();
    assert!(try_decode(&mut g2, be).is_err());
}

#[test]
fn pointer_rel_marshals_and_round_trips() {
    let mut f = factory();
    let int4 = ty(&f, "int4");
    let (s, ps) = rel_setup(&mut f);
    // ephemeral
    let r = f.get_type_pointer_rel(ps, int4, 4).unwrap();
    let bytes = encode_one(&f, r);
    assert_eq!(decode_one(&mut f, bytes.clone()), r);
    // formal
    let named = f.get_type_pointer_rel_named(8, s, int4, 1, 4, "myrel").unwrap();
    let nb = encode_one(&f, named);
    assert_eq!(decode_one(&mut f, nb.clone()), named);
    // a wide pointer
    let wide = f.get_type_pointer_rel_named(8, s, int4, 4, 4, "widerel").unwrap();
    let wb = encode_one(&f, wide);
    assert_eq!(decode_one(&mut f, wb.clone()), wide);
    // into a fresh factory with the structure in place
    let mut g = factory();
    let sb = encode_one(&f, s);
    let gs = decode_one(&mut g, sb);
    let gr = decode_one(&mut g, bytes);
    assert_eq!(g.get(gr).as_pointer_rel().unwrap().parent, gs);
    assert_eq!(describe_composite(&f, r).replace(&format!("{:x}", f.get(r).id()), ""), describe_composite(&g, gr).replace(&format!("{:x}", g.get(gr).id()), ""));
    let gn = decode_one(&mut g, nb);
    assert_eq!(describe_composite(&f, named), describe_composite(&g, gn));
    assert!(g.get(gn).is_formal_pointer_rel());
    assert!(g.get(gr).has_stripped());
    let gw = decode_one(&mut g, wb);
    assert_eq!(g.get(gw).as_pointer_rel().unwrap().ptr.wordsize, 4);
    // a zero offset is refused
    let m = arch64();
    let ctx = EncodeContext { spaces: &m, protos: &NoPrototypes };
    use crate::program::model::pcode::ids::{ATTRIB_CONTENT, ATTRIB_SIZE, ELEM_OFF};
    let bad = encode_with(|e| {
        e.open_element(ELEM_TYPE).unwrap();
        e.write_string(ATTRIB_NAME, "zerorel").unwrap();
        e.write_signed_integer(ATTRIB_SIZE, 8).unwrap();
        e.write_string(ATTRIB_METATYPE, "ptrrel").unwrap();
        f.encode_ref(int4, e, &ctx).unwrap();
        f.encode_ref(s, e, &ctx).unwrap();
        e.open_element(ELEM_OFF).unwrap();
        e.write_signed_integer(ATTRIB_CONTENT, 0).unwrap();
        e.close_element(ELEM_OFF).unwrap();
        e.close_element(ELEM_TYPE).unwrap();
    });
    let err = try_decode(&mut f, bad).unwrap_err();
    assert_eq!(err.to_string(), "For metatype=\"ptrstruct\", <off> tag must not be zero");
}

/// A `<type metatype="struct">` with the given fields `(name, offset)` of type `int4`.
fn struct_stream(f: &TypeFactory, name: &str, size: i64, fields: &[(&str, i64)]) -> Vec<u8> {
    use crate::program::model::pcode::ids::ATTRIB_SIZE;
    let m = arch64();
    let ctx = EncodeContext { spaces: &m, protos: &NoPrototypes };
    let int4 = ty(f, "int4");
    encode_with(|e| {
        e.open_element(ELEM_TYPE).unwrap();
        e.write_string(ATTRIB_NAME, name).unwrap();
        e.write_signed_integer(ATTRIB_SIZE, size).unwrap();
        e.write_string(ATTRIB_METATYPE, "struct").unwrap();
        for &(n, off) in fields {
            e.open_element(ELEM_FIELD).unwrap();
            e.write_string(ATTRIB_NAME, n).unwrap();
            e.write_signed_integer(ATTRIB_OFFSET, off).unwrap();
            f.encode_ref(int4, e, &ctx).unwrap();
            e.close_element(ELEM_FIELD).unwrap();
        }
        e.close_element(ELEM_TYPE).unwrap();
    })
}

#[test]
fn decoding_a_structure_checks_its_fields() {
    let f = factory();
    // well formed: alignment is derived from the fields, `ident` defaults to the offset
    let mut g = factory();
    let ok = decode_one(&mut g, struct_stream(&f, "okay", 8, &[("a", 0), ("b", 4)]));
    let s = g.get(ok);
    assert_eq!((s.size(), s.alignment(), s.align_size()), (8, 4, 8));
    assert!(!s.is_incomplete());
    assert_eq!(s.as_struct().unwrap().fields[1].ident, 4);
    assert!(g.find_warning(ok).is_empty());

    // overlapping fields are dropped with a warning
    let mut g = factory();
    let id = decode_one(&mut g, struct_stream(&f, "ovl", 8, &[("a", 0), ("b", 2), ("c", 4)]));
    let names: Vec<&str> = g.get(id).as_struct().unwrap().fields.iter().map(|x| x.name.as_str()).collect();
    assert_eq!(names, vec!["a", "c"]);
    assert_eq!(g.find_warning(id), "Struct \"ovl\": ignoring overlapping field \"b\"");
    let mut g = factory();
    let id = decode_one(&mut g, struct_stream(&f, "ovl2", 12, &[("a", 0), ("b", 2), ("c", 3), ("d", 8)]));
    assert_eq!(g.find_warning(id), "Struct \"ovl2\": ignoring multiple overlapping fields");

    // out of order
    let mut g = factory();
    let err = try_decode(&mut g, struct_stream(&f, "ooo", 8, &[("a", 4), ("b", 0)])).unwrap_err();
    assert_eq!(err.to_string(), "Fields are out of order");
    // a field that does not fit
    let mut g = factory();
    let err = try_decode(&mut g, struct_stream(&f, "big", 4, &[("a", 2)])).unwrap_err();
    assert_eq!(err.to_string(), "Field a does not fit in structure big");
    // a missing field name
    let mut g = factory();
    let err = try_decode(&mut g, struct_stream(&f, "nonm", 4, &[("", 0)])).unwrap_err();
    assert_eq!(err.to_string(), "name attribute must not be empty in <field> tag");
    // an unexpected child
    let m = arch64();
    let bytes = encode_with(|e| {
        use crate::program::model::pcode::ids::ATTRIB_SIZE;
        e.open_element(ELEM_TYPE).unwrap();
        e.write_string(ATTRIB_NAME, "weird").unwrap();
        e.write_signed_integer(ATTRIB_SIZE, 4).unwrap();
        e.write_string(ATTRIB_METATYPE, "struct").unwrap();
        e.open_element(ELEM_VAL).unwrap();
        e.close_element(ELEM_VAL).unwrap();
        e.close_element(ELEM_TYPE).unwrap();
    });
    let _ = m;
    let mut g = factory();
    let err = try_decode(&mut g, bytes).unwrap_err();
    assert_eq!(err.to_string(), "Expecting <field> or <bitfield>");

    // a size of zero is an old way of saying "incomplete"; no fields leave it incomplete
    let mut g = factory();
    let id = decode_one(&mut g, struct_stream(&f, "empty", 0, &[]));
    assert!(g.get(id).is_incomplete());
    // a structure defined twice differently is refused; defined twice the same is accepted
    let mut g = factory();
    let first = decode_one(&mut g, struct_stream(&f, "twice", 8, &[("a", 0), ("b", 4)]));
    assert_eq!(decode_one(&mut g, struct_stream(&f, "twice", 8, &[("a", 0), ("b", 4)])), first);
    let err = try_decode(&mut g, struct_stream(&f, "twice", 8, &[("a", 0), ("c", 4)])).unwrap_err();
    assert_eq!(err.to_string(), "Redefinition of structure: twice");
    // a stub is completed by the full definition
    let mut g = factory();
    let stub = decode_one(&mut g, struct_stream(&f, "stubbed", 8, &[]));
    assert!(g.get(stub).is_incomplete());
    let full = decode_one(&mut g, struct_stream(&f, "stubbed", 8, &[("a", 0), ("b", 4)]));
    assert_eq!(stub, full);
    assert!(!g.get(full).is_incomplete());
    assert_eq!(g.get(full).as_struct().unwrap().fields.len(), 2);
    // a name already used by another kind
    let mut g = factory();
    g.get_type_union("clash").unwrap();
    let err = try_decode(&mut g, struct_stream(&f, "clash", 4, &[("a", 0)])).unwrap_err();
    assert_eq!(err.to_string(), "Trying to redefine type: clash");
}

#[test]
fn decoding_a_union_checks_its_fields() {
    use crate::program::model::pcode::ids::ATTRIB_SIZE;
    let f = factory();
    let m = arch64();
    let ctx = EncodeContext { spaces: &m, protos: &NoPrototypes };
    let int4 = ty(&f, "int4");
    let stream = |name: &str, size: i64, fields: &[(&str, i64)]| {
        encode_with(|e| {
            e.open_element(ELEM_TYPE).unwrap();
            e.write_string(ATTRIB_NAME, name).unwrap();
            e.write_signed_integer(ATTRIB_SIZE, size).unwrap();
            e.write_string(ATTRIB_METATYPE, "union").unwrap();
            for &(n, off) in fields {
                e.open_element(ELEM_FIELD).unwrap();
                e.write_string(ATTRIB_NAME, n).unwrap();
                e.write_signed_integer(ATTRIB_OFFSET, off).unwrap();
                f.encode_ref(int4, e, &ctx).unwrap();
                e.close_element(ELEM_FIELD).unwrap();
            }
            e.close_element(ELEM_TYPE).unwrap();
        })
    };
    let mut g = factory();
    let u = decode_one(&mut g, stream("ud", 4, &[("a", 0), ("b", 0)]));
    assert_eq!((g.get(u).size(), g.get(u).alignment()), (4, 4));
    assert!(g.get(u).needs_resolution() && !g.get(u).is_incomplete());
    let err = try_decode(&mut g, stream("ud2", 4, &[("a", 2)])).unwrap_err();
    assert_eq!(err.to_string(), "Field a does not fit in union ud2");
    // empty: incomplete; a stub completed later
    let stub = decode_one(&mut g, stream("ud3", 4, &[]));
    assert!(g.get(stub).is_incomplete());
    let full = decode_one(&mut g, stream("ud3", 4, &[("a", 0)]));
    assert_eq!(full, stub);
    assert!(!g.get(full).is_incomplete());
    let err = try_decode(&mut g, stream("ud3", 4, &[("zzz", 0)])).unwrap_err();
    assert_eq!(err.to_string(), "Redefinition of union: ud3");
    g.get_type_struct("sclash").unwrap();
    let err = try_decode(&mut g, stream("sclash", 4, &[("a", 0)])).unwrap_err();
    assert_eq!(err.to_string(), "Trying to redefine type: sclash");
}

#[test]
fn print_and_name_helpers_for_composites() {
    let mut f = factory();
    let m = arch64();
    let (outer, _inner, arr) = outer_struct(&mut f);
    assert_eq!(f.raw_string(outer, &m), "outer");
    let p = f.get_type_partial_struct(outer, 8, 4).unwrap();
    assert_eq!(f.raw_string(p, &m), "outer[off=8,sz=4]");
    let int4 = ty(&f, "int4");
    let u = union_of(&mut f, "pr_u", &[("a", int4)]);
    let pu = f.get_type_partial_union(u, 2, 2).unwrap();
    assert_eq!(f.raw_string(pu, &m), "pr_u[off=2,sz=2]");
    let mut s = String::new();
    f.print_name_base(outer, &mut s).unwrap();
    assert_eq!(s, "o");
    let mut s = String::new();
    f.print_name_base(arr, &mut s).unwrap();
    assert_eq!(s, "ai");
    // an anonymous struct has no name
    assert_eq!(f.get(p).display_name(), "");
}

#[test]
fn destroying_and_clearing_composites() {
    let mut f = factory();
    let (outer, inner, _) = outer_struct(&mut f);
    f.destroy_type(outer).unwrap();
    assert!(f.try_get(outer).is_none());
    assert_eq!(f.find_by_name("outer"), None);
    assert_eq!(f.find_by_name("inner"), Some(inner));
    let before = f.len();
    f.clear_noncore();
    assert!(f.len() < before);
    assert_eq!(f.find_by_name("inner"), None);
    assert!(f.find_by_name("int4").is_some());
}

// ---------------------------------------------------------------------------------------------
// cast strategy
// ---------------------------------------------------------------------------------------------

fn strategies(f: &TypeFactory) -> (CastStrategy, CastStrategy) {
    (CastStrategy::new(CastLanguage::C, f), CastStrategy::new(CastLanguage::Java, f))
}

#[test]
fn cast_strategy_setup() {
    let f = factory();
    let (c, j) = strategies(&f);
    assert_eq!((c.language(), c.promote_size()), (CastLanguage::C, 4));
    assert_eq!(j.language(), CastLanguage::Java);
    let mut c2 = c.clone();
    let mut env = x86_64_env();
    env.stack_pointer_size = Some(2);
    let mut small = TypeFactory::new(env);
    small.setup_sizes();
    c2.set_type_factory(&small);
    assert_eq!(c2.promote_size(), 2);
    assert_eq!(IntPromotionCode::NoPromotion as i32, -1);
    assert_eq!(IntPromotionCode::UnknownPromotion as i32, 0);
    assert_eq!(IntPromotionCode::EitherExtension as i32, 3);
}

#[test]
fn cast_standard_basic_c() {
    let mut f = factory();
    let (c, _) = strategies(&f);
    let (int4, uint4, int8, void, unk4) =
        (ty(&f, "int4"), ty(&f, "uint4"), ty(&f, "int8"), ty(&f, "void"), ty(&f, "xunknown4"));
    let boolt = ty(&f, "bool");
    // equal: no cast
    assert_eq!(c.cast_standard(&f, int4, int4, false, false), None);
    // from void we must cast
    assert_eq!(c.cast_standard(&f, int4, void, false, false), Some(int4));
    // a change of size
    assert_eq!(c.cast_standard(&f, int8, int4, false, false), Some(int8));
    // signedness only matters if asked
    assert_eq!(c.cast_standard(&f, uint4, int4, false, false), None);
    assert_eq!(c.cast_standard(&f, uint4, int4, true, false), Some(uint4));
    assert_eq!(c.cast_standard(&f, int4, uint4, false, false), None);
    assert_eq!(c.cast_standard(&f, int4, uint4, true, false), Some(int4));
    assert_eq!(c.cast_standard(&f, uint4, boolt, true, false).is_some(), true); // sizes differ
    // unknown absorbs anything of the same size
    assert_eq!(c.cast_standard(&f, unk4, int4, true, true), None);
    assert_eq!(c.cast_standard(&f, int4, unk4, true, true), Some(int4));
    assert_eq!(c.cast_standard(&f, int4, unk4, false, true), None);
    // pointers and unsigned integers
    let p = f.get_type_pointer(8, int4, 1).unwrap();
    let u8_ = ty(&f, "uint8");
    assert_eq!(c.cast_standard(&f, u8_, p, false, false), None);
    assert_eq!(c.cast_standard(&f, u8_, p, false, true), Some(u8_));
    // a typedef of the same type is no cast
    let td = f.get_typedef(int4, "myint", 0, 0).unwrap();
    assert_eq!(c.cast_standard(&f, td, int4, true, true), None);
    assert_eq!(c.cast_standard(&f, int4, td, true, true), None);
    // partials act like undefined data
    let (outer, _, _) = outer_struct(&mut f);
    let part = f.get_type_partial_struct(outer, 0, 4).unwrap();
    assert_eq!(c.cast_standard(&f, part, int4, true, true), None);
    assert_eq!(c.cast_standard(&f, int4, part, true, true), Some(int4));
    assert_eq!(c.cast_standard(&f, int4, part, false, true), None);
}

#[test]
fn cast_standard_pointers_c() {
    let mut f = factory();
    let (c, _) = strategies(&f);
    let (int4, uint4, unk4, void) = (ty(&f, "int4"), ty(&f, "uint4"), ty(&f, "xunknown4"), ty(&f, "void"));
    let pi = f.get_type_pointer(8, int4, 1).unwrap();
    let pu = f.get_type_pointer(8, uint4, 1).unwrap();
    let pu_unk = f.get_type_pointer(8, unk4, 1).unwrap();
    let pv = f.get_type_pointer(8, void, 1).unwrap();
    // signedness of the pointed-to data matters for pointers
    assert_eq!(c.cast_standard(&f, pu, pi, false, false), Some(pu));
    assert_eq!(c.cast_standard(&f, pi, pu, false, false), Some(pi));
    // unknown pointed-to
    assert_eq!(c.cast_standard(&f, pu_unk, pi, false, false), None);
    assert_eq!(c.cast_standard(&f, pi, pu_unk, false, false), None);
    // void pointers
    assert_eq!(c.cast_standard(&f, pv, pi, false, false), None);
    assert_eq!(c.cast_standard(&f, pi, pv, false, false), None);
    // pointers to enumerations: the enumeration is an unsigned integer here
    let e = f.get_type_enum("cast_enum").unwrap();
    let pe = f.get_type_pointer(8, e, 1).unwrap();
    let uint8 = ty(&f, "uint8");
    let puint8 = f.get_type_pointer(8, uint8, 1).unwrap();
    assert_eq!(c.cast_standard(&f, puint8, pe, false, false), None);
    // different word sizes always cast
    let pw = f.get_type_pointer(8, int4, 2).unwrap();
    assert_eq!(c.cast_standard(&f, pw, pi, false, false), Some(pw));
    // different address spaces cast, but a missing space on one side doesn't
    let m = arch64();
    let ps1 = f.get_type_pointer_with_space(&m, int4, STACK, "stk").unwrap();
    let ps2 = f.get_type_pointer_with_space(&m, int4, RAM, "rm").unwrap();
    assert_eq!(c.cast_standard(&f, ps1, ps2, false, false), Some(ps1));
    assert_eq!(c.cast_standard(&f, ps1, pi, false, false), None);
    // pointers to structures with different sizes of target
    let (outer, inner, _) = outer_struct(&mut f);
    let po = f.get_type_pointer(8, outer, 1).unwrap();
    let pin = f.get_type_pointer(8, inner, 1).unwrap();
    assert_eq!(c.cast_standard(&f, po, pin, false, false), Some(po));
    // pointer to pointer
    let ppi = f.get_type_pointer(8, pi, 1).unwrap();
    let ppu = f.get_type_pointer(8, pu, 1).unwrap();
    assert_eq!(c.cast_standard(&f, ppu, ppi, false, false), Some(ppu));
}

#[test]
fn cast_standard_enum_and_code() {
    let mut f = factory();
    let (c, j) = strategies(&f);
    let (int8, uint8) = (ty(&f, "int8"), ty(&f, "uint8"));
    let e = f.get_type_enum("c_enum").unwrap();
    assert_eq!(f.get(e).size(), 8);
    // an enumeration is an unsigned integer for the purposes of casting
    assert_eq!(c.cast_standard(&f, e, int8, false, false), None);
    assert_eq!(c.cast_standard(&f, e, int8, true, false), Some(e));
    assert_eq!(c.cast_standard(&f, e, uint8, true, false), None);
    assert_eq!(c.cast_standard(&f, int8, e, true, false), Some(int8));
    // generic code against code with a prototype
    let code = f.get_type_code().unwrap();
    let proto = ProtoRef {
        id: ProtoId(1),
        summary: ProtoSummary { model_name: None, comparable_flags: 0, params: vec![], output: None },
    };
    let fnty = f.get_type_code_with_prototype(proto).unwrap();
    assert_ne!(code, fnty);
    // sizes: the prototype'd code type is a (variable length) 1 byte object
    assert_eq!(c.cast_standard(&f, code, fnty, false, false), None);
    assert_eq!(c.cast_standard(&f, fnty, code, false, false), None);
    let pro2 = ProtoRef {
        id: ProtoId(2),
        summary: ProtoSummary { model_name: Some("m".into()), comparable_flags: 0, params: vec![], output: None },
    };
    let fn2 = f.get_type_code_with_prototype(pro2).unwrap();
    assert_eq!(c.cast_standard(&f, fnty, fn2, false, false), Some(fnty));
    assert_eq!(j.cast_standard(&f, fnty, fn2, false, false), Some(fnty));
    assert_eq!(j.cast_standard(&f, fnty, code, false, false), None);
}

#[test]
fn cast_standard_java() {
    let mut f = factory();
    let (_, j) = strategies(&f);
    let (int4, uint4, int8, void, unk4) =
        (ty(&f, "int4"), ty(&f, "uint4"), ty(&f, "int8"), ty(&f, "void"), ty(&f, "xunknown4"));
    assert_eq!(j.cast_standard(&f, int4, int4, true, true), None);
    // any pointer on either side: no cast
    let p = f.get_type_pointer(8, int4, 1).unwrap();
    let pu = f.get_type_pointer(8, uint4, 1).unwrap();
    assert_eq!(j.cast_standard(&f, p, pu, true, true), None);
    assert_eq!(j.cast_standard(&f, int8, p, true, true), None);
    // void in either position: no cast (unlike C, which casts from void)
    assert_eq!(j.cast_standard(&f, int4, void, true, true), None);
    assert_eq!(j.cast_standard(&f, void, int4, true, true), None);
    // change of size
    assert_eq!(j.cast_standard(&f, int8, int4, false, false), Some(int8));
    // signedness
    assert_eq!(j.cast_standard(&f, uint4, int4, false, false), None);
    assert_eq!(j.cast_standard(&f, uint4, int4, true, false), Some(uint4));
    assert_eq!(j.cast_standard(&f, int4, uint4, true, false), Some(int4));
    assert_eq!(j.cast_standard(&f, unk4, int4, true, true), None);
    assert_eq!(j.cast_standard(&f, int4, unk4, true, true), Some(int4));
    let boolt = ty(&f, "bool");
    let int1 = ty(&f, "int1");
    assert_eq!(j.cast_standard(&f, int1, boolt, true, false), None);
}

#[test]
fn subpiece_and_extension_casts() {
    let mut f = factory();
    let (c, j) = strategies(&f);
    let (int4, int8, uint4, uint8, float4) =
        (ty(&f, "int4"), ty(&f, "int8"), ty(&f, "uint4"), ty(&f, "uint8"), ty(&f, "float4"));
    // SUBPIECE: only a truncation of the low bytes of integer-like data
    assert!(c.is_subpiece_cast(&f, int4, int8, 0));
    assert!(!c.is_subpiece_cast(&f, int4, int8, 4));
    assert!(c.is_subpiece_cast(&f, float4, uint8, 0));
    assert!(!c.is_subpiece_cast(&f, int4, ty(&f, "float8"), 0));
    assert!(!c.is_subpiece_cast(&f, ty(&f, "bool"), int8, 0));
    assert!(!c.is_subpiece_cast(&f, int4, ty(&f, "bool"), 0));
    // a pointer: a far to near pointer is a cast, a pointer to a float is not
    let p8 = f.get_type_pointer(8, int4, 1).unwrap();
    let p4 = f.get_type_pointer(4, int4, 1).unwrap();
    assert!(c.is_subpiece_cast(&f, p4, p8, 0));
    assert!(c.is_subpiece_cast(&f, int4, p8, 0));
    assert!(!c.is_subpiece_cast(&f, float4, p8, 0));
    assert!(!c.is_subpiece_cast(&f, p8, p8, 0));
    // partials count as inputs
    let (outer, _, _) = outer_struct(&mut f);
    let part = f.get_type_partial_struct(outer, 0, 8).unwrap();
    assert!(c.is_subpiece_cast(&f, int4, part, 0));
    assert!(!c.is_subpiece_cast(&f, int4, outer, 0));
    // endian-aware: the offset counts from the other end for big endian memory
    assert!(c.is_subpiece_cast_endian(&f, int4, int8, 0, false));
    assert!(!c.is_subpiece_cast_endian(&f, int4, int8, 0, true));
    assert!(c.is_subpiece_cast_endian(&f, int4, int8, 7, true));
    assert!(!c.is_subpiece_cast_endian(&f, int4, int8, 7, false));
    assert!(j.is_subpiece_cast(&f, int4, int8, 0));
    // sign extension: the input must be signed
    assert!(c.is_sext_cast(&f, int8, int4));
    assert!(c.is_sext_cast(&f, uint8, int4));
    assert!(!c.is_sext_cast(&f, int8, uint4));
    assert!(c.is_sext_cast(&f, int8, ty(&f, "bool")));
    assert!(!c.is_sext_cast(&f, float4, int4));
    assert!(!c.is_sext_cast(&f, int8, float4));
    // zero extension: the input must be unsigned
    assert!(c.is_zext_cast(&f, int8, uint4));
    assert!(c.is_zext_cast(&f, uint8, ty(&f, "bool")));
    assert!(!c.is_zext_cast(&f, int8, int4));
    assert!(!c.is_zext_cast(&f, float4, uint4));
    // Java: only small unsigned types and bool (and char) are zero extension casts
    let (uint1, uint2, int1, int2) = (ty(&f, "uint1"), ty(&f, "uint2"), ty(&f, "int1"), ty(&f, "int2"));
    assert!(j.is_zext_cast(&f, int4, uint1));
    assert!(!j.is_zext_cast(&f, int4, int1), "a byte extends with sign");
    assert!(!j.is_zext_cast(&f, int4, uint2), "so does a short");
    assert!(!j.is_zext_cast(&f, int4, int2));
    assert!(j.is_zext_cast(&f, int4, ty(&f, "wchar2")), "except a char");
    assert!(j.is_zext_cast(&f, int4, ty(&f, "bool")));
    assert!(!j.is_zext_cast(&f, int8, uint4), "ints and longs are never zext casts");
    assert!(!j.is_zext_cast(&f, float4, uint1));
    assert!(!j.is_zext_cast(&f, int4, float4));
    // the sign extension rule is shared
    assert!(j.is_sext_cast(&f, int8, int4));
}

// ---------------------------------------------------------------------------------------------
// 12.2: nearest arrayed component, array slack, smallest container, `isOffsetValid`
// ---------------------------------------------------------------------------------------------

/// `struct s2 { int4 pad; int4 a[4]; int4 tail; }`: `a` at 4 (size 16), `tail` at 20, size 24.
fn arrayed_struct(f: &mut TypeFactory) -> (TypeId, TypeId) {
    let int4 = ty(f, "int4");
    let arr = f.get_type_array(4, int4).unwrap();
    let s2 = struct_of(f, "s2", &[("pad", int4), ("a", arr), ("tail", int4)]);
    (s2, arr)
}

#[test]
fn nearest_component_forward_and_backward_report_distance_offset_and_element_size() {
    let mut f = factory();
    let (s2, arr) = arrayed_struct(&mut f);
    let int4 = ty(&f, "int4");
    // the array `a` starts 4 bytes ahead of offset 0
    assert_eq!(f.nearest_component_forward(s2, 0), Some(Nearest { distance: 4, offset: -4, el_size: 4 }));
    // ... and ends 4 bytes behind offset 24 (the end of the structure, so past `tail`)
    assert_eq!(f.nearest_component_backward(s2, 24), Some(Nearest { distance: 4, offset: 20, el_size: 4 }));
    // an array is in range (distance 0) up to its end, then the distance is what is left
    assert_eq!(f.nearest_component_backward(arr, 8), Some(Nearest { distance: 0, offset: 8, el_size: 4 }));
    assert_eq!(f.nearest_component_backward(arr, 16), Some(Nearest { distance: 0, offset: 16, el_size: 4 }));
    assert_eq!(f.nearest_component_backward(arr, 20), Some(Nearest { distance: 4, offset: 20, el_size: 4 }));
    assert_eq!(f.nearest_component_backward(arr, -1), None); // before the array
    assert_eq!(f.nearest_component_forward(arr, 1), None); // in the middle of the array
    assert_eq!(f.nearest_component_forward(arr, -8), Some(Nearest { distance: 8, offset: -8, el_size: 4 }));
    // no limit on how far: 12.2 leaves that to the caller
    assert_eq!(f.nearest_component_forward(arr, -5000).map(|n| n.distance), Some(5000));
    // atomic types have none
    assert_eq!(f.nearest_component_forward(int4, 0), None);
    assert_eq!(f.nearest_component_backward(int4, 4), None);
    // a union tries its fields in turn
    let u = union_of(&mut f, "nu", &[("x", int4), ("y", arr)]);
    assert_eq!(f.nearest_component_forward(u, 0), Some(Nearest { distance: 0, offset: 0, el_size: 4 }));
    assert_eq!(f.nearest_component_backward(u, 20), Some(Nearest { distance: 4, offset: 20, el_size: 4 }));
}

#[test]
fn nearest_arrayed_component_prefers_the_array_the_hint_names() {
    let mut f = factory();
    let (int2, int4) = (ty(&f, "int2"), ty(&f, "int4"));
    let a4 = f.get_type_array(2, int4).unwrap(); // 8 bytes of int4
    let a2 = f.get_type_array(4, int2).unwrap(); // 8 bytes of int2
    // a4 at 0, a pad word at 8, a2 at 12
    let s3 = struct_of(&mut f, "s3", &[("a", a4), ("pad", int4), ("b", a2)]);
    // offset 8: an array ends exactly here, another begins 4 bytes later
    assert_eq!(f.nearest_component_backward(s3, 8), Some(Nearest { distance: 0, offset: 8, el_size: 4 }));
    assert_eq!(f.nearest_component_forward(s3, 8), Some(Nearest { distance: 4, offset: -4, el_size: 2 }));
    // different element sizes: the hint decides
    assert_eq!(f.nearest_arrayed_component(s3, 8, 2).unwrap(), Some(-4));
    assert_eq!(f.nearest_arrayed_component(s3, 8, 4).unwrap(), Some(8));
    // a hint of 1 says nothing: the closer array wins
    assert_eq!(f.nearest_arrayed_component(s3, 8, 1).unwrap(), Some(8));
    assert_eq!(f.nearest_arrayed_component(s3, 8, 3).unwrap(), Some(8));
    // only one side has an array
    let t = struct_of(&mut f, "t", &[("pad", int4), ("b", a2)]);
    assert_eq!(f.nearest_arrayed_component(t, 0, 1).unwrap(), Some(-4));
    // neither side does
    let plain = struct_of(&mut f, "plain", &[("p", int4), ("q", int4)]);
    assert_eq!(f.nearest_arrayed_component(plain, 4, 1).unwrap(), None);
}

#[test]
fn array_slack_is_an_array_or_one_in_the_direction_of_the_offset() {
    let mut f = factory();
    let (s2, arr) = arrayed_struct(&mut f);
    let int4 = ty(&f, "int4");
    assert!(f.test_for_array_slack(arr, 100));
    assert!(f.test_for_array_slack(s2, -2)); // the array is ahead
    assert!(f.test_for_array_slack(s2, 30)); // the array is behind
    assert!(!f.test_for_array_slack(int4, 5));
    assert!(!f.test_for_array_slack(int4, -5));
    let plain = struct_of(&mut f, "plain2", &[("p", int4), ("q", int4)]);
    assert!(!f.test_for_array_slack(plain, 20));
}

#[test]
fn find_smallest_container_walks_down_while_the_range_still_fits() {
    let mut f = factory();
    let (s2, arr) = arrayed_struct(&mut f);
    let int4 = ty(&f, "int4");
    assert_eq!(f.find_smallest_container(s2, 4, 4).unwrap(), (int4, 0)); // down to the first element
    assert_eq!(f.find_smallest_container(s2, 4, 8).unwrap(), (arr, 0)); // two elements: the array
    assert_eq!(f.find_smallest_container(s2, 6, 4).unwrap(), (arr, 2)); // straddles two elements
    assert_eq!(f.find_smallest_container(s2, 4, 64).unwrap(), (s2, 4)); // fits nowhere smaller
    assert_eq!(f.find_smallest_container(int4, 0, 4).unwrap(), (int4, 0));
}

#[test]
fn offset_validity_per_kind_of_data_type() {
    let mut f = factory();
    let (s2, arr) = arrayed_struct(&mut f);
    let int4 = ty(&f, "int4");
    // an array: only offset 0, multiplier smaller than the array
    assert!(f.is_offset_valid(arr, 0, 0, 0).unwrap());
    assert!(f.is_offset_valid(arr, 0, 99, 15).unwrap());
    assert!(!f.is_offset_valid(arr, 4, 0, 0).unwrap());
    assert!(!f.is_offset_valid(arr, 0, 0, 16).unwrap());
    // a structure: the offset must start a component, the extra stay in it or be array slack
    assert!(f.is_offset_valid(s2, 4, 3, 0).unwrap());
    assert!(f.is_offset_valid(s2, 4, 40, 0).unwrap()); // `a` is an array
    assert!(!f.is_offset_valid(s2, 5, 0, 0).unwrap());
    assert!(!f.is_offset_valid(s2, 0, 4, 0).unwrap()); // `pad` has no room for 4 more
    assert!(!f.is_offset_valid(s2, 0, 0, 24).unwrap()); // multiplier as big as the structure
    // code: any non-negative extra
    let code = f.get_type_code().unwrap();
    assert!(f.is_offset_valid(code, 0, 0, 0).unwrap());
    assert!(!f.is_offset_valid(code, 0, -1, 0).unwrap());
    // anything else has no components, a union among them
    let u = union_of(&mut f, "vu", &[("a", int4)]);
    assert!(!f.is_offset_valid(u, 0, 0, 0).unwrap());
    assert!(!f.is_offset_valid(int4, 0, 0, 0).unwrap());
    // a spacebase needs the symbol table
    let sb = f.get_type_spacebase(STACK, crate::decompiler::core::address::Address::invalid()).unwrap();
    assert!(f.is_offset_valid(sb, 0, 0, 0).is_err());
}
