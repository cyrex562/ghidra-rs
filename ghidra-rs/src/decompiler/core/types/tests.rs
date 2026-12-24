//! Tests of the core data-type layer.
//!
//! Ported from `unittests/testtypes.cc`: `type_ordering`, `enum_matching`, `enum_matching2`
//! (the parts that need only the kinds of this slice; the `cast_*` and structure cases belong to
//! D3b, see the list at the bottom of this file), plus tests of interning, core type setup,
//! hashing and marshalling.

use std::collections::BTreeMap;

use crate::decompiler::core::address::{Address, VarnodeData};
use crate::decompiler::core::error::CoreResult;
use crate::decompiler::core::space::{space_flags as sfl, AddrSpace, SpaceId};
use crate::decompiler::core::space_manager::{AddrSpaceManager, NoRegisters};
use crate::program::model::pcode::decoder::Decoder;
use crate::program::model::pcode::encoder::Encoder;
use crate::program::model::pcode::ids::{
    ATTRIB_ALIGNMENT, ATTRIB_SIGNED, ATTRIB_SIZE, ATTRIB_VALUE, ELEM_CHAR_SIZE,
    ELEM_DATA_ORGANIZATION, ELEM_ENTRY, ELEM_ENUM, ELEM_INTEGER_SIZE, ELEM_LONG_SIZE,
    ELEM_POINTER_SIZE, ELEM_PROTOTYPE, ELEM_SIZE_ALIGNMENT_MAP, ELEM_WCHAR_SIZE,
};
use crate::program::model::pcode::packed::{PackedDecode, PackedEncode};

use super::codec::{DecodeContext, EncodeContext, NoPrototypes, PrototypeCodec};
use super::datatype::{
    compare_dependency, decode_integer_format, encode_integer_format, hash_name, hash_size,
    type_flags as fl, Datatype, DatatypeKind, ProtoId, ProtoRef, ProtoSummary, TypeId,
};
use super::enumtype::{assign_enum_values, Representation};
use super::factory::{CoreTypeSet, FarPointer, TypeEnvironment, TypeFactory};
use super::metatype::{Metatype, SubMetatype, TypeClass};

mod composite;

const RAM: SpaceId = SpaceId(2);
const REG: SpaceId = SpaceId(3);
const UNIQ: SpaceId = SpaceId(4);
const STACK: SpaceId = SpaceId(5);

/// A little endian 64-bit architecture's spaces: const, OTHER, ram, register, unique, stack.
fn arch64() -> AddrSpaceManager {
    let mut m = AddrSpaceManager::new();
    m.insert_space(AddrSpace::constant()).unwrap();
    m.insert_space(AddrSpace::other()).unwrap();
    m.insert_space(AddrSpace::processor("ram", false, 8, 1, RAM, sfl::HAS_PHYSICAL, 1, 1))
        .unwrap();
    m.insert_space(AddrSpace::processor("register", false, 4, 1, REG, sfl::HAS_PHYSICAL, 0, 0))
        .unwrap();
    m.insert_space(AddrSpace::unique(UNIQ, false, 0)).unwrap();
    let ram = m.space(RAM).clone();
    m.insert_space(AddrSpace::space_base("stack", STACK, 8, &ram, 0, true, false)).unwrap();
    m.add_spacebase_pointer(STACK, VarnodeData::new(REG, 0x20, 8), 8, true).unwrap();
    m.set_default_code_space(RAM).unwrap();
    m.set_default_data_space(RAM).unwrap();
    m
}

/// The environment of x86:LE:64 (the architecture `testtypes.cc` builds).
fn x86_64_env() -> TypeEnvironment {
    TypeEnvironment {
        big_endian: false,
        default_size: 8,
        default_data_addr_size: 8,
        stack_pointer_size: Some(8),
        far_pointer: None,
        max_basetype_size: 10,
    }
}

fn factory_with(env: TypeEnvironment) -> TypeFactory {
    let mut f = TypeFactory::new(env);
    f.setup_sizes();
    f.setup_core_types(CoreTypeSet::Sleigh).unwrap();
    f
}

fn factory() -> TypeFactory {
    factory_with(x86_64_env())
}

fn ty(f: &TypeFactory, name: &str) -> TypeId {
    f.find_by_name(name).unwrap_or_else(|| panic!("no type named {name}"))
}

/// Parse the tiny subset of C declarations `testtypes.cc` needs: `name` or `name *`.
fn parse(f: &mut TypeFactory, text: &str) -> TypeId {
    let mut text = text.trim();
    let mut stars = 0;
    while let Some(rest) = text.strip_suffix('*') {
        stars += 1;
        text = rest.trim_end();
    }
    let mut id = ty(f, text);
    for _ in 0..stars {
        id = f.get_type_pointer(8, id, 1).unwrap();
    }
    id
}

fn encode_with<F: FnOnce(&mut PackedEncode<Vec<u8>>)>(f: F) -> Vec<u8> {
    let mut enc = PackedEncode::new(Vec::<u8>::new());
    f(&mut enc);
    enc.into_inner()
}

// ---------------------------------------------------------------------------------------------
// Metatype
// ---------------------------------------------------------------------------------------------

#[test]
fn metatype_numeric_layout_matches_cpp() {
    use Metatype::*;
    for (m, n) in [
        (PartialUnion, 0),
        (PartialStruct, 1),
        (PartialEnum, 2),
        (Union, 3),
        (Struct, 4),
        (EnumInt, 5),
        (EnumUint, 6),
        (Array, 7),
        (PtrRel, 8),
        (Ptr, 9),
        (Float, 10),
        (Code, 11),
        (Bool, 12),
        (Uint, 13),
        (Int, 14),
        (Unknown, 15),
        (Spacebase, 16),
        (Void, 17),
    ] {
        assert_eq!(m.index(), n, "{m:?}");
        assert_eq!(Metatype::ALL[n], m);
    }
    assert!(Metatype::Array < Metatype::Ptr);
    assert!(Metatype::Void > Metatype::Spacebase);
}

#[test]
fn base2sub_table_matches_cpp() {
    use SubMetatype as S;
    let expected = [
        S::PartialUnion,
        S::PartialStruct,
        S::UintPartialEnum,
        S::Union,
        S::Struct,
        S::IntEnum,
        S::UintEnum,
        S::Array,
        S::PtrRel,
        S::Ptr,
        S::Float,
        S::Code,
        S::Bool,
        S::UintPlain,
        S::IntPlain,
        S::Unknown,
        S::Spacebase,
        S::Void,
    ];
    for (m, e) in Metatype::ALL.iter().zip(expected) {
        assert_eq!(m.base_submeta(), e, "{m:?}");
    }
    assert_eq!(SubMetatype::Void as u8, 23);
    assert_eq!(SubMetatype::PartialUnion as u8, 0);
    assert_eq!(SubMetatype::IntChar as u8, 19);
}

#[test]
fn metatype_names_round_trip() {
    for m in Metatype::ALL {
        if m == Metatype::PartialEnum {
            // metatype2string knows it but string2metatype does not
            assert_eq!(m.name(), "partenum");
            assert!(Metatype::from_name("partenum").is_err());
            continue;
        }
        assert_eq!(Metatype::from_name(m.name()).unwrap(), m);
    }
    let err = Metatype::from_name("bogus").unwrap_err();
    assert_eq!(err.to_string(), "Unknown metatype: bogus");
}

#[test]
fn type_classes() {
    assert_eq!(Metatype::Float.type_class(), TypeClass::Float);
    assert_eq!(Metatype::Ptr.type_class(), TypeClass::Ptr);
    assert_eq!(Metatype::Int.type_class(), TypeClass::General);
    assert_eq!(TypeClass::from_name("pointer").unwrap(), TypeClass::Ptr);
    assert_eq!(TypeClass::from_name("ptr").unwrap(), TypeClass::Ptr);
    assert_eq!(TypeClass::from_name("unknown").unwrap(), TypeClass::General);
    assert_eq!(TypeClass::from_name("class3").unwrap().value(), 102);
    assert_eq!(TypeClass::from_name("hiddenret").unwrap().value(), 3);
    assert!(TypeClass::from_name("nonsense").is_err());
}

// ---------------------------------------------------------------------------------------------
// Hashing and formats
// ---------------------------------------------------------------------------------------------

#[test]
fn hash_name_vectors() {
    // Reference values computed from a transcription of `Datatype::hashName`.
    assert_eq!(hash_name(""), 0xc000_0000_0000_007b);
    assert_eq!(hash_name("a"), 0xc000_0000_0000_7b61);
    assert_eq!(hash_name("void"), 0xc0fe_ab85_23c4_97cf);
    assert_eq!(hash_name("int4"), 0xc000_fe2e_c290_219f);
    assert_eq!(hash_name("myint4"), 0xc07b_932c_c290_219f);
    assert_eq!(hash_name("char"), 0xc000_fed0_6368_9fd9);
    assert_eq!(hash_name("xunknown1"), 0xf56e_6b6d_9089_e9a9);
    assert_eq!(hash_name("uint8"), 0xc000_8520_c290_2193);
    // A byte at or above 0x80 is a negative `char` in C++ and so is subtracted
    assert_eq!(hash_name("ab\u{e9}"), 0xc000_fed0_9fc8_c2a9);
    // Every hashed id carries the name-hash header bits
    for n in ["x", "struct_with_long_name", "wchar4"] {
        assert_eq!(hash_name(n) >> 62, 3);
    }
}

#[test]
fn hash_size_vectors_and_reversibility() {
    assert_eq!(hash_size(0, 1), 0x9825_1033_aecb_abaf);
    assert_eq!(hash_size(hash_name("int4"), 4), 0xa094_bee0_79be_8f23);
    assert_eq!(hash_size(0xc000_0000_0000_7b61, 16), 0x4251_033a_ecba_c191);
    assert_eq!(hash_size(7, 0), 7);
    for size in [1, 4, 16, 1000, i32::MAX] {
        let id = hash_name("variable");
        assert_eq!(hash_size(hash_size(id, size), size), id);
    }
}

#[test]
fn integer_formats() {
    for (s, v) in [("hex", 1), ("dec", 2), ("oct", 3), ("bin", 4), ("char", 5)] {
        assert_eq!(encode_integer_format(s).unwrap(), v);
        assert_eq!(decode_integer_format(v).unwrap(), s);
    }
    assert!(encode_integer_format("roman").is_err());
    assert!(decode_integer_format(0).is_err());
    assert!(decode_integer_format(6).is_err());
}

// ---------------------------------------------------------------------------------------------
// Core type setup (x86-64)
// ---------------------------------------------------------------------------------------------

#[test]
fn sizes_for_x86_64() {
    let f = factory();
    assert_eq!(f.size_of_int(), 4); // stack pointer is 8 bytes; "int" is capped at 4
    assert_eq!(f.size_of_long(), 8);
    assert_eq!(f.size_of_char(), 1);
    assert_eq!(f.size_of_wchar(), 2);
    assert_eq!(f.size_of_pointer(), 8);
    assert_eq!(f.size_of_alt_pointer(), 0);
    assert_eq!(f.enum_size(), 8);
    assert_eq!(f.enum_metatype(), Metatype::EnumUint);
    assert_eq!(f.get_alignment(8).unwrap(), 8);
    assert_eq!(f.get_alignment(3).unwrap(), 2);
    assert_eq!(f.get_alignment(100).unwrap(), 8); // beyond the map: the last entry
    assert_eq!(f.get_primitive_align_size(5).unwrap(), 8);
    assert_eq!(f.get_primitive_align_size(3).unwrap(), 4);
    assert_eq!(f.get_primitive_align_size(16).unwrap(), 16);
}

#[test]
fn sizes_on_a_small_architecture() {
    let mut env = x86_64_env();
    env.stack_pointer_size = Some(2);
    env.default_data_addr_size = 2;
    env.default_size = 2;
    let mut f = TypeFactory::new(env);
    f.setup_sizes();
    assert_eq!(f.size_of_int(), 2);
    assert_eq!(f.size_of_long(), 2);
    assert_eq!(f.size_of_pointer(), 2);
    let mut env = x86_64_env();
    env.stack_pointer_size = Some(4);
    let mut f = TypeFactory::new(env);
    f.setup_sizes();
    assert_eq!(f.size_of_int(), 4);
    assert_eq!(f.size_of_long(), 8); // long is 8 when int is 4
    let mut env = x86_64_env();
    env.stack_pointer_size = None;
    let mut f = TypeFactory::new(env);
    f.setup_sizes();
    assert_eq!(f.size_of_int(), 1);
}

#[test]
fn alignment_map_must_be_initialised() {
    let f = TypeFactory::new(x86_64_env());
    let err = f.get_alignment(4).unwrap_err();
    assert_eq!(err.to_string(), "TypeFactory alignment map not initialized");
    let mut f = TypeFactory::new(x86_64_env());
    assert!(f.get_base(4, Metatype::Int).is_err());
}

#[test]
fn environment_from_spaces() {
    let m = arch64();
    let env = TypeEnvironment::from_spaces(&m).unwrap();
    assert_eq!(
        env,
        TypeEnvironment {
            big_endian: false,
            default_size: 8,
            default_data_addr_size: 8,
            stack_pointer_size: Some(8),
            far_pointer: None,
            max_basetype_size: 10,
        }
    );
    assert!(TypeEnvironment::from_spaces(&AddrSpaceManager::new()).is_err());
}

#[test]
fn core_types_sleigh_set() {
    let f = factory();
    // 22 core types are installed
    assert_eq!(f.len(), 22);
    for name in [
        "void", "bool", "uint1", "uint2", "uint4", "uint8", "int1", "int2", "int4", "int8",
        "float4", "float8", "float10", "float16", "xunknown1", "xunknown2", "xunknown4",
        "xunknown8", "code", "char", "wchar2", "wchar4",
    ] {
        let id = ty(&f, name);
        let dt = f.get(id);
        assert!(dt.is_core_type(), "{name}");
        assert_eq!(dt.id(), hash_name(name), "{name}");
        assert_eq!(dt.display_name(), name);
    }
    let int4 = f.get(ty(&f, "int4"));
    assert_eq!((int4.size(), int4.metatype(), int4.submeta()), (4, Metatype::Int, SubMetatype::IntPlain));
    assert_eq!((int4.alignment(), int4.align_size()), (4, 4));
    let float10 = f.get(ty(&f, "float10"));
    assert_eq!((float10.alignment(), float10.align_size()), (8, 16)); // beyond the map: rounds up
    let ch = f.get(ty(&f, "char"));
    assert_eq!((ch.size(), ch.metatype(), ch.submeta()), (1, Metatype::Int, SubMetatype::IntChar));
    assert!(ch.is_ascii() && ch.is_char_print());
    let w2 = f.get(ty(&f, "wchar2"));
    assert_eq!(w2.submeta(), SubMetatype::IntUnicode);
    assert!(w2.is_utf16() && !w2.is_utf32() && w2.is_char_print());
    let w4 = f.get(ty(&f, "wchar4"));
    assert!(w4.is_utf32() && !w4.is_utf16());
    let void = f.get(ty(&f, "void"));
    assert_eq!((void.size(), void.metatype(), void.alignment()), (0, Metatype::Void, 1));
    let code = f.get(ty(&f, "code"));
    assert_eq!((code.size(), code.metatype()), (1, Metatype::Code));
    assert!(!code.is_incomplete());
}

#[test]
fn core_types_ghidra_set() {
    let mut f = TypeFactory::new(x86_64_env());
    f.setup_sizes();
    f.setup_core_types(CoreTypeSet::Ghidra).unwrap();
    assert_eq!(f.len(), 21);
    for name in ["byte", "qword", "sdword", "undefined4", "wchar", "float"] {
        assert!(f.find_by_name(name).is_some(), "{name}");
    }
    assert_eq!(f.get_base(4, Metatype::Int).unwrap(), ty(&f, "sdword"));
    assert_eq!(f.get_base(2, Metatype::Unknown).unwrap(), ty(&f, "undefined2"));
}

#[test]
fn type_cache_prefers_char_and_serves_get_base() {
    let mut f = factory();
    assert_eq!(f.get_base(4, Metatype::Int).unwrap(), ty(&f, "int4"));
    assert_eq!(f.get_base(8, Metatype::Uint).unwrap(), ty(&f, "uint8"));
    assert_eq!(f.get_base(4, Metatype::Float).unwrap(), ty(&f, "float4"));
    assert_eq!(f.get_base(10, Metatype::Float).unwrap(), ty(&f, "float10"));
    assert_eq!(f.get_base(16, Metatype::Float).unwrap(), ty(&f, "float16"));
    assert_eq!(f.get_base(1, Metatype::Bool).unwrap(), ty(&f, "bool"));
    assert_eq!(f.get_base(4, Metatype::Unknown).unwrap(), ty(&f, "xunknown4"));
    assert_eq!(f.get_base(1, Metatype::Code).unwrap(), ty(&f, "code"));
    assert_eq!(f.get_type_code().unwrap(), ty(&f, "code"));
    assert_eq!(f.get_type_void().unwrap(), ty(&f, "void"));
    // A plain 1-byte integer is the character type...
    assert_eq!(f.get_base(1, Metatype::Int).unwrap(), ty(&f, "char"));
    // ... unless a character is unwanted
    assert_eq!(f.get_base_no_char(1, Metatype::Int).unwrap(), ty(&f, "int1"));
    assert_eq!(f.get_base_no_char(4, Metatype::Int).unwrap(), ty(&f, "int4"));
    assert_eq!(f.get_base(1, Metatype::Uint).unwrap(), ty(&f, "uint1"));
    assert_eq!(f.get_type_char_sized(1).unwrap(), ty(&f, "char"));
    assert_eq!(f.get_type_char_sized(2).unwrap(), ty(&f, "wchar2"));
    assert_eq!(f.get_type_char_sized(4).unwrap(), ty(&f, "wchar4"));
    assert!(f.get_type_char_sized(3).is_err());
    assert!(f.get_type_char_sized(5).is_err());
    assert!(f.get_type_char_sized(-1).is_err());
}

#[test]
fn big_base_types_become_unknown_arrays() {
    let mut f = factory();
    let big = f.get_base(32, Metatype::Unknown).unwrap();
    let dt = f.get(big);
    assert_eq!((dt.size(), dt.metatype()), (32, Metatype::Array));
    let a = dt.as_array().unwrap();
    assert_eq!((a.arraysize, a.arrayof), (32, ty(&f, "xunknown1")));
    assert_eq!(f.get_base(32, Metatype::Unknown).unwrap(), big);
    // 10 bytes is still atomic
    assert_eq!(f.get_base(10, Metatype::Float).unwrap(), ty(&f, "float10"));
    let mid = f.get_base(10, Metatype::Unknown).unwrap();
    assert_eq!(f.get(mid).metatype(), Metatype::Unknown);
    assert_eq!(f.get(mid).size(), 10);
}

#[test]
fn uncached_float_sizes_are_built() {
    let mut f = TypeFactory::new(x86_64_env());
    f.setup_sizes();
    // No core types: float10 is created on demand rather than answering "no type"
    let t = f.get_base(10, Metatype::Float).unwrap();
    assert_eq!(f.get(t).size(), 10);
    assert_eq!(f.get_base(10, Metatype::Float).unwrap(), t);
    // and there is no 1-byte unknown to build a big array from
    assert!(f.get_base(64, Metatype::Unknown).is_err());
}

// ---------------------------------------------------------------------------------------------
// Interning
// ---------------------------------------------------------------------------------------------

#[test]
fn same_structure_same_id() {
    let mut f = factory();
    let int4 = ty(&f, "int4");
    let p1 = f.get_type_pointer(8, int4, 1).unwrap();
    let p2 = f.get_type_pointer(8, int4, 1).unwrap();
    assert_eq!(p1, p2);
    let before = f.len();
    f.get_type_pointer(8, int4, 1).unwrap();
    assert_eq!(f.len(), before);
    // size, word size, target all distinguish pointers
    let p4 = f.get_type_pointer(4, int4, 1).unwrap();
    let pw = f.get_type_pointer(8, int4, 2).unwrap();
    let pu = f.get_type_pointer(8, ty(&f, "uint4"), 1).unwrap();
    for other in [p4, pw, pu] {
        assert_ne!(other, p1);
    }
    let a1 = f.get_type_array(5, int4).unwrap();
    assert_eq!(f.get_type_array(5, int4).unwrap(), a1);
    assert_ne!(f.get_type_array(6, int4).unwrap(), a1);
    assert_ne!(f.get_type_array(5, ty(&f, "int2")).unwrap(), a1);
    // an unnamed base type of an unusual size
    let b3 = f.get_base(3, Metatype::Int).unwrap();
    assert_eq!(f.get_base(3, Metatype::Int).unwrap(), b3);
    assert_ne!(f.get_base(3, Metatype::Uint).unwrap(), b3);
    assert_eq!(f.get(b3).id(), 0);
    // size 3 rounds up to 4 and takes the alignment of a 4-byte primitive
    assert_eq!(f.get(b3).alignment(), 4);
    assert_eq!(f.get(b3).align_size(), 4);
}

#[test]
fn named_types_are_distinct_from_their_structure() {
    let mut f = factory();
    let int4 = ty(&f, "int4");
    let my = f.get_base_named(4, Metatype::Int, "myint4").unwrap();
    assert_ne!(my, int4);
    assert_eq!(f.get_base_named(4, Metatype::Int, "myint4").unwrap(), my);
    // the functional comparison cannot tell them apart (testtypes.cc type_ordering)
    assert_eq!(f.compare_dependency(int4, my), 0);
    assert_eq!(f.find_by_name("myint4"), Some(my));
    assert_eq!(f.find_by_id("myint4", hash_name("myint4"), 0), Some(my));
    assert_eq!(f.find_by_id("myint4", 12345, 0), None);
    assert_eq!(f.find_by_name("nothing"), None);
    // named pointer vs unnamed pointer
    let p = f.get_type_pointer(8, int4, 1).unwrap();
    let np = f.get_type_pointer_named(8, int4, 1, "myptrint4").unwrap();
    assert_ne!(np, p);
    assert_eq!(f.get_type_pointer_named(8, int4, 1, "myptrint4").unwrap(), np);
    assert_eq!(f.get(np).name(), "myptrint4");
    assert_eq!(f.get(np).id(), hash_name("myptrint4"));
    assert_eq!(f.compare_dependency(p, np), 0);
}

#[test]
fn find_add_rejects_altered_definitions_and_missing_ids() {
    let mut f = factory();
    // same name and id but a different size
    let mut bad = Datatype::new_base_named(8, Metatype::Int, "int4").unwrap();
    bad.id = hash_name("int4");
    let err = f.find_add(bad).unwrap_err();
    assert_eq!(err.to_string(), "Trying to alter definition of type: int4");
    // a named type needs an id
    let noid = Datatype::new_base_named(4, Metatype::Int, "fresh").unwrap();
    let err = f.find_add(noid).unwrap_err();
    assert_eq!(err.to_string(), "Datatype must have a valid id: fresh");
    // negative sizes
    assert!(Datatype::new_base(-1, Metatype::Int).is_err());
    assert!(f.get_base(-1, Metatype::Int).is_err());
}

#[test]
fn name_index_handles_variable_length_ids() {
    let mut f = factory();
    let int4 = ty(&f, "int4");
    // find_by_id with a size hashes the size into the id
    let mut dt = Datatype::new_base_named(4, Metatype::Int, "vl").unwrap();
    dt.flags |= fl::VARIABLE_LENGTH;
    dt.id = hash_size(hash_name("vl"), 4);
    let vl = f.find_add(dt).unwrap();
    assert!(f.get(vl).is_variable_length());
    assert_eq!(f.find_by_id("vl", hash_name("vl"), 4), Some(vl));
    assert_eq!(f.find_by_id("vl", hash_name("vl"), 8), None);
    assert_eq!(f.get(vl).unsized_id(), hash_name("vl"));
    let vl8 = {
        let mut dt = Datatype::new_base_named(8, Metatype::Int, "vl").unwrap();
        dt.flags |= fl::VARIABLE_LENGTH;
        dt.id = hash_size(hash_name("vl"), 8);
        f.find_add(dt).unwrap()
    };
    assert_ne!(vl, vl8);
    assert!(f.get(vl).has_same_variable_base(f.get(vl8)));
    assert!(!f.get(vl).has_same_variable_base(f.get(int4)));
    // two types with the same name are both reachable; id 0 finds one of them
    assert!(f.find_by_name("vl").is_some());
}

#[test]
fn strip_array_pointer() {
    let mut f = factory();
    let int4 = ty(&f, "int4");
    let arr = f.get_type_array(3, int4).unwrap();
    let plain = f.get_type_pointer(8, arr, 1).unwrap();
    assert_eq!(f.get(plain).as_pointer().unwrap().ptrto, arr);
    assert!(f.get(plain).is_pointer_to_array());
    let stripped = f.get_type_pointer_strip_array(8, arr, 1).unwrap();
    assert_eq!(stripped, f.get_type_pointer(8, int4, 1).unwrap());
    assert!(!f.get(stripped).is_pointer_to_array());
}

#[test]
fn pointer_inherits_core_flag_from_target() {
    let mut f = factory();
    let p = f.get_type_pointer(8, ty(&f, "int4"), 1).unwrap();
    assert!(f.get(p).is_core_type()); // a pointer to a core type inherits `coretype`
    let my = f.get_base_named(4, Metatype::Int, "myint4").unwrap();
    let pm = f.get_type_pointer(8, my, 1).unwrap();
    assert!(!f.get(pm).is_core_type());
    assert_eq!(f.get(pm).submeta(), SubMetatype::Ptr);
    assert_eq!(f.get(pm).metatype(), Metatype::Ptr);
    assert_eq!((f.get(pm).alignment(), f.get(pm).align_size()), (8, 8));
}

#[test]
fn pointer_with_address_space() {
    let m = arch64();
    let mut f = factory();
    let int4 = ty(&f, "int4");
    let plain = f.get_type_pointer(8, int4, 1).unwrap();
    let stack_ptr = f.get_type_pointer_with_space(&m, int4, STACK, "stackptr").unwrap();
    assert_ne!(stack_ptr, plain);
    let dt = f.get(stack_ptr);
    let p = dt.as_pointer().unwrap();
    assert_eq!((p.space, p.wordsize, dt.size()), (Some(STACK), 1, 8));
    assert_eq!(f.raw_string(stack_ptr, &m), "int4 *(stack)");
    assert_eq!(f.raw_string(plain, &m), "int4 *");
    // pointers with an address space order before those without (compare, level 10)
    assert!(f.compare(stack_ptr, plain, 10) < 0);
    assert!(f.compare(plain, stack_ptr, 10) > 0);
    assert!(f.compare_dependency(stack_ptr, plain) < 0);
    // ... and by space index among those with one
    let ram_ptr = f.get_type_pointer_with_space(&m, int4, RAM, "ramptr").unwrap();
    assert!(f.compare(ram_ptr, stack_ptr, 10) < 0);
}

#[test]
fn far_pointers_get_a_truncated_component() {
    let mut env = x86_64_env();
    env.far_pointer = Some(FarPointer { inner_size: 2, base_size: 2 });
    let mut f = TypeFactory::new(env.clone());
    f.setup_sizes();
    assert_eq!((f.size_of_pointer(), f.size_of_alt_pointer()), (2, 4));
    f.setup_core_types(CoreTypeSet::Sleigh).unwrap();
    let int4 = ty(&f, "int4");
    let far = f.get_type_pointer(4, int4, 1).unwrap();
    let near = f.get_type_pointer(2, int4, 1).unwrap();
    let p = f.get(far).as_pointer().unwrap();
    assert_eq!(p.truncate, Some(near));
    assert_eq!(f.get(far).flags() & fl::TRUNCATE_BIGENDIAN, 0);
    assert_eq!(f.get_sub_type(far, 0).unwrap(), Some((near, 0)));
    assert_eq!(f.get_sub_type(far, 1).unwrap(), Some((near, 1)));
    assert_eq!(f.get_sub_type(far, 2).unwrap(), None);
    assert_eq!(f.get_sub_type(near, 0).unwrap(), None);
    // a big endian machine truncates the high-order, first, half
    env.big_endian = true;
    let mut g = TypeFactory::new(env);
    g.setup_sizes();
    g.setup_core_types(CoreTypeSet::Sleigh).unwrap();
    let int4 = ty(&g, "int4");
    let far = g.get_type_pointer(4, int4, 1).unwrap();
    let near = g.get_type_pointer(2, int4, 1).unwrap();
    assert_ne!(g.get(far).flags() & fl::TRUNCATE_BIGENDIAN, 0);
    assert_eq!(g.get_sub_type(far, 0).unwrap(), None);
    assert_eq!(g.get_sub_type(far, 2).unwrap(), Some((near, 0)));
    assert_eq!(g.get_sub_type(far, 3).unwrap(), Some((near, 1)));
}

#[test]
fn resize_pointer_and_integer() {
    let mut f = factory();
    let int4 = ty(&f, "int4");
    let p = f.get_type_pointer(8, int4, 1).unwrap();
    let p4 = f.resize_pointer(p, 4).unwrap();
    assert_eq!(p4, f.get_type_pointer(4, int4, 1).unwrap());
    assert!(f.resize_pointer(int4, 4).is_err());
    assert_eq!(f.resize_integer(int4, 4).unwrap(), int4);
    assert_eq!(f.resize_integer(int4, 8).unwrap(), ty(&f, "int8"));
    assert_eq!(f.resize_integer(int4, 1).unwrap(), ty(&f, "int1"));
    assert_eq!(f.resize_integer(ty(&f, "char"), 2).unwrap(), ty(&f, "int2"));
    assert_eq!(f.resize_integer(ty(&f, "wchar2"), 1).unwrap(), ty(&f, "char"));
    assert_eq!(f.resize_integer(ty(&f, "float4"), 2).unwrap(), ty(&f, "uint2"));
    assert_eq!(f.resize_integer(ty(&f, "uint4"), 8).unwrap(), ty(&f, "uint8"));
}

#[test]
fn concretize_code() {
    let mut f = factory();
    let code = ty(&f, "code");
    assert_eq!(f.concretize(code).unwrap(), ty(&f, "xunknown1"));
    let int4 = ty(&f, "int4");
    assert_eq!(f.concretize(int4).unwrap(), int4);
    let mut big = Datatype::new_code();
    big.size = 4;
    big.mark_complete();
    let bigid = f.find_add(big).unwrap();
    assert_eq!(
        f.concretize(bigid).unwrap_err().to_string(),
        "Primitive code data-type that is not size 1"
    );
}

// ---------------------------------------------------------------------------------------------
// Ordering (testtypes.cc: type_ordering)
// ---------------------------------------------------------------------------------------------

#[test]
fn type_ordering_atomic() {
    let mut f = factory();
    let cmp = |f: &mut TypeFactory, a: &str, b: &str| {
        let (x, y) = (parse(f, a), parse(f, b));
        f.compare(x, y, 10)
    };
    assert!(cmp(&mut f, "uint4", "int4") < 0);
    assert!(cmp(&mut f, "int1", "char") < 0);
    assert!(cmp(&mut f, "wchar2", "int2") < 0);
    assert!(cmp(&mut f, "wchar4", "int4") < 0);
    assert!(cmp(&mut f, "uint1", "char") < 0);
    assert!(cmp(&mut f, "uint4", "uint2") < 0); // bigger types come first
    assert!(cmp(&mut f, "float8", "float4") < 0);
    assert!(cmp(&mut f, "bool", "uint1") < 0);
    // and the reverse is positive; equal is zero
    assert!(cmp(&mut f, "int4", "uint4") > 0);
    assert_eq!(cmp(&mut f, "int4", "int4"), 0);
    // the magnitude of a size difference is the difference itself
    assert_eq!(cmp(&mut f, "uint4", "uint2"), -2);
    assert_eq!(cmp(&mut f, "uint2", "uint4"), 2);
}

#[test]
fn type_ordering_typedef_enum_pointer() {
    let mut f = factory();
    let int4 = ty(&f, "int4");
    let my = f.get_base_named(4, Metatype::Int, "myint4").unwrap();
    assert_ne!(int4, my);
    assert_eq!(f.compare_dependency(int4, my), 0);

    let enum2 = f.get_type_enum("enum2").unwrap();
    f.set_enum_values(enum2, BTreeMap::from([(1, "ONE".into()), (2, "TWO".into())])).unwrap();
    let int8 = ty(&f, "int8");
    assert!(f.compare(enum2, int8, 10) < 0);

    let p = |f: &mut TypeFactory, name: &str| {
        let t = ty(f, name);
        f.get_type_pointer(8, t, 1).unwrap()
    };
    let (u4p, i4p) = (p(&mut f, "uint4"), p(&mut f, "int4"));
    assert!(f.compare(u4p, i4p, 10) < 0);
    let ep = f.get_type_pointer(8, enum2, 1).unwrap();
    let i8p = p(&mut f, "int8");
    assert!(f.compare(ep, i8p, 10) < 0);
    let voidp = p(&mut f, "void");
    assert!(f.compare(i4p, voidp, 10) < 0);
    let (i2p, x2p) = (p(&mut f, "int2"), p(&mut f, "xunknown2"));
    assert!(f.compare(i2p, x2p, 10) < 0);
}

#[test]
fn compare_level_limits_descent() {
    let mut f = factory();
    let int4 = ty(&f, "int4");
    let uint4 = ty(&f, "uint4");
    let pi = f.get_type_pointer(8, int4, 1).unwrap();
    let pu = f.get_type_pointer(8, uint4, 1).unwrap();
    assert!(f.compare(pu, pi, 1) < 0);
    // out of levels: the (hashed) ids decide
    let by_id = f.get(pu).id().cmp(&f.get(pi).id());
    assert_eq!(f.compare(pu, pi, 0).signum(), by_id as i32);
    // pointer to pointer: two levels of descent needed to see the difference
    let ppi = f.get_type_pointer(8, pi, 1).unwrap();
    let ppu = f.get_type_pointer(8, pu, 1).unwrap();
    assert!(f.compare(ppu, ppi, 10) < 0);
    assert!(f.compare(ppu, ppi, 2) < 0);
}

#[test]
fn type_order_and_formal() {
    let mut f = factory();
    let (int4, uint4, boolt) = (ty(&f, "int4"), ty(&f, "uint4"), ty(&f, "bool"));
    assert_eq!(f.type_order(int4, int4), 0);
    assert!(f.type_order(uint4, int4) < 0);
    assert_eq!(f.type_order_formal(int4, int4), 0);
    assert!(f.type_order_formal(uint4, int4) < 0);
    // bool is deemphasised even though compare prefers it
    assert!(f.compare(boolt, int4, 10) < 0);
    assert_eq!(f.type_order_formal(boolt, int4), 1);
    assert_eq!(f.type_order_formal(int4, boolt), -1);
    let _ = f.get_type_void().unwrap();
}

#[test]
fn array_ordering() {
    let mut f = factory();
    let int4 = ty(&f, "int4");
    let a3 = f.get_type_array(3, int4).unwrap();
    let a2 = f.get_type_array(2, int4).unwrap();
    // bigger arrays first
    assert!(f.compare(a3, a2, 10) < 0);
    assert!(f.compare_dependency(a3, a2) < 0);
    // same size, different element: by the element ordering
    let a3u = f.get_type_array(3, ty(&f, "uint4")).unwrap();
    assert!(f.compare(a3u, a3, 10) < 0);
    assert_ne!(f.compare_dependency(a3u, a3), 0);
    // arrays order after pointers? No: Array(3) sorts before Ptr(6)
    let p = f.get_type_pointer(8, int4, 1).unwrap();
    assert!(f.compare(a3, p, 10) < 0);
}

#[test]
fn tree_iteration_order_is_the_structural_order() {
    let f = factory();
    let ids: Vec<TypeId> = f.iter().collect();
    for w in ids.windows(2) {
        let (a, b) = (f.get(w[0]), f.get(w[1]));
        let c = compare_dependency(a, b);
        assert!(c < 0 || (c == 0 && a.id() < b.id()), "{} vs {}", a.name(), b.name());
    }
    // submeta ascending: Struct..Void; first is Code (9) since no Float-or-smaller kinds exist
    assert_eq!(f.get(ids[0]).submeta(), SubMetatype::Float);
    assert_eq!(f.get(*ids.last().unwrap()).submeta(), SubMetatype::Void);
}

// ---------------------------------------------------------------------------------------------
// Enumerations
// ---------------------------------------------------------------------------------------------

fn enum_with(f: &mut TypeFactory, name: &str, vals: &[(u64, &str)]) -> TypeId {
    let e = f.get_type_enum(name).unwrap();
    f.set_enum_values(e, vals.iter().map(|&(v, n)| (v, n.to_string())).collect()).unwrap();
    e
}

#[test]
fn enum_matching() {
    let mut f = factory();
    let e = enum_with(
        &mut f,
        "enum3",
        &[(0, "ZERO"), (1, "ONE"), (2, "TWO"), (4, "FOUR"), (8, "EIGHT")],
    );
    let dt = f.get(e);
    let mut rep = Representation::default();
    dt.get_matches(5, &mut rep);
    assert_eq!(rep.matchname, ["FOUR", "ONE"]);
    assert!(!rep.complement);

    let mut rep = Representation::default();
    dt.get_matches(0xffff_ffff_ffff_fff7, &mut rep);
    assert_eq!(rep.matchname, ["EIGHT"]);
    assert!(rep.complement);

    let mut rep = Representation::default();
    dt.get_matches(0, &mut rep);
    assert_eq!(rep.matchname, ["ZERO"]);
    assert!(!rep.complement);

    let mut rep = Representation::default();
    dt.get_matches(0x10, &mut rep);
    assert!(rep.matchname.is_empty());
    assert!(!rep.complement);
}

#[test]
fn enum_matching2() {
    let mut f = factory();
    let e = enum_with(
        &mut f,
        "enum4",
        &[(0, "ZERO"), (1, "ONE"), (2, "TWO"), (4, "FOUR"), (6, "SIX"), (8, "EIGHT"), (11, "ELEVEN")],
    );
    let dt = f.get(e);
    let mut rep = Representation::default();
    dt.get_matches(12, &mut rep);
    assert_eq!(rep.matchname, ["EIGHT", "FOUR"]);
    assert!(!rep.complement);
    let mut rep = Representation::default();
    dt.get_matches(7, &mut rep);
    assert_eq!(rep.matchname, ["SIX", "ONE"]);
    assert!(!rep.complement);
    let mut rep = Representation::default();
    dt.get_matches(11, &mut rep);
    assert_eq!(rep.matchname, ["ELEVEN"]);
    assert!(!rep.complement);
}

#[test]
fn enum_zero_without_a_zero_name_uses_complement() {
    let mut f = factory();
    let e = enum_with(&mut f, "nz", &[(1, "A")]);
    let mut rep = Representation::default();
    // 0 has no name; the complement (all ones) cannot be built from A either
    f.get(e).get_matches(0, &mut rep);
    assert!(rep.matchname.is_empty());
    assert!(f.get(e).has_named_value(1));
    assert!(!f.get(e).has_named_value(0));
    assert!(!f.get(ty(&f, "int4")).has_named_value(0));
}

#[test]
fn enum_shape_and_flags() {
    let mut f = factory();
    let e = enum_with(&mut f, "myenum", &[(1, "ONE")]);
    let dt = f.get(e);
    assert_eq!(dt.size(), 8);
    assert_eq!(dt.metatype(), Metatype::Uint);
    assert_eq!(dt.submeta(), SubMetatype::UintEnum);
    assert!(dt.is_enum_type());
    assert_eq!(dt.id(), hash_name("myenum"));
    // a signed enumeration
    let se = Datatype::new_enum(4, Metatype::EnumInt, "sgn").unwrap();
    assert_eq!((se.metatype(), se.submeta()), (Metatype::Int, SubMetatype::IntEnum));
    // setting values on something that is not an enumeration fails
    assert!(f.set_enum_values(ty(&f, "int4"), BTreeMap::new()).is_err());
}

#[test]
fn enum_values_are_part_of_the_key() {
    let mut f = factory();
    let a = f.get_type_enum("ea").unwrap();
    let b = f.get_type_enum("eb").unwrap();
    // empty enums of the same size compare equal structurally
    assert_eq!(f.compare_dependency(a, b), 0);
    f.set_enum_values(a, BTreeMap::from([(1, "X".to_string())])).unwrap();
    assert_ne!(f.compare_dependency(a, b), 0);
    // fewer names first: b (0 names) is "less than" a (1 name)
    assert!(f.compare_dependency(b, a) < 0);
    f.set_enum_values(b, BTreeMap::from([(1, "X".to_string())])).unwrap();
    assert_eq!(f.compare_dependency(a, b), 0);
    f.set_enum_values(b, BTreeMap::from([(1, "Y".to_string())])).unwrap();
    assert!(f.compare_dependency(a, b) < 0); // "X" < "Y"
    f.set_enum_values(b, BTreeMap::from([(2, "X".to_string())])).unwrap();
    assert!(f.compare_dependency(a, b) < 0); // 1 < 2
    // the tree is still consistent: both are found by name and in the iteration
    assert_eq!(f.find_by_name("ea"), Some(a));
    assert_eq!(f.find_by_name("eb"), Some(b));
    assert!(f.iter().any(|t| t == a) && f.iter().any(|t| t == b));
}

#[test]
fn assign_values_fills_gaps() {
    let names: Vec<String> = ["A", "B", "C", "D"].iter().map(|s| s.to_string()).collect();
    let mut map = BTreeMap::new();
    assign_enum_values(&mut map, &names, &[0, 5, 0, 0], &[false, true, false, true], 4, "e")
        .unwrap();
    // explicit: B=5, D=0; max explicit is 5, so A gets 6 and C gets 7
    assert_eq!(map.get(&5).map(String::as_str), Some("B"));
    assert_eq!(map.get(&0).map(String::as_str), Some("D"));
    assert_eq!(map.get(&6).map(String::as_str), Some("A"));
    assert_eq!(map.get(&7).map(String::as_str), Some("C"));
    assert_eq!(map.len(), 4);
}

#[test]
fn assign_values_skips_taken_and_masks() {
    let names: Vec<String> = ["X", "Y"].iter().map(|s| s.to_string()).collect();
    let mut map = BTreeMap::new();
    // 0x1ff masked to one byte is 0xff; the next free value after max (0x1ff) is 0x200 -> 0
    assign_enum_values(&mut map, &names, &[0x1ff, 0], &[true, false], 1, "e").unwrap();
    assert_eq!(map.get(&0xff).map(String::as_str), Some("X"));
    assert_eq!(map.get(&0).map(String::as_str), Some("Y"));
}

#[test]
fn assign_values_duplicate_is_an_error() {
    let names: Vec<String> = ["P", "Q"].iter().map(|s| s.to_string()).collect();
    let mut map = BTreeMap::new();
    let err =
        assign_enum_values(&mut map, &names, &[3, 3], &[true, true], 4, "dup").unwrap_err();
    assert_eq!(err.to_string(), "Enum \"dup\": \"Q\" is a duplicate value");
}

// ---------------------------------------------------------------------------------------------
// Arrays, sub-types, printing
// ---------------------------------------------------------------------------------------------

#[test]
fn array_shape() {
    let mut f = factory();
    let int4 = ty(&f, "int4");
    let a = f.get_type_array(5, int4).unwrap();
    let dt = f.get(a);
    assert_eq!((dt.size(), dt.alignment(), dt.align_size()), (20, 4, 20));
    assert_eq!((dt.metatype(), dt.submeta()), (Metatype::Array, SubMetatype::Array));
    assert!(!dt.needs_resolution());
    assert!(dt.is_piece_structured());
    // one element needs resolution
    let a1 = f.get_type_array(1, int4).unwrap();
    assert!(f.get(a1).needs_resolution());
    // an array of arrays
    let aa = f.get_type_array(2, a).unwrap();
    assert_eq!(f.get(aa).size(), 40);
    assert_eq!(f.get(aa).alignment(), 4);
    // array of odd sized elements uses the aligned size
    let b3 = f.get_base(3, Metatype::Int).unwrap();
    let a3 = f.get_type_array(2, b3).unwrap();
    assert_eq!(f.get(a3).size(), 8);
    assert!(f.get_type_array(-1, int4).is_err());
}

#[test]
fn array_sub_types() {
    let mut f = factory();
    let int4 = ty(&f, "int4");
    let a = f.get_type_array(5, int4).unwrap();
    assert_eq!(f.get_sub_type(a, 0).unwrap(), Some((int4, 0)));
    assert_eq!(f.get_sub_type(a, 6).unwrap(), Some((int4, 2)));
    assert_eq!(f.get_sub_type(a, 19).unwrap(), Some((int4, 3)));
    assert_eq!(f.get_sub_type(a, 20).unwrap(), None);
    assert_eq!(f.get_sub_type(int4, 0).unwrap(), None);
    // getSubEntry
    assert_eq!(f.get_array_sub_entry(a, 9, 2), Some((int4, 1, 2)));
    assert_eq!(f.get_array_sub_entry(a, 3, 2), None); // spans two elements
    assert_eq!(f.get_array_sub_entry(int4, 0, 1), None);
    // holes: an array of ints has none
    assert_eq!(f.get_hole_size(a, 3), 0);
    assert_eq!(f.get_hole_size(int4, 0), 0);
}

#[test]
fn nearest_arrayed_component() {
    let mut f = factory();
    let int4 = ty(&f, "int4");
    let a = f.get_type_array(5, int4).unwrap();
    // forward: an array that starts at or after `off`
    assert_eq!(f.nearest_component_forward(a, 0), Some(super::datatype::Nearest { distance: 0, offset: 0, el_size: 4 }));
    assert_eq!(f.nearest_component_forward(a, -8), Some(super::datatype::Nearest { distance: 8, offset: -8, el_size: 4 }));
    assert_eq!(f.nearest_component_forward(a, 4), None);
    // backward: inside the array the distance is 0, past its end the distance to the end
    assert_eq!(f.nearest_component_backward(a, 4), Some(super::datatype::Nearest { distance: 0, offset: 4, el_size: 4 }));
    assert_eq!(f.nearest_component_backward(a, 20), Some(super::datatype::Nearest { distance: 0, offset: 20, el_size: 4 }));
    assert_eq!(f.nearest_component_backward(a, 24), Some(super::datatype::Nearest { distance: 4, offset: 24, el_size: 4 }));
    assert_eq!(f.nearest_component_backward(a, -1), None);
    assert_eq!(f.nearest_component_forward(int4, 0), None);
    assert_eq!(f.nearest_component_backward(int4, 0), None);
}

#[test]
fn primitive_whole_and_piece_structured() {
    let mut f = factory();
    let int4 = ty(&f, "int4");
    assert!(f.is_primitive_whole(int4));
    let a3 = f.get_type_array(3, int4).unwrap();
    assert!(!f.is_primitive_whole(a3));
    assert!(f.get(a3).is_piece_structured());
    let a1 = f.get_type_array(1, int4).unwrap();
    assert!(f.is_primitive_whole(a1)); // a single element filling the whole
    let p = f.get_type_pointer(8, int4, 1).unwrap();
    assert!(!f.get(p).is_piece_structured());
    assert!(f.is_primitive_whole(p));
}

#[test]
fn raw_printing_and_name_bases() {
    let m = arch64();
    let mut f = factory();
    let int4 = ty(&f, "int4");
    let p = f.get_type_pointer(8, int4, 1).unwrap();
    let pp = f.get_type_pointer(8, p, 1).unwrap();
    let a = f.get_type_array(3, p).unwrap();
    assert_eq!(f.raw_string(int4, &m), "int4");
    assert_eq!(f.raw_string(p, &m), "int4 *");
    assert_eq!(f.raw_string(pp, &m), "int4 * *");
    assert_eq!(f.raw_string(a, &m), "int4 * [3]");
    let b3 = f.get_base(3, Metatype::Int).unwrap();
    assert_eq!(f.raw_string(b3, &m), "unkbyte3");
    let code = f.get_type_code().unwrap();
    assert_eq!(f.raw_string(code, &m), "code()");
    let anon = f.get_type_code_with_prototype(proto_ref(1, None, &[], None)).unwrap();
    assert_eq!(f.raw_string(anon, &m), "funcptr()");
    let mut s = String::new();
    f.print_name_base(pp, &mut s).unwrap();
    assert_eq!(s, "ppi");
    let mut s = String::new();
    f.print_name_base(a, &mut s).unwrap();
    assert_eq!(s, "api");
    let mut s = String::new();
    f.print_name_base(b3, &mut s).unwrap();
    assert_eq!(s, "");
}

// ---------------------------------------------------------------------------------------------
// Typedefs, naming, destruction, warnings
// ---------------------------------------------------------------------------------------------

#[test]
fn typedefs() {
    let mut f = factory();
    let int4 = ty(&f, "int4");
    let td = f.get_typedef(int4, "mytype", 0, 0).unwrap();
    assert_ne!(td, int4);
    let dt = f.get(td);
    assert_eq!(dt.typedef(), Some(int4));
    assert_eq!(dt.id(), hash_name("mytype"));
    assert!(!dt.is_core_type()); // a typedef of a core type is not itself core
    assert_eq!((dt.size(), dt.metatype()), (4, Metatype::Int));
    assert_eq!(f.compare_dependency(int4, td), 0);
    // finding the same typedef again
    assert_eq!(f.get_typedef(int4, "mytype", 0, 0).unwrap(), td);
    // ... or with a different target is an error
    let err = f.get_typedef(ty(&f, "int8"), "mytype", 0, 0).unwrap_err();
    assert_eq!(err.to_string(), "Trying to create typedef of existing type: mytype");
    // an explicit id and a display format
    let hexed = f.get_typedef(int4, "hexint", 0x1234, 1).unwrap();
    assert_eq!(f.get(hexed).id(), 0x1234);
    assert_eq!(f.get(hexed).display_format(), 1);
    // typedef of a typedef
    let td2 = f.get_typedef(td, "mytype2", 0, 0).unwrap();
    assert_eq!(f.get(td2).typedef(), Some(td));
}

#[test]
fn set_name_reindexes() {
    let mut f = factory();
    let b = f.get_base(3, Metatype::Uint).unwrap();
    assert_eq!(f.get(b).id(), 0);
    assert_eq!(f.find_by_name("oddball"), None);
    f.set_name(b, "oddball");
    assert_eq!(f.get(b).id(), hash_name("oddball"));
    assert_eq!(f.find_by_name("oddball"), Some(b));
    assert_eq!(f.get(b).display_name(), "oddball");
    f.set_name(b, "renamed");
    assert_eq!(f.find_by_name("oddball"), None);
    assert_eq!(f.find_by_name("renamed"), Some(b));
    // the id is kept once assigned
    assert_eq!(f.get(b).id(), hash_name("oddball"));
    assert!(f.iter().any(|t| t == b));
}

#[test]
fn display_format() {
    let mut f = factory();
    let b = f.get_base(3, Metatype::Uint).unwrap();
    assert_eq!(f.get(b).display_format(), 0);
    f.set_display_format(b, 5);
    assert_eq!(f.get(b).display_format(), 5);
    f.set_display_format(b, 2);
    assert_eq!(f.get(b).display_format(), 2);
    f.set_display_format(b, 0);
    assert_eq!(f.get(b).display_format(), 0);
}

#[test]
fn destroy_and_clear() {
    let mut f = factory();
    let int4 = ty(&f, "int4");
    assert_eq!(
        f.destroy_type(int4).unwrap_err().to_string(),
        "Cannot destroy core type"
    );
    let a = f.get_type_array(4, int4).unwrap();
    let before = f.len();
    f.destroy_type(a).unwrap();
    assert_eq!(f.len(), before - 1);
    assert!(f.try_get(a).is_none());
    // the structure can be created afresh
    let a2 = f.get_type_array(4, int4).unwrap();
    assert_ne!(a2, a);
    let e = f.get_type_enum("tmp").unwrap();
    f.clear_noncore();
    assert_eq!(f.len(), 22);
    assert!(f.try_get(e).is_none());
    assert_eq!(f.find_by_name("tmp"), None);
    assert!(f.try_get(int4).is_some());
    f.clear();
    assert!(f.is_empty());
    assert_eq!(f.find_by_name("int4"), None);
    // the cache is gone too: a base type is rebuilt, unnamed
    let t = f.get_base(4, Metatype::Int).unwrap();
    assert_eq!(f.get(t).name(), "");
}

#[test]
fn warnings() {
    let mut f = factory();
    let e = f.get_type_enum("warned").unwrap();
    assert_eq!(f.find_warning(e), "");
    f.insert_warning(e, "careful".to_string()).unwrap();
    assert!(f.get(e).has_warning());
    assert_eq!(f.find_warning(e), "careful");
    // found through pointers and typedefs
    let p = f.get_type_pointer(8, e, 1).unwrap();
    let pp = f.get_type_pointer(8, p, 1).unwrap();
    assert_eq!(f.find_warning(pp), "careful");
    assert!(f.get(pp).has_warning()); // pointers inherit the warning flag
    let td = f.get_typedef(e, "warnedtd", 0, 0).unwrap();
    assert_eq!(f.find_warning(td), "careful");
    f.remove_warning(e);
    assert_eq!(f.find_warning(e), "");
    // anonymous types cannot carry warnings
    let b = f.get_base(3, Metatype::Int).unwrap();
    assert_eq!(
        f.insert_warning(b, "x".into()).unwrap_err().to_string(),
        "Can only issue warnings for named data-types"
    );
    // destroying a warned type forgets its warning
    f.insert_warning(e, "again".into()).unwrap();
    f.destroy_type(td).unwrap();
    assert_eq!(f.find_warning(e), "again");
}

#[test]
fn dependent_order_puts_components_first() {
    let mut f = factory();
    let int4 = ty(&f, "int4");
    let p = f.get_type_pointer(8, int4, 1).unwrap();
    let a = f.get_type_array(2, p).unwrap();
    let td = f.get_typedef(a, "arr_td", 0, 0).unwrap();
    let order = f.dependent_order();
    assert_eq!(order.len(), f.len());
    let pos = |t: TypeId| order.iter().position(|&x| x == t).unwrap();
    assert!(pos(int4) < pos(p));
    assert!(pos(p) < pos(a));
    assert!(pos(a) < pos(td));
}

// ---------------------------------------------------------------------------------------------
// Code and spacebase
// ---------------------------------------------------------------------------------------------

fn proto_ref(id: u32, model: Option<&str>, params: &[TypeId], output: Option<TypeId>) -> ProtoRef {
    ProtoRef {
        id: ProtoId(id),
        summary: ProtoSummary {
            model_name: model.map(str::to_string),
            comparable_flags: 0,
            params: params.to_vec(),
            output,
        },
    }
}

#[test]
fn size_alignment_entries_fill_the_gaps_like_decode_alignment_map() {
    // AARCH64_win's `<size_alignment_map>`: 1, 2, 4, 8 and 16 bytes aligned to their size
    let mut f = factory();
    f.set_size_alignment_entries(&[(1, 1), (2, 2), (4, 4), (8, 8), (16, 16)]).unwrap();
    assert_eq!(f.get_alignment(16).unwrap(), 16);
    assert_eq!(f.get_alignment(8).unwrap(), 8);
    // a size between two entries takes the nearest smaller one's alignment, one beyond the end the last
    assert_eq!(f.get_alignment(3).unwrap(), 2);
    assert_eq!(f.get_alignment(12).unwrap(), 8);
    assert_eq!(f.get_alignment(32).unwrap(), 16);
    assert_eq!(f.get_alignment(0).unwrap(), 1);
    // no entries is an error (`Alignment map empty`) and leaves the map as it was
    assert!(f.set_size_alignment_entries(&[]).is_err());
    assert_eq!(f.get_alignment(16).unwrap(), 16);
}

#[test]
fn code_types() {
    let mut f = factory();
    let code = f.get_type_code().unwrap();
    assert_eq!(f.get(code).name(), "code");
    assert!(f.get(code).as_code().unwrap().proto.is_none());
    // named code type without prototype
    let named = f.get_type_code_named("handler").unwrap();
    assert_ne!(named, code);
    assert_eq!(f.get(named).id(), hash_name("handler"));
    assert!(!f.get(named).is_incomplete());
    assert_eq!(f.get_type_code_named("handler").unwrap(), named);
    assert_eq!(f.get_type_code_named("").unwrap(), code);
    // no prototype: no sub-type
    assert_eq!(f.get_sub_type(named, 0).unwrap(), None);
}

#[test]
fn code_with_prototype_orders_and_interns() {
    let mut f = factory();
    let (int4, uint4, void) = (ty(&f, "int4"), ty(&f, "uint4"), ty(&f, "void"));
    let c1 = f.get_type_code_with_prototype(proto_ref(1, Some("__cdecl"), &[int4], Some(void))).unwrap();
    // an equal summary (even with another prototype id) is the same data-type
    let c1b = f.get_type_code_with_prototype(proto_ref(99, Some("__cdecl"), &[int4], Some(void))).unwrap();
    assert_eq!(c1, c1b);
    assert!(f.get(c1).is_variable_length());
    assert!(!f.get(c1).is_incomplete());
    let c_other_param =
        f.get_type_code_with_prototype(proto_ref(2, Some("__cdecl"), &[uint4], Some(void))).unwrap();
    assert_ne!(c_other_param, c1);
    let c_other_model =
        f.get_type_code_with_prototype(proto_ref(3, Some("__stdcall"), &[int4], Some(void))).unwrap();
    assert_ne!(c_other_model, c1);
    let c_no_model = f.get_type_code_with_prototype(proto_ref(4, None, &[int4], Some(void))).unwrap();
    let c_two_params =
        f.get_type_code_with_prototype(proto_ref(5, Some("__cdecl"), &[int4, int4], Some(void))).unwrap();
    let c_no_out = f.get_type_code_with_prototype(proto_ref(6, Some("__cdecl"), &[int4], None)).unwrap();
    let code = f.get_type_code().unwrap();

    // compareBasic: no prototype sorts after one with a prototype
    assert!(f.compare_dependency(c1, code) < 0);
    assert!(f.compare(c1, code, 10) < 0);
    assert!(f.compare_dependency(code, c1) > 0);
    // a prototype without a model sorts after one with
    assert!(f.compare_dependency(c1, c_no_model) < 0);
    // models by name
    assert!(f.compare_dependency(c1, c_other_model) < 0); // "__cdecl" < "__stdcall"
    // more parameters first
    assert!(f.compare_dependency(c_two_params, c1) < 0);
    // parameters by identity; compare() descends and orders them by type order
    assert!(f.compare(c_other_param, c1, 10) < 0); // uint4 before int4
    assert_ne!(f.compare_dependency(c_other_param, c1), 0);
    // no output type sorts after an output type
    assert!(f.compare_dependency(c1, c_no_out) < 0);
    assert!(f.compare(c1, c_no_out, 10) < 0);
    // a prototype with a sub-type: the unattached code byte
    let sub = f.get_sub_type(c1, 0).unwrap();
    assert_eq!(sub, Some((code, 0)));
}

#[test]
fn set_prototype_on_incomplete_code() {
    let mut f = factory();
    let int4 = ty(&f, "int4");
    let mut stub = Datatype::new_code();
    stub.name = "stub".into();
    stub.display_name = "stub".into();
    stub.id = hash_name("stub");
    assert!(stub.is_incomplete());
    let id = f.find_add(stub).unwrap();
    f.set_prototype(Some(proto_ref(7, Some("m"), &[int4], None)), id, fl::VARIABLE_LENGTH).unwrap();
    let dt = f.get(id);
    assert!(!dt.is_incomplete());
    assert!(dt.is_variable_length());
    assert_eq!(dt.as_code().unwrap().proto.as_ref().unwrap().id, ProtoId(7));
    assert_eq!(f.find_by_name("stub"), Some(id));
    // a second time it is complete
    let err = f.set_prototype(None, id, 0).unwrap_err();
    assert_eq!(err.to_string(), "Can only set prototype on incomplete data-type");
    assert!(f.set_prototype(None, int4, 0).is_err());
}

#[test]
fn code_stub_is_found_again_after_its_prototype_is_set() {
    // `decodeCode`: a stub of the name, the prototype attached later; asking for the stub of the
    // name again finds the code type, whose prototype it must not clash with
    let mut f = factory();
    let int4 = ty(&f, "int4");
    let stub = f.get_type_code_stub("callback").unwrap();
    assert!(f.get(stub).is_incomplete());
    assert_eq!(f.get_type_code_stub("callback").unwrap(), stub);
    f.set_prototype(Some(proto_ref(3, Some("m"), &[int4], Some(int4))), stub, fl::VARIABLE_LENGTH).unwrap();
    let again = f.get_type_code_stub("callback").unwrap();
    assert_eq!(again, stub);
    assert!(!f.get(again).is_incomplete());
    assert_eq!(f.get(again).as_code().unwrap().proto.as_ref().unwrap().id, ProtoId(3));
}

#[test]
fn spacebase_types() {
    let m = arch64();
    let mut f = factory();
    let frame = Address::new(RAM, 0x1000);
    let global = f.get_type_spacebase(RAM, Address::invalid()).unwrap();
    let local = f.get_type_spacebase(STACK, frame).unwrap();
    let local2 = f.get_type_spacebase(STACK, Address::new(RAM, 0x2000)).unwrap();
    assert_eq!(f.get_type_spacebase(RAM, Address::invalid()).unwrap(), global);
    assert_eq!(f.get_type_spacebase(STACK, frame).unwrap(), local);
    assert_eq!(f.len(), 25);
    assert_ne!(local, local2);
    let dt = f.get(global);
    assert_eq!((dt.size(), dt.alignment(), dt.metatype()), (0, 1, Metatype::Spacebase));
    assert_eq!(dt.submeta(), SubMetatype::Spacebase);
    // by space, then frame
    assert!(f.compare_dependency(global, local) < 0);
    assert!(f.compare_dependency(local, local2) < 0);
    assert_eq!(f.compare(local, local2, 10), f.compare_dependency(local, local2));
    // the sub-type needs the symbol table
    assert!(f.get_sub_type(local, 0).is_err());
    assert_eq!(f.raw_string(local, &m), "unkbyte0");
    // a global spacebase ignores the frame address when comparing
    let g2 = Datatype::new_spacebase(RAM, Address::invalid());
    assert_eq!(compare_dependency(f.get(global), &g2), 0);
}

// ---------------------------------------------------------------------------------------------
// Marshalling
// ---------------------------------------------------------------------------------------------

/// A prototype codec for tests: a prototype is `<prototype>` carrying its model name, and the
/// codec remembers each decoded one.
#[derive(Default)]
struct TestCodec {
    models: BTreeMap<u32, String>,
    next: u32,
}

impl PrototypeCodec for TestCodec {
    fn encode_prototype(
        &self,
        proto: ProtoId,
        encoder: &mut dyn Encoder,
        _spaces: &AddrSpaceManager,
    ) -> CoreResult<()> {
        encoder.open_element(ELEM_PROTOTYPE)?;
        encoder.write_string(crate::program::model::pcode::ids::ATTRIB_NAME, &self.models[&proto.0])?;
        encoder.close_element(ELEM_PROTOTYPE)?;
        Ok(())
    }

    fn decode_prototype(
        &mut self,
        decoder: &dyn Decoder,
        _spaces: &mut AddrSpaceManager,
        _types: &mut TypeFactory,
        _is_constructor: bool,
        _is_destructor: bool,
        void_type: TypeId,
    ) -> CoreResult<ProtoRef> {
        let elem = decoder.open_element_with_id(ELEM_PROTOTYPE)?;
        let model = decoder.read_string_with_id(crate::program::model::pcode::ids::ATTRIB_NAME)?;
        decoder.close_element(elem)?;
        self.next += 1;
        self.models.insert(self.next, model.clone());
        Ok(ProtoRef {
            id: ProtoId(self.next),
            summary: ProtoSummary {
                model_name: Some(model),
                comparable_flags: 0,
                params: vec![],
                output: Some(void_type),
            },
        })
    }
}

/// Everything about a data-type that must survive marshalling, with component ids replaced by
/// their printed form (ids differ between factories).
fn describe(f: &TypeFactory, m: &AddrSpaceManager, id: TypeId) -> String {
    let dt = f.get(id);
    let detail = match dt.kind() {
        DatatypeKind::Enum(e) => format!("{:?}", e.namemap),
        DatatypeKind::Spacebase(s) => format!("{:?}/{:?}", s.space, s.localframe),
        DatatypeKind::Pointer(p) => format!("w{} sp{:?}", p.wordsize, p.space),
        _ => String::new(),
    };
    format!(
        "{} id={:x} size={} meta={:?}/{:?} flags={:x} align={}/{} typedef={:?} {}",
        f.raw_string(id, m),
        dt.id(),
        dt.size(),
        dt.metatype(),
        dt.submeta(),
        dt.flags(),
        dt.alignment(),
        dt.align_size(),
        dt.typedef().map(|t| f.raw_string(t, m)),
        detail
    )
}

fn named_types(f: &TypeFactory, m: &AddrSpaceManager) -> BTreeMap<(String, u64), String> {
    f.iter()
        .filter(|&t| !f.get(t).name().is_empty())
        .map(|t| ((f.get(t).name().to_string(), f.get(t).id()), describe(f, m, t)))
        .collect()
}

/// A factory exercising every kind this slice marshals.
fn rich_factory(m: &AddrSpaceManager) -> (TypeFactory, TestCodec) {
    let mut f = factory();
    let mut codec = TestCodec::default();
    let int4 = ty(&f, "int4");
    let p = f.get_type_pointer(8, int4, 1).unwrap();
    let np = f.get_type_pointer_named(8, int4, 1, "named_ptr").unwrap();
    let a = f.get_type_array(4, p).unwrap();
    let na = {
        // a named array (a typedef of one)
        f.get_typedef(a, "ptr_array", 0, 0).unwrap()
    };
    let e = enum_with(&mut f, "colors", &[(0, "RED"), (1, "GREEN"), (0x80, "BLUE")]);
    let td = f.get_typedef(int4, "myint", 0, 1).unwrap();
    let _ = f.get_typedef(e, "color_t", 0, 1).unwrap();
    let w = f.get_type_unicode("wide", 2, Metatype::Uint).unwrap();
    let ch = f.get_base_named(1, Metatype::Uint, "uchar").unwrap();
    let _ = f.get_type_pointer_with_space(m, ty(&f, "float4"), STACK, "stackfloat").unwrap();
    let _ = f.get_type_spacebase(STACK, Address::new(RAM, 0x4000)).unwrap();
    let _ = f.get_type_spacebase(RAM, Address::invalid()).unwrap();
    let _ = f.get_type_pointer(8, td, 1).unwrap();
    let _ = f.get_type_pointer(4, w, 1).unwrap();
    let _ = (np, na, ch);
    // a named function type with a prototype, built the way the decoder builds it: a stub, then
    // the prototype
    codec.models.insert(10, "__fastcall".into());
    let mut stub = Datatype::new_code();
    stub.name = "named_fn".into();
    stub.display_name = "named_fn".into();
    stub.id = hash_name("named_fn");
    let stub = f.find_add(stub).unwrap();
    let void = ty(&f, "void");
    f.set_prototype(
        Some(ProtoRef {
            id: ProtoId(10),
            summary: ProtoSummary {
                model_name: Some("__fastcall".into()),
                comparable_flags: 0,
                params: vec![],
                output: Some(void),
            },
        }),
        stub,
        fl::VARIABLE_LENGTH,
    )
    .unwrap();
    let _ = f.get_type_code_named("handler").unwrap();
    (f, codec)
}

#[test]
fn core_types_round_trip() {
    let m = arch64();
    let f = factory();
    let bytes = encode_with(|e| {
        f.encode_core_types(e, &EncodeContext { spaces: &m, protos: &NoPrototypes }).unwrap()
    });
    let mut g = TypeFactory::new(x86_64_env());
    g.setup_sizes();
    let mut m2 = arch64();
    let dec = PackedDecode::new(m2.marshal_factory(), bytes);
    g.decode_core_types(
        &dec,
        &mut DecodeContext { spaces: &mut m2, regs: &NoRegisters, protos: &mut NoPrototypes },
    )
    .unwrap();
    assert_eq!(named_types(&g, &m2), named_types(&f, &m));
    assert_eq!(g.len(), 22);
    // the cache was rebuilt: char is preferred, int1 is the non-char
    assert_eq!(g.get_base(1, Metatype::Int).unwrap(), ty(&g, "char"));
    assert_eq!(g.get_base_no_char(1, Metatype::Int).unwrap(), ty(&g, "int1"));
    assert_eq!(g.get_base(10, Metatype::Float).unwrap(), ty(&g, "float10"));
    assert_eq!(g.get_type_char_sized(4).unwrap(), ty(&g, "wchar4"));
    assert_eq!(g.get_type_code().unwrap(), ty(&g, "code"));
}

#[test]
fn typegrp_round_trip() {
    let m = arch64();
    let (f, mut codec) = rich_factory(&m);
    let bytes = encode_with(|e| {
        f.encode(e, &EncodeContext { spaces: &m, protos: &codec }).unwrap();
    });
    let core_bytes = encode_with(|e| {
        f.encode_core_types(e, &EncodeContext { spaces: &m, protos: &NoPrototypes }).unwrap()
    });
    // decode into a fresh factory: first the core types, then the group
    let mut g = TypeFactory::new(x86_64_env());
    g.setup_sizes();
    let mut m2 = arch64();
    let dec = PackedDecode::new(m2.marshal_factory(), core_bytes);
    g.decode_core_types(
        &dec,
        &mut DecodeContext { spaces: &mut m2, regs: &NoRegisters, protos: &mut NoPrototypes },
    )
    .unwrap();
    let dec = PackedDecode::new(m2.marshal_factory(), bytes);
    g.decode(
        &dec,
        &mut DecodeContext { spaces: &mut m2, regs: &NoRegisters, protos: &mut codec },
    )
    .unwrap();
    // every named type of the original is present, identically described, in the copy
    let mut want = named_types(&f, &m);
    let mut got = named_types(&g, &m2);
    // a typedef of a base type loses its typedef link (see
    // `typedef_of_a_base_type_is_marshalled_as_a_plain_type`)
    let myint = (String::from("myint"), hash_name("myint"));
    assert!(want.remove(&myint).unwrap().contains("typedef=Some(\"int4\")"));
    assert!(got.remove(&myint).unwrap().contains("typedef=None"));
    for (k, v) in &want {
        assert_eq!(got.get(k), Some(v), "{k:?}");
    }
    assert_eq!(want.len(), got.len());
    // typedef of a typedef target resolves
    let e = ty(&g, "colors");
    let td = ty(&g, "color_t");
    assert_eq!(g.get(td).typedef(), Some(e));
    assert_eq!(g.get(td).display_format(), 1);
    // named enum keeps its values and is a unsigned 8-byte enumeration
    assert_eq!(g.get(e).as_enum().unwrap().namemap.get(&0x80).map(String::as_str), Some("BLUE"));
}

#[test]
fn encoded_type_shapes() {
    let m = arch64();
    let mut f = factory();
    let int4 = ty(&f, "int4");
    let a = f.get_type_array(3, int4).unwrap(); // anonymous array of a named type
    let ctx = EncodeContext { spaces: &m, protos: &NoPrototypes };
    // an anonymous type is encoded in full, a named one by reference
    let full = encode_with(|e| f.encode_ref(a, e, &ctx).unwrap());
    let by_ref = encode_with(|e| f.encode_ref(int4, e, &ctx).unwrap());
    assert!(full.len() > by_ref.len());
    // void is always encoded in full (as the <void> element)
    let void = ty(&f, "void");
    let v1 = encode_with(|e| f.encode_ref(void, e, &ctx).unwrap());
    let v2 = encode_with(|e| f.encode_type(void, e, &ctx).unwrap());
    assert_eq!(v1, v2);
    // reading back the reference resolves to the same type
    let mut m2 = arch64();
    let dec = PackedDecode::new(m2.marshal_factory(), by_ref);
    let mut ctx = DecodeContext { spaces: &mut m2, regs: &NoRegisters, protos: &mut NoPrototypes };
    assert_eq!(f.decode_type(&dec, &mut ctx).unwrap(), int4);
    // the anonymous array decodes to the very same interned array
    let dec = PackedDecode::new(m.marshal_factory(), full);
    assert_eq!(f.decode_type(&dec, &mut ctx).unwrap(), a);
    // void decodes to the one void
    let dec = PackedDecode::new(m.marshal_factory(), v1);
    assert_eq!(f.decode_type(&dec, &mut ctx).unwrap(), void);
}

#[test]
fn variable_length_type_ref_carries_the_size() {
    let m = arch64();
    let mut f = factory();
    let mut dt = Datatype::new_base_named(6, Metatype::Unknown, "vlen").unwrap();
    dt.flags |= fl::VARIABLE_LENGTH;
    dt.id = hash_size(hash_name("vlen"), 6);
    let id = f.find_add(dt).unwrap();
    let ctx = EncodeContext { spaces: &m, protos: &NoPrototypes };
    let bytes = encode_with(|e| f.encode_ref(id, e, &ctx).unwrap());
    let mut m2 = arch64();
    let dec = PackedDecode::new(m2.marshal_factory(), bytes);
    let mut dctx = DecodeContext { spaces: &mut m2, regs: &NoRegisters, protos: &mut NoPrototypes };
    assert_eq!(f.decode_type(&dec, &mut dctx).unwrap(), id);
    // the full encoding writes the size-independent id; decoding re-applies the size hash
    let bytes = encode_with(|e| f.encode_type(id, e, &ctx).unwrap());
    let dec = PackedDecode::new(m.marshal_factory(), bytes);
    assert_eq!(f.decode_type(&dec, &mut dctx).unwrap(), id);
}

#[test]
fn typedef_of_a_base_type_is_marshalled_as_a_plain_type() {
    // `TypeBase` has no `encode` of its own, so `Datatype::encode` writes a typedef of a base
    // type as an ordinary named type: the link to the typedefed type is lost, the id and the
    // display format are kept. (A typedef of an enumeration, pointer or array is written as a
    // `<def>` element and keeps its link: see `typegrp_round_trip`.)
    let m = arch64();
    let mut f = factory();
    let int4 = ty(&f, "int4");
    let td = f.get_typedef(int4, "myint", 0, 1).unwrap();
    let ctx = EncodeContext { spaces: &m, protos: &NoPrototypes };
    let bytes = encode_with(|e| f.encode_type(td, e, &ctx).unwrap());
    let mut g = factory();
    let mut m2 = arch64();
    let dec = PackedDecode::new(m2.marshal_factory(), bytes);
    let back = g
        .decode_type(
            &dec,
            &mut DecodeContext { spaces: &mut m2, regs: &NoRegisters, protos: &mut NoPrototypes },
        )
        .unwrap();
    let dt = g.get(back);
    assert_eq!((dt.typedef(), dt.id(), dt.display_format()), (None, hash_name("myint"), 1));
    assert_eq!((dt.size(), dt.metatype()), (4, Metatype::Int));
}

#[test]
fn typedef_of_variable_length_type_round_trips() {
    // A typedef of a variable length base type is encoded with its size-independent id, and
    // decoding re-applies the size hash, so the very same data-type is found again.
    let m = arch64();
    let mut f = factory();
    let mut dt = Datatype::new_base_named(6, Metatype::Unknown, "vlen").unwrap();
    dt.flags |= fl::VARIABLE_LENGTH;
    dt.id = hash_size(hash_name("vlen"), 6);
    let id = f.find_add(dt).unwrap();
    let td_id = hash_size(hash_name("vlen_td"), 6);
    let td = f.get_typedef(id, "vlen_td", td_id, 0).unwrap();
    let ctx = EncodeContext { spaces: &m, protos: &NoPrototypes };
    let bytes = encode_with(|e| f.encode_type(td, e, &ctx).unwrap());
    let mut m2 = arch64();
    let dec = PackedDecode::new(m2.marshal_factory(), bytes);
    let mut dctx = DecodeContext { spaces: &mut m2, regs: &NoRegisters, protos: &mut NoPrototypes };
    assert_eq!(f.decode_type_no_ref(&dec, false, &mut dctx).unwrap(), td);
}

#[test]
fn typedef_element_of_variable_length_type_rehashes_the_id() {
    // `encodeTypedef` writes the full (size-hashed) id but `decodeTypedef` hashes the size in
    // again for a variable length target (a C++ asymmetry): decoding a `<def>` element whose
    // target is variable length yields a typedef whose id is the size-hashed one.
    use crate::program::model::pcode::ids::{ATTRIB_ID, ATTRIB_NAME, ELEM_DEF, ELEM_TYPEREF};
    let mut f = factory();
    let mut dt = Datatype::new_base_named(6, Metatype::Unknown, "vlen").unwrap();
    dt.flags |= fl::VARIABLE_LENGTH;
    dt.id = hash_size(hash_name("vlen"), 6);
    let id = f.find_add(dt).unwrap();
    let written = hash_size(hash_name("vlen_td"), 6);
    let bytes = encode_with(|e| {
        e.open_element(ELEM_DEF).unwrap();
        e.write_string(ATTRIB_NAME, "vlen_td").unwrap();
        e.write_unsigned_integer(ATTRIB_ID, written).unwrap();
        e.open_element(ELEM_TYPEREF).unwrap();
        e.write_string(ATTRIB_NAME, "vlen").unwrap();
        e.write_unsigned_integer(ATTRIB_ID, hash_name("vlen")).unwrap();
        e.write_signed_integer(ATTRIB_SIZE, 6).unwrap();
        e.close_element(ELEM_TYPEREF).unwrap();
        e.close_element(ELEM_DEF).unwrap();
    });
    let mut m2 = arch64();
    let dec = PackedDecode::new(m2.marshal_factory(), bytes);
    let back = f
        .decode_type(
            &dec,
            &mut DecodeContext { spaces: &mut m2, regs: &NoRegisters, protos: &mut NoPrototypes },
        )
        .unwrap();
    assert_eq!(f.get(back).typedef(), Some(id));
    assert_eq!(f.get(back).id(), hash_name("vlen_td"));
}

#[test]
fn decode_errors() {
    let m = arch64();
    let mut f = factory();
    let mut m2 = arch64();
    let regs = NoRegisters;
    // a reference to a type the factory does not have
    {
        let mut g = TypeFactory::new(x86_64_env());
        g.setup_sizes();
        let ctx = EncodeContext { spaces: &m, protos: &NoPrototypes };
        let int4 = ty(&f, "int4");
        let bytes = encode_with(|e| f.encode_ref(int4, e, &ctx).unwrap());
        let dec = PackedDecode::new(m2.marshal_factory(), bytes);
        let err = g
            .decode_type(
                &dec,
                &mut DecodeContext { spaces: &mut m2, regs: &regs, protos: &mut NoPrototypes },
            )
            .unwrap_err();
        assert_eq!(err.to_string(), "Unable to resolve type: int4");
    }
    // a structure without fields is an incomplete stub, not an error
    let bytes = encode_with(|e| {
        use crate::program::model::pcode::ids::{ATTRIB_METATYPE, ATTRIB_NAME, ELEM_TYPE};
        e.open_element(ELEM_TYPE).unwrap();
        e.write_string(ATTRIB_NAME, "s").unwrap();
        e.write_signed_integer(ATTRIB_SIZE, 4).unwrap();
        e.write_string(ATTRIB_METATYPE, "struct").unwrap();
        e.close_element(ELEM_TYPE).unwrap();
    });
    let dec = PackedDecode::new(m2.marshal_factory(), bytes);
    let stub = f
        .decode_type(
            &dec,
            &mut DecodeContext { spaces: &mut m2, regs: &regs, protos: &mut NoPrototypes },
        )
        .unwrap();
    assert!(f.get(stub).is_incomplete());
    // an unknown metatype
    let bytes = encode_with(|e| {
        use crate::program::model::pcode::ids::{ATTRIB_METATYPE, ATTRIB_NAME, ELEM_TYPE};
        e.open_element(ELEM_TYPE).unwrap();
        e.write_string(ATTRIB_NAME, "s").unwrap();
        e.write_signed_integer(ATTRIB_SIZE, 4).unwrap();
        e.write_string(ATTRIB_METATYPE, "weird").unwrap();
        e.close_element(ELEM_TYPE).unwrap();
    });
    let dec = PackedDecode::new(m2.marshal_factory(), bytes);
    let err = f
        .decode_type(
            &dec,
            &mut DecodeContext { spaces: &mut m2, regs: &regs, protos: &mut NoPrototypes },
        )
        .unwrap_err();
    assert_eq!(err.to_string(), "Unknown metatype: weird");
    // an array whose size does not match its elements
    let int4 = ty(&f, "int4");
    let bytes = encode_with(|e| {
        use crate::program::model::pcode::ids::{
            ATTRIB_ARRAYSIZE, ATTRIB_METATYPE, ATTRIB_NAME, ELEM_TYPE,
        };
        e.open_element(ELEM_TYPE).unwrap();
        e.write_string(ATTRIB_NAME, "").unwrap();
        e.write_signed_integer(ATTRIB_SIZE, 13).unwrap();
        e.write_string(ATTRIB_METATYPE, "array").unwrap();
        e.write_signed_integer(ATTRIB_ARRAYSIZE, 3).unwrap();
        f.encode_ref(int4, e, &EncodeContext { spaces: &m, protos: &NoPrototypes }).unwrap();
        e.close_element(ELEM_TYPE).unwrap();
    });
    let dec = PackedDecode::new(m2.marshal_factory(), bytes);
    let err = f
        .decode_type(
            &dec,
            &mut DecodeContext { spaces: &mut m2, regs: &regs, protos: &mut NoPrototypes },
        )
        .unwrap_err();
    assert_eq!(err.to_string(), "Bad size for array of type int4");
    // a prototype with no codec
    let (src, codec) = rich_factory(&m);
    let proto_code = src.iter().find(|&t| src.get(t).name() == "named_fn").unwrap();
    let bytes = encode_with(|e| {
        src.encode_type(proto_code, e, &EncodeContext { spaces: &m, protos: &codec }).unwrap()
    });
    let dec = PackedDecode::new(m2.marshal_factory(), bytes);
    let err = f
        .decode_type(
            &dec,
            &mut DecodeContext { spaces: &mut m2, regs: &regs, protos: &mut NoPrototypes },
        )
        .unwrap_err();
    assert!(err.to_string().contains("prototype codec"), "{err}");
    let err = src
        .encode_type(proto_code, &mut PackedEncode::new(Vec::<u8>::new()), &EncodeContext { spaces: &m, protos: &NoPrototypes })
        .unwrap_err();
    assert!(err.to_string().contains("prototype codec"), "{err}");
}

#[test]
fn code_type_with_prototype_decodes_through_the_codec() {
    let m = arch64();
    let (src, codec) = rich_factory(&m);
    let proto_code = src.iter().find(|&t| src.get(t).name() == "named_fn").unwrap();
    let bytes = encode_with(|e| {
        src.encode_type(proto_code, e, &EncodeContext { spaces: &m, protos: &codec }).unwrap()
    });
    // decode the element twice: first creates it, second finds the stub and the same definition
    let mut g = factory();
    let mut m2 = arch64();
    let mut codec2 = TestCodec::default();
    let dec = PackedDecode::new(m2.marshal_factory(), bytes.clone());
    let one = g
        .decode_type(
            &dec,
            &mut DecodeContext { spaces: &mut m2, regs: &NoRegisters, protos: &mut codec2 },
        )
        .unwrap();
    let dt = g.get(one);
    assert!(!dt.is_incomplete());
    assert!(dt.is_variable_length());
    assert_eq!(dt.as_code().unwrap().proto.as_ref().unwrap().summary.model_name.as_deref(), Some("__fastcall"));
    // decoding the same definition again finds the stub's completed definition
    let dec = PackedDecode::new(m2.marshal_factory(), bytes);
    let two = g
        .decode_type(
            &dec,
            &mut DecodeContext { spaces: &mut m2, regs: &NoRegisters, protos: &mut codec2 },
        )
        .unwrap();
    assert_eq!(one, two);
    assert_eq!(g.get(one).id(), hash_name("named_fn"));
}

#[test]
fn data_organization_and_alignment_map() {
    let mut f = TypeFactory::new(x86_64_env());
    let bytes = encode_with(|e| {
        e.open_element(ELEM_DATA_ORGANIZATION).unwrap();
        for (el, v) in [
            (ELEM_INTEGER_SIZE, 4),
            (ELEM_LONG_SIZE, 4),
            (ELEM_POINTER_SIZE, 8),
            (ELEM_CHAR_SIZE, 1),
            (ELEM_WCHAR_SIZE, 4),
        ] {
            e.open_element(el).unwrap();
            e.write_signed_integer(ATTRIB_VALUE, v).unwrap();
            e.close_element(el).unwrap();
        }
        e.open_element(ELEM_SIZE_ALIGNMENT_MAP).unwrap();
        for (sz, al) in [(1, 1), (2, 2), (4, 4), (8, 8), (16, 16)] {
            e.open_element(ELEM_ENTRY).unwrap();
            e.write_signed_integer(ATTRIB_SIZE, sz).unwrap();
            e.write_signed_integer(ATTRIB_ALIGNMENT, al).unwrap();
            e.close_element(ELEM_ENTRY).unwrap();
        }
        e.close_element(ELEM_SIZE_ALIGNMENT_MAP).unwrap();
        e.close_element(ELEM_DATA_ORGANIZATION).unwrap();
    });
    let m = arch64();
    let dec = PackedDecode::new(m.marshal_factory(), bytes);
    f.decode_data_organization(&dec).unwrap();
    f.setup_sizes();
    assert_eq!(f.size_of_int(), 4);
    assert_eq!(f.size_of_long(), 4); // explicitly set, not derived
    assert_eq!(f.size_of_pointer(), 8);
    assert_eq!(f.size_of_wchar(), 4);
    // gaps copy the alignment of the nearest lower explicit entry
    assert_eq!(f.get_alignment(0).unwrap(), 1);
    assert_eq!(f.get_alignment(3).unwrap(), 2);
    assert_eq!(f.get_alignment(5).unwrap(), 4);
    assert_eq!(f.get_alignment(9).unwrap(), 8);
    assert_eq!(f.get_alignment(16).unwrap(), 16);
    assert_eq!(f.get_alignment(17).unwrap(), 16); // beyond the map
    assert_eq!(f.get_primitive_align_size(12).unwrap(), 16); // alignment 8 for size 12
    assert_eq!(f.get_primitive_align_size(10).unwrap(), 16);

    // a primitive can be measured by its length alone for a while, and gets its aligned size back
    let float10 = f.get_base(10, Metatype::Float).unwrap();
    assert_eq!(f.get(float10).align_size(), 16);
    assert_eq!(f.set_align_size(float10, 10), 16);
    assert_eq!(f.get(float10).align_size(), 10);
    assert_eq!(f.set_align_size(float10, 16), 10);
    assert_eq!(f.get(float10).align_size(), 16);
}

#[test]
fn empty_alignment_map_is_an_error() {
    let mut f = TypeFactory::new(x86_64_env());
    let bytes = encode_with(|e| {
        e.open_element(ELEM_DATA_ORGANIZATION).unwrap();
        e.open_element(ELEM_SIZE_ALIGNMENT_MAP).unwrap();
        e.close_element(ELEM_SIZE_ALIGNMENT_MAP).unwrap();
        e.close_element(ELEM_DATA_ORGANIZATION).unwrap();
    });
    let m = arch64();
    let dec = PackedDecode::new(m.marshal_factory(), bytes);
    assert_eq!(f.decode_data_organization(&dec).unwrap_err().to_string(), "Alignment map empty");
}

#[test]
fn data_organization_skips_unknown_children() {
    let mut f = TypeFactory::new(x86_64_env());
    let bytes = encode_with(|e| {
        use crate::program::model::pcode::ids::ELEM_SHORT_SIZE;
        e.open_element(ELEM_DATA_ORGANIZATION).unwrap();
        e.open_element(ELEM_SHORT_SIZE).unwrap();
        e.write_signed_integer(ATTRIB_VALUE, 2).unwrap();
        e.close_element(ELEM_SHORT_SIZE).unwrap();
        e.open_element(ELEM_INTEGER_SIZE).unwrap();
        e.write_signed_integer(ATTRIB_VALUE, 2).unwrap();
        e.close_element(ELEM_INTEGER_SIZE).unwrap();
        e.close_element(ELEM_DATA_ORGANIZATION).unwrap();
    });
    let m = arch64();
    let dec = PackedDecode::new(m.marshal_factory(), bytes);
    f.decode_data_organization(&dec).unwrap();
    f.setup_sizes();
    assert_eq!(f.size_of_int(), 2);
    assert_eq!(f.size_of_long(), 2);
}

#[test]
fn enum_config() {
    let mut f = TypeFactory::new(x86_64_env());
    let m = arch64();
    let bytes = encode_with(|e| {
        e.open_element(ELEM_ENUM).unwrap();
        e.write_signed_integer(ATTRIB_SIZE, 4).unwrap();
        e.write_bool(ATTRIB_SIGNED, true).unwrap();
        e.close_element(ELEM_ENUM).unwrap();
    });
    let dec = PackedDecode::new(m.marshal_factory(), bytes);
    f.parse_enum_config(&dec).unwrap();
    f.setup_sizes();
    assert_eq!((f.enum_size(), f.enum_metatype()), (4, Metatype::EnumInt));
    f.setup_core_types(CoreTypeSet::Sleigh).unwrap();
    let e = f.get_type_enum("signed_enum").unwrap();
    let dt = f.get(e);
    assert_eq!((dt.size(), dt.metatype(), dt.submeta()), (4, Metatype::Int, SubMetatype::IntEnum));
    let bytes = encode_with(|e| {
        e.open_element(ELEM_ENUM).unwrap();
        e.write_signed_integer(ATTRIB_SIZE, 2).unwrap();
        e.write_bool(ATTRIB_SIGNED, false).unwrap();
        e.close_element(ELEM_ENUM).unwrap();
    });
    let dec = PackedDecode::new(m.marshal_factory(), bytes);
    f.parse_enum_config(&dec).unwrap();
    assert_eq!((f.enum_size(), f.enum_metatype()), (2, Metatype::EnumUint));
}

#[test]
fn enum_marshals_signed_values_and_flags_duplicates() {
    // Negative values are masked to the enumeration size on decode, and duplicate values keep the
    // first name and record a warning.
    use crate::program::model::pcode::ids::{ATTRIB_METATYPE, ATTRIB_NAME, ELEM_TYPE, ELEM_VAL};
    let m = arch64();
    let mut f = factory();
    let bytes = encode_with(|e| {
        e.open_element(ELEM_TYPE).unwrap();
        e.write_string(ATTRIB_NAME, "neg").unwrap();
        e.write_signed_integer(ATTRIB_SIZE, 2).unwrap();
        e.write_string(ATTRIB_METATYPE, "enum_int").unwrap();
        for (name, v) in [("MINUS", -1i64), ("ONE", 1), ("ALSO_ONE", 1)] {
            e.open_element(ELEM_VAL).unwrap();
            e.write_string(ATTRIB_NAME, name).unwrap();
            e.write_signed_integer(ATTRIB_VALUE, v).unwrap();
            e.close_element(ELEM_VAL).unwrap();
        }
        e.close_element(ELEM_TYPE).unwrap();
    });
    let mut m2 = arch64();
    let dec = PackedDecode::new(m.marshal_factory(), bytes);
    let id = f
        .decode_type(
            &dec,
            &mut DecodeContext { spaces: &mut m2, regs: &NoRegisters, protos: &mut NoPrototypes },
        )
        .unwrap();
    let dt = f.get(id);
    assert_eq!((dt.size(), dt.metatype(), dt.submeta()), (2, Metatype::Int, SubMetatype::IntEnum));
    let names = &dt.as_enum().unwrap().namemap;
    assert_eq!(names.get(&0xffff).map(String::as_str), Some("MINUS"));
    assert_eq!(names.get(&1).map(String::as_str), Some("ONE"));
    assert_eq!(names.len(), 2);
    assert_eq!(f.find_warning(id), "Enum \"neg\": Some values do not have unique names");
    assert!(dt.has_warning());
}

#[test]
fn display_format_marshals() {
    let m = arch64();
    let mut f = factory();
    let b = f.get_base_named(4, Metatype::Uint, "fmt4").unwrap();
    f.set_display_format(b, 1);
    let ctx = EncodeContext { spaces: &m, protos: &NoPrototypes };
    let bytes = encode_with(|e| f.encode_type(b, e, &ctx).unwrap());
    let mut g = factory();
    let mut m2 = arch64();
    let dec = PackedDecode::new(m2.marshal_factory(), bytes);
    let id = g
        .decode_type(
            &dec,
            &mut DecodeContext { spaces: &mut m2, regs: &NoRegisters, protos: &mut NoPrototypes },
        )
        .unwrap();
    assert_eq!(g.get(id).display_format(), 1);
    assert_eq!(g.get(id).name(), "fmt4");
}

// ---------------------------------------------------------------------------------------------
// Composite cases of testtypes.cc
// ---------------------------------------------------------------------------------------------
//
// The `type_ordering` assertions on `struct1`/`struct2` are `composite::type_ordering_structs`,
// and the composite data-types, `getExactPiece` and the cast strategy are tested in
// `composite.rs` (this directory's `tests/`).
//
// * `cast_basic`, `cast_pointer`, `cast_enum`, `cast_compare`, `cast_integertoken` need the C
//   parser and `Funcdata`; their data-type-only content (`castStandard`, the subpiece and
//   extension casts) is exercised directly in `composite::cast_*`.
