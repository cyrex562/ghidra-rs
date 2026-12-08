//! Port of `MDMangExtraTest`: extra demangler cases that do not fit the `MDMangBaseTest` pattern.

use crate::demangler::md_mang::MdMang;
use crate::demangler::md_parsable_item::ItemId;

/// `new MDMangGhidra()` with `errorOnRemainingChars` and `demangleOnlyKnownPatterns` set, run
/// through `demangle()`.
fn demangle_known(mangled: &str) -> (MdMang, ItemId) {
    let mut m = MdMang::new_ghidra();
    m.set_mangled_symbol(mangled);
    m.set_error_on_remaining_chars(true);
    m.set_demangle_only_known_patterns(true);
    let item = m.demangle().expect("demangles").expect("an item");
    (m, item)
}

fn nested_of(m: &MdMang, item: ItemId) -> Vec<ItemId> {
    let type_info = m.get_type_info(item).expect("type info");
    m.get_nested_qualifications(type_info)
}

#[test]
fn vx_table_nested_qualifications() {
    let (mut m, item) = demangle_known("??_7a@b@@6Bc@d@e@@f@g@h@@i@j@k@@@");
    assert_eq!(m.to_string_of(item), "const b::a::`vftable'{for `e::d::c's `h::g::f's `k::j::i'}");
    let q = nested_of(&m, item);
    assert_eq!(q.len(), 3);
    assert_eq!(m.to_string_of(q[0]), "e::d::c");
    assert_eq!(m.to_string_of(q[1]), "h::g::f");
    assert_eq!(m.to_string_of(q[2]), "k::j::i");
}

/// Backref used in parentage.
#[test]
fn vx_table_nested_qualification_with_backref() {
    let (mut m, item) = demangle_known("??_7a@b@@6B01@@");
    assert_eq!(m.to_string_of(item), "const b::a::`vftable'{for `b::a'}");
    let q = nested_of(&m, item);
    assert_eq!(q.len(), 1);
    assert_eq!(m.to_string_of(q[0]), "b::a");
}

/// Anonymous namespace in owner.
#[test]
fn vx_table_anonymous_ns_in_owner() {
    let (mut m, item) = demangle_known("??_7a@?A0xfedcba98@b@@6B@");
    assert_eq!(nested_of(&m, item).len(), 0);
    assert_eq!(m.to_string_of(item), "const b::`anonymous namespace'::a::`vftable'");
    m.get_output_options_mut().set_use_encoded_anonymous_namespace(true);
    assert_eq!(m.to_string_of(item), "const b::_anon_FEDCBA98::a::`vftable'");
}

/// Anonymous namespace in owner and backref.
#[test]
fn vx_table_anonymous_ns_in_owner_and_backref() {
    let (mut m, item) = demangle_known("??_7a@?A0xfedcba98@b@@6B012@01@@");
    let q = nested_of(&m, item);
    assert_eq!(q.len(), 2);
    assert_eq!(
        m.to_string_of(item),
        "const b::`anonymous namespace'::a::`vftable'{for `b::A0xfedcba98::a's `A0xfedcba98::a'}"
    );
    assert_eq!(m.to_string_of(q[0]), "b::A0xfedcba98::a");
    assert_eq!(m.to_string_of(q[1]), "A0xfedcba98::a");
    m.get_output_options_mut().set_use_encoded_anonymous_namespace(true);
    assert_eq!(
        m.to_string_of(item),
        "const b::_anon_FEDCBA98::a::`vftable'{for `b::_anon_FEDCBA98::a's `_anon_FEDCBA98::a'}"
    );
    assert_eq!(m.to_string_of(q[0]), "b::_anon_FEDCBA98::a");
    assert_eq!(m.to_string_of(q[1]), "_anon_FEDCBA98::a");
}

/// Eliminate complex tag in template arguments.
#[test]
fn demangle_name_with_complex_tag_in_template_arguments_with_back_ref() {
    let (mut m, item) = demangle_known("?Ti@@3V?$Tc@V?$Tb@H@@0@@A");
    assert_eq!(m.to_string_of(item), "class Tc<class Tb<int>,class Tb<int> > Ti");
    m.get_output_options_mut().set_apply_udt_argument_type_tag(false);
    assert_eq!(m.to_string_of(item), "class Tc<Tb<int>,Tb<int> > Ti");
}

/// Eliminate complex tag in template arguments (`demangleType()`).
#[test]
fn demangle_type_with_complex_tag_in_template_arguments() {
    let mut m = MdMang::new_ghidra();
    m.set_mangled_symbol(".?AV?$name0@Uname1@@Uname2@@@@");
    m.set_error_on_remaining_chars(true);
    let item = m.demangle_type().expect("demangles");
    assert_eq!(m.to_string_of(item), "class name0<struct name1,struct name2>");
    m.get_output_options_mut().set_apply_udt_argument_type_tag(false);
    assert_eq!(m.to_string_of(item), "class name0<name1,name2>");
}

/// Eliminate complex tag in template arguments.
#[test]
fn demangle_template_constructor_with_tag_in_template_and_function_arguments() {
    let (mut m, item) = demangle_known("??0?$AAA@VBBB@@@ANS@@QAE@VBBB@@@Z");
    assert_eq!(m.to_string_of(item), "public: __thiscall ANS::AAA<class BBB>::AAA<class BBB>(class BBB)");
    m.get_output_options_mut().set_apply_udt_argument_type_tag(false);
    assert_eq!(m.to_string_of(item), "public: __thiscall ANS::AAA<BBB>::AAA<BBB>(BBB)");
}

#[test]
fn simple_demangle_type() {
    let mut m = MdMang::new_ghidra();
    m.set_mangled_symbol(".?AUname0@name1@@");
    m.set_error_on_remaining_chars(true);
    let item = m.demangle_type().expect("demangles");
    assert_eq!(m.to_string_of(item), "struct name1::name0");
}

/// `demangleType()` must retry in LLVM mode.
#[test]
fn demangle_type_with_retry() {
    let mut m = MdMang::new_ghidra();
    m.set_mangled_symbol(".?AW4name0@?name1@name2@@YAX_N@Z@");
    m.set_error_on_remaining_chars(true);
    let item = m.demangle_type().expect("demangles");
    assert_eq!(m.to_string_of(item), "enum `void __cdecl name2::name1(bool)'::name0");
}

// ----- MDMangUtilsTest -------------------------------------------------------------------

use crate::app::util::symbol_path::{SymbolPath, SymbolPathNode};
use crate::demangler::md_mang_utils::{standardize_symbol_path_ticks, standardize_symbol_path_underscores};

fn path_of(parts: &[&str]) -> SymbolPathNode {
    SymbolPathNode::from_names(parts.iter().map(|p| p.to_string()).collect()).unwrap()
}

/// The shared body of the three `getSymbolPath`/`getSimpleSymbolPath` tests.
fn check_symbol_paths(mangled: &str, expected: &str, simple_expected: &str, expected_demangled: &str) {
    let mut m = MdMang::new_ghidra();
    m.set_mangled_symbol(mangled);
    m.set_error_on_remaining_chars(true);
    let item = m.demangle_type().expect("demangles");
    let demangled = m.to_string_of(item);
    let symbol_path = m.get_symbol_path(item).expect("a symbol path");
    let simple_symbol_path = m.get_simple_symbol_path(item).expect("a simple symbol path");
    assert_eq!(symbol_path.path(), expected);
    assert_eq!(simple_symbol_path.path(), simple_expected);
    assert_eq!(demangled, expected_demangled);
}

#[test]
fn with_lambda_and_simple_conversion_applies() {
    check_symbol_paths(
        ".?AV<lambda_0>@?0??name0@name1@@YA?AUname2@2@Uname3@2@Uname4@2@@Z@",
        "`name1::name2 __cdecl name1::name0(name1::name3,name1::name4)'::`1'::<lambda_0>",
        "name1::name0::`1'::<lambda_0>",
        "class `struct name1::name2 __cdecl name1::name0(struct name1::name3,struct name1::name4)'::`1'::<lambda_0>",
    );
}

#[test]
fn type_namespace_simple_conversion_does_not_apply_1() {
    let expected = "name8::name7::name0<`public: virtual void __cdecl name4::`anonymous namespace'::name2::name1(Aname3::name5,int,Aname3::name6 const &)'::`1'::<lambda_0> &&>";
    check_symbol_paths(
        ".?AU?$name0@$$QEAV<lambda_0>@?0??name1@name2@?Aname3@name4@@UEAAXVname5@4@HAEBVname6@4@@Z@@name7@name8@@",
        expected,
        expected,
        "struct name8::name7::name0<class `public: virtual void __cdecl name4::`anonymous namespace'::name2::name1(class Aname3::name5,int,class Aname3::name6 const & __ptr64) __ptr64'::`1'::<lambda_0> && __ptr64>",
    );
}

#[test]
fn type_namespace_simple_conversion_does_not_apply_2() {
    let expected = "name4::name3::name0<`public: virtual __cdecl name2::Aname1::~Aname1(void)'::`1'::<lambda_0> &&>";
    check_symbol_paths(
        ".?AU?$name0@$$QEAV<lambda_0>@?0???1Aname1@name2@@UEAA@XZ@@name3@name4@@",
        expected,
        expected,
        "struct name4::name3::name0<class `public: virtual __cdecl name2::Aname1::~Aname1(void) __ptr64'::`1'::<lambda_0> && __ptr64>",
    );
}

#[test]
fn standardize_symbol_path_ticks_test() {
    let result = standardize_symbol_path_ticks(&path_of(&["name0", "__l1", "name2"]));
    assert_eq!(result.path(), "name0::`1'::name2");
}

#[test]
fn standardize_symbol_path_with_embedded_ticks() {
    let result = standardize_symbol_path_ticks(&path_of(&["name0", "__l1", "name2(name3::__l4::name5)"]));
    assert_eq!(result.path(), "name0::`1'::name2(name3::`4'::name5)");
}

#[test]
fn standardize_symbol_path_underscores_test() {
    let result = standardize_symbol_path_underscores(&path_of(&["name0", "`1'", "name2"]));
    assert_eq!(result.path(), "name0::__l1::name2");
}

#[test]
fn standardize_symbol_path_with_embedded_underscores() {
    let result = standardize_symbol_path_underscores(&path_of(&["name0", "`1'", "name2(name3::`4'::name5)"]));
    assert_eq!(result.path(), "name0::__l1::name2(name3::__l4::name5)");
}
