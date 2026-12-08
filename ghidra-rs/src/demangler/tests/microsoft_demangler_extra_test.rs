//! Port of `ghidra.app.util.demangler.microsoft.MicrosoftDemanglerExtraTest`: extra demangler
//! testing for special cases that do not fit the pattern of `MDMangBaseTest` and
//! `MicrosoftDemanglerTest`.
//!
//! The Java suite builds a 32-bit and a 64-bit x86 program, each with a `.text` block at
//! `0x01001000` and an empty function at `0x01001010`. The "function" addresses of the tests are
//! that function's entry; the "non-function" address is the start of the block.

use crate::app::plugin::core::analysis::test_support::{at, create_function, program_of_language, Block};
use crate::demangler::demangled::Demangled;
use crate::demangler::demangled_object::DemangledObject;
use crate::demangler::md_parsable_item::Item;
use crate::demangler::microsoft::microsoft_demangler::MicrosoftDemangler;
use crate::demangler::microsoft::microsoft_demangler_options::MicrosoftDemanglerOptions;
use crate::demangler::microsoft::microsoft_mangled_context::{MicrosoftMangledContext, ProgramFacts};
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;

const BLOCK_ADDRESS: i64 = 0x0100_1000;
const FUNCTION_ADDRESS: i64 = 0x0100_1010;

/// `setUp` of one architecture: the program, its non-function address and its function address.
fn program(test: &str, language: &str) -> Option<(ProgramDB, Address, Address)> {
    let mut code = vec![0xccu8; 0x100];
    code[0x10] = 0xc3;
    let db = program_of_language(
        test,
        language,
        &[Block { name: ".text", start: BLOCK_ADDRESS, bytes: &code, execute: true }],
    )?;
    create_function(&db, FUNCTION_ADDRESS);
    let non_function = at(&db, BLOCK_ADDRESS);
    let function = at(&db, FUNCTION_ADDRESS);
    Some((db, non_function, function))
}

fn program32(test: &str) -> Option<(ProgramDB, Address, Address)> {
    program(test, "x86:LE:32:default")
}

fn program64(test: &str) -> Option<(ProgramDB, Address, Address)> {
    program(test, "x86:LE:64:default")
}

fn context(
    db: &ProgramDB,
    mangled: &str,
    address: &Address,
    error_on_remaining_chars: bool,
) -> MicrosoftMangledContext {
    let mut options = MicrosoftDemanglerOptions::new();
    options.set_error_on_remaining_chars(error_on_remaining_chars);
    MicrosoftMangledContext::with_program_facts(
        options,
        mangled,
        Some(address.clone()),
        ProgramFacts::of(db, Some(address)),
    )
}

/// What the tests read of the `MDObjectC` of the last demangling: the calling convention, the
/// number of parameter bytes and the printed text.
fn object_c_of(demangler: &MicrosoftDemangler) -> (Option<&'static str>, i32, String) {
    let item = demangler.md_item();
    let demangling = item.as_ref().expect("an item was demangled");
    assert!(matches!(demangling.mdm.item_of(demangling.item), Item::ObjectC(_)), "an MDObjectC");
    (
        demangling.mdm.object_c_calling_convention(demangling.item),
        demangling.mdm.object_c_num_parameter_bytes(demangling.item),
        demangling.mdm.clone().to_string_of(demangling.item),
    )
}

fn function_text(object: &Option<Box<dyn DemangledObject>>) -> Option<String> {
    object.as_ref().map(|object| object.get_signature())
}

//==============================================================================================
// Helpers

fn process_function(
    db: &ProgramDB,
    function_address: &Address,
    error_on_remaining_chars: bool,
    mangled: &str,
    expect_demangled: &str,
    expected_function: Option<&str>,
    expected_convention: Option<&str>,
    expected_num_bytes: i32,
) {
    let demangler = MicrosoftDemangler::new();
    let context = context(db, mangled, function_address, error_on_remaining_chars);

    // Testing Demangled hierarchy
    let demangled = demangler.demangle_microsoft(&context).expect("demangles");
    assert_eq!(function_text(&demangled).as_deref(), expected_function);

    // Testing MDMang hierarchy
    let (convention, num_parameter_bytes, text) = object_c_of(&demangler);
    assert_eq!(convention, expected_convention);
    assert_eq!(num_parameter_bytes, expected_num_bytes);
    assert_eq!(text, expect_demangled);
}

fn process_non_function(db: &ProgramDB, address: &Address, mangled: &str, expect_demangled: &str) {
    // Important to set to false to standardize our test results to simple expected results. When
    // the C-style symbols do not create function results either because there is not a function
    // at the address or because of the architecture, we might end up with remaining characters
    // because the demangler sets its index back to the start.
    process_function(db, address, false, mangled, expect_demangled, None, None, 0);
}

fn process_with_32_function(
    test: &str,
    mangled: &str,
    expect_demangled: &str,
    expected_function: &str,
    expected_convention: &str,
    expected_num_bytes: i32,
) {
    let Some((db, _, function)) = program32(test) else { return };
    // the 32-bit function tests keep the default of erroring on remaining characters
    process_function(
        &db,
        &function,
        true,
        mangled,
        expect_demangled,
        Some(expected_function),
        Some(expected_convention),
        expected_num_bytes,
    );
}

fn process_with_32_non_function(test: &str, mangled: &str, expect_demangled: &str) {
    let Some((db, non_function, _)) = program32(test) else { return };
    process_non_function(&db, &non_function, mangled, expect_demangled);
}

/// `processWith64Function` of the cases whose function is expected (vectorcall) and of the
/// cases that give none; the options always turn the error on remaining characters off.
fn process_with_64_function(
    test: &str,
    mangled: &str,
    expect_demangled: &str,
    expected_function: Option<&str>,
    expected_convention: Option<&str>,
    expected_num_bytes: i32,
) {
    let Some((db, _, function)) = program64(test) else { return };
    process_function(
        &db,
        &function,
        false,
        mangled,
        expect_demangled,
        expected_function,
        expected_convention,
        expected_num_bytes,
    );
}

fn process_with_64_non_function(test: &str, mangled: &str, expect_demangled: &str) {
    let Some((db, non_function, _)) = program64(test) else { return };
    process_non_function(&db, &non_function, mangled, expect_demangled);
}

//==============================================================================================

#[test]
fn test_vx_table_anonymous_ns_in_owner_and_backref() {
    let Some((db, address32, _)) = program32("test_vx_table_anonymous_ns_in_owner_and_backref") else {
        return;
    };
    let mangled = "??_7a@?A0xfedcba98@b@@6B012@01@@";
    let m_truth =
        "const b::`anonymous namespace'::a::`vftable'{for `b::A0xfedcba98::a's `A0xfedcba98::a'}";
    let g_truth = "const b::_anon_FEDCBA98::a::`vftable'{for `b::_anon_FEDCBA98::a's `_anon_FEDCBA98::a'}";

    let demangler = MicrosoftDemangler::new();
    let context = MicrosoftMangledContext::with_program_facts(
        MicrosoftDemanglerOptions::new(),
        mangled,
        Some(address32.clone()),
        ProgramFacts::of(&db, Some(&address32)),
    );
    let object = demangler.demangle_microsoft(&context).expect("demangles").expect("an object");

    assert_eq!(object.get_original_demangled(), m_truth);

    let item = demangler.md_item();
    let demangling = item.as_ref().expect("an item");
    assert_eq!(demangling.mdm.clone().to_string_of(demangling.item), g_truth);
}

//==============================================================================================

/// This test checks that we can provide a mangled string for a function namespace. The return
/// string from `getOriginalMangled()` is not null only for this special circumstance. So, in
/// normal processing, we should check it for non-null to determine that we have a result of this
/// form. The symbol here is from our cn3.cpp source target.
#[test]
fn test_function_namespace() {
    let Some((db, address32, _)) = program32("test_function_namespace") else { return };
    let mangled = "?fn3@?2??Bar3@Foo2b@@SAHXZ@4HA";
    let whole_truth = "int `public: static int __cdecl Foo2b::Bar3(void)'::`3'::fn3";
    let function_namespace_mangled_truth = "?Bar3@Foo2b@@SAHXZ";
    let function_namespace_truth = "public: static int __cdecl Foo2b::Bar3(void)";

    let demangler = MicrosoftDemangler::new();
    let context = context(&db, mangled, &address32, true);
    let object = demangler.demangle_microsoft(&context).expect("demangles").expect("an object");
    {
        let item = demangler.md_item();
        let demangling = item.as_ref().expect("an item");
        assert_eq!(demangling.mdm.clone().to_string_of(demangling.item), whole_truth);
    }

    let mangled_function_namespace =
        object.get_namespace().expect("a namespace").get_namespace().expect("a function namespace").get_mangled_string();
    assert_eq!(mangled_function_namespace, function_namespace_mangled_truth);

    let context = context_for(&db, &mangled_function_namespace, &address32);
    demangler.demangle_microsoft(&context).expect("demangles");
    let item = demangler.md_item();
    let demangling = item.as_ref().expect("an item");
    assert_eq!(demangling.mdm.clone().to_string_of(demangling.item), function_namespace_truth);
}

fn context_for(db: &ProgramDB, mangled: &str, address: &Address) -> MicrosoftMangledContext {
    context(db, mangled, address, true)
}

//==============================================================================================
// Following are C-style mangling scheme under 32-bit model; __vectorcall also valid for 64-bit
//      __cdecl: '_' prefix; no suffix; example "_name"
//    __stdcall: '_' prefix; "@<decimal_digits>" suffix; example "_name@12"
//   __fastcall: '@' prefix; "@<decimal_digits>" suffix; example "@name@12"
// __vectorcall: no prefix; "@@<decimal_digits>" suffix; example "name@@12"
//
// Each uses additional context information for demangling: the architecture size and whether the
// symbol is demangled for a known function.

// Scheme: cdecl; Architecture size: 32; Function present: yes
// Result: cdecl function (stripped '_'); 0 bytes
#[test]
fn test_c_style_cdecl_with_32_function() {
    process_with_32_function(
        "test_c_style_cdecl_with_32_function",
        "_func_cdecl",
        "func_cdecl",
        "__cdecl func_cdecl(void)",
        "__cdecl",
        0,
    );
}

// Scheme: cdecl; Architecture size: 32; Function present: no
// Result: no function; 0 bytes
#[test]
fn test_c_style_cdecl_with_32_no_function() {
    process_with_32_non_function("test_c_style_cdecl_with_32_no_function", "_func_cdecl", "_func_cdecl");
}

// Scheme: cdecl; Architecture size: 64; Function present: yes
// Result: no function; 0 bytes
#[test]
fn test_c_style_cdecl_with_64_function() {
    process_with_64_function("test_c_style_cdecl_with_64_function", "_func_cdecl", "_func_cdecl", None, None, 0);
}

// Scheme: cdecl; Architecture size: 64; Function present: no
// Result: no function; 0 bytes
#[test]
fn test_c_style_cdecl_with_64_no_function() {
    process_with_64_non_function("test_c_style_cdecl_with_64_no_function", "_func_cdecl", "_func_cdecl");
}

// Scheme: stdcall; Architecture size: 32; Function present: yes
// Result: stdcall function; 12 bytes
#[test]
fn test_c_style_stdcall_with_32_function() {
    process_with_32_function(
        "test_c_style_stdcall_with_32_function",
        "_func_stdcall@12",
        "__stdcall func_stdcall,12",
        "__stdcall func_stdcall(void)",
        "__stdcall",
        12,
    );
}

// Scheme: stdcall; Architecture size: 32; Function present: no
// Result: no function; 0 bytes
#[test]
fn test_c_style_stdcall_with_32_no_function() {
    process_with_32_non_function("test_c_style_stdcall_with_32_no_function", "_func_stdcall@12", "_func_stdcall");
}

// Scheme: stdcall; Architecture size: 64; Function present: yes
// Result: no function; 0 bytes
#[test]
fn test_c_style_stdcall_with_64_function() {
    process_with_64_function("test_c_style_stdcall_with_64_function", "_func_stdcall@12", "_func_stdcall", None, None, 0);
}

// Scheme: stdcall; Architecture size: 64; Function present: no
// Result: no function; 0 bytes
#[test]
fn test_c_style_stdcall_with_64_no_function() {
    process_with_64_non_function("test_c_style_stdcall_with_64_no_function", "_func_stdcall@12", "_func_stdcall");
}

// Scheme: fastcall; Architecture size: 32; Function present: yes
// Result: fastcall function (stripped '@'); 12 bytes
#[test]
fn test_c_style_fastcall_with_32_function() {
    process_with_32_function(
        "test_c_style_fastcall_with_32_function",
        "@func_fastcall@12",
        "__fastcall func_fastcall,12",
        "__fastcall func_fastcall(void)",
        "__fastcall",
        12,
    );
}

// Scheme: fastcall; Architecture size: 32; Function present: no
// Result: no function; the prefix '@' causes an empty name
#[test]
fn test_c_style_fastcall_with_32_no_function() {
    process_with_32_non_function("test_c_style_fastcall_with_32_no_function", "@func_fastcall@12", "");
}

// Scheme: fastcall; Architecture size: 64; Function present: yes
// Result: no function; the prefix '@' causes an empty name
#[test]
fn test_c_style_fastcall_with_64_function() {
    process_with_64_function("test_c_style_fastcall_with_64_function", "@func_fastcall@12", "", None, None, 0);
}

// Scheme: fastcall; Architecture size: 64; Function present: no
// Result: no function; the prefix '@' causes an empty name
#[test]
fn test_c_style_fastcall_with_64_no_function() {
    process_with_64_non_function("test_c_style_fastcall_with_64_no_function", "@func_fastcall@12", "");
}

// Scheme: vectorcall; Architecture size: 32; Function present: yes
// Result: vectorcall function; 12 bytes
#[test]
fn test_c_style_vectorcall_with_32_function() {
    process_with_32_function(
        "test_c_style_vectorcall_with_32_function",
        "func_vectorcall@@12",
        "__vectorcall func_vectorcall,12",
        "__vectorcall func_vectorcall(void)",
        "__vectorcall",
        12,
    );
}

// Scheme: vectorcall; Architecture size: 32; Function present: no
// Result: no function; 0 bytes
#[test]
fn test_c_style_vectorcall_with_32_no_function() {
    process_with_32_non_function(
        "test_c_style_vectorcall_with_32_no_function",
        "func_vectorcall@@12",
        "func_vectorcall",
    );
}

// Scheme: vectorcall; Architecture size: 64; Function present: yes
// Result: vectorcall function; 12 bytes
#[test]
fn test_c_style_vectorcall_with_64_function() {
    process_with_64_function(
        "test_c_style_vectorcall_with_64_function",
        "func_vectorcall@@12",
        "__vectorcall func_vectorcall,12",
        Some("__vectorcall func_vectorcall(void)"),
        Some("__vectorcall"),
        12,
    );
}

// Scheme: vectorcall; Architecture size: 64; Function present: no
// Result: no function; 0 bytes
#[test]
fn test_c_style_vectorcall_with_64_no_function() {
    process_with_64_non_function(
        "test_c_style_vectorcall_with_64_no_function",
        "func_vectorcall@@12",
        "func_vectorcall",
    );
}
