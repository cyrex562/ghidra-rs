//! Port of `ghidra.app.util.demangler.gnu.GnuDemanglerTest`.
//!
//! The Java suite builds a `ToyProgramBuilder("test", true)` program with a `.text` block at
//! `0x01001000` of `0x100` bytes. The release distribution does not ship the Toy language, so the
//! program here is an x86-64 one (little-endian, 8-byte pointers) with the same block. The 12.2 API takes the options in the
//! mangled context; this crate's [`MangledContext`] carries the base options only, so a test that
//! sets GNU options passes them to `GnuDemangler::demangle_with_options`, which is where Java's
//! context options are read.

use crate::app::plugin::core::analysis::test_support::{at, program_of_language, Block};
use crate::demangler::demangled_data_type::DemangledTypeContext;
use crate::demangler::demangled::Demangled;
use crate::demangler::demangled_function::DemangledFunction;
use crate::demangler::demangled_object::DemangledObject;
use crate::demangler::demangler::Demangler;
use crate::demangler::demangler_options::DemanglerOptions;
use crate::demangler::gnu::gnu_demangler_native_process::get_demangler_native_process;
use crate::demangler::gnu::{GnuDemangler, GnuDemanglerFormat, GnuDemanglerOptions};
use crate::demangler::mangled_context::MangledContext;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::data::function_definition_value::{NamedTypeKind, SignatureDataType};
use crate::program::model::listing::CommentType;
use crate::program::model::symbol::{SourceType, SymbolTable};
use crate::util::task::DummyMonitor;

const BLOCK: i64 = 0x0100_1000;

/// `setUp`, with the block's bytes set by the test (the Java tests write them afterwards).
fn program(test: &str, bytes: &[u8]) -> Option<ProgramDB> {
    let mut code = vec![0u8; 0x100];
    code[..bytes.len()].copy_from_slice(bytes);
    program_of_language(test, "x86:LE:64:default", &[Block { name: ".text", start: BLOCK, bytes: &code, execute: false }])
}

fn context(mangled: &str) -> MangledContext {
    MangledContext::new(None, DemanglerOptions::new(), mangled.to_string(), None)
}

#[test]
fn test_non_mangled_symbol_demangle_only_known_patterns_true() {
    let Some(_db) = program("test_non_mangled_symbol_demangle_only_known_patterns_true", &[]) else { return };
    let mangled = "Java_org_sqlite_NativeDB__1exec";
    let demangler = GnuDemangler::new();

    let mut options = GnuDemanglerOptions::new();
    options.base_mut().set_demangle_only_known_patterns(true);

    // this throws an exception with the bug in place
    if let Err(e) = demangler.demangle_string(mangled) {
        panic!("Should not have encountered exception when ignoring unknown symbols: {e}");
    }
}

#[test]
fn test_demangle_only_known_patterns_false() {
    let Some(_db) = program("test_demangle_only_known_patterns_false", &[]) else { return };
    let mangled = "abracadabra_hocus_pocus";
    let demangler = GnuDemangler::new();

    let mut options = GnuDemanglerOptions::new();
    options.base_mut().set_demangle_only_known_patterns(false);
    let result = demangler.demangle_with_options(&context(mangled), &options);
    assert!(result.is_err(), "Demangle should have failed attempting to demangle a non-mangled string");
}

#[test]
fn test_use_standard_replacements() {
    let Some(_db) = program("test_use_standard_replacements", &[]) else { return };
    // Mangled: _ZTv0_n24_NSt19basic_ostringstreamIcSt11char_traitsIcE14pool_allocatorIcEED0Ev
    //
    // Demangled: virtual thunk to std::basic_ostringstream<char, std::char_traits<char>, pool_allocator<char> >::~basic_ostringstream()
    //
    // Replaced: virtual thunk to undefined __thiscall std::ostringstream::~ostringstream(void)
    let mangled = "_ZTv0_n24_NSt19basic_ostringstreamIcSt11char_traitsIcE14pool_allocatorIcEED0Ev";
    let demangler = GnuDemangler::new();

    let mut options = GnuDemanglerOptions::new();
    options.set_use_standard_replacements(true);
    let mangled_context = context(mangled);
    let dobj = demangler.demangle_with_options(&mangled_context, &options).unwrap().expect("an object");

    assert_eq!(
        "virtual thunk to undefined __thiscall std::ostringstream::~ostringstream(void)",
        dobj.get_signature()
    );
    assert_eq!(
        Some("virtual thunk to std::basic_ostringstream<char, std::char_traits<char>, pool_allocator<char> >::~basic_ostringstream()"),
        dobj.base().raw_demangled.as_deref()
    );

    // Now disable demangled string replacement
    options.set_use_standard_replacements(false); // options are still in context
    let dobj = demangler.demangle_with_options(&mangled_context, &options).unwrap().expect("an object");

    assert_eq!(
        "virtual thunk to undefined __thiscall std::basic_ostringstream<char,std::char_traits<char>,pool_allocator<char>>::~basic_ostringstream(void)",
        dobj.get_signature()
    );
}

/// The type of the first parameter of `dobj`, as `getDataType` makes it.
fn first_parameter_type(dobj: &dyn DemangledObject) -> (SignatureDataType, DemangledTypeContext) {
    let any: &dyn std::any::Any = dobj;
    let function = any.downcast_ref::<DemangledFunction>().expect("a function");
    let ctx = DemangledTypeContext::default();
    let dt = function.get_parameters()[0].get_type().get_data_type(&ctx);
    (dt, ctx)
}

#[test]
fn test_use_standard_replacements2() {
    let Some(_db) = program("test_use_standard_replacements2", &[]) else { return };
    // Mangled: _ZN7Greeter5greetENSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE
    //
    // Demangled: undefined Greeter::greet(std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>)
    //
    // Replaced: undefined Greeter::greet(std::string)
    let mangled = "_ZN7Greeter5greetENSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE";
    let demangler = GnuDemangler::new();

    let mut options = GnuDemanglerOptions::new();
    options.set_use_standard_replacements(true);
    let dobj = demangler.demangle_with_options(&context(mangled), &options).unwrap().expect("an object");

    assert_eq!("undefined Greeter::greet(std::__cxx11::string)", dobj.get_signature());

    // an empty, not yet defined structure of the demangler's category
    let (dt, ctx) = first_parameter_type(&*dobj);
    assert_eq!(
        SignatureDataType::Named {
            kind: NamedTypeKind::Structure,
            category: "/Demangler/std/__cxx11".to_string(),
            name: "string".to_string(),
        },
        dt
    );
    assert!(ctx.created_types.borrow().is_empty());

    // Now disable demangled string replacement
    options.set_use_standard_replacements(false);
    let dobj = demangler.demangle_with_options(&context(mangled), &options).unwrap().expect("an object");

    assert_eq!(
        "undefined Greeter::greet(std::__cxx11::basic_string<char,std::char_traits<char>,std::allocator<char>>)",
        dobj.get_signature()
    );

    // `typedef basic_string undefined`
    let (dt, _) = first_parameter_type(&*dobj);
    assert_eq!(
        SignatureDataType::Named {
            kind: NamedTypeKind::Typedef,
            category: "/Demangler/std/__cxx11".to_string(),
            name: "basic_string".to_string(),
        },
        dt
    );
}

#[test]
fn test_demangle_only_known_patterns_true() {
    let Some(_db) = program("test_demangle_only_known_patterns_true", &[]) else { return };
    let demangler = GnuDemangler::new();
    let result = demangler.demangle_string("abracadabra_hocus_pocus").unwrap();
    assert!(result.is_none(), "Demangle did not skip a name that does not match a known mangled pattern");
}

#[test]
fn test_demangle_type_info() {
    let mangled = "_ZTIN6AP_HAL3HAL9CallbacksE";
    // `memory.setInt(01001000, 0x1001010)`; little-endian here
    let Some(mut db) = program("test_demangle_type_info", &[0x10, 0x10, 0x00, 0x01, 0, 0, 0, 0]) else { return };
    let address = at(&db, BLOCK);
    db.get_symbol_table().write().unwrap().create_label(&address, mangled, SourceType::Imported).unwrap();

    let demangler = GnuDemangler::new();
    let obj = demangler.demangle_string(mangled).unwrap().expect("an object");

    assert!(obj.apply_to(&mut db, &address, &DemanglerOptions::new(), &DummyMonitor).unwrap());

    let symbols = db.get_symbol_table();
    let symbols = symbols.read().unwrap();
    let s = symbols.get_primary_symbol(&address).unwrap().expect("a primary symbol");
    assert_eq!("typeinfo", s.get_name());
    assert_eq!("AP_HAL::HAL::Callbacks", symbols.get_namespace_by_id(s.get_parent_id()).unwrap().expect("a parent namespace").get_name_with_path(true));

    assert_eq!(
        Some("typeinfo for AP_HAL::HAL::Callbacks".to_string()),
        db.get_comment(CommentType::Plate, &address)
    );

    let d = db.defined_data_at(&address).expect("defined data");
    assert!(d.is_pointer());
}

#[test]
fn test_demangle_type_info_name() {
    let mangled = "_ZTSN6AP_HAL3HAL9CallbacksE";
    let Some(mut db) = program("test_demangle_type_info_name", b"ABC\0") else { return };
    let address = at(&db, BLOCK);
    db.get_symbol_table().write().unwrap().create_label(&address, mangled, SourceType::Imported).unwrap();

    let demangler = GnuDemangler::new();
    let obj = demangler.demangle_string(mangled).unwrap().expect("an object");

    assert_eq!("typeinfo name for AP_HAL::HAL::Callbacks", obj.get_signature_formatted(false));

    assert!(obj.apply_to(&mut db, &address, &DemanglerOptions::new(), &DummyMonitor).unwrap());

    let symbols = db.get_symbol_table();
    let symbols = symbols.read().unwrap();
    let s = symbols.get_primary_symbol(&address).unwrap().expect("a primary symbol");
    assert_eq!("typeinfo-name", s.get_name());
    assert_eq!("AP_HAL::HAL::Callbacks", symbols.get_namespace_by_id(s.get_parent_id()).unwrap().expect("a parent namespace").get_name_with_path(true));

    assert_eq!(
        Some("typeinfo name for AP_HAL::HAL::Callbacks".to_string()),
        db.get_comment(CommentType::Plate, &address)
    );

    let d = db.defined_data_at(&address).expect("defined data");
    // `d.getDataType() instanceof TerminatedStringDataType` and `d.getValue()` is "ABC"
    assert_eq!("TerminatedCString", d.data_type().get_name());
    assert_eq!(4, d.length());
}

#[test]
fn test_demangler_format_edg_demangle_only_known_patterns_true() {
    // Note: This test is less of a requirement and more of an observation. This symbol was seen
    // in the wild and is claimed to be of the Edison Design Group (EDG) format. It fails our
    // parsing due to its resemblance to non-mangled text. If we update the code that checks for
    // this noise, then this test and its partner should be consolidated.
    let Some(_db) = program("test_demangler_format_edg_demangle_only_known_patterns_true", &[]) else { return };
    let mangled = "_$_10MyFunction";
    let demangler = GnuDemangler::new();

    let options = GnuDemanglerOptions::with_format(GnuDemanglerFormat::Edg).unwrap();
    let result = demangler.demangle_with_options(&context(mangled), &options).unwrap();
    assert!(result.is_none());
}

#[test]
fn test_demangler_format_edg_demangle_only_known_patterns_false() {
    let Some(_db) = program("test_demangler_format_edg_demangle_only_known_patterns_false", &[]) else { return };
    let mangled = "_$_10MyFunction";
    let demangler = GnuDemangler::new();

    let mut options = GnuDemanglerOptions::with_format_deprecated(GnuDemanglerFormat::Auto, true).unwrap();
    options.base_mut().set_demangle_only_known_patterns(false);
    let result = demangler.demangle_with_options(&context(mangled), &options).unwrap().expect("an object");
    assert_eq!("undefined MyFunction::~MyFunction(void)", result.get_signature_formatted(false));
}

#[test]
fn test_demangler_format_code_warrior_mac_os8or9() {
    // NOTE: mangled CodeWarrior format symbols with templates will fail: the GNU demangler does
    // not support CodeWarrior. `.scroll__10TTextPanelFUcsi`
    let Some(_db) = program("test_demangler_format_code_warrior_mac_os8or9", &[]) else { return };
    let mangled = ".scroll__10TTextPanelFUcsi";
    let demangler = GnuDemangler::new();

    let mut options = GnuDemanglerOptions::with_format_deprecated(GnuDemanglerFormat::Auto, true).unwrap();
    options.base_mut().set_demangle_only_known_patterns(false);
    let result = demangler.demangle_with_options(&context(mangled), &options).unwrap().expect("an object");
    assert_eq!("undefined TTextPanel::scroll(unsigned char,short,int)", result.get_signature_formatted(false));
}

#[test]
fn test_gnu_native_process_with_valid_arguments() {
    if crate::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution(
        "test_gnu_native_process_with_valid_arguments",
    )
    .is_none()
    {
        return;
    }
    let result = get_demangler_native_process(GnuDemanglerOptions::GNU_DEMANGLER_DEFAULT, "-s auto");
    assert!(result.is_ok(), "{:?}", result.err());
}

#[test]
fn test_gnu_native_process_with_unknown_arguments() {
    if crate::app::plugin::processors::sleigh::sleigh_language_provider::require_ghidra_distribution(
        "test_gnu_native_process_with_unknown_arguments",
    )
    .is_none()
    {
        return;
    }
    let result = get_demangler_native_process(GnuDemanglerOptions::GNU_DEMANGLER_DEFAULT, "-s MrBob");
    assert!(result.is_err(), "Expected an exception when passing unknown arguments to the native demangler");
}
