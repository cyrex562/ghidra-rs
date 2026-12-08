//! Port of `ghidra.app.util.demangler.microsoft.MicrosoftDemanglerTest`.
//!
//! The Java suite builds a `ToyProgramBuilder` program with a `.text` block at `0x01001000` and
//! demangles through `MicrosoftDemangler`; here the program is a hand-assembled x86-64 program
//! of the same block (see `app::plugin::core::analysis::test_support`), and a context of the
//! program is a [`MicrosoftMangledContext`] over its [`ProgramFacts`].

use crate::app::plugin::core::analysis::test_support::{at, x86_program, Block};
use crate::demangler::demangled::Demangled;
use crate::demangler::demangler::Demangler;
use crate::demangler::demangler_options::DemanglerOptions;
use crate::demangler::microsoft::microsoft_demangler::MicrosoftDemangler;
use crate::demangler::microsoft::microsoft_demangler_options::MicrosoftDemanglerOptions;
use crate::demangler::microsoft::microsoft_mangled_context::{MicrosoftMangledContext, ProgramFacts};
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::data::function_definition_value::SignatureDataType;
use crate::program::model::symbol::{SourceType, SymbolTable};
use crate::util::task::DummyMonitor;

/// `setUp`: the `.text` block at `0x01001000` of `0x100` bytes.
fn program(test: &str) -> Option<ProgramDB> {
    let mut code = vec![0xccu8; 0x100];
    code[0] = 0xc3;
    x86_program(test, &[Block { name: ".text", start: 0x0100_1000, bytes: &code, execute: true }])
}

fn context(db: &ProgramDB, mangled: &str, address: Option<&Address>) -> MicrosoftMangledContext {
    MicrosoftMangledContext::with_program_facts(
        MicrosoftDemanglerOptions::new(),
        mangled,
        address.cloned(),
        ProgramFacts::of(db, address),
    )
}

/// The common part of `testUnsignedShortParameter` and `testArrayVariable`: demangle, label the
/// address with the mangled name, and apply the result.
fn demangle_label_and_apply(db: &mut ProgramDB, mangled: &str, address: &Address) {
    let demangler = MicrosoftDemangler::new();
    let context = context(db, mangled, Some(address));
    let demangled = demangler.demangle_microsoft(&context).expect("demangles").expect("an object");

    db.get_symbol_table().write().unwrap().create_label(address, mangled, SourceType::Analysis).unwrap();

    let options = DemanglerOptions::new();
    demangled.apply_to(db, address, &options, &DummyMonitor).expect("applies");
}

#[test]
fn test_unsigned_short_parameter() {
    let Some(mut db) = program("test_unsigned_short_parameter") else { return };
    let address = at(&db, 0x0100_1000);
    demangle_label_and_apply(&mut db, "?InvokeHelperV@COleDispatchDriver@@QAEXJGGPAXPBEPAD@Z", &address);

    let functions = db.get_function_store();
    let functions = functions.read().unwrap();
    let id = functions.function_at(&address).expect("a function").id();
    let signature = functions.signature(id).expect("a signature");
    // this was broken at one point, returning 'unsigned_short'; Java's parameters[2] is the
    // second `G` after the auto-parameter `this` and the `J`
    assert_eq!(signature.parameters.len(), 6);
    assert_eq!(signature.parameters[1].data_type, SignatureDataType::BuiltIn("ushort".to_string()));
    assert_eq!(signature.parameters[2].data_type, SignatureDataType::BuiltIn("ushort".to_string()));
}

#[test]
fn test_array_variable() {
    // NullPointerException in Java
    let Some(mut db) = program("test_array_variable") else { return };
    let address = at(&db, 0x0100_1000);
    demangle_label_and_apply(&mut db, "?Te@NS1@BobsStuff@@0QAY0BAA@$$CBIA", &address);
}

#[test]
fn test_ignored_managed_strings_should_not_be_ignored() {
    // at one point, this string was getting ignored
    let demangler = MicrosoftDemangler::new();
    let demangled = demangler.demangle_string("??0_LocaleUpdate@@QAE@PAUlocaleinfo_struct@@@Z").expect("demangles");
    assert!(demangled.is_some());
}

/// The `testIgnoredMangledStrings_*` tests: demangling must throw a `DemangledException`.
fn assert_demangling_fails(mangled: &str) {
    let demangler = MicrosoftDemangler::new();
    assert!(demangler.demangle_string(mangled).is_err(), "{mangled}");
}

#[test]
fn test_ignored_mangled_strings_ends_with_tilde() {
    // IndexOutOfBoundsException in Java
    assert_demangling_fails("??_R0?AVCBob@@@8~");
}

#[test]
fn test_ignored_mangled_strings_asterisk() {
    assert_demangling_fails("?BobsStuffIO@344GPAUHINSTANCE__@@U_COMMPROP@@*E");
}

#[test]
fn test_ignored_mangled_strings_dash() {
    assert_demangling_fails("?BobsStuffIO@344GPAUHINSTANCE__@@U_COMMPROP@@-W");
}

#[test]
fn test_ignored_mangled_strings_question_mark() {
    assert_demangling_fails("?BobsStuffIO@344GPAUHINSTANCE__@@U_COMMPROP@@?W");
}

#[test]
fn test_ignored_mangled_strings_tilde() {
    assert_demangling_fails("?BobsStuffIO@344GPAUHINSTANCE__@@U_COMMPROP@@~W");
}

#[test]
fn test_ignored_mangled_strings_percent() {
    assert_demangling_fails("?BobsStuffIO@344GPAUHINSTANCE__@@U_COMMPROP@@%W");
}

#[test]
fn test_ignored_mangled_strings_back_tick() {
    assert_demangling_fails("?BobsStuffIO@344GPAUHINSTANCE__@@U_COMMPROP@@`W");
}

/// The `Plus` and `Slash` tests create their context over the program with no options and no
/// address.
fn assert_demangling_fails_in_program(test: &str, mangled: &str) {
    let Some(db) = program(test) else { return };
    let demangler = MicrosoftDemangler::new();
    let context = context(&db, mangled, None);
    assert!(demangler.demangle_microsoft(&context).is_err(), "{mangled}");
}

#[test]
fn test_ignored_mangled_strings_plus() {
    assert_demangling_fails_in_program(
        "test_ignored_mangled_strings_plus",
        "?BobsStuffIO@344GPAUHINSTANCE__@@U_COMMPROP@@+W",
    );
}

#[test]
fn test_ignored_mangled_strings_slash() {
    assert_demangling_fails_in_program(
        "test_ignored_mangled_strings_slash",
        "?BobsStuffIO@344GPAUHINSTANCE__@@U_COMMPROP@@/W",
    );
}

#[test]
fn test_simple_demangle_type() {
    let Some(db) = program("test_simple_demangle_type") else { return };
    let address = at(&db, 0x0100_1000);
    let demangler = MicrosoftDemangler::new();
    let context = context(&db, ".?AUname0@name1@@", Some(&address));
    let data_type = demangler.demangle_type(&context).expect("demangles").expect("a type");
    assert_eq!(data_type.to_string(), "struct name1::name0");
    assert_eq!(Demangled::get_signature(&data_type), "struct name1::name0");
}
