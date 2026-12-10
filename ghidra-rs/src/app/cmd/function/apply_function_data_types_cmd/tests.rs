use super::*;
use crate::app::cmd::function::apply_function_signature_cmd::{ApplyFunctionSignatureCmd, FunctionRenameOption};
use crate::app::plugin::core::analysis::test_support::{at, x86_program, Block};
use crate::program::database::function::{FunctionId, StoredSignature};
use crate::program::model::lang::CompilerSpec;
use crate::program::model::listing::function::UNKNOWN_STACK_DEPTH_CHANGE;
use crate::program::database::symbol::SymbolManagerDB;
use crate::program::model::data::function_definition_value::{
    NamedTypeKind, ParameterValue, SignatureDataType,
};
use crate::util::task::DummyMonitor;

#[test]
fn the_valid_name_is_the_trailing_identifier() {
    assert_eq!(valid_name("printf"), "printf");
    assert_eq!(valid_name("_init"), "_init");
    assert_eq!(valid_name("std::printf"), "printf");
    assert_eq!(valid_name("printf@plt"), "plt");
    assert_eq!(valid_name("foo."), "");
    assert_eq!(valid_name(""), "");
}

fn builtin(name: &str) -> SignatureDataType {
    SignatureDataType::BuiltIn(name.to_string())
}

fn pointer_to(target: SignatureDataType) -> SignatureDataType {
    SignatureDataType::Pointer { target: Some(Box::new(target)), length: 8 }
}

fn definition(
    name: &str,
    return_type: SignatureDataType,
    parameters: Vec<(&str, SignatureDataType)>,
    has_var_args: bool,
    has_no_return: bool,
    calling_convention: &str,
) -> FunctionDefinitionValue {
    FunctionDefinitionValue {
        name: name.to_string(),
        category: "/stdio.h".to_string(),
        comment: None,
        return_type,
        parameters: parameters
            .into_iter()
            .map(|(n, t)| ParameterValue { name: n.to_string(), data_type: t, comment: None })
            .collect(),
        has_var_args,
        has_no_return,
        calling_convention: calling_convention.to_string(),
    }
}

fn printf_definition() -> FunctionDefinitionValue {
    definition("printf", builtin("int"), vec![("__format", pointer_to(builtin("char")))], true, false, "unknown")
}

fn exit_definition() -> FunctionDefinitionValue {
    definition("exit", builtin("void"), vec![("__status", builtin("int"))], false, true, "unknown")
}

/// `_init(EVP_PKEY_CTX * ctx)` as the archive has it, with a calling convention the x86-64 spec
/// defines.
fn init_definition() -> FunctionDefinitionValue {
    let ctx = SignatureDataType::Named {
        kind: NamedTypeKind::Typedef,
        category: "/".to_string(),
        name: "EVP_PKEY_CTX".to_string(),
    };
    definition("_init", builtin("int"), vec![("ctx", pointer_to(ctx))], false, false, "__stdcall")
}

/// Three one-instruction (`ret`) functions at 0x1000 (`printf`), 0x1010 (`exit`) and 0x1020
/// (a default name).
fn program_with_functions(test: &str) -> Option<(ProgramDB, FunctionId, FunctionId, FunctionId)> {
    let mut text = [0u8; 0x40];
    for entry in [0x00, 0x10, 0x20] {
        text[entry] = 0xc3;
    }
    let program = x86_program(test, &[Block { name: ".text", start: 0x1000, bytes: &text, execute: true }])?;
    let create = |name: &str, offset: i64, source: SourceType| {
        let entry = at(&program, offset);
        let body = AddressSet::from_address(entry.clone());
        program.create_function(name, &entry, &body, source).unwrap()
    };
    let printf = create("printf", 0x1000, SourceType::Imported);
    let exit = create("exit", 0x1010, SourceType::Imported);
    let other = create("", 0x1020, SourceType::Default);
    Some((program, printf, exit, other))
}

fn prototype(program: &ProgramDB, id: FunctionId) -> String {
    let functions = program.get_function_store();
    let functions = functions.read().unwrap();
    let symbols = program.get_symbol_table();
    let symbols: std::sync::RwLockReadGuard<'_, SymbolManagerDB> = symbols.read().unwrap();
    let externals = program.get_external_store();
    let externals = externals.read().unwrap();
    functions.prototype_string(id, &symbols, &externals, true).unwrap()
}

fn apply(program: &ProgramDB, definitions: Vec<FunctionDefinitionValue>, source: SourceType, always_replace: bool) {
    let mut cmd = ApplyFunctionDataTypesCmd::new(definitions, None, source, always_replace, true);
    assert!(cmd.apply(program, &DummyMonitor));
}

#[test]
fn a_function_takes_the_definition_with_its_name() {
    let Some((program, printf, exit, other)) = program_with_functions("a_function_takes_the_definition_with_its_name")
    else {
        return;
    };
    apply(&program, vec![printf_definition(), exit_definition()], SourceType::Imported, false);

    assert_eq!(prototype(&program, printf), "int printf(char * __format, ...)");
    assert_eq!(prototype(&program, exit), "noreturn void exit(int __status)");
    // a function the definitions do not name is not touched
    assert_eq!(prototype(&program, other), "undefined FUN_00001020(void)");

    let functions = program.get_function_store();
    let functions = functions.read().unwrap();
    assert_eq!(functions.signature_source(printf), SourceType::Imported);
    assert_eq!(functions.signature_source(other), SourceType::Default);
    assert!(functions.has_no_return(exit));
    assert!(!functions.has_no_return(printf));
}

#[test]
fn an_applied_signature_takes_the_named_types_it_mentions_into_the_program() {
    use crate::program::model::data::function_definition_value::{
        ComponentValue, CompositeValue, NamedTypeDefinition,
    };
    let Some((program, printf, _, _)) =
        program_with_functions("an_applied_signature_takes_the_named_types_it_mentions_into_the_program")
    else {
        return;
    };
    let named = |kind, name: &str| SignatureDataType::Named { kind, category: "/stdio.h".to_string(), name: name.to_string() };
    let file = named(NamedTypeKind::Typedef, "FILE");
    let mut types = NamedTypeStore::new();
    types.insert(
        "/stdio.h",
        "FILE",
        NamedTypeDefinition::Typedef { target: named(NamedTypeKind::Structure, "_iobuf"), length: 0 },
    );
    types.insert(
        "/stdio.h",
        "_iobuf",
        NamedTypeDefinition::Structure(CompositeValue {
            length: 8,
            alignment: 8,
            components: vec![ComponentValue {
                ordinal: 0,
                offset: 0,
                field_name: Some("_ptr".to_string()),
                data_type: pointer_to(builtin("char")),
                length: 8,
                bit_field: None,
            }],
        }),
    );
    // a type no applied signature mentions stays out of the program
    types.insert("/stdio.h", "UNUSED", NamedTypeDefinition::Enum { length: 4, signed: false, values: Vec::new() });
    let definition = definition("printf", builtin("int"), vec![("_File", pointer_to(file))], false, false, "unknown");

    let mut cmd = ApplyFunctionDataTypesCmd::new(vec![definition], None, SourceType::Imported, false, true)
        .with_named_types(types);
    assert!(cmd.apply(&program, &DummyMonitor));

    assert_eq!(prototype(&program, printf), "int printf(FILE * _File)");
    let stored = program.named_type_definitions();
    // the program files each type under the category the archive has it in
    assert!(matches!(stored.get("/stdio.h", "FILE"), Some(NamedTypeDefinition::Typedef { .. })));
    assert!(matches!(stored.get("/stdio.h", "_iobuf"), Some(NamedTypeDefinition::Structure(c)) if c.components.len() == 1));
    assert!(!stored.contains_name("UNUSED"));
    assert!(!stored.contains("/", "FILE"));
}

/// `settleCDataType` looks through a typedef: `longjmp(jmp_buf _Buf, ...)` with
/// `jmp_buf = _JBTYPE[16]` takes a `_JBTYPE *`, as the windows archive's function does in stock.
#[test]
fn a_typedef_of_an_array_parameter_becomes_a_pointer_to_the_element() {
    use crate::program::model::data::function_definition_value::NamedTypeDefinition;
    let Some((program, printf, ..)) =
        program_with_functions("a_typedef_of_an_array_parameter_becomes_a_pointer_to_the_element")
    else {
        return;
    };
    let named = |name: &str| SignatureDataType::Named {
        kind: NamedTypeKind::Typedef,
        category: "/setjmp.h".to_string(),
        name: name.to_string(),
    };
    let mut types = NamedTypeStore::new();
    types.insert(
        "/setjmp.h",
        "jmp_buf",
        NamedTypeDefinition::Typedef {
            // a typedef of a typedef of an array: the whole chain is followed
            target: named("jmp_array"),
            length: 0,
        },
    );
    types.insert(
        "/setjmp.h",
        "jmp_array",
        NamedTypeDefinition::Typedef {
            target: SignatureDataType::Array { element: Box::new(named("_JBTYPE")), count: 16 },
            length: 0,
        },
    );
    types.insert("/setjmp.h", "_JBTYPE", NamedTypeDefinition::Typedef { target: builtin("long"), length: 8 });
    let longjmp = definition(
        "printf",
        builtin("void"),
        vec![("_Buf", named("jmp_buf")), ("_Value", builtin("int")), ("_Plain", named("_JBTYPE"))],
        false,
        false,
        "unknown",
    );
    let mut cmd = ApplyFunctionDataTypesCmd::new(vec![longjmp], None, SourceType::Imported, false, true)
        .with_named_types(types);
    assert!(cmd.apply(&program, &DummyMonitor));
    // the array typedef is a pointer to its element; a typedef of a scalar is left alone
    assert_eq!(prototype(&program, printf), "void printf(_JBTYPE * _Buf, int _Value, _JBTYPE _Plain)");
}

#[test]
fn a_known_calling_convention_sets_the_stack_purge_to_zero() {
    let Some((program, printf, _, _)) =
        program_with_functions("a_known_calling_convention_sets_the_stack_purge_to_zero")
    else {
        return;
    };
    let init = definition("printf", builtin("int"), vec![], false, false, "__stdcall");
    // before: the purge is unknown
    assert_eq!(program.get_function_store().read().unwrap().stack_purge_size(printf), Some(UNKNOWN_STACK_DEPTH_CHANGE));
    apply(&program, vec![init], SourceType::Imported, false);
    let functions = program.get_function_store();
    let functions = functions.read().unwrap();
    // `__stdcall` of x86-64 knows its `extrapop`: nothing is popped beyond the return address
    assert_eq!(functions.calling_convention_of(printf), Some("__stdcall"));
    assert_eq!(functions.stack_purge_size(printf), Some(0));
}

#[test]
fn a_calling_convention_the_spec_does_not_define_is_left_unknown() {
    let Some((program, printf, _, _)) =
        program_with_functions("a_calling_convention_the_spec_does_not_define_is_left_unknown")
    else {
        return;
    };
    let printf_with_cc = definition("printf", builtin("int"), vec![], false, false, "__nonesuch");
    apply(&program, vec![printf_with_cc], SourceType::Imported, false);
    let functions = program.get_function_store();
    let functions = functions.read().unwrap();
    assert_eq!(functions.calling_convention_of(printf), None);
    assert_eq!(functions.signature_source(printf), SourceType::Imported);
}

#[test]
fn a_signature_of_equal_or_higher_priority_is_not_replaced_unless_forced() {
    let Some((program, printf, _, _)) =
        program_with_functions("a_signature_of_equal_or_higher_priority_is_not_replaced_unless_forced")
    else {
        return;
    };
    // a user's signature stays
    {
        let functions = program.get_function_store();
        let mut functions = functions.write().unwrap();
        let user = StoredSignature {
            return_type: builtin("long"),
            parameters: vec![],
            has_var_args: false,
        };
        assert!(functions.set_signature(printf, user, SourceType::UserDefined));
    }
    apply(&program, vec![printf_definition()], SourceType::Imported, false);
    assert_eq!(prototype(&program, printf), "long printf(void)");

    // so does an imported one when the application is also imported
    apply(&program, vec![printf_definition()], SourceType::UserDefined, false);
    assert_eq!(prototype(&program, printf), "long printf(void)");

    // but `always_replace` replaces anything
    apply(&program, vec![printf_definition()], SourceType::Imported, true);
    assert_eq!(prototype(&program, printf), "int printf(char * __format, ...)");
}

#[test]
fn a_name_defined_two_different_ways_applies_nothing_and_leaves_a_bookmark() {
    let Some((program, printf, _, _)) =
        program_with_functions("a_name_defined_two_different_ways_applies_nothing_and_leaves_a_bookmark")
    else {
        return;
    };
    let other_printf = definition("printf", builtin("long"), vec![], false, false, "unknown");
    apply(&program, vec![printf_definition(), other_printf], SourceType::Imported, false);
    assert_eq!(prototype(&program, printf), "undefined printf(void)");

    let bookmarks = program.get_bookmark_store();
    let bookmarks = bookmarks.read().unwrap();
    let found = bookmarks.get_bookmarks_of_type(&at(&program, 0x1000), "Analysis");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].category(), "Multiple Function Signatures");
    assert_eq!(found[0].comment(), "Found multiple function definitions for: printf");
}

#[test]
fn equivalent_duplicate_definitions_still_apply() {
    let Some((program, printf, _, _)) = program_with_functions("equivalent_duplicate_definitions_still_apply") else {
        return;
    };
    // the same definition from another header: category differs, parameter names differ
    let mut again = printf_definition();
    again.category = "/other.h".to_string();
    again.parameters[0].name = "fmt".to_string();
    apply(&program, vec![printf_definition(), again], SourceType::Imported, false);
    assert_eq!(prototype(&program, printf), "int printf(char * __format, ...)");
}

#[test]
fn a_leading_underscore_in_the_symbol_name_matches_the_definition() {
    let Some((program, _, _, _)) = program_with_functions("a_leading_underscore_in_the_symbol_name_matches_the_definition")
    else {
        return;
    };
    let entry = at(&program, 0x1030);
    let mut text_function = AddressSet::new();
    text_function.add_range(&entry, &entry);
    let underscored = program.create_function("_puts", &entry, &text_function, SourceType::Imported).unwrap();
    let puts = definition("puts", builtin("int"), vec![("__s", pointer_to(builtin("char")))], false, false, "unknown");
    apply(&program, vec![puts], SourceType::Imported, false);
    // the function keeps its own name; the signature is the definition's
    assert_eq!(prototype(&program, underscored), "int _puts(char * __s)");
}

#[test]
fn only_the_symbols_of_the_given_addresses_are_considered() {
    let Some((program, printf, exit, _)) =
        program_with_functions("only_the_symbols_of_the_given_addresses_are_considered")
    else {
        return;
    };
    let mut only_printf = AddressSet::new();
    let entry = at(&program, 0x1000);
    only_printf.add_range(&entry, &entry);
    let mut cmd = ApplyFunctionDataTypesCmd::new(
        vec![printf_definition(), exit_definition()],
        Some(only_printf),
        SourceType::Imported,
        false,
        true,
    );
    assert!(cmd.apply(&program, &DummyMonitor));
    assert_eq!(prototype(&program, printf), "int printf(char * __format, ...)");
    assert_eq!(prototype(&program, exit), "undefined exit(void)");
}

#[test]
fn a_thunk_shows_its_targets_signature_and_is_left_alone() {
    let Some((program, printf, _, _)) =
        program_with_functions("a_thunk_shows_its_targets_signature_and_is_left_alone")
    else {
        return;
    };
    let entry = at(&program, 0x1030);
    let body = AddressSet::from_address(entry.clone());
    let thunk = program.create_thunk_function("printf", &entry, &body, printf, SourceType::Imported).unwrap();
    apply(&program, vec![printf_definition()], SourceType::Imported, false);
    // the thunk was not given a signature of its own, but reads its target's
    let functions = program.get_function_store();
    {
        let functions = functions.read().unwrap();
        assert!(functions.function(thunk).unwrap().own_signature().is_none());
    }
    assert_eq!(prototype(&program, thunk), "int printf(char * __format, ...)");
}

#[test]
fn preserve_keeps_the_functions_own_calling_convention() {
    let Some((program, printf, _, _)) =
        program_with_functions("preserve_keeps_the_functions_own_calling_convention")
    else {
        return;
    };
    // two conventions the program's compiler spec defines
    let spec = program.basic_compiler_spec().expect("the program has a compiler spec");
    let names: Vec<String> = spec.get_calling_conventions().iter().filter_map(|model| model.get_name()).collect();
    let (own, signature_cc) = (names[0].clone(), names[1].clone());
    assert_ne!(own, signature_cc);

    let apply_with = |preserve: bool| {
        {
            let functions = program.get_function_store();
            functions.write().unwrap().set_calling_convention(printf, Some(own.as_str()));
        }
        let mut cmd = ApplyFunctionSignatureCmd::with_options(
            at(&program, 0x1000),
            definition("printf", builtin("int"), vec![], false, false, &signature_cc),
            SourceType::Imported,
            preserve,
            FunctionRenameOption::NoChange,
        );
        assert!(cmd.apply(&program));
        let functions = program.get_function_store();
        let current = functions.read().unwrap().calling_convention_of(printf).map(str::to_string);
        current
    };
    // preserving keeps the function's own convention, otherwise the signature's replaces it
    assert_eq!(apply_with(true), Some(own.clone()));
    assert_eq!(apply_with(false), Some(signature_cc.clone()));
}

#[test]
fn a_definition_with_a_calling_convention_replaces_an_unknown_one() {
    let Some((program, _, _, other)) =
        program_with_functions("a_definition_with_a_calling_convention_replaces_an_unknown_one")
    else {
        return;
    };
    // a default-named function is renamed to the signature's name
    let entry = at(&program, 0x1020);
    let mut cmd = ApplyFunctionSignatureCmd::new(entry, init_definition(), SourceType::Imported);
    assert!(cmd.apply(&program));
    assert_eq!(prototype(&program, other), "int __stdcall _init(EVP_PKEY_CTX * ctx)");
    let functions = program.get_function_store();
    let functions = functions.read().unwrap();
    assert_eq!(functions.stack_purge_size(other), Some(0));
}

#[test]
fn an_external_location_that_is_not_a_function_becomes_one_with_the_definitions_signature() {
    let Some((program, ..)) =
        program_with_functions("an_external_location_that_is_not_a_function_becomes_one_with_the_definitions_signature")
    else {
        return;
    };
    // `Sleep`, an import with an external location and no function (what a PE import of a DLL
    // function that nothing thunks to leaves)
    let location = {
        let factory = program.get_language().get_address_factory();
        let externals = program.get_external_store();
        let mut externals = externals.write().unwrap();
        externals.add_location(Some("KERNEL32.DLL"), Some("Sleep"), None, SourceType::Imported, &*factory).unwrap().0
    };
    assert!(program.get_external_store().read().unwrap().location(location).unwrap().function().is_none());

    let sleep = definition("Sleep", builtin("void"), vec![("dwMilliseconds", builtin("uint"))], false, false, "unknown");
    apply(&program, vec![sleep], SourceType::Imported, false);

    let function = program
        .get_external_store()
        .read()
        .unwrap()
        .location(location)
        .unwrap()
        .function()
        .expect("the signature makes the location a function");
    assert_eq!(prototype(&program, function), "void Sleep(uint dwMilliseconds)");
    let functions = program.get_function_store();
    assert_eq!(functions.read().unwrap().signature_source(function), SourceType::Imported);
}
