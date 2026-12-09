//! Port of `ghidra.app.util.DataTypeNamingUtil`: the name of an anonymous function definition,
//! a simple mangling of its signature that starts with `_func`.
//!
//! Java's two entry points take a `FunctionDefinitionDataType`; here that is a
//! [`FunctionDefinitionValue`] ([`generate_mangled_signature_of`], [`set_mangled_anonymous_function_name`]),
//! and the piecewise form ([`generate_mangled_signature`]) serves the callers (the DWARF importer)
//! that name a definition before they have built it.

use crate::program::model::data::function_definition_value::{
    FunctionDefinitionValue, SignatureDataType, NORETURN_DISPLAY_STRING, UNKNOWN_CALLING_CONVENTION,
};

/// `DataTypeNamingUtil.ANONYMOUS_FUNCTION_DEF_PREFIX`.
pub const ANONYMOUS_FUNCTION_DEF_PREFIX: &str = "_func";

/// `DataTypeNamingUtil.mangleDTName`: the type's name with spaces as underscores and `*` as `ptr`.
fn mangle_dt_name(data_type: &SignatureDataType) -> String {
    data_type.display_name().replace(' ', "_").replace('*', "ptr")
}

/// `DataTypeNamingUtil.generateMangledSignature`: a simple mangled function signature, starting
/// with `_func`, from the pieces of the definition. `calling_convention` is `None` for the
/// unknown convention.
pub fn generate_mangled_signature(
    return_type: &SignatureDataType,
    parameters: &[SignatureDataType],
    has_no_return: bool,
    calling_convention: Option<&str>,
    has_var_args: bool,
) -> String {
    let mut sb = String::from(ANONYMOUS_FUNCTION_DEF_PREFIX);
    if has_no_return {
        sb.push('_');
        sb.push_str(NORETURN_DISPLAY_STRING);
    }
    if let Some(convention) = calling_convention.filter(|c| *c != UNKNOWN_CALLING_CONVENTION) {
        sb.push('_');
        sb.push_str(convention);
    }
    sb.push('_');
    sb.push_str(&mangle_dt_name(return_type));
    for parameter in parameters {
        sb.push('_');
        sb.push_str(&mangle_dt_name(parameter));
    }
    if has_var_args {
        sb.push_str("_varargs");
    }
    sb
}

/// `DataTypeNamingUtil.generateMangledSignature(FunctionDefinitionDataType)`.
pub fn generate_mangled_signature_of(function_definition: &FunctionDefinitionValue) -> String {
    let parameters: Vec<SignatureDataType> =
        function_definition.parameters.iter().map(|p| p.data_type.clone()).collect();
    generate_mangled_signature(
        &function_definition.return_type,
        &parameters,
        function_definition.has_no_return,
        Some(function_definition.calling_convention.as_str()),
        function_definition.has_var_args,
    )
}

/// `DataTypeNamingUtil.setMangledAnonymousFunctionName`: names the definition by its mangled
/// signature and answers the name.
pub fn set_mangled_anonymous_function_name(function_definition: &mut FunctionDefinitionValue) -> String {
    let name = generate_mangled_signature_of(function_definition);
    function_definition.name = name.clone();
    name
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::program::model::data::function_definition_value::{NamedTypeKind, ParameterValue};

    fn built_in(name: &str) -> SignatureDataType {
        SignatureDataType::BuiltIn(name.to_string())
    }

    fn definition() -> FunctionDefinitionValue {
        FunctionDefinitionValue {
            name: "FuncDef0".into(),
            category: "/Demangler/!_anon_funcs_".into(),
            comment: None,
            return_type: built_in("int"),
            parameters: Vec::new(),
            has_var_args: false,
            has_no_return: false,
            calling_convention: UNKNOWN_CALLING_CONVENTION.into(),
        }
    }

    fn param(data_type: SignatureDataType) -> ParameterValue {
        ParameterValue { name: String::new(), data_type, comment: None }
    }

    #[test]
    fn a_plain_signature_is_the_prefix_the_return_type_and_the_parameters() {
        let mut d = definition();
        d.parameters = vec![param(built_in("char")), param(built_in("long"))];
        assert_eq!(generate_mangled_signature_of(&d), "_func_int_char_long");
    }

    #[test]
    fn the_no_return_flag_and_a_known_convention_come_before_the_types() {
        let mut d = definition();
        d.has_no_return = true;
        d.calling_convention = "__stdcall".into();
        assert_eq!(generate_mangled_signature_of(&d), "_func_noreturn___stdcall_int");
    }

    #[test]
    fn var_args_come_last_and_the_unknown_convention_is_left_out() {
        let mut d = definition();
        d.has_var_args = true;
        d.parameters = vec![param(built_in("char"))];
        assert_eq!(generate_mangled_signature_of(&d), "_func_int_char_varargs");
    }

    #[test]
    fn spaces_become_underscores_and_stars_become_ptr() {
        let mut d = definition();
        d.return_type = built_in("unsigned int");
        d.parameters = vec![param(SignatureDataType::Pointer { target: Some(Box::new(built_in("char"))), length: 8 })];
        assert_eq!(generate_mangled_signature_of(&d), "_func_unsigned_int_char_ptr");
        let named =
            SignatureDataType::Named { kind: NamedTypeKind::Structure, category: "/Demangler".into(), name: "Foo".into() };
        d.parameters = vec![param(SignatureDataType::Pointer { target: Some(Box::new(named)), length: 8 })];
        assert_eq!(generate_mangled_signature_of(&d), "_func_unsigned_int_Foo_ptr");
    }

    #[test]
    fn setting_the_name_renames_the_definition_and_answers_the_name() {
        let mut d = definition();
        d.parameters = vec![param(SignatureDataType::Default)];
        let name = set_mangled_anonymous_function_name(&mut d);
        assert_eq!(name, "_func_int_undefined");
        assert_eq!(d.name, name);
    }
}
