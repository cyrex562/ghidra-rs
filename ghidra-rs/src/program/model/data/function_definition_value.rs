//! A function signature as a plain value: the data a `FunctionDefinition` data type (a function
//! signature stored in a data type archive) and a `Function`'s signature both carry, and the
//! prototype string Java builds from it.
//!
//! # Rust shape
//!
//! `FunctionDefinitionDataType` / `FunctionDefinitionDB` are data types, managed by a
//! `DataTypeManager` that owns every type they mention (a `ParameterDefinition` holds a
//! `DataType` reference). A function signature applied to a function only ever *reads* those
//! types -- to print their display names, to compare them for equivalence, to keep them with the
//! function -- so the types are captured here as [`SignatureDataType`] values: the closed set of
//! shapes a data type has when it is the type of a parameter (a built-in, a named
//! composite/typedef/enum/function definition, a pointer, an array, or the default `undefined`).
//! The signature is then a value that can be compared, stored on the function's record and
//! printed, which is everything `ApplyFunctionDataTypesCmd` and `Function.getSignature` do with
//! it.

/// The kind of a named (user-defined) data type in a signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NamedTypeKind {
    /// A structure.
    Structure,
    /// A union.
    Union,
    /// A typedef.
    Typedef,
    /// An enum.
    Enum,
    /// A function definition (the pointee of a function pointer).
    FunctionDefinition,
}

/// What the program's data type store holds for a named type that a signature itself only names:
/// the body the decompiler needs to be given the type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NamedTypeDefinition {
    /// A typedef (or a DWARF base type under the name the DWARF gives it): its target and length.
    Typedef {
        /// The type the name stands for.
        target: SignatureDataType,
        /// The type's length in bytes.
        length: i32,
    },
    /// A function definition, the pointee of a function pointer.
    FunctionDefinition(FunctionDefinitionValue),
    /// A structure of a data type archive (`Structure`): its size, alignment and defined
    /// components.
    Structure(CompositeValue),
    /// A union of a data type archive (`Union`).
    Union(CompositeValue),
    /// An enum of a data type archive (`Enum`): its size and named values.
    Enum {
        /// The enum's size in bytes.
        length: i32,
        /// Whether a value is negative (`Enum.isSigned`).
        signed: bool,
        /// The named values in name order (`Enum.getNames`).
        values: Vec<(String, i64)>,
    },
}

/// A defined component of a structure or union (`DataTypeComponent`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentValue {
    /// The component's position in its parent (`getOrdinal`).
    pub ordinal: i32,
    /// The component's offset (`getOffset`).
    pub offset: i32,
    /// The component's field name; `None` is the default name (`getDefaultFieldName`).
    pub field_name: Option<String>,
    /// The component's data type.
    pub data_type: SignatureDataType,
    /// The component's length in bytes (`getLength`); a bit-field's is that of its base type.
    pub length: i32,
    /// The bit-field this component is (`isBitFieldComponent`), whose `data_type` is then the
    /// bit-field's base type.
    pub bit_field: Option<BitFieldValue>,
}

/// What a bit-field component adds to a [`ComponentValue`] (`BitFieldDataType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BitFieldValue {
    /// The bit offset of the field's least significant bit in the container at the component's
    /// offset (`getBitOffset`, counted from the least significant bit).
    pub bit_offset: i32,
    /// The number of bits (`getBitSize`).
    pub bit_size: i32,
}

/// What a structure or union of a data type archive holds that the decompiler is given
/// (`PcodeDataTypeManager.encodeStructure`, `encodeUnion`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompositeValue {
    /// The size in bytes (`getLength`).
    pub length: i32,
    /// The alignment in bytes (`getAlignment`).
    pub alignment: i32,
    /// The defined components in ordinal order.
    pub components: Vec<ComponentValue>,
}

/// A data type as it appears in a function signature.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SignatureDataType {
    /// `DataType.DEFAULT`, displayed `undefined`.
    Default,
    /// `BadDataType`, displayed `BAD`.
    Bad,
    /// A built-in data type, by its name (`void`, `int`, `char`, `undefined4`, ...).
    BuiltIn(String),
    /// A named type of the archive: its category path (`/`-separated, `/` for the root) and name.
    Named {
        /// What the type is.
        kind: NamedTypeKind,
        /// The category path, such as `/stdio.h`.
        category: String,
        /// The type's name.
        name: String,
    },
    /// A pointer: to `target`, or to nothing (`pointer`) when the target is `None`.
    Pointer {
        /// The pointed-to type.
        target: Option<Box<SignatureDataType>>,
        /// The pointer's length in bytes.
        length: i32,
    },
    /// An array of `count` elements.
    Array {
        /// The element type.
        element: Box<SignatureDataType>,
        /// The number of elements.
        count: i32,
    },
}

impl SignatureDataType {
    /// `DataType.getDisplayName`: a pointer is its target's display name and ` *` (or `pointerNN`
    /// without a target), an array its element's with `[count]`, anything else its name.
    pub fn display_name(&self) -> String {
        match self {
            SignatureDataType::Default => "undefined".to_string(),
            SignatureDataType::Bad => "BAD".to_string(),
            SignatureDataType::BuiltIn(name) => name.clone(),
            SignatureDataType::Named { name, .. } => name.clone(),
            SignatureDataType::Pointer { target: Some(target), .. } => format!("{} *", target.display_name()),
            SignatureDataType::Pointer { target: None, length } => {
                if *length > 0 {
                    format!("pointer{}", length * 8)
                } else {
                    "pointer".to_string()
                }
            }
            SignatureDataType::Array { element, count } => format!("{}[{}]", element.display_name(), count),
        }
    }

    /// `DataType.getDataTypePath().getPath()` of a type the way [`display_name`](Self::display_name) builds a
    /// name: a named type is its category path and name (`/DWARF/string/pointer`), under the pointers and
    /// arrays that decorate it. A stack variable of a program holds its type by this name, so that one of
    /// several types of one name (`pointer` of each class) is the type the variable has.
    pub fn path_name(&self) -> String {
        match self {
            SignatureDataType::Named { category, name, .. } => format!("{}/{name}", category.trim_end_matches('/')),
            SignatureDataType::Pointer { target: Some(target), .. } => format!("{} *", target.path_name()),
            SignatureDataType::Array { element, count } => format!("{}[{}]", element.path_name(), count),
            other => other.display_name(),
        }
    }

    /// Whether this is `Undefined.isUndefined`: the default type or an `undefinedN`.
    pub fn is_undefined(&self) -> bool {
        match self {
            SignatureDataType::Default => true,
            SignatureDataType::BuiltIn(name) => {
                name.strip_prefix("undefined").is_some_and(|n| n.is_empty() || n.chars().all(|c| c.is_ascii_digit()))
            }
            _ => false,
        }
    }

    /// `VoidDataType.isEquivalent`: the built-in `void`.
    pub fn is_void(&self) -> bool {
        matches!(self, SignatureDataType::BuiltIn(name) if name == "void")
    }
}

/// A parameter of a signature (`ParameterDefinition`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParameterValue {
    /// The parameter's name.
    pub name: String,
    /// The parameter's data type.
    pub data_type: SignatureDataType,
    /// The parameter's comment.
    pub comment: Option<String>,
}

/// `Function.UNKNOWN_CALLING_CONVENTION_STRING`.
pub const UNKNOWN_CALLING_CONVENTION: &str = "unknown";

/// `FunctionSignature.NORETURN_DISPLAY_STRING`.
pub const NORETURN_DISPLAY_STRING: &str = "noreturn";
/// `FunctionSignature.VAR_ARGS_DISPLAY_STRING`.
pub const VAR_ARGS_DISPLAY_STRING: &str = "...";
/// `FunctionSignature.VOID_PARAM_DISPLAY_STRING`.
pub const VOID_PARAM_DISPLAY_STRING: &str = "void";

/// `FunctionDefinitionDB.getPrototypeString(boolean)` / `FunctionDefinitionDataType`'s: the
/// signature as C prototype text.
///
/// With `include_calling_convention` the text starts with `noreturn ` for a no-return function
/// and carries the calling convention (unless it is `unknown`) before the name:
/// `noreturn void __stdcall exit(int __status)`.
pub fn format_prototype(
    return_type: &SignatureDataType,
    calling_convention: &str,
    name: &str,
    parameters: &[ParameterValue],
    has_var_args: bool,
    has_no_return: bool,
    include_calling_convention: bool,
) -> String {
    let mut buf = String::new();
    if include_calling_convention && has_no_return {
        buf.push_str(NORETURN_DISPLAY_STRING);
        buf.push(' ');
    }
    buf.push_str(&return_type.display_name());
    buf.push(' ');
    if include_calling_convention && calling_convention != UNKNOWN_CALLING_CONVENTION {
        buf.push_str(calling_convention);
        buf.push(' ');
    }
    buf.push_str(name);
    buf.push('(');
    let n = parameters.len();
    for (i, param) in parameters.iter().enumerate() {
        buf.push_str(&param.data_type.display_name());
        buf.push(' ');
        buf.push_str(&param.name);
        if i + 1 < n || has_var_args {
            buf.push_str(", ");
        }
    }
    if has_var_args {
        buf.push_str(VAR_ARGS_DISPLAY_STRING);
    } else if parameters.is_empty() {
        buf.push_str(VOID_PARAM_DISPLAY_STRING);
    }
    buf.push(')');
    buf
}

/// A function signature (`FunctionSignature`): what a `FunctionDefinition` in a data type archive
/// holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FunctionDefinitionValue {
    /// The function's name.
    pub name: String,
    /// The definition's category path (`/` is the root).
    pub category: String,
    /// The definition's comment.
    pub comment: Option<String>,
    /// The return type.
    pub return_type: SignatureDataType,
    /// The parameters, in order.
    pub parameters: Vec<ParameterValue>,
    /// `FunctionSignature.hasVarArgs`.
    pub has_var_args: bool,
    /// `FunctionSignature.hasNoReturn`.
    pub has_no_return: bool,
    /// `FunctionSignature.getCallingConventionName`: `unknown`, `default` or a convention's name.
    pub calling_convention: String,
}

impl FunctionDefinitionValue {
    /// `FunctionSignature.getPrototypeString(boolean)`.
    pub fn prototype_string(&self, include_calling_convention: bool) -> String {
        format_prototype(
            &self.return_type,
            &self.calling_convention,
            &self.name,
            &self.parameters,
            self.has_var_args,
            self.has_no_return,
            include_calling_convention,
        )
    }

    /// `FunctionDefinitionDB.isEquivalentSignature`: the same name, comment, return type, calling
    /// convention, varargs and no-return flags, and parameters of the same data types in the
    /// same order (parameter names are not compared).
    pub fn is_equivalent(&self, other: &FunctionDefinitionValue) -> bool {
        self.name == other.name
            && self.comment == other.comment
            && self.return_type == other.return_type
            && self.calling_convention == other.calling_convention
            && self.has_var_args == other.has_var_args
            && self.has_no_return == other.has_no_return
            && self.parameters.len() == other.parameters.len()
            && self.parameters.iter().zip(&other.parameters).all(|(a, b)| a.data_type == b.data_type)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn builtin(name: &str) -> SignatureDataType {
        SignatureDataType::BuiltIn(name.to_string())
    }

    fn pointer_to(target: SignatureDataType) -> SignatureDataType {
        SignatureDataType::Pointer { target: Some(Box::new(target)), length: 8 }
    }

    fn param(name: &str, data_type: SignatureDataType) -> ParameterValue {
        ParameterValue { name: name.to_string(), data_type, comment: None }
    }

    #[test]
    fn display_names_follow_pointer_array_and_default_rules() {
        assert_eq!(SignatureDataType::Default.display_name(), "undefined");
        assert_eq!(pointer_to(builtin("char")).display_name(), "char *");
        assert_eq!(pointer_to(pointer_to(builtin("char"))).display_name(), "char * *");
        assert_eq!(pointer_to(SignatureDataType::Default).display_name(), "undefined *");
        assert_eq!(SignatureDataType::Pointer { target: None, length: 8 }.display_name(), "pointer64");
        assert_eq!(SignatureDataType::Pointer { target: None, length: 0 }.display_name(), "pointer");
        assert_eq!(
            SignatureDataType::Array { element: Box::new(builtin("int")), count: 4 }.display_name(),
            "int[4]"
        );
    }

    #[test]
    fn undefined_covers_the_default_type_and_the_sized_undefineds() {
        assert!(SignatureDataType::Default.is_undefined());
        assert!(builtin("undefined").is_undefined());
        assert!(builtin("undefined4").is_undefined());
        assert!(!builtin("undefinedish").is_undefined());
        assert!(!builtin("int").is_undefined());
        assert!(builtin("void").is_void());
    }

    #[test]
    fn prototype_strings_match_ghidras_formatting() {
        // printf: `int printf(char * __format, ...)`
        let printf = FunctionDefinitionValue {
            name: "printf".into(),
            category: "/stdio.h".into(),
            comment: None,
            return_type: builtin("int"),
            parameters: vec![param("__format", pointer_to(builtin("char")))],
            has_var_args: true,
            has_no_return: false,
            calling_convention: "unknown".into(),
        };
        assert_eq!(printf.prototype_string(true), "int printf(char * __format, ...)");
        assert_eq!(printf.prototype_string(false), "int printf(char * __format, ...)");

        // exit: no-return shows only with the calling convention
        let exit = FunctionDefinitionValue {
            name: "exit".into(),
            category: "/stdlib.h".into(),
            comment: None,
            return_type: builtin("void"),
            parameters: vec![param("__status", builtin("int"))],
            has_var_args: false,
            has_no_return: true,
            calling_convention: "unknown".into(),
        };
        assert_eq!(exit.prototype_string(true), "noreturn void exit(int __status)");
        assert_eq!(exit.prototype_string(false), "void exit(int __status)");

        // a known calling convention precedes the name; several parameters are comma separated
        let init = FunctionDefinitionValue {
            name: "__libc_csu_init".into(),
            category: "/".into(),
            comment: None,
            return_type: builtin("void"),
            parameters: vec![
                param("argc", builtin("int")),
                param("argv", pointer_to(pointer_to(builtin("char")))),
                param("envp", pointer_to(pointer_to(builtin("char")))),
            ],
            has_var_args: false,
            has_no_return: false,
            calling_convention: "__cdecl".into(),
        };
        assert_eq!(init.prototype_string(true), "void __cdecl __libc_csu_init(int argc, char * * argv, char * * envp)");
        assert_eq!(init.prototype_string(false), "void __libc_csu_init(int argc, char * * argv, char * * envp)");
    }

    #[test]
    fn no_parameters_print_void_and_a_bare_varargs_prints_only_the_ellipsis() {
        let none = format_prototype(&SignatureDataType::Default, "unknown", "f", &[], false, false, true);
        assert_eq!(none, "undefined f(void)");
        let only_varargs = format_prototype(&builtin("int"), "unknown", "f", &[], true, false, true);
        assert_eq!(only_varargs, "int f(...)");
        let with_cc = format_prototype(&SignatureDataType::Default, "processEntry", "_start", &[], false, false, true);
        assert_eq!(with_cc, "undefined processEntry _start(void)");
        let noreturn = format_prototype(&SignatureDataType::Default, "unknown", "die", &[], false, true, true);
        assert_eq!(noreturn, "noreturn undefined die(void)");
    }

    #[test]
    fn equivalence_ignores_parameter_names_but_not_their_types() {
        let base = FunctionDefinitionValue {
            name: "f".into(),
            category: "/a".into(),
            comment: None,
            return_type: builtin("int"),
            parameters: vec![param("x", builtin("int"))],
            has_var_args: false,
            has_no_return: false,
            calling_convention: "unknown".into(),
        };
        let mut renamed = base.clone();
        renamed.parameters[0].name = "y".into();
        renamed.category = "/b".into();
        assert!(base.is_equivalent(&renamed));

        let mut other_type = base.clone();
        other_type.parameters[0].data_type = builtin("long");
        assert!(!base.is_equivalent(&other_type));

        let mut no_return = base.clone();
        no_return.has_no_return = true;
        assert!(!base.is_equivalent(&no_return));

        let mut other_cc = base.clone();
        other_cc.calling_convention = "__stdcall".into();
        assert!(!base.is_equivalent(&other_cc));
    }
}
