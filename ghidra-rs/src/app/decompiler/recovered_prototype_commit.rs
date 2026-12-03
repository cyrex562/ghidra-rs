//! `HighFunctionDBUtil.commitParamsToDatabase` for the in-process decompiler's results.
//!
//! The Java method reads a `HighFunction` and updates a database `Function`. The seam traits of
//! `program::model::pcode` (`HighFunction`, and `program::model::listing::Function`) have no
//! implementer behind the in-process decompiler, which hands out
//! [`RecoveredPrototype`](super::RecoveredPrototype) values; this module does the same commit
//! straight from those onto the program's [`FunctionStore`], as `DecompilerParameterIdCmd` needs
//! it.
//!
//! # What is committed
//!
//! * the **calling convention**: the recovered model's name, or the compiler spec's default one
//!   when the decompiler had none, had `unknown`, or had one the spec does not define
//!   (`getPrototypeModelForCommit`);
//! * the **signature**: the return type (as [`ReturnCommitOption`] says), every parameter's name
//!   and data type (`useDataTypes`, else `undefined<size>`), and whether it takes variable
//!   arguments, with the given [`SourceType`];
//! * the **stack parameters**: the parameters whose storage is on the stack become the frame's
//!   parameter variables (replacing its previous ones), named as the decompiler named them;
//! * **custom storage**: when the calling convention would not assign the committed types where
//!   the decompiler has them (a `uint` it returns in `XMM0`, a `double` it takes in `RCX`), the
//!   function keeps the decompiler's storage (`customStorageReqd`, then
//!   `updateFunction(..., CUSTOM_STORAGE, ...)`).
//!
//! # Differences from Java
//!
//! The store keeps parameters as formal names and types, whose storage the calling convention
//! assigns (Java's dynamic storage), and, for a function in custom storage mode, the list of the
//! places the decompiler had them (`CustomStorage`: the address space by name, the offset and the
//! size of the return value and of each parameter; there is no `VariableStorage` object, and a
//! storage that joins several registers is not representable and is committed as that join's
//! space and offset). The names of conflicting local symbols (`changeConflictingSymbolNames`
//! on a `DuplicateNameException`) are not an issue: the store has no variable symbols to conflict
//! with.

use crate::app::decompiler::decompile_results::{RecoveredPrototype, RecoveredVariable};
use crate::program::database::function::function_store::{CustomStorage, StorageLocation, StoredSignature};
use crate::program::database::function::{FrameDataType, StackVariable, StackVariableKind};
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::data::function_definition_value::{ParameterValue, SignatureDataType};
use crate::program::model::lang::compiler_spec::{CompilerSpec, CALLING_CONVENTION_UNKNOWN};
use crate::program::model::pcode::high_function_db_util::ReturnCommitOption;
use crate::program::model::symbol::SourceType;

/// Why a prototype could not be committed.
#[derive(thiserror::Error, Debug, PartialEq, Eq)]
pub enum CommitError {
    /// The program has no function at the address.
    #[error("no function at {0}")]
    NoFunction(Address),
    /// The function is a thunk, which has no signature of its own.
    #[error("the function at {0} is a thunk")]
    Thunk(Address),
}

/// `HighFunctionDBUtil.getPrototypeModelForCommit`: the name of the calling convention to commit
/// for `prototype`; `None` when the compiler spec has no default convention either.
pub fn prototype_model_for_commit(program: &ProgramDB, prototype: &RecoveredPrototype) -> Option<String> {
    let spec = program.basic_compiler_spec();
    let recovered = prototype
        .calling_convention
        .as_deref()
        .filter(|name| *name != CALLING_CONVENTION_UNKNOWN)
        .filter(|name| spec.as_ref().is_some_and(|spec| spec.get_calling_convention(name).is_some()));
    match recovered {
        Some(name) => Some(name.to_string()),
        None => spec.and_then(|spec| spec.get_default_calling_convention()).and_then(|model| model.get_name()),
    }
}

/// `Undefined.getUndefinedDataType(size)`: the default type for no size, `undefined<size>` up to
/// eight bytes (`undefined1` is a type of its own, which prints `undefined1`, where the default
/// type prints `undefined`), an array of `undefined1` beyond.
fn undefined_type(size: i32) -> SignatureDataType {
    match size {
        i32::MIN..=0 => SignatureDataType::Default,
        1..=8 => SignatureDataType::BuiltIn(format!("undefined{size}")),
        _ => SignatureDataType::Array { element: Box::new(SignatureDataType::BuiltIn("undefined1".to_string())), count: size },
    }
}

/// The sizes `AbstractIntegerDataType`/`AbstractFloatDataType` match a core type's size against
/// to name it (`DataOrganization`): the program's `int`, `short`, `long`, `long long`, `float`,
/// `double` and `long double`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TypeSizes {
    /// `getIntegerSize`.
    pub int: i32,
    /// `getShortSize`.
    pub short: i32,
    /// `getLongSize`.
    pub long: i32,
    /// `getLongLongSize`.
    pub long_long: i32,
    /// `getFloatSize`.
    pub float: i32,
    /// `getDoubleSize`.
    pub double: i32,
    /// `getLongDoubleSize`.
    pub long_double: i32,
}

impl TypeSizes {
    /// The sizes of the program's data organization (those of the compiler spec).
    pub fn of_program(program: &ProgramDB) -> Option<Self> {
        let org = program.basic_compiler_spec()?.get_data_organization();
        Some(TypeSizes {
            int: org.get_integer_size(),
            short: org.get_short_size(),
            long: org.get_long_size(),
            long_long: org.get_long_long_size(),
            float: org.get_float_size(),
            double: org.get_double_size(),
            long_double: org.get_long_double_size(),
        })
    }
}

/// `AbstractIntegerDataType.getSignedDataType` / `getUnsignedDataType` of `size`.
fn integer_type(size: i32, signed: bool, sizes: Option<&TypeSizes>) -> SignatureDataType {
    let named = |name: &str| SignatureDataType::BuiltIn(name.to_string());
    if size < 1 {
        return SignatureDataType::Default;
    }
    if size == 16 {
        return named(if signed { "int16" } else { "uint16" });
    }
    if size > 8 {
        return if signed {
            SignatureDataType::Array { element: Box::new(named("sbyte")), count: size }
        } else {
            undefined_type(size)
        };
    }
    if let Some(sizes) = sizes {
        for (matches, signed_name, unsigned_name) in [
            (size == sizes.int, "int", "uint"),
            (size == sizes.short, "short", "ushort"),
            (size == sizes.long, "long", "ulong"),
            (size == sizes.long_long, "longlong", "ulonglong"),
        ] {
            if matches {
                return named(if signed { signed_name } else { unsigned_name });
            }
        }
    }
    const SIGNED: [&str; 8] = ["sbyte", "sword", "int3", "sdword", "int5", "int6", "int7", "sqword"];
    const UNSIGNED: [&str; 8] = ["byte", "word", "uint3", "dword", "uint5", "uint6", "uint7", "qword"];
    named(if signed { SIGNED[size as usize - 1] } else { UNSIGNED[size as usize - 1] })
}

/// `AbstractFloatDataType.getFloatDataType` of `size`.
fn float_type(size: i32, sizes: Option<&TypeSizes>) -> SignatureDataType {
    let named = |name: &str| SignatureDataType::BuiltIn(name.to_string());
    if size < 1 {
        return SignatureDataType::Default;
    }
    if let Some(sizes) = sizes {
        if size == sizes.float {
            return named("float");
        }
        if size == sizes.double {
            return named("double");
        }
        if size == sizes.long_double {
            return named("longdouble");
        }
    }
    match size {
        2 | 4 | 8 | 10 | 16 => SignatureDataType::BuiltIn(format!("float{size}")),
        _ => undefined_type(size),
    }
}

/// The size a core type name such as `int4`, `uint8`, `float8` or `undefined2` ends in, for the
/// name's `prefix`.
fn sized_suffix(name: &str, prefix: &str) -> Option<i32> {
    let digits = name.strip_prefix(prefix)?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// The data type of a recovered variable as a signature holds it. The decompiler core names its
/// primitive types by metatype and size (`int4`, `uint8`, `float8`, `undefined4`, `code`):
/// the program's types are what `PcodeDataTypeManager` chooses for those (`int`, `ulonglong`,
/// `double`, `undefined4`, the default type), by the program's data organization `sizes`. A
/// pointer (`T *`) is a pointer to `T` of the variable's size, an array (`T[n]`) an array of `T`,
/// any other name (`char`, `bool`, `void`, a type of the program) a built-in type of that name.
pub fn signature_type_of(name: &str, size: i32, sizes: Option<&TypeSizes>) -> SignatureDataType {
    if let Some(target) = name.strip_suffix(" *") {
        let length = if size > 0 { size } else { 8 };
        return SignatureDataType::Pointer { target: Some(Box::new(signature_type_of(target, 1, sizes))), length };
    }
    if let Some(stripped) = name.strip_suffix(']') {
        if let Some((element, count)) = stripped.rsplit_once('[') {
            if let Ok(count) = count.parse::<i32>() {
                return SignatureDataType::Array { element: Box::new(signature_type_of(element, 1, sizes)), count };
            }
        }
    }
    if let Some(n) = sized_suffix(name, "uint") {
        return integer_type(n, false, sizes);
    }
    if let Some(n) = sized_suffix(name, "int") {
        return integer_type(n, true, sizes);
    }
    if let Some(n) = sized_suffix(name, "float") {
        return float_type(n, sizes);
    }
    if let Some(n) = sized_suffix(name, "undefined").or_else(|| sized_suffix(name, "xunknown")) {
        return undefined_type(n);
    }
    if name == "undefined" || name == "code" {
        return SignatureDataType::Default;
    }
    SignatureDataType::BuiltIn(name.to_string())
}

fn variable_type(var: &RecoveredVariable, use_data_types: bool, sizes: Option<&TypeSizes>) -> SignatureDataType {
    if use_data_types {
        signature_type_of(&var.data_type_name, var.data_type_size, sizes)
    } else {
        undefined_type(var.data_type_size)
    }
}

/// The return type to commit (`getReturnParameter`): `existing` for [`ReturnCommitOption::NoCommit`],
/// and for [`ReturnCommitOption::CommitNoVoid`] when the data types are used and the function
/// returns `void`.
fn return_type_to_commit(
    prototype: &RecoveredPrototype,
    existing: &SignatureDataType,
    use_data_types: bool,
    return_commit: ReturnCommitOption,
    sizes: Option<&TypeSizes>,
) -> SignatureDataType {
    match return_commit {
        ReturnCommitOption::NoCommit => existing.clone(),
        ReturnCommitOption::Commit | ReturnCommitOption::CommitNoVoid => match &prototype.return_value {
            Some(value) => variable_type(value, use_data_types, sizes),
            None if use_data_types && return_commit == ReturnCommitOption::CommitNoVoid => existing.clone(),
            None if use_data_types => SignatureDataType::BuiltIn("void".to_string()),
            None => undefined_type(0),
        },
    }
}

/// The [`StorageLocation`] of a recovered variable's storage.
fn storage_location(storage: &crate::app::decompiler::VariableStorage) -> StorageLocation {
    StorageLocation { space: storage.space.clone(), offset: storage.offset, size: storage.size }
}

/// The stack variable that holds a parameter of the recovered prototype, if it is on the stack.
fn stack_parameter(
    var: &RecoveredVariable,
    name: &str,
    use_data_types: bool,
    sizes: Option<&TypeSizes>,
    source: SourceType,
) -> Option<StackVariable> {
    if var.storage.space != "stack" {
        return None;
    }
    let data_type = match variable_type(var, use_data_types, sizes) {
        t if t.is_undefined() => FrameDataType::Undefined,
        t => FrameDataType::Defined(t.display_name()),
    };
    let mut variable =
        StackVariable::new(StackVariableKind::Parameter, var.storage.offset as i64 as i32, var.storage.size as i32, data_type, source);
    variable.set_name(Some(name.to_string()), source);
    Some(variable)
}

/// `HighFunctionDBUtil.commitParamsToDatabase`: commit the recovered prototype of the function at
/// `entry` to the program (see the module documentation).
///
/// # Errors
/// [`CommitError`] when the program has no function at `entry`, or it is a thunk.
pub fn commit_params_to_database(
    program: &ProgramDB,
    entry: &Address,
    prototype: &RecoveredPrototype,
    use_data_types: bool,
    return_commit: ReturnCommitOption,
    source: SourceType,
) -> Result<(), CommitError> {
    let model_name = prototype_model_for_commit(program, prototype);
    let sizes = TypeSizes::of_program(program);
    let sizes = sizes.as_ref();
    let store = program.get_function_store();
    let mut functions = store.write().unwrap_or_else(|p| p.into_inner());
    let record = functions.function_at(entry).ok_or_else(|| CommitError::NoFunction(entry.clone()))?;
    if record.is_thunk() {
        return Err(CommitError::Thunk(entry.clone()));
    }
    let id = record.id();
    let existing_return = record.own_signature().map_or(SignatureDataType::Default, |s| s.return_type.clone());

    let mut parameters = Vec::with_capacity(prototype.params.len());
    let mut stack_parameters = Vec::new();
    for (index, param) in prototype.params.iter().enumerate() {
        let name = if param.name.is_empty() { format!("param_{}", index + 1) } else { param.name.clone() };
        if let Some(variable) = stack_parameter(param, &name, use_data_types, sizes, source) {
            stack_parameters.push(variable);
        }
        parameters.push(ParameterValue { name, data_type: variable_type(param, use_data_types, sizes), comment: None });
    }
    let leading_parameters = prototype.params.len() - stack_parameters.len();
    let signature = StoredSignature {
        return_type: return_type_to_commit(prototype, &existing_return, use_data_types, return_commit, sizes),
        parameters,
        has_var_args: prototype.has_var_args,
    };
    functions.set_calling_convention(id, model_name.as_deref());
    functions.set_signature(id, signature, source);
    // `customStorageReqd`: the convention's own assignment of the committed types does not put a
    // parameter, or a return value that is committed, where the decompiler has it
    let dynamic = if use_data_types { prototype.dynamic_storage.typed } else { prototype.dynamic_storage.undefined };
    let committed_return = return_commit != ReturnCommitOption::NoCommit;
    if !dynamic.parameters || (committed_return && !dynamic.return_value) {
        functions.set_custom_storage(
            id,
            Some(CustomStorage {
                return_storage: prototype.return_value.as_ref().filter(|_| committed_return).map(|v| storage_location(&v.storage)),
                parameters: prototype.params.iter().map(|p| storage_location(&p.storage)).collect(),
            }),
        );
    }
    if let Some(frame) = functions.frame_mut(id) {
        // the parameters in registers come first: the stack ones are named after their place
        // among all the parameters
        frame.set_leading_parameters(leading_parameters);
        frame.replace_parameters(stack_parameters);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn undefined_types_by_size() {
        assert_eq!(undefined_type(0), SignatureDataType::Default);
        assert_eq!(undefined_type(1), SignatureDataType::BuiltIn("undefined1".into()));
        assert_eq!(undefined_type(4), SignatureDataType::BuiltIn("undefined4".into()));
        assert_eq!(undefined_type(8), SignatureDataType::BuiltIn("undefined8".into()));
        assert_eq!(undefined_type(12).display_name(), "undefined1[12]");
    }

    fn var(name: &str, ty: &str, size: u32, space: &str, offset: u64, register: Option<&str>) -> RecoveredVariable {
        use crate::app::decompiler::VariableStorage;
        RecoveredVariable {
            name: name.to_string(),
            storage: VariableStorage { space: space.into(), offset, size, register: register.map(str::to_string), address: None },
            data_type_name: ty.to_string(),
            data_type_size: size as i32,
        }
    }

    fn prototype(model: Option<&str>, params: Vec<RecoveredVariable>, ret: Option<RecoveredVariable>) -> RecoveredPrototype {
        RecoveredPrototype {
            calling_convention: model.map(str::to_string),
            params,
            return_value: ret,
            input_locked: false,
            output_locked: false,
            model_locked: false,
            has_var_args: true,
            no_return: false,
            extra_pop: 0,
            input_errors: false,
            dynamic_storage: Default::default(),
        }
    }

    #[test]
    fn a_function_whose_storage_the_convention_would_not_assign_is_committed_in_custom_storage() {
        use crate::app::decompiler::decompile_results::{DynamicStorage, StorageMatch};
        use crate::app::plugin::core::analysis::test_support::{at, x86_program, Block};
        let Some(program) = x86_program(
            "a_function_whose_storage_the_convention_would_not_assign_is_committed_in_custom_storage",
            &[Block { name: ".text", start: 0x1000, bytes: &[0xc3], execute: true }],
        ) else {
            return;
        };
        let entry = at(&program, 0x1000);
        let body = crate::program::model::address::AddressSet::from_start_end(entry.clone(), entry.clone());
        program.create_function("f", &entry, &body, SourceType::Analysis).unwrap();
        let mismatch = StorageMatch { parameters: true, return_value: false };
        // a `uint` returned in XMM0 (register space offset 0x1200 in the x86-64 language)
        let mut p = prototype(
            Some("nonexistent"),
            vec![var("param_1", "int4", 4, "register", 8, Some("ECX"))],
            Some(var("", "uint4", 4, "register", 0x1200, Some("XMM0_Da"))),
        );
        p.dynamic_storage = DynamicStorage { typed: mismatch, undefined: StorageMatch::default() };
        let custom = |program: &ProgramDB| {
            let store = program.get_function_store();
            let functions = store.read().unwrap();
            let id = functions.function_at(&at(program, 0x1000)).unwrap().id();
            functions.custom_storage(id).cloned()
        };
        // the types decide which comparison counts
        commit_params_to_database(&program, &entry, &p, false, ReturnCommitOption::Commit, SourceType::Analysis).unwrap();
        assert_eq!(custom(&program), None);
        commit_params_to_database(&program, &entry, &p, true, ReturnCommitOption::Commit, SourceType::Analysis).unwrap();
        let storage = custom(&program).expect("the return value is not where the convention puts a uint");
        assert_eq!(storage.return_storage, Some(StorageLocation { space: "register".into(), offset: 0x1200, size: 4 }));
        assert_eq!(storage.parameters, [StorageLocation { space: "register".into(), offset: 8, size: 4 }]);
        // a commit that leaves the return value alone does not need it to match
        commit_params_to_database(&program, &entry, &p, true, ReturnCommitOption::NoCommit, SourceType::Analysis).unwrap();
        assert_eq!(custom(&program), None);
        // a parameter in the wrong place makes the storage custom whatever the return does
        p.dynamic_storage.typed = StorageMatch { parameters: false, return_value: true };
        commit_params_to_database(&program, &entry, &p, true, ReturnCommitOption::NoCommit, SourceType::Analysis).unwrap();
        let storage = custom(&program).unwrap();
        assert_eq!(storage.return_storage, None);
        assert_eq!(storage.parameters.len(), 1);
        // applying a signature the plain way gives the storage back to the convention
        let store = program.get_function_store();
        let mut functions = store.write().unwrap();
        let id = functions.function_at(&entry).unwrap().id();
        let signature = functions.signature(id).unwrap().clone();
        functions.set_signature(id, signature, SourceType::UserDefined);
        assert_eq!(functions.custom_storage(id), None);
    }

    #[test]
    fn a_recovered_prototype_is_committed_with_its_stack_parameters() {
        use crate::app::plugin::core::analysis::test_support::{at, x86_program, Block};
        let Some(program) = x86_program(
            "a_recovered_prototype_is_committed_with_its_stack_parameters",
            &[Block { name: ".text", start: 0x1000, bytes: &[0xc3], execute: true }],
        ) else {
            return;
        };
        let entry = at(&program, 0x1000);
        let body = crate::program::model::address::AddressSet::from_start_end(entry.clone(), entry.clone());
        program.create_function("f", &entry, &body, SourceType::Analysis).unwrap();
        let p = prototype(
            Some("nonexistent"),
            vec![
                var("param_1", "int4", 4, "register", 0, Some("ECX")),
                var("param_2", "char *", 8, "register", 8, Some("RDX")),
                var("param_3", "undefined8", 8, "stack", 40, None),
            ],
            Some(var("", "uint4", 4, "register", 0, Some("EAX"))),
        );
        commit_params_to_database(&program, &entry, &p, true, ReturnCommitOption::CommitNoVoid, SourceType::Analysis).unwrap();
        let store = program.get_function_store();
        let functions = store.read().unwrap();
        let f = functions.function_at(&entry).unwrap();
        // an unknown model is the spec's default
        assert_eq!(f.calling_convention(), prototype_model_for_commit(&program, &p).as_deref());
        assert!(f.calling_convention().is_some() && f.calling_convention() != Some("nonexistent"));
        assert_eq!(f.own_signature_source(), SourceType::Analysis);
        let sig = f.own_signature().unwrap();
        assert_eq!(sig.return_type.display_name(), "uint");
        let shown: Vec<String> = sig.parameters.iter().map(|q| format!("{} {}", q.data_type.display_name(), q.name)).collect();
        assert_eq!(shown, ["int param_1", "char * param_2", "undefined8 param_3"]);
        assert!(sig.has_var_args);
        let stack: Vec<_> = f.frame().parameters().collect();
        assert_eq!((stack.len(), stack[0].offset(), stack[0].length()), (1, 40, 8));
        assert_eq!(f.frame().leading_parameters(), 2);
        drop(functions);

        // a void return keeps the function's own return under CommitNoVoid, and is void under Commit
        let mut q = p.clone();
        q.return_value = None;
        commit_params_to_database(&program, &entry, &q, true, ReturnCommitOption::CommitNoVoid, SourceType::Analysis).unwrap();
        let sig_return = |program: &ProgramDB| {
            let store = program.get_function_store();
            let functions = store.read().unwrap();
            functions.function_at(&at(program, 0x1000)).unwrap().own_signature().unwrap().return_type.display_name()
        };
        assert_eq!(sig_return(&program), "uint");
        commit_params_to_database(&program, &entry, &q, true, ReturnCommitOption::Commit, SourceType::Analysis).unwrap();
        assert_eq!(sig_return(&program), "void");
        // without data types the parameters are undefined of their size
        commit_params_to_database(&program, &entry, &p, false, ReturnCommitOption::Commit, SourceType::Analysis).unwrap();
        let store = program.get_function_store();
        let functions = store.read().unwrap();
        let sig = functions.function_at(&entry).unwrap().own_signature().unwrap();
        let shown: Vec<String> = sig.parameters.iter().map(|q| q.data_type.display_name()).collect();
        assert_eq!(shown, ["undefined4", "undefined8", "undefined8"]);
        drop(functions);

        // a thunk or a missing function is an error
        assert_eq!(
            commit_params_to_database(&program, &at(&program, 0x1500), &p, true, ReturnCommitOption::Commit, SourceType::Analysis),
            Err(CommitError::NoFunction(at(&program, 0x1500)))
        );
    }

    fn linux64() -> TypeSizes {
        TypeSizes { int: 4, short: 2, long: 8, long_long: 8, float: 4, double: 8, long_double: 16 }
    }

    fn windows64() -> TypeSizes {
        TypeSizes { int: 4, short: 2, long: 4, long_long: 8, float: 4, double: 8, long_double: 8 }
    }

    #[test]
    fn core_type_names_become_the_programs_types() {
        let (lin, win) = (linux64(), windows64());
        let name = |n: &str, size: i32, sizes: &TypeSizes| signature_type_of(n, size, Some(sizes)).display_name();
        assert_eq!(name("int4", 4, &lin), "int");
        assert_eq!(name("uint4", 4, &lin), "uint");
        assert_eq!(name("int2", 2, &lin), "short");
        assert_eq!(name("uint2", 2, &lin), "ushort");
        // 8 bytes: `long` on LP64, `longlong` where long is 4 bytes
        assert_eq!(name("int8", 8, &lin), "long");
        assert_eq!(name("uint8", 8, &lin), "ulong");
        assert_eq!(name("int8", 8, &win), "longlong");
        assert_eq!(name("uint8", 8, &win), "ulonglong");
        // sizes no C type has
        assert_eq!(name("int1", 1, &lin), "sbyte");
        assert_eq!(name("uint1", 1, &lin), "byte");
        assert_eq!(name("int3", 3, &lin), "int3");
        assert_eq!(name("uint16", 16, &lin), "uint16");
        assert_eq!(name("int12", 12, &lin), "sbyte[12]");
        assert_eq!(name("uint12", 12, &lin), "undefined1[12]");
        assert_eq!(name("float4", 4, &lin), "float");
        assert_eq!(name("float8", 8, &lin), "double");
        assert_eq!(name("float10", 10, &lin), "float10");
        assert_eq!(name("undefined8", 8, &lin), "undefined8");
        assert_eq!(name("undefined1", 1, &lin), "undefined1");
        assert_eq!(name("undefined", 1, &lin), "undefined");
        assert_eq!(name("code", 1, &lin), "undefined");
        assert_eq!(name("char", 1, &lin), "char");
        assert_eq!(name("bool", 1, &lin), "bool");
        assert_eq!(name("void", 0, &lin), "void");
        // a name of the program's that merely looks sized
        assert_eq!(name("int_t", 4, &lin), "int_t");
        assert_eq!(name("EVP_PKEY_CTX", 0, &lin), "EVP_PKEY_CTX");
        // without a data organization the fixed-size types are named
        assert_eq!(signature_type_of("int4", 4, None).display_name(), "sdword");
    }

    #[test]
    fn pointers_and_arrays_are_built_from_their_target() {
        let lin = linux64();
        let name = |n: &str, size: i32| signature_type_of(n, size, Some(&lin)).display_name();
        assert_eq!(name("int4 *", 8), "int *");
        assert_eq!(name("undefined1 *", 8), "undefined1 *");
        assert_eq!(name("undefined4 * *", 8), "undefined4 * *");
        assert_eq!(name("char[8]", 8), "char[8]");
        assert_eq!(name("uint4[3]", 12), "uint[3]");
        match signature_type_of("int4 *", 4, Some(&lin)) {
            SignatureDataType::Pointer { length, .. } => assert_eq!(length, 4),
            other => panic!("{other:?}"),
        }
    }
}
