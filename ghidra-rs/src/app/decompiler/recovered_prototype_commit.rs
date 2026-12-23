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
//!   parameter variables (replacing its previous ones), named as the decompiler named them.
//!
//! # Differences from Java
//!
//! The store keeps parameters as formal names and types, whose storage the calling convention
//! assigns (Java's dynamic storage), and has no custom-storage mode. Java's second
//! `updateFunction(..., CUSTOM_STORAGE, ...)` for a function whose dynamically assigned storage
//! differs from the decompiler's therefore has nothing to switch on here: such a function keeps
//! the convention's storage. The names of conflicting local symbols (`changeConflictingSymbolNames`
//! on a `DuplicateNameException`) are not an issue: the store has no variable symbols to conflict
//! with.

use crate::app::decompiler::decompile_results::{RecoveredPrototype, RecoveredVariable};
use crate::program::database::function::function_store::{CommittedStorage, StorageVarnode, StoredSignature};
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
    /// A parameter or the return value lives in storage a variable cannot have: temporary
    /// (`unique`) or constant storage (`VariableUtilities.checkStorage`'s `InvalidInputException`).
    #[error("Invalid storage address specified: {0}")]
    InvalidStorage(String),
}

/// `VariableUtilities.checkStorage`: a variable of the function may not be held in `unique` or
/// constant storage.
fn check_storage(var: &RecoveredVariable) -> Result<(), CommitError> {
    match var.storage.space.as_str() {
        "unique" | "const" => Err(CommitError::InvalidStorage(format!("{}:{:x}:{}", var.storage.space, var.storage.offset, var.storage.size))),
        _ => Ok(()),
    }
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
        // The target of a pointer to a pointer is a pointer of the same size, not a one byte one:
        // the core encodes each pointer with its size and the size of the target is the only one
        // the name does not carry, so a pointer's target takes the size of the pointer itself.
        return SignatureDataType::Pointer { target: Some(Box::new(signature_type_of(target, length, sizes))), length };
    }
    if let Some(stripped) = name.strip_suffix(']') {
        if let Some((element, count)) = stripped.rsplit_once('[') {
            if let Ok(count) = count.parse::<i32>() {
                // an element is one `count`th of the array, which is what a pointer element's size is
                let element_size = if count > 0 && size > 0 { size / count } else { 0 };
                return SignatureDataType::Array { element: Box::new(signature_type_of(element, element_size, sizes)), count };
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

/// One varnode of the storage a recovered variable occupies; `None` for storage that is not one
/// varnode of one address space (a join of registers).
fn storage_varnode(var: &RecoveredVariable) -> Option<StorageVarnode> {
    (var.storage.space != "join" && var.storage.size > 0).then(|| StorageVarnode {
        space: var.storage.space.clone(),
        offset: var.storage.offset,
        size: var.storage.size,
    })
}

/// The storage `commitParamsToDatabase` leaves on the function: every parameter's and, when the
/// return is committed, the return value's own (`ReturnParameterImpl(returnDt, returnStorage)`);
/// under `NO_COMMIT` the function keeps the return storage it had. `None` when some storage is a
/// join, which the store does not hold: the function then keeps the calling convention's.
fn committed_storage(
    prototype: &RecoveredPrototype,
    use_data_types: bool,
    return_commit: ReturnCommitOption,
    previous: Option<&CommittedStorage>,
) -> Option<CommittedStorage> {
    let inputs = prototype.params.iter().map(storage_varnode).collect::<Option<Vec<_>>>()?;
    let keeps_return = return_commit == ReturnCommitOption::NoCommit
        || (prototype.return_value.is_none() && use_data_types && return_commit == ReturnCommitOption::CommitNoVoid);
    let output = if keeps_return {
        previous.and_then(|p| p.output.clone())
    } else {
        match &prototype.return_value {
            Some(var) => Some(storage_varnode(var)?),
            None => None,
        }
    };
    let custom = if use_data_types { prototype.custom_storage } else { prototype.custom_storage_untyped };
    Some(CommittedStorage { output, inputs, custom })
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
    // Java builds the return value and the parameters (`ReturnParameterImpl`, `ParameterImpl`)
    // before it changes the function, and their storage is checked then: nothing is committed
    // when one of them is in `unique` or constant storage
    if return_commit != ReturnCommitOption::NoCommit {
        if let Some(value) = &prototype.return_value {
            check_storage(value)?;
        }
    }
    for param in &prototype.params {
        check_storage(param)?;
    }
    let id = record.id();
    let previous_storage = functions.committed_storage(id).cloned();
    let existing_return = record.own_signature().map_or(SignatureDataType::Default, |s| s.return_type.clone());

    // `FunctionVariables.updateFunction`: under `__thiscall` the explicit `this` parameter, or an
    // unnamed (default) first one of pointer size, is the function's auto-parameter instead
    let is_default_name = |name: &str| name.is_empty() || name.strip_prefix("param_").is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()));
    let inferred_this = model_name.as_deref() == Some("__thiscall")
        && prototype.params.first().is_some_and(|first| {
            (first.name == "this" || is_default_name(&first.name)) && i64::from(first.storage.size) == i64::from(entry.space().pointer_size())
        });
    let params = &prototype.params[usize::from(inferred_this)..];
    let mut parameters = Vec::with_capacity(params.len());
    let mut stack_parameters = Vec::new();
    for (index, param) in params.iter().enumerate() {
        let name = if is_default_name(&param.name) && (inferred_this || param.name.is_empty()) {
            format!("param_{}", index + 1)
        } else {
            param.name.clone()
        };
        if let Some(variable) = stack_parameter(param, &name, use_data_types, sizes, source) {
            stack_parameters.push(variable);
        }
        parameters.push(ParameterValue { name, data_type: variable_type(param, use_data_types, sizes), comment: None });
    }
    let leading_parameters = params.len() - stack_parameters.len();
    let signature = StoredSignature {
        return_type: return_type_to_commit(prototype, &existing_return, use_data_types, return_commit, sizes),
        parameters,
        has_var_args: prototype.has_var_args,
    };
    let committed = committed_storage(prototype, use_data_types, return_commit, previous_storage.as_ref());
    functions.set_calling_convention(id, model_name.as_deref());
    functions.set_signature(id, signature, source);
    functions.set_committed_storage(id, committed);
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
            custom_storage: false,
            custom_storage_untyped: false,
        }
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
        // the storage the decompiler recovered goes with the signature
        let committed = functions.committed_storage(f.id()).unwrap();
        let place = |space: &str, offset: u64, size: u32| StorageVarnode { space: space.into(), offset, size };
        assert_eq!(committed.output, Some(place("register", 0, 4)));
        assert_eq!(committed.inputs, [place("register", 0, 4), place("register", 8, 8), place("stack", 40, 8)]);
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
        let return_storage = |program: &ProgramDB| {
            let store = program.get_function_store();
            let functions = store.read().unwrap();
            let id = functions.function_at(&at(program, 0x1000)).unwrap().id();
            functions.committed_storage(id).unwrap().output.clone()
        };
        // ... and the storage of that return with it
        assert_eq!(return_storage(&program).map(|s| s.size), Some(4));
        commit_params_to_database(&program, &entry, &q, true, ReturnCommitOption::Commit, SourceType::Analysis).unwrap();
        assert_eq!(sig_return(&program), "void");
        assert_eq!(return_storage(&program), None);
        // without data types the parameters are undefined of their size
        commit_params_to_database(&program, &entry, &p, false, ReturnCommitOption::Commit, SourceType::Analysis).unwrap();
        let store = program.get_function_store();
        let functions = store.read().unwrap();
        let sig = functions.function_at(&entry).unwrap().own_signature().unwrap();
        let shown: Vec<String> = sig.parameters.iter().map(|q| q.data_type.display_name()).collect();
        assert_eq!(shown, ["undefined4", "undefined8", "undefined8"]);
        drop(functions);

        // a return value or a parameter in temporary storage cannot be committed, and nothing is
        let mut unique_return = p.clone();
        unique_return.return_value = Some(var("", "uint", 4, "unique", 0x1000_004c, None));
        assert_eq!(
            commit_params_to_database(&program, &entry, &unique_return, true, ReturnCommitOption::Commit, SourceType::Analysis),
            Err(CommitError::InvalidStorage("unique:1000004c:4".to_string()))
        );
        // ... unless the return value is not committed
        commit_params_to_database(&program, &entry, &unique_return, true, ReturnCommitOption::NoCommit, SourceType::Analysis).unwrap();
        let mut unique_param = p.clone();
        unique_param.params[0] = var("param_1", "int", 4, "unique", 0x20, None);
        assert!(matches!(
            commit_params_to_database(&program, &entry, &unique_param, true, ReturnCommitOption::Commit, SourceType::Analysis),
            Err(CommitError::InvalidStorage(_))
        ));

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

    /// The target of a pointer to a pointer, and the element of an array of pointers, are
    /// pointers of the full size: a one byte pointer there made the decompiler read a byte
    /// load through a `T **` as a pointer (`*p == (undefined1 *)0x6e`, not `*(char *)p == 'n'`).
    #[test]
    fn nested_pointers_keep_the_pointer_size() {
        let lin = linux64();
        match signature_type_of("undefined1 * *", 8, Some(&lin)) {
            SignatureDataType::Pointer { length: 8, target: Some(inner) } => match *inner {
                SignatureDataType::Pointer { length, .. } => assert_eq!(length, 8),
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        }
        match signature_type_of("char *[3]", 24, Some(&lin)) {
            SignatureDataType::Array { element, count: 3 } => match *element {
                SignatureDataType::Pointer { length, .. } => assert_eq!(length, 8),
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        }
    }

    /// Under `__thiscall` the unnamed first parameter of pointer size is the auto-parameter
    /// `this`: the stored parameters are the others, named by their own place, and the
    /// prototype shows `void * this` first.
    #[test]
    fn a_thiscall_commit_leaves_this_to_the_auto_parameter() {
        use crate::app::plugin::core::analysis::test_support::{program_of_language, Block};
        let Some(program) = program_of_language(
            "a_thiscall_commit_leaves_this_to_the_auto_parameter",
            "x86:LE:32:default",
            &[Block { name: ".text", start: 0x1000, bytes: &[0xc2, 0x04, 0x00], execute: true }],
        ) else {
            return;
        };
        let entry = crate::app::plugin::core::analysis::test_support::at(&program, 0x1000);
        let body = crate::program::model::address::AddressSet::from_start_end(entry.clone(), entry.clone());
        program.create_function("f", &entry, &body, SourceType::Analysis).unwrap();
        let p = prototype(
            Some("__thiscall"),
            vec![var("param_1", "undefined4", 4, "register", 4, Some("ECX")), var("param_2", "uint4", 4, "stack", 4, None)],
            Some(var("", "uint4", 4, "register", 0, Some("EAX"))),
        );
        commit_params_to_database(&program, &entry, &p, true, ReturnCommitOption::CommitNoVoid, SourceType::Analysis).unwrap();
        let store = program.get_function_store();
        let functions = store.read().unwrap();
        let f = functions.function_at(&entry).unwrap();
        assert_eq!(f.calling_convention(), Some("__thiscall"));
        let shown: Vec<String> = f.own_signature().unwrap().parameters.iter().map(|q| format!("{} {}", q.data_type.display_name(), q.name)).collect();
        assert_eq!(shown, ["uint param_1"]);
        assert_eq!(f.frame().leading_parameters(), 0);
        let symbols = program.get_symbol_table();
        let symbols = symbols.read().unwrap();
        let this = functions.this_parameter(f.id(), &symbols).unwrap();
        assert_eq!((this.name.as_str(), this.data_type.display_name().as_str()), ("this", "void *"));
        drop(symbols);
        let prototype_text = functions.prototype_string(f.id(), &program.get_symbol_table().read().unwrap(), &program.get_external_store().read().unwrap(), true).unwrap();
        assert!(prototype_text.contains("(void * this, uint param_1, ...)"), "{prototype_text}");
    }

    /// `commitParamsToDatabase` switches a function to custom storage when the model's assignment to the committed types is not the recovered storage: the
    /// types committed (the recovered ones, or `undefined<size>` without `useDataTypes`) say which of the two the function is in.
    #[test]
    fn the_committed_storage_is_custom_as_the_committed_types_say() {
        use crate::app::plugin::core::analysis::test_support::{at, x86_program, Block};
        let Some(program) = x86_program(
            "the_committed_storage_is_custom_as_the_committed_types_say",
            &[Block { name: ".text", start: 0x1000, bytes: &[0xc3], execute: true }],
        ) else {
            return;
        };
        let entry = at(&program, 0x1000);
        let body = crate::program::model::address::AddressSet::from_start_end(entry.clone(), entry.clone());
        program.create_function("f", &entry, &body, SourceType::Analysis).unwrap();
        let mut p = prototype(None, vec![var("param_1", "int4", 4, "stack", 8, None)], None);
        p.custom_storage = true;
        let custom_after = |p: &RecoveredPrototype, use_data_types: bool| {
            commit_params_to_database(&program, &entry, p, use_data_types, ReturnCommitOption::Commit, SourceType::Analysis).unwrap();
            let store = program.get_function_store();
            let functions = store.read().unwrap();
            let id = functions.function_at(&entry).unwrap().id();
            functions.committed_storage(id).unwrap().custom
        };
        assert!(custom_after(&p, true));
        assert!(!custom_after(&p, false));
        p.custom_storage = false;
        p.custom_storage_untyped = true;
        assert!(!custom_after(&p, true));
        assert!(custom_after(&p, false));
    }
}
