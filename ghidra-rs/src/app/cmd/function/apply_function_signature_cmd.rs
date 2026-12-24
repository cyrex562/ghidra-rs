//! Port of `ghidra.app.cmd.function.ApplyFunctionSignatureCmd`: applies a function signature --
//! a [`FunctionDefinitionValue`], what a data type archive's `FunctionDefinition` carries -- to
//! the function at an address.
//!
//! The command renames the function to the signature's name if its name is still a default one,
//! takes the signature's calling convention if the program's compiler spec defines it, replaces
//! the function's return type and parameters, sets the varargs flag, sets no-return if the
//! signature has it, and works the stack purge size out.
//!
//! # Rust shape
//!
//! Java builds `ParameterImpl`s with unassigned storage and lets `Function.updateFunction` assign
//! each one's storage from the calling convention (`DYNAMIC_STORAGE_FORMAL_PARAMS`). The
//! function store holds the formal parameters (types and names) of the signature
//! ([`StoredSignature`]) and no storage, so there is none to assign.
//!
//! # Not ported
//!
//! * `conflictHandler` and `applyEmptyComposites` (resolving the signature's types into the
//!   program's data type manager, which a [`SignatureDataType`] never needs: it is a name).
//! * `adjustParameterNamesToAvoidConflicts` (a default parameter name that collides with a
//!   non-parameter symbol of the function gets a numeric suffix).
//! * The `this` parameter of a `__thiscall` signature is dropped as in Java, but no `this`
//!   auto-parameter is created in its place (parameters carry no storage here).
//! * `settleCDataType` looks through typedefs with the named types it is given
//!   ([`ApplyFunctionSignatureCmd::with_named_types`]) and the program's own; a typedef that
//!   names no known definition is taken as not an array.
//! * The stack purge of a function whose calling convention does not know its `extrapop` and
//!   which has parameters is not worked out: that needs the parameters' stack storage, and the
//!   purge stays unknown.

use std::collections::HashMap;
use std::sync::Arc;

use crate::app::cmd::function::create_function_cmd::{function_at, function_containing};
use crate::app::decompiler::decomp_interface::storage_facts_with_this;
use crate::program::database::function::function_frame::{FrameDataType, StackVariable, StackVariableKind};
use crate::program::database::function::{FunctionId, StoredSignature};
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::data::function_definition_value::{
    FunctionDefinitionValue, NamedTypeDefinition, NamedTypeKind, ParameterValue, SignatureDataType,
    UNKNOWN_CALLING_CONVENTION,
};
use crate::program::model::data::named_type_store::NamedTypeStore;
use crate::program::model::lang::language::Language;
use crate::program::model::lang::{CompilerSpec, UNKNOWN_EXTRAPOP};
use crate::program::model::listing::function::UNKNOWN_STACK_DEPTH_CHANGE;
use crate::program::model::symbol::SourceType;

/// `CompilerSpec.CALLING_CONVENTION_thiscall`.
const CALLING_CONVENTION_THISCALL: &str = "__thiscall";
/// `Function.THIS_PARAM_NAME`.
const THIS_PARAM_NAME: &str = "this";
/// `Function.RETURN_PTR_PARAM_NAME`.
const RETURN_PTR_PARAM_NAME: &str = "__return_storage_ptr__";

/// What to do with the function's name (`FunctionRenameOption`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FunctionRenameOption {
    /// Keep the function's name.
    NoChange,
    /// Take the signature's name when the function's name has the DEFAULT source.
    RenameIfDefault,
    /// Always take the signature's name.
    Rename,
}

/// The command. See the module docs.
pub struct ApplyFunctionSignatureCmd {
    entry: Address,
    signature: FunctionDefinitionValue,
    source: SourceType,
    preserve_calling_convention: bool,
    function_rename_option: FunctionRenameOption,
    status_msg: Option<String>,
    /// The named types of the archive the signature comes from, by name, for looking through a
    /// typedef (`TypedefDataType.getBaseDataType`).
    named_types: Arc<NamedTypeStore>,
}

impl ApplyFunctionSignatureCmd {
    /// `ApplyFunctionSignatureCmd(Address, FunctionSignature, SourceType)`: the function's
    /// calling convention is replaced by the signature's when that is defined, and the function
    /// is renamed if its name is a default one.
    pub fn new(entry: Address, signature: FunctionDefinitionValue, source: SourceType) -> Self {
        Self::with_options(entry, signature, source, false, FunctionRenameOption::RenameIfDefault)
    }

    /// The full constructor: `preserve_calling_convention` keeps the function's current
    /// convention when it has one.
    pub fn with_options(
        entry: Address,
        signature: FunctionDefinitionValue,
        source: SourceType,
        preserve_calling_convention: bool,
        function_rename_option: FunctionRenameOption,
    ) -> Self {
        ApplyFunctionSignatureCmd {
            entry,
            signature,
            source,
            preserve_calling_convention,
            function_rename_option,
            status_msg: None,
            named_types: Arc::default(),
        }
    }

    /// The named types of the archive the signature comes from: `settleCDataType` looks through
    /// a typedef of an array (`jmp_buf`) to the array, whose parameter becomes a pointer to the
    /// element type.
    pub fn with_named_types(mut self, named_types: Arc<NamedTypeStore>) -> Self {
        self.named_types = named_types;
        self
    }

    /// The definition of the named type of `category` and `name`: the program's own, else the
    /// source archives'; a type of that name in some other category stands in when none is
    /// filed under that category.
    fn named_type<'a>(&'a self, program_types: &'a NamedTypeStore, category: &str, name: &str) -> Option<&'a NamedTypeDefinition> {
        program_types
            .get(category, name)
            .or_else(|| self.named_types.get(category, name))
            .or_else(|| program_types.get_by_name(name))
            .or_else(|| self.named_types.get_by_name(name))
    }

    /// `settleCDataType`: the C language passes an array by reference, so an array parameter, or a
    /// typedef whose base type is an array, is a pointer to the array's element type.
    fn settle_c_data_type(&self, program: &ProgramDB, data_type: &SignatureDataType, pointer_size: i32) -> SignatureDataType {
        let program_types = program.named_type_definitions();
        let mut base = data_type;
        // `TypedefDataType.getBaseDataType` follows the whole chain of typedefs
        for _ in 0..64 {
            let SignatureDataType::Named { kind: NamedTypeKind::Typedef, category, name } = base else { break };
            match self.named_type(&program_types, category, name) {
                Some(NamedTypeDefinition::Typedef { target, .. }) => base = target,
                _ => break,
            }
        }
        match base {
            SignatureDataType::Array { element, .. } => {
                SignatureDataType::Pointer { target: Some(element.clone()), length: pointer_size }
            }
            _ => data_type.clone(),
        }
    }

    /// `getStatusMsg`: why the last application failed.
    pub fn status_msg(&self) -> Option<&str> {
        self.status_msg.as_deref()
    }

    /// `applyTo`: false (with a status message, unless the function is missing) if the signature
    /// could not be applied.
    pub fn apply(&mut self, program: &ProgramDB) -> bool {
        let id = if self.entry.is_external_address() {
            function_at(program, &self.entry)
        } else {
            function_containing(program, &self.entry)
        };
        let Some(id) = id.map(|f| f.id()) else { return false };
        match self.set_signature(program, id) {
            Ok(()) => true,
            Err(message) => {
                self.status_msg = Some(message);
                false
            }
        }
    }

    fn set_signature(&self, program: &ProgramDB, id: FunctionId) -> Result<(), String> {
        // take on the signature's name if this is not a user defined symbol
        self.set_name(program, id)?;

        let compiler_spec = program.basic_compiler_spec();
        let convention = self.calling_convention(program, id, compiler_spec.as_deref());
        let settle_c_types = compiler_spec.as_ref().is_none_or(|spec| spec.does_c_data_type_conversions());
        let pointer_size = program.get_language().get_default_space().pointer_size() as i32;

        let first_parameter = self.index_of_first_parameter(convention.as_deref());
        let mut return_type = self.signature.return_type.clone();
        let mut parameters = Vec::new();
        for parameter in &self.signature.parameters[first_parameter..] {
            if parameter.name == RETURN_PTR_PARAM_NAME {
                // what should be an auto-parameter: it is removed, and a pointer return of the
                // same (or void) type is returned by value
                if let SignatureDataType::Pointer { target, .. } = &parameter.data_type {
                    if parameter.data_type == return_type || return_type.is_void() {
                        return_type = target.as_deref().cloned().unwrap_or(SignatureDataType::Default);
                    }
                }
                continue;
            }
            let data_type = if settle_c_types {
                self.settle_c_data_type(program, &parameter.data_type, pointer_size)
            } else {
                parameter.data_type.clone()
            };
            parameters.push(ParameterValue { data_type, ..parameter.clone() });
        }

        {
            let functions = program.get_function_store();
            let mut functions = functions.write().unwrap_or_else(|p| p.into_inner());
            // `Function.updateFunction`: a calling convention is set only when there is one
            if let Some(convention) = &convention {
                functions.set_calling_convention(id, Some(convention.as_str()));
            }
            functions.set_signature(
                id,
                StoredSignature { return_type, parameters, has_var_args: self.signature.has_var_args },
                self.source,
            );
            // only apply noreturn if the signature has it set
            if self.signature.has_no_return {
                functions.set_no_return(id, true);
            }
            // `FunctionDB.updateFunction` reports PARAMETERS_CHANGED, which makes auto-analysis run its
            // signature analyzers (Call Convention ID, for one) over the function
            if let Some(entry) = functions.function(id).map(|f| f.entry().clone()) {
                functions.record_signature_changed(&entry);
            }
        }

        self.assign_stack_parameters(program, id, pointer_size);
        self.update_stack_purge_size(program, id, compiler_spec.as_deref(), pointer_size);
        Ok(())
    }

    /// The storage `Function.updateFunction` assigns the formal parameters of a 32-bit function
    /// whose calling convention passes every parameter on the stack (`__cdecl`, `__stdcall`, and
    /// `__thiscall` past its `this` in a register): each is a stack parameter in the frame at the
    /// base parameter offset plus the slots (a multiple of the pointer size) before it. A
    /// signature with a parameter of unknown size, or any other convention, leaves the frame's
    /// parameters to stack analysis.
    fn assign_stack_parameters(&self, program: &ProgramDB, id: FunctionId, pointer_size: i32) {
        if pointer_size == 8 {
            self.assign_model_stack_parameters(program, id);
            return;
        }
        // the stack layout below is the x86 one; another processor passes its first parameters in registers, so a
        // convention the function has chosen lets its prototype model decide which are on the stack (without one the
        // parameters are left to stack analysis)
        if pointer_size == 4 && program.get_language().processor_name().as_deref() != Some("x86") {
            let has_convention = {
                let functions = program.get_function_store();
                let functions = functions.read().unwrap_or_else(|p| p.into_inner());
                functions.calling_convention_of(id).is_some_and(|name| name != UNKNOWN_CALLING_CONVENTION)
            };
            if has_convention {
                self.assign_model_stack_parameters(program, id);
            }
            return;
        }
        if pointer_size != 4 {
            return;
        }
        let functions = program.get_function_store();
        let mut functions = functions.write().unwrap_or_else(|p| p.into_inner());
        // a function with no calling convention of its own (or an unknown one) takes the default one
        let convention = functions
            .calling_convention_of(id)
            .filter(|name| *name != UNKNOWN_CALLING_CONVENTION)
            .map(str::to_string)
            .or_else(|| {
                // the stack layout below is the x86 one: another 32-bit processor's default convention passes
                // its first parameters in registers
                if program.get_language().processor_name().as_deref() != Some("x86") {
                    return None;
                }
                program.basic_compiler_spec().and_then(|spec| spec.get_default_calling_convention()).and_then(|model| model.get_name())
            });
        let Some(convention) = convention else { return };
        if !matches!(convention.as_str(), "__cdecl" | "__stdcall" | CALLING_CONVENTION_THISCALL) {
            return;
        }
        let geometry = program.frame_geometry(Some(convention.as_str()));
        let Some(base) = geometry.base_param_offset else { return };
        let Some(signature) = functions.signature(id).cloned() else { return };
        let program_types = program.named_type_definitions();
        let mut offset = base;
        let mut parameters = Vec::with_capacity(signature.parameters.len() + 1);
        // the `this` auto-parameter of a `__thiscall` function is no formal parameter of the signature; where the
        // convention's model puts it on the stack (the GNU i386 `__thiscall`, unlike the Microsoft one that passes it in
        // ECX) it is the first stack parameter, and the formal parameters follow it
        if convention == CALLING_CONVENTION_THISCALL {
            let storage = storage_facts_with_this(program, &signature, true, Some(convention.as_str()));
            if let Some((this_offset, length)) = storage.this.and_then(|fact| fact.stack) {
                let mut variable = StackVariable::new(
                    StackVariableKind::Parameter,
                    this_offset,
                    length,
                    FrameDataType::Defined("pointer".to_string()),
                    self.source,
                );
                variable.set_name(Some(THIS_PARAM_NAME.to_string()), self.source);
                parameters.push(variable);
                offset = this_offset + (length + pointer_size - 1) / pointer_size * pointer_size;
            }
        }
        for parameter in &signature.parameters {
            let Some(length) = self.type_length(&program_types, &parameter.data_type, pointer_size, 0) else { return };
            if length <= 0 {
                return;
            }
            let data_type = if parameter.data_type.is_undefined() {
                FrameDataType::Undefined
            } else {
                FrameDataType::Defined(parameter.data_type.display_name())
            };
            let mut variable = StackVariable::new(StackVariableKind::Parameter, offset, length, data_type, self.source);
            if !parameter.name.is_empty() {
                variable.set_name(Some(parameter.name.clone()), self.source);
            }
            parameters.push(variable);
            offset += (length + pointer_size - 1) / pointer_size * pointer_size;
        }
        if let Some(frame) = functions.frame_mut(id) {
            frame.set_leading_parameters(0);
            frame.replace_parameters(parameters);
        }
    }

    /// `Function.updateFunction` with dynamic storage on a 64-bit target: the calling convention's prototype
    /// model (`ParamListStandard.assignMap`, run by
    /// [`storage_facts_with_this`](crate::app::decompiler::decomp_interface::storage_facts_with_this)) assigns
    /// each formal parameter, and the ones it puts on the stack past the register set (the seventh integer
    /// argument of System V, the fifth of Win64, the ninth of AArch64) are the stack parameters of the frame,
    /// along with a hidden `__return_storage_ptr__` or `this` that lands there. Parameters in registers are not
    /// in the frame. A signature whose storage the model cannot assign (a type with no decompiler form) leaves
    /// the frame's parameters to stack analysis.
    fn assign_model_stack_parameters(&self, program: &ProgramDB, id: FunctionId) {
        let functions = program.get_function_store();
        let mut functions = functions.write().unwrap_or_else(|p| p.into_inner());
        let Some(signature) = functions.signature(id).cloned() else { return };
        if signature.parameters.is_empty() {
            return;
        }
        let convention = functions.calling_convention_of(id).map(str::to_string);
        let thiscall = convention.as_deref() == Some(CALLING_CONVENTION_THISCALL);
        let storage = storage_facts_with_this(program, &signature, thiscall, convention.as_deref());
        // no storage was assigned at all: the model could not lay the signature out
        if storage.formals.iter().all(|fact| fact.varnodes.is_empty()) {
            return;
        }
        let mut parameters = Vec::new();
        let mut push = |place: Option<(i32, i32)>, name: &str, data_type: FrameDataType| {
            let Some((offset, length)) = place else { return };
            let mut variable = StackVariable::new(StackVariableKind::Parameter, offset, length, data_type, self.source);
            if !name.is_empty() {
                variable.set_name(Some(name.to_string()), self.source);
            }
            parameters.push(variable);
        };
        push(storage.hidden_return.and_then(|f| f.stack), RETURN_PTR_PARAM_NAME, FrameDataType::Defined("pointer".to_string()));
        push(storage.this.and_then(|f| f.stack), THIS_PARAM_NAME, FrameDataType::Defined("pointer".to_string()));
        for (parameter, fact) in signature.parameters.iter().zip(&storage.formals) {
            let data_type = if parameter.data_type.is_undefined() {
                FrameDataType::Undefined
            } else {
                FrameDataType::Defined(parameter.data_type.display_name())
            };
            push(fact.stack, &parameter.name, data_type);
        }
        if let Some(frame) = functions.frame_mut(id) {
            frame.set_leading_parameters(0);
            frame.replace_parameters(parameters);
        }
    }

    /// The length in bytes of a signature's data type on a 32-bit target (MSVC sizes); `None`
    /// when it names a type that is not known.
    fn type_length(
        &self,
        program_types: &NamedTypeStore,
        data_type: &SignatureDataType,
        pointer_size: i32,
        depth: u32,
    ) -> Option<i32> {
        if depth > 32 {
            return None;
        }
        match data_type {
            SignatureDataType::Default => Some(1),
            SignatureDataType::Bad => None,
            SignatureDataType::Pointer { length, .. } => Some(if *length > 0 { *length } else { pointer_size }),
            SignatureDataType::Array { element, count } => {
                Some(self.type_length(program_types, element, pointer_size, depth + 1)?.checked_mul(*count)?)
            }
            SignatureDataType::BuiltIn(name) => match name.as_str() {
                "char" | "uchar" | "schar" | "bool" | "byte" | "sbyte" => Some(1),
                "short" | "ushort" | "wchar16" | "word" | "sword" => Some(2),
                "int" | "uint" | "long" | "ulong" | "float" | "dword" | "sdword" | "wchar32" | "pointer" => Some(4),
                "longlong" | "ulonglong" | "double" | "qword" | "sqword" | "longdouble" => Some(8),
                "wchar_t" => Some(2),
                other => other.strip_prefix("undefined").and_then(|n| if n.is_empty() { Some(1) } else { n.parse().ok() }),
            },
            SignatureDataType::Named { category, name, .. } => match self.named_type(program_types, category, name)? {
                // a typedef is as long as the type it names (an archive's typedef may carry no length of its own)
                NamedTypeDefinition::Typedef { length, target, .. } => {
                    if *length > 0 { Some(*length) } else { self.type_length(program_types, target, pointer_size, depth + 1) }
                }
                NamedTypeDefinition::Structure(composite) | NamedTypeDefinition::Union(composite) => Some(composite.length),
                NamedTypeDefinition::Enum { length, .. } => Some(*length),
                NamedTypeDefinition::FunctionDefinition(_) => None,
            },
        }
    }

    /// `getIndexOfFirstParameter`: a `__thiscall` signature's `this` is not a formal parameter.
    fn index_of_first_parameter(&self, convention: Option<&str>) -> usize {
        match self.signature.parameters.first() {
            Some(first) if convention == Some(CALLING_CONVENTION_THISCALL) && first.name == THIS_PARAM_NAME => 1,
            _ => 0,
        }
    }

    /// `getCallingConvention`: the signature's convention if the compiler spec defines it,
    /// unless the function has one and either it is to be preserved or the signature's is
    /// undefined, in which case the function's own is kept. `None` leaves the function's alone.
    fn calling_convention(
        &self,
        program: &ProgramDB,
        id: FunctionId,
        compiler_spec: Option<&crate::program::model::lang::BasicCompilerSpec>,
    ) -> Option<String> {
        let from_signature = compiler_spec
            .and_then(|spec| spec.get_calling_convention(&self.signature.calling_convention))
            .map(|_| self.signature.calling_convention.clone());
        let functions = program.get_function_store();
        let functions = functions.read().unwrap_or_else(|p| p.into_inner());
        let current = functions.calling_convention_of(id).map(str::to_string);
        // the function's current convention counts only when the spec defines it
        let current_defined = current
            .as_deref()
            .filter(|name| *name != UNKNOWN_CALLING_CONVENTION)
            .filter(|name| compiler_spec.is_some_and(|spec| spec.get_calling_convention(name).is_some()));
        match current_defined {
            Some(current) if from_signature.is_none() || self.preserve_calling_convention => Some(current.to_string()),
            _ => from_signature,
        }
    }

    /// `setName`: the function takes the signature's name unless told not to, or the name is
    /// already the signature's, or it has a source other than DEFAULT and a rename was not forced.
    fn set_name(&self, program: &ProgramDB, id: FunctionId) -> Result<(), String> {
        let name = self.signature.name.as_str();
        if self.function_rename_option == FunctionRenameOption::NoChange || name.is_empty() {
            return Ok(());
        }
        let current_name = crate::app::cmd::function::create_function_cmd::function_name(program, id).unwrap_or_default();
        if current_name == name {
            return Ok(());
        }
        let symbols = program.get_symbol_table();
        let mut symbols = symbols.write().unwrap_or_else(|p| p.into_inner());
        let functions = program.get_function_store();
        let functions = functions.read().unwrap_or_else(|p| p.into_inner());
        let Some(record) = functions.function(id) else { return Ok(()) };
        let Some(symbol_id) = record.symbol_id() else {
            // an external function is named by its external location
            return Ok(());
        };
        if self.function_rename_option == FunctionRenameOption::RenameIfDefault {
            use crate::program::model::symbol::{Symbol, SymbolTable};
            let source = symbols.get_symbol(symbol_id).ok().flatten().map(|s| s.get_source());
            if source != Some(SourceType::Default) {
                return Ok(()); // not default and we are not forcing the rename
            }
        }
        functions
            .rename_function(id, name, self.source, &mut symbols)
            .map_err(|_| "Function name conflict occurred when applying function signature.".to_string())
    }

    /// `updateStackPurgeSize`: a function whose purge is not known takes it from its calling
    /// convention: none beyond the return address when the convention knows its `extrapop`; else
    /// the span of its parameters' stack storage, each parameter taking a whole number of stack
    /// slots (the stack parameter alignment).
    ///
    /// Only conventions that pass every parameter on the stack of a 32-bit target (`__cdecl`,
    /// `__stdcall`, and `__thiscall` past its `this` in a register -- the ones
    /// [`assign_stack_parameters`](Self::assign_stack_parameters) lays out) have a span computed
    /// here; for another convention, or a parameter of unknown size, the purge stays unknown.
    fn update_stack_purge_size(
        &self,
        program: &ProgramDB,
        id: FunctionId,
        compiler_spec: Option<&crate::program::model::lang::BasicCompilerSpec>,
        pointer_size: i32,
    ) {
        let functions = program.get_function_store();
        let mut functions = functions.write().unwrap_or_else(|p| p.into_inner());
        if functions.stack_purge_size(id).is_some_and(|purge| purge != UNKNOWN_STACK_DEPTH_CHANGE) {
            return; // the purge is already known
        }
        let own_name = functions.calling_convention_of(id).map(str::to_string);
        let convention = own_name
            .as_deref()
            .and_then(|name| compiler_spec.and_then(|spec| spec.get_calling_convention(name)))
            .or_else(|| compiler_spec.and_then(|spec| spec.get_default_calling_convention()));
        let Some(convention) = convention else { return };
        if convention.get_extrapop() != UNKNOWN_EXTRAPOP {
            functions.set_stack_purge_size(id, 0);
            return;
        }
        let Some(signature) = functions.signature(id).cloned() else { return };
        if signature.parameters.is_empty() {
            // an unknown extrapop with no parameters purges nothing
            functions.set_stack_purge_size(id, 0);
            return;
        }
        let effective = own_name
            .filter(|name| compiler_spec.is_some_and(|spec| spec.get_calling_convention(name).is_some()))
            .or_else(|| compiler_spec.and_then(|spec| spec.get_default_calling_convention()).and_then(|c| c.get_name()));
        if pointer_size != 4 || !matches!(effective.as_deref(), Some("__cdecl" | "__stdcall" | CALLING_CONVENTION_THISCALL)) {
            return;
        }
        let program_types = program.named_type_definitions();
        let first = usize::from(
            effective.as_deref() == Some(CALLING_CONVENTION_THISCALL)
                && signature.parameters.first().is_some_and(|p| p.name == THIS_PARAM_NAME),
        );
        let mut purge = 0;
        for parameter in &signature.parameters[first..] {
            match self.type_length(&program_types, &parameter.data_type, pointer_size, 0) {
                Some(length) if length > 0 => purge += (length + pointer_size - 1) / pointer_size * pointer_size,
                _ => return, // no storage for the parameter: the purge stays unknown
            }
        }
        functions.set_stack_purge_size(id, purge);
    }
}

#[cfg(test)]
mod stack_parameter_tests {
    use super::*;
    use crate::app::plugin::core::analysis::test_support::{at, program_of_language, Block};
    use crate::program::model::address::AddressSet;

    fn definition(convention: &str, parameters: Vec<(&str, SignatureDataType)>) -> FunctionDefinitionValue {
        FunctionDefinitionValue {
            name: "f".to_string(),
            category: "/".to_string(),
            comment: None,
            return_type: SignatureDataType::BuiltIn("void".to_string()),
            parameters: parameters
                .into_iter()
                .map(|(n, t)| ParameterValue { name: n.to_string(), data_type: t, comment: None })
                .collect(),
            has_var_args: false,
            has_no_return: false,
            calling_convention: convention.to_string(),
        }
    }

    fn frame_parameters(test: &str, convention: &str, parameters: Vec<(&str, SignatureDataType)>) -> Option<Vec<(i32, i32, String)>> {
        let program = program_of_language(
            test,
            "x86:LE:32:default",
            &[Block { name: ".text", start: 0x1000, bytes: &[0xc3], execute: true }],
        )?;
        let entry = at(&program, 0x1000);
        let body = AddressSet::from_start_end(entry.clone(), entry.clone());
        program.create_function("f", &entry, &body, SourceType::Default).unwrap();
        let mut cmd = ApplyFunctionSignatureCmd::new(entry, definition(convention, parameters), SourceType::Imported);
        assert!(cmd.apply(&program), "{:?}", cmd.status_msg());
        let functions = program.get_function_store();
        let functions = functions.read().unwrap();
        let f = functions.function_at(&at(&program, 0x1000)).unwrap();
        let geometry = program.frame_geometry(f.calling_convention());
        Some(f.frame().variables().iter().map(|v| (v.offset(), v.length(), f.frame().variable_name(v, &geometry))).collect())
    }

    fn int() -> SignatureDataType {
        SignatureDataType::BuiltIn("int".to_string())
    }

    #[test]
    fn applying_a_signature_reports_the_signature_change_to_auto_analysis() {
        use crate::program::model::address::AddressSetView;
        use crate::program::model::listing::Program;
        let Some(program) = program_of_language(
            "applying_a_signature_reports_the_signature_change_to_auto_analysis",
            "x86:LE:32:default",
            &[Block { name: ".text", start: 0x1000, bytes: &[0xc3, 0xc3], execute: true }],
        ) else {
            return;
        };
        let entry = at(&program, 0x1000);
        let body = AddressSet::from_start_end(entry.clone(), entry.clone());
        program.create_function("f", &entry, &body, SourceType::Default).unwrap();
        let other = at(&program, 0x1001);
        program.create_function("g", &other, &AddressSet::from_start_end(other.clone(), other.clone()), SourceType::Default).unwrap();
        let _ = program.take_analysis_changes();

        // `FunctionDB.updateFunction` fires PARAMETERS_CHANGED, so the signature analyzers (Call
        // Convention ID) run over the function; a function nobody touched is not reported
        let mut cmd = ApplyFunctionSignatureCmd::new(entry.clone(), definition("__cdecl", vec![("param_1", int())]), SourceType::Imported);
        assert!(cmd.apply(&program), "{:?}", cmd.status_msg());
        let changes = program.take_analysis_changes();
        assert!(changes.function_signatures_changed.contains(&entry));
        assert!(!changes.function_signatures_changed.contains(&other));
    }

    #[test]
    fn a_cdecl_signature_puts_its_parameters_in_the_frame_one_slot_each() {
        let Some(rows) = frame_parameters(
            "a_cdecl_signature_puts_its_parameters_in_the_frame_one_slot_each",
            "__cdecl",
            vec![("param_1", SignatureDataType::BuiltIn("char".to_string())), ("param_2", SignatureDataType::BuiltIn("double".to_string())), ("param_3", int())],
        ) else {
            return;
        };
        assert_eq!(rows, [(4, 1, "param_1".to_string()), (8, 8, "param_2".to_string()), (16, 4, "param_3".to_string())]);
    }

    #[test]
    fn a_thiscall_signature_keeps_this_out_of_the_frame() {
        let this = SignatureDataType::Pointer { target: None, length: 4 };
        let Some(rows) = frame_parameters(
            "a_thiscall_signature_keeps_this_out_of_the_frame",
            "__thiscall",
            vec![("this", this), ("param_1", int())],
        ) else {
            return;
        };
        assert_eq!(rows, [(4, 4, "param_1".to_string())]);
    }

    #[test]
    fn a_signature_on_a_function_with_no_convention_takes_the_default_ones_stack_layout() {
        let Some(rows) = frame_parameters(
            "a_signature_on_a_function_with_no_convention_takes_the_default_ones_stack_layout",
            "unknown",
            vec![("param_1", int()), ("param_2", int())],
        ) else {
            return;
        };
        assert_eq!(rows, [(4, 4, "param_1".to_string()), (8, 4, "param_2".to_string())]);
    }

    #[test]
    fn a_parameter_of_unknown_size_leaves_the_frame_alone() {
        let unknown = SignatureDataType::Named { kind: NamedTypeKind::Typedef, category: "/".to_string(), name: "Nowhere".to_string() };
        let Some(rows) = frame_parameters("a_parameter_of_unknown_size_leaves_the_frame_alone", "__cdecl", vec![("param_1", unknown)]) else {
            return;
        };
        assert!(rows.is_empty());
    }
}
