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
use crate::program::database::function::{FunctionId, StoredSignature};
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::data::function_definition_value::{
    FunctionDefinitionValue, NamedTypeDefinition, NamedTypeKind, ParameterValue, SignatureDataType,
    UNKNOWN_CALLING_CONVENTION,
};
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
    named_types: Arc<HashMap<String, NamedTypeDefinition>>,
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
    pub fn with_named_types(mut self, named_types: Arc<HashMap<String, NamedTypeDefinition>>) -> Self {
        self.named_types = named_types;
        self
    }

    /// `settleCDataType`: the C language passes an array by reference, so an array parameter, or a
    /// typedef whose base type is an array, is a pointer to the array's element type.
    fn settle_c_data_type(&self, program: &ProgramDB, data_type: &SignatureDataType, pointer_size: i32) -> SignatureDataType {
        let program_types = program.named_type_definitions();
        let mut base = data_type;
        // `TypedefDataType.getBaseDataType` follows the whole chain of typedefs
        for _ in 0..64 {
            let SignatureDataType::Named { kind: NamedTypeKind::Typedef, name, .. } = base else { break };
            match program_types.get(name).or_else(|| self.named_types.get(name)) {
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
        }

        self.update_stack_purge_size(program, id, compiler_spec.as_deref());
        Ok(())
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
    /// convention: none beyond the return address when the convention knows its `extrapop`.
    fn update_stack_purge_size(
        &self,
        program: &ProgramDB,
        id: FunctionId,
        compiler_spec: Option<&crate::program::model::lang::BasicCompilerSpec>,
    ) {
        let functions = program.get_function_store();
        let mut functions = functions.write().unwrap_or_else(|p| p.into_inner());
        if functions.stack_purge_size(id).is_some_and(|purge| purge != UNKNOWN_STACK_DEPTH_CHANGE) {
            return; // the purge is already known
        }
        let convention = functions
            .calling_convention_of(id)
            .and_then(|name| compiler_spec.and_then(|spec| spec.get_calling_convention(name)))
            .or_else(|| compiler_spec.and_then(|spec| spec.get_default_calling_convention()));
        let Some(convention) = convention else { return };
        if convention.get_extrapop() != UNKNOWN_EXTRAPOP {
            functions.set_stack_purge_size(id, 0);
            return;
        }
        // an unknown extrapop with no parameters purges nothing; with parameters it is the span
        // of their stack storage, which is not held here
        if functions.signature(id).is_some_and(|s| s.parameters.is_empty()) {
            functions.set_stack_purge_size(id, 0);
        }
    }
}
