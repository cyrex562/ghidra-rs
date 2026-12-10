//! Port of `ghidra.app.util.demangler.DemangledFunction` and `DemangledLambda` (Ghidra 12.2
//! release): a demangled function, with the code that applies it to a program.
//!
//! # Rust shape
//!
//! `DemangledLambda extends DemangledFunction` and only overrides three behaviors (the namespace
//! name has no parameter list, `toString` is the name, no parameters are printed in the
//! signature), so it is the `is_lambda` flag of this struct, set by [`DemangledFunction::lambda`].
//!
//! # Deviations in `applyTo`
//!
//! The program is a [`ProgramDB`], reached through [`Program::as_program_db`]; commands and
//! stores are those of the crate:
//!
//! * the signature is applied as a [`FunctionDefinitionValue`] through
//!   [`ApplyFunctionSignatureCmd`], whose types are [`SignatureDataType`] names (see
//!   [`DemangledDataType`] for how a demangled type becomes one);
//! * the class structure of a `__thiscall` function's namespace is the *class symbol* the
//!   namespace is converted to; the placeholder structure itself is a name in
//!   `/Demangler/<namespace>` that the program's type store is not given an object for, and the
//!   `this` parameter is derived from the class by the function store when the function's
//!   prototype is built (the auto-parameter of `FunctionDB`);
//! * `ProgramBasedDataTypeManagerDB.getCallingConventionID` (registering the convention name
//!   in the program) has no counterpart: the store keeps the name on the function.

use crate::app::cmd::disassemble::disassemble_command::DisassembleCommand;
use crate::app::cmd::function::apply_function_signature_cmd::{ApplyFunctionSignatureCmd, FunctionRenameOption};
use crate::app::cmd::function::create_function_cmd::{function_at, function_name, CreateFunctionCmd};
use crate::app::util::pseudo_disassembler::set_target_context_for_disassembly;
use crate::demangler::demangle_exception::DemangledException;
use crate::demangler::demangled::Demangled;
use crate::demangler::demangled_data_type::{DemangledDataType, DemangledTypeContext};
use crate::demangler::demangled_object::{
    impl_demangled_via_base, DemangledObject, DemangledObjectBase, NAMESPACE_SEPARATOR, SPACE,
};
use crate::demangler::demangled_parameter::DemangledParameter;
use crate::demangler::demangled_template::DemangledTemplate;
use crate::demangler::demangler_options::DemanglerOptions;
use crate::program::database::function::function_store::{FunctionId, FunctionRecord};
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSetView};
use crate::program::model::data::function_definition_value::{
    FunctionDefinitionValue, NamedTypeKind, ParameterValue, SignatureDataType, UNKNOWN_CALLING_CONVENTION,
};
use crate::program::model::data::parameter_definition_impl::is_default_parameter_name;
use crate::program::model::lang::CompilerSpec;
use crate::program::model::listing::Program;
use crate::program::model::symbol::{Symbol, SymbolTable, SymbolType};
use crate::program::model::symbol::SourceType;
use crate::util::task::TaskMonitor;
use crate::util::Msg;

/// `DemangledFunction.VOLATILE`.
pub const VOLATILE: &str = "volatile";
/// `DemangledFunction.CONST`.
pub const CONST: &str = "const";
/// `DemangledFunction.PTR64`.
pub const PTR64: &str = "__ptr64";
/// `DemangledFunction.UNALIGNED`.
pub const UNALIGNED: &str = "__unaligned";
/// `DemangledFunction.RESTRICT`.
pub const RESTRICT: &str = "__restrict";

const STD_NAMESPACE: &str = "std";
/// `CompilerSpec.CALLING_CONVENTION_thiscall`.
pub const THIS_CALL: &str = "__thiscall";

/// A demangled function. See the module docs for the shape.
///
/// Mirrors `DemangledFunction`.
pub struct DemangledFunction {
    pub(crate) base: DemangledObjectBase,
    return_type: Option<DemangledDataType>,
    calling_convention: Option<String>,
    this_passed_on_stack: bool,
    parameters: Vec<DemangledParameter>,
    template: Option<DemangledTemplate>,
    is_overloaded_operator: bool,
    signature_source_type: SourceType,
    /// Special constructor where it has a templated type before the parameter list.
    templated_constructor_type: Option<String>,
    is_trailing_const: bool,
    is_trailing_volatile: bool,
    is_trailing_pointer64: bool,
    is_trailing_unaligned: bool,
    is_trailing_restrict: bool,
    is_type_cast: bool,
    throw_attribute: Option<String>,
    /// `DemangledLambda`: no parameter list in the namespace name or the signature.
    is_lambda: bool,
}

impl DemangledFunction {
    /// Creates a function with a signature source of [`SourceType::Analysis`], used when the
    /// signature is applied to a program (see [`set_signature_source_type`]). The function name
    /// and namespace are always applied with the symbol source ANALYSIS.
    ///
    /// Mirrors `DemangledFunction(String mangled, String originalDemangled, String name)`; a
    /// `None` name is Java's `null`, set later.
    ///
    /// [`set_signature_source_type`]: Self::set_signature_source_type
    pub fn new(mangled: impl Into<String>, original_demangled: impl Into<String>, name: Option<&str>) -> Self {
        let mut base = DemangledObjectBase::new(mangled, Some(original_demangled.into()));
        base.set_name(name);
        DemangledFunction {
            base,
            return_type: None,
            calling_convention: None,
            this_passed_on_stack: true,
            parameters: Vec::new(),
            template: None,
            is_overloaded_operator: false,
            signature_source_type: SourceType::Analysis,
            templated_constructor_type: None,
            is_trailing_const: false,
            is_trailing_volatile: false,
            is_trailing_pointer64: false,
            is_trailing_unaligned: false,
            is_trailing_restrict: false,
            is_type_cast: false,
            throw_attribute: None,
            is_lambda: false,
        }
    }

    /// A lambda: mirrors `DemangledLambda(String mangled, String originalDemangled, String name)`.
    pub fn lambda(mangled: impl Into<String>, original_demangled: impl Into<String>, name: Option<&str>) -> Self {
        let mut function = Self::new(mangled, original_demangled, name);
        function.is_lambda = true;
        function
    }

    /// Whether this is a [`DemangledFunction::lambda`].
    pub fn is_lambda(&self) -> bool {
        self.is_lambda
    }

    /// Sets the signature source type used when the function signature is applied. `DEFAULT`
    /// prevents the return and parameters from being applied but still applies the calling
    /// convention name if specified.
    ///
    /// Mirrors `setSignatureSourceType(SourceType)`.
    pub fn set_signature_source_type(&mut self, signature_source_type: SourceType) {
        self.signature_source_type = signature_source_type;
    }

    /// Mirrors `getSignatureSourceType()`.
    pub fn get_signature_source_type(&self) -> SourceType {
        self.signature_source_type
    }

    /// Sets the function return type. Mirrors `setReturnType(DemangledDataType)`.
    pub fn set_return_type(&mut self, return_type: DemangledDataType) {
        self.return_type = Some(return_type);
    }

    /// The return type, or `None` if unspecified. Mirrors `getReturnType()`.
    pub fn get_return_type(&self) -> Option<&DemangledDataType> {
        self.return_type.as_ref()
    }

    /// Sets the function calling convention, for example `__cdecl`. Mirrors
    /// `setCallingConvention(String)`.
    pub fn set_calling_convention(&mut self, calling_convention: Option<String>) {
        self.calling_convention = calling_convention;
    }

    /// The calling convention, or `None` if unspecified. Mirrors `getCallingConvention()`.
    pub fn get_calling_convention(&self) -> Option<&str> {
        self.calling_convention.as_deref()
    }

    /// Mirrors `setTemplate(DemangledTemplate)`.
    pub fn set_template(&mut self, template: Option<DemangledTemplate>) {
        self.template = template;
    }

    /// Mirrors `getTemplate()`.
    pub fn get_template(&self) -> Option<&DemangledTemplate> {
        self.template.as_ref()
    }

    /// Sets whether this function is an overloaded operator, for example `operator+()`. Mirrors
    /// `setOverloadedOperator(boolean)`.
    pub fn set_overloaded_operator(&mut self, is_overloaded_operator: bool) {
        self.is_overloaded_operator = is_overloaded_operator;
    }

    /// Mirrors `addParameter(DemangledParameter)`.
    pub fn add_parameter(&mut self, parameter: DemangledParameter) {
        self.parameters.push(parameter);
    }

    /// Mirrors `addParameters(List<DemangledParameter>)`.
    pub fn add_parameters(&mut self, parameters: Vec<DemangledParameter>) {
        self.parameters.extend(parameters);
    }

    /// Mirrors `getParameters()` (a view here, not a copy).
    pub fn get_parameters(&self) -> &[DemangledParameter] {
        &self.parameters
    }

    /// Special constructor where it has a templated type before the parameter list. Mirrors
    /// `setTemplatedConstructorType(String)`.
    pub fn set_templated_constructor_type(&mut self, type_name: Option<String>) {
        self.templated_constructor_type = type_name;
    }

    /// Mirrors `isTrailingConst()`.
    pub fn is_trailing_const(&self) -> bool {
        self.is_trailing_const
    }

    /// Mirrors `setTrailingConst()`.
    pub fn set_trailing_const(&mut self) {
        self.is_trailing_const = true;
    }

    /// Mirrors `isTrailingVolatile()`.
    pub fn is_trailing_volatile(&self) -> bool {
        self.is_trailing_volatile
    }

    /// Mirrors `setTrailingVolatile()`.
    pub fn set_trailing_volatile(&mut self) {
        self.is_trailing_volatile = true;
    }

    /// Mirrors `isTrailingPointer64()`.
    pub fn is_trailing_pointer64(&self) -> bool {
        self.is_trailing_pointer64
    }

    /// Mirrors `setTrailingPointer64()`.
    pub fn set_trailing_pointer64(&mut self) {
        self.is_trailing_pointer64 = true;
    }

    /// Mirrors `isTrailingUnaligned()`.
    pub fn is_trailing_unaligned(&self) -> bool {
        self.is_trailing_unaligned
    }

    /// Mirrors `setTrailingUnaligned()`.
    pub fn set_trailing_unaligned(&mut self) {
        self.is_trailing_unaligned = true;
    }

    /// Mirrors `isTrailingRestrict()`.
    pub fn is_trailing_restrict(&self) -> bool {
        self.is_trailing_restrict
    }

    /// Mirrors `setTrailingRestrict()`.
    pub fn set_trailing_restrict(&mut self) {
        self.is_trailing_restrict = true;
    }

    /// Mirrors `isTypeCast()`.
    pub fn is_type_cast(&self) -> bool {
        self.is_type_cast
    }

    /// Mirrors `setTypeCast()`.
    pub fn set_type_cast(&mut self) {
        self.is_type_cast = true;
    }

    /// Mirrors `setThrowAttribute(String)`.
    pub fn set_throw_attribute(&mut self, throw_attribute: Option<String>) {
        self.throw_attribute = throw_attribute;
    }

    /// Whether the `this` pointer is passed on the stack (`thisPassedOnStack`).
    pub fn is_this_passed_on_stack(&self) -> bool {
        self.this_passed_on_stack
    }

    /// Mirrors `setConst(boolean)` (inherited from `DemangledObject`).
    pub fn set_const(&mut self, is_const: bool) {
        self.base.is_const = is_const;
    }

    /// Mirrors `isConst()` (inherited from `DemangledObject`).
    pub fn is_const(&self) -> bool {
        self.base.is_const
    }

    /// Mirrors `getNamespaceName()`'s parameter part: `(int,char)`.
    ///
    /// Mirrors `getParameterString()`.
    pub fn get_parameter_string(&self) -> String {
        let mut buffer = String::from("(");
        let mut iter = self.parameters.iter().peekable();
        while let Some(parameter) = iter.next() {
            buffer.push_str(&parameter.get_type().get_signature());
            if iter.peek().is_some() {
                buffer.push(',');
            }
        }
        buffer.push(')');
        buffer
    }

    fn add_parameters_text(&self, buffer: &mut String, format: bool) {
        if self.is_lambda {
            // no parameter display for lambdas; the name currently shows the parameters
            return;
        }
        buffer.push('(');
        let pad_length = if format { buffer.len() } else { 0 };
        let pad = " ".repeat(pad_length);
        if self.parameters.is_empty() {
            buffer.push_str("void");
        }
        let mut iter = self.parameters.iter().peekable();
        while let Some(param) = iter.next() {
            buffer.push_str(&param.get_type().get_signature());
            if let Some(label) = param.get_label() {
                buffer.push(' ');
                buffer.push_str(label);
            }
            if iter.peek().is_some() {
                buffer.push(',');
                if format {
                    buffer.push('\n');
                }
                buffer.push_str(&pad);
            }
        }
        buffer.push(')');
    }

    fn return_type_is_function_pointer(&self) -> bool {
        self.return_type.as_ref().is_some_and(|t| t.is_function_pointer())
    }

    fn has_var_args(&self) -> bool {
        self.parameters.last().is_some_and(|p| p.get_type().is_var_args())
    }

    fn has_void_params(&self) -> bool {
        if self.parameters.len() == 1 {
            let ddt = self.parameters[0].get_type();
            return ddt.is_void() && !ddt.is_pointer();
        }
        false
    }

    // ------------------------------------------------------------------ applying to a program

    fn is_already_demangled_db(&self, db: &ProgramDB, program: &dyn Program, address: &Address) -> bool {
        let function = function_at(db, address);
        if let Some(f) = &function {
            if function_symbol_source(db, f) == Some(SourceType::UserDefined) {
                return true;
            }
        }
        match function {
            None => false,
            Some(f) if signature_source(db, f.id()).is_lower_or_equal_priority_than(&SourceType::Analysis) => false,
            Some(_) => self.base.is_already_demangled(program, address),
        }
    }

    /// This method assumes preconditions test has been run.
    fn should_disassemble(&self, db: &ProgramDB, address: &Address) -> bool {
        if !address.is_memory_address() || is_external_block_address(db, address) {
            return false;
        }
        // preconditions check guarantees data is undefined data
        let listing = db.get_listing_store();
        let listing = listing.read().unwrap_or_else(|p| p.into_inner());
        listing.instruction_containing(address).is_none()
    }

    fn passes_preconditions(
        &self,
        db: &ProgramDB,
        program: &dyn Program,
        address: &Address,
    ) -> Result<bool, DemangledException> {
        if !self.base.demangled_name_successfully() {
            return Err(DemangledException::from_message(format!("Symbol did not demangle at address: {address}")));
        }

        if self.is_already_demangled_db(db, program, address) {
            return Ok(false); // not an error, but signifies that we should not continue to process
        }

        if address.is_memory_address() {
            let in_memory = program.get_memory().is_some_and(|memory| memory.contains(address));
            let listing = db.get_listing_store();
            let listing = listing.read().unwrap_or_else(|p| p.into_inner());
            let off_cut = listing
                .instruction_containing(address)
                .is_some_and(|id| listing.instruction_at(address) != Some(id));
            if !in_memory || off_cut {
                return Err(DemangledException::from_message(format!(
                    "Address not in memory or is off-cut data/instruction: {address}"
                )));
            }
            if listing.defined_data_at(address).is_some() {
                return Err(DemangledException::from_message(format!("Defined data at address: {address}")));
            }
        }
        Ok(true)
    }

    fn create_function(
        &self,
        db: &ProgramDB,
        addr: &Address,
        do_disassembly: bool,
        monitor: &dyn TaskMonitor,
    ) -> Result<Option<FunctionRecord>, DemangledException> {
        if let Some(function) = function_at(db, addr) {
            return Ok(Some(function));
        }

        if addr.is_external_address() {
            db.external_function_for_address(addr).map_err(|e| {
                DemangledException::from_message(format!("Unable to create function: {e}"))
            })?;
        } else {
            if do_disassembly {
                // make sure it is executable!
                if is_executable_address(db, addr) {
                    let mut cmd = DisassembleCommand::new(addr.clone(), None, true);
                    cmd.apply(db, monitor);
                }
            }
            let mut cmd = CreateFunctionCmd::for_entry(addr.clone());
            if !cmd.apply(db, monitor) {
                return Err(DemangledException::from_message(format!(
                    "Unable to create function: {}",
                    cmd.status_msg().unwrap_or_default()
                )));
            }
        }
        Ok(function_at(db, addr))
    }

    /// Determine if existing thunk relationship should be preserved and the mangled symbol
    /// discarded. This is the case when the thunk function's mangled name matches the thunked
    /// function, since we want to avoid duplicate symbol names.
    fn should_thunk_be_preserved(&self, db: &ProgramDB, thunk_function: &FunctionRecord) -> bool {
        let mangled = self.base.get_mangled_string();
        if db.get_symbol_table().read().unwrap_or_else(|p| p.into_inner()).is_external_entry_point(thunk_function.entry()).unwrap_or(false) {
            return false; // entry point should retain its own symbol
        }
        let symbol_count = db
            .get_symbol_table()
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get_symbols(thunk_function.entry())
            .map(|symbols| symbols.len())
            .unwrap_or(0);
        if symbol_count > 1 {
            return false; // too many symbols present to preserve thunk
        }
        // NOTE: order of demangling unknown - thunked function may, or may not, have already been
        // demangled
        let Some(thunked) = thunked_function(db, thunk_function) else { return false };
        if function_name(db, thunked.id()).as_deref() == Some(mangled) {
            // thunked function has matching mangled name
            return true;
        }
        if let Some(location) = thunked.external() {
            // thunked function is external: does it still hold the mangled name as the original
            // imported name?
            let externals = db.get_external_store();
            let externals = externals.read().unwrap_or_else(|p| p.into_inner());
            return externals
                .location(location)
                .and_then(|l| l.original_imported_name())
                .is_some_and(|original| original == mangled);
        }
        // matching mangled name also resides at thunked function location, in the global namespace
        db.get_symbol_table()
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get_symbols(thunked.entry())
            .map(|symbols| {
                symbols.iter().any(|s| {
                    s.get_name() == mangled && s.get_parent_id() == crate::program::model::symbol::GLOBAL_NAMESPACE_ID
                })
            })
            .unwrap_or(false)
    }

    fn bookmark_parameter_mismatch(&self, db: &ProgramDB, address: &Address) {
        if self.parameters.is_empty() {
            return;
        }
        db.get_bookmark_store().write().unwrap_or_else(|p| p.into_inner()).set_bookmark(
            address,
            "Analysis",
            "Demangler",
            "Couldn't apply demangled signature - mismatch with existing signature",
        );
    }

    fn resolve_return_type(&self, db: &ProgramDB, function: &FunctionRecord, ctx: &DemangledTypeContext) -> Option<SignatureDataType> {
        // If something is returned as a Union, Structure, or Class return. It appears that is
        // passed as an additional parameter. Essentially, it accesses the stack assuming there is
        // reserved space.
        if let Some(return_type) = &self.return_type {
            return Some(return_type.get_data_type(ctx));
        }

        // If returnType is null check for constructor or destructor names
        let calling_convention = db
            .get_function_store()
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .calling_convention_of(function.id())
            .map(str::to_string);
        if calling_convention.as_deref() == Some(THIS_CALL) {
            let n = self.get_name();
            let namespace_name = self.base.namespace.as_ref().map(|ns| ns.get_name());
            if namespace_name.as_deref() == Some(n.as_str()) {
                // constructor
                return Some(SignatureDataType::Default);
            }
            if let Some(namespace_name) = namespace_name {
                if n == format!("~{namespace_name}") {
                    // destructor
                    return Some(SignatureDataType::BuiltIn("void".to_string()));
                }
            }
        }
        None
    }

    fn maybe_update_calling_convention_and_create_class(
        &self,
        db: &ProgramDB,
        function: &FunctionRecord,
        options: &DemanglerOptions,
    ) -> bool {
        let convention = match self.validate_calling_convention(db, function, options) {
            Some(convention) => convention,
            None => {
                if !self.is_this_call(db, function) {
                    return false;
                }
                THIS_CALL.to_string()
            }
        };

        db.get_function_store()
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .set_calling_convention(function.id(), Some(&convention));
        self.maybe_create_class_structure(db, function, &convention)
    }

    fn validate_calling_convention(
        &self,
        db: &ProgramDB,
        function: &FunctionRecord,
        options: &DemanglerOptions,
    ) -> Option<String> {
        if !options.apply_calling_convention() {
            return None;
        }

        let calling_convention = self.calling_convention.as_deref()?;

        let defined = db
            .basic_compiler_spec()
            .is_some_and(|spec| spec.get_calling_convention(calling_convention).is_some());
        if !defined {
            // warn that calling convention not found. Datatypes are still good, the real
            // calling convention can be figured out later. For example X64 can have __cdecl,
            // __fastcall, __stdcall, that are accepted but ignored
            db.get_bookmark_store().write().unwrap_or_else(|p| p.into_inner()).set_bookmark(
                function.entry(),
                "Analysis",
                "Demangler",
                &format!("Could not apply calling convention \"{calling_convention}\" not defined in Compiler Spec (.cspec)"),
            );
            return None;
        }

        Some(calling_convention.to_string())
    }

    fn convert_mangled_to_param_def(&self, ctx: &DemangledTypeContext) -> Vec<ParameterValue> {
        let mut args = Vec::new();
        for param in &self.parameters {
            // stop when a void parameter is hit. This probably the only defined parameter.
            let ty = param.get_type();
            if ty.is_void() && !ty.is_pointer() {
                break;
            }
            if ty.is_var_args() {
                break;
            }
            // a parameter with no label has the default name of its position (`param_1`)
            let name = match param.get_label() {
                Some(label) if !label.is_empty() => label.to_string(),
                _ => format!("param_{}", args.len() + 1),
            };
            args.push(ParameterValue { name, data_type: ty.get_data_type(ctx), comment: None });
        }
        args
    }

    fn is_parameter_mismatch(&self, db: &ProgramDB, func: &FunctionRecord) -> bool {
        let functions = db.get_function_store();
        let functions = functions.read().unwrap_or_else(|p| p.into_inner());

        // Default source types can be overridden
        if functions.signature_source(func.id()) == SourceType::Default {
            return false;
        }

        let calling_convention_name = functions.calling_convention_of(func.id()).map(str::to_string);
        // `Function.getParameterCount`: the formal parameters and the `this` auto-parameter of a `__thiscall`
        let existing_parameter_count = function_parameter_count(
            functions.signature(func.id()).map_or(0, |s| s.parameters.len()),
            calling_convention_name.as_deref(),
        );

        // If we don't know the parameters, and have already decided on This calling convention,
        // is not a problem.
        if existing_parameter_count == 0 && calling_convention_name.as_deref() == Some(THIS_CALL) {
            return false;
        }

        // are the data types already on the signature better than analysis provided ones
        if self.is_defined_function_data_types(&functions, func) {
            return true;
        }

        // If this function is not in a namespace, we don't care if the parameters mismatch,
        // just apply them.
        match &self.base.namespace {
            None => return false,
            Some(namespace) if namespace.get_name().starts_with("__") => return false,
            Some(_) => {}
        }

        // If a function is in a namespace, must be VERY careful
        let mut mangled_parameter_count = self.parameters.len();
        if self.has_void_params() {
            mangled_parameter_count = 0;
        }

        let mut has_var_args = false;
        if mangled_parameter_count != 0 {
            has_var_args = self.has_var_args();
            if has_var_args {
                mangled_parameter_count -= 1;
            }
        }

        let function_has_var_args = functions.signature(func.id()).is_some_and(|s| s.has_var_args);
        if has_var_args != function_has_var_args {
            return true;
        }

        if existing_parameter_count == 0 && mangled_parameter_count > 0 {
            // if operator overloading can have up to two parameters and can detect this without
            // full function params.
            if self.is_overloaded_operator && self.parameters.len() <= 2 {
                return false;
            }

            // if there is only one compiler spec, then don't need to worry, just assign them as
            // we see them
            let specs = db.basic_compiler_spec().map_or(0, |spec| spec.get_calling_conventions().len());
            if specs <= 1 {
                return false;
            }

            // no params defined, can't tell if detected is different
            return true;
        }

        false
    }

    /// Check if the return/param data types were defined by better than analysis (user, import).
    fn is_defined_function_data_types(
        &self,
        functions: &crate::program::database::function::function_store::FunctionStore,
        func: &FunctionRecord,
    ) -> bool {
        let Some(signature) = functions.signature(func.id()) else { return false };
        let source = functions.signature_source(func.id());
        for parameter in &signature.parameters {
            // check for default type of data type
            if parameter.data_type.is_undefined() {
                continue;
            }
            // if the parameters source is higher than: a parameter with a default name has the
            // source DEFAULT whatever source the signature was applied with
            // (`ParameterDB.setName`), so the unnamed parameters of an earlier demangled
            // signature do not stop a later one from replacing them
            if !is_default_parameter_name(Some(&parameter.name))
                && source.is_higher_or_equal_priority_than(&SourceType::Imported)
            {
                return true;
            }
        }

        // if already a return type and this one has a return type
        !signature.return_type.is_undefined() && self.return_type.is_some()
    }

    /// Overloaded operators with more than 1 parameter are global and therefore not contained
    /// inside a class. Note: global overloaded operators could be contained inside namespaces
    /// (e.g., std).
    fn is_this_call(&self, db: &ProgramDB, func: &FunctionRecord) -> bool {
        let Some(namespace) = &self.base.namespace else { return false };
        let namespace_name = namespace.get_name();
        if namespace_name.trim().is_empty() {
            // must be global; no parent namespace
            return false;
        }

        // if we are a function, and the parent namespace is the STD namespace, not even really
        // in a class
        if self.is_in_std_namespace() {
            return false;
        }

        // if operator overloading and have less than one param, then can take this.
        let mangled_parameter_count = self.parameters.len();
        if self.is_overloaded_operator && mangled_parameter_count <= 1 {
            return true; // not global; on a class
        }

        if self.is_overloaded_operator && mangled_parameter_count == 2 {
            return false;
        }

        let n = self.get_name();
        if n.starts_with('~') {
            // class destructor
            return true;
        }

        // if the function name is the same name as it's namespace
        if n.starts_with(&namespace_name) {
            return true;
        }

        // check if function is just an address pointer to another location
        let mut parameter_count_of = func.id();
        let target = {
            let listing = db.get_listing_store();
            let listing = listing.read().unwrap_or_else(|p| p.into_inner());
            listing.defined_data_at(func.entry()).and_then(|d| {
                let memory = Program::get_memory(db)?;
                d.pointer_value(&*memory, db.get_language().is_big_endian())
            })
        };
        if let Some(target) = target {
            if let Some(newfunc) = function_at(db, &target) {
                // if that function is a this call
                if db.get_function_store().read().unwrap_or_else(|p| p.into_inner()).calling_convention_of(newfunc.id())
                    == Some(THIS_CALL)
                {
                    return true;
                }
                parameter_count_of = newfunc.id();
            }
        }

        // If we have # params detected == num params we do not have a this call. If we have #
        // params detected == (num_params+1) we have this call
        let detected = db
            .get_function_store()
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .signature(parameter_count_of)
            .map_or(0, |s| s.parameters.len());
        // It STILL COULD be a this call, we just don't know! But is also could be a static member
        // function! The only way to really tell is compare the number of detected parameters to
        // the number of parameters we have, OR, to detect the calling convention based on say a
        // passing of ECX
        detected == mangled_parameter_count + 1
    }

    /// Check that this function is not in the std namespace. NOTE: There could be other
    /// namespaces, but this is a key one.
    fn is_in_std_namespace(&self) -> bool {
        // if my immediate namespace is "std", then I am just a function in the std namespace.
        self.base.namespace.as_ref().is_some_and(|ns| ns.get_name().eq_ignore_ascii_case(STD_NAMESPACE))
    }

    /// `maybeCreateClassStructure`: the function's namespace becomes a class.
    fn maybe_create_class_structure(&self, db: &ProgramDB, function: &FunctionRecord, convention: &str) -> bool {
        if convention != THIS_CALL {
            return false;
        }
        if self.base.namespace.is_none() {
            return false;
        }

        // the parent symbol of the function's symbol, when it is a namespace, becomes a class
        let Some(symbol_id) = function.symbol_id() else { return false };
        {
            let symbols = db.get_symbol_table();
            let mut symbols = symbols.write().unwrap_or_else(|p| p.into_inner());
            let Ok(Some(symbol)) = symbols.get_symbol(symbol_id) else { return false };
            let parent_id = symbol.get_parent_id();
            if let Ok(Some(parent)) = symbols.get_symbol(parent_id) {
                if parent.get_symbol_type() == SymbolType::Namespace {
                    if let Err(e) = symbols.convert_namespace_to_class(parent_id) {
                        // unexpected condition (AssertException in Java)
                        Msg::error("DemangledFunction", &format!("Unexpected exception converting a namespace to a class: {e}"));
                        return false;
                    }
                }
            }
        }
        // Store class structure in parent namespace: the class is a structure in the category of
        // its own namespace (`DemangledDataType.createPlaceHolderStructure`), unless the store
        // already holds a type of that name that is not a structure
        let class_name = self.base.namespace.as_ref().map(|ns| ns.get_name()).unwrap_or_default();
        let class_namespace = self.base.namespace.as_deref().and_then(|ns| ns.get_namespace());
        let context = type_context(db);
        let existing = DemangledDataType::find_data_type(&context, class_namespace, &class_name);
        match existing {
            Some(SignatureDataType::Named { kind, .. }) if kind != NamedTypeKind::Structure => {
                db.get_bookmark_store().write().unwrap_or_else(|p| p.into_inner()).set_bookmark(
                    function.entry(),
                    "Analysis",
                    "Demangler",
                    &format!("Could not create class structure, data type already exists: {class_name}"),
                );
                return false;
            }
            // the structure is there: resolving it into the program changes nothing
            Some(_) => {}
            None => {
                let structure = DemangledDataType::create_place_holder_structure(&class_name, class_namespace);
                DemangledDataType::resolve_into_program(db, &structure, &context);
            }
        }
        true
    }
}

/// `Function.getParameterCount`: the formal parameters plus the `this` auto-parameter a `__thiscall` adds.
fn function_parameter_count(formal: usize, calling_convention: Option<&str>) -> usize {
    formal + usize::from(calling_convention == Some(THIS_CALL))
}

/// The symbol source of a memory function's symbol.
fn function_symbol_source(db: &ProgramDB, function: &FunctionRecord) -> Option<SourceType> {
    let symbols = db.get_symbol_table();
    let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
    symbols.get_symbol(function.symbol_id()?).ok().flatten().map(|s| s.get_source())
}

fn signature_source(db: &ProgramDB, id: FunctionId) -> SourceType {
    db.get_function_store().read().unwrap_or_else(|p| p.into_inner()).signature_source(id)
}

/// `Function.getThunkedFunction(true)`: the function a thunk chain ends in.
fn thunked_function(db: &ProgramDB, thunk: &FunctionRecord) -> Option<FunctionRecord> {
    let functions = db.get_function_store();
    let functions = functions.read().unwrap_or_else(|p| p.into_inner());
    let mut current = functions.function(thunk.thunk_target()?)?;
    for _ in 0..functions.function_count() {
        match current.thunk_target().and_then(|target| functions.function(target)) {
            Some(next) => current = next,
            None => break,
        }
    }
    Some(current.clone())
}

/// `Memory.isExternalBlockAddress(Address)`: the address is in the block named `EXTERNAL`.
pub(crate) fn is_external_block_address(db: &ProgramDB, address: &Address) -> bool {
    Program::get_memory(db)
        .and_then(|memory| memory.get_block(address))
        .is_some_and(|block| block.get_name() == "EXTERNAL")
}

/// `memory.getExecuteSet().contains(address)`: the address is in an executable block.
pub(crate) fn is_executable_address(db: &ProgramDB, address: &Address) -> bool {
    Program::get_memory(db)
        .is_some_and(|memory| memory.get_blocks().iter().any(|block| block.is_execute() && block.contains(address)))
}

/// `program.getMaxAddress()`: the end of the last block.
pub(crate) fn max_memory_address(db: &ProgramDB) -> Option<Address> {
    Program::get_memory(db).and_then(|memory| memory.get_blocks().iter().map(|block| block.get_end()).max())
}

/// What `DemangledDataType.getDataType` needs of `program`: its named types and the sizes of its
/// data organization.
pub(crate) fn type_context(db: &ProgramDB) -> DemangledTypeContext {
    let pointer_size = Program::get_default_pointer_size(db);
    let windows = Program::get_compiler_spec_id(db)
        .map(|id| id.get_id_as_string().to_lowercase().contains("windows"))
        .unwrap_or(false);
    let long_size = if windows { 4 } else { pointer_size };
    DemangledTypeContext::new((*db.named_type_definitions()).clone(), pointer_size, long_size)
}

impl DemangledObject for DemangledFunction {
    fn base(&self) -> &DemangledObjectBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut DemangledObjectBase {
        &mut self.base
    }

    fn get_signature_formatted(&self, format: bool) -> String {
        let mut buffer = String::new();
        let base = &self.base;

        if !self.return_type_is_function_pointer() {
            if let Some(prefix) = &base.special_prefix {
                buffer.push_str(prefix);
                buffer.push(' ');
            }
            if base.is_thunk {
                buffer.push_str("[thunk]:");
            }
            match base.visibility.as_deref() {
                None | Some("global") => {}
                Some(visibility) => {
                    buffer.push_str(visibility);
                    buffer.push(' ');
                }
            }
            if base.is_virtual {
                buffer.push_str("virtual ");
            }
            if base.is_static {
                buffer.push_str("static ");
            }
            if !self.is_type_cast {
                if let Some(return_type) = &self.return_type {
                    buffer.push_str(&return_type.get_signature());
                    buffer.push(' ');
                }
            }
        }

        if let Some(calling_convention) = &self.calling_convention {
            buffer.push_str(calling_convention);
            buffer.push(' ');
        }
        if let Some(namespace) = &base.namespace {
            buffer.push_str(&namespace.get_namespace_string());
            buffer.push_str(NAMESPACE_SEPARATOR);
        }

        buffer.push_str(&self.get_demangled_name());
        if self.is_type_cast {
            if let Some(return_type) = &self.return_type {
                buffer.push(' ');
                buffer.push_str(&return_type.get_signature());
                buffer.push(' ');
            }
        }

        if let Some(template) = &self.template {
            buffer.push_str(&template.to_template());
        }

        if let Some(templated_constructor_type) = &self.templated_constructor_type {
            buffer.push('<');
            buffer.push_str(templated_constructor_type);
            buffer.push('>');
        }

        self.add_parameters_text(&mut buffer, format);

        if let Some(storage_class) = &base.storage_class {
            buffer.push(' ');
            buffer.push_str(storage_class);
        }

        if let Some(function_pointer) = self.return_type.as_ref().and_then(|t| t.function_pointer()) {
            let partial_sig = function_pointer.to_signature(Some(&buffer));
            buffer = String::new();
            if let Some(prefix) = &base.special_prefix {
                buffer.push_str(prefix);
                buffer.push(' ');
            }
            match base.visibility.as_deref() {
                None | Some("global") => {}
                Some(visibility) => {
                    buffer.push_str(visibility);
                    buffer.push(' ');
                }
            }
            if base.is_virtual {
                buffer.push_str("virtual ");
            }
            buffer.push_str(&partial_sig);
        }

        let trailing = [
            (self.is_trailing_const, CONST),
            (self.is_trailing_volatile, VOLATILE),
            (self.is_trailing_unaligned, UNALIGNED),
            (self.is_trailing_pointer64, PTR64),
            (self.is_trailing_restrict, RESTRICT),
        ];
        for (set, text) in trailing {
            if set {
                if buffer.len() > 2 {
                    buffer.push_str(SPACE);
                }
                buffer.push_str(text);
            }
        }
        if let Some(throw_attribute) = &self.throw_attribute {
            if buffer.len() > 2 {
                buffer.push_str(SPACE);
            }
            buffer.push_str(throw_attribute);
        }

        buffer
    }

    fn apply_to(
        &self,
        program: &mut dyn Program,
        address: &Address,
        options: &DemanglerOptions,
        monitor: &dyn TaskMonitor,
    ) -> Result<bool, DemangledException> {
        let program: &dyn Program = program;
        let Some(db) = program.as_program_db() else {
            return Err(DemangledException::from_message(
                "Unable to apply a demangled function to a program without a function store",
            ));
        };

        // Account for register context. This class may trigger disassembly, so we need to make
        // sure that the context is correctly set before that happens. Also, be sure to apply the
        // function to the correct address.
        let address = if address.is_memory_address() {
            set_target_context_for_disassembly(program, address.clone())
        } else {
            address.clone()
        };
        let address = &address;

        if !self.passes_preconditions(db, program, address)? {
            return Ok(true); // eventually will not return anything
        }

        if !self.apply_base_to(program, address)? {
            return Ok(false);
        }

        let disassemble = self.should_disassemble(db, address);
        let Some(mut function) = self.create_function(db, address, disassemble && options.do_disassembly(), monitor)?
        else {
            // No function whose signature we need to update
            return Ok(false);
        };

        if function.is_thunk() {
            // If thunked function has same mangled name we can discard our symbol if no other
            // symbols at this address (i.e., rely entirely on thunked function).
            // NOTE: mangled name on external may be lost once it is demangled.
            if self.should_thunk_be_preserved(db, &function) {
                // Preserve thunk and remove mangled symbol. Allow to proceed normally by
                // returning true.
                let functions = db.get_function_store();
                let functions = functions.read().unwrap_or_else(|p| p.into_inner());
                let symbols = db.get_symbol_table();
                let mut symbols = symbols.write().unwrap_or_else(|p| p.into_inner());
                let _ = functions.rename_function(function.id(), "", SourceType::Default, &mut symbols);
                return Ok(true);
            }

            // Break thunk relationship and continue applying demangle function below
            db.get_function_store()
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .set_thunked_function(function.id(), None)
                .map_err(|e| DemangledException::from_message(e.to_string()))?;
            function = function_at(db, address).unwrap_or(function);
        }

        // If existing function signature is user defined - add demangled label only
        let mut make_primary = self.base.is_primary;
        if signature_source(db, function.id()) == SourceType::UserDefined {
            make_primary = false;
        }

        let demangled_symbol = self
            .base
            .apply_demangled_name(None, function.entry(), make_primary, false, program)
            .map_err(DemangledException::from_cause)?;
        if demangled_symbol.is_none() {
            return Ok(false);
        }

        if !options.apply_signature() || signature_source(db, function.id()) == SourceType::UserDefined {
            return Ok(true);
        }

        let has_calling_convention = !is_unknown_calling_convention(self.calling_convention.as_deref());

        if self.signature_source_type == SourceType::Default {
            // Only apply calling convention if specified with DEFAULT source
            if has_calling_convention {
                if let Some(convention) = &self.calling_convention {
                    db.get_function_store()
                        .write()
                        .unwrap_or_else(|p| p.into_inner())
                        .set_calling_convention(function.id(), Some(convention));
                }
            }
            return Ok(true);
        }

        self.maybe_update_calling_convention_and_create_class(db, &function, options);

        // FunctionDefinitionDataType(function, true): the function's own state with the
        // demangled arguments and return type
        let context = type_context(db);
        let (current_name, current_convention, current_return, current_no_return) = {
            let functions = db.get_function_store();
            let functions = functions.read().unwrap_or_else(|p| p.into_inner());
            (
                function_name(db, function.id()).unwrap_or_default(),
                functions.calling_convention_of(function.id()).unwrap_or(UNKNOWN_CALLING_CONVENTION).to_string(),
                functions.signature(function.id()).map(|s| s.return_type.clone()).unwrap_or(SignatureDataType::Default),
                functions.has_no_return(function.id()),
            )
        };
        let mut signature = FunctionDefinitionValue {
            name: current_name,
            category: "/".to_string(),
            comment: None,
            return_type: current_return,
            parameters: self.convert_mangled_to_param_def(&context),
            has_var_args: false,
            has_no_return: current_no_return,
            calling_convention: current_convention,
        };
        if self.has_var_args() {
            signature.has_var_args = true;
        }
        if !function.is_external() && self.is_parameter_mismatch(db, &function) {
            self.bookmark_parameter_mismatch(db, function.entry());
            return Ok(true);
        }

        if let Some(resolved_return_type) = self.resolve_return_type(db, &function, &context) {
            signature.return_type = resolved_return_type;
        }
        // `ApplyFunctionSignatureCmd` resolves the signature's types into the program's type store
        for parameter in &signature.parameters {
            DemangledDataType::resolve_into_program(db, &parameter.data_type, &context);
        }
        DemangledDataType::resolve_into_program(db, &signature.return_type, &context);

        let mut cmd = ApplyFunctionSignatureCmd::with_options(
            function.entry().clone(),
            signature,
            self.signature_source_type,
            true,
            FunctionRenameOption::RenameIfDefault,
        );
        if cmd.apply(db) {
            db.get_function_store().write().unwrap_or_else(|p| p.into_inner()).record_signature_changed(function.entry());
        }

        Ok(true)
    }
}

/// `CompilerSpec.isUnknownCallingConvention(String)`.
pub(crate) fn is_unknown_calling_convention(name: Option<&str>) -> bool {
    match name {
        None => true,
        Some(name) => name.is_empty() || name == UNKNOWN_CALLING_CONVENTION || name == "default",
    }
}

impl_demangled_via_base!(
    DemangledFunction,
    |this: &DemangledFunction| this.base.get_name().unwrap_or_default().to_string(),
    |this: &DemangledFunction| {
        let name = this.base.get_name().unwrap_or_default().to_string();
        if this.is_lambda {
            // overridden to not include parameter list
            name
        } else {
            format!("{name}{}", this.get_parameter_string())
        }
    }
);

impl std::fmt::Display for DemangledFunction {
    /// Mirrors `toString()`: the signature, and the name for a lambda.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.is_lambda {
            write!(f, "{}", self.get_name())
        } else {
            write!(f, "{}", self.get_signature_formatted(false))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demangler::demangled_type::DemangledType;

    fn int() -> DemangledDataType {
        DemangledDataType::new("m", "o", "int")
    }

    fn function(name: &str) -> DemangledFunction {
        DemangledFunction::new("_Zmangled", "original", Some(name))
    }

    #[test]
    fn a_thiscall_function_counts_its_this_auto_parameter() {
        assert_eq!(function_parameter_count(2, Some(THIS_CALL)), 3);
        assert_eq!(function_parameter_count(0, Some(THIS_CALL)), 1);
        assert_eq!(function_parameter_count(2, Some("__cdecl")), 2);
        assert_eq!(function_parameter_count(2, None), 2);
    }

    #[test]
    fn a_functions_signature_lists_return_type_namespace_and_parameters() {
        let mut f = function("scale");
        f.set_return_type(int());
        f.set_namespace(Some(Box::new(DemangledType::new("m", "o", "geo"))));
        f.add_parameter(DemangledParameter::new(int()));
        assert_eq!(f.get_signature_formatted(false), "int geo::scale(int)");
        assert_eq!(f.get_signature(), "int geo::scale(int)");
        assert_eq!(f.get_namespace_name(), "scale(int)");
        assert_eq!(f.get_namespace_string(), "geo::scale(int)");
    }

    #[test]
    fn no_parameters_print_void_and_trailing_qualifiers_follow() {
        let mut f = function("size");
        f.set_trailing_const();
        assert_eq!(f.get_signature(), "size(void) const");
        f.set_throw_attribute(Some("throw()".to_string()));
        assert_eq!(f.get_signature(), "size(void) const throw()");
    }

    #[test]
    fn a_type_cast_prints_its_return_type_after_the_name() {
        let mut f = function("operator");
        f.set_type_cast();
        f.set_return_type(int());
        assert_eq!(f.get_signature(), "operator int (void)");
    }

    #[test]
    fn the_formatted_signature_pads_wrapped_parameters_to_the_open_paren() {
        let mut f = function("f");
        f.add_parameter(DemangledParameter::new(int()));
        f.add_parameter(DemangledParameter::new(DemangledDataType::new("m", "o", "char")));
        assert_eq!(f.get_signature_formatted(true), "f(int,\n  char)");
    }

    #[test]
    fn a_lambda_shows_no_parameter_list() {
        let mut f = DemangledFunction::lambda("m", "o", Some("{lambda(int)#1}"));
        f.add_parameter(DemangledParameter::new(int()));
        assert!(f.is_lambda());
        assert_eq!(f.get_signature(), "{lambda(int)#1}");
        assert_eq!(f.get_namespace_name(), "{lambda(int)#1}");
        assert_eq!(f.to_string(), "{lambda(int)#1}");
    }

    #[test]
    fn a_function_pointer_return_type_wraps_the_name_and_parameters() {
        use crate::demangler::demangled_function_pointer::DemangledFunctionPointer;
        let mut pointer = DemangledFunctionPointer::new("m", "o");
        pointer.set_return_type(int());
        pointer.add_parameter(DemangledDataType::new("m", "o", "char"));
        let mut f = function("getHandler");
        f.set_return_type(DemangledDataType::from_function_pointer(pointer));
        assert_eq!(f.get_signature(), "int (* getHandler(void))(char)");
    }

    #[test]
    fn this_calls_are_recognized_from_the_name_and_the_namespace() {
        // `is_in_std_namespace` and the constructor/destructor name rules need no program
        let mut f = function("push_back");
        f.set_namespace(Some(Box::new(DemangledType::new("m", "o", "std"))));
        assert!(f.is_in_std_namespace());
        f.set_namespace(Some(Box::new(DemangledType::new("m", "o", "Stack"))));
        assert!(!f.is_in_std_namespace());
    }

    #[test]
    fn calling_convention_names_unknown_to_the_release_are_unknown() {
        assert!(is_unknown_calling_convention(None));
        assert!(is_unknown_calling_convention(Some("unknown")));
        assert!(is_unknown_calling_convention(Some("default")));
        assert!(!is_unknown_calling_convention(Some("__thiscall")));
    }

    /// `DemangledObject.isAlreadyDemangled`: a label or function of the demangled name that is not in the global namespace
    /// is the demangled symbol already (the DWARF importer names a function so before the demangler runs).
    #[test]
    fn a_symbol_of_the_name_in_a_namespace_is_already_demangled_and_one_in_the_global_namespace_is_not() {
        use crate::format::dwarf::dwarf_test_support::{fixture_program, FUNCS_O0_G};
        use crate::format::dwarf::namespace_path::NamespacePath;
        use crate::program::model::address::AddressSet;
        use crate::program::model::symbol::SymbolType;

        let Some(db) = fixture_program("a_symbol_of_the_name_in_a_namespace_is_already_demangled", FUNCS_O0_G) else { return };
        let at = crate::app::plugin::core::analysis::test_support::at(&db, 0x401156);
        db.create_function("scale", &at, &AddressSet::from_address(at.clone()), SourceType::Imported).unwrap();
        let demangled = function("scale");
        assert!(!demangled.base.is_already_demangled(&db, &at), "a function of the global namespace");

        let geo = NamespacePath::create(None, "geo", Some(SymbolType::Namespace)).get_namespace(&db);
        db.get_symbol_table().write().unwrap().create_label_in_namespace(&at, "scale", geo, SourceType::Imported).unwrap();
        assert!(demangled.base.is_already_demangled(&db, &at), "a label of the name in a namespace");
        assert!(!function("other").base.is_already_demangled(&db, &at));
    }
}
