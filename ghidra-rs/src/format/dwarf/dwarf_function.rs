//! Port of `ghidra.app.util.bin.format.dwarf.DWARFFunction`: a function that was read from DWARF
//! information, and the code that writes it to the program.
//!
//! # Rust shape
//!
//! * Java's `DWARFFunction` holds its program and the Ghidra `Function`; here the functions that
//!   need them take the [`DWARFProgram`] and the [`ProgramDB`] as arguments, and the Ghidra
//!   function is its [`FunctionId`].
//! * The function store holds a function's signature as formal parameter types and names
//!   ([`StoredSignature`]) and its stack frame as stack variables, with no variable storage and
//!   no register parameters. [`DWARFFunction::update_function_signature`] therefore stores the
//!   return type, the parameter names and types and the varargs flag, and puts a parameter that
//!   is stored on the stack into the frame; a parameter's register storage is not kept. A local
//!   variable that is not on the stack (`DW_OP_regx`) is a [`StorageLocal`] on the function's
//!   record, with the first-use offset `DWARFVariable.asLocalVariable` gives it. The commit mode only decides whether the stack
//!   parameters are placed.
//! * A function in a namespace (a C++ method, a Zig or Rust module function) is created in it:
//!   [`DWARFFunction::sync_with_existing_ghidra_function`] makes the namespace path of its DWARF name
//!   (classes for class and structure parents) and puts the function's label in it.
//!
//! # Not ported
//!
//! `getParameters` (Java's `Parameter` objects), storing the function's definition as a data type,
//! and the program tree fragments the function importer adds. `asFunctionDefinition` is
//! [`DWARFFunction::as_function_definition`], for the "original prototype" and "alternate
//! signature" plate comments.

use crate::program::model::data::function_definition_value::SignatureDataType;
use std::io;
use std::sync::Arc;

use crate::app::cmd::function::create_function_cmd::function_at;
use crate::app::decompiler::decomp_interface::{storage_facts_with_this, AutoStorage};
use crate::app::cmd::label::set_label_primary_cmd::SetLabelPrimaryCmd;
use crate::format::dwarf::attribs::dwarf_attribute_id::DWARFAttributeId;
use crate::format::dwarf::die_aggregate::DIEAggregate;
use crate::format::dwarf::dwarf_location::DWARFLocation;
use crate::format::dwarf::dwarf_name::DWARFName;
use crate::format::dwarf::dwarf_program::DWARFProgram;
use crate::format::dwarf::dwarf_range::DWARFRange;
use crate::format::dwarf::dwarf_range_list::DWARFRangeList;
use crate::format::dwarf::dwarf_source_info::DWARFSourceInfo;
use crate::format::dwarf::dwarf_tag::DWARFTag;
use crate::format::dwarf::dwarf_variable::DWARFVariable;
use crate::format::dwarf::expression::dwarf_expression::DWARFExpression;
use crate::format::dwarf::expression::dwarf_expression_evaluator::DWARFExpressionEvaluator;
use crate::format::dwarf::funcfixup;
use crate::format::dwarf::name_deduper::NameDeduper;
use crate::program::database::function::function_frame::{FrameDataType, StackVariable, StackVariableKind, StorageLocal};
use crate::program::database::function::{CommittedStorage, FunctionId, StorageVarnode, StoredSignature};
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSet};
use crate::program::model::data::function_definition_value::{FunctionDefinitionValue, ParameterValue, UNKNOWN_CALLING_CONVENTION};
use crate::program::model::symbol::{SourceType, SymbolTable};
use crate::util::msg::Msg;

/// `DWARFFunction.CommitMode`: how much of the function's signature to write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitMode {
    /// Don't write the signature.
    Skip,
    /// Write the formal parameters: names and types.
    Formal,
    /// Write the formal parameters and their storage.
    Storage,
    /// Write only the calling convention.
    NoParams,
}

impl std::fmt::Display for CommitMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            CommitMode::Skip => "SKIP",
            CommitMode::Formal => "FORMAL",
            CommitMode::Storage => "STORAGE",
            CommitMode::NoParams => "NO_PARAMS",
        })
    }
}

/// A function read from DWARF information. See the module docs.
pub struct DWARFFunction<'a> {
    /// The aggregate of the `DW_TAG_subprogram` the function was read from.
    pub diea: DIEAggregate<'a>,
    /// The function's naming information.
    pub name: Arc<DWARFName>,
    dwarf_body: DWARFRangeList,
    /// The function's entry address.
    pub address: Address,
    /// The Ghidra function, once there is one ([`Self::sync_with_existing_ghidra_function`]).
    pub function: Option<FunctionId>,
    /// The location of the frame base at function entry, with its value resolved.
    pub func_entry_frame_base_loc: Option<DWARFLocation>,
    /// The calling convention's name, if the DWARF or a fixup gives one.
    pub calling_convention_name: Option<String>,
    /// The return value.
    pub retval: DWARFVariable,
    /// The parameters, in order.
    pub params: Vec<DWARFVariable>,
    /// Whether the function takes a variable number of arguments.
    pub var_arg: bool,
    /// The local variables.
    pub local_vars: Vec<DWARFVariable>,
    /// Whether local variables had errors (they are not added to the list if problematic).
    pub local_var_errors: bool,
    /// How much of the signature to write.
    pub signature_commit_mode: CommitMode,
    /// The storage the calling convention assigns each formal parameter of the stored signature
    /// (`Function.getParameters` of a function with dynamic storage), worked out on first use.
    dynamic_param_storage: std::sync::OnceLock<Vec<Vec<StorageVarnode>>>,
    /// Whether the function does not return.
    pub no_return: bool,
    /// Where the function was declared in the source.
    pub source_info: Option<DWARFSourceInfo>,
    /// Whether the function is declared `external`.
    pub is_external: bool,
}

impl<'a> DWARFFunction<'a> {
    /// `DWARFFunction.read(DIEAggregate)`: creates a function from the information in the
    /// `DW_TAG_subprogram` aggregate; `None` for invalid DWARF information (a declaration with no
    /// definition, or a function with no body).
    ///
    /// # Errors
    /// An error reading the aggregate's attributes.
    pub fn read(prog: &DWARFProgram, diea: DIEAggregate<'a>) -> io::Result<Option<DWARFFunction<'a>>> {
        if diea.is_dangling_declaration() {
            return Ok(None);
        }
        let body_ranges = Self::get_func_body_ranges(&diea)?;
        if body_ranges.is_empty() {
            return Ok(None);
        }

        let dwarf_dtm = prog.get_dwarf_dtm();
        let name = prog.get_name(&diea);
        let address = prog.get_code_address(body_ranges.get_first_address() as i64);
        let retval = DWARFVariable::from_data_type(
            Arc::clone(&name),
            dwarf_dtm.get_data_type_for_variable(prog, diea.get_type_ref().as_ref()),
        );
        let mut dfunc = DWARFFunction {
            name: Arc::clone(&name),
            dwarf_body: body_ranges,
            address,
            function: None,
            func_entry_frame_base_loc: None,
            calling_convention_name: None,
            retval,
            params: Vec::new(),
            var_arg: false,
            local_vars: Vec::new(),
            local_var_errors: false,
            signature_commit_mode: CommitMode::Storage,
            dynamic_param_storage: std::sync::OnceLock::new(),
            no_return: diea.get_bool(DWARFAttributeId::DwAtNoreturn, false),
            source_info: DWARFSourceInfo::create(&diea),
            // Check if the function is an external function
            is_external: diea.get_bool(DWARFAttributeId::DwAtExternal, false),
            diea,
        };

        // Retrieve the frame base if it exists
        let frame_base_locs = dfunc.diea.get_location_list(DWARFAttributeId::DwAtFrameBase)?;
        if !frame_base_locs.is_empty() {
            // get the framebase register, find where the frame is finally setup.
            if let Some(frame_loc) = frame_base_locs.get_location_containing(dfunc.get_entry_pc()).cloned() {
                let cu = dfunc.diea.get_head_fragment().get_compilation_unit_arc();
                let mut frame_loc = frame_loc;
                let mut evaluator = DWARFExpressionEvaluator::new(Arc::clone(&cu));
                if prog.get_import_options().use_static_stack_frame_register_value {
                    if let Some(mappings) = prog.get_register_mappings() {
                        let reader = evaluator.with_static_stack_register_values(None, Some(mappings.stack_frame_register_offset()));
                        evaluator.set_val_reader(reader);
                    }
                }
                let evaluated = DWARFExpression::read(frame_loc.get_expr(), cu.as_ref())
                    .and_then(|expr| evaluator.evaluate(expr))
                    .and_then(|()| evaluator.pop_varnode());
                match evaluated {
                    Ok(frame_base) => {
                        frame_loc.set_resolved_value(Some(frame_base));
                        dfunc.func_entry_frame_base_loc = Some(frame_loc);
                    }
                    // ignore, any location expressions that use DW_OP_fbreg will fail
                    Err(e) => prog.get_import_summary().add_problematic_dwarf_expression(e.get_expression()),
                }
            }
        }

        let mut params = Vec::new();
        for (param_ordinal, param_diea) in dfunc.diea.get_function_param_list().into_iter().enumerate() {
            params.push(DWARFVariable::read_parameter(prog, &param_diea, &dfunc, param_ordinal));
        }
        dfunc.params = params;
        dfunc.var_arg = !dfunc.diea.get_children(DWARFTag::DwTagUnspecifiedParameters).is_empty();
        Ok(Some(dfunc))
    }

    /// `getFuncBody(DIEAggregate, boolean)`: the function's body as one address range; with
    /// `flatten_disjoint` the span of all its ranges, otherwise its first. `None` for no body.
    ///
    /// # Errors
    /// An error reading the aggregate's range list.
    pub fn get_func_body(
        prog: &DWARFProgram,
        diea: &DIEAggregate<'_>,
        flatten_disjoint: bool,
    ) -> io::Result<Option<(Address, Address)>> {
        let body_range_list = Self::get_func_body_ranges(diea)?;
        if body_range_list.is_empty() {
            return Ok(None);
        }
        let body_range = if flatten_disjoint {
            body_range_list.get_flattened_range()
        } else {
            body_range_list.get_first().copied()
        };
        Ok(body_range.map(|range| prog.get_address_range(&range)))
    }

    /// `getFuncBodyRanges(DIEAggregate)`: the ranges the aggregate covers, from its `low_pc` and
    /// `high_pc`, or its `DW_AT_ranges`; empty if it has neither.
    ///
    /// # Errors
    /// An error reading the range list.
    pub fn get_func_body_ranges(diea: &DIEAggregate<'_>) -> io::Result<DWARFRangeList> {
        let body: DWARFRange = diea.get_pc_range();
        if !body.is_empty() {
            return Ok(DWARFRangeList::from_range(body));
        }
        if diea.has_attribute(DWARFAttributeId::DwAtRanges) {
            return diea.get_range_list(DWARFAttributeId::DwAtRanges);
        }
        Ok(DWARFRangeList::empty())
    }

    /// `getDescriptiveName()`.
    pub fn get_descriptive_name(&self) -> String {
        format!("{}@{}", self.name.get_name(), self.address)
    }

    /// `getRangeList()`: the ranges of the function's body.
    pub fn get_range_list(&self) -> &DWARFRangeList {
        &self.dwarf_body
    }

    /// `getCallingConventionName()`.
    pub fn get_calling_convention_name(&self) -> Option<&str> {
        self.calling_convention_name.as_deref()
    }

    /// `getBody()`: the function's body as a set of addresses.
    pub fn get_body(&self, prog: &DWARFProgram) -> AddressSet {
        let mut result = AddressSet::new();
        for drange in self.dwarf_body.ranges() {
            if drange.is_empty() {
                continue;
            }
            let start = prog.get_code_address(drange.from() as i64);
            let end = prog.get_code_address(drange.to() as i64 - 1);
            result.add_range(&start, &end);
        }
        result
    }

    /// `getEntryPc()`: the function's first DWARF address.
    pub fn get_entry_pc(&self) -> u64 {
        self.dwarf_body.get_first_address()
    }

    /// `getLocalVarByOffset(long)`: the local variable that starts at the stack offset.
    pub fn get_local_var_by_offset(&self, offset: i64) -> Option<&DWARFVariable> {
        self.local_vars.iter().find(|v| v.is_stack_storage() && v.get_stack_offset() == offset)
    }

    /// `isInLocalVarStorageArea(long)`: whether the stack offset is within the function's local
    /// variable area.
    pub fn is_in_local_var_storage_area(&self, prog: &DWARFProgram, offset: i64) -> bool {
        let params_have_positive_offset = prog.stack_grows_negative();
        (params_have_positive_offset && offset < 0) || (!params_have_positive_offset && offset >= 0)
    }

    /// `hasConflictWithParamStorage(DWARFVariable)`: whether the variable's storage overlaps a
    /// parameter's (a variable that becomes valid after entry cannot conflict).
    pub fn has_conflict_with_param_storage(&self, dvar: &DWARFVariable) -> bool {
        if dvar.lexical_offset != 0 {
            return false;
        }
        let Some(range) = stack_range_of(dvar) else {
            // `VariableStorage.intersects` of the storage outside the stack
            let storage = non_stack_varnodes(dvar);
            return !storage.is_empty()
                && self.params.iter().any(|param| {
                    non_stack_varnodes(param).iter().any(|p| storage.iter().any(|v| varnodes_intersect(p, v)))
                });
        };
        self.params.iter().filter_map(stack_range_of).any(|param_range| ranges_intersect(range, param_range))
    }

    /// `getAllParamNames()`: the names of the parameters that have one.
    pub fn get_all_param_names(&self) -> Vec<String> {
        self.params.iter().filter(|v| !v.name.is_anon()).map(|v| v.name.get_name()).collect()
    }

    /// `getAllLocalVariableNames()`: the names of the local variables that have one.
    pub fn get_all_local_variable_names(&self) -> Vec<String> {
        self.local_vars.iter().filter(|v| !v.name.is_anon()).map(|v| v.name.get_name()).collect()
    }

    /// `getExistingLocalVariableNames()`: the names of the Ghidra function's local variables with
    /// a defined data type.
    pub fn get_existing_local_variable_names(&self, program: &ProgramDB) -> Vec<String> {
        let Some(id) = self.function else { return Vec::new() };
        let functions = program.get_function_store();
        let functions = functions.read().unwrap_or_else(|p| p.into_inner());
        let Some(frame) = functions.stack_frame(id) else { return Vec::new() };
        let geometry = program.frame_geometry(functions.calling_convention_of(id));
        let mut names: Vec<String> = frame
            .locals()
            .filter(|v| !v.is_undefined())
            .map(|v| frame.variable_name(v, &geometry))
            .collect();
        names.extend(functions.storage_locals(id).iter().filter(|v| !v.is_undefined()).map(|v| v.name.clone()));
        names
    }

    /// `getNonParamSymbolNames()`: the names of the symbols of the function that are not
    /// parameters. (The store keeps no function scoped symbols, so this is the function's own
    /// names.)
    pub fn get_non_param_symbol_names(&self, program: &ProgramDB) -> Vec<String> {
        let mut names: Vec<String> = Vec::new();
        let symbols = program.get_symbol_table();
        let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
        if let Ok(at_entry) = symbols.get_symbols(&self.address) {
            names.extend(at_entry.iter().map(|s| s.get_name().to_string()));
        }
        names
    }

    /// `syncWithExistingGhidraFunction(boolean)`: finds the Ghidra function at the entry address
    /// and gives it this function's name, or creates it (a one byte function) when
    /// `create_if_missing`. False if the function could not be found or created.
    pub fn sync_with_existing_ghidra_function(
        &mut self,
        prog: &DWARFProgram,
        program: &ProgramDB,
        create_if_missing: bool,
    ) -> bool {
        if !prog.is_executable_address(&self.address) {
            // NOTE: if func's DIE specifies a lowpc == 0, the calculated address will be the
            // program's imagebase. This typically can only be valid in .o files. If this binary
            // is not a .o, and doesn't have executable segment at '0', then the addr = 0 is
            // probably just bad data that the toolchain put into the dwarf info.
            return false;
        }
        let existing = function_at(program, &self.address);
        if let Some(function) = &existing {
            if function.is_no_return() && !self.no_return {
                // preserve the noReturn flag if set by earlier analyzer
                self.no_return = true;
            }
        }
        if !create_if_missing && existing.is_none() {
            return false;
        }

        let name = self.name.get_name();
        let namespace = match self.name.get_namespace_path().get_parent() {
            Some(parent) => parent.get_namespace(program),
            None => crate::program::database::symbol::namespace_ref::global_namespace(),
        };

        // create a new symbol if one does not exist (the symbol table will figure this out)
        let label = program
            .get_symbol_table()
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .create_label_in_namespace(&self.address, &name, Arc::clone(&namespace), SourceType::Imported);
        if let Err(e) = label {
            Msg::error("DWARFFunction", &format!("Failed to create function {}/{name}: {e}", namespace.get_name()));
            return false;
        }

        // force the new label to become primary (if already a function it will become the function name)
        SetLabelPrimaryCmd::new(self.address.clone(), name.clone(), Some(Arc::clone(&namespace))).apply(program);

        {
            let symbols = program.get_symbol_table();
            let mut symbols = symbols.write().unwrap_or_else(|p| p.into_inner());
            let _ = if self.is_external {
                symbols.add_external_entry_point(&self.address)
            } else {
                symbols.remove_external_entry_point(&self.address)
            };
        }

        let id = match function_at(program, &self.address) {
            Some(function) => function.id(),
            None => {
                let loaded = program.get_memory().read().unwrap_or_else(|p| p.into_inner()).contains(&self.address);
                if !loaded {
                    Msg::warn(
                        "DWARFFunction",
                        &format!("DWARF: unable to create function not contained within loaded memory: {name}@{}", self.address),
                    );
                    return false;
                }
                if program.defined_data_at(&self.address).is_some() {
                    prog.log_warning_at(
                        program,
                        &self.address,
                        &name,
                        &format!("DWARF: unable to create function at location that is marked as data: {name}"),
                    );
                    return false;
                }
                // create 1-byte function if one does not exist - the primary label becomes the
                // function's name and namespace
                let body = AddressSet::from_address(self.address.clone());
                match program.create_function("", &self.address, &body, SourceType::Imported) {
                    Ok(id) => id,
                    Err(e) => {
                        Msg::error("DWARFFunction", &format!("Failed to create function {name}: {e}"));
                        return false;
                    }
                }
            }
        };
        self.function = Some(id);
        true
    }

    /// `asFunctionDefinition(includeCC)`: the function as a function definition, for the plate comments
    /// that name its prototype: the return type, the parameters as they are now, the varargs and
    /// no-return flags, and the calling convention when `include_cc` and the function has one.
    pub fn as_function_definition(&self, include_cc: bool) -> FunctionDefinitionValue {
        FunctionDefinitionValue {
            name: self.name.get_name(),
            category: "/".to_string(),
            comment: None,
            return_type: self.retval.data_type.data_type.clone(),
            parameters: self
                .params
                .iter()
                .map(|dvar| ParameterValue {
                    name: dvar.name.get_name(),
                    data_type: dvar.data_type.data_type.clone(),
                    comment: None,
                })
                .collect(),
            has_var_args: self.var_arg,
            has_no_return: self.no_return,
            calling_convention: match &self.calling_convention_name {
                Some(name) if include_cc => name.clone(),
                _ => UNKNOWN_CALLING_CONVENTION.to_string(),
            },
        }
    }

    /// `runFixups()`: runs the function fixups (see [`funcfixup`]); a fixup that gives up makes
    /// the signature commit mode `Skip`.
    pub fn run_fixups(&mut self, prog: &DWARFProgram, program: &ProgramDB) {
        funcfixup::run_fixups(self, prog, program);
    }

    /// `updateFunctionSignature()`: writes the signature to the Ghidra function.
    pub fn update_function_signature(&self, prog: &DWARFProgram, program: &ProgramDB) {
        let Some(id) = self.function else { return };
        let mut dynamic_stack: Vec<Option<(i32, i32)>> = Vec::new();
        // the name each of `self.params` has in the stored signature (a nameless one gets `param_<n>`)
        let mut dynamic_names: Vec<String> = Vec::new();
        // the stack storage of the `this` auto-parameter of a `__thiscall` function, if it has any
        let mut dynamic_this_stack: Option<(i32, i32)> = None;
        // the stack storage of the `__return_storage_ptr__` auto-parameter of a return through a hidden pointer
        let mut dynamic_hidden_stack: Option<(i32, i32)> = None;
        {
            let functions = program.get_function_store();
            let mut functions = functions.write().unwrap_or_else(|p| p.into_inner());
            if self.signature_commit_mode != CommitMode::NoParams {
                // `FunctionVariables.updateFunction`: the function's convention is the one passed, else its own
                let convention = self.calling_convention_name.as_deref().or_else(|| functions.calling_convention_of(id)).map(str::to_string);
                let thiscall = convention.as_deref().is_some_and(|c| c == CALLING_CONVENTION_THISCALL);
                let raw: Vec<(Option<String>, SignatureDataType)> = self
                    .params
                    .iter()
                    .map(|dvar| {
                        // try to allow ghidra to autoname param instead of using our autogenerated version
                        (if dvar.name.is_anon() { None } else { Some(dvar.name.get_name()) }, dvar.data_type.data_type.clone())
                    })
                    .collect();
                let raw_params: Vec<(Option<String>, SignatureDataType)> = raw.clone();
                let parameters = formal_parameters(raw, thiscall);
                dynamic_names = parameters.iter().map(|p| p.name.clone()).collect();
                if let Some(convention) = &self.calling_convention_name {
                    functions.set_calling_convention(id, Some(convention.as_str()));
                }
                let mut signature = StoredSignature {
                    return_type: self.retval.data_type.data_type.clone(),
                    parameters,
                    has_var_args: self.var_arg,
                };
                // does the return go through a hidden pointer (the `__return_storage_ptr__` auto-parameter)?
                use crate::app::decompiler::decomp_interface::HiddenReturn;
                let hidden_kind = crate::app::decompiler::decomp_interface::hidden_return_kinds(program, &[&signature])[0];
                let hidden = hidden_kind != HiddenReturn::None;
                // `updateFunctionSignature`: a return with no storage is committed first with dynamic
                // storage, then the parameters with custom storage and no return ("this logic is faulty
                // and borks the auto _return_storage_ptr_ when present", the Java says): the custom
                // function keeps the forced-indirect return as it was committed, a `void`
                let storage_mode = self.signature_commit_mode == CommitMode::Storage;
                let custom_hidden = storage_mode && hidden && !self.retval.is_zero_byte() && self.retval.is_missing_storage();
                if custom_hidden {
                    // the return piece the model assigned is what the custom function keeps: `void` when the model
                    // says so (`HIDDENRET_SPECIALREG_VOID`: ARM, AArch64), else the pointer to the type in the
                    // return register (`HIDDENRET_PTRPARAM`: PowerPC's `u128 *`); `ReturnParameterDB.getDataType`
                    signature.return_type = match hidden_kind {
                        HiddenReturn::Pointer => SignatureDataType::Pointer {
                            target: Some(Box::new(signature.return_type.clone())),
                            length: crate::program::model::listing::program::Program::get_default_pointer_size(program),
                        },
                        _ => SignatureDataType::BuiltIn("void".to_string()),
                    };
                }
                let AutoStorage { hidden_return: hidden_fact, this: this_fact, formals: facts } =
                    storage_facts_with_this(program, &signature, thiscall, convention.as_deref());
                dynamic_this_stack = this_fact.and_then(|f| f.stack);
                dynamic_hidden_stack = hidden_fact.and_then(|f| f.stack);
                functions.set_signature(id, signature, SourceType::Imported);
                functions.set_indirect_parameters(id, facts.iter().map(|f| f.indirect).collect());
                dynamic_stack = facts.iter().map(|f| f.stack).collect();
                // the facts are per formal parameter: under `__thiscall` the explicit `this` has none (the
                // function has the `this` auto-parameter instead), so line the facts up with `self.params`
                if let Some(i) = removed_this_index(&raw_params, thiscall) {
                    if i <= dynamic_stack.len() {
                        dynamic_stack.insert(i, None);
                        dynamic_names.insert(i, "this".to_string());
                    }
                }
                if !storage_mode {
                    functions.set_hidden_return_pointer(id, hidden);
                }
                // `updateFunction(.., CUSTOM_STORAGE, ..)`: a function committed with the storage
                // DWARF gave its parameters has custom variable storage, and the Call Convention ID
                // analyzers leave it (and its unknown convention) alone
                if self.signature_commit_mode == CommitMode::Storage {
                    if let Some(storage) = self.custom_storage() {
                        functions.set_committed_storage(id, Some(storage));
                    }
                }
            } else {
                // omit setting the signature source to allow other analyzers to provide param info
                functions.set_calling_convention(id, self.calling_convention_name.as_deref());
            }
            functions.set_no_return(id, self.no_return);
        }
        if self.signature_commit_mode == CommitMode::Formal {
            self.place_dynamic_stack_parameters(program, id, [dynamic_hidden_stack, dynamic_this_stack], &dynamic_stack, &dynamic_names);
        } else if self.signature_commit_mode != CommitMode::NoParams {
            self.place_stack_parameters(prog, program, id);
        }
    }

    /// The custom storage of the parameters (`Function.hasCustomVariableStorage`): each parameter
    /// in one register or at one stack offset. `None` when a parameter has other storage (the store
    /// keeps one varnode per parameter).
    fn custom_storage(&self) -> Option<CommittedStorage> {
        let inputs = self
            .params
            .iter()
            .map(|dvar| match dvar.get_varnodes(false).as_slice() {
                [v] if v.get_address().is_register_address() => Some(StorageVarnode {
                    space: "register".to_string(),
                    offset: v.get_offset() as u64,
                    size: v.get_size().max(0) as u32,
                }),
                // a parameter at a frame offset (the stack-passed parameters of 32-bit x86)
                [v] if v.get_address().is_stack_address() => Some(StorageVarnode {
                    space: "stack".to_string(),
                    offset: v.get_offset() as u64,
                    size: v.get_size().max(0) as u32,
                }),
                _ => None,
            })
            .collect::<Option<Vec<_>>>()?;
        Some(CommittedStorage { output: None, inputs, custom: true })
    }

    /// A function committed with dynamic storage (`CommitMode::Formal`) has the storage its calling convention
    /// assigns each parameter (`FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS`): those the model puts on the
    /// stack are stack parameters of its frame, named as the signature names them.
    fn place_dynamic_stack_parameters(
        &self,
        program: &ProgramDB,
        id: FunctionId,
        auto_stack: [Option<(i32, i32)>; 2],
        stack: &[Option<(i32, i32)>],
        names: &[String],
    ) {
        let mut stack_params = Vec::new();
        for (place, name) in auto_stack.into_iter().zip(["__return_storage_ptr__", "this"]) {
            let Some((offset, length)) = place else { continue };
            let mut auto = StackVariable::new(
                StackVariableKind::Parameter,
                offset,
                length,
                FrameDataType::Defined("pointer".to_string()),
                SourceType::Imported,
            );
            auto.set_name(Some(name.to_string()), SourceType::Imported);
            stack_params.push(auto);
        }
        for ((dvar, place), formal_name) in self.params.iter().zip(stack).zip(names) {
            let Some((offset, length)) = *place else { continue };
            let mut variable = StackVariable::new(
                StackVariableKind::Parameter,
                offset,
                length,
                FrameDataType::Defined(dvar.data_type.display_name()),
                SourceType::Imported,
            );
            // a nameless parameter has the name the signature gave it (`param_<n>`, counting the formals)
            variable.set_name(Some(if dvar.name.is_anon() { formal_name.clone() } else { dvar.name.get_name() }), SourceType::Imported);
            stack_params.push(variable);
        }
        if stack_params.is_empty() {
            return;
        }
        let functions = program.get_function_store();
        let mut functions = functions.write().unwrap_or_else(|p| p.into_inner());
        if let Some(frame) = functions.frame_mut(id) {
            frame.replace_parameters(stack_params);
        }
    }

    /// The parameters that are stored on the stack take their place in the function's frame, as
    /// stack parameters (a parameter whose storage was cleared, or is a register, has none).
    fn place_stack_parameters(&self, prog: &DWARFProgram, program: &ProgramDB, id: FunctionId) {
        let mut stack_params = Vec::new();
        for dvar in &self.params {
            if !dvar.is_stack_storage() || self.is_in_local_var_storage_area(prog, dvar.get_stack_offset()) {
                continue;
            }
            let length = dvar.get_stack_length().unwrap_or(dvar.data_type.length).max(1);
            let mut variable = StackVariable::new(
                StackVariableKind::Parameter,
                dvar.get_stack_offset() as i32,
                length,
                FrameDataType::Defined(dvar.data_type.display_name()),
                SourceType::Imported,
            );
            if !dvar.name.is_anon() {
                variable.set_name(Some(dvar.name.get_name()), SourceType::Imported);
            }
            stack_params.push(variable);
        }
        if stack_params.is_empty() {
            return;
        }
        let functions = program.get_function_store();
        let mut functions = functions.write().unwrap_or_else(|p| p.into_inner());
        if let Some(frame) = functions.frame_mut(id) {
            frame.replace_parameters(stack_params);
        }
    }

    /// `commitLocalVariable(DWARFVariable)`: adds the local variable to the Ghidra function's
    /// frame, if it is stored on the stack and does not conflict with a parameter or with a
    /// variable that has a defined type; an existing variable that has only an undefined type is
    /// replaced.
    pub fn commit_local_variable(&self, prog: &DWARFProgram, program: &ProgramDB, dvar: &DWARFVariable) {
        let Some(id) = self.function else { return };
        let Some((offset, length)) = stack_range_of(dvar) else {
            self.commit_storage_local(prog, program, dvar, id);
            return;
        };
        let decl_info = dvar.get_decl_info_string();
        let function_name = crate::app::cmd::function::create_function_cmd::function_name(program, id).unwrap_or_default();
        if self.has_conflict_with_param_storage(dvar) {
            prog.log_warning_at(
                program,
                &self.address,
                &function_name,
                &format!("Local variable {decl_info}[stack[{offset}]] conflicts with parameter, skipped."),
            );
            return;
        }

        let mut name_deduper = NameDeduper::new();
        name_deduper.add_reserved_names(self.get_all_local_variable_names());
        name_deduper.add_used_names(self.get_all_param_names());
        name_deduper.add_used_names(self.get_existing_local_variable_names(program));
        let orig_name = dvar.name.get_name();
        let new_name = name_deduper.get_unique_name(Some(&orig_name));
        let name = new_name.unwrap_or(orig_name);

        let functions = program.get_function_store();
        let mut functions = functions.write().unwrap_or_else(|p| p.into_inner());
        let Some(frame) = functions.frame_mut(id) else { return };
        // an existing variable with an undefined type is replaced; one with a defined type is
        // kept, and the new variable skipped
        let conflicting: Vec<i32> = frame
            .variables()
            .iter()
            .filter(|v| {
                let (existing_offset, existing_length) = (v.offset() as i64, v.length() as i64);
                ranges_intersect((offset, length), (existing_offset, existing_length))
            })
            .map(|v| v.offset())
            .collect();
        for existing_offset in &conflicting {
            let existing = frame.variables().iter().find(|v| v.offset() == *existing_offset);
            if existing.is_some_and(|v| v.is_parameter() || !v.is_undefined()) {
                drop(functions);
                prog.log_warning_at(
                    program,
                    &self.address.add(dvar.lexical_offset).unwrap_or_else(|_| self.address.clone()),
                    &function_name,
                    &format!("Local omitted variable {decl_info}[stack[{offset}]] scope starts here"),
                );
                return;
            }
        }
        for existing_offset in conflicting {
            frame.remove_variable(existing_offset);
        }
        let mut variable = StackVariable::new(
            StackVariableKind::Local,
            offset as i32,
            length as i32,
            FrameDataType::Defined(dvar.data_type.display_name()),
            SourceType::Imported,
        );
        variable.set_name(Some(name), SourceType::Imported);
        if let Err(e) = frame.add_variable(variable) {
            drop(functions);
            prog.log_warning_at(
                program,
                &self.address,
                &function_name,
                &format!("Local omitted variable {decl_info}[stack[{offset}]] scope starts here: {e:?}"),
            );
        }
    }
}

impl DWARFFunction<'_> {
    /// `commitLocalVariable(DWARFVariable)` for a variable that is not stored on the stack alone
    /// (a register): `asLocalVariable` gives it the first-use offset `lexicalOffset`, and
    /// `addLocalVariable` removes the undefined locals with the same first-use offset whose storage it
    /// shares. Storage of more than one varnode is not kept by the store: the variable is omitted, with
    /// the warning Java logs for a variable it cannot add.
    fn commit_storage_local(&self, prog: &DWARFProgram, program: &ProgramDB, dvar: &DWARFVariable, id: FunctionId) {
        let function_name = crate::app::cmd::function::create_function_cmd::function_name(program, id).unwrap_or_default();
        let decl_info = dvar.get_decl_info_string();
        let varnodes = dvar.get_varnodes(prog.is_big_endian());
        let storage_text = varnodes
            .iter()
            .map(|v| format!("{}[{:x}]:{}", v.get_address().space().name(), v.get_offset(), v.get_size()))
            .collect::<Vec<_>>()
            .join(",");
        let omitted = |address: &Address| {
            prog.log_warning_at(
                program,
                address,
                &function_name,
                &format!("Local omitted variable {decl_info}[{storage_text}] scope starts here"),
            );
        };
        let scope_start = self.address.add(dvar.lexical_offset).unwrap_or_else(|_| self.address.clone());
        let [varnode] = varnodes.as_slice() else {
            omitted(&scope_start);
            return;
        };
        if varnode.get_size() <= 0 || varnode.get_address().is_stack_address() || varnode.get_address().is_constant_address() {
            omitted(&scope_start);
            return;
        }
        if self.has_conflict_with_param_storage(dvar) {
            prog.log_warning_at(
                program,
                &self.address,
                &function_name,
                &format!("Local variable {decl_info}[{storage_text}] conflicts with parameter, skipped."),
            );
            return;
        }
        let storage = StorageVarnode {
            space: varnode.get_address().space().name().to_string(),
            offset: varnode.get_offset() as u64,
            size: varnode.get_size() as u32,
        };
        let first_use_offset = dvar.lexical_offset as i32;
        let existing = {
            let functions = program.get_function_store();
            let functions = functions.read().unwrap_or_else(|p| p.into_inner());
            functions.storage_locals(id).to_vec()
        };
        // `hasConflictWithExistingLocalVariableStorage`: a variable with a defined type that has the same
        // first-use offset and shares storage; the function's parameters are variables with first-use offset
        // 0, and those of a function committed with dynamic storage have the storage its convention gave them
        let param_conflict = first_use_offset == 0
            && self.signature_commit_mode == CommitMode::Formal
            && self.dynamic_parameter_storage(program, id).iter().flatten().any(|p| {
                p.space == storage.space
                    && ranges_intersect((p.offset as i64, i64::from(p.size.max(1))), (storage.offset as i64, i64::from(storage.size.max(1))))
            });
        if param_conflict
            || existing.iter().any(|other| {
                other.first_use_offset == first_use_offset
                    && other.intersects(&storage.space, storage.offset, storage.size)
                    && !other.is_undefined()
            })
        {
            omitted(&scope_start);
            return;
        }
        let mut name_deduper = NameDeduper::new();
        name_deduper.add_reserved_names(self.get_all_local_variable_names());
        name_deduper.add_used_names(self.get_all_param_names());
        name_deduper.add_used_names(self.get_existing_local_variable_names(program));
        let orig_name = dvar.name.get_name();
        let name = name_deduper.get_unique_name(Some(&orig_name)).unwrap_or(orig_name);
        let local = StorageLocal {
            name,
            data_type: FrameDataType::Defined(dvar.data_type.display_name()),
            storage,
            first_use_offset,
            source: SourceType::Imported,
        };
        let functions = program.get_function_store();
        let mut functions = functions.write().unwrap_or_else(|p| p.into_inner());
        functions.add_storage_local(id, local);
    }
}

impl DWARFFunction<'_> {
    /// The storage the function's calling convention assigns each formal parameter of its stored
    /// signature (what `Variable.getVariableStorage` gives a dynamic-storage parameter).
    fn dynamic_parameter_storage(&self, program: &ProgramDB, id: FunctionId) -> &[Vec<StorageVarnode>] {
        self.dynamic_param_storage.get_or_init(|| {
            let signature = {
                let functions = program.get_function_store();
                let functions = functions.read().unwrap_or_else(|p| p.into_inner());
                functions.signature(id).cloned()
            };
            signature
                .map(|s| {
                    crate::app::decompiler::decomp_interface::parameter_storage_facts(program, &s)
                        .into_iter()
                        .map(|f| f.varnodes)
                        .collect()
                })
                .unwrap_or_default()
        })
    }
}

/// The varnodes of a variable that are not stack storage.
fn non_stack_varnodes(dvar: &DWARFVariable) -> Vec<crate::program::model::pcode::Varnode> {
    dvar.get_varnodes(false).into_iter().filter(|v| !v.get_address().is_stack_address()).collect()
}

/// `Varnode`s of one address space that share a byte.
fn varnodes_intersect(a: &crate::program::model::pcode::Varnode, b: &crate::program::model::pcode::Varnode) -> bool {
    a.get_address().space().name() == b.get_address().space().name()
        && ranges_intersect((a.get_offset(), a.get_size().max(1) as i64), (b.get_offset(), b.get_size().max(1) as i64))
}

/// The stack range (offset, length) a variable is stored at, if it is a stack variable.
fn stack_range_of(dvar: &DWARFVariable) -> Option<(i64, i64)> {
    dvar.is_stack_storage()
        .then(|| (dvar.get_stack_offset(), dvar.get_stack_length().unwrap_or(dvar.data_type.length) as i64))
}

fn ranges_intersect(a: (i64, i64), b: (i64, i64)) -> bool {
    a.0 < b.0 + b.1 && b.0 < a.0 + a.1
}

impl std::fmt::Display for DWARFFunction<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "DWARFFunction [name={}, address={}, sourceInfo={:?}, retval={}, params={}, function={:?}, signatureCommitMode={}]",
            self.name,
            self.address,
            self.source_info,
            self.retval,
            self.params.len(),
            self.function,
            self.signature_commit_mode
        )
    }
}

/// `CompilerSpec.CALLING_CONVENTION_thiscall`.
const CALLING_CONVENTION_THISCALL: &str = "__thiscall";

/// The index of the explicit `this` parameter a `__thiscall` update removes (the function has the `this`
/// auto-parameter instead), if the parameters have one.
fn removed_this_index(raw: &[(Option<String>, SignatureDataType)], thiscall: bool) -> Option<usize> {
    if !thiscall {
        return None;
    }
    raw.iter().position(|(name, ty)| name.as_deref() == Some("this") && matches!(ty, SignatureDataType::Pointer { .. }))
}

/// The formal parameters a dynamic-storage update stores (`FunctionVariables.updateFunction`,
/// `DYNAMIC_STORAGE_ALL_PARAMS`): under `__thiscall` the explicit `this` parameter (named `this`, a pointer)
/// is removed, as the function has the `this` auto-parameter instead. A parameter with no name (`None`) takes
/// the default name of its place among the formal parameters (`param_1` for the first).
fn formal_parameters(mut raw: Vec<(Option<String>, SignatureDataType)>, thiscall: bool) -> Vec<ParameterValue> {
    if let Some(i) = removed_this_index(&raw, thiscall) {
        raw.remove(i);
    }
    raw.into_iter()
        .enumerate()
        .map(|(i, (name, data_type))| ParameterValue { name: name.unwrap_or_else(|| format!("param_{}", i + 1)), data_type, comment: None })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pointer() -> SignatureDataType {
        SignatureDataType::Pointer { target: None, length: 8 }
    }

    fn int() -> SignatureDataType {
        SignatureDataType::BuiltIn("int".to_string())
    }

    #[test]
    fn the_explicit_this_a_thiscall_update_removes_is_where_the_stack_facts_skip_a_parameter() {
        let raw = vec![(Some("this".to_string()), pointer()), (Some("n".to_string()), int())];
        assert_eq!(removed_this_index(&raw, true), Some(0));
        // only a `__thiscall` update removes it, and only a pointer named `this`
        assert_eq!(removed_this_index(&raw, false), None);
        let not_a_pointer = vec![(Some("this".to_string()), int())];
        assert_eq!(removed_this_index(&not_a_pointer, true), None);
        let no_this = vec![(None, int())];
        assert_eq!(removed_this_index(&no_this, true), None);
    }

    #[test]
    fn a_thiscall_update_drops_the_explicit_this_and_numbers_from_the_first_formal() {
        let raw = vec![(Some("this".to_string()), pointer()), (None, int()), (Some("n".to_string()), int())];
        let names: Vec<_> = formal_parameters(raw, true).into_iter().map(|p| p.name).collect();
        assert_eq!(names, ["param_1", "n"]);
    }

    #[test]
    fn without_thiscall_this_stays_and_numbering_counts_it() {
        let raw = vec![(Some("this".to_string()), pointer()), (None, int())];
        let names: Vec<_> = formal_parameters(raw, false).into_iter().map(|p| p.name).collect();
        assert_eq!(names, ["this", "param_2"]);
    }

    #[test]
    fn a_non_pointer_named_this_is_not_the_explicit_this() {
        assert_eq!(formal_parameters(vec![(Some("this".to_string()), int())], true).len(), 1);
    }

    #[test]
    fn stack_ranges_overlap_when_they_share_a_byte() {
        assert!(ranges_intersect((-12, 4), (-10, 4)));
        assert!(ranges_intersect((-12, 4), (-12, 4)));
        assert!(!ranges_intersect((-12, 4), (-8, 4)));
        assert!(!ranges_intersect((-8, 4), (-12, 4)));
        assert!(ranges_intersect((-16, 8), (-9, 1)));
    }

    #[test]
    fn commit_modes_print_as_their_java_names() {
        assert_eq!(CommitMode::Skip.to_string(), "SKIP");
        assert_eq!(CommitMode::Formal.to_string(), "FORMAL");
        assert_eq!(CommitMode::Storage.to_string(), "STORAGE");
        assert_eq!(CommitMode::NoParams.to_string(), "NO_PARAMS");
    }
}
