//! Port of the first phase of `ghidra.app.util.pdb.pdbapplicator.DefaultPdbApplicator`
//! (`applyDataTypesAndMainSymbolsAnalysis`): the PDB's data types, then its global, public and module symbols,
//! applied to a program.
//!
//! The types come from [`PdbTypeConverter`]; each symbol is applied as its Java applier does:
//!
//! * a procedure or thunk (`FunctionSymbolApplier`): a one byte function at its address when there is none, the
//!   procedure's type applied as its signature (imported source, `__cdecl` for the near C convention), and a
//!   label made primary when the signature was applied;
//! * a global or local data symbol (`DataSymbolApplier`): data of its type at its address, and its label;
//! * a public symbol (`PublicSymbolApplier`): its label.
//!
//! # Not ported
//!
//! * The function internals phase (`ProcessPdbFunctionInternalsCommand`): blocks, local variables and
//!   parameter names, which the applicator's default options (`applyFunctionVariables` off) do not apply
//!   either, and the line numbers (`applySourceLineNumbers`).
//! * The symbols that only carry information the program has no place for yet: typedef symbols
//!   (`TypedefSymbolApplier`), trampolines, labels inside procedures, frame and register information, COFF
//!   section and group symbols, managed (.NET) symbols, `using` namespaces.
//! * Address remapping (`remapAddressUsingExistingPublicSymbols`, off by default) and the OMAP address
//!   translation; the original section headers give the addresses (`ImageHeaderAddressCalculator`).
//! * The GUID labels of `GuidUtil` and the vftable handling (`ClassTypeUtils`).
//!
//! The classes the types make (`defineClasses`) are created as class namespaces before the symbols are applied, so a
//! member function's label lands in its class and its `__thiscall` signature takes the class's `this` pointer.
//! * The name standardization of demangled local namespaces (`MDMangUtils.standarizeSymbolPathUnderscores`).

use std::sync::Arc;

use crate::app::cmd::function::apply_function_signature_cmd::ApplyFunctionSignatureCmd;
use crate::app::cmd::function::create_function_cmd::{function_at, function_name, CreateFunctionCmd};
use crate::app::cmd::label::set_label_primary_cmd::SetLabelPrimaryCmd;
use crate::app::util::pdb::pdbapplicator::pdb_type_converter::PdbTypeConverter;
use crate::app::util::symbol_path_parser::SymbolPathParser;
use crate::format::dwarf::dwarf_data_type_realizer::DataTypeRealizer;
use crate::format::dwarf::namespace_path::NamespacePath;
use crate::format::pdb2::pdbreader::abstract_pdb::{AbstractPdb, ImageSectionHeader};
use crate::format::pdb2::pdbreader::pdb_symbol_records::{MsSymbol, SymbolRecords, PROCEDURE_NEVER_RETURNS};
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSet};
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::function_definition_value::{
    FunctionDefinitionValue, NamedTypeDefinition, NamedTypeKind, SignatureDataType,
};
use crate::program::model::symbol::{
    DefaultSymbolUtilities, Namespace, SourceType, Symbol, SymbolTable, SymbolType, SymbolUtilities, GLOBAL_NAMESPACE_ID,
};
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// `DefaultPdbApplicator.THUNK_NAME_PREFIX`.
const THUNK_NAME_PREFIX: &str = "[thunk]:";

/// Applies a PDB to a program. See the module docs.
pub struct DefaultPdbApplicator<'a> {
    pdb: &'a AbstractPdb,
    program: &'a ProgramDB,
    converter: PdbTypeConverter<'a>,
    image_base: Address,
    sections: Vec<ImageSectionHeader>,
    realizer: Option<DataTypeRealizer>,
    log: Vec<String>,
}

/// The applicator's counts, for the report.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PdbApplicatorMetrics {
    /// The type records converted.
    pub types_converted: usize,
    /// The functions given a signature.
    pub signatures_applied: usize,
    /// The labels created.
    pub symbols_created: usize,
    /// The data items created.
    pub data_created: usize,
}

impl<'a> DefaultPdbApplicator<'a> {
    /// An applicator of `pdb` (read from the file `pdb_file_name`) to `program`. `None` when the program has no
    /// image base to place the symbols from.
    pub fn new(pdb: &'a AbstractPdb, pdb_file_name: &str, program: &'a ProgramDB) -> Option<Self> {
        use crate::program::model::listing::Program;
        let image_base = Program::get_image_base(program)?;
        let organization = program
            .basic_compiler_spec()
            .map(|spec| crate::program::model::lang::CompilerSpec::get_data_organization(&*spec))
            .unwrap_or_else(|| {
                let mut default = crate::program::model::data::data_organization_impl::DataOrganizationImpl::get_default_organization(None);
                default.set_pointer_size(8);
                Arc::new(default)
            });
        let sections = pdb.debug_info.as_ref().map(|d| d.section_headers.clone()).unwrap_or_default();
        Some(DefaultPdbApplicator {
            pdb,
            program,
            converter: PdbTypeConverter::new(pdb, pdb_file_name, organization),
            image_base,
            sections,
            realizer: None,
            log: Vec::new(),
        })
    }

    /// The messages the application logged.
    pub fn log(&self) -> Vec<String> {
        self.log.iter().chain(self.converter.log()).cloned().collect()
    }

    fn append_log_msg(&mut self, message: String) {
        self.log.push(message);
    }

    /// `applyDataTypesAndMainSymbolsAnalysis`: the types, then the global, public and module symbols.
    ///
    /// # Errors
    /// [`CancelledException`] when the monitor is cancelled.
    pub fn apply_data_types_and_main_symbols(&mut self, monitor: &dyn TaskMonitor) -> Result<PdbApplicatorMetrics, CancelledException> {
        let mut metrics = PdbApplicatorMetrics::default();
        let has_types = self.pdb.types.type_index_max_exclusive != self.pdb.types.type_index_min;
        monitor.set_message("PDB: Applying data types...");
        self.converter.convert_all();
        metrics.types_converted = self.converter.definitions().len();
        for (category, name, definition) in self.converter.definitions() {
            self.program.set_named_type_definition(category, name, definition.clone());
        }
        let organization = self
            .program
            .basic_compiler_spec()
            .map(|spec| crate::program::model::lang::CompilerSpec::get_data_organization(&*spec));
        if let Some(organization) = organization {
            self.realizer = Some(DataTypeRealizer::new((*self.program.named_type_definitions()).clone(), organization));
        }

        self.define_classes(monitor)?;

        // globals before publics when there are types, so the richer type information is applied first
        if has_types {
            self.process_global_symbols(monitor, &mut metrics)?;
            self.process_public_symbols(monitor, &mut metrics)?;
        } else {
            self.process_public_symbols(monitor, &mut metrics)?;
            self.process_global_symbols(monitor, &mut metrics)?;
        }
        self.process_module_symbols(monitor, &mut metrics)?;
        Ok(metrics)
    }

    /// `DefaultPdbApplicator.defineClasses`: the class namespaces the types made, and the namespaces enclosing them,
    /// created in order (an enclosing path first) before the symbols are applied. A namespace that is there and
    /// should be a class becomes one; a class that should be a namespace stays one.
    fn define_classes(&mut self, monitor: &dyn TaskMonitor) -> Result<(), CancelledException> {
        monitor.set_message("PDB: Defining classes...");
        let classes = self.converter.classes().clone();
        for path in classes.keys() {
            monitor.check_cancelled()?;
            let mut namespace_path = NamespacePath::root();
            for length in 1..=path.len() {
                let kind = if classes.get(&path[..length]).copied().unwrap_or(false) { SymbolType::Class } else { SymbolType::Namespace };
                namespace_path = NamespacePath::create(Some(&namespace_path), &path[length - 1], Some(kind));
            }
            let _ = namespace_path.get_namespace(self.program);
        }
        Ok(())
    }

    // ------------------------------------------------------------------------------------------------------------
    // addresses

    /// `PdbAddressManager.getAddress(segment, offset)` for the image header calculator: the section's address plus the
    /// offset. `None` for the external segments (0 and one past the sections) and for a segment out of range.
    fn address(&mut self, segment: u16, offset: u32, name: &str) -> Option<Address> {
        let count = self.sections.len();
        if segment == 0 || usize::from(segment) == count + 1 {
            return None;
        }
        let Some(section) = self.sections.get(usize::from(segment) - 1) else {
            self.append_log_msg(format!("Invalid address encountered for: {name}"));
            return None;
        };
        let rva = i64::from(section.virtual_address) + i64::from(offset);
        self.image_base.add(rva).ok()
    }

    fn in_memory(&self, address: &Address) -> bool {
        self.program.get_memory().read().unwrap_or_else(|p| p.into_inner()).contains(address)
    }

    // ------------------------------------------------------------------------------------------------------------
    // symbol groups

    fn process_global_symbols(&mut self, monitor: &dyn TaskMonitor, metrics: &mut PdbApplicatorMetrics) -> Result<(), CancelledException> {
        let Some(info) = self.pdb.debug_info.as_ref() else { return Ok(()) };
        monitor.set_message("PDB: Applying global symbols...");
        let records = &info.symbol_records;
        for &offset in &info.global_symbol_offsets {
            monitor.check_cancelled()?;
            let Some((_, symbol)) = SymbolRecords::new(records, offset).next() else { break };
            // typedefs are not applied here
            if !matches!(symbol, MsSymbol::UserDefinedType { .. }) {
                self.apply_symbol(&symbol, metrics, monitor);
            }
        }
        Ok(())
    }

    fn process_public_symbols(&mut self, monitor: &dyn TaskMonitor, metrics: &mut PdbApplicatorMetrics) -> Result<(), CancelledException> {
        let Some(info) = self.pdb.debug_info.as_ref() else { return Ok(()) };
        monitor.set_message("PDB: Applying public symbols...");
        let records = &info.symbol_records;
        for &offset in &info.public_symbol_offsets {
            monitor.check_cancelled()?;
            let Some((_, symbol)) = SymbolRecords::new(records, offset).next() else { break };
            self.apply_symbol(&symbol, metrics, monitor);
        }
        Ok(())
    }

    fn process_module_symbols(&mut self, monitor: &dyn TaskMonitor, metrics: &mut PdbApplicatorMetrics) -> Result<(), CancelledException> {
        let Some(info) = self.pdb.debug_info.as_ref() else { return Ok(()) };
        monitor.set_message("PDB: Applying module symbol components...");
        let modules = info.modules.len();
        for module in 1..=modules {
            monitor.check_cancelled()?;
            let (bytes, start) = self.pdb.module_symbol_stream(module);
            for (_, symbol) in SymbolRecords::new(&bytes, start) {
                monitor.check_cancelled()?;
                self.apply_symbol(&symbol, metrics, monitor);
            }
        }
        // `ProcessPdbFunctionInternalsCommand`: the symbols nested in each procedure are applied after every module's
        // top level (`AbstractBlockContextApplier.deferredProcessing`); of those only the data of function-static
        // variables (`DataSymbolApplier` is nestable) change what the listing shows without the function internals
        // options, which are off by default.
        for module in 1..=modules {
            monitor.check_cancelled()?;
            let (bytes, start) = self.pdb.module_symbol_stream(module);
            for (offset, symbol) in SymbolRecords::new(&bytes, start) {
                let MsSymbol::Procedure { end_pointer, .. } = symbol else { continue };
                let Some(head) = bytes.get(offset..offset + 2) else { continue };
                let first = offset + 2 + usize::from(u16::from_le_bytes([head[0], head[1]]));
                let end = end_pointer as usize;
                if end <= first {
                    continue;
                }
                for (nested_offset, nested) in SymbolRecords::new(&bytes, first) {
                    if nested_offset >= end {
                        break;
                    }
                    monitor.check_cancelled()?;
                    if let MsSymbol::Data { segment, offset, name, type_index, .. } = &nested {
                        self.apply_data(*segment, *offset, name, *type_index, metrics);
                    }
                }
            }
        }
        Ok(())
    }

    /// `procSymNew`: the applier of the symbol's kind.
    fn apply_symbol(&mut self, symbol: &MsSymbol, metrics: &mut PdbApplicatorMetrics, monitor: &dyn TaskMonitor) {
        match symbol {
            MsSymbol::Procedure { segment, offset, name, type_index, flags, .. } => {
                self.apply_function(*segment, *offset, name, Some(*type_index), flags & PROCEDURE_NEVER_RETURNS != 0, metrics, monitor)
            }
            MsSymbol::Thunk { segment, offset, name, .. } => {
                self.apply_function(*segment, *offset, name, None, false, metrics, monitor)
            }
            MsSymbol::Data { segment, offset, name, type_index, .. } => self.apply_data(*segment, *offset, name, *type_index, metrics),
            MsSymbol::Public { segment, offset, name, .. } => self.apply_public(*segment, *offset, name, metrics),
            _ => {}
        }
    }

    // ------------------------------------------------------------------------------------------------------------
    // functions

    /// `DefaultPdbApplicator.getExistingOrCreateOneByteFunction`.
    fn existing_or_create_one_byte_function(&mut self, address: &Address, monitor: &dyn TaskMonitor) -> Option<crate::program::database::function::FunctionId> {
        if let Some(existing) = function_at(self.program, address) {
            return Some(existing.id());
        }
        let mut command = CreateFunctionCmd::with_entry(
            None,
            address.clone(),
            Some(AddressSet::from_address(address.clone())),
            SourceType::Default,
            false,
            false,
        );
        if !command.apply(self.program, monitor) {
            self.append_log_msg(format!(
                "Failed to apply function at address {address}; attempting to use possible existing function"
            ));
            return function_at(self.program, address).map(|f| f.id());
        }
        command.get_function()
    }

    /// `FunctionSymbolApplier.apply` (after the nested symbols are stepped over by the iterator).
    #[allow(clippy::too_many_arguments)]
    fn apply_function(
        &mut self,
        segment: u16,
        offset: u32,
        name: &str,
        type_index: Option<u32>,
        never_returns: bool,
        metrics: &mut PdbApplicatorMetrics,
        monitor: &dyn TaskMonitor,
    ) {
        let Some(address) = self.address(segment, offset, name) else { return };
        if !self.in_memory(&address) {
            self.append_log_msg(format!("PDB: Failed to process function at address: {address}"));
            return;
        }
        let Some(id) = self.existing_or_create_one_byte_function(&address, monitor) else { return };
        let succeeded = match type_index {
            Some(type_index) => self.set_function_definition(id, &address, type_index, never_returns, metrics),
            None => false,
        };
        self.create_symbol(&address, name, succeeded, metrics);
    }

    /// `FunctionSymbolApplier.setFunctionDefinition`: true only if a signature was set.
    fn set_function_definition(
        &mut self,
        id: crate::program::database::function::FunctionId,
        address: &Address,
        type_index: u32,
        never_returns: bool,
        metrics: &mut PdbApplicatorMetrics,
    ) -> bool {
        {
            let functions = self.program.get_function_store();
            let functions = functions.read().unwrap_or_else(|p| p.into_inner());
            if functions.signature_source(id).is_higher_or_equal_priority_than(&SourceType::Imported) {
                return false;
            }
        }
        {
            let functions = self.program.get_function_store();
            let mut functions = functions.write().unwrap_or_else(|p| p.into_inner());
            // the thunk detection is overly aggressive: clear its result
            let _ = functions.set_thunked_function(id, None);
            functions.set_no_return(id, never_returns);
        }
        let Some(converted) = self.converter.convert(type_index) else {
            self.append_log_msg(format!("Error: Failed to resolve datatype RecordNumber {type_index} at {address}"));
            return false;
        };
        let SignatureDataType::Named { kind: NamedTypeKind::FunctionDefinition, category, name } = &converted.data_type else {
            return false;
        };
        let Some(NamedTypeDefinition::FunctionDefinition(definition)) = self
            .converter
            .definitions()
            .iter()
            .find(|(c, n, _)| c == category && n == name)
            .map(|(_, _, d)| d.clone())
        else {
            return false;
        };
        // the copy keeps the function's own name, so no name is applied with the imported source
        let mut definition: FunctionDefinitionValue = definition;
        if let Some(current) = function_name(self.program, id) {
            definition.name = current;
        }
        let mut command = ApplyFunctionSignatureCmd::new(address.clone(), definition.clone(), SourceType::Imported)
            .with_named_types(self.program.named_type_definitions());
        if !command.apply(self.program) {
            let reason = command.status_msg().unwrap_or("").to_string();
            self.append_log_msg(format!(
                "PDB Warning: Failed to apply signature to function at address {address} due to {reason}; dataType: {}",
                definition.name
            ));
            return false;
        }
        self.assign_dynamic_storage(id);
        metrics.signatures_applied += 1;
        true
    }

    /// What `Function.updateFunction(.., DYNAMIC_STORAGE_FORMAL_PARAMS, ..)` leaves behind that the stored signature
    /// does not hold: the parameters the calling convention's model passes by pointer, the hidden return pointer
    /// (`__return_storage_ptr__`) of a return in memory, and the stack parameters the model assigns (the fifth and
    /// later parameters of the Windows x64 convention, every one on 32-bit x86), named as the signature names them.
    fn assign_dynamic_storage(&self, id: crate::program::database::function::FunctionId) {
        use crate::app::decompiler::decomp_interface::{hidden_return_kinds, storage_facts_with_this, HiddenReturn};
        use crate::program::database::function::function_frame::{FrameDataType, StackVariable, StackVariableKind};
        let functions = self.program.get_function_store();
        let (signature, convention, custom) = {
            let functions = functions.read().unwrap_or_else(|p| p.into_inner());
            let Some(mut signature) = functions.signature(id).cloned() else { return };
            // a nameless formal parameter is `param_<n>` counting the formals only (`ParameterDB.getName`)
            for (at, parameter) in signature.parameters.iter_mut().enumerate() {
                if parameter.name.is_empty() {
                    parameter.name = format!("param_{}", at + 1);
                }
            }
            (signature, functions.calling_convention_of(id).map(str::to_string), functions.committed_storage(id).is_some())
        };
        if custom {
            return;
        }
        let thiscall = convention.as_deref() == Some("__thiscall");
        let storage = storage_facts_with_this(self.program, &signature, thiscall, convention.as_deref());
        let hidden = hidden_return_kinds(self.program, &[&signature])[0] != HiddenReturn::None;
        let mut stack_parameters = Vec::new();
        let mut push = |place: Option<(i32, i32)>, name: &str, type_name: String| {
            let Some((offset, length)) = place else { return };
            let mut variable =
                StackVariable::new(StackVariableKind::Parameter, offset, length, FrameDataType::Defined(type_name), SourceType::Imported);
            variable.set_name(Some(name.to_string()), SourceType::Imported);
            stack_parameters.push(variable);
        };
        let this_first = storage.hidden_return.as_ref().is_some_and(|f| f.follows_this);
        if this_first {
            push(storage.this.as_ref().and_then(|f| f.stack), "this", "pointer".to_string());
            push(storage.hidden_return.as_ref().and_then(|f| f.stack), "__return_storage_ptr__", "pointer".to_string());
        } else {
            push(storage.hidden_return.as_ref().and_then(|f| f.stack), "__return_storage_ptr__", "pointer".to_string());
            push(storage.this.as_ref().and_then(|f| f.stack), "this", "pointer".to_string());
        }
        for (parameter, fact) in signature.parameters.iter().zip(&storage.formals) {
            push(fact.stack, &parameter.name, parameter.data_type.display_name());
        }
        let mut functions = functions.write().unwrap_or_else(|p| p.into_inner());
        if functions.signature(id).is_some_and(|stored| stored.parameters.iter().any(|p| p.name.is_empty())) {
            functions.set_signature(id, signature.clone(), SourceType::Imported);
        }
        functions.set_indirect_parameters(id, storage.formals.iter().map(|f| f.indirect).collect());
        functions.set_hidden_return_pointer(id, hidden);
        functions.set_this_before_hidden_return(id, storage.hidden_return.as_ref().is_some_and(|f| f.follows_this));
        if let Some(frame) = functions.frame_mut(id) {
            let has_imported = frame.variables().iter().any(|v| v.is_parameter() && v.source() == SourceType::Imported);
            if !stack_parameters.is_empty() || has_imported {
                frame.replace_parameters(stack_parameters);
            }
        }
    }

    // ------------------------------------------------------------------------------------------------------------
    // labels

    /// `getCleanSymbolPath`: the thunk prefix removed, the names' invalid characters replaced.
    fn clean_symbol_path(name: &str) -> Vec<String> {
        let name = name.strip_prefix(THUNK_NAME_PREFIX).unwrap_or(name);
        let mut parts = SymbolPathParser::parse(name);
        if parts.is_empty() {
            parts.push(name.to_string());
        }
        parts.into_iter().map(|p| DefaultSymbolUtilities.replace_invalid_chars(Some(&p), true).unwrap_or_default()).collect()
    }

    fn is_mangled(name: &str) -> bool {
        name.starts_with('?')
    }

    /// `createSymbol(Address, String, boolean)` and `createSymbolInternal`: the label at the address, made primary
    /// by the rules of the applicator (a new signature, or an existing default function symbol, make it primary).
    fn create_symbol(&mut self, address: &Address, name: &str, is_new_function_signature: bool, metrics: &mut PdbApplicatorMetrics) {
        let path = Self::clean_symbol_path(name);
        let Some((symbol_name, parents)) = path.split_last() else { return };
        let existing: Option<Arc<dyn Symbol>> = self
            .program
            .get_symbol_table()
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get_primary_symbol(address)
            .ok()
            .flatten();
        let make_primary = match existing {
            None => true,
            Some(_) if is_new_function_signature => true,
            Some(ref existing) => self.new_symbol_primary(address, existing.as_ref(), parents.is_empty(), symbol_name),
        };
        self.do_create_symbol(address, symbol_name, parents, make_primary, metrics);
    }

    /// The remaining rules of `createSymbolInternal`.
    fn new_symbol_primary(&self, address: &Address, existing: &dyn Symbol, new_is_global: bool, new_name: &str) -> bool {
        if existing.get_symbol_type() == SymbolType::Function && existing.get_source() == SourceType::Default {
            return true;
        }
        let function_signature_imported = {
            let functions = self.program.get_function_store();
            let functions = functions.read().unwrap_or_else(|p| p.into_inner());
            functions
                .function_at(address)
                .is_some_and(|f| functions.signature_source(f.id()).is_higher_or_equal_priority_than(&SourceType::Imported))
        };
        if function_signature_imported {
            return false;
        }
        if existing.get_parent_id() != GLOBAL_NAMESPACE_ID && !(new_name.starts_with("??_7") || new_name.starts_with("??_8")) {
            return false;
        }
        let existing_is_mangled = Self::is_mangled(existing.get_name());
        if existing_is_mangled {
            return false;
        }
        if !new_is_global {
            return true;
        }
        Self::is_mangled(new_name) && !existing_is_mangled
    }

    /// `doCreateSymbol`.
    fn do_create_symbol(&mut self, address: &Address, name: &str, parents: &[String], make_primary: bool, metrics: &mut PdbApplicatorMetrics) {
        let mut path = NamespacePath::root();
        for parent in parents {
            path = NamespacePath::create(Some(&path), parent, Some(SymbolType::Namespace));
        }
        let namespace: Arc<dyn Namespace> = path.get_namespace(self.program);
        let created = self
            .program
            .get_symbol_table()
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .create_label_in_namespace(address, name, Arc::clone(&namespace), SourceType::Imported);
        match created {
            Ok(symbol) => {
                metrics.symbols_created += 1;
                if make_primary && !symbol.is_primary() {
                    SetLabelPrimaryCmd::new(address.clone(), symbol.get_name().to_string(), Some(namespace)).apply(self.program);
                }
            }
            Err(error) => {
                self.append_log_msg(format!("PDB Warning: Unable to create symbol at {address} due to exception: {error}; symbolPathName: {name}"));
            }
        }
    }

    /// `PublicSymbolApplier.apply`.
    fn apply_public(&mut self, segment: u16, offset: u32, name: &str, metrics: &mut PdbApplicatorMetrics) {
        let Some(address) = self.address(segment, offset, name) else { return };
        if !self.in_memory(&address) {
            return;
        }
        self.create_symbol(&address, name, false, metrics);
    }

    // ------------------------------------------------------------------------------------------------------------
    // data

    /// `DataSymbolApplier.apply`.
    fn apply_data(&mut self, segment: u16, offset: u32, name: &str, type_index: u32, metrics: &mut PdbApplicatorMetrics) {
        let Some(address) = self.address(segment, offset, name) else { return };
        if !self.in_memory(&address) {
            return;
        }
        if !name.contains("`vftable'") {
            self.create_data_of_type(&address, type_index, metrics);
        }
        self.create_symbol(&address, name, false, metrics);
    }

    /// `DataSymbolApplier.createData(Address)`.
    fn create_data_of_type(&mut self, address: &Address, type_index: u32, metrics: &mut PdbApplicatorMetrics) {
        if type_index == 0 {
            return;
        }
        let Some(converted) = self.converter.convert(type_index) else { return };
        // squash some noise: the image header is the only data there
        if *address == self.image_base {
            let is_dos_header = matches!(&converted.data_type, SignatureDataType::Named { name, .. } if name == "_IMAGE_DOS_HEADER");
            if !is_dos_header {
                return;
            }
        }
        if matches!(converted.data_type, SignatureDataType::Named { kind: NamedTypeKind::FunctionDefinition, .. }) {
            return;
        }
        let Some(realizer) = self.realizer.as_ref() else { return };
        let Some(data_type) = realizer.realize(&converted.data_type) else {
            self.append_log_msg(format!("Error: Failed to apply datatype {} at {address}", converted.data_type.display_name()));
            return;
        };
        self.create_data(address, data_type, metrics);
    }

    /// `DataSymbolApplier.createData(Address, DataType, int)`.
    fn create_data(&mut self, address: &Address, data_type: Arc<dyn DataType>, metrics: &mut PdbApplicatorMetrics) {
        let length = data_type.get_length();
        let conflict = {
            let listing = self.program.get_listing_store();
            let listing = listing.read().unwrap_or_else(|p| p.into_inner());
            listing.instruction_containing(address).is_some()
        };
        let existing = self.program.defined_data_containing(address);
        if conflict || existing.as_ref().is_some_and(|d| d.address() != address) {
            self.append_log_msg(format!(
                "Warning: Did not create data type \"{}\" at address {address} due to conflict",
                data_type.get_name()
            ));
            return;
        }
        if length <= 0 {
            self.append_log_msg(format!("Unknown dataTypeLength specified at address {address} for {}", data_type.get_name()));
            return;
        }
        if let Some(existing) = existing {
            let existing_type = Arc::clone(existing.data_type());
            if Self::is_equivalent(existing_type.as_ref(), data_type.as_ref()) {
                return;
            }
            if !Self::is_data_replaceable(existing_type.as_ref()) {
                self.append_log_msg(format!(
                    "Warning: Did not create data type \"{}\" at address {address}.  Preferring existing datatype \"{}\"",
                    data_type.get_display_name(),
                    existing_type.get_display_name()
                ));
                return;
            }
        }
        match self.program.create_data_clearing_conflicts_with_length(address, data_type.clone(), -1) {
            Ok(_) => metrics.data_created += 1,
            Err(error) => self.append_log_msg(format!(
                "Unable to create {} at 0x{address}: {error}",
                data_type.get_display_name()
            )),
        }
    }

    /// `isEquivalent2` and `DataType.isEquivalent`: an array or a pointer over equivalent elements.
    fn is_equivalent(existing: &dyn DataType, new: &dyn DataType) -> bool {
        if let (Some(a), Some(b)) = (existing.as_array(), new.as_array()) {
            let (a, b) = (a.get_data_type(), b.get_data_type());
            return Self::is_equivalent(a.as_ref(), b.as_ref());
        }
        if let (Some(p), Some(b)) = (existing.as_pointer(), new.as_array()) {
            return match (p.get_data_type(), b.get_data_type()) {
                (Some(a), b) => Self::is_equivalent(a.as_ref(), b.as_ref()),
                (None, _) => false,
            };
        }
        existing.is_equivalent(new)
    }

    /// `isDataReplaceable`: a pointer or array of nothing in particular, or undefined data.
    fn is_data_replaceable(existing: &dyn DataType) -> bool {
        if let Some(pointer) = existing.as_pointer() {
            if pointer.get_data_type().is_none_or(|t| t.get_name() == "undefined") {
                return true;
            }
        } else if let Some(array) = existing.as_array() {
            if array.get_data_type().get_name() == "undefined" {
                return true;
            }
        }
        let name = existing.get_name();
        name.strip_prefix("undefined").is_some_and(|n| n.chars().all(|c| c.is_ascii_digit()))
    }
}
