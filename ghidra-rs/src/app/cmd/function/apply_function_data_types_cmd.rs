//! Port of `ghidra.app.cmd.function.ApplyFunctionDataTypesCmd`: applies the function definitions of
//! data type archives to the functions of a program, by name.
//!
//! Every function definition of the source categories is collected under its name; a name defined
//! twice with different signatures is marked ambiguous and nothing is applied for it (an analysis
//! bookmark says so where a function is). Each name is then looked up among the program's symbols
//! -- of the analyzed addresses, plus the external functions -- by the identifier after the symbol
//! name's last non-identifier character, then with a leading `_`, and again with a `thunk`
//! prefix. A function found there takes the signature (see
//! [`ApplyFunctionSignatureCmd`]) when the source of the application outranks the most trusted
//! source of its present signature; a symbol with no function gets one first, when its address
//! begins code that no other code flows into.
//!
//! # Rust shape
//!
//! Java walks the `Category` trees of `DataTypeManager`s. Here the definitions are values already
//! read from an archive ([`FunctionDefinitionValue`]): the command is given the list the
//! categories would yield, and applies them in name order (Java's `HashMap` order is unspecified).
//!
//! # Not ported
//!
//! * With no address set Java also visits every non-function, non-label symbol; here only function
//!   and label symbols are considered, as for a set.
//! * An external symbol that is not a function is not turned into one (the external store
//!   creates external functions with their locations).

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use crate::app::cmd::disassemble::DisassembleCommand;
use crate::app::cmd::function::apply_function_signature_cmd::ApplyFunctionSignatureCmd;
use crate::app::cmd::function::create_function_cmd::{function_at, function_containing, function_name, CreateFunctionCmd};
use crate::app::util::pseudo_disassembler::PseudoDisassembler;
use crate::program::database::function::FunctionId;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::block::flow_view::ProgramHandles;
use crate::program::model::data::function_definition_value::{
    FunctionDefinitionValue, NamedTypeDefinition, SignatureDataType,
};
use crate::program::model::data::named_type_store::NamedTypeStore;
use crate::program::model::listing::bookmark_type;
use crate::program::model::mem::Memory;
use crate::program::model::symbol::{Reference, SourceType, Symbol, SymbolIterator, SymbolTable, SymbolType};
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// A symbol a definition may apply to: its address and name.
#[derive(Debug, Clone)]
struct SymbolEntry {
    address: Address,
    name: String,
}

/// `Character.isJavaIdentifierPart` for the characters symbol names hold: letters, digits, `_`
/// and `$` (the other identifier-ignorable and currency characters do not occur in them).
fn is_identifier_part(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '$'
}

/// `getValidName`: the trailing run of identifier characters of a symbol name
/// (`ns::printf` -> `printf`).
fn valid_name(name: &str) -> &str {
    let start = name.char_indices().rev().take_while(|(_, c)| is_identifier_part(*c)).last().map_or(name.len(), |(i, _)| i);
    &name[start..]
}

/// The command. See the module docs.
pub struct ApplyFunctionDataTypesCmd {
    definitions: Vec<FunctionDefinitionValue>,
    addresses: Option<AddressSet>,
    source: SourceType,
    always_replace: bool,
    create_bookmarks_enabled: bool,
    /// The named types of the source archives, by category path and name: a signature that is
    /// applied takes the ones it mentions into the program's data type store
    /// (`DataTypeManager.resolve`).
    named_types: Arc<NamedTypeStore>,
}

impl ApplyFunctionDataTypesCmd {
    /// `ApplyFunctionDataTypesCmd(List<DataTypeManager>, AddressSetView, SourceType, boolean,
    /// boolean)`: `definitions` are the function definitions of the managers' categories,
    /// `addresses` the addresses whose symbols are considered (`None`: all).
    pub fn new(
        definitions: Vec<FunctionDefinitionValue>,
        addresses: Option<AddressSet>,
        source: SourceType,
        always_replace: bool,
        create_bookmarks_enabled: bool,
    ) -> Self {
        ApplyFunctionDataTypesCmd {
            definitions,
            addresses,
            source,
            always_replace,
            create_bookmarks_enabled,
            named_types: Arc::default(),
        }
    }

    /// The named types (typedefs, structures, unions, enums) of the archives `definitions` come
    /// from, by category path and name. A signature that is applied to a function takes the named types it
    /// mentions, and those they mention, into the program's data type store, as resolving the
    /// signature's data types into the program's `DataTypeManager` does.
    pub fn with_named_types(mut self, named_types: NamedTypeStore) -> Self {
        self.named_types = Arc::new(named_types);
        self
    }

    /// `DataTypeManager.resolve` of `sig` into the program: every named type it reaches that the
    /// store does not already define.
    fn resolve_into_program(&self, program: &ProgramDB, sig: &SignatureDataType) {
        match sig {
            SignatureDataType::Pointer { target: Some(target), .. } => self.resolve_into_program(program, target),
            SignatureDataType::Array { element, .. } => self.resolve_into_program(program, element),
            SignatureDataType::Named { category, name, .. } => {
                if program.named_type_definitions().contains(category, name) {
                    return;
                }
                let Some(body) = self.named_types.get(category, name) else { return };
                program.set_named_type_definition(category, name, body.clone());
                match body {
                    NamedTypeDefinition::Typedef { target, .. } => self.resolve_into_program(program, target),
                    NamedTypeDefinition::Structure(c) | NamedTypeDefinition::Union(c) => {
                        for component in &c.components {
                            self.resolve_into_program(program, &component.data_type);
                        }
                    }
                    NamedTypeDefinition::FunctionDefinition(definition) => {
                        self.resolve_into_program(program, &definition.return_type);
                        for parameter in &definition.parameters {
                            self.resolve_into_program(program, &parameter.data_type);
                        }
                    }
                    NamedTypeDefinition::Enum { .. } => {}
                }
            }
            _ => {}
        }
    }

    /// `applyTo`: always true; a cancelled monitor just stops the application.
    pub fn apply(&mut self, program: &ProgramDB, monitor: &dyn TaskMonitor) -> bool {
        monitor.set_message("Applying Function Signatures");
        let symbol_map = self.create_sym_map(program);
        // a cancellation is ignored: what was applied stays
        let _ = self.apply_function_definitions(program, monitor, &symbol_map);
        true
    }

    /// `createSymMap`: the symbols the definitions may apply to, by valid name.
    fn create_sym_map(&self, program: &ProgramDB) -> BTreeMap<String, Vec<SymbolEntry>> {
        let mut map: BTreeMap<String, Vec<SymbolEntry>> = BTreeMap::new();
        {
            let symbols = program.get_symbol_table();
            let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
            let mut iterator = symbols.get_all_symbols(false);
            while let Some(symbol) = iterator.next_symbol() {
                if !matches!(symbol.get_symbol_type(), SymbolType::Function | SymbolType::Label) || symbol.is_dynamic() {
                    continue;
                }
                let address = symbol.get_address();
                if self.addresses.as_ref().is_some_and(|set| !set.contains(&address)) {
                    continue;
                }
                let name = valid_name(symbol.get_name()).to_string();
                map.entry(name).or_default().push(SymbolEntry { address, name: symbol.get_name().to_string() });
            }
        }
        // the external functions: Java's external symbols are always considered
        let functions = program.get_function_store();
        let functions = functions.read().unwrap_or_else(|p| p.into_inner());
        let externals = program.get_external_store();
        let externals = externals.read().unwrap_or_else(|p| p.into_inner());
        let symbols = program.get_symbol_table();
        let symbols = symbols.read().unwrap_or_else(|p| p.into_inner());
        for record in functions.external_functions() {
            if let Some(name) = functions.function_name(record.id(), &symbols, &externals) {
                map.entry(valid_name(&name).to_string())
                    .or_default()
                    .push(SymbolEntry { address: record.entry().clone(), name });
            }
        }
        // `getExternalSymbols`: the external locations that are not functions (yet) too; a
        // signature that is applied to one makes it a function (`CreateFunctionCmd`)
        for location in externals.locations().filter(|l| l.function().is_none()) {
            if let Some(name) = location.label() {
                map.entry(valid_name(name).to_string()).or_default().push(SymbolEntry {
                    address: crate::program::database::external::ExternalStore::external_address(location.ext_addr()),
                    name: name.to_string(),
                });
            }
        }
        map
    }

    /// `applyFunctionDefinitions`: each name once, with its definition or, if the archives define
    /// it differently more than once, none.
    fn apply_function_definitions(
        &self,
        program: &ProgramDB,
        monitor: &dyn TaskMonitor,
        symbol_map: &BTreeMap<String, Vec<SymbolEntry>>,
    ) -> Result<(), CancelledException> {
        let mut by_name: BTreeMap<&str, Option<&FunctionDefinitionValue>> = BTreeMap::new();
        for definition in &self.definitions {
            monitor.check_cancelled()?;
            match by_name.get(definition.name.as_str()) {
                // `isEquivalent(null)` is false: once ambiguous, always
                Some(existing) => {
                    if !existing.is_some_and(|e| definition.is_equivalent(e)) {
                        by_name.insert(&definition.name, None);
                    }
                }
                None => {
                    by_name.insert(&definition.name, Some(definition));
                }
            }
        }

        monitor.initialize(by_name.len() as i64);
        for (name, definition) in by_name {
            monitor.check_cancelled()?;
            self.check_for_symbol(program, monitor, name, definition, symbol_map, None);
            // do any thunks too
            self.check_for_symbol(program, monitor, name, definition, symbol_map, Some("thunk"));
            monitor.increment_progress(1);
        }
        Ok(())
    }

    /// `checkForSymbol`.
    fn check_for_symbol(
        &self,
        program: &ProgramDB,
        monitor: &dyn TaskMonitor,
        function_name: &str,
        definition: Option<&FunctionDefinitionValue>,
        symbol_map: &BTreeMap<String, Vec<SymbolEntry>>,
        prefix: Option<&str>,
    ) {
        let Some(symbols) = Self::lookup_symbol(symbol_map, prefix, function_name) else { return };
        for symbol in symbols {
            self.check_do_apply_function_definition(program, monitor, function_name, definition, symbol);
        }
    }

    /// `lookupSymbol`: by the name, then by the name behind a `_`.
    fn lookup_symbol<'a>(
        symbol_map: &'a BTreeMap<String, Vec<SymbolEntry>>,
        prefix: Option<&str>,
        function_name: &str,
    ) -> Option<&'a Vec<SymbolEntry>> {
        if function_name.is_empty() {
            return None;
        }
        let lookup_name = match prefix {
            Some(prefix) => format!("{prefix}{function_name}"),
            None => function_name.to_string(),
        };
        symbol_map.get(&lookup_name).or_else(|| symbol_map.get(&format!("_{lookup_name}")))
    }

    /// `checkDoApplyFunctionDefinition`.
    fn check_do_apply_function_definition(
        &self,
        program: &ProgramDB,
        monitor: &dyn TaskMonitor,
        function_name: &str,
        definition: Option<&FunctionDefinitionValue>,
        symbol: &SymbolEntry,
    ) {
        monitor.set_message(&format!("Apply Function Signature '{function_name}'"));
        let address = &symbol.address;

        // function: maybe change its signature
        if let Some(function) = function_at(program, address) {
            let equal = definition.is_some_and(|d| self.has_signature(program, function.id(), d));
            // `getMostTrustedParameterSource`: the parameters take the signature's source
            let most_trusted = {
                let functions = program.get_function_store();
                let functions = functions.read().unwrap_or_else(|p| p.into_inner());
                functions.signature_source(function.id())
            };
            if function.is_thunk() || equal {
                return;
            }
            // do not replace a function if one with the same SourceType exists
            if self.always_replace || self.source.is_higher_priority_than(&most_trusted) {
                self.apply_function(program, symbol, definition);
            }
            return;
        }

        // check if already part of a function
        if function_containing(program, address).is_some() {
            return; // overlap, don't apply
        }

        if !Self::is_valid_function_start(program, address) {
            return;
        }

        // no function: maybe apply
        let (has_instruction, is_undefined) = {
            let handles = ProgramHandles::of(program);
            let view = handles.lock();
            let has_instruction = view.instruction_at(address).is_some();
            let is_undefined = view.instruction_containing(address).is_none()
                && view.data_containing(address).is_none()
                && view.memory_contains(address);
            (has_instruction, is_undefined)
        };
        if address.is_external_address() {
            // an external location: create its function (`ExternalLocation.createFunction`),
            // change its signature
            let location = {
                let externals = program.get_external_store();
                let externals = externals.read().unwrap_or_else(|p| p.into_inner());
                externals.location_at(address).ok().flatten().map(|l| l.id())
            };
            if let Some(location) = location {
                if program.create_ext_location_function(location).is_ok() {
                    self.apply_function(program, symbol, definition);
                }
            }
            return;
        }
        if has_instruction {
            // an instruction: create the function, change its signature
            CreateFunctionCmd::for_entry(address.clone()).apply(program, monitor);
            self.apply_function(program, symbol, definition);
            return;
        }

        // symbols in uninitialized blocks are pushed into externals by the importer
        let memory = crate::program::database::mem::MemoryMapDB::as_memory(&program.get_memory());
        if memory.get_block(address).is_some_and(|block| !block.is_initialized()) {
            return;
        }

        if is_undefined {
            // undefined data: check for likely code
            let mut pseudo_disassembler = PseudoDisassembler::new(program);
            if pseudo_disassembler.is_valid_subroutine(address) {
                DisassembleCommand::new(address.clone(), None, true).apply(program, monitor);
                CreateFunctionCmd::for_entry(address.clone()).apply(program, monitor);
                self.apply_function(program, symbol, definition);
            }
        }
    }

    /// `func.getSignature(true).equals(fdef)`: whether the function already has this signature.
    fn has_signature(&self, program: &ProgramDB, id: FunctionId, definition: &FunctionDefinitionValue) -> bool {
        let name = function_name(program, id).unwrap_or_default();
        let functions = program.get_function_store();
        let functions = functions.read().unwrap_or_else(|p| p.into_inner());
        let Some(signature) = functions.signature(id) else { return false };
        let current = FunctionDefinitionValue {
            name,
            category: definition.category.clone(),
            comment: definition.comment.clone(),
            return_type: signature.return_type.clone(),
            parameters: signature.parameters.clone(),
            has_var_args: signature.has_var_args,
            has_no_return: functions.has_no_return(id),
            calling_convention: functions
                .calling_convention_of(id)
                .unwrap_or(crate::program::model::data::function_definition_value::UNKNOWN_CALLING_CONVENTION)
                .to_string(),
        };
        current.is_equivalent(definition)
    }

    /// `isValidFunctionStart`: no instruction falls into the address, and nothing jumps to it
    /// (calls are fine).
    fn is_valid_function_start(program: &ProgramDB, address: &Address) -> bool {
        let handles = ProgramHandles::of(program);
        let view = handles.lock();
        // an instruction above that falls into this one could be a non-returning function, but
        // it can't be told now
        if let Some(before) = Self::instruction_before(&view, address) {
            if before.fall_through.as_ref() == Some(address) {
                return false;
            }
        }
        // check if part of a larger code block: if a function already existed here, a jump to
        // here would be fine, but another analyzer handles that
        for reference in view.references_to(address) {
            let reference_type = reference.reference_type();
            if reference_type.is_call() {
                continue;
            }
            if reference_type.is_jump() {
                return false;
            }
        }
        true
    }

    /// `getInstructionBefore`: the instruction containing the address before `address`, looking
    /// back over delay slots.
    fn instruction_before(
        view: &crate::program::model::block::flow_view::FlowView<'_>,
        address: &Address,
    ) -> Option<crate::program::model::block::flow_view::Instr> {
        let mut address_before = address.previous().ok()?;
        loop {
            let instruction = view.instruction_containing(&address_before)?;
            if !instruction.in_delay_slot {
                return Some(instruction);
            }
            address_before = instruction.min.previous().ok()?;
        }
    }

    /// `applyFunction`: applies the definition, or says it is ambiguous.
    fn apply_function(&self, program: &ProgramDB, symbol: &SymbolEntry, definition: Option<&FunctionDefinitionValue>) {
        match definition {
            None => {
                if self.create_bookmarks_enabled {
                    program.get_bookmark_store().write().unwrap_or_else(|p| p.into_inner()).set_bookmark(
                        &symbol.address,
                        bookmark_type::ANALYSIS,
                        "Multiple Function Signatures",
                        &format!("Found multiple function definitions for: {}", symbol.name),
                    );
                }
            }
            Some(definition) => {
                ApplyFunctionSignatureCmd::new(symbol.address.clone(), definition.clone(), self.source)
                    .with_named_types(self.named_types.clone())
                    .apply(program);
                self.resolve_into_program(program, &definition.return_type);
                for parameter in &definition.parameters {
                    self.resolve_into_program(program, &parameter.data_type);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
