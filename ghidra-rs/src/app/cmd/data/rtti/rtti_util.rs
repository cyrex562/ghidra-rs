//! Port of `ghidra.app.cmd.data.rtti.RttiUtil`: the helpers the RTTI models and commands share --
//! naming the RTTI structures with the class they describe, counting the entries of a vftable,
//! and finding (or making) the `type_info` vftable the type descriptors point at.

use std::sync::{Arc, Mutex, RwLock, Weak};

use crate::app::cmd::data::type_descriptor_model::TypeDescriptorModel;
use crate::app::util::datatype::microsoft::ms_data_type_utils;
use crate::app::util::pseudo_disassembler::PseudoDisassembler;
use crate::demangler::demangled::Demangled;
use crate::demangler::microsoft::microsoft_demangler::MicrosoftDemangler;
use crate::demangler::microsoft::microsoft_demangler_options::MicrosoftDemanglerOptions;
use crate::demangler::microsoft::microsoft_mangled_context::MicrosoftMangledContext;
use crate::program::database::mem::MemoryMapDB;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSetView};
use crate::program::model::listing::Program;
use crate::program::model::mem::MemoryBlock;
use crate::program::model::symbol::symbol_utilities::{DefaultSymbolUtilities, SymbolUtilities};
use crate::program::model::symbol::{Namespace, Reference, SourceType, Symbol, SymbolTable, SymbolType};
use crate::program::util::program_memory_util;
use crate::util::exception::CancelledException;
use crate::util::function::TerminatingConsumer;
use crate::util::msg::Msg;
use crate::util::task::TaskMonitor;

const TYPE_INFO_NAMESPACE: &str = "type_info";
const MIN_MATCHING_VFTABLE_PTRS: i32 = 5;
/// `RttiUtil.CONST_PREFIX`.
pub const CONST_PREFIX: &str = "const ";
/// `RttiUtil.TYPE_INFO_LABEL`.
pub const TYPE_INFO_LABEL: &str = "class_type_info_RTTI_Type_Descriptor";
/// `RttiUtil.TYPE_INFO_STRING`.
pub const TYPE_INFO_STRING: &str = ".?AVtype_info@@";
const CLASS_PREFIX_CHARS: &str = ".?A";

type VftableCache = Mutex<Vec<(Weak<RwLock<MemoryMapDB>>, Option<Address>)>>;

/// `RttiUtil.vftableMap`, a `WeakHashMap<Program, Address>`: keyed by the program's memory (a
/// handle on a program shares it with every other handle on that program), held weakly so a
/// program that is gone takes its entry with it.
fn vftable_cache() -> &'static VftableCache {
    static CACHE: std::sync::OnceLock<VftableCache> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(Vec::new()))
}

/// The symbol with `name` at `address` in the namespace `namespace_id`
/// (`SymbolTable.getSymbol(String, Address, Namespace)`).
fn symbol_named_at(program: &ProgramDB, name: &str, address: &Address, namespace_id: i64) -> Option<Arc<dyn Symbol>> {
    let table = program.get_symbol_table();
    let table = table.read().unwrap_or_else(|p| p.into_inner());
    table.get_symbols(address).ok()?.into_iter().find(|s| s.get_name() == name && s.get_parent_id() == namespace_id)
}

/// `RttiUtil.createSymbolFromDemangledType`: labels `rtti_address` with `rtti_suffix` in the class
/// namespace of `type_descriptor_model`, tidying up a demangled or PDB symbol already there.
/// Returns whether a plate comment is still wanted: `false` when the symbol was already there.
pub fn create_symbol_from_demangled_type(
    program: &ProgramDB,
    rtti_address: &Address,
    type_descriptor_model: &mut TypeDescriptorModel,
    rtti_suffix: &str,
) -> bool {
    let rtti_suffix = DefaultSymbolUtilities.replace_invalid_chars(Some(rtti_suffix), true).unwrap_or_default();
    let Some(class_namespace) = type_descriptor_model.get_descriptor_as_namespace().or_else(|| Program::get_global_namespace(program))
    else {
        return false;
    };
    let namespace_id = class_namespace.get_id();
    if symbol_named_at(program, &rtti_suffix, rtti_address, namespace_id).is_some() {
        return false;
    }
    let demangler = MicrosoftDemangler::new();
    let program_arc: Arc<dyn Program> = Arc::new(program.shared_handle());
    let mut matching_demangled_name: Option<String> = None;
    let symbols = {
        let table = program.get_symbol_table();
        let table = table.read().unwrap_or_else(|p| p.into_inner());
        table.get_symbols(rtti_address).unwrap_or_default()
    };
    for symbol in symbols {
        let name = symbol.get_name().to_string();
        let context = MicrosoftMangledContext::new(
            Some(Arc::clone(&program_arc)),
            MicrosoftDemanglerOptions::new(),
            name.clone(),
            Some(symbol.get_address()),
        );
        match demangler.demangle_microsoft(&context) {
            Ok(Some(object)) => {
                let demangled_name = object.get_name();
                if demangled_name.contains(&rtti_suffix) {
                    matching_demangled_name = Some(demangled_name);
                    continue;
                }
            }
            Ok(None) => {}
            Err(_) => continue,
        }
        if name.contains(&rtti_suffix) {
            if symbol.get_parent_id() != namespace_id {
                Msg::warn("RttiUtil", &format!("Removed incorrect pdb symbol: {name}"));
                program.get_symbol_table().write().unwrap_or_else(|p| p.into_inner()).delete_symbol(symbol.get_id());
                continue;
            }
            if replace_symbol_with_no_ticks(program, symbol.get_id(), &name, symbol.get_source()) {
                return true;
            }
        }
    }
    if let Some(name) = matching_demangled_name {
        if name.contains(&rtti_suffix) {
            let created = {
                let table = program.get_symbol_table();
                let mut table = table.write().unwrap_or_else(|p| p.into_inner());
                table.create_label_in_namespace(rtti_address, &name, Arc::clone(&class_namespace), SourceType::Imported)
            };
            if let Ok(symbol) = created {
                let _ = program.get_symbol_table().write().unwrap_or_else(|p| p.into_inner()).set_primary_symbol(symbol.get_id());
                if replace_symbol_with_no_ticks(program, symbol.get_id(), &name, symbol.get_source()) {
                    return true;
                }
            }
        }
    }
    let table = program.get_symbol_table();
    let mut table = table.write().unwrap_or_else(|p| p.into_inner());
    match table.create_label_in_namespace(rtti_address, &rtti_suffix, class_namespace, SourceType::Imported) {
        Ok(symbol) => {
            let _ = table.set_primary_symbol(symbol.get_id());
            true
        }
        Err(e) => {
            Msg::error("RttiUtil", &format!("Unable to create label for {rtti_suffix} at {rtti_address}. {e}"));
            false
        }
    }
}

/// `RttiUtil.replaceSymbolWithNoTicks`: a name that starts with a back tick loses its ticks.
fn replace_symbol_with_no_ticks(program: &ProgramDB, symbol_id: i64, name: &str, source: SourceType) -> bool {
    if !name.starts_with('`') {
        return false;
    }
    let name = name.replace('\'', "").replace('`', "");
    let table = program.get_symbol_table();
    let mut table = table.write().unwrap_or_else(|p| p.into_inner());
    if table.set_symbol_name(symbol_id, &name, source).is_err() {
        return false;
    }
    let _ = table.set_primary_symbol(symbol_id);
    true
}

/// `RttiUtil.promoteToClassNamespace`: `namespace` as a class namespace, converting it if it is a
/// plain namespace.
pub fn promote_to_class_namespace(program: &ProgramDB, namespace: Arc<dyn Namespace>) -> Arc<dyn Namespace> {
    if namespace.get_symbol().get_symbol_type() == SymbolType::Class {
        return namespace;
    }
    let id = namespace.get_id();
    let converted = program.get_symbol_table().write().unwrap_or_else(|p| p.into_inner()).convert_namespace_to_class(id);
    match converted {
        Ok(true) => {
            let table = program.get_symbol_table();
            let table = table.read().unwrap_or_else(|p| p.into_inner());
            table.get_namespace_by_id(id).ok().flatten().unwrap_or(namespace)
        }
        _ => {
            Msg::error("RttiUtil", &format!("Unable to convert namespace to class for namespace {}.", namespace.get_name()));
            namespace
        }
    }
}

/// `RttiUtil.getVfTableCount`: the number of function pointers in the vftable at
/// `vf_table_base_address`.
pub fn get_vf_table_count(program: &ProgramDB, vf_table_base_address: &Address) -> i32 {
    let Some(memory) = Program::get_memory(program) else { return 0 };
    let text_block = memory.get_block_by_name(".text");
    let nep_block = memory.get_block_by_name(".nep");
    let initialized = memory.get_loaded_and_initialized_address_set();
    let mut pseudo_disassembler = PseudoDisassembler::new(program);
    let default_pointer_size = i64::from(Program::get_default_pointer_size(program));
    let mut table_size = 0;
    let mut current = vf_table_base_address.clone();
    loop {
        let Some(referenced) = ms_data_type_utils::get_absolute_address(program, &current) else { break };
        if referenced.offset() == 0 {
            break; // Encountered 0 entry.
        }
        if !initialized.contains(&referenced) {
            break; // Not pointing to initialized memory.
        }
        if text_block.is_some() || nep_block.is_some() {
            let referenced_block = memory.get_block(&referenced);
            let in_block = |wanted: &Option<Arc<dyn MemoryBlock>>| match (wanted, &referenced_block) {
                (Some(wanted), Some(block)) => wanted.get_start() == block.get_start(),
                _ => false,
            };
            if !(in_block(&text_block) || in_block(&nep_block)) {
                break; // Not pointing to good section.
            }
        }
        if table_size > 0 && reference_indicates_end_of_table(program, &current) {
            break;
        }
        let has_function = program.get_function_store().read().unwrap_or_else(|p| p.into_inner()).function_at(&referenced).is_some();
        if !has_function && !pseudo_disassembler.is_valid_subroutine_full(&referenced, true, false) {
            break; // Not pointing to possible function.
        }
        table_size += 1; // Count this entry in the table.
        let Ok(next) = current.add(default_pointer_size) else { break };
        current = next;
    }
    table_size
}

/// `RttiUtil.referenceIndicatesEndOfTable`.
fn reference_indicates_end_of_table(program: &ProgramDB, address: &Address) -> bool {
    let references = program.get_reference_store();
    let references = references.read().unwrap_or_else(|p| p.into_inner());
    if !references.has_references_to(address) {
        return false;
    }
    references.references_to(address).iter().any(|reference| {
        reference.source() != SourceType::Analysis
            || (reference.reference_type().is_data() && !reference.reference_type().is_read())
    })
}

/// `RttiUtil.getDescriptorTypeNamespace`: the demangled namespace of the type descriptor, or the
/// mangled name when it cannot be demangled.
pub fn get_descriptor_type_namespace(rtti0_model: &mut TypeDescriptorModel) -> String {
    match rtti0_model.get_descriptor_type_namespace() {
        Some(namespace) => namespace,
        None => {
            Msg::warn(
                "RttiUtil",
                &format!("{}: Could not demangle TypeDescriptor namespace so using the mangled string as the namespace.", rtti0_model.address_string()),
            );
            rtti0_model.get_original_typename().unwrap_or_default().to_string()
        }
    }
}

/// `RttiUtil.getOriginalDescriptorTypeNamespace`.
pub fn get_original_descriptor_type_namespace(rtti0_model: &mut TypeDescriptorModel) -> String {
    match rtti0_model.get_original_descriptor_type_namespace() {
        Some(namespace) => namespace,
        None => {
            Msg::warn(
                "RttiUtil",
                &format!("{}: Could not demangle TypeDescriptor namespace so using the mangled string as the namespace.", rtti0_model.address_string()),
            );
            rtti0_model.get_original_typename().unwrap_or_default().to_string()
        }
    }
}

/// `RttiUtil.CommonRTTIMatchCounter`: counts how many `.?A` strings have the same pointer two
/// pointer-sizes before them, which is the `type_info` vftable.
struct CommonRttiMatchCounter<'a> {
    program: &'a ProgramDB,
    default_pointer_size: i64,
    state: Mutex<CounterState>,
}

#[derive(Default)]
struct CounterState {
    matching_addr_count: i32,
    termination_request: bool,
    common_vftable_address: Option<Address>,
}

impl TerminatingConsumer<Address> for CommonRttiMatchCounter<'_> {
    fn accept(&self, found_address: Address) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let pointer_to_type_info_vftable = found_address.subtract_wrap(2 * self.default_pointer_size);
        let Some(possible) = ms_data_type_utils::get_absolute_address(self.program, &pointer_to_type_info_vftable) else {
            return; // valid address not found
        };
        if possible.offset() == 0 {
            return; // don't want zero_address to count
        }
        if state.common_vftable_address.as_ref() != Some(&possible) {
            if state.matching_addr_count > 2 {
                return; // already have more than one match, assume this one was outlier, ignore
            }
            state.matching_addr_count = 0;
        }
        state.common_vftable_address = Some(possible);
        state.matching_addr_count += 1;
        if state.matching_addr_count > MIN_MATCHING_VFTABLE_PTRS {
            state.termination_request = true;
        }
    }

    fn termination_requested(&self) -> bool {
        self.state.lock().unwrap_or_else(|p| p.into_inner()).termination_request
    }
}

/// `RttiUtil.findTypeInfoVftableAddress`: the address of the `type_info` vftable, from its label or
/// else from the pointer most `.?A` type names have in front of them. Remembered per program.
///
/// # Errors
/// [`CancelledException`] when the monitor is cancelled.
pub fn find_type_info_vftable_address(program: &ProgramDB, monitor: &dyn TaskMonitor) -> Result<Option<Address>, CancelledException> {
    let key = program.get_memory();
    {
        let mut cache = vftable_cache().lock().unwrap_or_else(|p| p.into_inner());
        cache.retain(|(weak, _)| weak.strong_count() > 0);
        if let Some((_, address)) = cache.iter().find(|(weak, _)| weak.upgrade().is_some_and(|m| Arc::ptr_eq(&m, &key))) {
            return Ok(address.clone());
        }
    }
    let mut info_vftable_address = find_type_info_vftable_label(program);
    if info_vftable_address.is_none() {
        let Some(memory) = Program::get_memory(program) else { return Ok(None) };
        let set = memory.get_loaded_and_initialized_address_set();
        let data_blocks = program_memory_util::get_memory_blocks_starting_with_name(program, set.as_ref(), ".data", monitor)?;
        let counter = CommonRttiMatchCounter {
            program,
            default_pointer_size: i64::from(Program::get_default_pointer_size(program)),
            state: Mutex::new(CounterState::default()),
        };
        program_memory_util::locate_string(CLASS_PREFIX_CHARS, &counter, &data_blocks, set.as_ref(), monitor)?;
        info_vftable_address = counter.state.lock().unwrap_or_else(|p| p.into_inner()).common_vftable_address.clone();
    }
    vftable_cache().lock().unwrap_or_else(|p| p.into_inner()).push((Arc::downgrade(&key), info_vftable_address.clone()));
    Ok(info_vftable_address)
}

/// The `type_info` namespace in the global namespace, if there is one.
fn type_info_namespace(program: &ProgramDB) -> Option<Arc<dyn Namespace>> {
    let global = Program::get_global_namespace(program)?;
    let table = program.get_symbol_table();
    let table = table.read().unwrap_or_else(|p| p.into_inner());
    table
        .get_symbols_by_name(TYPE_INFO_NAMESPACE)
        .ok()?
        .into_iter()
        .filter(|s| s.get_parent_id() == global.get_id() && matches!(s.get_symbol_type(), SymbolType::Namespace | SymbolType::Class))
        .find_map(|s| s.as_namespace())
}

/// `RttiUtil.findTypeInfoVftableLabel`: the address of `type_info::vftable` (or `type_info` itself).
/// As in Java (`SymbolTable.getLocalVariableSymbol`), only a local variable symbol of that name
/// counts, so a label does not.
fn find_type_info_vftable_label(program: &ProgramDB) -> Option<Address> {
    let namespace = type_info_namespace(program)?;
    let table = program.get_symbol_table();
    let table = table.read().unwrap_or_else(|p| p.into_inner());
    for name in ["vftable", "`vftable'", "type_info"] {
        let symbol = table
            .get_symbols_by_name(name)
            .ok()?
            .into_iter()
            .find(|s| s.get_parent_id() == namespace.get_id() && s.get_symbol_type() == SymbolType::LocalVar);
        if let Some(symbol) = symbol {
            return Some(symbol.get_address());
        }
    }
    None
}

/// `RttiUtil.createTypeInfoVftableSymbol`: labels `address` `type_info::vftable`, creating the
/// `type_info` class if needed.
pub fn create_type_info_vftable_symbol(program: &ProgramDB, address: &Address) {
    let namespace = match type_info_namespace(program) {
        Some(namespace) => namespace,
        None => {
            let Some(global) = Program::get_global_namespace(program) else { return };
            let created = {
                let table = program.get_symbol_table();
                let mut table = table.write().unwrap_or_else(|p| p.into_inner());
                table.get_or_create_name_space(global, TYPE_INFO_NAMESPACE, SourceType::Imported)
            };
            match created {
                Ok(namespace) => promote_to_class_namespace(program, namespace),
                Err(e) => {
                    Msg::error(
                        "RttiUtil",
                        &format!("Unable to create type_info class namespace at {} {}. {}", program.get_name(), address, e),
                    );
                    return;
                }
            }
        }
    };
    let namespace_id = namespace.get_id();
    if symbol_named_at(program, TYPE_INFO_NAMESPACE, address, namespace_id).is_some()
        || symbol_named_at(program, "`vftable'", address, namespace_id).is_some()
    {
        return;
    }
    let table = program.get_symbol_table();
    let mut table = table.write().unwrap_or_else(|p| p.into_inner());
    match table.create_label_in_namespace(address, "vftable", namespace, SourceType::Imported) {
        Ok(symbol) => {
            let _ = table.set_primary_symbol(symbol.get_id());
        }
        Err(e) => {
            Msg::error("RttiUtil", &format!("{} Couldn't create type_info vftable symbol. {}", program.get_name(), e));
        }
    }
}
