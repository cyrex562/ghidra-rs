//! Port of `ghidra.app.cmd.data.EHDataTypeUtilities`: reading the components of the Microsoft
//! exception handling and RTTI structures, and the markup (plate comments, labels, functions)
//! the commands that lay them down apply.
//!
//! The component readers (`getIntegerValue`, `getScalarValue`, `getAddress`) read the component's
//! bytes from memory rather than asking the component's data type for its value through a
//! `MemBuffer` (see [`ms_data_type_utils`](crate::app::util::datatype::microsoft::ms_data_type_utils)):
//! an integer component is its little (or big) endian bytes, an address component is a plain
//! pointer of the program's pointer size. The dynamic-data-type branch of `getComponent` is not
//! ported: the structures the models read are structures or typedefs of structures.

use std::sync::Arc;

use crate::app::cmd::disassemble::disassemble_command::DisassembleCommand;
use crate::app::cmd::function::create_function_cmd::CreateFunctionCmd;
use crate::app::util::datatype::microsoft::data_apply_options::DataApplyOptions;
use crate::app::util::pseudo_disassembler::{get_normalized_disassembly_address, set_target_context_for_disassembly};
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSetView, AddressSpaceType};
use crate::program::model::data::data_type::DataType;
use crate::program::model::listing::{CommentType, Program};
use crate::program::model::scalar::Scalar;
use crate::program::model::symbol::symbol_utilities::{DefaultSymbolUtilities, SymbolUtilities};
use crate::program::model::symbol::{Namespace, SourceType, Symbol, SymbolTable};
use crate::util::msg::Msg;
use crate::util::task::DummyMonitor;

/// The component `component_ordinal` of `data_type`, a structure or a typedef of one.
fn get_component(
    data_type: &dyn DataType,
    component_ordinal: i32,
    address: &Address,
) -> Result<Box<dyn crate::program::model::data::data_type_component::DataTypeComponent>, String> {
    let based;
    let mut data_type = data_type;
    if data_type.as_typedef().is_some() {
        based = data_type
            .typedef_base_data_type()
            .ok_or_else(|| format!("Data type {} has no base data type.", data_type.get_name()))?;
        data_type = based.as_ref();
    }
    let Some(structure) = data_type.as_structure() else {
        return Err(format!("Data type {} must be a structure or a typedef on a structure.", data_type.get_name()));
    };
    crate::program::model::data::composite::Composite::get_component(structure, component_ordinal).map_err(|_| {
        format!("Couldn't get component {} of {} @ {}.", component_ordinal, data_type.get_name(), address)
    })
}

/// Port of `getComponentAddress(DataType, int, MemBuffer)`: the address of the component.
///
/// # Errors
/// A message when the component does not exist or its address is out of bounds.
pub fn get_component_address(data_type: &dyn DataType, component_ordinal: i32, address: &Address) -> Result<Address, String> {
    let component = get_component(data_type, component_ordinal, address)?;
    address.add(i64::from(component.get_offset())).map_err(|_| {
        format!("Can't get component {} from memory buffer for data type {}.", component.get_ordinal(), data_type.get_name())
    })
}

/// The offset of component `component_ordinal` of `data_type` (a structure, or a typedef of one).
///
/// # Errors
/// A message when the component does not exist.
pub fn get_component_offset(data_type: &dyn DataType, component_ordinal: i32, address: &Address) -> Result<i32, String> {
    Ok(get_component(data_type, component_ordinal, address)?.get_offset())
}

/// The unsigned value of the component's bytes.
fn read_component(program: &ProgramDB, data_type: &dyn DataType, ordinal: i32, address: &Address) -> Result<(u64, usize), String> {
    let component = get_component(data_type, ordinal, address)?;
    let component_address = get_component_address(data_type, ordinal, address)?;
    let length = usize::try_from(component.get_length()).unwrap_or(0);
    let memory = Program::get_memory(program).ok_or_else(|| "The program has no memory.".to_string())?;
    let mut bytes = [0u8; 8];
    if length == 0 || length > 8 || memory.get_bytes(&component_address, &mut bytes[..length]) != length {
        return Err(format!("Couldn't read component {} of {} @ {}.", ordinal, data_type.get_name(), address));
    }
    let mut value = 0u64;
    if memory.is_big_endian() {
        for byte in &bytes[..length] {
            value = (value << 8) | u64::from(*byte);
        }
    } else {
        for byte in bytes[..length].iter().rev() {
            value = (value << 8) | u64::from(*byte);
        }
    }
    Ok((value, length))
}

/// Port of `getEHStateValue`: an integer component read as an exception handling state.
///
/// # Errors
/// A message when the component cannot be read.
pub fn get_eh_state_value(program: &ProgramDB, data_type: &dyn DataType, component_ordinal: i32, address: &Address) -> Result<i32, String> {
    get_integer_value(program, data_type, component_ordinal, address)
}

/// Port of `getCount`: an integer component read as a count.
///
/// # Errors
/// A message when the component cannot be read.
pub fn get_count(program: &ProgramDB, data_type: &dyn DataType, component_ordinal: i32, address: &Address) -> Result<i32, String> {
    get_integer_value(program, data_type, component_ordinal, address)
}

/// Port of `getIntegerValue(DataType, int, MemBuffer)`: the component's value, truncated to an `int`.
///
/// # Errors
/// A message when the component cannot be read.
pub fn get_integer_value(program: &ProgramDB, data_type: &dyn DataType, component_ordinal: i32, address: &Address) -> Result<i32, String> {
    Ok(read_component(program, data_type, component_ordinal, address)?.0 as i32)
}

/// Port of `getAddress(DataType, int, MemBuffer)` for a pointer component: the address in the
/// program's default space (`None` for a value that cannot be an address).
///
/// # Errors
/// A message when the component cannot be read.
pub fn get_address(program: &ProgramDB, data_type: &dyn DataType, component_ordinal: i32, address: &Address) -> Result<Option<Address>, String> {
    let (value, _) = read_component(program, data_type, component_ordinal, address)?;
    let Some(image_base) = Program::get_image_base(program) else { return Ok(None) };
    let component = get_component(data_type, component_ordinal, address)?;
    if component.get_data_type().get_name() == crate::program::model::data::ibo32_data_type::IBO32_NAME {
        // `IBO32DataType.getValue`: the image base plus the (unsigned) displacement
        return Ok(image_base.add(i64::from(value as u32)).ok());
    }
    Ok(Some(Address::new(image_base.space().clone(), value as i64)))
}

/// Port of `getScalarValue(DataType, int, MemBuffer)`: the component's bytes as a scalar of the
/// component's size (signed unless the component's data type is an unsigned one).
///
/// # Errors
/// A message when the component cannot be read.
pub fn get_scalar_value(
    program: &ProgramDB,
    data_type: &dyn DataType,
    component_ordinal: i32,
    address: &Address,
) -> Result<Scalar, String> {
    let (value, length) = read_component(program, data_type, component_ordinal, address)?;
    let component = get_component(data_type, component_ordinal, address)?;
    let name = component.get_data_type().get_name();
    let signed = !(name.to_lowercase().contains("unsigned") || name == "ULONG" || name == "DWORD");
    Ok(Scalar::new_with_signedness((length * 8) as u8, value as i64, signed))
}

/// Port of `createPlateCommentIfNeeded`: appends `prefix + data_type_name + suffix` to the plate
/// comment at `address` unless the comment already mentions `data_type_name`. Returns the plate
/// comment there afterwards.
pub fn create_plate_comment_if_needed(
    program: &ProgramDB,
    prefix: Option<&str>,
    data_type_name: Option<&str>,
    suffix: Option<&str>,
    address: &Address,
    apply_options: &DataApplyOptions,
) -> Option<String> {
    let existing = program.get_comment(CommentType::Plate, address);
    if !apply_options.should_create_comments() {
        return existing;
    }
    let Some(data_type_name) = data_type_name else { return existing };
    if existing.as_ref().is_some_and(|c| c.contains(data_type_name)) {
        return existing;
    }
    let applied_existing = existing.as_ref().map(|c| format!("{c}\n")).unwrap_or_default();
    let comment = format!("{}{}{}{}", applied_existing, prefix.unwrap_or(""), data_type_name, suffix.unwrap_or(""));
    program.set_comment(address, CommentType::Plate, Some(&comment));
    Some(comment)
}

/// Port of `createSymbolIfNeeded(Program, Namespace, String, Address, DataApplyOptions)`: a label
/// named `data_type_name` in `class_namespace` at `address` (made primary) unless a symbol with
/// that name in that namespace is already there. `None` when nothing was created.
pub fn create_symbol_if_needed(
    program: &ProgramDB,
    class_namespace: &Arc<dyn Namespace>,
    data_type_name: Option<&str>,
    address: &Address,
    apply_options: &DataApplyOptions,
) -> Option<Arc<dyn Symbol>> {
    let data_type_name = data_type_name?;
    if !apply_options.should_create_label() {
        return None;
    }
    let data_type_name = DefaultSymbolUtilities.replace_invalid_chars(Some(data_type_name), true)?;
    let table = program.get_symbol_table();
    let mut table = table.write().unwrap_or_else(|p| p.into_inner());
    for symbol in table.get_symbols(address).ok()? {
        if symbol.get_name().contains(&data_type_name)
            && symbol.get_parent_namespace().is_some_and(|parent| parent.get_id() == class_namespace.get_id())
        {
            return None; // Already have one with dataTypeName.
        }
    }
    let symbol = match table.create_label_in_namespace(address, &data_type_name, Arc::clone(class_namespace), SourceType::Imported) {
        Ok(symbol) => symbol,
        Err(e) => {
            Msg::error("EHDataTypeUtilities", &format!("Unable to create label {data_type_name} at {address}: {e}"));
            return None;
        }
    };
    let _ = table.set_primary_symbol(symbol.get_id());
    Some(symbol)
}

/// Port of `createSymbolIfNeeded(Program, String, Address)`: a label `symbol_prefix` with the
/// address appended, at `symbol_address`, unless a symbol that is not a default one is there.
pub fn create_default_symbol_if_needed(program: &ProgramDB, symbol_prefix: &str, symbol_address: &Address) -> Option<Arc<dyn Symbol>> {
    let table = program.get_symbol_table();
    let mut table = table.write().unwrap_or_else(|p| p.into_inner());
    if let Ok(Some(primary)) = table.get_primary_symbol(symbol_address) {
        if primary.get_source() != SourceType::Default {
            return None; // Not needed. Non-default symbol already there.
        }
    }
    // Java's `Address.toString()` names the space only for non-RAM (or overlay) spaces.
    let space = symbol_address.space();
    let show_space = space.space_type() != AddressSpaceType::Ram || space.is_overlay_space();
    let name = format!("{symbol_prefix}@{}", symbol_address.format(show_space, 8).replace(':', "_"));
    table.create_label(symbol_address, &name, SourceType::Analysis).ok()
}

/// Port of `createFunctionIfNeeded`: disassembles at `function_address` when there is no
/// instruction there and creates a function there when there is none.
pub fn create_function_if_needed(program: &ProgramDB, function_address: &Address) -> bool {
    let normalized = get_normalized_disassembly_address(program, function_address.clone());
    let has_instruction = program.get_listing_store().read().unwrap_or_else(|p| p.into_inner()).instruction_at(&normalized).is_some();
    if !has_instruction {
        let start = set_target_context_for_disassembly(program, function_address.clone());
        let mut command = DisassembleCommand::new(start.clone(), None, true);
        if !command.apply(program, &DummyMonitor) || command.get_disassembled_address_set().is_empty() {
            Msg::error("EHDataTypeUtilities", &format!("Failed to disassemble at {start}"));
            return false;
        }
    }
    let has_function = program.get_function_store().read().unwrap_or_else(|p| p.into_inner()).function_at(&normalized).is_some();
    if !has_function && !CreateFunctionCmd::for_entry(normalized.clone()).apply(program, &DummyMonitor) {
        Msg::error("EHDataTypeUtilities", &format!("Failed to create function at {normalized}"));
        return false;
    }
    true
}

/// Port of `isValidAddress`: whether `address` is in loaded and initialized memory.
pub fn is_valid_address(program: &ProgramDB, address: &Address) -> bool {
    Program::get_memory(program).is_some_and(|m| m.get_loaded_and_initialized_address_set().contains(address))
}

/// Port of `isValidForFunction`: `function_address` is valid memory holding an instruction or
/// undefined data.
pub fn is_valid_for_function(program: &ProgramDB, function_address: &Address) -> bool {
    if !is_valid_address(program, function_address) {
        return false;
    }
    let listing = program.get_listing_store();
    let listing = listing.read().unwrap_or_else(|p| p.into_inner());
    listing.instruction_at(function_address).is_some()
        || (listing.defined_data_containing(function_address).is_none() && listing.instruction_containing(function_address).is_none())
}
