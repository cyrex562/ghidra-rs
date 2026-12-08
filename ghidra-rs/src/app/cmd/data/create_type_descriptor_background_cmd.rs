//! Port of `ghidra.app.cmd.data.CreateTypeDescriptorBackgroundCmd`: creates a `TypeDescriptor`
//! (RTTI0) and the character array that holds its name.
//!
//! The structure's last component is a flexible array, `char[0] name`. The string it stands for
//! is applied as a sized character array immediately after the structure, whose size does not
//! include the array's bytes.

use std::sync::Arc;

use crate::app::cmd::data::abstract_create_data_background_cmd::{create_data_clearing, CmdError, CmdState, CreateDataBackgroundCmd};
use crate::app::cmd::data::abstract_create_data_type_model::CreateDataTypeModel;
use crate::app::cmd::data::ehdata_type_utilities;
use crate::app::cmd::data::rtti::rtti_util;
use crate::app::cmd::data::type_descriptor_model::{TypeDescriptorModel, DATA_TYPE_NAME};
use crate::app::util::datatype::microsoft::data_apply_options::DataApplyOptions;
use crate::app::util::datatype::microsoft::data_validation_options::DataValidationOptions;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::data::array_data_type::ArrayDataType;
use crate::program::model::data::char_data_type::CharDataType;
use crate::program::model::data::data_type::DataType;
use crate::program::model::listing::{CommentType, Program};
use crate::program::model::symbol::{GetOrCreateNamespaceError, SourceType, SymbolTable};
use crate::util::exception::CancelledException;
use crate::util::msg::Msg;
use crate::util::task::TaskMonitor;

const RTTI_0_NAME: &str = "RTTI Type Descriptor";

/// Creates a `TypeDescriptor` data type at an address.
pub struct CreateTypeDescriptorBackgroundCmd {
    state: CmdState<TypeDescriptorModel>,
}

impl CreateTypeDescriptorBackgroundCmd {
    /// A command for applying a `TypeDescriptor` at `address` with the default options.
    pub fn new(address: Address) -> Self {
        Self::with_options(address, DataValidationOptions::new(), DataApplyOptions::new())
    }

    /// A command for applying a `TypeDescriptor` at `address` with the given options.
    pub fn with_options(address: Address, validation_options: DataValidationOptions, apply_options: DataApplyOptions) -> Self {
        CreateTypeDescriptorBackgroundCmd { state: CmdState::new(DATA_TYPE_NAME, address, 1, validation_options, apply_options) }
    }
}

impl CreateDataBackgroundCmd for CreateTypeDescriptorBackgroundCmd {
    type Model = TypeDescriptorModel;

    fn state(&self) -> &CmdState<TypeDescriptorModel> {
        &self.state
    }

    fn state_mut(&mut self) -> &mut CmdState<TypeDescriptorModel> {
        &mut self.state
    }

    fn create_model(&mut self, program: &ProgramDB) {
        if self.state.model.is_none() {
            let model = TypeDescriptorModel::new(program, self.state.data_address().clone(), self.state.validation_options.clone());
            self.state.model = Some(model);
        }
    }

    fn create_data(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CmdError> {
        if !self.create_data_default(monitor)? {
            return Ok(false); // the TypeDescriptor structure was already there
        }
        let clear_defined = self.state.apply_options.should_clear_defined_data();
        let model = self.state.model.as_ref().expect("the model was just made");
        // Determine the size of the flexible char array storage and create a properly sized array
        let Some(data_type) = model.get_data_type() else { return Ok(true) };
        let struct_len = data_type.get_length();
        let array_address = model.get_address().add(i64::from(struct_len)).map_err(|e| CmdError::CodeUnitInsertion(e.to_string()))?;
        let char_array: Arc<dyn DataType> = Arc::new(
            ArrayDataType::with_element_length(CharDataType::data_type(), model.get_data_type_length() - struct_len, 1)
                .map_err(CmdError::CodeUnitInsertion)?,
        );
        // Create 'name' char[] data at the address immediately following the structure
        let program = model.get_program();
        let length = char_array.get_length();
        let name_data = create_data_clearing(program, &array_address, char_array, length, clear_defined)
            .map_err(|e| CmdError::CodeUnitInsertion(e.to_string()))?;
        program.set_comment(name_data.address(), CommentType::Eol, Some("TypeDescriptor.name"));
        Ok(true)
    }

    fn create_associated_data(&mut self, _monitor: &dyn TaskMonitor) -> Result<bool, CancelledException> {
        // No associated data to create.
        Ok(true)
    }

    fn create_markup(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CmdError> {
        monitor.check_cancelled()?;
        let address = self.state.data_address().clone();
        let apply_options = self.state.apply_options.clone();
        let model = self.state.model.as_mut().expect("a command has its model before creating markup");
        let program = model.base().program_arc();
        let mut demangled_name = model.get_demangled_type_descriptor();
        // if it cannot be demangled then use the mangled name
        if demangled_name.is_none() {
            demangled_name = model.get_original_typename().map(str::to_string);
        }
        let Some(demangled_name) = demangled_name else { return Ok(true) };
        let prefix = format!("{demangled_name} ");

        // Plate Comment
        ehdata_type_utilities::create_plate_comment_if_needed(&program, Some(&prefix), Some(RTTI_0_NAME), None, &address, &apply_options);
        monitor.check_cancelled()?;

        // Label
        let mut class_namespace = model.get_descriptor_as_namespace();
        // if it cannot be demangled then use the mangled name as the namespace
        if class_namespace.as_ref().is_none_or(|n| n.is_global()) {
            Msg::error(
                "RttiUtil",
                &format!("Cannot get demangled namespace from model {} so will use the mangled name for the namespace", model.get_address()),
            );
            let global = Program::get_global_namespace(&*program);
            let created = global.map(|global| {
                let table = program.get_symbol_table();
                let mut table = table.write().unwrap_or_else(|p| p.into_inner());
                table.get_or_create_name_space(global, &demangled_name, SourceType::Imported)
            });
            match created {
                Some(Ok(namespace)) => class_namespace = Some(namespace),
                // ok if it is a duplicate as it was likely created in another rtti handling method
                Some(Err(GetOrCreateNamespaceError::Duplicate(_))) | None => {}
                Some(Err(GetOrCreateNamespaceError::InvalidInput(e))) => {
                    Msg::error("TypeDescriptorModel", &format!("Failed to create mangled namespace: {e}"));
                    return Ok(false);
                }
            }
        }
        let Some(mut class_namespace) = class_namespace else { return Ok(false) };
        // If PDB had been run, the namespace might already have been promoted to a class type.
        // For now this assumes all classes and structs with RTTI data are classes.
        class_namespace = rtti_util::promote_to_class_namespace(&program, class_namespace);
        // Make the symbol even if the namespace couldn't be promoted
        ehdata_type_utilities::create_symbol_if_needed(&program, &class_namespace, Some(RTTI_0_NAME), &address, &apply_options);
        Ok(true)
    }
}
