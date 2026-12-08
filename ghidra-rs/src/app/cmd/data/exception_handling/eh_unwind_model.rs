//! Port of `ghidra.app.cmd.data.exceptionhandling.EHUnwindModel`: the model of the Microsoft
//! exception handling `UnwindMapEntry` map, whose entries give the state an unwind goes to and
//! the action (a function) to run to get there.

use std::cell::OnceCell;
use std::sync::Arc;

use crate::app::cmd::data::abstract_create_data_type_model::{CreateDataTypeModel, ModelBase};
use crate::app::cmd::data::ehdata_type_utilities;
use crate::app::util::datatype::microsoft::data_validation_options::DataValidationOptions;
use crate::app::util::datatype::microsoft::ms_data_type_utils;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::data::category_path::CategoryPath;
use crate::program::model::data::category_path::ROOT;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::function_definition::FunctionDefinition;
use crate::program::model::data::function_definition_data_type::FunctionDefinitionDataType;
use crate::program::model::data::ibo32_data_type::IBO32DataType;
use crate::program::model::data::invalid_data_type_exception::InvalidDataTypeException;
use crate::program::model::data::typedef_data_type::TypedefDataType;
use crate::program::model::data::void_data_type::VoidDataType;

/// `EHUnwindModel.DATA_TYPE_NAME`.
pub const DATA_TYPE_NAME: &str = "UnwindMapEntry";
const STRUCTURE_NAME: &str = "_s_UnwindMapEntry";
const TO_STATE_ORDINAL: i32 = 0;
const ACTION_ORDINAL: i32 = 1;

/// The model of a map of `UnwindMapEntry`s.
pub struct EhUnwindModel {
    base: ModelBase,
    data_type: OnceCell<Arc<dyn DataType>>,
}

impl EhUnwindModel {
    /// Port of the constructor: the model of `unwind_count` entries at `unwind_map_address`.
    pub fn new(program: &ProgramDB, unwind_count: i32, unwind_map_address: Address, validation_options: DataValidationOptions) -> Self {
        EhUnwindModel { base: ModelBase::new(program, unwind_count, unwind_map_address, validation_options), data_type: OnceCell::new() }
    }

    /// `getDataType(Program)`: the `UnwindMapEntry` structure for `program`.
    pub fn get_data_type_for(program: &ProgramDB) -> Arc<dyn DataType> {
        let is_relative = ModelBase::is_relative_for(program);
        let mut structure = ms_data_type_utils::get_aligned_pack4_structure(ROOT.clone(), STRUCTURE_NAME);
        // comps[0]
        let eh_state = ms_data_type_utils::get_eh_state_data_type(program);
        ms_data_type_utils::add_component(&mut structure, &eh_state, "toState", None);
        // comps[1]
        let action: Arc<dyn DataType> = if is_relative {
            Arc::new(IBO32DataType::new())
        } else {
            let mut function_definition =
                FunctionDefinitionDataType::new(CategoryPath::parse("/ehdata.h/functions").expect("a valid category path"), "action", None);
            function_definition
                .set_return_type(Box::new(VoidDataType::new(None)))
                .expect("void is a valid return type");
            ms_data_type_utils::pointer_to(program, Some(Arc::new(function_definition) as Arc<dyn DataType>))
        };
        ms_data_type_utils::add_component(&mut structure, &action, "action", None);
        let typedef = TypedefDataType::new(ROOT.clone(), DATA_TYPE_NAME, Arc::new(structure)).expect("a typedef of a structure is valid");
        ms_data_type_utils::get_matching_data_type(program, Arc::new(typedef))
    }

    fn data_type_or_err(&self) -> Result<Arc<dyn DataType>, InvalidDataTypeException> {
        self.get_data_type().ok_or_else(|| InvalidDataTypeException::with_message("No data type."))
    }

    /// `getToState(int)`: the state the unwind goes to.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid or `unwind_ordinal` is out of range.
    pub fn get_to_state(&mut self, unwind_ordinal: i32) -> Result<i32, InvalidDataTypeException> {
        self.check_validity_ordinal(unwind_ordinal)?;
        let data_type = self.data_type_or_err()?;
        let address = self.get_specific_address(unwind_ordinal, data_type.as_ref())?;
        ehdata_type_utilities::get_eh_state_value(self.get_program(), data_type.as_ref(), TO_STATE_ORDINAL, &address)
            .map_err(InvalidDataTypeException::with_message)
    }

    /// `getActionAddress(int)`: the unwind action's address, if there is one.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid or `unwind_ordinal` is out of range.
    pub fn get_action_address(&mut self, unwind_ordinal: i32) -> Result<Option<Address>, InvalidDataTypeException> {
        self.check_validity_ordinal(unwind_ordinal)?;
        let data_type = self.data_type_or_err()?;
        let address = self.get_specific_address(unwind_ordinal, data_type.as_ref())?;
        let reference = ehdata_type_utilities::get_address(self.get_program(), data_type.as_ref(), ACTION_ORDINAL, &address)
            .map_err(InvalidDataTypeException::with_message)?;
        Ok(self.get_adjusted_address(reference, 0))
    }

    /// `getComponentAddressOfActionAddress(int)`: the address of the component holding the
    /// action's address.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid or `unwind_ordinal` is out of range.
    pub fn get_component_address_of_action_address(&mut self, unwind_ordinal: i32) -> Result<Address, InvalidDataTypeException> {
        self.check_validity_ordinal(unwind_ordinal)?;
        let data_type = self.data_type_or_err()?;
        let address = self.get_specific_address(unwind_ordinal, data_type.as_ref())?;
        ehdata_type_utilities::get_component_address(data_type.as_ref(), ACTION_ORDINAL, &address).map_err(InvalidDataTypeException::with_message)
    }
}

impl CreateDataTypeModel for EhUnwindModel {
    fn base(&self) -> &ModelBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut ModelBase {
        &mut self.base
    }

    fn get_name(&self) -> &'static str {
        DATA_TYPE_NAME
    }

    fn get_data_type(&self) -> Option<Arc<dyn DataType>> {
        Some(Arc::clone(self.data_type.get_or_init(|| Self::get_data_type_for(self.get_program()))))
    }

    fn get_data_type_length(&self) -> i32 {
        self.get_data_type().map_or(0, |dt| dt.get_length())
    }

    /// Does each unwind map entry refer to a valid action?
    fn validate_model_specific_info(&mut self) -> Result<(), InvalidDataTypeException> {
        for unwind_ordinal in 0..self.get_count() {
            let action_address = self.get_action_address(unwind_ordinal)?;
            if let Some(action_address) = action_address {
                if !ehdata_type_utilities::is_valid_for_function(self.get_program(), &action_address) {
                    return Err(InvalidDataTypeException::with_message(format!(
                        "{} data type at {} doesn't refer to a valid location for an action.",
                        self.get_name(),
                        self.get_address()
                    )));
                }
            }
        }
        Ok(())
    }
}
