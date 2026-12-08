//! Port of `ghidra.app.cmd.data.exceptionhandling.EHESTypeListModel`: the model of the Microsoft
//! exception handling `ESTypeList` (the exception specification types), which gives the number
//! of handler types and the map of them.

use std::cell::OnceCell;
use std::sync::Arc;

use crate::app::cmd::data::abstract_create_data_type_model::{CreateDataTypeModel, ModelBase};
use crate::app::cmd::data::ehdata_type_utilities;
use crate::app::cmd::data::exception_handling::eh_catch_handler_model::EhCatchHandlerModel;
use crate::app::util::datatype::microsoft::data_validation_options::DataValidationOptions;
use crate::app::util::datatype::microsoft::ms_data_type_utils;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::data::category_path::ROOT;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::ibo32_data_type::IBO32DataType;
use crate::program::model::data::integer_data_type::IntegerDataType;
use crate::program::model::data::invalid_data_type_exception::InvalidDataTypeException;
use crate::program::model::data::typedef_data_type::TypedefDataType;

/// `EHESTypeListModel.DATA_TYPE_NAME`.
pub const DATA_TYPE_NAME: &str = "ESTypeList";
const STRUCTURE_NAME: &str = "_s_ESTypeList";
const COUNT_ORDINAL: i32 = 0;
const TYPE_ARRAY_ORDINAL: i32 = 1;

/// The model of one `ESTypeList`.
pub struct EhEsTypeListModel {
    base: ModelBase,
    data_type: OnceCell<Arc<dyn DataType>>,
}

impl EhEsTypeListModel {
    /// Port of the constructor: the model of the `ESTypeList` at `es_type_list_address`.
    pub fn new(program: &ProgramDB, es_type_list_address: Address, validation_options: DataValidationOptions) -> Self {
        EhEsTypeListModel { base: ModelBase::new(program, 1, es_type_list_address, validation_options), data_type: OnceCell::new() }
    }

    /// `getDataType(Program)`: the `ESTypeList` structure for `program`.
    pub fn get_data_type_for(program: &ProgramDB) -> Arc<dyn DataType> {
        let is_relative = ModelBase::is_relative_for(program);
        let mut structure = ms_data_type_utils::get_aligned_pack4_structure(ROOT.clone(), STRUCTURE_NAME);
        let count: Arc<dyn DataType> = Arc::new(IntegerDataType::new(None));
        ms_data_type_utils::add_component(&mut structure, &count, "nCount", None);
        if is_relative {
            let component: Arc<dyn DataType> = Arc::new(IBO32DataType::new());
            ms_data_type_utils::add_component(&mut structure, &component, "dispTypeArray", None);
        } else {
            let component = ms_data_type_utils::pointer_to(program, Some(EhCatchHandlerModel::get_data_type_for(program)));
            ms_data_type_utils::add_component(&mut structure, &component, "pTypeArray", None);
        }
        let typedef = TypedefDataType::new(ROOT.clone(), DATA_TYPE_NAME, Arc::new(structure)).expect("a typedef of a structure is valid");
        ms_data_type_utils::get_matching_data_type(program, Arc::new(typedef))
    }

    fn data_type_or_err(&self) -> Result<Arc<dyn DataType>, InvalidDataTypeException> {
        self.get_data_type().ok_or_else(|| InvalidDataTypeException::with_message("No data type."))
    }

    /// `getCatchHandlerModel()`: the model of the handler type map, which may be invalid.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid.
    pub fn get_catch_handler_model(&mut self) -> Result<Option<EhCatchHandlerModel>, InvalidDataTypeException> {
        self.check_validity()?;
        let count = self.get_handler_type_count()?;
        let Some(map_address) = self.get_handler_type_map_address()? else { return Ok(None) };
        Ok(Some(EhCatchHandlerModel::new(self.get_program(), count, map_address, self.get_validation_options().clone())))
    }

    /// `getHandlerTypeCount()`: the number of handler type entries.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid.
    pub fn get_handler_type_count(&mut self) -> Result<i32, InvalidDataTypeException> {
        self.check_validity()?;
        let data_type = self.data_type_or_err()?;
        ehdata_type_utilities::get_count(self.get_program(), data_type.as_ref(), COUNT_ORDINAL, self.get_address())
            .map_err(InvalidDataTypeException::with_message)
    }

    /// `getHandlerTypeMapAddress()`: the address of the handler type map, if there is one.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid.
    pub fn get_handler_type_map_address(&mut self) -> Result<Option<Address>, InvalidDataTypeException> {
        self.check_validity()?;
        let data_type = self.data_type_or_err()?;
        let map_address = ehdata_type_utilities::get_address(self.get_program(), data_type.as_ref(), TYPE_ARRAY_ORDINAL, self.get_address())
            .map_err(InvalidDataTypeException::with_message)?;
        let count = self.get_handler_type_count()?;
        Ok(self.get_adjusted_address(map_address, count))
    }

    /// `getComponentAddressOfHandlerTypeMapAddress()`.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid.
    pub fn get_component_address_of_handler_type_map_address(&mut self) -> Result<Address, InvalidDataTypeException> {
        self.check_validity()?;
        let data_type = self.data_type_or_err()?;
        ehdata_type_utilities::get_component_address(data_type.as_ref(), TYPE_ARRAY_ORDINAL, self.get_address())
            .map_err(InvalidDataTypeException::with_message)
    }
}

impl CreateDataTypeModel for EhEsTypeListModel {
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

    fn validate_model_specific_info(&mut self) -> Result<(), InvalidDataTypeException> {
        let handler_type_count = self.get_handler_type_count()?;
        let handler_type_map_address = self.get_handler_type_map_address()?;
        // Does the handler type map have a count and address.
        let relative_image_base = self.base().is_relative()
            && handler_type_map_address.as_ref().is_some_and(|address| address == self.base().image_base_address());
        if handler_type_count == 0 || handler_type_map_address.is_none() || relative_image_base {
            return Err(InvalidDataTypeException::with_message(format!("{} data type doesn't have any map data.", self.get_name())));
        }
        // Are the pointers or displacements to valid addresses.
        if !self.is_valid_map(handler_type_count, handler_type_map_address.as_ref()) {
            return Err(InvalidDataTypeException::with_message(format!(
                "{} data type at {} doesn't have a valid handler type map.",
                self.get_name(),
                self.get_address()
            )));
        }
        Ok(())
    }
}
