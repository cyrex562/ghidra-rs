//! Port of `ghidra.app.cmd.data.exceptionhandling.EHTryBlockModel`: the model of a map of
//! Microsoft exception handling `TryBlockMapEntry`s, each of which gives the states of a try
//! block and the map of the catch handlers that go with it.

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

/// `EHTryBlockModel.DATA_TYPE_NAME`.
pub const DATA_TYPE_NAME: &str = "TryBlockMapEntry";
const STRUCTURE_NAME: &str = "_s_TryBlockMapEntry";
const TRY_LOW_ORDINAL: i32 = 0;
const TRY_HIGH_ORDINAL: i32 = 1;
const CATCH_HIGH_ORDINAL: i32 = 2;
const CATCH_COUNT_ORDINAL: i32 = 3;
const HANDLER_ARRAY_ORDINAL: i32 = 4;

/// The model of a map of `TryBlockMapEntry`s.
pub struct EhTryBlockModel {
    base: ModelBase,
    data_type: OnceCell<Arc<dyn DataType>>,
}

impl EhTryBlockModel {
    /// Port of the constructor: the model of `try_block_count` entries at `try_block_map_address`.
    pub fn new(program: &ProgramDB, try_block_count: i32, try_block_map_address: Address, validation_options: DataValidationOptions) -> Self {
        EhTryBlockModel {
            base: ModelBase::new(program, try_block_count, try_block_map_address, validation_options),
            data_type: OnceCell::new(),
        }
    }

    /// `getDataType(Program)`: the `TryBlockMapEntry` structure for `program`.
    pub fn get_data_type_for(program: &ProgramDB) -> Arc<dyn DataType> {
        let is_relative = ModelBase::is_relative_for(program);
        let mut structure = ms_data_type_utils::get_aligned_pack4_structure(ROOT.clone(), STRUCTURE_NAME);
        let eh_state = ms_data_type_utils::get_eh_state_data_type(program);
        ms_data_type_utils::add_component(&mut structure, &eh_state, "tryLow", None);
        ms_data_type_utils::add_component(&mut structure, &eh_state, "tryHigh", None);
        ms_data_type_utils::add_component(&mut structure, &eh_state, "catchHigh", None);
        let catches: Arc<dyn DataType> = Arc::new(IntegerDataType::new(None));
        ms_data_type_utils::add_component(&mut structure, &catches, "nCatches", None);
        if is_relative {
            let component: Arc<dyn DataType> = Arc::new(IBO32DataType::new());
            ms_data_type_utils::add_component(&mut structure, &component, "dispHandlerArray", None);
        } else {
            let component = ms_data_type_utils::pointer_to(program, Some(EhCatchHandlerModel::get_data_type_for(program)));
            ms_data_type_utils::add_component(&mut structure, &component, "pHandlerArray", None);
        }
        let typedef = TypedefDataType::new(ROOT.clone(), DATA_TYPE_NAME, Arc::new(structure)).expect("a typedef of a structure is valid");
        ms_data_type_utils::get_matching_data_type(program, Arc::new(typedef))
    }

    fn data_type_or_err(&self) -> Result<Arc<dyn DataType>, InvalidDataTypeException> {
        self.get_data_type().ok_or_else(|| InvalidDataTypeException::with_message("No data type."))
    }

    fn state(&mut self, try_block_ordinal: i32, component: i32) -> Result<i32, InvalidDataTypeException> {
        self.check_validity_ordinal(try_block_ordinal)?;
        let data_type = self.data_type_or_err()?;
        let address = self.get_specific_address(try_block_ordinal, data_type.as_ref())?;
        ehdata_type_utilities::get_eh_state_value(self.get_program(), data_type.as_ref(), component, &address)
            .map_err(InvalidDataTypeException::with_message)
    }

    /// `getTryLow(int)`: the low state value of the try.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid or `try_block_ordinal` is out of range.
    pub fn get_try_low(&mut self, try_block_ordinal: i32) -> Result<i32, InvalidDataTypeException> {
        self.state(try_block_ordinal, TRY_LOW_ORDINAL)
    }

    /// `getTryHigh(int)`: the high state value of the try.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid or `try_block_ordinal` is out of range.
    pub fn get_try_high(&mut self, try_block_ordinal: i32) -> Result<i32, InvalidDataTypeException> {
        self.state(try_block_ordinal, TRY_HIGH_ORDINAL)
    }

    /// `getCatchHigh(int)`: the high state value of the catches.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid or `try_block_ordinal` is out of range.
    pub fn get_catch_high(&mut self, try_block_ordinal: i32) -> Result<i32, InvalidDataTypeException> {
        self.state(try_block_ordinal, CATCH_HIGH_ORDINAL)
    }

    /// `getCatchHandlerModel(int)`: the model of the entry's catch handler map, which may be invalid.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid or `try_block_ordinal` is out of range.
    pub fn get_catch_handler_model(&mut self, try_block_ordinal: i32) -> Result<Option<EhCatchHandlerModel>, InvalidDataTypeException> {
        self.check_validity()?;
        let count = self.get_catch_handler_count(try_block_ordinal)?;
        let Some(map_address) = self.get_catch_handler_map_address(try_block_ordinal)? else { return Ok(None) };
        Ok(Some(EhCatchHandlerModel::new(self.get_program(), count, map_address, self.get_validation_options().clone())))
    }

    /// `getCatchHandlerCount(int)`: the number of the entry's catch handlers.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid or `try_block_ordinal` is out of range.
    pub fn get_catch_handler_count(&mut self, try_block_ordinal: i32) -> Result<i32, InvalidDataTypeException> {
        self.check_validity_ordinal(try_block_ordinal)?;
        let data_type = self.data_type_or_err()?;
        let address = self.get_specific_address(try_block_ordinal, data_type.as_ref())?;
        ehdata_type_utilities::get_count(self.get_program(), data_type.as_ref(), CATCH_COUNT_ORDINAL, &address)
            .map_err(InvalidDataTypeException::with_message)
    }

    /// `getCatchHandlerMapAddress(int)`: the address of the entry's catch handler map.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid or `try_block_ordinal` is out of range.
    pub fn get_catch_handler_map_address(&mut self, try_block_ordinal: i32) -> Result<Option<Address>, InvalidDataTypeException> {
        self.check_validity_ordinal(try_block_ordinal)?;
        let data_type = self.data_type_or_err()?;
        let address = self.get_specific_address(try_block_ordinal, data_type.as_ref())?;
        let map_address = ehdata_type_utilities::get_address(self.get_program(), data_type.as_ref(), HANDLER_ARRAY_ORDINAL, &address)
            .map_err(InvalidDataTypeException::with_message)?;
        let count = self.get_catch_handler_count(try_block_ordinal)?;
        Ok(self.get_adjusted_address(map_address, count))
    }

    /// `getComponentAddressOfCatchHandlerMapAddress(int)`.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid or `try_block_ordinal` is out of range.
    pub fn get_component_address_of_catch_handler_map_address(&mut self, try_block_ordinal: i32) -> Result<Address, InvalidDataTypeException> {
        self.check_validity_ordinal(try_block_ordinal)?;
        let data_type = self.data_type_or_err()?;
        let address = self.get_specific_address(try_block_ordinal, data_type.as_ref())?;
        ehdata_type_utilities::get_component_address(data_type.as_ref(), HANDLER_ARRAY_ORDINAL, &address).map_err(InvalidDataTypeException::with_message)
    }
}

impl CreateDataTypeModel for EhTryBlockModel {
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

    /// Does each try map entry have a valid catch handler?
    fn validate_model_specific_info(&mut self) -> Result<(), InvalidDataTypeException> {
        for try_block_ordinal in 0..self.get_count() {
            let count = self.get_catch_handler_count(try_block_ordinal)?;
            let map_address = self.get_catch_handler_map_address(try_block_ordinal)?;
            if !self.is_valid_map(count, map_address.as_ref()) {
                return Err(InvalidDataTypeException::with_message(format!(
                    "{} data type at {} doesn't have a valid catch handler map.",
                    self.get_name(),
                    self.get_address()
                )));
            }
        }
        Ok(())
    }
}
