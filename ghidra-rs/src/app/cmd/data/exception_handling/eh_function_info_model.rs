//! Port of `ghidra.app.cmd.data.exceptionhandling.EHFunctionInfoModel`: the model of the
//! Microsoft exception handling `FuncInfo` (`_s_FuncInfo`), the structure that gives a function's
//! unwind map, try block map, instruction pointer to state map and (in later versions) its
//! exception specification type list.

use std::cell::OnceCell;
use std::sync::Arc;

use crate::app::cmd::data::abstract_create_data_type_model::{CreateDataTypeModel, ModelBase};
use crate::app::cmd::data::ehdata_type_utilities;
use crate::app::cmd::data::exception_handling::eh_es_type_list_model::EhEsTypeListModel;
use crate::app::cmd::data::exception_handling::eh_ip_to_state_model::EhIpToStateModel;
use crate::app::cmd::data::exception_handling::eh_try_block_model::EhTryBlockModel;
use crate::app::cmd::data::exception_handling::eh_unwind_model::EhUnwindModel;
use crate::app::util::datatype::microsoft::data_validation_options::DataValidationOptions;
use crate::app::util::datatype::microsoft::ms_data_type_utils;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::data::category_path::{CategoryPath, ROOT};
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::ibo32_data_type::IBO32DataType;
use crate::program::model::data::integer_data_type::IntegerDataType;
use crate::program::model::data::invalid_data_type_exception::InvalidDataTypeException;
use crate::program::model::data::typedef_data_type::TypedefDataType;
use crate::program::model::data::unsigned_integer_data_type::UnsignedIntegerDataType;
use crate::program::model::data::void_data_type::VoidDataType;
use crate::program::model::lang::undefined_value_exception::UndefinedValueException;
use crate::program::model::listing::Program;

/// `EHFunctionInfoModel.EH_MAGIC_NUMBER_V1`.
pub const EH_MAGIC_NUMBER_V1: i32 = 0x19930520;
/// `EHFunctionInfoModel.EH_MAGIC_NUMBER_V2`.
pub const EH_MAGIC_NUMBER_V2: i32 = 0x19930521;
/// `EHFunctionInfoModel.EH_MAGIC_NUMBER_V3`.
pub const EH_MAGIC_NUMBER_V3: i32 = 0x19930522;

/// `EHFunctionInfoModel.DATA_TYPE_NAME`.
pub const DATA_TYPE_NAME: &str = "FuncInfo";
const STRUCTURE_NAME: &str = "_s_FuncInfo";
const MAX_STATE_ORDINAL: i32 = 1;
const UNWIND_MAP_ORDINAL: i32 = 2;
const TRY_BLOCK_COUNT_ORDINAL: i32 = 3;
const TRY_BLOCK_MAP_ORDINAL: i32 = 4;
const IP_TO_STATE_COUNT_ORDINAL: i32 = 5;
const IP_TO_STATE_MAP_ORDINAL: i32 = 6;

/// What a `FuncInfo` accessor can fail with: the model is not valid, or the structure has no such
/// component (an older version).
#[derive(Debug)]
pub enum FuncInfoError {
    /// `InvalidDataTypeException`.
    Invalid(InvalidDataTypeException),
    /// `UndefinedValueException`.
    Undefined(UndefinedValueException),
}

impl From<InvalidDataTypeException> for FuncInfoError {
    fn from(e: InvalidDataTypeException) -> Self {
        FuncInfoError::Invalid(e)
    }
}

impl From<UndefinedValueException> for FuncInfoError {
    fn from(e: UndefinedValueException) -> Self {
        FuncInfoError::Undefined(e)
    }
}

impl std::fmt::Display for FuncInfoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FuncInfoError::Invalid(e) => write!(f, "{e}"),
            FuncInfoError::Undefined(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for FuncInfoError {}

/// The model of one `FuncInfo`.
pub struct EhFunctionInfoModel {
    base: ModelBase,
    magic_num: i32,
    bbt_flags: i32,
    is_v1: bool,
    is_v2: bool,
    is_v3: bool,
    data_type_length: i32,
    data_type: OnceCell<Option<Arc<dyn DataType>>>,
    unwind_model: Option<EhUnwindModel>,
    try_block_model: Option<EhTryBlockModel>,
    ip_to_state_model: Option<EhIpToStateModel>,
    es_type_list_model: Option<EhEsTypeListModel>,
}

impl EhFunctionInfoModel {
    /// Port of the constructor: the model of the `FuncInfo` at `address`.
    pub fn new(program: &ProgramDB, address: Address, validation_options: DataValidationOptions) -> Self {
        let mut model = EhFunctionInfoModel {
            base: ModelBase::new(program, 1, address, validation_options),
            magic_num: 0,
            bbt_flags: 0,
            is_v1: false,
            is_v2: false,
            is_v3: false,
            data_type_length: 0,
            data_type: OnceCell::new(),
            unwind_model: None,
            try_block_model: None,
            ip_to_state_model: None,
            es_type_list_model: None,
        };
        model.init();
        model
    }

    fn init(&mut self) {
        let field0 = Program::get_memory(self.get_program())
            .and_then(|memory| ms_data_type_utils::read_i32(memory.as_ref(), self.get_address()));
        // magicNum and bbtFlags remain 0 and isXX() variables remain false when it can't be read.
        let Some(field0) = field0 else { return };
        self.magic_num = field0 & 0x1fffffff;
        self.bbt_flags = ((field0 as u32) >> 29) as i32;
        self.is_v1 = self.magic_num == EH_MAGIC_NUMBER_V1;
        self.is_v2 = self.magic_num == EH_MAGIC_NUMBER_V2;
        self.is_v3 = self.magic_num == EH_MAGIC_NUMBER_V3;
        self.data_type_length = self.do_get_data_type_length();
    }

    /// `getVersionNumber()`: 1, 2 or 3, or -1 if the data type doesn't have a valid magic number.
    pub fn get_version_number(&self) -> i32 {
        if self.is_v3 {
            3
        } else if self.is_v2 {
            2
        } else if self.is_v1 {
            1
        } else {
            -1
        }
    }

    fn has_valid_magic_num(&self) -> bool {
        self.is_v1 || self.is_v2 || self.is_v3
    }

    /// Determines the data type's length without actually creating the data type: 0 if it can't be
    /// determined.
    fn do_get_data_type_length(&self) -> i32 {
        if !self.has_valid_magic_num() {
            return 0;
        }
        let int_size = 4;
        let uint_size = 4;
        let ibo32_size = 4;
        let default_pointer_size = self.base().default_pointer_size();
        let (size20, additional21) = if self.base().is_relative() {
            (uint_size * 3 + int_size + ibo32_size * 4, ibo32_size)
        } else {
            (uint_size * 3 + int_size + default_pointer_size * 3, default_pointer_size)
        };
        let additional22 = int_size;
        if self.is_v1 {
            size20
        } else if self.is_v2 {
            size20 + additional21
        } else {
            size20 + additional21 + additional22
        }
    }

    /// `getDataType()` for a valid magic number: the `FuncInfo` typedef of the structure for the
    /// version.
    fn do_get_data_type(&self) -> Option<Arc<dyn DataType>> {
        if !self.has_valid_magic_num() {
            return None;
        }
        let program = self.get_program();
        let is_relative = self.base().is_relative();
        let mut structure = ms_data_type_utils::get_aligned_pack4_structure(ROOT.clone(), STRUCTURE_NAME);
        let uint: Arc<dyn DataType> = Arc::new(UnsignedIntegerDataType::new(None));
        let int: Arc<dyn DataType> = Arc::new(IntegerDataType::new(None));
        let ibo32 = || -> Arc<dyn DataType> { Arc::new(IBO32DataType::new()) };
        // comps[0]: the magic number is the low order 29 bits; bbtFlags is the 3 high order bits.
        ms_data_type_utils::add_component(&mut structure, &uint, "magicNumber_and_bbtFlags", None);
        // comps[1]
        let eh_state: Arc<dyn DataType> = Arc::new(
            TypedefDataType::new(CategoryPath::parse("/ehdata.h").expect("a valid category path"), "__ehstate_t", Arc::clone(&int))
                .expect("a typedef of int is valid"),
        );
        ms_data_type_utils::add_component(&mut structure, &eh_state, "maxState", None);
        // comps[2]
        if is_relative {
            ms_data_type_utils::add_component(&mut structure, &ibo32(), "dispUnwindMap", None);
        } else {
            let component = ms_data_type_utils::pointer_to(program, Some(EhUnwindModel::get_data_type_for(program)));
            ms_data_type_utils::add_component(&mut structure, &component, "pUnwindMap", None);
        }
        // comps[3]
        ms_data_type_utils::add_component(&mut structure, &uint, "nTryBlocks", None);
        // comps[4]
        if is_relative {
            ms_data_type_utils::add_component(&mut structure, &ibo32(), "dispTryBlockMap", None);
        } else {
            let component = ms_data_type_utils::pointer_to(program, Some(EhTryBlockModel::get_data_type_for(program)));
            ms_data_type_utils::add_component(&mut structure, &component, "pTryBlockMap", None);
        }
        // comps[5]
        ms_data_type_utils::add_component(&mut structure, &uint, "nIPMapEntries", None);
        // comps[6]
        if is_relative {
            ms_data_type_utils::add_component(&mut structure, &ibo32(), "dispIPToStateMap", None);
        } else {
            let component = ms_data_type_utils::pointer_to(program, Some(Arc::new(VoidDataType::new(None)) as Arc<dyn DataType>));
            ms_data_type_utils::add_component(&mut structure, &component, "pIPToStateMap", None);
        }
        if is_relative {
            // comps[7]
            ms_data_type_utils::add_component(&mut structure, &int, "dispUnwindHelp", None);
        }
        if self.is_v2 || self.is_v3 {
            if is_relative {
                // comps[8]
                ms_data_type_utils::add_component(&mut structure, &ibo32(), "dispESTypeList", None);
            } else {
                // comps[7]
                let component = ms_data_type_utils::pointer_to(program, Some(EhEsTypeListModel::get_data_type_for(program)));
                ms_data_type_utils::add_component(&mut structure, &component, "pESTypeList", None);
            }
        }
        if self.is_v3 {
            // comps[8 or 9]
            ms_data_type_utils::add_component(&mut structure, &int, "EHFlags", None);
        }
        let typedef = TypedefDataType::new(ROOT.clone(), DATA_TYPE_NAME, Arc::new(structure)).expect("a typedef of a structure is valid");
        Some(ms_data_type_utils::get_matching_data_type(program, Arc::new(typedef)))
    }

    fn data_type_or_err(&self) -> Result<Arc<dyn DataType>, InvalidDataTypeException> {
        self.get_data_type().ok_or_else(|| InvalidDataTypeException::with_message("No data type."))
    }

    /// `validateCounts(int)`: validates all the components that indicate count values for map
    /// entries: they have reasonable values that aren't more than `max_count`.
    ///
    /// # Errors
    /// `InvalidDataTypeException` whose message says which count does not appear to be valid.
    pub fn validate_counts(&mut self, max_count: i32) -> Result<(), InvalidDataTypeException> {
        self.check_validity()?;
        let unwind_count = self.get_unwind_count()?;
        self.check_entry_count("unwind", unwind_count, max_count)?;
        let try_block_count = self.get_try_block_count()?;
        self.check_entry_count("try block", try_block_count, max_count)?;
        let ip_to_state_count = self.get_ip_to_state_count()?;
        self.check_entry_count("IP to state", ip_to_state_count, max_count)
    }

    /// `validateLocationsInSameBlock()`: validates that all the locations (a relative or absolute
    /// address) the components indicate are within the same block as this `FuncInfo`.
    ///
    /// # Errors
    /// `InvalidDataTypeException` whose message says which referenced address is not valid.
    pub fn validate_locations_in_same_block(&mut self) -> Result<(), InvalidDataTypeException> {
        self.check_validity()?;
        let func_info_block_start = self.base().memory().and_then(|m| m.get_block(self.get_address())).map(|b| b.get_start());
        let unwind_map = self.get_unwind_map_address()?;
        self.validate_in_same_block(unwind_map.as_ref(), "unwind map", &func_info_block_start)?;
        let try_block_map = self.get_try_block_map_address()?;
        self.validate_in_same_block(try_block_map.as_ref(), "try block map", &func_info_block_start)?;
        let ip_to_state_map = self.get_ip_to_state_map_address()?;
        self.validate_in_same_block(ip_to_state_map.as_ref(), "IP to state map", &func_info_block_start)?;
        // It's okay if the structure doesn't include an ES Type List component.
        if let Ok(es_type_list) = self.get_es_type_list_address() {
            self.validate_in_same_block(es_type_list.as_ref(), "ES type list", &func_info_block_start)?;
        }
        Ok(())
    }

    fn validate_in_same_block(
        &self,
        reference_address: Option<&Address>,
        component_name: &str,
        func_info_block_start: &Option<Address>,
    ) -> Result<(), InvalidDataTypeException> {
        if let Some(reference_address) = reference_address {
            let block_start = self.base().memory().and_then(|m| m.get_block(reference_address)).map(|b| b.get_start());
            if *func_info_block_start != block_start {
                return Err(InvalidDataTypeException::with_message(format!(
                    "{} data type at {} has a {} component that refers to an address that is in a different memory block.",
                    self.get_name(),
                    self.get_address(),
                    component_name
                )));
            }
        }
        Ok(())
    }

    /// `getMagicNumber()`: the magic number.
    ///
    /// # Errors
    /// `InvalidDataTypeException` if valid `FuncInfo` data can't be created at the model's address.
    pub fn get_magic_number(&mut self) -> Result<i32, InvalidDataTypeException> {
        self.check_validity()?;
        Ok(self.magic_num)
    }

    /// `getBbtFlags()`: the bbt flags.
    ///
    /// # Errors
    /// `InvalidDataTypeException` if valid `FuncInfo` data can't be created at the model's address.
    pub fn get_bbt_flags(&mut self) -> Result<i32, InvalidDataTypeException> {
        self.check_validity()?;
        Ok(self.bbt_flags)
    }

    /// `getUnwindModel()`: the model of the unwind map (made on first use), which may be invalid;
    /// `None` when there is no unwind map.
    ///
    /// # Errors
    /// `InvalidDataTypeException` if valid `FuncInfo` data can't be created at the model's address.
    pub fn get_unwind_model(&mut self) -> Result<Option<&mut EhUnwindModel>, InvalidDataTypeException> {
        self.check_validity()?;
        if self.unwind_model.is_none() {
            let count = self.get_unwind_count()?;
            let Some(address) = self.get_unwind_map_address()? else { return Ok(None) };
            self.unwind_model = Some(EhUnwindModel::new(self.get_program(), count, address, self.get_validation_options().clone()));
        }
        Ok(self.unwind_model.as_mut())
    }

    fn component_count(&mut self, ordinal: i32) -> Result<i32, InvalidDataTypeException> {
        self.check_validity()?;
        let data_type = self.data_type_or_err()?;
        ehdata_type_utilities::get_count(self.get_program(), data_type.as_ref(), ordinal, self.get_address())
            .map_err(InvalidDataTypeException::with_message)
    }

    fn component_map_address(&mut self, ordinal: i32, count: i32) -> Result<Option<Address>, InvalidDataTypeException> {
        self.check_validity()?;
        let data_type = self.data_type_or_err()?;
        let map_address = ehdata_type_utilities::get_address(self.get_program(), data_type.as_ref(), ordinal, self.get_address())
            .map_err(InvalidDataTypeException::with_message)?;
        Ok(self.get_adjusted_address(map_address, count))
    }

    fn component_address(&mut self, ordinal: i32) -> Result<Address, InvalidDataTypeException> {
        self.check_validity()?;
        let data_type = self.data_type_or_err()?;
        ehdata_type_utilities::get_component_address(data_type.as_ref(), ordinal, self.get_address()).map_err(InvalidDataTypeException::with_message)
    }

    /// `getUnwindCount()`: the number of unwind map entries.
    ///
    /// # Errors
    /// `InvalidDataTypeException` if valid `FuncInfo` data can't be created at the model's address.
    pub fn get_unwind_count(&mut self) -> Result<i32, InvalidDataTypeException> {
        // component 1 is number of unwind records
        self.component_count(MAX_STATE_ORDINAL)
    }

    /// `getUnwindMapAddress()`: the address of the unwind map, if there is one.
    ///
    /// # Errors
    /// `InvalidDataTypeException` if valid `FuncInfo` data can't be created at the model's address.
    pub fn get_unwind_map_address(&mut self) -> Result<Option<Address>, InvalidDataTypeException> {
        // component 2 is UnwindMap pointer or displacement
        let count = self.get_unwind_count()?;
        self.component_map_address(UNWIND_MAP_ORDINAL, count)
    }

    /// `getComponentAddressOfUnwindMapAddress()`.
    ///
    /// # Errors
    /// `InvalidDataTypeException` if valid `FuncInfo` data can't be created at the model's address.
    pub fn get_component_address_of_unwind_map_address(&mut self) -> Result<Address, InvalidDataTypeException> {
        self.component_address(UNWIND_MAP_ORDINAL)
    }

    /// `getTryBlockModel()`: the model of the try block map (made on first use), which may be
    /// invalid; `None` when there is no try block map.
    ///
    /// # Errors
    /// `InvalidDataTypeException` if valid `FuncInfo` data can't be created at the model's address.
    pub fn get_try_block_model(&mut self) -> Result<Option<&mut EhTryBlockModel>, InvalidDataTypeException> {
        self.check_validity()?;
        if self.try_block_model.is_none() {
            let count = self.get_try_block_count()?;
            let Some(address) = self.get_try_block_map_address()? else { return Ok(None) };
            self.try_block_model = Some(EhTryBlockModel::new(self.get_program(), count, address, self.get_validation_options().clone()));
        }
        Ok(self.try_block_model.as_mut())
    }

    /// `getTryBlockCount()`: the number of try block map entries.
    ///
    /// # Errors
    /// `InvalidDataTypeException` if valid `FuncInfo` data can't be created at the model's address.
    pub fn get_try_block_count(&mut self) -> Result<i32, InvalidDataTypeException> {
        // component 3 is number of try block records
        self.component_count(TRY_BLOCK_COUNT_ORDINAL)
    }

    /// `getTryBlockMapAddress()`: the address of the try block map, if there is one.
    ///
    /// # Errors
    /// `InvalidDataTypeException` if valid `FuncInfo` data can't be created at the model's address.
    pub fn get_try_block_map_address(&mut self) -> Result<Option<Address>, InvalidDataTypeException> {
        // component 4 is TryBlockMap pointer or displacement
        let count = self.get_try_block_count()?;
        self.component_map_address(TRY_BLOCK_MAP_ORDINAL, count)
    }

    /// `getComponentAddressOfTryBlockMapAddress()`.
    ///
    /// # Errors
    /// `InvalidDataTypeException` if valid `FuncInfo` data can't be created at the model's address.
    pub fn get_component_address_of_try_block_map_address(&mut self) -> Result<Address, InvalidDataTypeException> {
        self.component_address(TRY_BLOCK_MAP_ORDINAL)
    }

    /// `getIPToStateModel()`: the model of the IP to state map (made on first use), which may be
    /// invalid; `None` when there is no such map.
    ///
    /// # Errors
    /// `InvalidDataTypeException` if valid `FuncInfo` data can't be created at the model's address.
    pub fn get_ip_to_state_model(&mut self) -> Result<Option<&mut EhIpToStateModel>, InvalidDataTypeException> {
        self.check_validity()?;
        if self.ip_to_state_model.is_none() {
            let count = self.get_ip_to_state_count()?;
            let Some(address) = self.get_ip_to_state_map_address()? else { return Ok(None) };
            self.ip_to_state_model = Some(EhIpToStateModel::new(self.get_program(), count, address, self.get_validation_options().clone()));
        }
        Ok(self.ip_to_state_model.as_mut())
    }

    /// `getIPToStateCount()`: the number of IP to state map entries.
    ///
    /// # Errors
    /// `InvalidDataTypeException` if valid `FuncInfo` data can't be created at the model's address.
    pub fn get_ip_to_state_count(&mut self) -> Result<i32, InvalidDataTypeException> {
        // component 5 is number of IP to State records
        self.component_count(IP_TO_STATE_COUNT_ORDINAL)
    }

    /// `getIPToStateMapAddress()`: the address of the IP to state map, if there is one.
    ///
    /// # Errors
    /// `InvalidDataTypeException` if valid `FuncInfo` data can't be created at the model's address.
    pub fn get_ip_to_state_map_address(&mut self) -> Result<Option<Address>, InvalidDataTypeException> {
        // component 6 is IPToStateMap pointer or displacement
        let count = self.get_ip_to_state_count()?;
        self.component_map_address(IP_TO_STATE_MAP_ORDINAL, count)
    }

    /// `getComponentAddressOfIPToStateMapAddress()`.
    ///
    /// # Errors
    /// `InvalidDataTypeException` if valid `FuncInfo` data can't be created at the model's address.
    pub fn get_component_address_of_ip_to_state_map_address(&mut self) -> Result<Address, InvalidDataTypeException> {
        self.component_address(IP_TO_STATE_MAP_ORDINAL)
    }

    /// `getUnwindHelpDisplacement()`: the UnwindHelp displacement.
    ///
    /// # Errors
    /// `UndefinedValueException` if this `FuncInfo` doesn't specify it (a 32-bit program);
    /// `InvalidDataTypeException` if valid `FuncInfo` data can't be created at the model's address.
    pub fn get_unwind_help_displacement(&mut self) -> Result<i32, FuncInfoError> {
        self.check_validity()?;
        if self.base().is_relative() {
            // component 7 is UnwindHelp pointer or displacement
            return Ok(self.component_count(7)?);
        }
        Err(UndefinedValueException::with_message("No UnwindHelp displacement, since it isn't defined for this program.").into())
    }

    /// `getComponentAddressOfUnwindHelpAddress()`.
    ///
    /// # Errors
    /// `UndefinedValueException` if this `FuncInfo` doesn't specify it (a 32-bit program);
    /// `InvalidDataTypeException` if valid `FuncInfo` data can't be created at the model's address.
    pub fn get_component_address_of_unwind_help_address(&mut self) -> Result<Address, FuncInfoError> {
        self.check_validity()?;
        if self.base().is_relative() {
            return Ok(self.component_address(7)?);
        }
        Err(UndefinedValueException::with_message("No UnwindHelp address, since it isn't defined for this program.").into())
    }

    /// `getESTypeListModel()`: the model of the ES type list (made on first use), which may be invalid.
    ///
    /// # Errors
    /// `UndefinedValueException` if this `FuncInfo` doesn't specify the ES type list;
    /// `InvalidDataTypeException` if valid `FuncInfo` data can't be created at the model's address.
    pub fn get_es_type_list_model(&mut self) -> Result<&mut EhEsTypeListModel, FuncInfoError> {
        self.check_validity()?;
        if self.es_type_list_model.is_none() {
            let Some(address) = self.get_es_type_list_address()? else {
                return Err(UndefinedValueException::with_message(format!(
                    "{} at {} doesn't specify an {} address.",
                    DATA_TYPE_NAME,
                    self.get_address(),
                    crate::app::cmd::data::exception_handling::eh_es_type_list_model::DATA_TYPE_NAME
                ))
                .into());
            };
            self.es_type_list_model = Some(EhEsTypeListModel::new(self.get_program(), address, self.get_validation_options().clone()));
        }
        Ok(self.es_type_list_model.as_mut().expect("the model was just made"))
    }

    /// `getESTypeListAddress()`: the address of the ES type list, if there is one.
    ///
    /// # Errors
    /// `UndefinedValueException` if this isn't a version 2 or 3 `FuncInfo`;
    /// `InvalidDataTypeException` if valid `FuncInfo` data can't be created at the model's address.
    pub fn get_es_type_list_address(&mut self) -> Result<Option<Address>, FuncInfoError> {
        self.check_validity()?;
        if self.is_v2 || self.is_v3 {
            // component 7 or 8 is ESTypeList pointer or displacement
            let ordinal = if self.base().is_relative() { 8 } else { 7 };
            return Ok(self.component_map_address(ordinal, 0)?);
        }
        Err(UndefinedValueException::with_message("No ESTypeList address, since not a version 2 or 3 FuncInfo structure.").into())
    }

    /// `getComponentAddressOfESTypeListAddress()`.
    ///
    /// # Errors
    /// `UndefinedValueException` if this isn't a version 2 or 3 `FuncInfo`;
    /// `InvalidDataTypeException` if valid `FuncInfo` data can't be created at the model's address.
    pub fn get_component_address_of_es_type_list_address(&mut self) -> Result<Address, FuncInfoError> {
        self.check_validity()?;
        if self.is_v2 || self.is_v3 {
            let ordinal = if self.base().is_relative() { 8 } else { 7 };
            return Ok(self.component_address(ordinal)?);
        }
        Err(UndefinedValueException::with_message("No ESTypeList address, since not a version 2 or 3 FuncInfo structure.").into())
    }

    /// `getEHFlags()`: the EH flags.
    ///
    /// # Errors
    /// `UndefinedValueException` if this isn't a version 3 `FuncInfo`;
    /// `InvalidDataTypeException` if valid `FuncInfo` data can't be created at the model's address.
    pub fn get_eh_flags(&mut self) -> Result<i32, FuncInfoError> {
        self.check_validity()?;
        if self.is_v3 {
            // component 8 or 9 is EH flags
            let ordinal = if self.base().is_relative() { 9 } else { 8 };
            return Ok(self.component_count(ordinal)?);
        }
        Err(UndefinedValueException::with_message("No EH Flags, since not a version 3 FuncInfo structure.").into())
    }

    /// `getEHTryBlockModel()`: the try block model made so far, or `None` (also when the model is
    /// not valid).
    pub fn get_eh_try_block_model(&mut self) -> Option<&EhTryBlockModel> {
        self.check_validity().ok()?;
        self.try_block_model.as_ref()
    }

    /// `getEHUnwindModel()`: the unwind model made so far, or `None` (also when the model is not valid).
    pub fn get_eh_unwind_model(&mut self) -> Option<&EhUnwindModel> {
        self.check_validity().ok()?;
        self.unwind_model.as_ref()
    }

    /// `getEHIPToStateModel()`: the IP to state model made so far, or `None` (also when the model
    /// is not valid).
    pub fn get_eh_ip_to_state_model(&mut self) -> Option<&EhIpToStateModel> {
        self.check_validity().ok()?;
        self.ip_to_state_model.as_ref()
    }

    /// `getEHESTypeListModel()`: the ES type list model made so far, or `None` (also when the
    /// model is not valid).
    pub fn get_eh_es_type_list_model(&mut self) -> Option<&EhEsTypeListModel> {
        self.check_validity().ok()?;
        self.es_type_list_model.as_ref()
    }
}

impl std::fmt::Display for EhFunctionInfoModel {
    /// `toString()`: information about the function information at this model's address.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "EHFunctionInfo")?;
        writeln!(f, "    Program: {}", self.get_program().get_name())?;
        writeln!(f, "    Address: {}", self.get_address())?;
        writeln!(f, "    fitsInSingleMemoryBlock: {}", self.fits_in_single_memory_block())?;
        writeln!(f, "    isRelative: {}", self.base().is_relative())?;
        writeln!(f, "    defaultPointerSize: {}", self.base().default_pointer_size())?;
        writeln!(f, "    magicNum: 0x{:x}", self.magic_num)?;
        writeln!(f, "    bbtFlags: 0x{:x}", self.bbt_flags)?;
        if let Some(data_type) = self.get_data_type() {
            writeln!(f)?;
            writeln!(f, "{}", data_type.get_name())?;
        }
        Ok(())
    }
}

impl CreateDataTypeModel for EhFunctionInfoModel {
    fn base(&self) -> &ModelBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut ModelBase {
        &mut self.base
    }

    fn get_name(&self) -> &'static str {
        DATA_TYPE_NAME
    }

    /// The `FuncInfo` structure for the model's version, or `None` when the model doesn't have a
    /// valid magic number.
    fn get_data_type(&self) -> Option<Arc<dyn DataType>> {
        self.data_type.get_or_init(|| self.do_get_data_type()).clone()
    }

    fn get_data_type_length(&self) -> i32 {
        self.data_type_length
    }

    /// Can't create the data type since don't know its size without a valid magic number.
    fn check_data_type(&self) -> Result<(), InvalidDataTypeException> {
        if !self.has_valid_magic_num() {
            return Err(InvalidDataTypeException::with_message(format!(
                "{} @ {} doesn't have a valid magic number.",
                self.get_name(),
                self.get_address()
            )));
        }
        Ok(())
    }

    /// Whether the memory at the address appears to be a valid location for a function information
    /// data type.
    fn validate_model_specific_info(&mut self) -> Result<(), InvalidDataTypeException> {
        if !self.has_valid_magic_num() {
            return Err(InvalidDataTypeException::with_message(format!(
                "{} data type must contain a valid magic number, but doesn't at {}.",
                self.get_name(),
                self.get_address()
            )));
        }
        let unwind_count = self.get_unwind_count()?;
        let try_block_count = self.get_try_block_count()?;
        let ip_to_state_count = self.get_ip_to_state_count()?;
        // Does at least one of our maps have a count.
        if unwind_count == 0 && try_block_count == 0 && ip_to_state_count == 0 {
            return Err(InvalidDataTypeException::with_message(format!("{} data type doesn't have any map data.", self.get_name())));
        }
        // Are the pointers or displacements to valid addresses.
        let unwind_map = self.get_unwind_map_address()?;
        if !self.is_valid_map(unwind_count, unwind_map.as_ref()) {
            return Err(InvalidDataTypeException::with_message(format!(
                "{} data type at {} doesn't have a valid unwind map.",
                self.get_name(),
                self.get_address()
            )));
        }
        let try_block_map = self.get_try_block_map_address()?;
        if !self.is_valid_map(try_block_count, try_block_map.as_ref()) {
            return Err(InvalidDataTypeException::with_message(format!(
                "{} data type at {} doesn't have a valid try block map.",
                self.get_name(),
                self.get_address()
            )));
        }
        let ip_to_state_map = self.get_ip_to_state_map_address()?;
        if !self.is_valid_map(ip_to_state_count, ip_to_state_map.as_ref()) {
            return Err(InvalidDataTypeException::with_message(format!(
                "{} data type at {} doesn't have a valid IP to state map.",
                self.get_name(),
                self.get_address()
            )));
        }
        if self.is_v2 || self.is_v3 {
            // an `UndefinedValueException` here is a bug in this class's code
            let es_type_list_address = match self.get_es_type_list_address() {
                Ok(address) => address,
                Err(FuncInfoError::Invalid(e)) => return Err(e),
                Err(FuncInfoError::Undefined(e)) => panic!("{e}"),
            };
            if let Some(es_type_list_address) = es_type_list_address {
                if !self.is_valid_map(1, Some(&es_type_list_address)) {
                    return Err(InvalidDataTypeException::with_message(format!(
                        "{} data type at {} doesn't have a valid type list reference.",
                        self.get_name(),
                        self.get_address()
                    )));
                }
            }
        }
        Ok(())
    }
}
