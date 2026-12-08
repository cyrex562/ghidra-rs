//! Port of `ghidra.app.cmd.data.exceptionhandling.EHIPToStateModel`: the model of a map of
//! Microsoft exception handling `IPToStateMapEntry`s, which map an instruction pointer to the
//! state the function is in there.

use std::cell::OnceCell;
use std::sync::Arc;

use crate::app::cmd::data::abstract_create_data_type_model::{CreateDataTypeModel, ModelBase};
use crate::app::cmd::data::ehdata_type_utilities;
use crate::app::util::datatype::microsoft::data_validation_options::DataValidationOptions;
use crate::app::util::datatype::microsoft::ms_data_type_utils;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::data::category_path::{CategoryPath, ROOT};
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::ibo32_data_type::IBO32DataType;
use crate::program::model::data::invalid_data_type_exception::InvalidDataTypeException;
use crate::program::model::data::typedef_data_type::TypedefDataType;
use crate::program::model::data::unsigned_long_data_type::UnsignedLongDataType;
use crate::program::model::scalar::Scalar;

/// `EHIPToStateModel.DATA_TYPE_NAME`.
pub const DATA_TYPE_NAME: &str = "IPToStateMapEntry";
const STRUCTURE_NAME: &str = "_s_IPToStateMapEntry";
const IP_ORDINAL: i32 = 0;
const STATE_ORDINAL: i32 = 1;

/// The instruction pointer of an entry: an address when the entry holds a displacement from the
/// image base, a scalar (a `ULONG`) when it holds an absolute value.
#[derive(Debug, Clone, PartialEq)]
pub enum IpValue {
    /// The address (`None` for a map that is not used).
    Address(Option<Address>),
    /// The value of the `ULONG`.
    Scalar(Scalar),
}

/// The model of a map of `IPToStateMapEntry`s.
pub struct EhIpToStateModel {
    base: ModelBase,
    data_type: OnceCell<Arc<dyn DataType>>,
}

impl EhIpToStateModel {
    /// Port of the constructor: the model of `ip_to_state_count` entries at `ip_to_state_map_address`.
    pub fn new(
        program: &ProgramDB,
        ip_to_state_count: i32,
        ip_to_state_map_address: Address,
        validation_options: DataValidationOptions,
    ) -> Self {
        EhIpToStateModel {
            base: ModelBase::new(program, ip_to_state_count, ip_to_state_map_address, validation_options),
            data_type: OnceCell::new(),
        }
    }

    /// `getDataType(Program)`: the `IPToStateMapEntry` structure for `program`.
    pub fn get_data_type_for(program: &ProgramDB) -> Arc<dyn DataType> {
        let is_relative = ModelBase::is_relative_for(program);
        let mut structure = ms_data_type_utils::get_aligned_pack4_structure(ROOT.clone(), STRUCTURE_NAME);
        // comps[0]
        let ip: Arc<dyn DataType> = if is_relative {
            Arc::new(IBO32DataType::new())
        } else {
            let dword: Arc<dyn DataType> = Arc::new(
                TypedefDataType::new(
                    CategoryPath::parse("/WinDef.h").expect("a valid category path"),
                    "DWORD",
                    Arc::new(UnsignedLongDataType::new(None)) as Arc<dyn DataType>,
                )
                .expect("a typedef of unsigned long is valid"),
            );
            Arc::new(
                TypedefDataType::new(CategoryPath::parse("/wtypes.h").expect("a valid category path"), "ULONG", dword)
                    .expect("a typedef of a typedef is valid"),
            )
        };
        ms_data_type_utils::add_component(&mut structure, &ip, "Ip", None);
        // comps[1]
        let eh_state = ms_data_type_utils::get_eh_state_data_type(program);
        ms_data_type_utils::add_component(&mut structure, &eh_state, "state", None);
        let typedef = TypedefDataType::new(ROOT.clone(), DATA_TYPE_NAME, Arc::new(structure)).expect("a typedef of a structure is valid");
        ms_data_type_utils::get_matching_data_type(program, Arc::new(typedef))
    }

    fn data_type_or_err(&self) -> Result<Arc<dyn DataType>, InvalidDataTypeException> {
        self.get_data_type().ok_or_else(|| InvalidDataTypeException::with_message("No data type."))
    }

    /// `getIP(int)`: the IP of the entry, as an address or (an absolute value) a scalar.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid or the ordinal is out of range.
    pub fn get_ip(&mut self, ip_to_state_entry_ordinal: i32) -> Result<IpValue, InvalidDataTypeException> {
        self.check_validity_ordinal(ip_to_state_entry_ordinal)?;
        let data_type = self.data_type_or_err()?;
        let address = self.get_specific_address(ip_to_state_entry_ordinal, data_type.as_ref())?;
        if self.base().is_relative() {
            // displacement
            let reference = ehdata_type_utilities::get_address(self.get_program(), data_type.as_ref(), IP_ORDINAL, &address)
                .map_err(InvalidDataTypeException::with_message)?;
            return Ok(IpValue::Address(self.get_adjusted_address(reference, 0)));
        }
        // ULONG
        let scalar = ehdata_type_utilities::get_scalar_value(self.get_program(), data_type.as_ref(), IP_ORDINAL, &address)
            .map_err(InvalidDataTypeException::with_message)?;
        Ok(IpValue::Scalar(scalar))
    }

    /// `getComponentAddressOfIPAddress(int)`.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid or the ordinal is out of range.
    pub fn get_component_address_of_ip_address(&mut self, ip_to_state_entry_ordinal: i32) -> Result<Address, InvalidDataTypeException> {
        self.check_validity_ordinal(ip_to_state_entry_ordinal)?;
        let data_type = self.data_type_or_err()?;
        let address = self.get_specific_address(ip_to_state_entry_ordinal, data_type.as_ref())?;
        ehdata_type_utilities::get_component_address(data_type.as_ref(), IP_ORDINAL, &address).map_err(InvalidDataTypeException::with_message)
    }

    /// `getState(int)`: the state value of the entry.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid or the ordinal is out of range.
    pub fn get_state(&mut self, ip_to_state_entry_ordinal: i32) -> Result<i32, InvalidDataTypeException> {
        self.check_validity_ordinal(ip_to_state_entry_ordinal)?;
        let data_type = self.data_type_or_err()?;
        let address = self.get_specific_address(ip_to_state_entry_ordinal, data_type.as_ref())?;
        ehdata_type_utilities::get_eh_state_value(self.get_program(), data_type.as_ref(), STATE_ORDINAL, &address)
            .map_err(InvalidDataTypeException::with_message)
    }
}

impl CreateDataTypeModel for EhIpToStateModel {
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

    /// Does each IP to State map entry refer to a valid address for the IP?
    fn validate_model_specific_info(&mut self) -> Result<(), InvalidDataTypeException> {
        for ip_to_state_ordinal in 0..self.get_count() {
            if let IpValue::Address(Some(ip_address)) = self.get_ip(ip_to_state_ordinal)? {
                if !ehdata_type_utilities::is_valid_address(self.get_program(), &ip_address) {
                    return Err(InvalidDataTypeException::with_message(format!(
                        "{} data type at {} doesn't refer to a valid location for the IP.",
                        self.get_name(),
                        self.get_address()
                    )));
                }
            }
        }
        Ok(())
    }
}
