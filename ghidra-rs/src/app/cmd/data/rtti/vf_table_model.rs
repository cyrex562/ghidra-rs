//! Port of `ghidra.app.cmd.data.rtti.VfTableModel`: a virtual function table, an array of
//! function pointers whose preceding pointer (the "meta" pointer) refers to the class's
//! `RTTICompleteObjectLocator`.

use std::cell::OnceCell;
use std::sync::Arc;

use crate::app::cmd::data::abstract_create_data_type_model::{CreateDataTypeModel, ModelBase};
use crate::app::cmd::data::rtti::rtti4_model::Rtti4Model;
use crate::app::cmd::data::rtti::rtti_util;
use crate::app::cmd::data::type_descriptor_model::TypeDescriptorModel;
use crate::app::util::datatype::microsoft::data_validation_options::DataValidationOptions;
use crate::app::util::datatype::microsoft::ms_data_type_utils;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::data::array_data_type::ArrayDataType;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::invalid_data_type_exception::InvalidDataTypeException;
use crate::program::model::listing::Program;

/// `VfTableModel.DATA_TYPE_NAME`.
pub const DATA_TYPE_NAME: &str = "vftable";

/// The model of one virtual function table.
pub struct VfTableModel {
    base: ModelBase,
    data_type: OnceCell<Option<Arc<dyn DataType>>>,
    rtti4_model: Option<Rtti4Model>,
    element_count: i32,
}

impl VfTableModel {
    /// Port of the constructor: counts the table's entries.
    pub fn new(program: &ProgramDB, vf_table_address: Address, validation_options: DataValidationOptions) -> Self {
        let element_count = rtti_util::get_vf_table_count(program, &vf_table_address);
        let mut base = ModelBase::new(program, 1, vf_table_address, validation_options);
        // the data type is already an array of `elementCount` pointers (Java sets this in getDataType())
        base.set_is_data_type_already_based_on_count(true);
        VfTableModel { base, data_type: OnceCell::new(), rtti4_model: None, element_count }
    }

    /// `getElementCount()`.
    pub fn get_element_count(&self) -> i32 {
        self.element_count
    }

    /// `getVirtualFunctionPointer(int)`: the function the table's entry `table_element_index`
    /// points at.
    pub fn get_virtual_function_pointer(&self, table_element_index: i32) -> Option<Address> {
        let table_address = self.get_address();
        let displacement = i64::from(self.base.default_pointer_size()) * i64::from(table_element_index);
        let address = table_address.add(displacement).ok()?;
        ms_data_type_utils::get_absolute_address(self.get_program(), &address)
    }

    /// `getRtti0Model()`: the type descriptor of the class the table belongs to.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid.
    pub fn get_rtti0_model(&mut self) -> Result<Option<&mut TypeDescriptorModel>, InvalidDataTypeException> {
        self.check_validity()?;
        match &mut self.rtti4_model {
            Some(rtti4) => rtti4.get_rtti0_model(),
            None => Ok(None),
        }
    }

    /// `getMetaAddress()`: the address of the pointer to the `RTTICompleteObjectLocator`.
    pub fn get_meta_address(&self) -> Address {
        self.get_address().subtract_wrap(i64::from(self.base.default_pointer_size()))
    }
}

impl CreateDataTypeModel for VfTableModel {
    fn base(&self) -> &ModelBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut ModelBase {
        &mut self.base
    }

    fn get_name(&self) -> &'static str {
        DATA_TYPE_NAME
    }

    fn validate_model_specific_info(&mut self) -> Result<(), InvalidDataTypeException> {
        let program = self.base.program_arc();
        let start_address = self.get_address().clone();
        let meta_address = self.get_meta_address();
        let Some(rtti4_address) = ms_data_type_utils::get_absolute_address(&*program, &meta_address) else {
            return Err(InvalidDataTypeException::with_message(format!(
                "{} data type at {} doesn't refer to a valid {}.",
                DATA_TYPE_NAME,
                start_address,
                crate::app::cmd::data::rtti::rtti4_model::DATA_TYPE_NAME
            )));
        };
        self.rtti4_model = Some(Rtti4Model::new(&program, rtti4_address, self.base.validation_options().clone()));
        let entry_size = i64::from(Program::get_default_pointer_size(&*program));
        let num_entries = self.element_count;
        if num_entries == 0 {
            return Err(InvalidDataTypeException::with_message(format!(
                "{} data type at {} doesn't have a valid vf table.",
                DATA_TYPE_NAME, start_address
            )));
        }
        let mut vf_table_field_address = Some(start_address.clone());
        let mut ordinal = 0;
        while ordinal < num_entries {
            let Some(field) = vf_table_field_address.clone() else { break };
            if ms_data_type_utils::get_absolute_address(&*program, &field).is_none() {
                return Err(InvalidDataTypeException::with_message(format!(
                    "{} at {} doesn't refer to a valid function.",
                    DATA_TYPE_NAME, start_address
                )));
            }
            match field.add(entry_size) {
                Ok(next) => vf_table_field_address = Some(next),
                Err(_) => {
                    if ordinal < num_entries - 1 {
                        return Err(InvalidDataTypeException::with_message(format!("{} at {} isn't valid.", DATA_TYPE_NAME, start_address)));
                    }
                    break;
                }
            }
            ordinal += 1;
        }
        Ok(())
    }

    fn get_data_type(&self) -> Option<Arc<dyn DataType>> {
        self.data_type
            .get_or_init(|| {
                if self.element_count <= 0 {
                    return None;
                }
                let program = self.get_program();
                let pointer = ms_data_type_utils::pointer_to(program, None);
                let array: Arc<dyn DataType> = Arc::new(
                    ArrayDataType::with_element_length(pointer, self.element_count, self.base.default_pointer_size()).ok()?,
                );
                Some(ms_data_type_utils::get_matching_data_type(program, array))
            })
            .clone()
    }

    fn get_data_type_length(&self) -> i32 {
        self.get_data_type().map_or(0, |dt| dt.get_length())
    }
}
