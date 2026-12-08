//! Port of `ghidra.app.cmd.data.rtti.Rtti4Model`: the RTTI4 `RTTICompleteObjectLocator`, which a
//! class's vftable points back at through the pointer just before it.

use std::cell::OnceCell;
use std::sync::Arc;

use crate::app::cmd::data::abstract_create_data_type_model::{CreateDataTypeModel, ModelBase};
use crate::app::cmd::data::ehdata_type_utilities;
use crate::app::cmd::data::rtti::abstract_create_rtti_data_model::CreateRttiDataModel;
use crate::app::cmd::data::rtti::rtti3_model::{self, Rtti3Model};
use crate::app::cmd::data::type_descriptor_model::TypeDescriptorModel;
use crate::app::util::datatype::microsoft::data_validation_options::DataValidationOptions;
use crate::app::util::datatype::microsoft::ms_data_type_utils;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::data::category_path::ROOT;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::dword_data_type::DWordDataType;
use crate::program::model::data::invalid_data_type_exception::InvalidDataTypeException;
use crate::program::model::data::typedef_data_type::TypedefDataType;

/// `Rtti4Model.DATA_TYPE_NAME`.
pub const DATA_TYPE_NAME: &str = "RTTICompleteObjectLocator";
const STRUCTURE_NAME: &str = "_s__RTTICompleteObjectLocator";
const SIGNATURE_ORDINAL: i32 = 0;
const VB_TABLE_OFFSET_ORDINAL: i32 = 1;
const CONSTRUCTOR_DISP_OFFSET_ORDINAL: i32 = 2;
const SIGNATURE_OFFSET: i32 = 0;
const VB_TABLE_OFFSET_OFFSET: i32 = 4;
const CONSTRUCTOR_DISP_OFFSET_OFFSET: i32 = 8;
const RTTI_0_PTR_OFFSET: i32 = 12;
const RTTI_3_PTR_OFFSET: i32 = 16;

/// The model of one `RTTICompleteObjectLocator` (RTTI4).
pub struct Rtti4Model {
    base: ModelBase,
    data_type: OnceCell<Option<Arc<dyn DataType>>>,
    rtti0_model: Option<TypeDescriptorModel>,
    rtti3_model: Option<Rtti3Model>,
}

impl Rtti4Model {
    /// Port of the constructor.
    pub fn new(program: &ProgramDB, rtti4_address: Address, validation_options: DataValidationOptions) -> Self {
        Rtti4Model {
            base: ModelBase::new(program, 1, rtti4_address, validation_options),
            data_type: OnceCell::new(),
            rtti0_model: None,
            rtti3_model: None,
        }
    }

    /// `getDataType(Program)`: the `RTTICompleteObjectLocator` typedef of the structure `_s__RTTICompleteObjectLocator`.
    pub fn get_data_type_for(program: &ProgramDB) -> Arc<dyn DataType> {
        let mut structure = ms_data_type_utils::get_aligned_pack4_structure(ROOT.clone(), STRUCTURE_NAME);
        let dword = DWordDataType::data_type();
        ms_data_type_utils::add_component(&mut structure, &dword, "signature", None);
        ms_data_type_utils::add_component(&mut structure, &dword, "offset", Some("offset of vbtable within class"));
        ms_data_type_utils::add_component(&mut structure, &dword, "cdOffset", Some("constructor displacement offset"));
        let rtti0_ref = ms_data_type_utils::get_reference_data_type(program, Some(TypeDescriptorModel::get_data_type_for(program)));
        ms_data_type_utils::add_component(&mut structure, &rtti0_ref, "pTypeDescriptor", Some("ref to TypeDescriptor (RTTI 0) for class"));
        let rtti3_ref = ms_data_type_utils::get_reference_data_type(program, Some(rtti3_model::get_data_type_for(program)));
        ms_data_type_utils::add_component(&mut structure, &rtti3_ref, "pClassDescriptor", Some("ref to ClassHierarchyDescriptor (RTTI 3)"));
        let typedef = TypedefDataType::new(ROOT.clone(), DATA_TYPE_NAME, Arc::new(structure)).expect("a typedef of a structure is valid");
        ms_data_type_utils::get_matching_data_type(program, Arc::new(typedef))
    }

    /// `getSignatureComponentOffset()`.
    pub fn get_signature_component_offset() -> i32 {
        SIGNATURE_OFFSET
    }

    /// `getVBTableComponentOffset()`.
    pub fn get_vb_table_component_offset() -> i32 {
        VB_TABLE_OFFSET_OFFSET
    }

    /// `getConstructorDisplacementComponentOffset()`.
    pub fn get_constructor_displacement_component_offset() -> i32 {
        CONSTRUCTOR_DISP_OFFSET_OFFSET
    }

    /// `getRtti0PointerComponentOffset()`.
    pub fn get_rtti0_pointer_component_offset() -> i32 {
        RTTI_0_PTR_OFFSET
    }

    /// `getRtti3PointerComponentOffset()`.
    pub fn get_rtti3_pointer_component_offset() -> i32 {
        RTTI_3_PTR_OFFSET
    }

    /// `getRtti0FieldAddress()`.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid.
    pub fn get_rtti0_field_address(&mut self) -> Result<Address, InvalidDataTypeException> {
        self.check_validity()?;
        self.field_address(RTTI_0_PTR_OFFSET)
    }

    /// `getRtti3FieldAddress()`.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid.
    pub fn get_rtti3_field_address(&mut self) -> Result<Address, InvalidDataTypeException> {
        self.check_validity()?;
        self.field_address(RTTI_3_PTR_OFFSET)
    }

    fn field_address(&self, offset: i32) -> Result<Address, InvalidDataTypeException> {
        self.get_address().add(i64::from(offset)).map_err(|_| self.out_of_bounds())
    }

    fn out_of_bounds(&self) -> InvalidDataTypeException {
        InvalidDataTypeException::with_message(format!("{} data type at {} doesn't fit in memory.", DATA_TYPE_NAME, self.get_address()))
    }

    fn integer_component(&mut self, ordinal: i32) -> Result<i32, InvalidDataTypeException> {
        self.check_validity()?;
        let data_type = self.get_data_type().ok_or_else(|| self.out_of_bounds())?;
        ehdata_type_utilities::get_integer_value(self.get_program(), data_type.as_ref(), ordinal, self.get_address())
            .map_err(InvalidDataTypeException::with_message)
    }

    /// `getSignature()`.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid.
    pub fn get_signature(&mut self) -> Result<i32, InvalidDataTypeException> {
        self.integer_component(SIGNATURE_ORDINAL)
    }

    /// `getVbTableOffset()`.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid.
    pub fn get_vb_table_offset(&mut self) -> Result<i32, InvalidDataTypeException> {
        self.integer_component(VB_TABLE_OFFSET_ORDINAL)
    }

    /// `getConstructorOffset()`.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid.
    pub fn get_constructor_offset(&mut self) -> Result<i32, InvalidDataTypeException> {
        self.integer_component(CONSTRUCTOR_DISP_OFFSET_ORDINAL)
    }

    /// `getRtti0Address()`: the address of the type descriptor this refers to.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid.
    pub fn get_rtti0_address(&mut self) -> Result<Option<Address>, InvalidDataTypeException> {
        self.check_validity()?;
        let field = self.field_address(RTTI_0_PTR_OFFSET)?;
        Ok(ms_data_type_utils::get_referenced_address(self.get_program(), &field))
    }

    /// `getRtti3Address()`: the address of the class hierarchy descriptor this refers to.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid.
    pub fn get_rtti3_address(&mut self) -> Result<Option<Address>, InvalidDataTypeException> {
        self.check_validity()?;
        let field = self.field_address(RTTI_3_PTR_OFFSET)?;
        Ok(ms_data_type_utils::get_referenced_address(self.get_program(), &field))
    }

    /// `getBaseClassTypes()`: the demangled names of the base classes.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when a model is not valid.
    pub fn get_base_class_types(&mut self) -> Result<Vec<String>, InvalidDataTypeException> {
        self.check_validity()?;
        match &mut self.rtti3_model {
            Some(rtti3) => rtti3.get_base_class_types(),
            None => Ok(Vec::new()),
        }
    }

    /// `getRtti0Model()`.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid.
    pub fn get_rtti0_model(&mut self) -> Result<Option<&mut TypeDescriptorModel>, InvalidDataTypeException> {
        self.check_validity()?;
        Ok(self.rtti0_model.as_mut())
    }

    /// `getRtti3Model()`.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid.
    pub fn get_rtti3_model(&mut self) -> Result<Option<&mut Rtti3Model>, InvalidDataTypeException> {
        self.check_validity()?;
        Ok(self.rtti3_model.as_mut())
    }
}

impl CreateDataTypeModel for Rtti4Model {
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
        let options = self.base.validation_options().clone();
        let validate_referred_to_data = options.should_validate_referred_to_data();

        let rtti0_comp_address = self.field_address(RTTI_0_PTR_OFFSET)?;
        let Some(rtti0_address) = ms_data_type_utils::get_referenced_address(&*program, &rtti0_comp_address) else {
            return Err(InvalidDataTypeException::with_message(format!(
                "{} data type at {} doesn't refer to a valid location null for the Type Descriptor.",
                DATA_TYPE_NAME, start_address
            )));
        };
        let mut rtti0_model = TypeDescriptorModel::new(&program, rtti0_address.clone(), options.clone());
        if validate_referred_to_data {
            rtti0_model.validate()?;
        } else if !rtti0_model.is_loaded_and_initialized_address() {
            return Err(InvalidDataTypeException::with_message(format!(
                "Data referencing {} data type isn't a loaded and initialized address {}.",
                rtti0_model.get_name(),
                rtti0_address
            )));
        }
        self.rtti0_model = Some(rtti0_model);

        let rtti3_comp_address = self.field_address(RTTI_3_PTR_OFFSET)?;
        let Some(rtti3_address) = ms_data_type_utils::get_referenced_address(&*program, &rtti3_comp_address) else {
            return Err(InvalidDataTypeException::with_message(format!(
                "{} data type at {} doesn't refer to a valid location for the Class Hierarchy Descriptor.",
                DATA_TYPE_NAME, start_address
            )));
        };
        let mut rtti3_model = Rtti3Model::new(&program, rtti3_address.clone(), options);
        if validate_referred_to_data {
            rtti3_model.validate()?;
        } else if !rtti3_model.is_loaded_and_initialized_address() {
            return Err(InvalidDataTypeException::with_message(format!(
                "Data referencing {} data type isn't a loaded and initialized address {}.",
                rtti3_model.get_name(),
                rtti3_address
            )));
        }
        self.rtti3_model = Some(rtti3_model);
        Ok(())
    }

    fn get_data_type(&self) -> Option<Arc<dyn DataType>> {
        self.data_type.get_or_init(|| Some(Self::get_data_type_for(self.get_program()))).clone()
    }

    fn get_data_type_length(&self) -> i32 {
        self.get_data_type().map_or(0, |dt| dt.get_length())
    }
}

impl CreateRttiDataModel for Rtti4Model {
    fn refers_to_rtti0(&mut self, rtti0_address: &Address) -> bool {
        if self.check_validity().is_err() {
            return false;
        }
        match self.get_rtti0_address() {
            Ok(Some(address)) if address == *rtti0_address => {}
            _ => return false,
        }
        match &mut self.rtti3_model {
            Some(rtti3) => rtti3.refers_to_rtti0(rtti0_address),
            None => false,
        }
    }
}
