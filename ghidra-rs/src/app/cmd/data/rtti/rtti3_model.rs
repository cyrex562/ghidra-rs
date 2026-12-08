//! Port of `ghidra.app.cmd.data.rtti.Rtti3Model`: the RTTI3 `RTTIClassHierarchyDescriptor`, which
//! gives the number of base classes of a class and points at the array of them (RTTI2).
//!
//! Java builds `RTTIClassHierarchyDescriptor` and `RTTIBaseClassDescriptor` pointing at each other
//! (the descriptor's base class array entries point at the base class descriptor, whose
//! `pClassHierarchyDescriptor` points back at the descriptor). The data types here are values
//! that are built, not mutated into a cycle, so the back pointer of the base class descriptor
//! below a class hierarchy descriptor is the plain `Rtti1Model.getSimpleDataType` one (a default
//! pointer, or an `ibo32`). The two types keep the names and lengths Java gives them.

use std::cell::OnceCell;
use std::sync::Arc;

use crate::app::cmd::data::abstract_create_data_type_model::{CreateDataTypeModel, ModelBase};
use crate::app::cmd::data::ehdata_type_utilities;
use crate::app::cmd::data::rtti::abstract_create_rtti_data_model::CreateRttiDataModel;
use crate::app::cmd::data::rtti::rtti1_model;
use crate::app::cmd::data::rtti::rtti2_model::{self, Rtti2Model};
use crate::app::cmd::data::type_descriptor_model::TypeDescriptorModel;
use crate::app::util::datatype::microsoft::data_validation_options::DataValidationOptions;
use crate::app::util::datatype::microsoft::ms_data_type_utils;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::data::category_path::ROOT;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::dword_data_type::DWordDataType;
use crate::program::model::data::ibo32_data_type::IBO32DataType;
use crate::program::model::data::invalid_data_type_exception::InvalidDataTypeException;
use crate::program::model::data::typedef_data_type::TypedefDataType;
use crate::program::seam_stubs::share_data_type;

/// `Rtti3Model.DATA_TYPE_NAME`.
pub const DATA_TYPE_NAME: &str = "RTTIClassHierarchyDescriptor";
const STRUCTURE_NAME: &str = "_s__RTTIClassHierarchyDescriptor";
const SIGNATURE_ORDINAL: i32 = 0;
const ATTRIBUTES_ORDINAL: i32 = 1;
const NUM_BASES_OFFSET: i32 = 8;
const BASE_ARRAY_PTR_OFFSET: i32 = 12;
const MAX_RTTI_1_COUNT: i32 = 1000;

/// The typedef `RTTIClassHierarchyDescriptor` of the structure whose `pBaseClassArray` is
/// `base_class_array_ref`.
fn class_hierarchy_descriptor(base_class_array_ref: Arc<dyn DataType>) -> Arc<dyn DataType> {
    // the caller supplies the program-independent parts; see `get_simple_data_type`
    let mut structure = ms_data_type_utils::get_aligned_pack4_structure(ROOT.clone(), STRUCTURE_NAME);
    let dword = DWordDataType::data_type();
    ms_data_type_utils::add_component(&mut structure, &dword, "signature", None);
    ms_data_type_utils::add_component(&mut structure, &dword, "attributes", Some("bit flags"));
    ms_data_type_utils::add_component(&mut structure, &dword, "numBaseClasses", Some("number of base classes (i.e. rtti1Count)"));
    ms_data_type_utils::add_component(&mut structure, &base_class_array_ref, "pBaseClassArray", Some("ref to BaseClassArray (RTTI 2)"));
    Arc::new(TypedefDataType::new(ROOT.clone(), DATA_TYPE_NAME, Arc::new(structure)).expect("a typedef of a structure is valid"))
}

/// A reference (an `ibo32` pointer typedef in a 64-bit program, a pointer otherwise) to `entry`.
fn base_class_array_reference(program: &ProgramDB, entry: Arc<dyn DataType>) -> Arc<dyn DataType> {
    if ms_data_type_utils::is_64_bit(program) {
        Arc::new(IBO32DataType::create_ibo32_pointer_typedef(Some(share_data_type(&entry))))
    } else {
        ms_data_type_utils::pointer_to(program, Some(entry))
    }
}

/// `getSimpleDataType(Program)`: the class hierarchy descriptor whose base class array entries are
/// plain references.
pub fn get_simple_data_type(program: &ProgramDB) -> Arc<dyn DataType> {
    let rtti2_entry = rtti2_model::get_simple_individual_entry_data_type(program);
    class_hierarchy_descriptor(base_class_array_reference(program, rtti2_entry))
}

/// `getDataType(Program)`: the class hierarchy descriptor whose base class array entries point at
/// the base class descriptors (see the module docs for the back pointer).
pub fn get_data_type_for(program: &ProgramDB) -> Arc<dyn DataType> {
    let rtti1 = rtti1_model::get_simple_data_type(program);
    let individual_entry = rtti2_model::get_individual_entry_data_type(program, rtti1);
    let descriptor = class_hierarchy_descriptor(base_class_array_reference(program, individual_entry));
    ms_data_type_utils::get_matching_data_type(program, descriptor)
}

/// The model of one `RTTIClassHierarchyDescriptor` (RTTI3).
pub struct Rtti3Model {
    base: ModelBase,
    data_type: OnceCell<Option<Arc<dyn DataType>>>,
    rtti2_model: Option<Rtti2Model>,
}

impl Rtti3Model {
    /// Port of the constructor.
    pub fn new(program: &ProgramDB, rtti3_address: Address, validation_options: DataValidationOptions) -> Self {
        Rtti3Model {
            base: ModelBase::new(program, 1, rtti3_address, validation_options),
            data_type: OnceCell::new(),
            rtti2_model: None,
        }
    }

    fn integer_component(&mut self, ordinal: i32) -> Result<i32, InvalidDataTypeException> {
        self.check_validity()?;
        let data_type = self.get_data_type().ok_or_else(|| InvalidDataTypeException::with_message("No data type."))?;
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

    /// `getAttributes()`.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid.
    pub fn get_attributes(&mut self) -> Result<i32, InvalidDataTypeException> {
        self.integer_component(ATTRIBUTES_ORDINAL)
    }

    /// `getRtti1Count()`: the number of base classes.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid.
    pub fn get_rtti1_count(&mut self) -> Result<i32, InvalidDataTypeException> {
        self.check_validity()?;
        Ok(Self::get_rtti1_count_at(self.get_program(), self.get_address()))
    }

    /// `getRtti1Count(Program, Address)`: the base class count held by the RTTI3 at `rtti3_address`
    /// (zero when it cannot be read).
    pub fn get_rtti1_count_at(program: &ProgramDB, rtti3_address: &Address) -> i32 {
        let Some(memory) = crate::program::model::listing::Program::get_memory(program) else { return 0 };
        let Ok(count_address) = rtti3_address.add(i64::from(NUM_BASES_OFFSET)) else { return 0 };
        ms_data_type_utils::read_i32(memory.as_ref(), &count_address).unwrap_or(0)
    }

    /// `getRtti2Address()`: where the base class array is.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid.
    pub fn get_rtti2_address(&mut self) -> Result<Option<Address>, InvalidDataTypeException> {
        self.check_validity()?;
        Ok(Self::get_rtti2_address_at(self.get_program(), self.get_address()))
    }

    fn get_rtti2_address_at(program: &ProgramDB, rtti3_address: &Address) -> Option<Address> {
        let memory = crate::program::model::listing::Program::get_memory(program)?;
        let component_address = rtti3_address.add(i64::from(BASE_ARRAY_PTR_OFFSET)).ok()?;
        let pointed_to = ms_data_type_utils::get_referenced_address(program, &component_address)?;
        memory.contains(&pointed_to).then_some(pointed_to)
    }

    /// `getBaseClassTypes()`.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when a model is not valid.
    pub fn get_base_class_types(&mut self) -> Result<Vec<String>, InvalidDataTypeException> {
        self.check_validity()?;
        match &mut self.rtti2_model {
            Some(rtti2) => rtti2.get_base_class_types(),
            None => Ok(Vec::new()),
        }
    }

    /// `getRtti0Model()`: the type descriptor of the class (that of its first base class entry).
    ///
    /// # Errors
    /// `InvalidDataTypeException` when a model is not valid.
    pub fn get_rtti0_model(&mut self) -> Result<Option<&mut TypeDescriptorModel>, InvalidDataTypeException> {
        self.check_validity()?;
        match &mut self.rtti2_model {
            Some(rtti2) => rtti2.get_rtti0_model(),
            None => Ok(None),
        }
    }

    /// `getRtti2Model()`.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid.
    pub fn get_rtti2_model(&mut self) -> Result<Option<&mut Rtti2Model>, InvalidDataTypeException> {
        self.check_validity()?;
        Ok(self.rtti2_model.as_mut())
    }
}

impl CreateDataTypeModel for Rtti3Model {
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
        let rtti1_count = Self::get_rtti1_count_at(&program, self.get_address());
        if rtti1_count < 1 || rtti1_count > MAX_RTTI_1_COUNT {
            // For now assume we shouldn't be seeing more than 1000 pointers in RTTI2.
            return Err(InvalidDataTypeException::with_message(format!(
                "{} data type at {} doesn't have a valid {} count.",
                DATA_TYPE_NAME,
                self.get_address(),
                rtti1_model::DATA_TYPE_NAME
            )));
        }
        let options = self.base.validation_options().clone();
        let validate_referred_to_data = options.should_validate_referred_to_data();
        let Some(rtti2_address) = Self::get_rtti2_address_at(&program, self.get_address()) else {
            return Err(InvalidDataTypeException::with_message(format!(
                "{} data type at {} doesn't refer to a valid location for the {}.",
                DATA_TYPE_NAME,
                self.get_address(),
                rtti2_model::DATA_TYPE_NAME
            )));
        };
        let mut rtti2_model = Rtti2Model::new(&program, rtti1_count, rtti2_address.clone(), options);
        if validate_referred_to_data {
            rtti2_model.validate()?;
        } else if !rtti2_model.is_loaded_and_initialized_address() {
            return Err(InvalidDataTypeException::with_message(format!(
                "Data referencing {} data type isn't a loaded and initialized address {}.",
                rtti2_model.get_name(),
                rtti2_address
            )));
        }
        self.rtti2_model = Some(rtti2_model);
        Ok(())
    }

    fn get_data_type(&self) -> Option<Arc<dyn DataType>> {
        self.data_type.get_or_init(|| Some(get_data_type_for(self.get_program()))).clone()
    }

    fn get_data_type_length(&self) -> i32 {
        self.get_data_type().map_or(0, |dt| dt.get_length())
    }
}

impl CreateRttiDataModel for Rtti3Model {
    fn refers_to_rtti0(&mut self, rtti0_address: &Address) -> bool {
        if self.check_validity().is_err() {
            return false;
        }
        match &mut self.rtti2_model {
            Some(rtti2) => rtti2.refers_to_rtti0(rtti0_address),
            None => false,
        }
    }
}
