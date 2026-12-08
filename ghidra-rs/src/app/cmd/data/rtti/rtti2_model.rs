//! Port of `ghidra.app.cmd.data.rtti.Rtti2Model`: the RTTI2 `RTTIBaseClassArray`, the array of
//! references to a class's base class descriptors (RTTI1).

use std::cell::OnceCell;
use std::sync::Arc;

use crate::app::cmd::data::abstract_create_data_type_model::{CreateDataTypeModel, ModelBase};
use crate::app::cmd::data::rtti::abstract_create_rtti_data_model::CreateRttiDataModel;
use crate::app::cmd::data::rtti::rtti1_model::{self, Rtti1Model};
use crate::app::cmd::data::type_descriptor_model::TypeDescriptorModel;
use crate::app::util::datatype::microsoft::data_validation_options::DataValidationOptions;
use crate::app::util::datatype::microsoft::ms_data_type_utils;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSetView};
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::ibo32_data_type::IBO32DataType;
use crate::program::model::data::invalid_data_type_exception::InvalidDataTypeException;
use crate::program::model::listing::Program;
use crate::program::seam_stubs::share_data_type;

/// `Rtti2Model.DATA_TYPE_NAME`.
pub const DATA_TYPE_NAME: &str = "RTTIBaseClassArray";

/// `getIndividualEntryDataType(Program, DataType)`: one entry of the array, a reference to
/// `rtti1_dt` (an `ibo32` pointer typedef in a 64-bit program, a pointer otherwise).
pub fn get_individual_entry_data_type(program: &ProgramDB, rtti1_dt: Arc<dyn DataType>) -> Arc<dyn DataType> {
    if ms_data_type_utils::is_64_bit(program) {
        Arc::new(IBO32DataType::create_ibo32_pointer_typedef(Some(share_data_type(&rtti1_dt))))
    } else {
        ms_data_type_utils::pointer_to(program, Some(rtti1_dt))
    }
}

/// `getSimpleIndividualEntryDataType(Program)`: an entry without a referenced type (`ibo32` in a
/// 64-bit program, a default pointer otherwise).
pub fn get_simple_individual_entry_data_type(program: &ProgramDB) -> Arc<dyn DataType> {
    if ms_data_type_utils::is_64_bit(program) {
        Arc::new(IBO32DataType::new())
    } else {
        ms_data_type_utils::pointer_to(program, None)
    }
}

/// The model of one `RTTIBaseClassArray` (RTTI2).
pub struct Rtti2Model {
    base: ModelBase,
    data_type: OnceCell<Option<Arc<dyn DataType>>>,
    entry_size: i32,
    rtti1_models: Vec<Rtti1Model>,
}

impl Rtti2Model {
    /// Port of the constructor: `rtti1_count` is the number of entries (zero to count them from
    /// memory).
    pub fn new(program: &ProgramDB, rtti1_count: i32, rtti2_address: Address, validation_options: DataValidationOptions) -> Self {
        let mut base = ModelBase::new(program, rtti1_count, rtti2_address, validation_options);
        // the data type is already an array of `count` entries (Java sets this in getDataType())
        base.set_is_data_type_already_based_on_count(true);
        Rtti2Model {
            base,
            data_type: OnceCell::new(),
            entry_size: get_simple_individual_entry_data_type(program).get_length(),
            rtti1_models: Vec::new(),
        }
    }

    /// The array data type for `num_elements` entries.
    fn array_data_type(program: &ProgramDB, rtti1_dt: Arc<dyn DataType>, num_elements: i32) -> Option<Arc<dyn DataType>> {
        if num_elements <= 0 {
            return None; // invalid for rtti 2.
        }
        let individual = get_individual_entry_data_type(program, rtti1_dt);
        Some(ms_data_type_utils::get_matching_data_type(program, ms_data_type_utils::array_of(individual, num_elements)))
    }

    /// `validRefData(Memory, Address)`: whether the entry at `addr` refers into loaded and initialized memory.
    fn valid_ref_data(&self, addr: &Address) -> bool {
        let program = self.base.program();
        let Some(referenced) = ms_data_type_utils::get_referenced_address(program, addr) else { return false };
        let is_64_bit = ms_data_type_utils::is_64_bit(program);
        if is_64_bit && Program::get_image_base(program).as_ref() == Some(&referenced) {
            return false; // zero value.
        }
        if !is_64_bit && referenced.offset() == 0 {
            return false; // zero value.
        }
        self.base.memory().is_some_and(|m| m.get_loaded_and_initialized_address_set().contains(&referenced))
    }

    /// `getNumEntries(Program, Address)`: how many valid entries follow `rtti2_address`.
    fn get_num_entries(&self, rtti2_address: &Address) -> i32 {
        let program = self.base.program_arc();
        let options = self.base.validation_options().clone();
        let validate_referred_to_data = options.should_validate_referred_to_data();
        let mut addr = Some(rtti2_address.clone());
        let mut ordinal = 0;
        while let Some(current) = addr.clone() {
            if !self.valid_ref_data(&current) {
                break;
            }
            let Some(rtti1_address) = ms_data_type_utils::get_referenced_address(&*program, &current) else {
                return ordinal; // It has reached the end.
            };
            let mut rtti1_model = Rtti1Model::new(&program, rtti1_address, options.clone());
            if validate_referred_to_data {
                if rtti1_model.validate().is_err() {
                    return ordinal; // It has reached the end.
                }
            } else if !rtti1_model.is_loaded_and_initialized_address() {
                return ordinal;
            }
            match current.add(i64::from(self.entry_size)) {
                Ok(next) => addr = Some(next),
                Err(_) => return ordinal + 1, // Ordinal hasn't been incremented yet.
            }
            ordinal += 1;
        }
        ordinal
    }

    fn validate_rtti1_reference_entry(&mut self, validate_referred_to_data: bool, addr: &Address) -> Result<(), InvalidDataTypeException> {
        let program = self.base.program_arc();
        let Some(rtti1_address) = ms_data_type_utils::get_referenced_address(&*program, addr) else {
            return self.invalid();
        };
        let mut rtti1_model = Rtti1Model::new(&program, rtti1_address.clone(), self.base.validation_options().clone());
        if validate_referred_to_data {
            let result = rtti1_model.validate();
            self.rtti1_models.push(rtti1_model);
            result
        } else if !rtti1_model.is_loaded_and_initialized_address() {
            self.rtti1_models.clear();
            self.invalid_with(&format!(
                "Data referencing {} data type isn't a loaded and initialized address {}.",
                rtti1_model::DATA_TYPE_NAME,
                rtti1_address
            ))
        } else {
            self.rtti1_models.push(rtti1_model);
            Ok(())
        }
    }

    /// `getBaseClassTypes()`: the demangled names of the base classes (empty when one has no name).
    ///
    /// # Errors
    /// `InvalidDataTypeException` when an entry is not a valid base class descriptor.
    pub fn get_base_class_types(&mut self) -> Result<Vec<String>, InvalidDataTypeException> {
        let mut names = Vec::new();
        let program = self.base.program_arc();
        for rtti1_index in 0..self.get_count() {
            let Some(rtti1_address) = self.get_rtti1_address(rtti1_index)? else {
                return self.invalid().map(|()| names);
            };
            let mut rtti1_model = Rtti1Model::new(&program, rtti1_address.clone(), self.base.validation_options().clone());
            if rtti1_model.validate().is_err() {
                return self.invalid_with(&format!("Not a valid {} @{}", rtti1_model::DATA_TYPE_NAME, rtti1_address)).map(|()| names);
            }
            let Some(rtti0_model) = rtti1_model.get_rtti0_model() else { return Ok(Vec::new()) };
            let Some(struct_name) = rtti0_model.get_descriptor_name() else {
                return Ok(Vec::new()); // If a name can't be determined return an empty list.
            };
            names.push(struct_name);
        }
        Ok(names)
    }

    /// `getRtti1Address(int)`: the address of the base class descriptor `rtti1_index` refers to.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid.
    pub fn get_rtti1_address(&mut self, rtti1_index: i32) -> Result<Option<Address>, InvalidDataTypeException> {
        self.check_validity()?;
        let entry_address = self
            .get_address()
            .add(i64::from(rtti1_index) * i64::from(self.entry_size))
            .map_err(|_| InvalidDataTypeException::with_message("The entry is not in memory."))?;
        Ok(ms_data_type_utils::get_referenced_address(self.get_program(), &entry_address))
    }

    /// `getRtti0Model()`: the type descriptor of the first base class descriptor.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid or the array has no entries.
    pub fn get_rtti0_model(&mut self) -> Result<Option<&mut TypeDescriptorModel>, InvalidDataTypeException> {
        self.check_validity()?;
        let no_entries = format!("{} The array needs at least one entry.", self.get_default_invalid_message());
        match self.rtti1_models.first_mut() {
            Some(rtti1_model) => Ok(rtti1_model.get_rtti0_model()),
            None => Err(InvalidDataTypeException::with_message(no_entries)),
        }
    }

    /// `getRtti1Model(int)`.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid.
    pub fn get_rtti1_model(&mut self, rtti1_index: usize) -> Result<Option<&mut Rtti1Model>, InvalidDataTypeException> {
        self.check_validity()?;
        Ok(self.rtti1_models.get_mut(rtti1_index))
    }
}

impl CreateDataTypeModel for Rtti2Model {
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
        let start_address = self.get_address().clone();
        let mut num_entries = self.get_count();
        if num_entries == 0 {
            num_entries = self.get_num_entries(&start_address);
        }
        if num_entries == 0 || !self.valid_ref_data(&start_address) {
            return self.invalid();
        }
        let validate_referred_to_data = self.base.validation_options().should_validate_referred_to_data();
        let mut addr = Some(start_address);
        let mut ordinal = 0;
        while ordinal < num_entries {
            let Some(current) = addr.clone() else { break };
            if !self.valid_ref_data(&current) {
                break;
            }
            self.validate_rtti1_reference_entry(validate_referred_to_data, &current)?;
            match current.add(i64::from(self.entry_size)) {
                Ok(next) => addr = Some(next),
                Err(_) => {
                    if ordinal < num_entries - 1 {
                        return self.invalid();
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
                let program = self.get_program();
                let mut num_elements = self.get_count();
                if num_elements == 0 {
                    num_elements = self.get_num_entries(self.get_address());
                }
                Self::array_data_type(program, rtti1_model::get_data_type_for(program), num_elements)
            })
            .clone()
    }

    fn get_data_type_length(&self) -> i32 {
        self.get_data_type().map_or(0, |dt| dt.get_length())
    }
}

impl CreateRttiDataModel for Rtti2Model {
    fn refers_to_rtti0(&mut self, rtti0_address: &Address) -> bool {
        if self.check_validity().is_err() {
            return false;
        }
        let program = self.base.program_arc();
        let rtti1_count = self.get_count();
        let rtti2_address = self.get_address().clone();
        let num_entries = if rtti1_count != 0 { rtti1_count } else { self.get_num_entries(&rtti2_address) };
        if num_entries == 0 {
            return false;
        }
        if self.base.validation_options().should_validate_referred_to_data() {
            return self.rtti1_models.iter_mut().any(|rtti1_model| rtti1_model.refers_to_rtti0(rtti0_address));
        }
        let mut addr = Some(rtti2_address);
        let mut ordinal = 0;
        while ordinal < num_entries {
            let Some(current) = addr.clone() else { break };
            if !self.valid_ref_data(&current) {
                break;
            }
            let Some(rtti1_address) = ms_data_type_utils::get_referenced_address(&*program, &current) else {
                return false;
            };
            let mut rtti1_model = Rtti1Model::new(&program, rtti1_address, self.base.validation_options().clone());
            if rtti1_model.refers_to_rtti0(rtti0_address) {
                return true;
            }
            addr = current.add(4).ok(); // Add the data type size.
            ordinal += 1;
        }
        false
    }
}
