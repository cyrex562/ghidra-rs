//! Port of `ghidra.app.cmd.data.rtti.Rtti1Model`: the RTTI1 `RTTIBaseClassDescriptor`, which
//! describes one base class of a class (its type descriptor, how many bases it has, where it
//! sits in the class -- the PMD -- and its attributes).
//!
//! See [`rtti3_model`](crate::app::cmd::data::rtti::rtti3_model) for how the cycle between this
//! type and `RTTIClassHierarchyDescriptor` is built.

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
use crate::program::model::listing::Program;

/// `Rtti1Model.DATA_TYPE_NAME`.
pub const DATA_TYPE_NAME: &str = "RTTIBaseClassDescriptor";
const STRUCTURE_NAME: &str = "_s__RTTIBaseClassDescriptor";
const NUM_BASES_ORDINAL: i32 = 1;
const MEMBER_DISP_ORDINAL: i32 = 2;
const ATTRIBUTES_ORDINAL: i32 = 3;
const TYPE_DESC_POINTER_OFFSET: i32 = 0;
const NUM_BASES_OFFSET: i32 = 4;
const CLASS_HIERARCHY_POINTER_OFFSET: i32 = 24;
const MDISP_ORDINAL: i32 = 0;
const PDISP_ORDINAL: i32 = 1;
const VDISP_ORDINAL: i32 = 2;

/// The typedef `RTTIBaseClassDescriptor` of its structure, with `rtti3_ref` as the
/// `pClassHierarchyDescriptor` component.
fn base_class_descriptor(program: &ProgramDB, rtti3_ref: Arc<dyn DataType>) -> Arc<dyn DataType> {
    let rtti0_dt = TypeDescriptorModel::get_data_type_for(program);
    let rtti0_ref = ms_data_type_utils::get_reference_data_type(program, Some(rtti0_dt));
    let mut structure = ms_data_type_utils::get_aligned_pack4_structure(ROOT.clone(), STRUCTURE_NAME);
    ms_data_type_utils::add_component(&mut structure, &rtti0_ref, "pTypeDescriptor", Some("ref to TypeDescriptor (RTTI 0) for class"));
    let dword = DWordDataType::data_type();
    ms_data_type_utils::add_component(
        &mut structure,
        &dword,
        "numContainedBases",
        Some("count of extended classes in BaseClassArray (RTTI 2)"),
    );
    let pmd = ms_data_type_utils::get_pmd_data_type(program);
    ms_data_type_utils::add_component(&mut structure, &pmd, "where", Some("member displacement structure"));
    ms_data_type_utils::add_component(&mut structure, &dword, "attributes", Some("bit flags"));
    ms_data_type_utils::add_component(
        &mut structure,
        &rtti3_ref,
        "pClassHierarchyDescriptor",
        Some("ref to ClassHierarchyDescriptor (RTTI 3) for class"),
    );
    Arc::new(TypedefDataType::new(ROOT.clone(), DATA_TYPE_NAME, Arc::new(structure)).expect("a typedef of a structure is valid"))
}

/// `getSimpleDataType(Program)`: the base class descriptor whose class hierarchy reference is
/// untyped (an `ibo32`, or a default pointer).
pub fn get_simple_data_type(program: &ProgramDB) -> Arc<dyn DataType> {
    let rtti3_ref = ms_data_type_utils::get_reference_data_type(program, None);
    base_class_descriptor(program, rtti3_ref)
}

/// `getDataType(Program)`: the base class descriptor whose class hierarchy reference points at
/// the `RTTIClassHierarchyDescriptor` (see the module docs for the cycle).
pub fn get_data_type_for(program: &ProgramDB) -> Arc<dyn DataType> {
    let rtti3_ref = ms_data_type_utils::get_reference_data_type(program, Some(rtti3_model::get_simple_data_type(program)));
    ms_data_type_utils::get_matching_data_type(program, base_class_descriptor(program, rtti3_ref))
}

/// The model of one `RTTIBaseClassDescriptor` (RTTI1).
pub struct Rtti1Model {
    base: ModelBase,
    data_type: OnceCell<Option<Arc<dyn DataType>>>,
    rtti0_model: Option<TypeDescriptorModel>,
    rtti3_model: Option<Rtti3Model>,
}

impl Rtti1Model {
    /// Port of the constructor.
    pub fn new(program: &ProgramDB, rtti1_address: Address, validation_options: DataValidationOptions) -> Self {
        Rtti1Model {
            base: ModelBase::new(program, 1, rtti1_address, validation_options),
            data_type: OnceCell::new(),
            rtti0_model: None,
            rtti3_model: None,
        }
    }

    fn component_address(&self, offset: i32) -> Result<Address, InvalidDataTypeException> {
        self.get_address().add(i64::from(offset)).map_err(|_| {
            InvalidDataTypeException::with_message(format!("{} data type at {} doesn't fit in memory.", DATA_TYPE_NAME, self.get_address()))
        })
    }

    /// `getRtti0Address()`: the address of the type descriptor this refers to.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid.
    pub fn get_rtti0_address(&mut self) -> Result<Option<Address>, InvalidDataTypeException> {
        self.check_validity()?;
        let component = self.component_address(TYPE_DESC_POINTER_OFFSET)?;
        Ok(ms_data_type_utils::get_referenced_address(self.get_program(), &component))
    }

    fn integer_component(&mut self, ordinal: i32) -> Result<i32, InvalidDataTypeException> {
        self.check_validity()?;
        let data_type = self.get_data_type().ok_or_else(|| InvalidDataTypeException::with_message("No data type."))?;
        ehdata_type_utilities::get_integer_value(self.get_program(), data_type.as_ref(), ordinal, self.get_address())
            .map_err(InvalidDataTypeException::with_message)
    }

    /// `getNumBases()`.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid.
    pub fn get_num_bases(&mut self) -> Result<i32, InvalidDataTypeException> {
        self.integer_component(NUM_BASES_ORDINAL)
    }

    fn pmd_value(&mut self, pmd_ordinal: i32) -> Result<i32, InvalidDataTypeException> {
        self.check_validity()?;
        let data_type = self.get_data_type().ok_or_else(|| InvalidDataTypeException::with_message("No data type."))?;
        let address = self.get_address().clone();
        let mismatch = InvalidDataTypeException::with_message;
        let pmd_offset = ehdata_type_utilities::get_component_offset(data_type.as_ref(), MEMBER_DISP_ORDINAL, &address).map_err(mismatch)?;
        let pmd_address = address.add(i64::from(pmd_offset)).map_err(|_| InvalidDataTypeException::with_message(self.get_default_invalid_message()))?;
        let pmd_data_type = ms_data_type_utils::get_pmd_data_type(self.get_program());
        ehdata_type_utilities::get_integer_value(self.get_program(), pmd_data_type.as_ref(), pmd_ordinal, &pmd_address).map_err(mismatch)
    }

    /// `getMDisp()`.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid.
    pub fn get_m_disp(&mut self) -> Result<i32, InvalidDataTypeException> {
        self.pmd_value(MDISP_ORDINAL)
    }

    /// `getPDisp()`.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid.
    pub fn get_p_disp(&mut self) -> Result<i32, InvalidDataTypeException> {
        self.pmd_value(PDISP_ORDINAL)
    }

    /// `getVDisp()`.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid.
    pub fn get_v_disp(&mut self) -> Result<i32, InvalidDataTypeException> {
        self.pmd_value(VDISP_ORDINAL)
    }

    /// `getAttributes()`.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid.
    pub fn get_attributes(&mut self) -> Result<i32, InvalidDataTypeException> {
        self.integer_component(ATTRIBUTES_ORDINAL)
    }

    /// `getRtti3Address()`: the address of the class hierarchy descriptor this refers to.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid.
    pub fn get_rtti3_address(&mut self) -> Result<Option<Address>, InvalidDataTypeException> {
        self.check_validity()?;
        let component = self.component_address(CLASS_HIERARCHY_POINTER_OFFSET)?;
        Ok(ms_data_type_utils::get_referenced_address(self.get_program(), &component))
    }

    /// `getRtti0Model()`: `None` when this model is not valid.
    pub fn get_rtti0_model(&mut self) -> Option<&mut TypeDescriptorModel> {
        self.check_validity().ok()?;
        self.rtti0_model.as_mut()
    }

    /// `getRtti3Model()`: `None` when this model is not valid.
    pub fn get_rtti3_model(&mut self) -> Option<&mut Rtti3Model> {
        self.check_validity().ok()?;
        self.rtti3_model.as_mut()
    }
}

impl CreateDataTypeModel for Rtti1Model {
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
        let rtti1_dt = self.get_data_type().ok_or_else(|| InvalidDataTypeException::with_message("No data type."))?;
        let memory = self.base.memory().ok_or_else(|| InvalidDataTypeException::with_message("The program has no memory."))?;
        ms_data_type_utils::get_bytes(memory.as_ref(), &start_address, rtti1_dt.get_length() as usize)?;

        let options = self.base.validation_options().clone();
        let validate_referred_to_data = options.should_validate_referred_to_data();
        let Some(rtti0_address) = ms_data_type_utils::get_referenced_address(&*program, &start_address) else {
            return self.invalid_with("Invalid TypeDescriptor reference (pTypeDescriptor).");
        };
        let mut rtti0_model = TypeDescriptorModel::new(&program, rtti0_address.clone(), options.clone());
        if validate_referred_to_data {
            if let Err(e) = rtti0_model.validate() {
                return self.invalid_because(&e);
            }
        } else if !rtti0_model.is_loaded_and_initialized_address() {
            return self.invalid_with(&format!(
                "Data referencing {} data type isn't a loaded and initialized address {}.",
                rtti0_model.get_name(),
                rtti0_address
            ));
        }
        self.rtti0_model = Some(rtti0_model);

        // the base class count and the PMD (member displacement) values
        let num_bases = self.component_address(NUM_BASES_OFFSET).ok().and_then(|a| ms_data_type_utils::read_i32(memory.as_ref(), &a));
        match num_bases {
            Some(n) if n >= 0 => {}
            _ => return self.invalid(),
        }
        let address = start_address.clone();
        let pmd_offset = ehdata_type_utilities::get_component_offset(rtti1_dt.as_ref(), MEMBER_DISP_ORDINAL, &address);
        let pmd_dt = ms_data_type_utils::get_pmd_data_type(&*program);
        let displacement = |component_ordinal: i32| -> Option<i32> {
            let pmd_offset = pmd_offset.as_ref().ok()?;
            let offset = ehdata_type_utilities::get_component_offset(pmd_dt.as_ref(), component_ordinal, &address).ok()?;
            let at = start_address.add(i64::from(pmd_offset + offset)).ok()?;
            ms_data_type_utils::read_i32(memory.as_ref(), &at)
        };
        match displacement(MDISP_ORDINAL) {
            Some(m_disp) if m_disp >= 0 => {}
            _ => return self.invalid(),
        }
        match displacement(PDISP_ORDINAL) {
            Some(p_disp) if p_disp >= -1 => {}
            _ => return self.invalid(),
        }
        match displacement(VDISP_ORDINAL) {
            Some(v_disp) if v_disp >= 0 => {}
            _ => return self.invalid(),
        }

        let rtti3_component = self.component_address(CLASS_HIERARCHY_POINTER_OFFSET);
        let Some(rtti3_address) = rtti3_component.ok().and_then(|a| ms_data_type_utils::get_referenced_address(&*program, &a)) else {
            return self.invalid();
        };
        let mut dont_follow_options = options;
        dont_follow_options.set_validate_referred_to_data(false);
        let mut rtti3_model = Rtti3Model::new(&program, rtti3_address.clone(), dont_follow_options);
        if validate_referred_to_data {
            if let Err(e) = rtti3_model.validate() {
                return self.invalid_because(&e);
            }
        } else if !rtti3_model.is_loaded_and_initialized_address() {
            return self.invalid_with(&format!(
                "Data referencing {} data type isn't a loaded and initialized address {}.",
                rtti3_model.get_name(),
                rtti3_address
            ));
        }
        self.rtti3_model = Some(rtti3_model);
        Ok(())
    }

    fn get_data_type(&self) -> Option<Arc<dyn DataType>> {
        self.data_type.get_or_init(|| Some(get_data_type_for(self.get_program()))).clone()
    }

    fn get_data_type_length(&self) -> i32 {
        self.get_data_type().map_or(0, |dt| dt.get_length())
    }
}

impl CreateRttiDataModel for Rtti1Model {
    fn refers_to_rtti0(&mut self, rtti0_address: &Address) -> bool {
        match self.get_rtti0_address() {
            Ok(Some(referred_to)) => referred_to == *rtti0_address,
            _ => false,
        }
    }
}
