//! Port of `ghidra.app.cmd.data.exceptionhandling.EHCatchHandlerModel`: the model of a map of
//! Microsoft exception handling `HandlerType` entries, each of which gives the type a catch
//! handler catches and the address of the handler.

use std::cell::OnceCell;
use std::sync::Arc;

use crate::app::cmd::data::abstract_create_data_type_model::{CreateDataTypeModel, ModelBase};
use crate::app::cmd::data::ehdata_type_utilities;
use crate::app::cmd::data::exception_handling::eh_catch_handler_type_modifier::EHCatchHandlerTypeModifier;
use crate::app::cmd::data::type_descriptor_model::TypeDescriptorModel;
use crate::app::util::datatype::microsoft::data_validation_options::DataValidationOptions;
use crate::app::util::datatype::microsoft::ms_data_type_utils;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::data::category_path::{CategoryPath, ROOT};
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::dword_data_type::DWordDataType;
use crate::program::model::data::ibo32_data_type::IBO32DataType;
use crate::program::model::data::integer_data_type::IntegerDataType;
use crate::program::model::data::invalid_data_type_exception::InvalidDataTypeException;
use crate::program::model::data::typedef_data_type::TypedefDataType;
use crate::program::model::data::unsigned_integer_data_type::UnsignedIntegerDataType;
use crate::program::model::data::void_data_type::VoidDataType;
use crate::program::model::scalar::Scalar;

/// `EHCatchHandlerModel.DATA_TYPE_NAME`.
pub const DATA_TYPE_NAME: &str = "HandlerType";
const STRUCTURE_NAME: &str = "_s_HandlerType";
const ADJECTIVES_ORDINAL: i32 = 0;
const TYPE_DESCRIPTOR_ORDINAL: i32 = 1;
const CATCH_OBJECT_ORDINAL: i32 = 2;
const HANDLER_ORDINAL: i32 = 3;
const FUNCTION_FRAME_ORDINAL: i32 = 4;

/// The model of a map of `HandlerType`s.
pub struct EhCatchHandlerModel {
    base: ModelBase,
    data_type: OnceCell<Arc<dyn DataType>>,
}

impl EhCatchHandlerModel {
    /// Port of the constructor: the model of `catch_handler_count` entries at
    /// `catch_handler_map_address`.
    pub fn new(
        program: &ProgramDB,
        catch_handler_count: i32,
        catch_handler_map_address: Address,
        validation_options: DataValidationOptions,
    ) -> Self {
        EhCatchHandlerModel {
            base: ModelBase::new(program, catch_handler_count, catch_handler_map_address, validation_options),
            data_type: OnceCell::new(),
        }
    }

    /// `getDataType(Program)`: the `HandlerType` structure for `program`.
    pub fn get_data_type_for(program: &ProgramDB) -> Arc<dyn DataType> {
        let is_relative = ModelBase::is_relative_for(program);
        let mut structure = ms_data_type_utils::get_aligned_pack4_structure(ROOT.clone(), STRUCTURE_NAME);
        // comps[0]
        let adjectives: Arc<dyn DataType> = Arc::new(UnsignedIntegerDataType::new(None));
        ms_data_type_utils::add_component(&mut structure, &adjectives, "adjectives", None);
        // comps[1]
        if is_relative {
            let component: Arc<dyn DataType> = Arc::new(IBO32DataType::new());
            ms_data_type_utils::add_component(&mut structure, &component, "dispType", None);
        } else {
            let component = ms_data_type_utils::pointer_to(program, Some(TypeDescriptorModel::get_data_type_for(program)));
            ms_data_type_utils::add_component(&mut structure, &component, "pType", None);
        }
        // comps[2]
        let catch_object: Arc<dyn DataType> = if is_relative {
            Arc::new(IntegerDataType::new(None))
        } else {
            Arc::new(
                TypedefDataType::new(
                    CategoryPath::parse("/crtdefs.h").expect("a valid category path"),
                    "ptrdiff_t",
                    Arc::new(IntegerDataType::new(None)) as Arc<dyn DataType>,
                )
                .expect("a typedef of int is valid"),
            )
        };
        ms_data_type_utils::add_component(&mut structure, &catch_object, "dispCatchObj", None);
        // comps[3]
        if is_relative {
            let component: Arc<dyn DataType> = Arc::new(IBO32DataType::new());
            ms_data_type_utils::add_component(&mut structure, &component, "dispOfHandler", None);
        } else {
            let component = ms_data_type_utils::pointer_to(program, Some(Arc::new(VoidDataType::new(None)) as Arc<dyn DataType>));
            ms_data_type_utils::add_component(&mut structure, &component, "addressOfHandler", None);
        }
        // Only some 64 bit programs have this displacement of the address of the function frame.
        // comps[4]
        if is_relative {
            // Needs more checking here still. Incorrectly puts it in all 64 bit programs.
            let component: Arc<dyn DataType> = DWordDataType::data_type();
            ms_data_type_utils::add_component(&mut structure, &component, "dispFrame", None);
        }
        let typedef = TypedefDataType::new(ROOT.clone(), DATA_TYPE_NAME, Arc::new(structure)).expect("a typedef of a structure is valid");
        ms_data_type_utils::get_matching_data_type(program, Arc::new(typedef))
    }

    fn data_type_or_err(&self) -> Result<Arc<dyn DataType>, InvalidDataTypeException> {
        self.get_data_type().ok_or_else(|| InvalidDataTypeException::with_message("No data type."))
    }

    /// The address of component `component` of entry `ordinal`, read as an address, and the
    /// address of the component.
    fn component_address_value(&mut self, ordinal: i32, component: i32) -> Result<Option<Address>, InvalidDataTypeException> {
        self.check_validity_ordinal(ordinal)?;
        let data_type = self.data_type_or_err()?;
        let address = self.get_specific_address(ordinal, data_type.as_ref())?;
        let reference = ehdata_type_utilities::get_address(self.get_program(), data_type.as_ref(), component, &address)
            .map_err(InvalidDataTypeException::with_message)?;
        Ok(self.get_adjusted_address(reference, 0))
    }

    fn component_address(&mut self, ordinal: i32, component: i32) -> Result<Address, InvalidDataTypeException> {
        self.check_validity_ordinal(ordinal)?;
        let data_type = self.data_type_or_err()?;
        let address = self.get_specific_address(ordinal, data_type.as_ref())?;
        ehdata_type_utilities::get_component_address(data_type.as_ref(), component, &address).map_err(InvalidDataTypeException::with_message)
    }

    fn component_scalar(&mut self, ordinal: i32, component: i32) -> Result<Scalar, InvalidDataTypeException> {
        self.check_validity_ordinal(ordinal)?;
        let data_type = self.data_type_or_err()?;
        let address = self.get_specific_address(ordinal, data_type.as_ref())?;
        ehdata_type_utilities::get_scalar_value(self.get_program(), data_type.as_ref(), component, &address)
            .map_err(InvalidDataTypeException::with_message)
    }

    /// `getTypeDescriptorModel(int)`: the model of the type descriptor of the entry, if it has one.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid or `catch_handler_ordinal` is out of range.
    pub fn get_type_descriptor_model(&mut self, catch_handler_ordinal: i32) -> Result<Option<TypeDescriptorModel>, InvalidDataTypeException> {
        self.check_validity_ordinal(catch_handler_ordinal)?;
        let Some(address) = self.get_type_descriptor_address(catch_handler_ordinal)? else { return Ok(None) };
        Ok(Some(TypeDescriptorModel::new(self.get_program(), address, self.get_validation_options().clone())))
    }

    /// `getTypeDescriptorAddress(int)`: the address of the entry's type descriptor, if it has one.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid or `catch_handler_ordinal` is out of range.
    pub fn get_type_descriptor_address(&mut self, catch_handler_ordinal: i32) -> Result<Option<Address>, InvalidDataTypeException> {
        self.component_address_value(catch_handler_ordinal, TYPE_DESCRIPTOR_ORDINAL)
    }

    /// `getComponentAddressOfTypeDescriptorAddress(int)`.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid or `catch_handler_ordinal` is out of range.
    pub fn get_component_address_of_type_descriptor_address(&mut self, catch_handler_ordinal: i32) -> Result<Address, InvalidDataTypeException> {
        self.component_address(catch_handler_ordinal, TYPE_DESCRIPTOR_ORDINAL)
    }

    /// `getCatchHandlerAddress(int)`: the address of the entry's catch handler, if it has one.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid or `catch_handler_ordinal` is out of range.
    pub fn get_catch_handler_address(&mut self, catch_handler_ordinal: i32) -> Result<Option<Address>, InvalidDataTypeException> {
        self.component_address_value(catch_handler_ordinal, HANDLER_ORDINAL)
    }

    /// `getComponentAddressOfCatchHandlerAddress(int)`.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid or `catch_handler_ordinal` is out of range.
    pub fn get_component_address_of_catch_handler_address(&mut self, catch_handler_ordinal: i32) -> Result<Address, InvalidDataTypeException> {
        self.component_address(catch_handler_ordinal, HANDLER_ORDINAL)
    }

    /// `getModifiers(int)`: what the entry's adjectives say about the type it catches.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid or `catch_handler_ordinal` is out of range.
    pub fn get_modifiers(&mut self, catch_handler_ordinal: i32) -> Result<EHCatchHandlerTypeModifier, InvalidDataTypeException> {
        self.check_validity_ordinal(catch_handler_ordinal)?;
        let data_type = self.data_type_or_err()?;
        let address = self.get_specific_address(catch_handler_ordinal, data_type.as_ref())?;
        // adjectives are at start of catch handler memory buffer
        let offset = ehdata_type_utilities::get_component_offset(data_type.as_ref(), ADJECTIVES_ORDINAL, &address)
            .map_err(InvalidDataTypeException::with_message)?;
        let modifiers = ehdata_type_utilities::get_integer_value(self.get_program(), data_type.as_ref(), ADJECTIVES_ORDINAL, &address)
            .map_err(InvalidDataTypeException::with_message)?;
        debug_assert_eq!(offset, 0, "the adjectives are the first component");
        Ok(EHCatchHandlerTypeModifier::new(modifiers as u32))
    }

    /// `getCatchHandlerName(int)`: a name for the catch handler function, `Catch` or, for a
    /// catch all, `Catch_All`.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid or `catch_handler_ordinal` is out of range.
    pub fn get_catch_handler_name(&mut self, catch_handler_ordinal: i32) -> Result<String, InvalidDataTypeException> {
        let mut name = "Catch".to_string();
        let data_type = self.data_type_or_err()?;
        let is_structure = data_type.as_structure().is_some()
            || data_type.typedef_base_data_type().is_some_and(|base| base.as_structure().is_some());
        if !is_structure {
            return Ok(name);
        }
        let modifiers = self.get_modifiers(catch_handler_ordinal)?;
        if modifiers.is_all_catch() {
            name.push_str("_All");
        }
        Ok(name)
    }

    /// `getCatchObjectDisplacement(int)`: the scalar of the catch object displacement.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid or `catch_handler_ordinal` is out of range.
    pub fn get_catch_object_displacement(&mut self, catch_handler_ordinal: i32) -> Result<Scalar, InvalidDataTypeException> {
        self.component_scalar(catch_handler_ordinal, CATCH_OBJECT_ORDINAL)
    }

    /// `getFunctionFrameAddressDisplacement(int)`: the scalar of the displacement of the address
    /// of the function frame.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid or `catch_handler_ordinal` is out of range.
    pub fn get_function_frame_address_displacement(&mut self, catch_handler_ordinal: i32) -> Result<Scalar, InvalidDataTypeException> {
        self.component_scalar(catch_handler_ordinal, FUNCTION_FRAME_ORDINAL)
    }
}

impl CreateDataTypeModel for EhCatchHandlerModel {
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

    /// Does each catch handler map entry refer to a valid catch handler and type descriptor?
    fn validate_model_specific_info(&mut self) -> Result<(), InvalidDataTypeException> {
        for catch_handler_ordinal in 0..self.get_count() {
            let catch_handler_address = self.get_catch_handler_address(catch_handler_ordinal)?;
            let handler_is_valid = catch_handler_address
                .as_ref()
                .is_some_and(|address| ehdata_type_utilities::is_valid_for_function(self.get_program(), address));
            if !handler_is_valid {
                return Err(InvalidDataTypeException::with_message(format!(
                    "{} data type at {} doesn't refer to a valid location for a catch handler for entry {}.",
                    self.get_name(),
                    self.get_address(),
                    catch_handler_ordinal
                )));
            }
            if let Some(type_descriptor_address) = self.get_type_descriptor_address(catch_handler_ordinal)? {
                if !ehdata_type_utilities::is_valid_address(self.get_program(), &type_descriptor_address) {
                    return Err(InvalidDataTypeException::with_message(format!(
                        "{} data type at {} doesn't refer to a valid location for the type descriptor for entry {}.",
                        self.get_name(),
                        self.get_address(),
                        catch_handler_ordinal
                    )));
                }
            }
        }
        Ok(())
    }
}
