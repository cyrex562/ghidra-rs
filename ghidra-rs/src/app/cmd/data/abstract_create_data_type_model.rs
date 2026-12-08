//! Port of `ghidra.app.cmd.data.AbstractCreateDataTypeModel`: the base of the models that know
//! whether a Microsoft data type (an RTTI structure, a vftable) can be laid down at an address.
//!
//! Shape: Java's abstract class holds shared state and declares abstract hooks, so it is a
//! shared-state struct, [`ModelBase`], plus the trait [`CreateDataTypeModel`] declaring the hooks
//! (`getName`, `getDataType`, `getDataTypeLength`, `validateModelSpecificInfo`, and the
//! overridable `checkDataType` and `getAlignment`); every concrete method of the Java class is a
//! provided method of the trait. Models validate (and build their sub-models) with `&mut self`
//! where Java mutates fields from a `final` getter.
//!
//! A model holds a shared handle on its program ([`ProgramDB::shared_handle`]), which is how a
//! sub-model and a background command reach the same program the model was made for.

use std::sync::Arc;

use crate::app::util::datatype::microsoft::data_validation_options::DataValidationOptions;
use crate::app::util::datatype::microsoft::ms_data_type_utils;
use crate::app::util::opinion::pe_loader::{CompilerEnum, PE_NAME};
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSetView};
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::invalid_data_type_exception::InvalidDataTypeException;
use crate::program::model::listing::Program;
use crate::program::model::mem::Memory;

/// `AbstractCreateDataTypeModel.CATEGORY_PATH`.
pub const CATEGORY_PATH: &str = "/";

/// The state `AbstractCreateDataTypeModel` keeps for every model.
#[derive(Clone)]
pub struct ModelBase {
    program: Arc<ProgramDB>,
    count: i32,
    address: Address,
    data_type_already_based_on_count: bool,
    is_valid_address: bool,
    is_initialized_address: bool,
    is_executable_address: bool,
    is_loaded_and_initialized: bool,
    is_64_bit: bool,
    is_relative: bool,
    default_pointer_size: i32,
    image_base_address: Address,
    already_validated: bool,
    is_valid: bool,
    exception_message: Option<String>,
    validation_options: DataValidationOptions,
}

impl ModelBase {
    /// Port of the constructor (and `init()`): reads the facts about `address` that validation
    /// needs.
    pub fn new(program: &ProgramDB, count: i32, address: Address, validation_options: DataValidationOptions) -> Self {
        let handle = Arc::new(program.shared_handle());
        let (is_valid_address, is_initialized_address, is_executable_address, is_loaded_and_initialized) =
            match Program::get_memory(&*handle) {
                Some(memory) => {
                    let block = memory.get_block(&address);
                    (
                        memory.contains(&address),
                        block.as_ref().is_some_and(|b| b.is_initialized()),
                        block.as_ref().is_some_and(|b| b.is_execute()),
                        memory.get_loaded_and_initialized_address_set().contains(&address),
                    )
                }
                None => (false, false, false, false),
            };
        let is_64_bit = ms_data_type_utils::is_64_bit(&*handle);
        let default_pointer_size = Program::get_default_pointer_size(&*handle);
        let image_base_address = Program::get_image_base(&*handle).unwrap_or_else(|| address.clone());
        ModelBase {
            program: handle,
            count,
            address,
            data_type_already_based_on_count: false,
            is_valid_address,
            is_initialized_address,
            is_executable_address,
            is_loaded_and_initialized,
            is_64_bit,
            // Many 64 bit data types use relative values (ibo32), while 32 bit use absolute (pointers).
            is_relative: is_64_bit,
            default_pointer_size,
            image_base_address,
            already_validated: false,
            is_valid: false,
            exception_message: None,
            validation_options,
        }
    }

    /// `getProgram()`.
    pub fn program(&self) -> &ProgramDB {
        &self.program
    }

    /// A shared handle on the program, which does not borrow the model.
    pub fn program_arc(&self) -> Arc<ProgramDB> {
        Arc::clone(&self.program)
    }

    /// `getCount()`.
    pub fn count(&self) -> i32 {
        self.count
    }

    /// `getAddress()`.
    pub fn address(&self) -> &Address {
        &self.address
    }

    /// `isValidAddress()`.
    pub fn is_valid_address(&self) -> bool {
        self.is_valid_address
    }

    /// `isInitializedAddress()`.
    pub fn is_initialized_address(&self) -> bool {
        self.is_initialized_address
    }

    /// `isExecutableAddress()`.
    pub fn is_executable_address(&self) -> bool {
        self.is_executable_address
    }

    /// `isLoadedAndInitializedAddress()`.
    pub fn is_loaded_and_initialized_address(&self) -> bool {
        self.is_loaded_and_initialized
    }

    /// `is64Bit()`.
    pub fn is_64_bit(&self) -> bool {
        self.is_64_bit
    }

    /// `isRelative()`.
    pub fn is_relative(&self) -> bool {
        self.is_relative
    }

    /// `getDefaultPointerSize()`.
    pub fn default_pointer_size(&self) -> i32 {
        self.default_pointer_size
    }

    /// `imageBaseAddress`.
    pub fn image_base_address(&self) -> &Address {
        &self.image_base_address
    }

    /// `getValidationOptions()`.
    pub fn validation_options(&self) -> &DataValidationOptions {
        &self.validation_options
    }

    /// `isDataTypeAlreadyBasedOnCount()`.
    pub fn is_data_type_already_based_on_count(&self) -> bool {
        self.data_type_already_based_on_count
    }

    /// `setIsDataTypeAlreadyBasedOnCount(boolean)`.
    pub fn set_is_data_type_already_based_on_count(&mut self, value: bool) {
        self.data_type_already_based_on_count = value;
    }

    /// The program's memory.
    pub fn memory(&self) -> Option<Arc<dyn Memory>> {
        Program::get_memory(&*self.program)
    }

    /// `isRelative(Program)`.
    pub fn is_relative_for(program: &dyn Program) -> bool {
        ms_data_type_utils::is_64_bit(program) // May need more here later.
    }
}

/// The abstract hooks of `AbstractCreateDataTypeModel` and its concrete methods.
pub trait CreateDataTypeModel {
    /// The shared state.
    fn base(&self) -> &ModelBase;

    /// The shared state, mutably.
    fn base_mut(&mut self) -> &mut ModelBase;

    /// `getName()`.
    fn get_name(&self) -> &'static str;

    /// `getDataType()`: the data type the model lays down, or `None` when it cannot be determined.
    fn get_data_type(&self) -> Option<Arc<dyn DataType>>;

    /// `getDataTypeLength()`: the length in bytes of one data type; zero or less when unknown.
    fn get_data_type_length(&self) -> i32;

    /// `validateModelSpecificInfo()`.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model's own data is not valid.
    fn validate_model_specific_info(&mut self) -> Result<(), InvalidDataTypeException>;

    /// `checkDataType()`: override when the model can't create the data type or doesn't know its size.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the data type cannot be determined.
    fn check_data_type(&self) -> Result<(), InvalidDataTypeException> {
        Ok(())
    }

    /// `getAlignment()`: the data type's alignment, 4 when there is no data type.
    fn get_alignment(&self) -> i32 {
        match self.get_data_type() {
            Some(dt) => dt.get_alignment(),
            None => 4,
        }
    }

    /// `getProgram()`.
    fn get_program(&self) -> &ProgramDB {
        self.base().program()
    }

    /// `getCount()`.
    fn get_count(&self) -> i32 {
        self.base().count()
    }

    /// `getAddress()`.
    fn get_address(&self) -> &Address {
        self.base().address()
    }

    /// `isLoadedAndInitializedAddress()`.
    fn is_loaded_and_initialized_address(&self) -> bool {
        self.base().is_loaded_and_initialized_address()
    }

    /// `isDataTypeAlreadyBasedOnCount()`.
    fn is_data_type_already_based_on_count(&self) -> bool {
        self.base().is_data_type_already_based_on_count()
    }

    /// `getValidationOptions()`.
    fn get_validation_options(&self) -> &DataValidationOptions {
        self.base().validation_options()
    }

    /// `isWindows()`: a Visual Studio or Clang Windows PE.
    fn is_windows(&self) -> bool {
        let program = self.base().program();
        let compiler_spec_id = Program::get_compiler_spec_id(program).map(|id| id.get_id_as_string().to_string()).unwrap_or_default();
        let compiler = Program::get_compiler(program);
        (compiler_spec_id == "windows" || compiler_spec_id == "clangwindows")
            && Program::get_executable_format(program) == PE_NAME
            && [CompilerEnum::VisualStudio, CompilerEnum::Clang].iter().any(|c| c.label().is_some_and(|label| label == compiler))
    }

    /// `fitsInSingleMemoryBlock()`.
    fn fits_in_single_memory_block(&self) -> bool {
        let length = self.get_data_type_length();
        if length < 0 {
            return false;
        }
        let total_size = i64::from(length) * i64::from(self.get_count());
        let start = self.get_address();
        let Ok(end) = start.add(total_size - 1) else { return false };
        let Some(memory) = self.base().memory() else { return false };
        memory.get_block(start).is_some_and(|block| block.contains(&end))
    }

    /// `validate()`: checks (once; the answer is remembered) that the data type fits at the address.
    ///
    /// # Errors
    /// `InvalidDataTypeException` saying why it does not.
    fn validate(&mut self) -> Result<(), InvalidDataTypeException> {
        if self.base().already_validated {
            return match &self.base().exception_message {
                Some(message) => Err(InvalidDataTypeException::with_message(message.clone())),
                None => Ok(()), // It was already determined to be valid.
            };
        }
        self.base_mut().already_validated = true;
        self.base_mut().is_valid = true;
        let result = do_validate(self).and_then(|()| self.validate_model_specific_info());
        if let Err(e) = &result {
            self.base_mut().is_valid = false;
            self.base_mut().exception_message = Some(e.message().to_string());
        }
        result
    }

    /// The private `isValid()`: validates first if that has not been done.
    fn is_valid(&mut self) -> bool {
        if !self.base().already_validated && self.validate().is_err() {
            return false;
        }
        self.base().is_valid
    }

    /// `checkValidity()`.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid.
    fn check_validity(&mut self) -> Result<(), InvalidDataTypeException> {
        if !self.is_valid() {
            return Err(InvalidDataTypeException::with_message(format!(
                "{} data type isn't valid at {} in {}.",
                self.get_name(),
                self.get_address(),
                self.base().program().get_name()
            )));
        }
        Ok(())
    }

    /// `checkValidity(int)`: the model is valid and `ordinal` is one of its entries.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the model is not valid or `ordinal` is out of range (where
    /// Java throws an `IllegalArgumentException`).
    fn check_validity_ordinal(&mut self, ordinal: i32) -> Result<(), InvalidDataTypeException> {
        self.check_validity()?;
        if ordinal < 0 || ordinal >= self.get_count() {
            return Err(InvalidDataTypeException::with_message(format!(
                "{} is not a valid ordinal for {} data type at {} in {}.",
                ordinal,
                self.get_name(),
                self.get_address(),
                self.base().program().get_name()
            )));
        }
        Ok(())
    }

    /// `getSpecificMemBuffer(int, DataType)`: the address of entry `ordinal` of `data_type`, which
    /// is where a `MemBuffer` for that entry starts.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the address is out of the address space.
    fn get_specific_address(&self, ordinal: i32, data_type: &dyn DataType) -> Result<Address, InvalidDataTypeException> {
        let offset = i64::from(data_type.get_length()) * i64::from(ordinal);
        self.get_address().add(offset).map_err(|_| {
            InvalidDataTypeException::with_message(format!(
                "{} data type entry {} doesn't fit in memory at {}.",
                self.get_name(),
                ordinal,
                self.get_address()
            ))
        })
    }

    /// `getAdjustedAddress(Address, int)`: `None` for a map that is not used.
    fn get_adjusted_address(&self, map_address: Option<Address>, num_entries: i32) -> Option<Address> {
        let map_address = map_address?;
        if num_entries == 0 {
            if self.base().is_relative() {
                if map_address == *self.base().image_base_address() {
                    return None;
                }
            } else if map_address.offset() == 0 {
                return None;
            }
        }
        Some(map_address)
    }

    /// `getEndAddress()`.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the length is unknown or the end is not an address.
    fn get_end_address(&self) -> Result<Address, InvalidDataTypeException> {
        let length = self.get_data_type_length();
        if length == 0 {
            return Err(InvalidDataTypeException::with_message(format!(
                "Couldn't determine data type length for {}.",
                self.get_name()
            )));
        }
        self.get_address().add(i64::from(length) - 1).map_err(|_| {
            InvalidDataTypeException::with_message(format!(
                "{} data type doesn't fit in memory at {}.",
                self.get_name(),
                self.get_address()
            ))
        })
    }

    /// `isValidMap(int, Address)`.
    fn is_valid_map(&self, num_entries: i32, map_address: Option<&Address>) -> bool {
        if num_entries == 0 {
            return match map_address {
                None => true, // null address indicates the map is not used, which is a valid state.
                Some(address) => self.base().is_relative() && self.base().image_base_address() == address,
            };
        }
        let Some(map_address) = map_address else { return false };
        self.base().memory().is_some_and(|m| m.get_loaded_and_initialized_address_set().contains(map_address))
    }

    /// `isBlockedByInstructions()`: whether an instruction is in the way of the data type.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the end address cannot be determined.
    fn is_blocked_by_instructions(&self) -> Result<bool, InvalidDataTypeException> {
        let start = self.get_address().clone();
        let end = self.get_end_address()?;
        Ok(contains_instruction(self.base().program(), &start, &end))
    }

    /// `checkEntryCount(String, int, int)`.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the count is negative or above the maximum.
    fn check_entry_count(&self, count_type: &str, actual_count: i32, max_valid_count: i32) -> Result<(), InvalidDataTypeException> {
        self.check_non_negative(count_type, actual_count)?;
        self.check_against_max_count(count_type, actual_count, max_valid_count)
    }

    /// `checkNonNegative(String, int)`.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the count is negative.
    fn check_non_negative(&self, count_type: &str, actual_count: i32) -> Result<(), InvalidDataTypeException> {
        if actual_count < 0 {
            return Err(InvalidDataTypeException::with_message(format!(
                "{} data type at {} has a {} count of {}, which seems incorrect.",
                self.get_name(),
                self.get_address(),
                count_type,
                actual_count
            )));
        }
        Ok(())
    }

    /// `checkAgainstMaxCount(String, int, int)`.
    ///
    /// # Errors
    /// `InvalidDataTypeException` when the count is above the maximum.
    fn check_against_max_count(&self, count_type: &str, actual_count: i32, max_valid_count: i32) -> Result<(), InvalidDataTypeException> {
        if actual_count > max_valid_count {
            return Err(InvalidDataTypeException::with_message(format!(
                "{} data type at {} has a {} count of {}, which exceeds the expected maximum of {}.",
                self.get_name(),
                self.get_address(),
                count_type,
                actual_count,
                max_valid_count
            )));
        }
        Ok(())
    }

    /// `getDefaultInvalidMessage()`.
    fn get_default_invalid_message(&self) -> String {
        format!("{} data type at {} isn't valid.", self.get_name(), self.get_address())
    }

    /// `invalid()`.
    ///
    /// # Errors
    /// Always: `InvalidDataTypeException` with the default message.
    fn invalid(&self) -> Result<(), InvalidDataTypeException> {
        Err(InvalidDataTypeException::with_message(self.get_default_invalid_message()))
    }

    /// `invalid(Exception)`.
    ///
    /// # Errors
    /// Always: the default message with the cause's message appended.
    fn invalid_because(&self, cause: &dyn std::error::Error) -> Result<(), InvalidDataTypeException> {
        let mut message = self.get_default_invalid_message();
        let cause_message = cause.to_string();
        if !cause_message.is_empty() {
            message.push(' ');
            message.push_str(&cause_message);
        }
        Err(InvalidDataTypeException::with_message(message))
    }

    /// `invalid(String)`.
    ///
    /// # Errors
    /// Always: the default message with `suffix` appended.
    fn invalid_with(&self, suffix: &str) -> Result<(), InvalidDataTypeException> {
        let mut message = self.get_default_invalid_message();
        if !suffix.is_empty() {
            message.push(' ');
            message.push_str(suffix);
        }
        Err(InvalidDataTypeException::with_message(message))
    }
}

/// The private `doValidate()`.
fn do_validate<M: CreateDataTypeModel + ?Sized>(model: &M) -> Result<(), InvalidDataTypeException> {
    let name = model.get_name();
    let address = model.get_address();
    if !model.is_windows() {
        return Err(InvalidDataTypeException::with_message(format!(
            "{name} data type model is only valid for Visual Studio windows PE."
        )));
    }
    if !model.base().is_valid_address() {
        return Err(InvalidDataTypeException::with_message(format!("{name} data type isn't at a valid address {address}.")));
    }
    if !model.is_loaded_and_initialized_address() {
        return Err(InvalidDataTypeException::with_message(format!(
            "{name} data type isn't on a loaded and initialized address {address}."
        )));
    }
    model.check_data_type()?;
    if !model.fits_in_single_memory_block() {
        return Err(InvalidDataTypeException::with_message(format!(
            "{name} data type doesn't fit in a single memory block when placed at {address}."
        )));
    }
    let alignment = i64::from(model.get_alignment());
    if alignment > 0 && address.offset() % alignment != 0 {
        return Err(InvalidDataTypeException::with_message(format!("{name} data type is not properly aligned at {address}.")));
    }
    let count = i64::from(model.get_count());
    let num_bytes = i64::from(model.get_data_type_length()) * count;
    if num_bytes <= 0 {
        return Err(InvalidDataTypeException::with_message(format!(
            "Cannot determine length for {name} data type at {address}."
        )));
    }
    let end = address.add(num_bytes - 1).map_err(|_| {
        InvalidDataTypeException::with_message(format!("{name} data type doesn't fit in memory at {address}."))
    })?;
    let options = model.get_validation_options();
    let program = model.base().program();
    if !options.should_ignore_instructions() && contains_instruction(program, address, &end) {
        return Err(InvalidDataTypeException::with_message(format!(
            "Instructions are in the way of {count} {name} data type(s) at {address}."
        )));
    }
    if !options.should_ignore_defined_data() && contains_defined_data(program, address, &end) {
        return Err(InvalidDataTypeException::with_message(format!(
            "Defined data is in the way of {count} {name} data type(s) at {address}."
        )));
    }
    Ok(())
}

/// `containsInstruction(Listing, Address, Address)`: an instruction contains `start` or starts in
/// `[start, end]`.
pub fn contains_instruction(program: &ProgramDB, start: &Address, end: &Address) -> bool {
    let listing = program.get_listing_store();
    let listing = listing.read().unwrap_or_else(|p| p.into_inner());
    listing.instruction_containing(start).is_some() || listing.instructions_in(start, end).next().is_some()
}

/// `containsDefinedData(Listing, Address, Address)`: defined data contains `start` or starts in
/// `[start, end]`.
pub fn contains_defined_data(program: &ProgramDB, start: &Address, end: &Address) -> bool {
    let listing = program.get_listing_store();
    let listing = listing.read().unwrap_or_else(|p| p.into_inner());
    listing.defined_data_containing(start).is_some() || listing.defined_data_in(start, end).next().is_some()
}
