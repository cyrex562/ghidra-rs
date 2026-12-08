//! Port of `ghidra.app.cmd.data.AbstractCreateDataBackgroundCmd`: the base of the commands that
//! validate a Microsoft data type model, lay its data down, mark it up (labels, comments) and
//! follow it to the data it refers to.
//!
//! Shape: Java's generic abstract class is the shared state [`CmdState`] plus the trait
//! [`CreateDataBackgroundCmd`], whose required methods are the abstract hooks (`createModel`,
//! `createMarkup`, `createAssociatedData`) and whose provided methods are the concrete ones
//! (`applyTo`, `doApplyTo`, `createData`, `matchingDataExists` and the error handlers). The
//! `BackgroundCommand` plumbing (progress dialogs, undo) is not part of this port: a command is
//! run with [`CreateDataBackgroundCmd::apply_to`] on the program it is for.
//!
//! A command that Java builds from an already validated model (`new CreateRtti3BackgroundCmd(model.getRtti3Model(), ...)`)
//! is built from the address, count and the model's options instead and makes the model itself
//! when it runs, which gives the same result: the models are cheap to rebuild and the shared
//! validation options are carried over.

use std::sync::Arc;

use crate::app::cmd::data::abstract_create_data_type_model::CreateDataTypeModel;
use crate::app::util::datatype::microsoft::data_apply_options::DataApplyOptions;
use crate::app::util::datatype::microsoft::data_validation_options::DataValidationOptions;
use crate::app::util::datatype::microsoft::ms_data_type_utils;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::data::data_type::DataType;
use crate::program::model::data::invalid_data_type_exception::InvalidDataTypeException;
use crate::program::model::listing::bookmark_type;
use crate::program::model::listing::Program;
use crate::util::exception::CancelledException;
use crate::util::msg::Msg;
use crate::util::task::TaskMonitor;

/// What can stop a command part: the exceptions Java's `doApplyTo` catches or lets through.
#[derive(Debug)]
pub enum CmdError {
    /// The user cancelled the command.
    Cancelled(CancelledException),
    /// The model (or a referred to model) is not valid.
    InvalidDataType(InvalidDataTypeException),
    /// The markup could not be applied (`InvalidInputException`).
    InvalidInput(String),
    /// The data could not be created (`CodeUnitInsertionException`).
    CodeUnitInsertion(String),
}

impl From<CancelledException> for CmdError {
    fn from(e: CancelledException) -> Self {
        CmdError::Cancelled(e)
    }
}

impl From<InvalidDataTypeException> for CmdError {
    fn from(e: InvalidDataTypeException) -> Self {
        CmdError::InvalidDataType(e)
    }
}

impl std::fmt::Display for CmdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CmdError::Cancelled(e) => write!(f, "{e}"),
            CmdError::InvalidDataType(e) => write!(f, "{e}"),
            CmdError::InvalidInput(m) | CmdError::CodeUnitInsertion(m) => write!(f, "{m}"),
        }
    }
}

/// The state `AbstractCreateDataBackgroundCmd` keeps.
pub struct CmdState<M> {
    /// The data type's name (`name`).
    pub name: String,
    address: Address,
    /// The number of data types to create (`count`).
    pub count: i32,
    /// The validation options (`validationOptions`).
    pub validation_options: DataValidationOptions,
    /// The apply options (`applyOptions`).
    pub apply_options: DataApplyOptions,
    /// The model (`model`), once made.
    pub model: Option<M>,
    status_msg: Option<String>,
}

impl<M> CmdState<M> {
    /// Port of the constructor taking the name, address, count and the two options.
    pub fn new(
        name: &str,
        address: Address,
        count: i32,
        validation_options: DataValidationOptions,
        apply_options: DataApplyOptions,
    ) -> Self {
        CmdState { name: name.to_string(), address, count, validation_options, apply_options, model: None, status_msg: None }
    }

    /// `getDataAddress()`.
    pub fn data_address(&self) -> &Address {
        &self.address
    }

    /// `setDataAddress(Address)`.
    pub fn set_data_address(&mut self, address: Address) {
        // the model belongs to the address it was made for
        self.model = None;
        self.address = address;
    }

    /// `getStatusMsg()`.
    pub fn status_msg(&self) -> Option<&str> {
        self.status_msg.as_deref()
    }

    /// `setStatusMsg(String)`.
    pub fn set_status_msg(&mut self, message: &str) {
        self.status_msg = Some(message.to_string());
    }
}

/// A command that creates a Microsoft data type from a model.
pub trait CreateDataBackgroundCmd {
    /// The model the command creates.
    type Model: CreateDataTypeModel;

    /// The shared state.
    fn state(&self) -> &CmdState<Self::Model>;

    /// The shared state, mutably.
    fn state_mut(&mut self) -> &mut CmdState<Self::Model>;

    /// `createModel(Program)`: makes (when needed) the model for this command's address.
    fn create_model(&mut self, program: &ProgramDB);

    /// `createMarkup()`: labels and comments the data just created.
    ///
    /// # Errors
    /// [`CmdError`] when the user cancels, the model is invalid or the markup cannot be applied.
    fn create_markup(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CmdError>;

    /// `createAssociatedData()`: creates the data the data just created refers to.
    ///
    /// # Errors
    /// [`CancelledException`] when the user cancels.
    fn create_associated_data(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CancelledException>;

    /// The command's name (`getName()`).
    fn get_name(&self) -> String {
        format!("Create {} Data", self.state().name)
    }

    /// `applyTo(Program, TaskMonitor)`: runs the command; `false` when it did not (fully) succeed
    /// or was cancelled.
    fn apply_to(&mut self, program: &ProgramDB, monitor: &dyn TaskMonitor) -> bool {
        match self.do_apply_to(program, monitor) {
            Ok(success) => success,
            Err(_) => {
                let message = format!("User cancelled {}.", self.get_name());
                self.state_mut().set_status_msg(&message);
                false
            }
        }
    }

    /// `doApplyTo(Program, TaskMonitor)`: validates the model, creates the data and its markup
    /// and, when data is followed, the associated data.
    ///
    /// # Errors
    /// [`CancelledException`] when the user cancels.
    fn do_apply_to(&mut self, program: &ProgramDB, monitor: &dyn TaskMonitor) -> Result<bool, CancelledException> {
        self.do_apply_to_default(program, monitor)
    }

    /// The body of `AbstractCreateDataBackgroundCmd.doApplyTo`, which an overriding command
    /// calls as `super.doApplyTo(...)`.
    ///
    /// # Errors
    /// [`CancelledException`] when the user cancels.
    fn do_apply_to_default(&mut self, program: &ProgramDB, monitor: &dyn TaskMonitor) -> Result<bool, CancelledException> {
        monitor.check_cancelled()?;
        self.create_model(program);
        let address = self.state().data_address().clone();
        let name = self.state().name.clone();
        let validated = match self.state_mut().model.as_mut() {
            Some(model) => model.validate(),
            None => return Ok(false),
        };
        if let Err(e) = validated {
            // Java lets the exception out of `doApplyTo`'s try block's catch list only for the
            // three it catches; an invalid model is one of them
            self.handle_error_message_with(program, &name, &address, &address, Some(&e.to_string()));
            return Ok(false);
        }
        // Are there any instructions in the way?
        let blocked = {
            let model = self.state().model.as_ref().expect("the model was just validated");
            model.is_blocked_by_instructions().map(|blocked| (blocked, model.get_name(), model.get_address().clone(), model.get_end_address()))
        };
        match blocked {
            Ok((true, model_name, model_address, end_address)) => {
                let end = end_address.map(|a| a.to_string()).unwrap_or_default();
                let message = format!(
                    "Cannot create data in {} using {} from {} to {} since there are instructions in the way.",
                    program.get_name(),
                    model_name,
                    model_address,
                    end
                );
                self.handle_error_message(program, &model_address, &message);
                return Ok(false);
            }
            Ok((false, ..)) => {}
            Err(e) => {
                self.handle_error_message(program, &address, &e.to_string());
                return Ok(false);
            }
        }
        let data_was_created = match self.create_data(monitor) {
            Ok(created) => created,
            Err(CmdError::Cancelled(e)) => return Err(e),
            Err(e) => {
                self.handle_error_message_with(program, &name, &address, &address, Some(&e.to_string()));
                return Ok(false);
            }
        };
        let mut success = true;
        // Create markup for the data just created.
        match self.create_markup(monitor) {
            Ok(_) => {}
            Err(CmdError::Cancelled(e)) => return Err(e),
            Err(CmdError::InvalidInput(message)) => {
                // Catch the exception and output the error, but still should create
                // associated data if possible, even though markup failed.
                self.handle_error_message_with(program, &name, &address, &address, Some(&message));
                success = false;
            }
            Err(e) => {
                self.handle_error_message_with(program, &name, &address, &address, Some(&e.to_string()));
                return Ok(false);
            }
        }
        // If data type didn't exist (was created) and following data when applying,
        if data_was_created && self.state().apply_options.should_follow_data() {
            // create any data referred to by the data just created
            success = self.create_associated_data(monitor)?;
        }
        let message = format!("{} completed successfully!", self.get_name());
        self.state_mut().set_status_msg(&message);
        Ok(success)
    }

    /// `createData()`: lays the model's data type down at the address; `false` when the data
    /// type is already there.
    ///
    /// # Errors
    /// [`CmdError`] when the data cannot be created or the user cancels.
    fn create_data(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CmdError> {
        self.create_data_default(monitor)
    }

    /// The body of `AbstractCreateDataBackgroundCmd.createData()`, which an overriding command
    /// calls as `super.createData()`.
    ///
    /// # Errors
    /// [`CmdError`] when the data cannot be created or the user cancels.
    fn create_data_default(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CmdError> {
        let address = self.state().data_address().clone();
        let count = self.state().count;
        let clear_defined = self.state().apply_options.should_clear_defined_data();
        let model = self.state().model.as_ref().expect("a command has its model before creating data");
        let program = model.get_program();
        let Some(mut data_type) = model.get_data_type() else {
            return Err(CmdError::CodeUnitInsertion(format!("Unable to get data type from model, {}.", model.get_name())));
        };
        let in_memory = Program::get_memory(program).is_some_and(|m| m.get_loaded_and_initialized_address_set().contains(&address));
        if !in_memory {
            return Err(CmdError::CodeUnitInsertion(format!(
                "Can't create an {} @ {} which isn't in loaded and initialized memory for {}",
                data_type.get_name(),
                address,
                program.get_name()
            )));
        }
        // When creating data, this will create an array with count number of elements of the
        // model's data type if the data type obtained from the model hasn't already done so.
        if !model.is_data_type_already_based_on_count() && count > 1 {
            data_type = ms_data_type_utils::array_of(data_type, count);
        }
        monitor.check_cancelled()?;
        // Is the data type already applied at the address?
        if matching_data_exists(&data_type, program, &address) {
            return Ok(false);
        }
        monitor.check_cancelled()?;
        // Create data at the address using the datatype.
        let length = data_type.get_length();
        let created = create_data_clearing(program, &address, Arc::clone(&data_type), length, clear_defined);
        created.map(|_| true).map_err(|e| CmdError::CodeUnitInsertion(e.to_string()))
    }

    /// `handleErrorMessage(Program, String, Address, Address)` with an optional exception message.
    fn handle_error_message_with(
        &mut self,
        program: &ProgramDB,
        data_name: &str,
        data_address: &Address,
        bookmark_address: &Address,
        exception_message: Option<&str>,
    ) {
        let message = format!("Couldn't create {data_name} data @ {data_address}.");
        let detailed = match exception_message {
            Some(m) if !m.is_empty() => format!("{message} {m}"),
            _ => message.clone(),
        };
        self.handle_error_message_for(program, bookmark_address, &detailed, &message);
    }

    /// `handleErrorMessage(Program, Address, String)`.
    fn handle_error_message(&mut self, program: &ProgramDB, bookmark_address: &Address, message: &str) {
        self.handle_error_message_for(program, bookmark_address, message, message);
    }

    /// `handleErrorMessage(Program, Address, String, String)`: logs the error, sets the status and
    /// (when asked to) bookmarks the address.
    fn handle_error_message_for(&mut self, program: &ProgramDB, bookmark_address: &Address, error_message: &str, status_message: &str) {
        Msg::error("AbstractCreateDataBackgroundCmd", &error_message);
        self.state_mut().set_status_msg(status_message);
        if self.state().apply_options.should_create_bookmarks() {
            program
                .get_bookmark_store()
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .set_bookmark(bookmark_address, bookmark_type::ERROR, "Data", error_message);
        }
    }

    /// `handleError(String)`.
    fn handle_error(&mut self, message: &str) {
        Msg::error("AbstractCreateDataBackgroundCmd", &message);
        self.state_mut().set_status_msg(message);
    }
}

/// `matchingDataExists(DataType, Program, Address)`: whether data of (an equivalent of)
/// `data_type` is already defined at `start_address`.
pub fn matching_data_exists(data_type: &Arc<dyn DataType>, program: &ProgramDB, start_address: &Address) -> bool {
    program.defined_data_at(start_address).is_some_and(|data| data.data_type().is_equivalent(data_type.as_ref()))
}

/// `DataUtilities.createData(program, address, dataType, length, clearDataMode)` with the clear
/// mode the apply options give (`getClearDataMode()`): all conflicting data when defined data
/// is to be cleared, only undefined data otherwise.
///
/// # Errors
/// The insertion error message.
pub fn create_data_clearing(
    program: &ProgramDB,
    address: &Address,
    data_type: Arc<dyn DataType>,
    length: i32,
    clear_defined: bool,
) -> Result<crate::program::database::code::listing_store::DefinedData, crate::program::util::CodeUnitInsertionException> {
    if clear_defined {
        program.create_data_clearing_conflicts_with_length(address, data_type, length)
    } else {
        program.create_data_clearing_undefined_with_length(address, data_type, length)
    }
}
