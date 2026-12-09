//! Port of `ghidra.app.cmd.data.exceptionhandling.CreateEHCatchHandlerMapBackgroundCmd`: creates
//! the `HandlerType`s of a catch handler map, the type descriptors they refer to, and a label and
//! function for each catch handler.

use crate::app::cmd::data::abstract_create_data_background_cmd::{CmdError, CmdState, CreateDataBackgroundCmd};
use crate::app::cmd::data::abstract_create_data_type_model::CreateDataTypeModel;
use crate::app::cmd::data::create_type_descriptor_background_cmd::CreateTypeDescriptorBackgroundCmd;
use crate::app::cmd::data::ehdata_type_utilities;
use crate::app::cmd::data::exception_handling::eh_catch_handler_model::{EhCatchHandlerModel, DATA_TYPE_NAME};
use crate::app::util::datatype::microsoft::data_apply_options::DataApplyOptions;
use crate::app::util::datatype::microsoft::data_validation_options::DataValidationOptions;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// Creates a map of `HandlerType`s at an address.
pub struct CreateEhCatchHandlerMapBackgroundCmd {
    state: CmdState<EhCatchHandlerModel>,
}

impl CreateEhCatchHandlerMapBackgroundCmd {
    /// A command for applying `count` `HandlerType`s at `address` with the default options.
    pub fn new(address: Address, count: i32) -> Self {
        Self::with_options(address, count, DataValidationOptions::new(), DataApplyOptions::new())
    }

    /// A command for applying `count` `HandlerType`s at `address` with the given options.
    pub fn with_options(address: Address, count: i32, validation_options: DataValidationOptions, apply_options: DataApplyOptions) -> Self {
        CreateEhCatchHandlerMapBackgroundCmd { state: CmdState::new(DATA_TYPE_NAME, address, count, validation_options, apply_options) }
    }

    /// `createTypeDescriptors()`: the `TypeDescriptor` of every handler type.
    fn create_type_descriptors(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CancelledException> {
        monitor.set_message("Creating TypeDescriptors for HandlerTypes");
        let mut result = true;
        let count = self.state.count;
        let apply_options = self.state.apply_options.clone();
        let program = self.state.model.as_ref().expect("a command has its model before creating associated data").base().program_arc();
        for catch_handler_ordinal in 0..count {
            monitor.check_cancelled()?;
            let gathered = {
                let model = self.state.model.as_mut().expect("a command has its model before creating associated data");
                (|| {
                    let component_address = model.get_component_address_of_type_descriptor_address(catch_handler_ordinal)?;
                    let type_descriptor_address = model.get_type_descriptor_address(catch_handler_ordinal)?;
                    let type_descriptor_model = model.get_type_descriptor_model(catch_handler_ordinal)?;
                    Ok::<_, crate::program::model::data::invalid_data_type_exception::InvalidDataTypeException>((
                        component_address,
                        type_descriptor_address,
                        type_descriptor_model,
                    ))
                })()
            };
            let (component_address, type_descriptor_address, type_descriptor_model) = match gathered {
                Ok(values) => values,
                Err(e) => {
                    // Shouldn't happen. create...() is only called if model is valid.
                    let data_address = self.state.data_address().clone();
                    self.handle_error_message(&program, &data_address, &e.to_string());
                    return Ok(false);
                }
            };
            if type_descriptor_address.is_none() {
                continue; // No type descriptor for this HandlerType record.
            }
            let Some(mut type_descriptor_model) = type_descriptor_model else { continue };
            if let Err(e) = type_descriptor_model.validate() {
                let name = type_descriptor_model.get_name();
                let address = type_descriptor_model.get_address().clone();
                self.handle_error_message_with(&program, name, &address, &component_address, Some(&e.to_string()));
                result = false;
                continue;
            }
            if type_descriptor_model.get_count() == 0 {
                continue; // No type descriptor for this HandlerType record.
            }
            let mut cmd = CreateTypeDescriptorBackgroundCmd::with_options(
                type_descriptor_model.get_address().clone(),
                type_descriptor_model.get_validation_options().clone(),
                apply_options.clone(),
            );
            result &= cmd.apply_to(&program, monitor);
        }
        Ok(result)
    }

    /// `createHandlerRefsAndSymbols()`: a label (`Catch`, `Catch_All` and the address) and a
    /// function at every catch handler.
    fn create_handler_refs_and_symbols(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CmdError> {
        monitor.set_message("Creating catch handler markup");
        let program = self.state.model.as_ref().expect("a command has its model before creating markup").base().program_arc();
        let mut result = true;
        let count = self.state.count;
        let apply_options = self.state.apply_options.clone();
        for catch_handler_ordinal in 0..count {
            monitor.check_cancelled()?;
            let (component_address, reference_address) = {
                let model = self.state.model.as_mut().expect("a command has its model before creating markup");
                let component_address = model.get_component_address_of_catch_handler_address(catch_handler_ordinal)?;
                let reference_address = model.get_catch_handler_address(catch_handler_ordinal)?;
                (component_address, reference_address)
            };
            let Some(reference_address) = reference_address else {
                continue; // No catch handler for this HandlerType record.
            };
            if apply_options.should_create_label() {
                let name = {
                    let model = self.state.model.as_mut().expect("a command has its model before creating markup");
                    model.get_catch_handler_name(catch_handler_ordinal)
                };
                match name {
                    Ok(name) => {
                        if ehdata_type_utilities::create_default_symbol_if_needed(&program, &name, &reference_address).is_none() {
                            result = false;
                        }
                    }
                    Err(e) => {
                        let message = format!("Couldn't create name for catch handler at {reference_address}.");
                        self.handle_error_message_for(&program, &component_address, &format!("{message} {e}"), &message);
                        result = false;
                    }
                }
            }
            if apply_options.should_create_function() && !ehdata_type_utilities::create_function_if_needed(&program, &reference_address) {
                result = false;
            }
        }
        Ok(result)
    }
}

impl CreateDataBackgroundCmd for CreateEhCatchHandlerMapBackgroundCmd {
    type Model = EhCatchHandlerModel;

    fn state(&self) -> &CmdState<EhCatchHandlerModel> {
        &self.state
    }

    fn state_mut(&mut self) -> &mut CmdState<EhCatchHandlerModel> {
        &mut self.state
    }

    fn create_model(&mut self, program: &ProgramDB) {
        if self.state.model.is_none() {
            let model =
                EhCatchHandlerModel::new(program, self.state.count, self.state.data_address().clone(), self.state.validation_options.clone());
            self.state.model = Some(model);
        }
    }

    fn create_associated_data(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CancelledException> {
        self.create_type_descriptors(monitor)
    }

    fn create_markup(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CmdError> {
        self.create_handler_refs_and_symbols(monitor)
    }
}
