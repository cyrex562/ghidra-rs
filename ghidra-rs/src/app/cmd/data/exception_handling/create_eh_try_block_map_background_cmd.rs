//! Port of `ghidra.app.cmd.data.exceptionhandling.CreateEHTryBlockMapBackgroundCmd`: creates the
//! `TryBlockMapEntry`s of a try block map and the catch handler maps they refer to.

use crate::app::cmd::data::abstract_create_data_background_cmd::{CmdError, CmdState, CreateDataBackgroundCmd};
use crate::app::cmd::data::abstract_create_data_type_model::CreateDataTypeModel;
use crate::app::cmd::data::exception_handling::create_eh_catch_handler_map_background_cmd::CreateEhCatchHandlerMapBackgroundCmd;
use crate::app::cmd::data::exception_handling::eh_try_block_model::{EhTryBlockModel, DATA_TYPE_NAME};
use crate::app::util::datatype::microsoft::data_apply_options::DataApplyOptions;
use crate::app::util::datatype::microsoft::data_validation_options::DataValidationOptions;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// Creates a map of `TryBlockMapEntry`s at an address.
pub struct CreateEhTryBlockMapBackgroundCmd {
    state: CmdState<EhTryBlockModel>,
}

impl CreateEhTryBlockMapBackgroundCmd {
    /// A command for applying `count` `TryBlockMapEntry`s at `address` with the default options.
    pub fn new(address: Address, count: i32) -> Self {
        Self::with_options(address, count, DataValidationOptions::new(), DataApplyOptions::new())
    }

    /// A command for applying `count` `TryBlockMapEntry`s at `address` with the given options.
    pub fn with_options(address: Address, count: i32, validation_options: DataValidationOptions, apply_options: DataApplyOptions) -> Self {
        CreateEhTryBlockMapBackgroundCmd { state: CmdState::new(DATA_TYPE_NAME, address, count, validation_options, apply_options) }
    }

    /// `createCatchHandlerMapEntries()`: the `HandlerType`s of every try block.
    fn create_catch_handler_map_entries(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CancelledException> {
        monitor.set_message("Creating HandlerTypes from TryBlockMap");
        let mut result = true;
        let count = self.state.count;
        let validation_options = self.state.validation_options.clone();
        let apply_options = self.state.apply_options.clone();
        let program = self.state.model.as_ref().expect("a command has its model before creating associated data").base().program_arc();
        for try_block_entry_ordinal in 0..count {
            monitor.check_cancelled()?;
            let gathered = {
                let model = self.state.model.as_mut().expect("a command has its model before creating associated data");
                (|| {
                    let component_address = model.get_component_address_of_catch_handler_map_address(try_block_entry_ordinal)?;
                    let map_address = model.get_catch_handler_map_address(try_block_entry_ordinal)?;
                    let catch_handler_count = model.get_catch_handler_count(try_block_entry_ordinal)?;
                    Ok::<_, crate::program::model::data::invalid_data_type_exception::InvalidDataTypeException>((
                        component_address,
                        map_address,
                        catch_handler_count,
                    ))
                })()
            };
            let (component_address, catch_handler_map_address, catch_handler_count) = match gathered {
                Ok(values) => values,
                Err(e) => {
                    // Shouldn't happen. create...() is only called if model is valid.
                    let data_address = self.state.data_address().clone();
                    self.handle_error_message(&program, &data_address, &e.to_string());
                    return Ok(false);
                }
            };
            let Some(catch_handler_map_address) = catch_handler_map_address else {
                continue; // No catch handler info to create.
            };
            if catch_handler_count == 0 {
                continue; // No catch handler info to create.
            }
            let mut catch_handler_model = {
                let model = self.state.model.as_mut().expect("a command has its model before creating associated data");
                match model.get_catch_handler_model(try_block_entry_ordinal) {
                    Ok(Some(catch_handler_model)) => catch_handler_model,
                    Ok(None) => continue,
                    Err(e) => {
                        let data_address = self.state.data_address().clone();
                        self.handle_error_message(&program, &data_address, &e.to_string());
                        return Ok(false);
                    }
                }
            };
            if let Err(e) = catch_handler_model.validate() {
                let name = catch_handler_model.get_name();
                self.handle_error_message_with(&program, name, &catch_handler_map_address, &component_address, Some(&e.to_string()));
                result = false;
                continue;
            }
            monitor.check_cancelled()?;
            let mut cmd = CreateEhCatchHandlerMapBackgroundCmd::with_options(
                catch_handler_map_address,
                catch_handler_count,
                validation_options.clone(),
                apply_options.clone(),
            );
            result &= cmd.apply_to(&program, monitor);
        }
        Ok(result)
    }
}

impl CreateDataBackgroundCmd for CreateEhTryBlockMapBackgroundCmd {
    type Model = EhTryBlockModel;

    fn state(&self) -> &CmdState<EhTryBlockModel> {
        &self.state
    }

    fn state_mut(&mut self) -> &mut CmdState<EhTryBlockModel> {
        &mut self.state
    }

    fn create_model(&mut self, program: &ProgramDB) {
        if self.state.model.is_none() {
            let model = EhTryBlockModel::new(program, self.state.count, self.state.data_address().clone(), self.state.validation_options.clone());
            self.state.model = Some(model);
        }
    }

    fn create_associated_data(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CancelledException> {
        self.create_catch_handler_map_entries(monitor)
    }

    /// No markup.
    fn create_markup(&mut self, _monitor: &dyn TaskMonitor) -> Result<bool, CmdError> {
        Ok(true)
    }
}
