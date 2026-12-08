//! Port of `ghidra.app.cmd.data.exceptionhandling.CreateEHESTypeListBackgroundCmd`: creates an
//! `ESTypeList` and the handler types it refers to.

use crate::app::cmd::data::abstract_create_data_background_cmd::{CmdError, CmdState, CreateDataBackgroundCmd};
use crate::app::cmd::data::abstract_create_data_type_model::CreateDataTypeModel;
use crate::app::cmd::data::exception_handling::create_eh_catch_handler_map_background_cmd::CreateEhCatchHandlerMapBackgroundCmd;
use crate::app::cmd::data::exception_handling::eh_es_type_list_model::{EhEsTypeListModel, DATA_TYPE_NAME};
use crate::app::util::datatype::microsoft::data_apply_options::DataApplyOptions;
use crate::app::util::datatype::microsoft::data_validation_options::DataValidationOptions;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// Creates an `ESTypeList` at an address.
pub struct CreateEhEsTypeListBackgroundCmd {
    state: CmdState<EhEsTypeListModel>,
}

impl CreateEhEsTypeListBackgroundCmd {
    /// A command for applying an `ESTypeList` at `address` with the default options.
    pub fn new(address: Address) -> Self {
        Self::with_options(address, DataValidationOptions::new(), DataApplyOptions::new())
    }

    /// A command for applying an `ESTypeList` at `address` with the given options.
    pub fn with_options(address: Address, validation_options: DataValidationOptions, apply_options: DataApplyOptions) -> Self {
        CreateEhEsTypeListBackgroundCmd { state: CmdState::new(DATA_TYPE_NAME, address, 1, validation_options, apply_options) }
    }

    /// `createCatchHandlerMapEntries()`: the `HandlerType`s of the type list.
    fn create_catch_handler_map_entries(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CancelledException> {
        monitor.set_message("Creating HandlerTypes for ESTypeList");
        let validation_options = self.state.validation_options.clone();
        let apply_options = self.state.apply_options.clone();
        let program = self.state.model.as_ref().expect("a command has its model before creating associated data").base().program_arc();
        let gathered = {
            let model = self.state.model.as_mut().expect("a command has its model before creating associated data");
            (|| {
                let component_address = model.get_component_address_of_handler_type_map_address()?;
                let map_address = model.get_handler_type_map_address()?;
                let catch_handler_count = model.get_handler_type_count()?;
                Ok::<_, crate::program::model::data::invalid_data_type_exception::InvalidDataTypeException>((
                    component_address,
                    map_address,
                    catch_handler_count,
                ))
            })()
        };
        let (component_address, handler_type_map_address, catch_handler_count) = match gathered {
            Ok(values) => values,
            Err(e) => {
                // Shouldn't happen. create...() is only called if model is valid.
                let data_address = self.state.data_address().clone();
                self.handle_error_message(&program, &data_address, &e.to_string());
                return Ok(false);
            }
        };
        let Some(handler_type_map_address) = handler_type_map_address else {
            return Ok(true); // No catch handler info to create.
        };
        if catch_handler_count == 0 {
            return Ok(true); // No catch handler info to create.
        }
        monitor.check_cancelled()?;
        let catch_handler_model = {
            let model = self.state.model.as_mut().expect("a command has its model before creating associated data");
            model.get_catch_handler_model()
        };
        let mut catch_handler_model = match catch_handler_model {
            Ok(Some(catch_handler_model)) => catch_handler_model,
            Ok(None) => return Ok(true),
            Err(e) => {
                let data_address = self.state.data_address().clone();
                self.handle_error_message(&program, &data_address, &e.to_string());
                return Ok(false);
            }
        };
        if let Err(e) = catch_handler_model.validate() {
            let name = catch_handler_model.get_name();
            self.handle_error_message_with(&program, name, &handler_type_map_address, &component_address, Some(&e.to_string()));
            return Ok(false);
        }
        monitor.check_cancelled()?;
        let mut cmd =
            CreateEhCatchHandlerMapBackgroundCmd::with_options(handler_type_map_address, catch_handler_count, validation_options, apply_options);
        Ok(cmd.apply_to(&program, monitor))
    }
}

impl CreateDataBackgroundCmd for CreateEhEsTypeListBackgroundCmd {
    type Model = EhEsTypeListModel;

    fn state(&self) -> &CmdState<EhEsTypeListModel> {
        &self.state
    }

    fn state_mut(&mut self) -> &mut CmdState<EhEsTypeListModel> {
        &mut self.state
    }

    fn create_model(&mut self, program: &ProgramDB) {
        if self.state.model.is_none() {
            let model = EhEsTypeListModel::new(program, self.state.data_address().clone(), self.state.validation_options.clone());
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
