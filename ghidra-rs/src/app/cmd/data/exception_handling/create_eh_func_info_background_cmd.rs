//! Port of `ghidra.app.cmd.data.exceptionhandling.CreateEHFuncInfoBackgroundCmd`: creates a
//! `FuncInfo` and the unwind map, try block map, instruction pointer to state map and exception
//! specification type list it refers to.

use crate::app::cmd::data::abstract_create_data_background_cmd::{CmdError, CmdState, CreateDataBackgroundCmd};
use crate::app::cmd::data::abstract_create_data_type_model::CreateDataTypeModel;
use crate::app::cmd::data::exception_handling::create_eh_es_type_list_background_cmd::CreateEhEsTypeListBackgroundCmd;
use crate::app::cmd::data::exception_handling::create_eh_ip_to_state_map_background_cmd::CreateEhIpToStateMapBackgroundCmd;
use crate::app::cmd::data::exception_handling::create_eh_try_block_map_background_cmd::CreateEhTryBlockMapBackgroundCmd;
use crate::app::cmd::data::exception_handling::create_eh_unwind_map_background_cmd::CreateEhUnwindMapBackgroundCmd;
use crate::app::cmd::data::exception_handling::eh_function_info_model::{EhFunctionInfoModel, FuncInfoError, DATA_TYPE_NAME};
use crate::app::util::datatype::microsoft::data_apply_options::DataApplyOptions;
use crate::app::util::datatype::microsoft::data_validation_options::DataValidationOptions;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::data::invalid_data_type_exception::InvalidDataTypeException;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// Creates a `FuncInfo` at an address.
pub struct CreateEhFuncInfoBackgroundCmd {
    state: CmdState<EhFunctionInfoModel>,
}

/// The map a `FuncInfo` refers to: where it is, how many entries it has and which component says so.
struct MapReference {
    component_address: Address,
    map_address: Option<Address>,
    count: i32,
}

impl CreateEhFuncInfoBackgroundCmd {
    /// A command for applying a `FuncInfo` at `address` with the default options.
    pub fn new(address: Address) -> Self {
        Self::with_options(address, DataValidationOptions::new(), DataApplyOptions::new())
    }

    /// A command for applying a `FuncInfo` at `address` with the given options.
    pub fn with_options(address: Address, validation_options: DataValidationOptions, apply_options: DataApplyOptions) -> Self {
        CreateEhFuncInfoBackgroundCmd { state: CmdState::new(DATA_TYPE_NAME, address, 1, validation_options, apply_options) }
    }

    fn program(&self) -> std::sync::Arc<ProgramDB> {
        self.state.model.as_ref().expect("a command has its model before creating associated data").base().program_arc()
    }

    /// Shouldn't happen: `create...()` is only called when the model is valid.
    fn model_failed(&mut self, program: &ProgramDB, e: &dyn std::fmt::Display) -> Result<bool, CancelledException> {
        let data_address = self.state.data_address().clone();
        self.handle_error_message(program, &data_address, &e.to_string());
        Ok(false)
    }

    fn create_unwind_map_entries(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CancelledException> {
        monitor.set_message("Creating UnwindMap");
        monitor.check_cancelled()?;
        let program = self.program();
        let reference = {
            let model = self.state.model.as_mut().expect("a command has its model before creating associated data");
            (|| -> Result<MapReference, InvalidDataTypeException> {
                Ok(MapReference {
                    component_address: model.get_component_address_of_unwind_map_address()?,
                    map_address: model.get_unwind_map_address()?,
                    count: model.get_unwind_count()?,
                })
            })()
        };
        let reference = match reference {
            Ok(reference) => reference,
            Err(e) => return self.model_failed(&program, &e),
        };
        let Some(map_address) = reference.map_address.clone().filter(|_| reference.count != 0) else {
            return Ok(true); // No unwind info to create.
        };
        let validated = {
            let model = self.state.model.as_mut().expect("a command has its model before creating associated data");
            match model.get_unwind_model() {
                Ok(Some(unwind_model)) => Ok(unwind_model.validate().map_err(|e| (unwind_model.get_name(), e))),
                Ok(None) => return Ok(true),
                Err(e) => Err(e),
            }
        };
        match validated {
            Err(e) => return self.model_failed(&program, &e),
            Ok(Err((name, e))) => {
                self.handle_error_message_with(&program, name, &map_address, &reference.component_address, Some(&e.to_string()));
                return Ok(false);
            }
            Ok(Ok(())) => {}
        }
        let mut cmd = CreateEhUnwindMapBackgroundCmd::with_options(
            map_address,
            reference.count,
            self.state.validation_options.clone(),
            self.state.apply_options.clone(),
        );
        Ok(cmd.apply_to(&program, monitor))
    }

    fn create_try_block_map_entries(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CancelledException> {
        monitor.set_message("Creating TryBlockMap");
        monitor.check_cancelled()?;
        let program = self.program();
        let reference = {
            let model = self.state.model.as_mut().expect("a command has its model before creating associated data");
            (|| -> Result<MapReference, InvalidDataTypeException> {
                Ok(MapReference {
                    component_address: model.get_component_address_of_try_block_map_address()?,
                    map_address: model.get_try_block_map_address()?,
                    count: model.get_try_block_count()?,
                })
            })()
        };
        let reference = match reference {
            Ok(reference) => reference,
            Err(e) => return self.model_failed(&program, &e),
        };
        let Some(map_address) = reference.map_address.clone().filter(|_| reference.count != 0) else {
            return Ok(true); // No try block info to create.
        };
        let validated = {
            let model = self.state.model.as_mut().expect("a command has its model before creating associated data");
            match model.get_try_block_model() {
                Ok(Some(try_block_model)) => Ok(try_block_model.validate().map_err(|e| (try_block_model.get_name(), e))),
                Ok(None) => return Ok(true),
                Err(e) => Err(e),
            }
        };
        match validated {
            Err(e) => return self.model_failed(&program, &e),
            Ok(Err((name, e))) => {
                self.handle_error_message_with(&program, name, &map_address, &reference.component_address, Some(&e.to_string()));
                return Ok(false);
            }
            Ok(Ok(())) => {}
        }
        let mut cmd = CreateEhTryBlockMapBackgroundCmd::with_options(
            map_address,
            reference.count,
            self.state.validation_options.clone(),
            self.state.apply_options.clone(),
        );
        Ok(cmd.apply_to(&program, monitor))
    }

    fn create_ip_to_state_map_entries(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CancelledException> {
        monitor.set_message("Creating IPToStateMap");
        monitor.check_cancelled()?;
        let program = self.program();
        let reference = {
            let model = self.state.model.as_mut().expect("a command has its model before creating associated data");
            (|| -> Result<MapReference, InvalidDataTypeException> {
                Ok(MapReference {
                    component_address: model.get_component_address_of_ip_to_state_map_address()?,
                    map_address: model.get_ip_to_state_map_address()?,
                    count: model.get_ip_to_state_count()?,
                })
            })()
        };
        let reference = match reference {
            Ok(reference) => reference,
            Err(e) => return self.model_failed(&program, &e),
        };
        let Some(map_address) = reference.map_address.clone().filter(|_| reference.count != 0) else {
            return Ok(true); // No IP to state info to create.
        };
        let validated = {
            let model = self.state.model.as_mut().expect("a command has its model before creating associated data");
            match model.get_ip_to_state_model() {
                Ok(Some(ip_to_state_model)) => Ok(ip_to_state_model.validate().map_err(|e| (ip_to_state_model.get_name(), e))),
                Ok(None) => return Ok(true),
                Err(e) => Err(e),
            }
        };
        match validated {
            Err(e) => return self.model_failed(&program, &e),
            Ok(Err((name, e))) => {
                self.handle_error_message_with(&program, name, &map_address, &reference.component_address, Some(&e.to_string()));
                return Ok(false);
            }
            Ok(Ok(())) => {}
        }
        let mut cmd = CreateEhIpToStateMapBackgroundCmd::with_options(
            map_address,
            reference.count,
            self.state.validation_options.clone(),
            self.state.apply_options.clone(),
        );
        Ok(cmd.apply_to(&program, monitor))
    }

    fn create_es_type_list_entries(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CancelledException> {
        monitor.set_message("Creating ESTypeList");
        monitor.check_cancelled()?;
        let program = self.program();
        let gathered = {
            let model = self.state.model.as_mut().expect("a command has its model before creating associated data");
            (|| -> Result<(Address, Option<Address>), FuncInfoError> {
                let component_address = model.get_component_address_of_es_type_list_address()?;
                let es_type_list_address = model.get_es_type_list_address()?;
                // making the model is where a missing address is reported
                model.get_es_type_list_model()?;
                Ok((component_address, es_type_list_address))
            })()
        };
        let (component_address, es_type_list_address) = match gathered {
            Ok(values) => values,
            Err(FuncInfoError::Undefined(_)) => return Ok(true), // No ES type list to create.
            Err(FuncInfoError::Invalid(e)) => return self.model_failed(&program, &e),
        };
        let Some(es_type_list_address) = es_type_list_address else {
            return Ok(true); // No ES type list to create.
        };
        let validated = {
            let model = self.state.model.as_mut().expect("a command has its model before creating associated data");
            match model.get_es_type_list_model() {
                Ok(es_type_list_model) => es_type_list_model.validate().map_err(|e| (es_type_list_model.get_name(), e)),
                Err(_) => return Ok(true),
            }
        };
        if let Err((name, e)) = validated {
            self.handle_error_message_with(&program, name, &es_type_list_address, &component_address, Some(&e.to_string()));
            return Ok(false);
        }
        let mut cmd = CreateEhEsTypeListBackgroundCmd::with_options(
            es_type_list_address,
            self.state.validation_options.clone(),
            self.state.apply_options.clone(),
        );
        Ok(cmd.apply_to(&program, monitor))
    }
}

impl CreateDataBackgroundCmd for CreateEhFuncInfoBackgroundCmd {
    type Model = EhFunctionInfoModel;

    fn state(&self) -> &CmdState<EhFunctionInfoModel> {
        &self.state
    }

    fn state_mut(&mut self) -> &mut CmdState<EhFunctionInfoModel> {
        &mut self.state
    }

    fn create_model(&mut self, program: &ProgramDB) {
        if self.state.model.is_none() {
            let model = EhFunctionInfoModel::new(program, self.state.data_address().clone(), self.state.validation_options.clone());
            self.state.model = Some(model);
        }
    }

    fn create_associated_data(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CancelledException> {
        let unwind_map_success = self.create_unwind_map_entries(monitor)?;
        let try_block_map_success = self.create_try_block_map_entries(monitor)?;
        let ip_to_state_map_success = self.create_ip_to_state_map_entries(monitor)?;
        let type_list_success = self.create_es_type_list_entries(monitor)?;
        Ok(unwind_map_success && try_block_map_success && ip_to_state_map_success && type_list_success)
    }

    /// No markup.
    fn create_markup(&mut self, _monitor: &dyn TaskMonitor) -> Result<bool, CmdError> {
        Ok(true)
    }
}
