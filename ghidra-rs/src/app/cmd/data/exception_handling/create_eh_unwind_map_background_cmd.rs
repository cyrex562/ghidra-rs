//! Port of `ghidra.app.cmd.data.exceptionhandling.CreateEHUnwindMapBackgroundCmd`: creates the
//! `UnwindMapEntry`s of an unwind map and a label and function for each unwind action.

use crate::app::cmd::data::abstract_create_data_background_cmd::{CmdError, CmdState, CreateDataBackgroundCmd};
use crate::app::cmd::data::abstract_create_data_type_model::CreateDataTypeModel;
use crate::app::cmd::data::ehdata_type_utilities;
use crate::app::cmd::data::exception_handling::eh_unwind_model::{EhUnwindModel, DATA_TYPE_NAME};
use crate::app::util::datatype::microsoft::data_apply_options::DataApplyOptions;
use crate::app::util::datatype::microsoft::data_validation_options::DataValidationOptions;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// Creates a map of `UnwindMapEntry`s at an address.
pub struct CreateEhUnwindMapBackgroundCmd {
    state: CmdState<EhUnwindModel>,
}

impl CreateEhUnwindMapBackgroundCmd {
    /// A command for applying `count` `UnwindMapEntry`s at `address` with the default options.
    pub fn new(address: Address, count: i32) -> Self {
        Self::with_options(address, count, DataValidationOptions::new(), DataApplyOptions::new())
    }

    /// A command for applying `count` `UnwindMapEntry`s at `address` with the given options.
    pub fn with_options(address: Address, count: i32, validation_options: DataValidationOptions, apply_options: DataApplyOptions) -> Self {
        CreateEhUnwindMapBackgroundCmd { state: CmdState::new(DATA_TYPE_NAME, address, count, validation_options, apply_options) }
    }

    /// `createActionRefsAndSymbols()`: a label (`Unwind_<address>`) and a function at every
    /// unwind action.
    fn create_action_refs_and_symbols(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CancelledException> {
        monitor.set_message("Creating Unwind action markup");
        let mut result = true;
        let count = self.state.count;
        let apply_options = self.state.apply_options.clone();
        let program = self.state.model.as_ref().expect("a command has its model before creating associated data").base().program_arc();
        for unwind_entry_ordinal in 0..count {
            monitor.check_cancelled()?;
            let action_address = {
                let model = self.state.model.as_mut().expect("a command has its model before creating associated data");
                match model.get_action_address(unwind_entry_ordinal) {
                    Ok(address) => address,
                    Err(e) => {
                        // Shouldn't happen. create...() is only called if model is valid.
                        let data_address = self.state.data_address().clone();
                        self.handle_error_message(&program, &data_address, &e.to_string());
                        return Ok(false);
                    }
                }
            };
            let Some(action_address) = action_address else {
                continue; // No unwind action address for this UnwindMap record.
            };
            if apply_options.should_create_label() && ehdata_type_utilities::create_default_symbol_if_needed(&program, "Unwind", &action_address).is_none() {
                result = false;
            }
            if apply_options.should_create_function() && !ehdata_type_utilities::create_function_if_needed(&program, &action_address) {
                result = false;
            }
        }
        Ok(result)
    }
}

impl CreateDataBackgroundCmd for CreateEhUnwindMapBackgroundCmd {
    type Model = EhUnwindModel;

    fn state(&self) -> &CmdState<EhUnwindModel> {
        &self.state
    }

    fn state_mut(&mut self) -> &mut CmdState<EhUnwindModel> {
        &mut self.state
    }

    fn create_model(&mut self, program: &ProgramDB) {
        if self.state.model.is_none() {
            let model = EhUnwindModel::new(program, self.state.count, self.state.data_address().clone(), self.state.validation_options.clone());
            self.state.model = Some(model);
        }
    }

    fn create_associated_data(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CancelledException> {
        self.create_action_refs_and_symbols(monitor)
    }

    /// No markup.
    fn create_markup(&mut self, _monitor: &dyn TaskMonitor) -> Result<bool, CmdError> {
        Ok(true)
    }
}
