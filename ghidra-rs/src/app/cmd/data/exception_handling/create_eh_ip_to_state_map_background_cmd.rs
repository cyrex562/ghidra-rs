//! Port of `ghidra.app.cmd.data.exceptionhandling.CreateEHIPToStateMapBackgroundCmd`: creates the
//! `IPToStateMapEntry`s of an instruction pointer to state map.

use crate::app::cmd::data::abstract_create_data_background_cmd::{CmdError, CmdState, CreateDataBackgroundCmd};
use crate::app::cmd::data::exception_handling::eh_ip_to_state_model::{EhIpToStateModel, DATA_TYPE_NAME};
use crate::app::util::datatype::microsoft::data_apply_options::DataApplyOptions;
use crate::app::util::datatype::microsoft::data_validation_options::DataValidationOptions;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

/// Creates a map of `IPToStateMapEntry`s at an address.
pub struct CreateEhIpToStateMapBackgroundCmd {
    state: CmdState<EhIpToStateModel>,
}

impl CreateEhIpToStateMapBackgroundCmd {
    /// A command for applying `count` `IPToStateMapEntry`s at `address` with the default options.
    pub fn new(address: Address, count: i32) -> Self {
        Self::with_options(address, count, DataValidationOptions::new(), DataApplyOptions::new())
    }

    /// A command for applying `count` `IPToStateMapEntry`s at `address` with the given options.
    pub fn with_options(address: Address, count: i32, validation_options: DataValidationOptions, apply_options: DataApplyOptions) -> Self {
        CreateEhIpToStateMapBackgroundCmd { state: CmdState::new(DATA_TYPE_NAME, address, count, validation_options, apply_options) }
    }
}

impl CreateDataBackgroundCmd for CreateEhIpToStateMapBackgroundCmd {
    type Model = EhIpToStateModel;

    fn state(&self) -> &CmdState<EhIpToStateModel> {
        &self.state
    }

    fn state_mut(&mut self) -> &mut CmdState<EhIpToStateModel> {
        &mut self.state
    }

    fn create_model(&mut self, program: &ProgramDB) {
        if self.state.model.is_none() {
            let model = EhIpToStateModel::new(program, self.state.count, self.state.data_address().clone(), self.state.validation_options.clone());
            self.state.model = Some(model);
        }
    }

    /// The instruction pointers get no references of their own (`createIpRefs()`).
    fn create_associated_data(&mut self, _monitor: &dyn TaskMonitor) -> Result<bool, CancelledException> {
        Ok(true)
    }

    /// No markup.
    fn create_markup(&mut self, _monitor: &dyn TaskMonitor) -> Result<bool, CmdError> {
        Ok(true)
    }
}
