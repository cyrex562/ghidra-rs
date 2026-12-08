//! Port of `ghidra.app.cmd.data.rtti.CreateRtti2BackgroundCmd`: creates an `RTTIBaseClassArray`
//! and the base class descriptors it refers to.

use crate::app::cmd::data::abstract_create_data_background_cmd::{CmdError, CmdState, CreateDataBackgroundCmd};
use crate::app::cmd::data::abstract_create_data_type_model::CreateDataTypeModel;
use crate::app::cmd::data::rtti::create_rtti1_background_cmd::CreateRtti1BackgroundCmd;
use crate::app::cmd::data::rtti::rtti2_model::{Rtti2Model, DATA_TYPE_NAME};
use crate::app::cmd::data::rtti::rtti_markup;
use crate::app::util::datatype::microsoft::data_apply_options::DataApplyOptions;
use crate::app::util::datatype::microsoft::data_validation_options::DataValidationOptions;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

const RTTI_2_NAME: &str = "RTTI Base Class Array";

/// Creates an `RTTIBaseClassArray` at an address.
pub struct CreateRtti2BackgroundCmd {
    state: CmdState<Rtti2Model>,
    /// Only for initializing the model; the actual number of RTTI1 entries is the model's count.
    rtti1_count: i32,
}

impl CreateRtti2BackgroundCmd {
    /// A command for applying an RTTI2 data type holding `rtti1_count` entries at `address`.
    pub fn new(address: Address, rtti1_count: i32, validation_options: DataValidationOptions, apply_options: DataApplyOptions) -> Self {
        CreateRtti2BackgroundCmd { state: CmdState::new(DATA_TYPE_NAME, address, 1, validation_options, apply_options), rtti1_count }
    }

    fn create_rtti1s(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CancelledException> {
        let item_count = self.state.model.as_ref().expect("a command has its model before creating associated data").get_count();
        // Loop over the RTTI 1 pointers and create the referred to RTTI 1 structures.
        for rtti1_index in 0..item_count {
            if !self.create_rtti1(rtti1_index, monitor)? {
                return Ok(false); // Failed to create the RTTI1 data, markup, or associated data.
            }
        }
        Ok(true)
    }

    fn create_rtti1(&mut self, rtti1_index: i32, monitor: &dyn TaskMonitor) -> Result<bool, CancelledException> {
        monitor.check_cancelled()?;
        let (program, rtti1_address) = {
            let model = self.state.model.as_mut().expect("a command has its model before creating associated data");
            (model.base().program_arc(), model.get_rtti1_address(rtti1_index))
        };
        let Ok(Some(rtti1_address)) = rtti1_address else { return Ok(false) };
        let mut cmd = CreateRtti1BackgroundCmd::new(rtti1_address, self.state.validation_options.clone(), self.state.apply_options.clone());
        Ok(cmd.apply_to(&program, monitor))
    }
}

impl CreateDataBackgroundCmd for CreateRtti2BackgroundCmd {
    type Model = Rtti2Model;

    fn state(&self) -> &CmdState<Rtti2Model> {
        &self.state
    }

    fn state_mut(&mut self) -> &mut CmdState<Rtti2Model> {
        &mut self.state
    }

    fn create_model(&mut self, program: &ProgramDB) {
        if self.state.model.is_none() {
            let model = Rtti2Model::new(program, self.rtti1_count, self.state.data_address().clone(), self.state.validation_options.clone());
            self.state.model = Some(model);
        }
    }

    fn create_associated_data(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CancelledException> {
        self.create_rtti1s(monitor)
    }

    fn create_markup(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CmdError> {
        monitor.check_cancelled()?;
        let address = self.state.data_address().clone();
        let apply_options = self.state.apply_options.clone();
        let model = self.state.model.as_mut().expect("a command has its model before creating markup");
        let program = model.base().program_arc();
        let Some(rtti0_model) = model.get_rtti0_model()? else { return Ok(true) };
        monitor.check_cancelled()?;
        rtti_markup::create_label_and_plate_comment(&program, &address, rtti0_model, &apply_options, RTTI_2_NAME, "", RTTI_2_NAME, None);
        Ok(true)
    }
}
