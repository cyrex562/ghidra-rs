//! Port of `ghidra.app.cmd.data.rtti.CreateRtti3BackgroundCmd`: creates an
//! `RTTIClassHierarchyDescriptor` and the base class array it refers to.

use crate::app::cmd::data::abstract_create_data_background_cmd::{CmdError, CmdState, CreateDataBackgroundCmd};
use crate::app::cmd::data::abstract_create_data_type_model::CreateDataTypeModel;
use crate::app::cmd::data::rtti::create_rtti2_background_cmd::CreateRtti2BackgroundCmd;
use crate::app::cmd::data::rtti::rtti3_model::{Rtti3Model, DATA_TYPE_NAME};
use crate::app::cmd::data::rtti::rtti_markup;
use crate::app::util::datatype::microsoft::data_apply_options::DataApplyOptions;
use crate::app::util::datatype::microsoft::data_validation_options::DataValidationOptions;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

const RTTI_3_NAME: &str = "RTTI Class Hierarchy Descriptor";

/// Creates an `RTTIClassHierarchyDescriptor` at an address.
pub struct CreateRtti3BackgroundCmd {
    state: CmdState<Rtti3Model>,
}

impl CreateRtti3BackgroundCmd {
    /// A command for applying an RTTI3 data type at `address`.
    pub fn new(address: Address, validation_options: DataValidationOptions, apply_options: DataApplyOptions) -> Self {
        CreateRtti3BackgroundCmd { state: CmdState::new(DATA_TYPE_NAME, address, 1, validation_options, apply_options) }
    }

    fn create_rtti2(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CmdError> {
        monitor.check_cancelled()?;
        let (program, rtti2_address, rtti1_count) = {
            let model = self.state.model.as_mut().expect("a command has its model before creating associated data");
            let program = model.base().program_arc();
            let rtti1_count = model.get_rtti1_count()?;
            (program, model.get_rtti2_address()?, rtti1_count)
        };
        let Some(rtti2_address) = rtti2_address else { return Ok(false) };
        let mut cmd = CreateRtti2BackgroundCmd::new(
            rtti2_address,
            rtti1_count,
            self.state.validation_options.clone(),
            self.state.apply_options.clone(),
        );
        Ok(cmd.apply_to(&program, monitor))
    }
}

impl CreateDataBackgroundCmd for CreateRtti3BackgroundCmd {
    type Model = Rtti3Model;

    fn state(&self) -> &CmdState<Rtti3Model> {
        &self.state
    }

    fn state_mut(&mut self) -> &mut CmdState<Rtti3Model> {
        &mut self.state
    }

    fn create_model(&mut self, program: &ProgramDB) {
        if self.state.model.is_none() {
            let model = Rtti3Model::new(program, self.state.data_address().clone(), self.state.validation_options.clone());
            self.state.model = Some(model);
        }
    }

    fn create_associated_data(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CancelledException> {
        match self.create_rtti2(monitor) {
            Ok(created) => Ok(created),
            Err(CmdError::Cancelled(e)) => Err(e),
            Err(e) => {
                // log the message; there is no other markup to do
                let (program, address) = {
                    let model = self.state.model.as_ref().expect("a command has its model before creating associated data");
                    (model.base().program_arc(), model.get_address().clone())
                };
                self.handle_error_message(&program, &address, &e.to_string());
                Ok(false)
            }
        }
    }

    fn create_markup(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CmdError> {
        monitor.check_cancelled()?;
        let address = self.state.data_address().clone();
        let apply_options = self.state.apply_options.clone();
        let model = self.state.model.as_mut().expect("a command has its model before creating markup");
        let program = model.base().program_arc();
        let Some(rtti0_model) = model.get_rtti0_model()? else { return Ok(true) };
        monitor.check_cancelled()?;
        rtti_markup::create_label_and_plate_comment(&program, &address, rtti0_model, &apply_options, RTTI_3_NAME, "", RTTI_3_NAME, None);
        Ok(true)
    }
}
