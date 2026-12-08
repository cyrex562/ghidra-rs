//! Port of `ghidra.app.cmd.data.rtti.CreateRtti1BackgroundCmd`: creates an
//! `RTTIBaseClassDescriptor` and the type descriptor and class hierarchy descriptor it refers
//! to.

use crate::app::cmd::data::abstract_create_data_background_cmd::{CmdError, CmdState, CreateDataBackgroundCmd};
use crate::app::cmd::data::abstract_create_data_type_model::CreateDataTypeModel;
use crate::app::cmd::data::create_type_descriptor_background_cmd::CreateTypeDescriptorBackgroundCmd;
use crate::app::cmd::data::rtti::create_rtti3_background_cmd::CreateRtti3BackgroundCmd;
use crate::app::cmd::data::rtti::rtti1_model::{Rtti1Model, DATA_TYPE_NAME};
use crate::app::cmd::data::rtti::rtti_markup;
use crate::app::util::datatype::microsoft::data_apply_options::DataApplyOptions;
use crate::app::util::datatype::microsoft::data_validation_options::DataValidationOptions;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::symbol::symbol_utilities::{DefaultSymbolUtilities, SymbolUtilities};
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

const RTTI_1_NAME: &str = "RTTI Base Class Descriptor";

/// Creates an `RTTIBaseClassDescriptor` at an address.
pub struct CreateRtti1BackgroundCmd {
    state: CmdState<Rtti1Model>,
}

impl CreateRtti1BackgroundCmd {
    /// A command for applying an RTTI1 data type at `address`.
    pub fn new(address: Address, validation_options: DataValidationOptions, apply_options: DataApplyOptions) -> Self {
        CreateRtti1BackgroundCmd { state: CmdState::new(DATA_TYPE_NAME, address, 1, validation_options, apply_options) }
    }

    fn create_rtti0(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CancelledException> {
        monitor.check_cancelled()?;
        let (program, rtti0_address) = {
            let model = self.state.model.as_mut().expect("a command has its model before creating associated data");
            (model.base().program_arc(), model.get_rtti0_address())
        };
        let Ok(Some(rtti0_address)) = rtti0_address else { return Ok(false) };
        let mut cmd = CreateTypeDescriptorBackgroundCmd::with_options(
            rtti0_address,
            self.state.validation_options.clone(),
            self.state.apply_options.clone(),
        );
        Ok(cmd.apply_to(&program, monitor))
    }

    fn create_rtti3(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CancelledException> {
        monitor.check_cancelled()?;
        let (program, rtti3_address) = {
            let model = self.state.model.as_mut().expect("a command has its model before creating associated data");
            (model.base().program_arc(), model.get_rtti3_address())
        };
        let Ok(Some(rtti3_address)) = rtti3_address else { return Ok(false) };
        let mut cmd = CreateRtti3BackgroundCmd::new(rtti3_address, self.state.validation_options.clone(), self.state.apply_options.clone());
        Ok(cmd.apply_to(&program, monitor))
    }

    /// `getPMDAttrList`: `(mDisp,pDisp,vDisp,attributes)`.
    fn pmd_attr_list(model: &mut Rtti1Model) -> Result<String, crate::program::model::data::invalid_data_type_exception::InvalidDataTypeException> {
        let m_disp = model.get_m_disp()?;
        let p_disp = model.get_p_disp()?;
        let v_disp = model.get_v_disp()?;
        let attributes = model.get_attributes()?;
        Ok(format!("({m_disp},{p_disp},{v_disp},{attributes})"))
    }
}

impl CreateDataBackgroundCmd for CreateRtti1BackgroundCmd {
    type Model = Rtti1Model;

    fn state(&self) -> &CmdState<Rtti1Model> {
        &self.state
    }

    fn state_mut(&mut self) -> &mut CmdState<Rtti1Model> {
        &mut self.state
    }

    fn create_model(&mut self, program: &ProgramDB) {
        if self.state.model.is_none() {
            let model = Rtti1Model::new(program, self.state.data_address().clone(), self.state.validation_options.clone());
            self.state.model = Some(model);
        }
    }

    fn create_associated_data(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CancelledException> {
        // Java's non short circuiting `|`: both are created
        let rtti0 = self.create_rtti0(monitor)?;
        let rtti3 = self.create_rtti3(monitor)?;
        Ok(rtti0 | rtti3)
    }

    fn create_markup(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CmdError> {
        monitor.check_cancelled()?;
        let address = self.state.data_address().clone();
        let apply_options = self.state.apply_options.clone();
        let model = self.state.model.as_mut().expect("a command has its model before creating markup");
        let program = model.base().program_arc();
        if model.get_rtti0_model().is_none() {
            return Ok(true);
        }
        monitor.check_cancelled()?;
        let mut suffix = String::new();
        match Self::pmd_attr_list(model) {
            Ok(list) => suffix = format!(" at {list}"),
            Err(_) => {
                // Couldn't get pmd and attributes so leave it off and simply log the error.
                let message = format!("Unable to get PMD and attributes for RTTI1 at {address}.");
                self.handle_error(&message);
            }
        }
        let model = self.state.model.as_mut().expect("a command has its model before creating markup");
        let Some(rtti0_model) = model.get_rtti0_model() else { return Ok(true) };
        let label = DefaultSymbolUtilities.replace_invalid_chars(Some(&format!("{RTTI_1_NAME}{suffix}")), true).unwrap_or_default();
        rtti_markup::create_label_and_plate_comment(&program, &address, rtti0_model, &apply_options, &label, "", RTTI_1_NAME, Some(&suffix));
        Ok(true)
    }
}
