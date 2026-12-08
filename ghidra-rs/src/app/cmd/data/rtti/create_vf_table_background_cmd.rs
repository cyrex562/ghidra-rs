//! Port of `ghidra.app.cmd.data.rtti.CreateVfTableBackgroundCmd`: creates a virtual function
//! table (an array of pointers), the zero pointer that ends it and the meta pointer, the pointer
//! to the class's `RTTICompleteObjectLocator` that precedes it.

use crate::app::cmd::data::abstract_create_data_background_cmd::{create_data_clearing, CmdError, CmdState, CreateDataBackgroundCmd};
use crate::app::cmd::data::abstract_create_data_type_model::CreateDataTypeModel;
use crate::app::cmd::data::ehdata_type_utilities;
use crate::app::cmd::data::rtti::rtti_markup;
use crate::app::cmd::data::rtti::rtti_util;
use crate::app::cmd::data::rtti::vf_table_model::VfTableModel;
use crate::app::util::datatype::microsoft::data_apply_options::DataApplyOptions;
use crate::app::util::datatype::microsoft::data_validation_options::DataValidationOptions;
use crate::app::util::datatype::microsoft::ms_data_type_utils;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::data::data_type::DataType;
use crate::program::model::listing::CommentType;
use crate::util::exception::CancelledException;
use crate::util::msg::Msg;
use crate::util::task::TaskMonitor;

const NAME: &str = "vftable";
const VF_TABLE_LABEL: &str = "vftable";
const META_LABEL: &str = "meta";
const NAME_SEPARATOR: &str = "_";

/// Creates a virtual function table at an address.
pub struct CreateVfTableBackgroundCmd {
    state: CmdState<VfTableModel>,
}

impl CreateVfTableBackgroundCmd {
    /// A command for applying a vf table at `address`.
    pub fn new(address: Address, validation_options: DataValidationOptions, apply_options: DataApplyOptions) -> Self {
        CreateVfTableBackgroundCmd { state: CmdState::new(NAME, address, 1, validation_options, apply_options) }
    }

    fn create_table_terminator(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CmdError> {
        let clear_defined = self.state.apply_options.should_clear_defined_data();
        let address = self.state.data_address().clone();
        let model = self.state.model.as_mut().expect("a command has its model before creating associated data");
        let program = model.base().program_arc();
        // Create a zero pointer at the end of the vf table.
        let Some(data_type) = model.get_data_type() else { return Ok(false) };
        let Ok(terminator_address) = address.add(i64::from(data_type.get_length())) else { return Ok(false) };
        match ms_data_type_utils::get_absolute_address(&*program, &terminator_address) {
            Some(referenced) if referenced.offset() == 0 => {}
            _ => return Ok(false),
        }
        let pointer = ms_data_type_utils::pointer_to(&*program, None);
        let length = crate::program::model::listing::Program::get_default_pointer_size(&*program);
        let data = match create_data_clearing(&program, &terminator_address, pointer, length, clear_defined) {
            Ok(data) => data,
            Err(e) => {
                Msg::error("CreateVfTableBackgroundCmd", &format!("Couldn't create vf table's null terminator pointer. {e}"));
                return Ok(false);
            }
        };
        let Some(rtti0_model) = model.get_rtti0_model()? else { return Ok(false) };
        monitor.check_cancelled()?;
        let prefix = match rtti0_model.get_demangled_type_descriptor() {
            Some(demangled) => format!("{demangled}::"),
            None => format!("{}::", rtti0_model.get_original_typename().unwrap_or("null")),
        };
        program.set_comment(data.address(), CommentType::Eol, Some(&format!("terminator for {prefix}{VF_TABLE_LABEL}")));
        Ok(true)
    }

    fn create_meta_pointer(&mut self) -> bool {
        let clear_defined = self.state.apply_options.should_clear_defined_data();
        let model = self.state.model.as_ref().expect("a command has its model before creating associated data");
        let program = model.base().program_arc();
        let meta_address = model.get_meta_address();
        // Create a pointer to the RTTI4 associated with the vf table.
        let meta_pointer = ms_data_type_utils::pointer_to(&*program, None);
        let length = crate::program::model::listing::Program::get_default_pointer_size(&*program);
        match create_data_clearing(&program, &meta_address, meta_pointer, length, clear_defined) {
            Ok(_) => true,
            Err(e) => {
                Msg::error("CreateVfTableBackgroundCmd", &format!("Couldn't create vf table's meta pointer. {e}"));
                false
            }
        }
    }

    fn create_vf_table_markup(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CmdError> {
        let vf_table_address = self.state.data_address().clone();
        let apply_options = self.state.apply_options.clone();
        monitor.check_cancelled()?;
        let model = self.state.model.as_mut().expect("a command has its model before creating markup");
        let program = model.base().program_arc();
        let element_count = model.get_element_count();
        let Some(rtti0_model) = model.get_rtti0_model()? else { return Ok(true) };
        rtti_markup::create_label_and_plate_comment(
            &program,
            &vf_table_address,
            rtti0_model,
            &apply_options,
            VF_TABLE_LABEL,
            rtti_util::CONST_PREFIX,
            VF_TABLE_LABEL,
            None,
        );
        // Create functions that are referred to by the vf table.
        if apply_options.should_create_function() {
            let model = self.state.model.as_ref().expect("a command has its model before creating markup");
            for table_element_index in 0..element_count {
                monitor.check_cancelled()?;
                if let Some(vf_pointer) = model.get_virtual_function_pointer(table_element_index) {
                    ehdata_type_utilities::create_function_if_needed(&program, &vf_pointer);
                }
            }
        }
        Ok(true)
    }

    fn create_meta_markup(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CmdError> {
        let apply_options = self.state.apply_options.clone();
        let model = self.state.model.as_mut().expect("a command has its model before creating markup");
        let program = model.base().program_arc();
        let meta_address = model.get_meta_address();
        monitor.check_cancelled()?;
        let Some(rtti0_model) = model.get_rtti0_model()? else { return Ok(true) };
        monitor.check_cancelled()?;
        rtti_markup::create_label_and_plate_comment(
            &program,
            &meta_address,
            rtti0_model,
            &apply_options,
            &format!("{VF_TABLE_LABEL}{NAME_SEPARATOR}{META_LABEL}_ptr"),
            &format!("{META_LABEL} pointer for "),
            VF_TABLE_LABEL,
            None,
        );
        Ok(true)
    }
}

impl CreateDataBackgroundCmd for CreateVfTableBackgroundCmd {
    type Model = VfTableModel;

    fn state(&self) -> &CmdState<VfTableModel> {
        &self.state
    }

    fn state_mut(&mut self) -> &mut CmdState<VfTableModel> {
        &mut self.state
    }

    fn create_model(&mut self, program: &ProgramDB) {
        if self.state.model.is_none() {
            let model = VfTableModel::new(program, self.state.data_address().clone(), self.state.validation_options.clone());
            self.state.model = Some(model);
        }
    }

    fn create_associated_data(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CancelledException> {
        monitor.check_cancelled()?;
        let create_terminator_success = match self.create_table_terminator(monitor) {
            Ok(success) => success,
            Err(CmdError::Cancelled(e)) => return Err(e),
            Err(e) => {
                // log the message and continue with the other markup
                let (program, address) = {
                    let model = self.state.model.as_ref().expect("a command has its model before creating associated data");
                    (model.base().program_arc(), model.get_address().clone())
                };
                self.handle_error_message(&program, &address, &e.to_string());
                false
            }
        };
        let create_meta_success = self.create_meta_pointer();
        Ok(create_terminator_success && create_meta_success)
    }

    fn create_markup(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CmdError> {
        let created_vf_table_markup = self.create_vf_table_markup(monitor)?;
        let created_meta_markup = self.create_meta_markup(monitor)?;
        Ok(created_vf_table_markup && created_meta_markup)
    }
}
