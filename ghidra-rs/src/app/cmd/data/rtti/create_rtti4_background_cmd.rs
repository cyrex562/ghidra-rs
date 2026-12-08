//! Port of `ghidra.app.cmd.data.rtti.CreateRtti4BackgroundCmd`: creates one or more
//! `RTTICompleteObjectLocator`s, the type descriptor and class hierarchy descriptor each refers
//! to and (when data is followed) the virtual function table that points back at each.

use std::collections::HashMap;
use std::sync::Arc;

use crate::app::cmd::data::abstract_create_data_background_cmd::{CmdError, CmdState, CreateDataBackgroundCmd};
use crate::app::cmd::data::abstract_create_data_type_model::CreateDataTypeModel;
use crate::app::cmd::data::create_type_descriptor_background_cmd::CreateTypeDescriptorBackgroundCmd;
use crate::app::cmd::data::rtti::create_rtti3_background_cmd::CreateRtti3BackgroundCmd;
use crate::app::cmd::data::rtti::create_vf_table_background_cmd::CreateVfTableBackgroundCmd;
use crate::app::cmd::data::rtti::rtti4_model::{Rtti4Model, DATA_TYPE_NAME};
use crate::app::cmd::data::rtti::rtti_markup;
use crate::app::cmd::data::rtti::rtti_search;
use crate::app::cmd::data::rtti::rtti_util;
use crate::app::cmd::data::rtti::vf_table_model::VfTableModel;
use crate::app::util::datatype::microsoft::data_apply_options::DataApplyOptions;
use crate::app::util::datatype::microsoft::data_validation_options::DataValidationOptions;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::Address;
use crate::program::model::listing::Program;
use crate::program::model::mem::MemoryBlock;
use crate::program::util::program_memory_util;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;

const RTTI_4_NAME: &str = "RTTI Complete Object Locator";

/// Creates `RTTICompleteObjectLocator` data types at one or more addresses.
pub struct CreateRtti4BackgroundCmd {
    state: CmdState<Rtti4Model>,
    vf_table_blocks: Vec<Arc<dyn MemoryBlock>>,
    rtti4_locations: Vec<Address>,
}

impl CreateRtti4BackgroundCmd {
    /// A command for applying an RTTI4 data type at `address`; `vf_table_blocks` are the memory
    /// blocks searched for the virtual function table.
    pub fn new(
        address: Address,
        vf_table_blocks: Vec<Arc<dyn MemoryBlock>>,
        validation_options: DataValidationOptions,
        apply_options: DataApplyOptions,
    ) -> Self {
        Self::for_addresses(vec![address], vf_table_blocks, validation_options, apply_options)
    }

    /// A command for applying RTTI4 data types at each of `addresses` (which must not be empty).
    pub fn for_addresses(
        addresses: Vec<Address>,
        vf_table_blocks: Vec<Arc<dyn MemoryBlock>>,
        validation_options: DataValidationOptions,
        apply_options: DataApplyOptions,
    ) -> Self {
        let first = addresses.first().cloned().expect("an RTTI4 command needs an address");
        CreateRtti4BackgroundCmd {
            state: CmdState::new(DATA_TYPE_NAME, first, 1, validation_options, apply_options),
            vf_table_blocks,
            rtti4_locations: addresses,
        }
    }

    fn create_rtti0(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CmdError> {
        monitor.check_cancelled()?;
        let (program, rtti0_address) = {
            let model = self.state.model.as_mut().expect("a command has its model before creating associated data");
            (model.base().program_arc(), model.get_rtti0_address()?)
        };
        let Some(rtti0_address) = rtti0_address else { return Ok(false) };
        let mut cmd = CreateTypeDescriptorBackgroundCmd::with_options(
            rtti0_address,
            self.state.validation_options.clone(),
            self.state.apply_options.clone(),
        );
        Ok(cmd.apply_to(&program, monitor))
    }

    fn create_rtti3(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CmdError> {
        monitor.check_cancelled()?;
        let (program, rtti3_address) = {
            let model = self.state.model.as_mut().expect("a command has its model before creating associated data");
            (model.base().program_arc(), model.get_rtti3_address()?)
        };
        let Some(rtti3_address) = rtti3_address else { return Ok(false) };
        let mut cmd = CreateRtti3BackgroundCmd::new(rtti3_address, self.state.validation_options.clone(), self.state.apply_options.clone());
        Ok(cmd.apply_to(&program, monitor))
    }

    /// `createAssociatedVfTables`: finds the virtual function table of each good RTTI4 (the one
    /// that follows a pointer to it in `vf_table_blocks`) and creates it.
    fn create_associated_vf_tables(
        &mut self,
        program: &ProgramDB,
        good_rtti4_locations: &[Address],
        monitor: &dyn TaskMonitor,
    ) -> Result<bool, CancelledException> {
        let patterns: Vec<(usize, Vec<u8>)> = good_rtti4_locations
            .iter()
            .enumerate()
            .map(|(index, rtti4_address)| (index, program_memory_util::get_direct_address_bytes(program, rtti4_address)))
            .collect();
        let hits = rtti_search::search_blocks_for_bytes("RTTI4 Vftables", program, &self.vf_table_blocks, patterns, monitor)?;

        // did the search, now process the results
        let pointer_size = i64::from(Program::get_default_pointer_size(program));
        let mut found_vf_tables: HashMap<usize, Address> = HashMap::new();
        for (index, hit_address) in hits {
            let Ok(possible_vf_table_address) = hit_address.add(pointer_size) else { continue };
            // See if the VfTable is valid, and map the rtti4 to its vfTable
            let mut vf_table_model = VfTableModel::new(program, possible_vf_table_address.clone(), self.state.validation_options.clone());
            if vf_table_model.validate().is_err() {
                continue; // This isn't a valid model.
            }
            if found_vf_tables.insert(index, possible_vf_table_address).is_some() {
                // potential table already found, is an error, don't know which is right
                let rtti4_address = &good_rtti4_locations[index];
                let message = format!("More than one possible vfTable found for {DATA_TYPE_NAME} @ {rtti4_address}");
                self.handle_error_message(program, rtti4_address, &message);
            }
        }

        let mut did_some = false;
        for (index, rtti4_address) in good_rtti4_locations.iter().enumerate() {
            monitor.check_cancelled()?;
            let Some(vf_table_address) = found_vf_tables.get(&index) else {
                let message = format!("No vfTable found for {DATA_TYPE_NAME} @ {rtti4_address}");
                self.handle_error_message(program, rtti4_address, &message);
                continue;
            };
            let mut cmd = CreateVfTableBackgroundCmd::new(
                vf_table_address.clone(),
                self.state.validation_options.clone(),
                self.state.apply_options.clone(),
            );
            did_some |= cmd.apply_to(program, monitor);
        }
        Ok(did_some)
    }
}

impl CreateDataBackgroundCmd for CreateRtti4BackgroundCmd {
    type Model = Rtti4Model;

    fn state(&self) -> &CmdState<Rtti4Model> {
        &self.state
    }

    fn state_mut(&mut self) -> &mut CmdState<Rtti4Model> {
        &mut self.state
    }

    fn do_apply_to(&mut self, program: &ProgramDB, monitor: &dyn TaskMonitor) -> Result<bool, CancelledException> {
        // process each potential RTTI4 entry, keeping track of good RTTI4 tables
        let mut good_rtti4_locations = Vec::new();
        let mut succeeded = false;
        for address in self.rtti4_locations.clone() {
            self.state.set_data_address(address.clone());
            succeeded |= self.do_apply_to_default(program, monitor)?;
            // Java adds the address whether or not this one succeeded
            good_rtti4_locations.push(address);
        }
        // if any succeeded and should create associated data, make the vftables all at one time
        if succeeded && self.state.apply_options.should_follow_data() {
            self.create_associated_vf_tables(program, &good_rtti4_locations, monitor)?;
        }
        Ok(succeeded)
    }

    fn create_model(&mut self, program: &ProgramDB) {
        let stale = self.state.model.as_ref().is_some_and(|m| m.get_address() != self.state.data_address());
        if stale || self.state.model.is_none() {
            let model = Rtti4Model::new(program, self.state.data_address().clone(), self.state.validation_options.clone());
            self.state.model = Some(model);
        }
    }

    fn create_associated_data(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CancelledException> {
        monitor.check_cancelled()?;
        let rtti0_success = match self.create_rtti0(monitor) {
            Ok(success) => success,
            Err(CmdError::Cancelled(e)) => return Err(e),
            Err(e) => {
                // log the message and continue with the other mark-up
                self.log_model_error(&e);
                false
            }
        };
        let rtti3_success = match self.create_rtti3(monitor) {
            Ok(success) => success,
            Err(CmdError::Cancelled(e)) => return Err(e),
            Err(e) => {
                self.log_model_error(&e);
                false
            }
        };
        Ok(rtti0_success && rtti3_success)
    }

    fn create_markup(&mut self, monitor: &dyn TaskMonitor) -> Result<bool, CmdError> {
        monitor.check_cancelled()?;
        let address = self.state.data_address().clone();
        let apply_options = self.state.apply_options.clone();
        let model = self.state.model.as_mut().expect("a command has its model before creating markup");
        let program = model.base().program_arc();
        let Some(rtti0_model) = model.get_rtti0_model()? else { return Ok(true) };
        monitor.check_cancelled()?;
        rtti_markup::create_label_and_plate_comment(
            &program,
            &address,
            rtti0_model,
            &apply_options,
            RTTI_4_NAME,
            rtti_util::CONST_PREFIX,
            RTTI_4_NAME,
            None,
        );
        Ok(true)
    }
}

impl CreateRtti4BackgroundCmd {
    /// `handleErrorMessage(model.getProgram(), model.getAddress(), e.getMessage())`.
    fn log_model_error(&mut self, error: &CmdError) {
        let (program, address) = {
            let model = self.state.model.as_ref().expect("a command has its model before creating associated data");
            (model.base().program_arc(), model.get_address().clone())
        };
        self.handle_error_message(&program, &address, &error.to_string());
    }
}
