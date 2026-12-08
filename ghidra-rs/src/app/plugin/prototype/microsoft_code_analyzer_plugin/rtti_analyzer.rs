//! Port of `ghidra.app.plugin.prototype.MicrosoftCodeAnalyzerPlugin.RttiAnalyzer` ("Windows x86
//! PE RTTI Analyzer"): finds and creates the RTTI metadata structures of a Visual Studio or Clang
//! PE and the virtual function tables that go with them.
//!
//! The analysis finds the `type_info` virtual function table, takes every reference to it from a
//! `.data` block as a candidate `TypeDescriptor` (RTTI0), creates the descriptors that are valid
//! and then finds the `RTTICompleteObjectLocator`s (RTTI4) that refer to them, which brings the
//! rest of the structures (and the virtual function tables) with them.

use crate::app::cmd::data::create_type_descriptor_background_cmd::CreateTypeDescriptorBackgroundCmd;
use crate::app::cmd::data::rtti::abstract_create_rtti_data_model::CreateRttiDataModel;
use crate::app::cmd::data::rtti::create_rtti4_background_cmd::CreateRtti4BackgroundCmd;
use crate::app::cmd::data::rtti::rtti4_model::Rtti4Model;
use crate::app::cmd::data::rtti::rtti_search;
use crate::app::cmd::data::rtti::rtti_util;
use crate::app::cmd::data::abstract_create_data_background_cmd::CreateDataBackgroundCmd;
use crate::app::cmd::data::abstract_create_data_type_model::CreateDataTypeModel;
use crate::app::plugin::prototype::microsoft_code_analyzer_plugin::pe_util;
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::datatype::microsoft::data_apply_options::DataApplyOptions;
use crate::app::util::datatype::microsoft::data_validation_options::DataValidationOptions;
use crate::app::util::datatype::microsoft::ms_data_type_utils;
use crate::app::util::importer::message_log::MessageLog;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::listing::Program;
use crate::program::model::mem::MemoryBlock;
use crate::program::util::program_memory_util;
use crate::util::exception::CancelledException;
use crate::util::task::{DummyMonitor, TaskMonitor};
use std::collections::BTreeSet;
use std::sync::Arc;

/// `program.getMemory()` as an address set: every address of every block.
fn memory_set(memory: &dyn crate::program::model::mem::Memory) -> AddressSet {
    let mut set = AddressSet::new();
    for block in memory.get_blocks() {
        set.add_range(&block.get_start(), &block.get_end());
    }
    set
}

/// Port of `RttiAnalyzer`.
pub struct RttiAnalyzer {
    base: AbstractAnalyzerBase,
    validation_options: DataValidationOptions,
    apply_options: DataApplyOptions,
}

impl RttiAnalyzer {
    /// `NAME`.
    pub const NAME: &'static str = "Windows x86 PE RTTI Analyzer";
    /// `DESCRIPTION`.
    pub const DESCRIPTION: &'static str = "Finds and creates RTTI metadata structures and associated vf tables.";
    /// `RTTI_FOUND_OPTION`: the program information entry that says the analysis has run.
    pub const RTTI_FOUND_OPTION: &'static str = "RTTI Found";

    /// `RttiAnalyzer()`: a byte analyzer that supports one time analysis and runs just before
    /// `REFERENCE_ANALYSIS`, after the demangler, so that it can see a better plate comment or
    /// label made there.
    pub fn new() -> Self {
        let mut base = AbstractAnalyzerBase::new(Self::NAME, Self::DESCRIPTION, AnalyzerType::ByteAnalyzer);
        base.set_supports_one_time_analysis(true);
        base.set_priority(AnalysisPriority::reference_analysis().before());
        base.set_default_enablement(true);
        RttiAnalyzer { base, validation_options: DataValidationOptions::new(), apply_options: DataApplyOptions::new() }
    }

    /// `hasRun`: whether the "RTTI Found" entry exists (with either value).
    fn has_run(program: &ProgramDB) -> bool {
        program.get_program_info(Self::RTTI_FOUND_OPTION).is_some()
    }

    /// `setRttiFound`.
    fn set_rtti_found(program: &ProgramDB, rtti_found: bool) {
        program.set_program_info(Self::RTTI_FOUND_OPTION, if rtti_found { "true" } else { "false" });
    }

    /// `locatePotentialRTTI0Entries`: the addresses in the `.data` blocks that refer to the
    /// `type_info` virtual function table; `None` when there is no such table.
    fn locate_potential_rtti0_entries(
        program: &ProgramDB,
        monitor: &dyn TaskMonitor,
    ) -> Result<Option<BTreeSet<Address>>, CancelledException> {
        let Some(common_vf_table_address) = rtti_util::find_type_info_vftable_address(program, monitor)? else {
            return Ok(None);
        };
        // use the type_info vftable address to find a list of potential RTTI0 addresses
        let alignment = Program::get_default_pointer_size(program);
        let Some(memory) = Program::get_memory(program) else { return Ok(None) };
        let data_blocks = program_memory_util::get_memory_blocks_starting_with_name(program, &memory_set(memory.as_ref()), ".data", &DummyMonitor)?;
        let possible = program_memory_util::find_direct_references(
            program,
            Some(&data_blocks),
            alignment,
            &common_vf_table_address,
            monitor,
        )?;
        Ok(Some(possible))
    }

    /// `processRtti0`.
    fn process_rtti0(
        &self,
        possible_rtti0_addresses: &BTreeSet<Address>,
        program: &ProgramDB,
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        monitor.set_maximum(possible_rtti0_addresses.len() as i64);
        monitor.set_message("Creating RTTI Data...");
        let mut rtti0_locations = Vec::new();
        for (count, rtti0_address) in possible_rtti0_addresses.iter().enumerate() {
            monitor.check_cancelled()?;
            monitor.set_progress(count as i64);
            // Create the TypeDescriptor (RTTI 0) regardless of the other RTTI structures.
            let mut cmd = CreateTypeDescriptorBackgroundCmd::with_options(
                rtti0_address.clone(),
                self.validation_options.clone(),
                self.apply_options.clone(),
            );
            if cmd.apply_to(program, monitor) {
                rtti0_locations.push(rtti0_address.clone());
            }
        }
        // Create any valid RTTI4s for this TypeDescriptor
        self.process_rtti4s_for_rtti0(program, &rtti0_locations, monitor)
    }

    /// `processRtti4sForRtti0`.
    fn process_rtti4s_for_rtti0(
        &self,
        program: &ProgramDB,
        rtti0_locations: &[Address],
        monitor: &dyn TaskMonitor,
    ) -> Result<(), CancelledException> {
        let Some(memory) = Program::get_memory(program) else { return Ok(()) };
        let mut data_blocks: Vec<Arc<dyn MemoryBlock>> = Vec::new();
        for name in [".rdata", ".data", ".text"] {
            data_blocks.extend(program_memory_util::get_memory_blocks_starting_with_name(program, &memory_set(memory.as_ref()), name, monitor)?);
        }
        monitor.check_cancelled()?;
        let rtti4_addresses = self.get_refs_to_rtti0(program, &data_blocks, rtti0_locations, monitor)?;
        // create all found RTTI4 tables at once
        if !rtti4_addresses.is_empty() {
            let mut cmd = CreateRtti4BackgroundCmd::for_addresses(
                rtti4_addresses,
                data_blocks,
                self.validation_options.clone(),
                self.apply_options.clone(),
            );
            cmd.apply_to(program, monitor);
        }
        Ok(())
    }

    /// `getRefsToRtti0`: the addresses of the valid RTTI4s that refer to one of the RTTI0s.
    fn get_refs_to_rtti0(
        &self,
        program: &ProgramDB,
        data_blocks: &[Arc<dyn MemoryBlock>],
        rtti0_locations: &[Address],
        monitor: &dyn TaskMonitor,
    ) -> Result<Vec<Address>, CancelledException> {
        let rtti0_pointer_offset = i64::from(Rtti4Model::get_rtti0_pointer_component_offset());
        let is_64_bit = ms_data_type_utils::is_64_bit(program);
        let patterns: Vec<(usize, Vec<u8>)> = rtti0_locations
            .iter()
            .enumerate()
            .map(|(index, rtti0_address)| {
                let bytes = if is_64_bit {
                    // 64-bit programs will have the addresses as offsets from the image base
                    program_memory_util::get_image_base_offsets32_bytes(program, 4, rtti0_address)
                } else {
                    // 32-bit could have a direct address in memory
                    program_memory_util::get_direct_address_bytes(program, rtti0_address)
                };
                (index, bytes)
            })
            .collect();
        let hits = rtti_search::search_blocks_for_bytes("RTTI0 references", program, data_blocks, patterns, monitor)?;

        // Each time a match for the byte pattern is found, validate it as an RTTI4 and keep it
        let mut addresses = Vec::new();
        for (index, hit_address) in hits {
            let Ok(possible_rtti4_address) = hit_address.subtract_no_wrap(rtti0_pointer_offset) else {
                continue; // Couldn't get an Rtti4 address.
            };
            let mut rtti4_model = Rtti4Model::new(program, possible_rtti4_address.clone(), self.validation_options.clone());
            if rtti4_model.validate().is_err() {
                continue; // Only process valid RTTI 4 data.
            }
            // Check that the RTTI 0 is referred to both directly from the RTTI 4 and indirectly
            // through the RTTI 3.
            if !rtti4_model.refers_to_rtti0(&rtti0_locations[index]) {
                continue; // Only process valid RTTI 4 data.
            }
            // add to the list of RTTI4 locations to be processed later
            addresses.push(possible_rtti4_address);
        }
        Ok(addresses)
    }
}

impl Default for RttiAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for RttiAnalyzer {
    fn base(&self) -> &AbstractAnalyzerBase {
        &self.base
    }

    fn base_mut(&mut self) -> &mut AbstractAnalyzerBase {
        &mut self.base
    }

    fn can_analyze(&self, program: &dyn Program) -> bool {
        pe_util::is_visual_studio_or_clang_pe(program)
    }

    fn added(
        &mut self,
        program: &mut dyn Program,
        _set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        _log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        let Some(db) = program.as_program_db() else { return Ok(false) };
        // the "RTTI Found" entry was added in 10.3, so a program analyzed before reruns the analyzer
        if Self::has_run(db) {
            return Ok(true);
        }
        let Some(common_vf_table_address) = rtti_util::find_type_info_vftable_address(db, monitor)? else {
            Self::set_rtti_found(db, false);
            return Ok(true);
        };
        rtti_util::create_type_info_vftable_symbol(db, &common_vf_table_address);

        let Some(possible_type_addresses) = Self::locate_potential_rtti0_entries(db, monitor)? else {
            Self::set_rtti_found(db, false);
            return Ok(true);
        };
        // We now have a list of potential rtti0 addresses.
        self.process_rtti0(&possible_type_addresses, db, monitor)?;
        Self::set_rtti_found(db, true);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_analyzer_is_named_and_defaults_as_java() {
        let analyzer = RttiAnalyzer::new();
        assert_eq!(analyzer.base().get_name(), "Windows x86 PE RTTI Analyzer");
        assert_eq!(analyzer.base().get_priority().priority(), AnalysisPriority::reference_analysis().before().priority());
        assert!(analyzer.base().supports_one_time_analysis());
    }
}
