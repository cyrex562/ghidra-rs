//! Port of `ghidra.app.plugin.prototype.MicrosoftCodeAnalyzerPlugin.PEExceptionAnalyzer`
//! ("Windows x86 PE Exception Handling"): finds the Microsoft Visual Studio exception handling
//! data structures (the `FuncInfo`s, found by their magic number) of a PE and creates them with
//! the unwind, try block, catch handler and type list data they refer to, and the labels and
//! functions of the actions and handlers.

use crate::app::cmd::data::abstract_create_data_background_cmd::CreateDataBackgroundCmd;
use crate::app::cmd::data::abstract_create_data_type_model::{contains_instruction, CreateDataTypeModel};
use crate::app::cmd::data::exception_handling::create_eh_func_info_background_cmd::CreateEhFuncInfoBackgroundCmd;
use crate::app::cmd::data::exception_handling::eh_function_info_model::EhFunctionInfoModel;
use crate::app::plugin::prototype::microsoft_code_analyzer_plugin::pe_util;
use crate::app::services::abstract_analyzer::{AbstractAnalyzer, AbstractAnalyzerBase};
use crate::app::services::analysis_priority::AnalysisPriority;
use crate::app::services::analyzer_type::AnalyzerType;
use crate::app::util::datatype::microsoft::data_apply_options::DataApplyOptions;
use crate::app::util::datatype::microsoft::data_validation_options::DataValidationOptions;
use crate::app::util::importer::message_log::MessageLog;
use crate::program::database::program_db::ProgramDB;
use crate::program::model::address::{Address, AddressSet, AddressSetView};
use crate::program::model::listing::Program;
use crate::program::model::mem::MemoryBlock;
use crate::program::util::program_memory_util;
use crate::util::exception::CancelledException;
use crate::util::task::TaskMonitor;
use std::sync::Arc;

/// `MAX_MAP_ENTRY_COUNT`: the most entries a map of a `FuncInfo` may have.
const MAX_MAP_ENTRY_COUNT: i32 = 16000;

/// The bytes of the first byte of a little endian magic number (`[\x20,\x21,\x22]`, a character
/// class that also holds the comma between them), and of its last (`[\x19,\x39,...,\xf9]`).
const LE_FIRST: [u8; 4] = [0x20, 0x2c, 0x21, 0x22];
const LE_LAST: [u8; 9] = [0x19, 0x2c, 0x39, 0x59, 0x79, 0x99, 0xb9, 0xd9, 0xf9];

/// Port of `PEExceptionAnalyzer`.
pub struct PeExceptionAnalyzer {
    base: AbstractAnalyzerBase,
}

impl PeExceptionAnalyzer {
    /// `NAME`.
    pub const NAME: &'static str = "Windows x86 PE Exception Handling";
    /// `DESCRIPTION`.
    pub const DESCRIPTION: &'static str = "Marks up exception handling data structures within a Visual Studio windows PE program.";

    /// `PEExceptionAnalyzer()`: a byte analyzer that runs two steps after format analysis.
    pub fn new() -> Self {
        let mut base = AbstractAnalyzerBase::new(Self::NAME, Self::DESCRIPTION, AnalyzerType::ByteAnalyzer);
        base.set_priority(AnalysisPriority::format_analysis().after().after());
        base.set_default_enablement(true);
        PeExceptionAnalyzer { base }
    }

    /// Whether `bytes` is the magic number of a `FuncInfo`: the pattern
    /// `[\x20,\x21,\x22]\x05\x93[\x19,\x39,\x59,\x79,\x99,\xb9,\xd9,\xf9]` when little endian, its
    /// reverse when big endian.
    fn matches_magic(bytes: &[u8], big_endian: bool) -> bool {
        if big_endian {
            LE_LAST.contains(&bytes[0]) && bytes[1] == 0x93 && bytes[2] == 0x05 && LE_FIRST.contains(&bytes[3])
        } else {
            LE_FIRST.contains(&bytes[0]) && bytes[1] == 0x05 && bytes[2] == 0x93 && LE_LAST.contains(&bytes[3])
        }
    }

    /// The aligned addresses of `addresses` where the magic number is, in data (not in an instruction).
    fn find_candidates(
        program: &ProgramDB,
        addresses: &AddressSet,
        alignment: i64,
        monitor: &dyn TaskMonitor,
    ) -> Result<Vec<Address>, CancelledException> {
        let mut found = Vec::new();
        let Some(memory) = Program::get_memory(program) else { return Ok(found) };
        let big_endian = memory.is_big_endian();
        const CHUNK: u64 = 0x10000;
        for range in addresses.address_ranges() {
            let mut start = range.min_address().clone();
            let end = range.max_address().clone();
            loop {
                monitor.check_cancelled()?;
                let remaining = (end.offset() - start.offset()) as u64 + 1;
                let length = remaining.min(CHUNK) as usize;
                let mut buffer = vec![0u8; length];
                let read = memory.get_bytes(&start, &mut buffer);
                // only the aligned offsets that have the four bytes of the magic number
                for index in 0..read.saturating_sub(3) {
                    let Ok(at) = start.add(index as i64) else { break };
                    if at.offset() % alignment != 0 {
                        continue; // Skip non-aligned addresses.
                    }
                    if Self::matches_magic(&buffer[index..index + 4], big_endian) && !contains_instruction(program, &at, &at) {
                        found.push(at);
                    }
                }
                if remaining <= CHUNK {
                    break;
                }
                // overlap the chunks by the length of the magic number minus one
                let advance = (length as i64) - 3;
                match start.add(advance) {
                    Ok(next) => start = next,
                    Err(_) => break,
                }
            }
        }
        Ok(found)
    }
}

impl Default for PeExceptionAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

impl AbstractAnalyzer for PeExceptionAnalyzer {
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
        set: &dyn AddressSetView,
        monitor: &dyn TaskMonitor,
        _log: &mut MessageLog,
    ) -> Result<bool, CancelledException> {
        let Some(db) = program.as_program_db() else { return Ok(false) };
        let mut eh_blocks = program_memory_util::get_memory_blocks_starting_with_name(db, set, ".rdata", monitor)?;
        if eh_blocks.is_empty() {
            eh_blocks = program_memory_util::get_memory_blocks_starting_with_name(db, set, ".text", monitor)?;
        }
        let alignment = 4;
        let Some(memory) = Program::get_memory(db) else { return Ok(true) };
        let loaded = memory.get_loaded_and_initialized_address_set();
        let addresses = loaded.intersect(set);
        let addresses = block_address_set(&eh_blocks).intersect(&addresses);
        let results = Self::find_candidates(db, &addresses, alignment, monitor)?;

        let validation_options = DataValidationOptions::new();
        let apply_options = DataApplyOptions::new();
        monitor.set_maximum(results.len() as i64);
        for (count, address) in results.into_iter().enumerate() {
            monitor.set_progress(count as i64);
            if monitor.is_cancelled() {
                return Ok(false);
            }
            let mut model = EhFunctionInfoModel::new(db, address.clone(), validation_options.clone());
            let valid = model
                .validate()
                .and_then(|()| model.validate_counts(MAX_MAP_ENTRY_COUNT))
                .and_then(|()| model.validate_locations_in_same_block());
            if valid.is_ok() {
                let mut cmd = CreateEhFuncInfoBackgroundCmd::with_options(address, validation_options.clone(), apply_options.clone());
                cmd.apply_to(db, monitor);
            }
        }
        Ok(true)
    }
}

/// `getAddressSet(List<MemoryBlock>)`: the addresses of the blocks.
fn block_address_set(blocks: &[Arc<dyn MemoryBlock>]) -> AddressSet {
    let mut set = AddressSet::new();
    for block in blocks {
        set.add_range(&block.get_start(), &block.get_end());
    }
    set
}

#[cfg(test)]
mod tests;
